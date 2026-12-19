/* SPDX-License-Identifier: Apache-2.0
 *
 * test_r4p10_s2_power_thermal_seed.c - R4P10 Stage 2 Track 2 Comprehensive 5-Mode Suite
 *
 * Covers every defect item in R10-S2-PowerThermal with end-to-end & cross-track assertions:
 *   1. P0-NIGHT-AOD-DOZE (both src/perf and kernel-tuner):
 *      bri=180 && mi_doze=0 && aod.conf enable=1 -> aod_doze_active==0 && INTERACTION boost works;
 *      unreadable doze_brightness + aod.conf enable=1 + bri=180 -> aod_doze_active==0.
 *   2. R4P9 P1-01 / P1-05 / P1-06 + P2-04:
 *      - ltpo_modes.conf.default (635B) byte-identical to display-vdi/configs/ltpo_modes.conf;
 *      - field-level safe LTPO migration preserving custom keys + .pre_mig.bak;
 *      - strict 6-key factory w49d_hw_aod_v1 check preserving user max_hw_bl/dwell/extra keys;
 *      - onemirror_aod_seed /data-preserving user AOD retention, fork()/pipe per-step timeout
 *        SIGKILL reap, independent RO WAL readback, and priv-drop -EPERM handling.
 *   3. R4P10 P0-03 & P0-04:
 *      - Path A retired by default (forces kmod enable_pps_div4=0);
 *      - Path B transactional Fail-Closed FSM: no 20V current inference, unreadable/0/0x2717 SVID
 *        rejected, wired_chg_curr write+readback verified before verify_process=0/verified=1,
 *        DEMOTING locks current cap until verified=0 write+readback confirms, demotion on SVID
 *        change / bypass / shutdown, conservative OFF seed default.
 *   4. R4P10 P0-05 + P1-01 + P1-02 + P2-01:
 *      - Tri-state NORMAL/FAULT/UNKNOWN: UNKNOWN never clears LPD/anti-burn/JEITA/OVP latches;
 *      - connector uevent TTL + cooldown confirmation; write-confirmed sysfs caches;
 *      - shutdown preserves active hardware safety latches; alert dedup retries on write failure;
 *      - #10B backoff fast during active charging with charge_temp_limit=1 & 30s unplugged;
 *      - revchg restarts 30s idle timer on every TRANSFER->no-load re-entry, timeout latch blocks
 *        IPC/file/CLI, disable write failure retries without 60s backoff & IPC returns ERR IO,
 *        CLI wireless-RX mutual exclusion enforced;
 *      - bounded netlink parser rejects non-NUL truncated packets cleanly under ASan.
 *   5. R4P10 P0-06 + P1-03:
 *      - Real W4 Contract A format producer feeding BOTH perf_daemon and pd_jeita_guard;
 *      - boot_id mismatch / deprecated keys / future / expired rejected;
 *      - normal_bypass_enable strictly decoupled from game_bypass_enable;
 *      - thermal_scene.state v2 emits immutable game_state_origin_mono_ms (5s rewrites NEVER
 *        extend expired game state!).
 *   6. R4P10 P0-07 & P0-08 + P2-05 / P2-06:
 *      - perf_hb_mono_ms + perf_hb_ttl_ms monotonic watchdog (wall-clock utime immune),
 *        thermd immediate failover on hb_timeout / bri_unknown / tz_invalid;
 *      - missing thermal zone never backfills 25000/0, blocks COOLER_CLIP when zones missing
 *        or zTT slope window incomplete; GPU zero-intersection falls back to conservative tier;
 *      - min_fps / perf_mode consumed; real zone inventory emitted; status < 2900B.
 *   7. R4P10 P1-14 / P1-15 / P1-16 / P1-17:
 *      - Persistent /dev/sched_rtg_ctrl fd + formal REMOVE_RTG_THREAD unbind hooked into real
 *        kernel dijun_vip_bridge_handle_rtg_grp(), error retention & retry, disabled-mode cleanup;
 *      - True drift-free Pure-P FAS + monotonic freshness / cross-reboot future ts rejection;
 *      - MPAM readback failure stays pending for retry + multi-thread TSan serialization + fd_delta==0.
 *
 * Build into one binary via 3 translation units:
 *   TU1 (-DS2_PART_KTUNER):   kernel-tuner/dijun_xring_perf_daemon.c checks
 *   TU2 (-DS2_PART_SEED_UDC): dijun_data_seed.c + dijun_onemirror_aod_seed.c + udc_guard checks
 *   TU3 (default main):       src/perf/dijun_xring_perf_daemon.c + pd_jeita_guard_core.o +
 *                             dijun_thermd_core.o + dijun_hmos_vip_bridge.h + cross-track tests
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utime.h>

/* ============================================================================
 * PART 1: kernel-tuner/dijun_xring_perf_daemon.c (P0-NIGHT-AOD-DOZE parity)
 * ============================================================================ */
#if defined(S2_PART_KTUNER)

#define DIJUN_PERF_DAEMON_TEST 1
#define dijun_perf_daemon_init kt_dijun_perf_daemon_init
#define dijun_perf_daemon_destroy kt_dijun_perf_daemon_destroy
#define dijun_perf_daemon_step kt_dijun_perf_daemon_step
#include "../kernel-tuner/dijun_xring_perf_daemon.c"

static void kt_mkdir_p(const char *path)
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

static void kt_write(const char *root, const char *rel, const char *val)
{
    char full[PATH_MAX], dir[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    snprintf(dir, sizeof(dir), "%s", full);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        kt_mkdir_p(dir);
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t n = strlen(val);
        if (n > 0U) (void)!write(fd, val, n);
        close(fd);
    }
}

int s2_run_ktuner_night_aod_tests(const char *base_dir, int *out_pass, int *out_fail)
{
    int p = 0, f = 0;
#define KT_CHK(cond, msg) do { \
    if (cond) { p++; } else { f++; fprintf(stderr, "[S2-KT-FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); } \
} while (0)

    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/ktuner_night", base_dir);
    kt_mkdir_p(root);

    const int pols[4] = {0, 2, 4, 8};
    const char *mins[4] = {"334230\n", "417790\n", "691200\n", "1891200\n"};
    const char *maxs[4] = {"1795200\n", "1891200\n", "3398400\n", "3897600\n"};
    for (int i = 0; i < 4; i++) {
        char rel[128];
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_min_freq", pols[i]);
        kt_write(root, rel, mins[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_max_freq", pols[i]);
        kt_write(root, rel, maxs[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_min_freq", pols[i]);
        kt_write(root, rel, mins[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_max_freq", pols[i]);
        kt_write(root, rel, maxs[i]);
    }
    kt_write(root, "/sys/class/devfreq/gpufreq/available_frequencies",
             "52225000 278530000 441600000 556800000 806400000 1392000000\n");
    kt_write(root, "/sys/class/devfreq/gpufreq/min_freq", "52225000\n");
    kt_write(root, "/sys/class/devfreq/gpufreq/max_freq", "1392000000\n");
    kt_write(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "180\n");
    kt_write(root, "/sys/class/backlight/panel0-backlight/brightness", "180\n");
    kt_write(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    kt_write(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "0\n");
    kt_write(root, "/sys/class/thermal/thermal_zone0/type", "battery\n");
    kt_write(root, "/sys/class/thermal/thermal_zone0/temp", "28000\n");
    kt_write(root, "/sys/class/thermal/thermal_zone1/type", "quiet_therm\n");
    kt_write(root, "/sys/class/thermal/thermal_zone1/temp", "30000\n");
    kt_write(root, "/sys/class/thermal/thermal_zone2/type", "cpu_x925_tz\n");
    kt_write(root, "/sys/class/thermal/thermal_zone2/temp", "48000\n");
    kt_write(root, "/data/vendor/dijun/aod.conf", "enable=1\nforce_off=0\n");
    kt_write(root, "/data/vendor/dijun/perf_mode.conf", "balance\n");

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1U, sizeof(*ctx));
    KT_CHK(ctx != NULL && dijun_perf_daemon_init(ctx, root) == 0, "ktuner init ok");
    if (ctx) {
        /* 1. bri=180 && mi_doze=0 && aod.conf enable=1 -> NEVER AOD_DOZE; INTERACTION works! */
        perf_state_t st0 = dijun_perf_daemon_step(ctx, 1000ULL, false);
        KT_CHK(st0 == PERF_STATE_IDLE && !ctx->aod_doze_active,
               "ktuner P0-NIGHT-AOD-DOZE: bri=180 + mi_doze=0 + aod.conf=1 -> IDLE & aod_doze=0");
        perf_state_t st1 = dijun_perf_daemon_step(ctx, 1100ULL, true);
        KT_CHK(st1 == PERF_STATE_INTERACTION && !ctx->aod_doze_active,
               "ktuner P0-NIGHT-AOD-DOZE: touch boosts to INTERACTION cleanly");
        int64_t p8_max = 0, gpu_max = 0;
        char p8p[PATH_MAX], gpup[PATH_MAX];
        snprintf(p8p, sizeof(p8p), "%s/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq", root);
        snprintf(gpup, sizeof(gpup), "%s/sys/class/devfreq/gpufreq/max_freq", root);
        KT_CHK(read_i64_file(p8p, &p8_max) && p8_max == 3897600LL &&
               read_i64_file(gpup, &gpu_max) && gpu_max == 1392000000LL,
               "ktuner P0-NIGHT-AOD-DOZE: policy8=3.90GHz & GPU=1392MHz unlocked on touch");

        /* 2. Even when doze_brightness is unreadable, static aod.conf=1 + bri=180 NEVER enters AOD_DOZE */
        char doze_p[PATH_MAX];
        snprintf(doze_p, sizeof(doze_p), "%s/sys/class/mi_display/disp-DSI-0/doze_brightness", root);
        (void)unlink(doze_p);
        perf_state_t st2 = dijun_perf_daemon_step(ctx, 3000ULL, false);
        KT_CHK(st2 == PERF_STATE_IDLE && !ctx->aod_doze_active,
               "ktuner P0-NIGHT-AOD-DOZE: unreadable doze_brightness + aod.conf=1 + bri=180 -> aod_doze=0");
        perf_state_t st3 = dijun_perf_daemon_step(ctx, 3100ULL, true);
        KT_CHK(st3 == PERF_STATE_INTERACTION && !ctx->aod_doze_active,
               "ktuner P0-NIGHT-AOD-DOZE: unreadable doze_brightness still allows INTERACTION boost");

        dijun_perf_daemon_destroy(ctx);
        free(ctx);
    }

    *out_pass += p;
    *out_fail += f;
    return f == 0 ? 0 : -1;
}

/* ============================================================================
 * PART 2: LTPO/AOD seeds + OneMirror AOD seed + UDC netlink bounded parser
 * ============================================================================ */
#elif defined(S2_PART_SEED_UDC)

#define DIJUN_ONEMIRROR_AOD_NO_MAIN 1
#define DIJUN_INIT_SH_UNIT_TEST 1
#include "../src/init_sh/dijun_onemirror_aod_seed.c"

#define DIJUN_DATA_SEED_UNIT_TEST 1
#include "../src/dijun_data_seed.c"

static int su_write_file(const char *path, const char *txt)
{
    ensure_parent(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t n = strlen(txt);
    ssize_t w = (n > 0U) ? write(fd, txt, n) : 0;
    close(fd);
    return (w == (ssize_t)n) ? 0 : -EIO;
}

static int su_sql_exec(struct dij_sql_vtable *vt, const char *db_path, const char *sql)
{
    ensure_parent(db_path);
    dij_sqlite3 *db = NULL;
    if (vt->open_v2(db_path, &db, DIJ_SQLITE_OPEN_RW | 0x00000004, NULL) != DIJ_SQLITE_OK || !db) {
        if (db) vt->close_db(db);
        return -1;
    }
    vt->busy_timeout(db, 3000);
    char *em = NULL;
    int rc = vt->exec_sql(db, sql, NULL, NULL, &em);
    if (em) vt->free_mem(em);
    vt->close_db(db);
    return (rc == DIJ_SQLITE_OK) ? 0 : -1;
}

static int su_sql_query(struct dij_sql_vtable *vt, const char *db_path, const char *sql,
                        char *out, size_t cap)
{
    out[0] = '\0';
    dij_sqlite3 *db = NULL;
    if (vt->open_v2(db_path, &db, DIJ_SQLITE_OPEN_RO, NULL) != DIJ_SQLITE_OK || !db) {
        if (db) vt->close_db(db);
        return -1;
    }
    dij_sqlite3_stmt *st = NULL;
    int rc = vt->prepare_v2(db, sql, -1, &st, NULL);
    if (rc != DIJ_SQLITE_OK || !st) {
        vt->close_db(db);
        return -1;
    }
    int found = 0;
    if (vt->step(st) == DIJ_SQLITE_ROW) {
        const unsigned char *txt = vt->column_text(st, 0);
        if (txt) {
            snprintf(out, cap, "%s", (const char *)txt);
            found = 1;
        }
    }
    vt->finalize(st);
    vt->close_db(db);
    return found ? 0 : -1;
}

static int (*g_su_real_prepare_v2)(dij_sqlite3 *, const char *, int,
                                   dij_sqlite3_stmt **, const char **) = NULL;

static int su_fail_count_prepare_v2(dij_sqlite3 *db, const char *sql, int nbyte,
                                    dij_sqlite3_stmt **stmt, const char **tail)
{
    if (sql != NULL && strstr(sql, "SELECT COUNT(*)") != NULL) {
        if (stmt != NULL) *stmt = NULL;
        return 1; /* SQLITE_ERROR */
    }
    return g_su_real_prepare_v2(db, sql, nbyte, stmt, tail);
}

int s2_run_seed_and_onemirror_tests(const char *base_dir, const char *bsp_root,
                                    int *out_pass, int *out_fail)
{
    int p = 0, f = 0;
#define SU_CHK(cond, msg) do { \
    if (cond) { p++; } else { f++; fprintf(stderr, "[S2-SEED-FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); } \
} while (0)

    (void)copy_file_preserve_inode;
    (void)purge_zero_byte_mali_fallbacks;
    (void)prune_stale_huks_keys_once;
    (void)detect_unattended_mode;
    (void)seed_hotspot_conf_if_needed;

    /* 1. R4P9 P1-01: Byte-exact 635B LTPO template parity + field-level safe migration */
    {
        char p_vdi[PATH_MAX], p_def[PATH_MAX];
        char b_vdi[2048], b_def[2048];
        snprintf(p_vdi, sizeof(p_vdi), "%s/bsp/display-vdi/configs/ltpo_modes.conf", bsp_root);
        snprintf(p_def, sizeof(p_def), "%s/bsp/perf-standby/configs/ltpo_modes.conf.default", bsp_root);
        ssize_t n_vdi = slurp_bounded(p_vdi, b_vdi, sizeof(b_vdi));
        ssize_t n_def = slurp_bounded(p_def, b_def, sizeof(b_def));
        SU_CHK(n_vdi == 635 && n_def == 635 && memcmp(b_vdi, b_def, 635U) == 0,
               "R4P9 P1-01: ltpo_modes.conf.default (635B) byte-identical to display-vdi/configs/ltpo_modes.conf");
        SU_CHK(strlen(k_canonical_ltpo_modes_conf) == 635U &&
               memcmp(k_canonical_ltpo_modes_conf, b_vdi, 635U) == 0,
               "R4P9 P1-01: embedded dijun_data_seed canonical LTPO template byte-identical (635B)");
        SU_CHK(strstr(b_def, "phase_b_vrr=0\n") != NULL &&
               strstr(b_def, "hgm_full_ltpo=1\n") != NULL &&
               strstr(b_def, "idle_stepdown_with_vsync=1\n") != NULL &&
               strstr(b_def, "real_vblank_ns=8276224\n") != NULL,
               "R4P9 P1-01: LTPO template carries all required R4P9 parameters");

        /* Fresh seed -> exact 635B copy */
        char root[PATH_MAX], dst[PATH_MAX], bak[PATH_MAX], rbuf[2048];
        snprintf(root, sizeof(root), "%s/ltpo_mig_root", base_dir);
        snprintf(dst, sizeof(dst), "%s/data/vendor/dijun/ltpo_modes.conf", root);
        snprintf(bak, sizeof(bak), "%s/data/vendor/dijun/ltpo_modes.conf.pre_mig.bak", root);
        unsigned seeded = 0U, upgraded = 0U;
        SU_CHK(seed_or_migrate_ltpo_modes_conf(root, &seeded, &upgraded) == 0 && seeded == 1U,
               "R4P9 P1-01: fresh seed creates /data/vendor/dijun/ltpo_modes.conf");
        ssize_t nr = slurp_bounded(dst, rbuf, sizeof(rbuf));
        SU_CHK(nr == 635 && memcmp(rbuf, b_vdi, 635U) == 0,
               "R4P9 P1-01: fresh seeded ltpo_modes.conf is exact 635B canonical template");

        /* Existing pre-HGM legacy factory values + user custom key -> migrate ONLY factory old values, keep user custom! */
        const char *old_with_custom =
            "# user comment\n"
            "phase_b_vrr=1\n"
            "mode_down_debounce_ms=1200\n"
            "idle_stepdown_with_vsync=0\n"
            "real_vblank_ns=8333333\n"
            "idle_timeout_ms=2500\n"
            "user_custom_ltpo_key=keep_me_42\n";
        SU_CHK(su_write_file(dst, old_with_custom) == 0, "R4P9 P1-01: write legacy+custom ltpo_modes.conf");
        seeded = 0U;
        upgraded = 0U;
        SU_CHK(seed_or_migrate_ltpo_modes_conf(root, &seeded, &upgraded) == 0 && upgraded == 1U,
               "R4P9 P1-01: field-level migration upgrades confirmed old factory fields");
        SU_CHK(slurp_bounded(dst, rbuf, sizeof(rbuf)) > 0 &&
               strstr(rbuf, "phase_b_vrr=0\n") != NULL &&
               strstr(rbuf, "mode_down_debounce_ms=0\n") != NULL &&
               strstr(rbuf, "hgm_full_ltpo=1\n") != NULL &&
               strstr(rbuf, "idle_stepdown_with_vsync=1\n") != NULL &&
               strstr(rbuf, "real_vblank_ns=8276224\n") != NULL &&
               strstr(rbuf, "idle_timeout_ms=2500\n") != NULL &&
               strstr(rbuf, "user_custom_ltpo_key=keep_me_42\n") != NULL,
               "R4P9 P1-01: migrated factory fields AND preserved user custom keys intact");
        SU_CHK(slurp_bounded(bak, rbuf, sizeof(rbuf)) > 0 &&
               strstr(rbuf, "phase_b_vrr=1\n") != NULL,
               "R4P9 P1-01: pre-migration backup .pre_mig.bak saved");

        /* R4P10-r2 preserve-/data upgrade: 635B HGM ltpo_modes.conf with phase_b_vrr=1 MUST migrate to 0
         * while preserving custom user keys AND Fail-Closed if backup fails! */
        char hgm_root[PATH_MAX], hgm_dst[PATH_MAX], hgm_bak[PATH_MAX];
        snprintf(hgm_root, sizeof(hgm_root), "%s/ltpo_hgm_r2", base_dir);
        snprintf(hgm_dst, sizeof(hgm_dst), "%s/data/vendor/dijun/ltpo_modes.conf", hgm_root);
        snprintf(hgm_bak, sizeof(hgm_bak), "%s/data/vendor/dijun/ltpo_modes.conf.pre_mig.bak", hgm_root);
        const char *r4p8_hgm_635 =
            "# R4P8 HGM 635B preserve-/data config with phase_b_vrr=1\n"
            "allow_24hz=1\nallow_40hz=1\nhgm_full_ltpo=1\n"
            "idle_stepdown_with_vsync=1\nreal_vblank_ns=8276224\n"
            "phase_b_vrr=1\nidle_stepdown=1\nidle_ms=1500\n"
            "min_bl_threshold=411\nfuse_timeout_ms=32\nmax_consec_errors=3\n"
            "min_vrr_hz=1\nmode_down_debounce_ms=0\nuser_keep=abc123\n";
        SU_CHK(su_write_file(hgm_dst, r4p8_hgm_635) == 0, "R4P10-r2: write preserved HGM phase_b_vrr=1 config");
        /* Backup failure (directory at .pre_mig.bak) -> Fail-Closed abort! */
        SU_CHK(mkdir(hgm_bak, 0755) == 0, "R4P10-r2: place dir at .pre_mig.bak to force backup failure");
        seeded = 0U; upgraded = 0U;
        SU_CHK(seed_or_migrate_ltpo_modes_conf(hgm_root, &seeded, &upgraded) < 0 && upgraded == 0U,
               "R4P10-r2: backup failure aborts ltpo_modes.conf overwrite Fail-Closed");
        SU_CHK(slurp_bounded(hgm_dst, rbuf, sizeof(rbuf)) > 0 && strstr(rbuf, "phase_b_vrr=1\n") != NULL,
               "R4P10-r2: original ltpo_modes.conf untouched on backup failure");
        SU_CHK(rmdir(hgm_bak) == 0, "R4P10-r2: remove blocking backup dir");
        seeded = 0U; upgraded = 0U;
        SU_CHK(seed_or_migrate_ltpo_modes_conf(hgm_root, &seeded, &upgraded) == 0 && upgraded == 1U,
               "R4P10-r2: HGM ltpo_modes.conf migrates phase_b_vrr=1 -> 0");
        SU_CHK(slurp_bounded(hgm_dst, rbuf, sizeof(rbuf)) > 0 &&
               strstr(rbuf, "\nphase_b_vrr=0\n") != NULL &&
               strstr(rbuf, "\nphase_b_vrr=1\n") == NULL &&
               strstr(rbuf, "user_keep=abc123\n") != NULL,
               "R4P10-r2: HGM phase_b_vrr=0 migrated in-place while preserving user_keep");
    }

    /* 2. R4P9 P1-05: Strict 6-key factory w49d_hw_aod_v1 check preserves user edits */
    {
        const char *exact_factory =
            "# comment\n"
            "version=w49d_hw_aod_v1\n"
            "enable=1\n"
            "force_off=0\n"
            "max_hw_bl=327\n"
            "max_dwell_ms=180000\n"
            "doze_mode=lbm\n";
        const char *custom_bl =
            "version=w49d_hw_aod_v1\n"
            "enable=1\n"
            "force_off=0\n"
            "max_hw_bl=500\n"
            "max_dwell_ms=180000\n"
            "doze_mode=lbm\n";
        const char *custom_dwell =
            "version=w49d_hw_aod_v1\n"
            "enable=1\n"
            "force_off=0\n"
            "max_hw_bl=327\n"
            "max_dwell_ms=600000\n"
            "doze_mode=lbm\n";
        const char *custom_extra =
            "version=w49d_hw_aod_v1\n"
            "enable=1\n"
            "force_off=0\n"
            "max_hw_bl=327\n"
            "max_dwell_ms=180000\n"
            "doze_mode=lbm\n"
            "user_schedule=always\n";
        SU_CHK(aod_conf_should_upgrade_factory(exact_factory),
               "R4P9 P1-05: exact 6-key factory w49d_hw_aod_v1 eligible for upgrade");
        SU_CHK(!aod_conf_should_upgrade_factory(custom_bl),
               "R4P9 P1-05: user-modified max_hw_bl=500 preserved (never overwritten)");
        SU_CHK(!aod_conf_should_upgrade_factory(custom_dwell),
               "R4P9 P1-05: user-modified max_dwell_ms=600000 preserved");
        SU_CHK(!aod_conf_should_upgrade_factory(custom_extra),
               "R4P9 P1-05: extra user key user_schedule=always preserved");
        SU_CHK(!aod_conf_should_upgrade_factory("wave43_aod_default_off=1\nuser_custom_opt=1\n"),
               "R4P10-r2 P1-05: wave43_aod_default_off with custom user key preserved");
        SU_CHK(!aod_conf_should_upgrade_factory("wave43_aod_default_off=1\nenable=1\n"),
               "R4P10-r2 P1-05: wave43_aod_default_off with user enable=1 preserved");
        SU_CHK(aod_conf_should_upgrade_factory("wave43_aod_default_off=1\nenable=0\n"),
               "R4P10-r2 P1-05: exact legacy wave43_aod_default_off=1 + enable=0 still eligible");
        /* R4P10-r3 P1-2: verify real k_seeds[0] (aod.conf) uses seed_entry_should_upgrade_existing
         * with ZERO broad stale_substr bypass! */
        SU_CHK(strcmp(k_seeds[0].dst_rel, "/data/vendor/dijun/aod.conf") == 0,
               "R4P10-r3 P1-2: k_seeds[0] is /data/vendor/dijun/aod.conf");
        SU_CHK(!seed_entry_should_upgrade_existing(&k_seeds[0], 45U, "wave43_aod_default_off=1\nuser_custom_opt=1\n"),
               "R4P10-r3 P1-2: k_seeds[0] preserves wave43_aod_default_off + user_custom_opt (no stale_substr!)");
        SU_CHK(!seed_entry_should_upgrade_existing(&k_seeds[0], 35U, "wave43_aod_default_off=1\nenable=1\n"),
               "R4P10-r3 P1-2: k_seeds[0] preserves wave43_aod_default_off + user enable=1");
        SU_CHK(!seed_entry_should_upgrade_existing(&k_seeds[0], 38U, "wave43_aod_default_off=1\nforce_off=1\n"),
               "R4P10-r3 P1-2: k_seeds[0] preserves wave43_aod_default_off + user force_off=1");
        SU_CHK(!seed_entry_should_upgrade_existing(&k_seeds[0], 24U, "unknown_origin_key=42\n"),
               "R4P10-r3 P1-2: k_seeds[0] preserves unknown-origin aod.conf");
        SU_CHK(seed_entry_should_upgrade_existing(&k_seeds[0], 35U, "wave43_aod_default_off=1\nenable=0\n"),
               "R4P10-r3 P1-2: k_seeds[0] upgrades exact untouched legacy wave43 template");
        SU_CHK(seed_entry_should_upgrade_existing(&k_seeds[0], strlen(exact_factory), exact_factory),
               "R4P10-r3 P1-2: k_seeds[0] upgrades exact untouched 6-key w49d_hw_aod_v1 template");

        /* R4P10-r4 P1-2: Exact 4 Codex R3 counterexamples via full seed_k_seeds_pass():
         *   (1) <4000B custom privacy_ad_rules.conf
         *   (2) custom haptics_profile.conf missing vbst_ceiling_pct
         *   (3) custom fp_mode.conf missing sensor_center_x_px
         *   (4) >8191B aod.conf with wave43 prefix + long comments + trailing force_off=1 */
        char p12_root[PATH_MAX], src_f[PATH_MAX], dst_f[PATH_MAX], rbuf[16384];
        snprintf(p12_root, sizeof(p12_root), "%s/r4_p12_preserve", base_dir);
        const char *tpl_priv = "# factory privacy_ad_rules\nblock_all=1\n";
        const char *tpl_hap  = "vbst_ceiling_pct=90\nstrength=100\n";
        const char *tpl_fp   = "sensor_center_x_px=720\nblind_unlock=1\n";
        const char *tpl_aod  = "version=r4p9_hw_aod_ondemand_v2\nenable=0\nforce_off=0\nmax_hw_bl=327\nmax_dwell_ms=180000\ndoze_mode=lbm\n";
        snprintf(src_f, sizeof(src_f), "%s/vendor/etc/dijun/privacy_ad_rules.conf", p12_root);
        SU_CHK(su_write_file(src_f, tpl_priv) == 0, "R4 P1-2: write vendor privacy_ad_rules template");
        snprintf(src_f, sizeof(src_f), "%s/vendor/etc/dijun/haptics_profile.conf.default", p12_root);
        SU_CHK(su_write_file(src_f, tpl_hap) == 0, "R4 P1-2: write vendor haptics_profile template");
        snprintf(src_f, sizeof(src_f), "%s/vendor/etc/dijun/fp_mode.conf.default", p12_root);
        SU_CHK(su_write_file(src_f, tpl_fp) == 0, "R4 P1-2: write vendor fp_mode template");
        snprintf(src_f, sizeof(src_f), "%s/vendor/etc/dijun/aod_default.conf", p12_root);
        SU_CHK(su_write_file(src_f, tpl_aod) == 0, "R4 P1-2: write vendor aod_default template");

        const char *user_priv = "# user minimal privacy rules (<4000 B)\nallow_domain=example.org\n";
        const char *user_hap  = "# user custom haptics without vbst_ceiling_pct\nstrength=55\n";
        const char *user_fp   = "# user custom fp_mode without sensor_center_x_px\nblind_unlock=0\n";
        char big_aod[9000];
        size_t boff = (size_t)snprintf(big_aod, sizeof(big_aod), "wave43_aod_default_off=1\n");
        while (boff + 64U < 8400U) {
            boff += (size_t)snprintf(big_aod + boff, sizeof(big_aod) - boff,
                                     "# user padding comment line beyond 8191B boundary 0123456789\n");
        }
        boff += (size_t)snprintf(big_aod + boff, sizeof(big_aod) - boff, "force_off=1\n");
        SU_CHK(boff > 8191U, "R4 P1-2: big_aod length > 8191B so force_off=1 sits past 8191B");

        snprintf(dst_f, sizeof(dst_f), "%s/data/vendor/dijun/privacy_ad_rules.conf", p12_root);
        SU_CHK(su_write_file(dst_f, user_priv) == 0, "R4 P1-2: write user <4000B privacy_ad_rules.conf");
        snprintf(dst_f, sizeof(dst_f), "%s/data/vendor/dijun/haptics_profile.conf", p12_root);
        SU_CHK(su_write_file(dst_f, user_hap) == 0, "R4 P1-2: write user haptics_profile.conf");
        snprintf(dst_f, sizeof(dst_f), "%s/data/vendor/dijun/fp_mode.conf", p12_root);
        SU_CHK(su_write_file(dst_f, user_fp) == 0, "R4 P1-2: write user fp_mode.conf");
        snprintf(dst_f, sizeof(dst_f), "%s/data/vendor/dijun/aod.conf", p12_root);
        SU_CHK(su_write_file(dst_f, big_aod) == 0, "R4 P1-2: write >8191B user aod.conf");

        bool trunc_flag = false;
        char small_cap[8192];
        SU_CHK(slurp_bounded_ex(dst_f, small_cap, sizeof(small_cap), &trunc_flag) == -EFBIG && trunc_flag,
               "R4 P1-2: slurp_bounded_ex detects >8191B truncation and returns -EFBIG");

        unsigned p12_seeded = 0U, p12_upgraded = 0U;
        seed_k_seeds_pass(p12_root, false, &p12_seeded, &p12_upgraded);
        SU_CHK(p12_seeded == 0U && p12_upgraded == 0U,
               "R4 P1-2: seed_k_seeds_pass performs ZERO overwrites on all 4 user configs");

        snprintf(dst_f, sizeof(dst_f), "%s/data/vendor/dijun/privacy_ad_rules.conf", p12_root);
        SU_CHK(slurp_bounded(dst_f, rbuf, sizeof(rbuf)) == (ssize_t)strlen(user_priv) &&
               strcmp(rbuf, user_priv) == 0,
               "R4 P1-2: <4000B custom privacy_ad_rules.conf preserved byte-for-byte");
        snprintf(dst_f, sizeof(dst_f), "%s/data/vendor/dijun/haptics_profile.conf", p12_root);
        SU_CHK(slurp_bounded(dst_f, rbuf, sizeof(rbuf)) == (ssize_t)strlen(user_hap) &&
               strcmp(rbuf, user_hap) == 0,
               "R4 P1-2: haptics_profile.conf missing vbst_ceiling_pct preserved byte-for-byte");
        snprintf(dst_f, sizeof(dst_f), "%s/data/vendor/dijun/fp_mode.conf", p12_root);
        SU_CHK(slurp_bounded(dst_f, rbuf, sizeof(rbuf)) == (ssize_t)strlen(user_fp) &&
               strcmp(rbuf, user_fp) == 0,
               "R4 P1-2: fp_mode.conf missing sensor_center_x_px preserved byte-for-byte");
        snprintf(dst_f, sizeof(dst_f), "%s/data/vendor/dijun/aod.conf", p12_root);
        SU_CHK(slurp_bounded(dst_f, rbuf, sizeof(rbuf)) == (ssize_t)boff &&
               strcmp(rbuf, big_aod) == 0,
               "R4 P1-2: >8191B wave43+comments+force_off=1 aod.conf preserved byte-for-byte");
    }

    /* 3. R4P10 P0-03/04: dijun_data_seed charging policy default has pps_full_unlock=0 + normal_bypass_enable */
    {
        char root[PATH_MAX], pol_p[PATH_MAX], buf[1024];
        unsigned seeded = 0U, upgraded = 0U;
        snprintf(root, sizeof(root), "%s/chg_seed_root", base_dir);
        snprintf(pol_p, sizeof(pol_p), "%s/data/vendor/dijun/charging_policy.conf", root);
        seed_charging_policy_if_needed(root, false, &seeded, &upgraded);
        SU_CHK(slurp_bounded(pol_p, buf, sizeof(buf)) > 0 &&
               strstr(buf, "pps_full_unlock=0\n") != NULL &&
               strstr(buf, "normal_bypass_enable=0\n") != NULL,
               "R4P10 P0-03/P1-03: daily seed defaults pps_full_unlock=0 & normal_bypass_enable=0");
        /* Legacy factory seed with pps_full_unlock=1 migrates cleanly to pps_full_unlock=0 */
        SU_CHK(su_write_file(pol_p,
               "charge_limit_pct=100\nbypass_80_enabled=0\npps_full_unlock=1\nsmart_fv=0\n"
               "power_cap_w=90\nnight_temp_guard=1\nreverse_10w_enabled=0\npolicy_source=seed\n") == 0,
               "write legacy seed charging_policy.conf");
        seed_charging_policy_if_needed(root, false, &seeded, &upgraded);
        SU_CHK(slurp_bounded(pol_p, buf, sizeof(buf)) > 0 &&
               strstr(buf, "pps_full_unlock=0\n") != NULL,
               "R4P10 P0-03: legacy factory seed pps_full_unlock=1 safely migrated to 0");
    }

    /* 4. R4P9 P1-06 + P2-04: dijun_onemirror_aod_seed /data-preserving AOD retention,
     *    fork/pipe per-step timeout SIGKILL reap, independent WAL readback, priv-drop -EPERM */
    {
        struct dij_sql_vtable vt;
        memset(&vt, 0, sizeof(vt));
        SU_CHK(dij_sql_vtable_open(&vt) == 0, "load sqlite3 vtable for onemirror tests");
        if (vt.open_v2 != NULL) {
            /* 4a: Populated /data upgrade with user-enabled AOD -> MUST preserve (never zero!) */
            char dr[512], db[640], stp[640], val[256], sbuf[2048];
            snprintf(dr, sizeof(dr), "%s/om_preserve/data", base_dir);
            snprintf(db, sizeof(db), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr);
            snprintf(stp, sizeof(stp), "%s/vendor/dijun/onemirror_aod_seed.status", dr);
            SU_CHK(su_sql_exec(&vt, db,
                "PRAGMA journal_mode=WAL;"
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES "
                "('aod_switch', '1'),"
                "('settings.sceneboard.aod_state', '{\"displayMode\":2,\"switch\":1}'),"
                "('user_setting_1', 'a'),"
                "('user_setting_2', 'b'),"
                "('user_setting_3', 'c');") == 0,
                "P1-06: create populated upgrade WAL DB with user AOD enabled");
            struct dij_aod_opts opts;
            struct dij_aod_stats st;
            memset(&opts, 0, sizeof(opts));
            memset(&st, 0, sizeof(st));
            snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
            opts.watch_sec = 0;
            opts.poll_ms = 50;
            SU_CHK(dij_aod_run(&opts, &st, NULL) == 0 &&
                   st.tables_preserved_user_on == 1 && st.rows_updated == 0,
                   "P1-06: /data-preserving upgrade preserves user AOD enabled (0 overwrites)");
            SU_CHK(su_sql_query(&vt, db,
                       "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       val, sizeof(val)) == 0 && strcmp(val, "1") == 0,
                   "P1-06: aod_switch remains '1' in SQLite DB");
            SU_CHK(slurp_bounded(stp, sbuf, sizeof(sbuf)) > 0 &&
                   strstr(sbuf, "status=preserved_user_on\n") != NULL &&
                   strstr(sbuf, "tables_preserved_user_on=1\n") != NULL,
                   "P1-06: status reports preserved_user_on");

            /* 4a2 (R4P10-r2 P1-06): Sparse unknown-origin enabled table (aod_switch='1', other_row_cnt==0,
             * no sentinel, no prior status, no aod.conf) MUST be preserved! */
            char dr_sp[512], db_sp[640];
            snprintf(dr_sp, sizeof(dr_sp), "%s/om_sparse_unknown/data", base_dir);
            snprintf(db_sp, sizeof(db_sp), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr_sp);
            SU_CHK(su_sql_exec(&vt, db_sp,
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('aod_switch', '1');") == 0,
                "R4P10-r2 P1-06: create sparse unknown-origin table with aod_switch='1'");
            memset(&opts, 0, sizeof(opts));
            memset(&st, 0, sizeof(st));
            snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr_sp);
            opts.watch_sec = 0;
            opts.poll_ms = 50;
            SU_CHK(dij_aod_run(&opts, &st, NULL) == 0 &&
                   st.tables_preserved_user_on == 1 && st.rows_updated == 0,
                   "R4P10-r2 P1-06: sparse unknown-origin aod_switch='1' preserved (0 overwrites)");
            SU_CHK(su_sql_query(&vt, db_sp,
                       "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       val, sizeof(val)) == 0 && strcmp(val, "1") == 0,
                   "R4P10-r2 P1-06: sparse unknown-origin aod_switch remains '1'");

            /* 4a3 (R4P10-r3 P1-3): Even 1 unrelated user row (other_row_cnt==1) with aod_switch='true'
             * and missing sentinel MUST be strictly preserved (never wiped)! */
            char dr_r3[512], db_r3[640], aodc_r3[640], bak_r3[640];
            snprintf(dr_r3, sizeof(dr_r3), "%s/om_r3_one_row/data", base_dir);
            snprintf(db_r3, sizeof(db_r3), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr_r3);
            SU_CHK(su_sql_exec(&vt, db_r3,
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES "
                "('aod_switch', 'true'), ('unrelated_user_key', 'custom');") == 0,
                "R4P10-r3 P1-3: create DB with other_row_cnt==1 + aod_switch='true'");
            memset(&opts, 0, sizeof(opts));
            memset(&st, 0, sizeof(st));
            snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr_r3);
            opts.watch_sec = 0; opts.poll_ms = 50;
            SU_CHK(dij_aod_run(&opts, &st, NULL) == 0 &&
                   st.tables_preserved_user_on == 1 && st.rows_updated == 0 &&
                   su_sql_query(&vt, db_r3,
                       "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       val, sizeof(val)) == 0 && strcmp(val, "true") == 0,
                   "R4P10-r3 P1-3: other_row_cnt==1 strictly preserved (zero overwrites)");

            /* 4a4 (R4P10-r3 P1-3): other_row_cnt==0 + aod_switch='true' + custom aod.conf (modified max_hw_bl=500)
             * MUST be strictly preserved! */
            snprintf(dr_r3, sizeof(dr_r3), "%s/om_r3_custom_aodconf/data", base_dir);
            snprintf(db_r3, sizeof(db_r3), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr_r3);
            snprintf(aodc_r3, sizeof(aodc_r3), "%s/vendor/dijun/aod.conf", dr_r3);
            SU_CHK(su_write_file(aodc_r3,
                "version=w49d_hw_aod_v1\nenable=1\nforce_off=0\nmax_hw_bl=500\nmax_dwell_ms=180000\ndoze_mode=lbm\n") == 0,
                "R4P10-r3 P1-3: write user-customized aod.conf");
            SU_CHK(su_sql_exec(&vt, db_r3,
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('aod_switch', 'true');") == 0,
                "R4P10-r3 P1-3: create DB with custom aod.conf");
            memset(&opts, 0, sizeof(opts));
            memset(&st, 0, sizeof(st));
            snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr_r3);
            opts.watch_sec = 0; opts.poll_ms = 50;
            SU_CHK(dij_aod_run(&opts, &st, NULL) == 0 &&
                   st.tables_preserved_user_on == 1 && st.rows_updated == 0 &&
                   su_sql_query(&vt, db_r3,
                       "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       val, sizeof(val)) == 0 && strcmp(val, "true") == 0,
                   "R4P10-r3 P1-3: user-customized aod.conf strictly preserves aod_switch='true'");

            /* 4a5 (R4P10-r3 P1-3): Missing sentinel but prior backup TSV exists -> strictly preserved! */
            snprintf(dr_r3, sizeof(dr_r3), "%s/om_r3_prior_bak/data", base_dir);
            snprintf(db_r3, sizeof(db_r3), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr_r3);
            snprintf(bak_r3, sizeof(bak_r3), "%s/vendor/dijun/mod02_aod_backups/prior_run.tsv", dr_r3);
            SU_CHK(su_write_file(bak_r3, "# db\ttable\tkcol\tkey\texisted\torig_value\n") == 0,
                "R4P10-r3 P1-3: place prior backup TSV");
            SU_CHK(su_sql_exec(&vt, db_r3,
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('aod_switch', 'true');") == 0,
                "R4P10-r3 P1-3: create DB with prior backup but missing sentinel");
            memset(&opts, 0, sizeof(opts));
            memset(&st, 0, sizeof(st));
            snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr_r3);
            opts.watch_sec = 0; opts.poll_ms = 50;
            SU_CHK(dij_aod_run(&opts, &st, NULL) == 0 &&
                   st.tables_preserved_user_on == 1 && st.rows_updated == 0 &&
                   su_sql_query(&vt, db_r3,
                       "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       val, sizeof(val)) == 0 && strcmp(val, "true") == 0,
                   "R4P10-r3 P1-3: missing sentinel with prior backup strictly preserves aod_switch='true'");

            /* 4a6 (R4P10-r4 P1-3 Counterexample 1): No sentinel, 0 other rows, aod_switch='true',
             *     user customized AOD time (startHour=9 / endHour=22 / schedule) -> MUST preserve! */
            snprintf(dr_r3, sizeof(dr_r3), "%s/om_r4_custom_sched/data", base_dir);
            snprintf(db_r3, sizeof(db_r3), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr_r3);
            SU_CHK(su_sql_exec(&vt, db_r3,
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES "
                "('aod_switch', 'true'),"
                "('settings.sceneboard.aod_state', '{\"switch\":true,\"displayMode\":0,\"startHour\":9,\"endHour\":22}');") == 0,
                "R4P10-r4 P1-3: create DB with custom startHour=9/endHour=22");
            memset(&opts, 0, sizeof(opts));
            memset(&st, 0, sizeof(st));
            snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr_r3);
            opts.watch_sec = 0; opts.poll_ms = 50;
            SU_CHK(dij_aod_run(&opts, &st, NULL) == 0 &&
                   st.tables_preserved_user_on == 1 && st.rows_updated == 0 &&
                   su_sql_query(&vt, db_r3,
                       "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       val, sizeof(val)) == 0 && strcmp(val, "true") == 0 &&
                   su_sql_query(&vt, db_r3,
                       "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='settings.sceneboard.aod_state';",
                       val, sizeof(val)) == 0 &&
                   strcmp(val, "{\"switch\":true,\"displayMode\":0,\"startHour\":9,\"endHour\":22}") == 0,
                   "R4P10-r4 P1-3: custom startHour/endHour with aod_switch='true' strictly preserved");

            /* 4a7 (R4P10-r4 P1-3 Counterexample 2): Single-line partial aod.conf
             *     'version=r4p9_hw_aod_ondemand_v2' MUST NOT be recognized as complete factory template! */
            SU_CHK(!aod_conf_is_exact_known_factory("version=r4p9_hw_aod_ondemand_v2\n"),
                   "R4P10-r4 P1-3: single-line version=r4p9_hw_aod_ondemand_v2 rejected as non-factory");
            SU_CHK(aod_conf_is_exact_known_factory(
                       "version=r4p9_hw_aod_ondemand_v2\nenable=0\nforce_off=0\n"
                       "max_hw_bl=327\nmax_dwell_ms=180000\ndoze_mode=lbm\n"),
                   "R4P10-r4 P1-3: complete 6-key r4p9_hw_aod_ondemand_v2 accepted as factory");
            snprintf(dr_r3, sizeof(dr_r3), "%s/om_r4_partial_v2/data", base_dir);
            snprintf(db_r3, sizeof(db_r3), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr_r3);
            snprintf(aodc_r3, sizeof(aodc_r3), "%s/vendor/dijun/aod.conf", dr_r3);
            SU_CHK(su_write_file(aodc_r3, "version=r4p9_hw_aod_ondemand_v2\n") == 0,
                   "R4P10-r4 P1-3: write single-line partial aod.conf");
            SU_CHK(su_sql_exec(&vt, db_r3,
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('aod_switch', 'true');") == 0,
                "R4P10-r4 P1-3: create DB alongside partial v2 aod.conf");
            memset(&opts, 0, sizeof(opts));
            memset(&st, 0, sizeof(st));
            snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr_r3);
            opts.watch_sec = 0; opts.poll_ms = 50;
            SU_CHK(dij_aod_run(&opts, &st, NULL) == 0 &&
                   st.tables_preserved_user_on == 1 && st.rows_updated == 0 &&
                   su_sql_query(&vt, db_r3,
                       "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       val, sizeof(val)) == 0 && strcmp(val, "true") == 0,
                   "R4P10-r4 P1-3: single-line partial v2 aod.conf strictly preserves aod_switch='true'");

            /* 4a8 (R4P10-r4 P1-3 Counterexample 3): Valid JSON whitespace variant
             *     {"switch" : 1,"startHour":9} MUST be detected as ON and preserved verbatim! */
            SU_CHK(aod_row_is_enabled_value(0, NULL, 1, "{\"switch\" : 1,\"startHour\":9}") == 1,
                   "R4P10-r4 P1-3: whitespace JSON {\"switch\" : 1,\"startHour\":9} detected as enabled");
            snprintf(dr_r3, sizeof(dr_r3), "%s/om_r4_ws_json/data", base_dir);
            snprintf(db_r3, sizeof(db_r3), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr_r3);
            SU_CHK(su_sql_exec(&vt, db_r3,
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES "
                "('settings.sceneboard.aod_state', '{\"switch\" : 1,\"startHour\":9}');") == 0,
                "R4P10-r4 P1-3: create DB with whitespace JSON aod_state");
            memset(&opts, 0, sizeof(opts));
            memset(&st, 0, sizeof(st));
            snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr_r3);
            opts.watch_sec = 0; opts.poll_ms = 50;
            SU_CHK(dij_aod_run(&opts, &st, NULL) == 0 &&
                   st.tables_preserved_user_on == 1 && st.rows_updated == 0 &&
                   su_sql_query(&vt, db_r3,
                       "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='settings.sceneboard.aod_state';",
                       val, sizeof(val)) == 0 &&
                   strcmp(val, "{\"switch\" : 1,\"startHour\":9}") == 0,
                   "R4P10-r4 P1-3: whitespace JSON {\"switch\" : 1,\"startHour\":9} preserved verbatim");

            /* 4a9 (R4P10-r4 P1-3 Counterexample 4): other_row_cnt SQLite query failure MUST keep
             *     other_row_cnt == -1 / other_query_ok == 0 and force preserve = 1 end-to-end! */
            {
                struct aod_ro_inspect fail_insp;
                aod_ro_inspect_reset(&fail_insp);
                SU_CHK(fail_insp.other_row_cnt[0] == -1 && fail_insp.other_query_ok[0] == 0,
                       "R4P10-r4 P1-3: aod_ro_inspect_reset initializes other_row_cnt=-1, other_query_ok=0");

                /* Also verify nested custom "schedule" object forces preserve=1 */
                struct dij_aod_state *fake_s = (struct dij_aod_state *)calloc(1U, sizeof(*fake_s));
                SU_CHK(fake_s != NULL, "R4P10-r4 P1-3: alloc fake dij_aod_state");
                if (fake_s != NULL) {
                    SU_CHK(aod_should_preserve_existing_user_on(fake_s, 0, -1, 1, "true", 0, NULL) == 1 &&
                           aod_should_preserve_existing_user_on(fake_s, 0, 0, 1, "true", 0, NULL) == 1 &&
                           aod_should_preserve_existing_user_on(fake_s, 1, -1, 1, "true", 0, NULL) == 1,
                           "R4P10-r4 P1-3: failed/unknown other_row_cnt query unconditionally forces preserve=1");
                    SU_CHK(aod_should_preserve_existing_user_on(
                               fake_s, 1, 0, 1, "true", 1,
                               "{\"switch\":true,\"schedule\":{\"start\":8,\"end\":21}}") == 1,
                           "R4P10-r4 P1-3: custom schedule object forces preserve=1");
                    SU_CHK(aod_should_preserve_existing_user_on(
                               fake_s, 1, 0, 1, "true", 1,
                               "{\"switch\":true,\"displayMode\":0,\"startHour\":7,\"startMinute\":0,"
                               "\"endHour\":23,\"endMinute\":0,\"displayScreen\":0,\"aodOperate\":0}") == 0,
                           "R4P10-r4 P1-3: exact fresh Kirin default with other_query_ok=1 & cnt=0 allows zeroing");

                    /* Real SQLite vtable injection: fail SELECT COUNT(*) inside aod_ro_inspect_cb & aod_process_one_db */
                    snprintf(dr_r3, sizeof(dr_r3), "%s/om_r4_cnt_fail/data", base_dir);
                    snprintf(db_r3, sizeof(db_r3), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr_r3);
                    SU_CHK(su_sql_exec(&vt, db_r3,
                        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                        "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('aod_switch', 'true');") == 0,
                        "R4P10-r4 P1-3: create DB for real SQLite COUNT(*) failure test");
                    snprintf(fake_s->opts.data_root, sizeof(fake_s->opts.data_root), "%s", dr_r3);
                    fake_s->bak_dir_fd = -1;
                    fake_s->vt = vt;
                    g_su_real_prepare_v2 = vt.prepare_v2;
                    fake_s->vt.prepare_v2 = su_fail_count_prepare_v2;

                    char db_dir_p[640];
                    snprintf(db_dir_p, sizeof(db_dir_p), "%s/app/el1/0/database/com.ohos.settingsdata/rdb", dr_r3);
                    int dfd = open(db_dir_p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                    SU_CHK(dfd >= 0, "R4P10-r4 P1-3: open rdb dir for COUNT(*) fail E2E");
                    if (dfd >= 0) {
                        SU_CHK(dij_sql_ro_snap_at(&fake_s->vt, dr_r3, 1, dfd, "settingsdata.db", "cnt_fail_chk",
                                                  aod_ro_inspect_cb, &fail_insp, &fake_s->st.symlinks_rejected) == 0 &&
                               fail_insp.table_cnt == 1 &&
                               fail_insp.other_query_ok[0] == 0 &&
                               fail_insp.other_row_cnt[0] == -1,
                               "R4P10-r4 P1-3: aod_ro_inspect_cb records other_query_ok=0 & other_row_cnt=-1 on SQL fail");
                        SU_CHK(aod_process_one_db(fake_s, dfd, "settingsdata.db", db_r3,
                                                  "/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db",
                                                  0, 0) == 0 &&
                               fake_s->st.tables_preserved_user_on == 1 &&
                               fake_s->st.rows_updated == 0 &&
                               su_sql_query(&vt, db_r3,
                                   "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                                   val, sizeof(val)) == 0 && strcmp(val, "true") == 0,
                               "R4P10-r4 P1-3: real SQLite COUNT(*) failure preserves DB untouched (0 writes)");
                        close(dfd);
                    }
                    g_su_real_prepare_v2 = NULL;
                    free(fake_s);
                }

                /* 4a10 (R4P10-r5 Codex R4 Signoff): Real SQLite COUNT(*) failure with disabled
                 * aod_switch='false' + custom aod_state={"switch":0,"startHour":9} (Counterexample A)
                 * AND switchless custom aod_state={"startHour":9,"endHour":22} (Counterexample B) */
                {
                    char qcnt[32], db_dir_p[640];

                    /* Counterexample A */
                    snprintf(dr_r3, sizeof(dr_r3), "%s/om_r5_cnt_fail_ce_a/data", base_dir);
                    snprintf(db_dir_p, sizeof(db_dir_p), "%s/app/el1/0/database/com.ohos.settingsdata/rdb", dr_r3);
                    snprintf(db_r3, sizeof(db_r3), "%s/settingsdata.db", db_dir_p);
                    SU_CHK(su_sql_exec(&vt, db_r3,
                        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                        "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES "
                        "('aod_switch', 'false'),"
                        "('settings.sceneboard.aod_state', '{\"switch\":0,\"startHour\":9}');") == 0,
                        "R4P10-r5 CE-A: create DB with aod_switch='false' + custom switch:0 state");

                    struct dij_aod_state *st_a = (struct dij_aod_state *)calloc(1U, sizeof(*st_a));
                    int dfd_a = open(db_dir_p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                    SU_CHK(st_a != NULL && dfd_a >= 0, "R4P10-r5 CE-A: setup state & rdb dir");
                    if (st_a != NULL && dfd_a >= 0) {
                        snprintf(st_a->opts.data_root, sizeof(st_a->opts.data_root), "%s", dr_r3);
                        st_a->bak_dir_fd = -1;
                        st_a->vt = vt;
                        g_su_real_prepare_v2 = vt.prepare_v2;
                        st_a->vt.prepare_v2 = su_fail_count_prepare_v2;

                        SU_CHK(aod_should_preserve_existing_user_on(
                                   st_a, 0, -1, 1, "false", 1, "{\"switch\":0,\"startHour\":9}") == 1,
                               "R4P10-r5 CE-A: preserve==1 for COUNT(*) fail + off state");
                        SU_CHK(aod_process_one_db(st_a, dfd_a, "settingsdata.db", db_r3,
                                                  "/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db",
                                                  0, 0) == 0 &&
                               st_a->st.tables_preserved_user_on == 1 &&
                               st_a->st.rows_updated == 0 &&
                               st_a->sentinel_cnt == 0,
                               "R4P10-r5 CE-A: aod_process_one_db preserves with rows_updated==0");
                        g_su_real_prepare_v2 = NULL;

                        SU_CHK(su_sql_query(&vt, db_r3,
                                   "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                                   val, sizeof(val)) == 0 && strcmp(val, "false") == 0 &&
                               su_sql_query(&vt, db_r3,
                                   "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='settings.sceneboard.aod_state';",
                                   val, sizeof(val)) == 0 && strcmp(val, "{\"switch\":0,\"startHour\":9}") == 0 &&
                               su_sql_query(&vt, db_r3,
                                   "SELECT COUNT(*) FROM USER_SETTINGSDATA_SECURE_100;",
                                   qcnt, sizeof(qcnt)) == 0 && strcmp(qcnt, "2") == 0,
                               "R4P10-r5 CE-A: original rows preserved byte-for-byte");
                    }
                    if (dfd_a >= 0) close(dfd_a);
                    free(st_a);

                    /* Counterexample B */
                    snprintf(dr_r3, sizeof(dr_r3), "%s/om_r5_cnt_fail_ce_b/data", base_dir);
                    snprintf(db_dir_p, sizeof(db_dir_p), "%s/app/el1/0/database/com.ohos.settingsdata/rdb", dr_r3);
                    snprintf(db_r3, sizeof(db_r3), "%s/settingsdata.db", db_dir_p);
                    SU_CHK(su_sql_exec(&vt, db_r3,
                        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                        "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES "
                        "('settings.sceneboard.aod_state', '{\"startHour\":9,\"endHour\":22}');") == 0,
                        "R4P10-r5 CE-B: create DB without aod_switch + custom startHour:9/endHour:22");

                    struct dij_aod_state *st_b = (struct dij_aod_state *)calloc(1U, sizeof(*st_b));
                    int dfd_b = open(db_dir_p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                    SU_CHK(st_b != NULL && dfd_b >= 0, "R4P10-r5 CE-B: setup state & rdb dir");
                    if (st_b != NULL && dfd_b >= 0) {
                        snprintf(st_b->opts.data_root, sizeof(st_b->opts.data_root), "%s", dr_r3);
                        st_b->bak_dir_fd = -1;
                        st_b->vt = vt;
                        g_su_real_prepare_v2 = vt.prepare_v2;
                        st_b->vt.prepare_v2 = su_fail_count_prepare_v2;

                        SU_CHK(aod_should_preserve_existing_user_on(
                                   st_b, 0, -1, 0, NULL, 1, "{\"startHour\":9,\"endHour\":22}") == 1,
                               "R4P10-r5 CE-B: preserve==1 for COUNT(*) fail + switchless custom schedule");
                        SU_CHK(aod_process_one_db(st_b, dfd_b, "settingsdata.db", db_r3,
                                                  "/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db",
                                                  0, 0) == 0 &&
                               st_b->st.tables_preserved_user_on == 1 &&
                               st_b->st.rows_updated == 0 &&
                               st_b->sentinel_cnt == 0,
                               "R4P10-r5 CE-B: aod_process_one_db preserves with rows_updated==0");
                        g_su_real_prepare_v2 = NULL;

                        SU_CHK(su_sql_query(&vt, db_r3,
                                   "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                                   val, sizeof(val)) != 0 &&
                               su_sql_query(&vt, db_r3,
                                   "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='settings.sceneboard.aod_state';",
                                   val, sizeof(val)) == 0 && strcmp(val, "{\"startHour\":9,\"endHour\":22}") == 0 &&
                               su_sql_query(&vt, db_r3,
                                   "SELECT COUNT(*) FROM USER_SETTINGSDATA_SECURE_100;",
                                   qcnt, sizeof(qcnt)) == 0 && strcmp(qcnt, "1") == 0,
                               "R4P10-r5 CE-B: no aod_switch inserted & aod_state stays exact 9..22 (not 7..23)");
                    }
                    if (dfd_b >= 0) close(dfd_b);
                    free(st_b);
                }
            }

            /* 4b: Fresh WAL DB with fork/pipe priv-drop + independent WAL readback */
            snprintf(dr, sizeof(dr), "%s/om_wal_fork/data", base_dir);
            snprintf(db, sizeof(db), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr);
            snprintf(stp, sizeof(stp), "%s/vendor/dijun/onemirror_aod_seed.status", dr);
            SU_CHK(su_sql_exec(&vt, db,
                "PRAGMA journal_mode=WAL;"
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('aod_switch', 'true');") == 0,
                "P2-04: create fresh WAL DB for fork+readback test");
            memset(&opts, 0, sizeof(opts));
            memset(&st, 0, sizeof(st));
            snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
            opts.watch_sec = 0;
            opts.poll_ms = 50;
            opts.force_priv_drop_fork = 1;
            opts.priv_step_timeout_ms = 2000;
            SU_CHK(dij_aod_run(&opts, &st, NULL) == 0 &&
                   st.rows_updated == 2 && st.priv_drop_runs >= 2 &&
                   st.wal_readback_ok >= 1 && st.wal_readback_fail == 0,
                   "P2-04: fork() priv-drop path seeds WAL DB and passes independent RO WAL readback");
            SU_CHK(su_sql_query(&vt, db,
                       "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       val, sizeof(val)) == 0 && strcmp(val, "0") == 0,
                   "P2-04: WAL DB persisted aod_switch='0'");

            /* 4c: Real fork()/pipe per-step timeout -> SIGKILL reap, zero zombies, timeout counted! */
            snprintf(dr, sizeof(dr), "%s/om_timeout/data", base_dir);
            snprintf(db, sizeof(db), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr);
            SU_CHK(su_sql_exec(&vt, db,
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('aod_switch', 'true');") == 0,
                "P2-04: create timeout test DB");
            memset(&opts, 0, sizeof(opts));
            memset(&st, 0, sizeof(st));
            snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
            opts.watch_sec = 0;
            opts.poll_ms = 50;
            opts.force_priv_drop_fork = 1;
            opts.priv_step_timeout_ms = 60;
            opts.test_priv_sleep_ms = 350;
            SU_CHK(dij_aod_run(&opts, &st, NULL) == 0 &&
                   st.priv_drop_timeouts >= 1 && st.rows_updated == 0,
                   "P2-04: hung forked child hits bounded timeout, reaped via SIGKILL without fake seed");

            /* 4d: Real priv-drop -EPERM when non-root requests mismatched target UID */
            if (geteuid() != 0U) {
                memset(&opts, 0, sizeof(opts));
                memset(&st, 0, sizeof(st));
                snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
                opts.watch_sec = 0;
                opts.poll_ms = 50;
                opts.force_priv_drop_fork = 1;
                opts.priv_step_timeout_ms = 1000;
                opts.test_priv_uid = (geteuid() == 12345U) ? 12346U : 12345U;
                opts.test_priv_gid = (getegid() == 12345U) ? 12346U : 12345U;
                SU_CHK(dij_aod_run(&opts, &st, NULL) == 0 &&
                       st.priv_drop_runs >= 1 && st.rows_updated == 0 && st.tables_seeded == 0,
                       "P2-04: priv-drop failure (-EPERM) cleanly aborts child without fake sentinel");
            }
            dij_sql_vtable_close(&vt);
        }
    }

    *out_pass += p;
    *out_fail += f;
    return f == 0 ? 0 : -1;
}

/* ============================================================================
 * PART 3: Main S2 Suite (perf_daemon + thermd + pd_jeita_guard + vip_bridge)
 * ============================================================================ */
#else

#define DIJUN_PERF_DAEMON_TEST 1
#include "../src/perf/dijun_xring_perf_daemon.c"
#include "../src/thermal/dijun_thermd_core.h"
#include "../../typec-charging/include/dijun_w39_guard.h"
#include "../kmod/dijun_hmos_vip_bridge.h"

extern int s2_run_ktuner_night_aod_tests(const char *base_dir, int *out_pass, int *out_fail);
extern int s2_run_seed_and_onemirror_tests(const char *base_dir, const char *bsp_root,
                                           int *out_pass, int *out_fail);

static atomic_int g_s2_pass = 0;
static atomic_int g_s2_fail = 0;

#define S2_CHK(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add(&g_s2_pass, 1); \
    } else { \
        atomic_fetch_add(&g_s2_fail, 1); \
        fprintf(stderr, "[S2-FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int s2_count_open_fds(void)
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

static void s2_mkdir_p(const char *path)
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

static void s2_rm_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        (void)chmod(path, 0755);
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char sub[PATH_MAX];
                snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
                s2_rm_tree(sub);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)chmod(path, 0644);
        (void)unlink(path);
    }
}

static void s2_write(const char *root, const char *rel, const char *val)
{
    char full[PATH_MAX], dir[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    snprintf(dir, sizeof(dir), "%s", full);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        s2_mkdir_p(dir);
    }
    (void)chmod(full, 0644);
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t n = strlen(val);
        if (n > 0U) (void)!write(fd, val, n);
        close(fd);
    }
}

static int s2_read_str(const char *root, const char *rel, char *out, size_t cap)
{
    char full[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    ssize_t n = read_text_file(full, out, cap);
    return (n > 0) ? 0 : -1;
}

static uint64_t s2_read_u64(const char *root, const char *rel)
{
    char full[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    int64_t v = 0;
    return read_i64_file(full, &v) ? (uint64_t)v : 0ULL;
}

static const char k_test_boot_id[] = "12345678-9abc-4def-8123-456789abcdef";

/* Format a real W4 Contract A game_bridge.state v1 document matching dijun_r4p10_contracts.h */
static void s2_emit_contract_a_game_bridge(const char *root,
                                           const char *boot_id,
                                           uint64_t mono_ms,
                                           uint32_t ttl_ms,
                                           uint32_t active,
                                           const char *event_type,
                                           int32_t pid,
                                           uint32_t uid,
                                           int32_t render_tid,
                                           uint32_t min_fps,
                                           uint32_t max_fps,
                                           uint32_t perf_mode,
                                           uint32_t game_bypass_enable,
                                           uint32_t game_bypass_soc_min)
{
    char body[1024];
    snprintf(body, sizeof(body),
             "schema_version=1\n"
             "boot_id=%s\n"
             "mono_ms=%llu\n"
             "ttl_ms=%u\n"
             "active=%u\n"
             "event_type=%s\n"
             "pid=%d\n"
             "uid=%u\n"
             "render_tid=%d\n"
             "min_fps=%u\n"
             "max_fps=%u\n"
             "perf_mode=%u\n"
             "game_bypass_enable=%u\n"
             "game_bypass_soc_min=%u\n",
             boot_id,
             (unsigned long long)mono_ms,
             ttl_ms,
             active,
             event_type,
             (int)pid,
             uid,
             (int)render_tid,
             min_fps,
             max_fps,
             perf_mode,
             game_bypass_enable,
             game_bypass_soc_min);
    s2_write(root, "/data/vendor/dijun/game_bridge.state", body);
}

static void s2_setup_full_xring_sysroot(const char *root)
{
    const int pols[4] = {0, 2, 4, 8};
    const char *mins[4] = {"334230\n", "417790\n", "691200\n", "1891200\n"};
    const char *maxs[4] = {"1795200\n", "1891200\n", "3398400\n", "3897600\n"};
    const char *opps[4] = {
        "334230 614400 835200 1036800 1228800 1411200 1795200\n",
        "417790 672000 1017600 1200000 1536000 1718400 1891200\n",
        "691200 1344000 1536000 1728000 2083200 2380800 2678400 3398400\n",
        "1891200 2044800 2198400 2592000 2976000 3148800 3897600\n",
    };
    for (int i = 0; i < 4; i++) {
        char rel[128];
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_min_freq", pols[i]);
        s2_write(root, rel, mins[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_max_freq", pols[i]);
        s2_write(root, rel, maxs[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_min_freq", pols[i]);
        s2_write(root, rel, mins[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_max_freq", pols[i]);
        s2_write(root, rel, maxs[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_available_frequencies", pols[i]);
        s2_write(root, rel, opps[i]);
    }
    s2_write(root, "/sys/class/devfreq/gpufreq/available_frequencies",
             "52225000 278530000 441600000 556800000 672000000 806400000 1036800000 1392000000\n");
    s2_write(root, "/sys/class/devfreq/gpufreq/min_freq", "52225000\n");
    s2_write(root, "/sys/class/devfreq/gpufreq/max_freq", "1392000000\n");
    s2_write(root, "/sys/class/devfreq/npu_freq/available_frequencies",
             "177000000 355000000 538000000 855000000 1200000000\n");
    s2_write(root, "/sys/class/devfreq/npu_freq/min_freq", "177000000\n");
    s2_write(root, "/sys/class/devfreq/npu_freq/max_freq", "1200000000\n");
    s2_write(root, "/sys/class/devfreq/ddr_devfreq/available_frequencies",
             "836000000 1600000000 2133000000 3200000000 4266000000 9600000000\n");
    s2_write(root, "/sys/class/devfreq/ddr_devfreq/available_governors", "powersave performance\n");
    s2_write(root, "/sys/class/devfreq/ddr_devfreq/governor", "powersave\n");
    s2_write(root, "/sys/class/devfreq/ddr_devfreq/min_freq", "836000000\n");
    s2_write(root, "/sys/class/devfreq/ddr_devfreq/max_freq", "9600000000\n");

    s2_write(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "180\n");
    s2_write(root, "/sys/class/backlight/panel0-backlight/brightness", "180\n");
    s2_write(root, "/sys/class/backlight/panel0-backlight/bl_power", "0\n");
    s2_write(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    s2_write(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    s2_write(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "0\n");

    s2_write(root, "/sys/class/thermal/thermal_zone0/type", "battery\n");
    s2_write(root, "/sys/class/thermal/thermal_zone0/temp", "29000\n");
    s2_write(root, "/sys/class/thermal/thermal_zone1/type", "quiet_therm\n");
    s2_write(root, "/sys/class/thermal/thermal_zone1/temp", "31000\n");
    s2_write(root, "/sys/class/thermal/thermal_zone2/type", "soc-thermal\n");
    s2_write(root, "/sys/class/thermal/thermal_zone2/temp", "50000\n");
    s2_write(root, "/sys/class/thermal/thermal_zone3/type", "gpu-ss-max\n");
    s2_write(root, "/sys/class/thermal/thermal_zone3/temp", "45000\n");
    s2_write(root, "/sys/class/thermal/thermal_zone4/type", "npu-ss-max\n");
    s2_write(root, "/sys/class/thermal/thermal_zone4/temp", "40000\n");
    s2_write(root, "/sys/class/thermal/thermal_zone5/type", "cpu_therm\n");
    s2_write(root, "/sys/class/thermal/thermal_zone5/temp", "30000\n");
    s2_write(root, "/sys/class/thermal/thermal_zone6/type", "conn_therm\n");
    s2_write(root, "/sys/class/thermal/thermal_zone6/temp", "29000\n");

    s2_write(root, "/proc/sys/kernel/random/boot_id", "12345678-9abc-4def-8123-456789abcdef\n");
    s2_write(root, "/data/vendor/dijun/perf_mode.conf", "balance\n");
    s2_write(root, "/data/vendor/dijun/aod.conf", "enable=1\nforce_off=0\n");

    /* Charging sysfs for pd_jeita_guard cross-track tests (real XRING O1 MCA paths) */
    s2_write(root, "/sys/class/power_supply/usb/online", "1\n");
    s2_write(root, "/sys/class/power_supply/usb/voltage_max", "20000000\n");
    s2_write(root, "/sys/class/power_supply/usb/current_max", "3250000\n");
    s2_write(root, "/sys/class/power_supply/usb/real_type", "USB_PD_PPS\n");
    s2_write(root, "/sys/class/power_supply/wireless/online", "0\n");
    s2_write(root, "/sys/class/power_supply/battery/capacity", "65\n");
    s2_write(root, "/sys/class/power_supply/battery/temp", "300\n");
    s2_write(root, "/sys/class/power_supply/battery/voltage_now", "4100000\n");
    s2_write(root, "/sys/class/power_supply/battery/status", "Charging\n");
    s2_write(root, "/sys/class/xm_power/fuelgauge/strategy_fg/authentic", "1\n");
    s2_write(root, "/sys/class/xm_power/charger/charge_interface/iin_limit", "0\n");
    s2_write(root, "/sys/class/xm_power/charger/charge_interface/ichg_limit", "0\n");
    s2_write(root, "/sys/class/xm_power/charger/charge_interface/charge_enable", "1\n");
    s2_write(root, "/sys/class/xm_power/charger/charge_interface/input_suspend", "0\n");
    s2_write(root, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "2600000\n");
    s2_write(root, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit", "0\n");
    s2_write(root, "/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit", "0\n");
    s2_write(root, "/sys/class/xm_power/typec/apdo_max", "65\n");
    s2_write(root, "/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n");
    s2_write(root, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n");
    s2_write(root, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "1234\n");
    s2_write(root, "/sys/class/xm_power/typec/strategy_pd_auth/current_state", "PE_SNK_READY\n");
    s2_write(root, "/sys/class/xm_power/typec/strategy_pd_auth/current_pr", "sink\n");
    s2_write(root, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "0\n");
    s2_write(root, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm", "0\n");
    s2_write(root, "/sys/class/xm_power/hw_monitor/connector/reset_vsafe0V", "0\n");
    s2_write(root, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "290\n");
    s2_write(root, "/sys/class/xm_power/hw_monitor/connector/connector_temp_2", "290\n");
    s2_write(root, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", "0\n");
    s2_write(root, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "0\n");
    s2_write(root, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep", "0\n");
}

/* ---------- Test 1: P0-NIGHT-AOD-DOZE (src/perf) ---------- */
static void test_s2_night_aod_doze(const char *base)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/night_aod", base);
    s2_setup_full_xring_sysroot(root);

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1U, sizeof(*ctx));
    S2_CHK(ctx != NULL && dijun_perf_daemon_init(ctx, root) == 0, "P0-NIGHT: init");
    if (!ctx) return;

    /* 1a: Exact 3AM reproduction: bri=180 && mi_doze=0 && aod.conf enable=1 */
    perf_state_t s0 = dijun_perf_daemon_step(ctx, 1000ULL, false);
    S2_CHK(s0 == PERF_STATE_IDLE && !ctx->aod_doze_active,
           "P0-NIGHT-AOD-DOZE: bri=180 + mi_doze=0 + aod.conf=1 -> aod_doze_active==0");
    perf_state_t s1 = dijun_perf_daemon_step(ctx, 1050ULL, true);
    S2_CHK(s1 == PERF_STATE_INTERACTION && !ctx->aod_doze_active,
           "P0-NIGHT-AOD-DOZE: touch boosts to INTERACTION cleanly");
    S2_CHK(s2_read_u64(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 3897600ULL &&
           s2_read_u64(root, "/sys/class/devfreq/gpufreq/max_freq") == 1392000000ULL,
           "P0-NIGHT-AOD-DOZE: X925=3.90GHz & GPU=1392MHz fully active");

    /* 1b: Even if smart_aod.state has stale matching bri_hw=180, authoritative mi_doze=0 blocks AOD_DOZE */
    s2_write(root, "/data/vendor/dijun/smart_aod.state",
             "state=ACTIVE_1HZ\naod_mode=ON\nforce_aod_off=0\ndoze_bl=2\nbri_hw=180\n");
    perf_state_t s2 = dijun_perf_daemon_step(ctx, 2500ULL, false);
    S2_CHK(s2 == PERF_STATE_IDLE && !ctx->aod_doze_active,
           "P0-NIGHT-AOD-DOZE: authoritative mi_doze=0 blocks AOD_DOZE even with matching smart_aod.state");

    /* 1c: Unreadable doze_brightness + static aod.conf enable=1 + bri=180 (no active smart_aod.state) -> aod_doze=0 */
    char doze_p[PATH_MAX], saod_p[PATH_MAX];
    snprintf(doze_p, sizeof(doze_p), "%s/sys/class/mi_display/disp-DSI-0/doze_brightness", root);
    snprintf(saod_p, sizeof(saod_p), "%s/data/vendor/dijun/smart_aod.state", root);
    (void)unlink(doze_p);
    (void)unlink(saod_p);
    perf_state_t s3 = dijun_perf_daemon_step(ctx, 4000ULL, false);
    S2_CHK(s3 == PERF_STATE_IDLE && !ctx->aod_doze_active,
           "P0-NIGHT-AOD-DOZE: unreadable doze_brightness + aod.conf=1 + bri=180 -> aod_doze_active==0");
    perf_state_t s4 = dijun_perf_daemon_step(ctx, 4050ULL, true);
    S2_CHK(s4 == PERF_STATE_INTERACTION && !ctx->aod_doze_active,
           "P0-NIGHT-AOD-DOZE: unreadable doze_brightness still allows full INTERACTION boost");

    dijun_perf_daemon_destroy(ctx);
    free(ctx);
}

/* ---------- Test 2: PPS Path A retirement & Path B Transactional FSM (P0-03/04) ---------- */
static void test_s2_pps_txn_and_safety_tristate(const char *base)
{
    char root[PATH_MAX], buf[128], path[PATH_MAX], resp[256];
    snprintf(root, sizeof(root), "%s/pps_safety", base);
    s2_setup_full_xring_sysroot(root);
    s2_write(root, "/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4", "1\n");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", root);
    cfg.policy = W39_CHG_POLICY_NORMAL;
    cfg.requested_max_ma = 0; /* Unlimited user cap so PPS 12.2A OCP cap is directly observable */
    cfg.pps_full_unlock = 0;

    w39_guard_ctx_t ctx;
    w39_guard_snapshot_t sn;
    S2_CHK(w39_guard_init(&ctx, &cfg) == W39_OK, "P0-03/04: guard init");

    /* 2a: Default conservative OFF forces retired Path A kmod param to 0 */
    S2_CHK(w39_guard_step(&ctx, 10000LL, 10000ULL, &sn) == W39_OK &&
           !sn.pps_div4_unlock_active && sn.pps_path_a_disabled,
           "P0-03: Path A disabled by default");
    S2_CHK(s2_read_str(root, "/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4",
                       buf, sizeof(buf)) == 0 && strcmp(buf, "0") == 0,
           "P0-03: retired kmod enable_pps_div4 forced to 0");

    /* 2b: Missing voltage_max MUST reject promotion (NEVER infer current from apdo_max/20V!) */
    S2_CHK(w39_pd_jeita_ipc_handle_line(&ctx, 11000LL, 11000ULL,
                                        "SET pps_full_unlock 1", resp, sizeof(resp)) == W39_OK,
           "enable pps_full_unlock via IPC");
    snprintf(path, sizeof(path), "%s/sys/class/power_supply/usb/voltage_max", root);
    (void)unlink(path);
    S2_CHK(w39_guard_step(&ctx, 12000LL, 12000ULL, &sn) == W39_OK &&
           !sn.pps_div4_unlock_active && sn.pps_txn_state == W39_PPS_TXN_IDLE,
           "P0-04: missing voltage_max rejects PPS promotion (no 20V inference!)");
    s2_write(root, "/sys/class/power_supply/usb/voltage_max", "20000000\n");

    /* 2c: Unreadable or zero adapter_svid MUST reject promotion */
    s2_write(root, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "0000\n");
    S2_CHK(w39_guard_step(&ctx, 13000LL, 13000ULL, &sn) == W39_OK &&
           !sn.pps_div4_unlock_active,
           "P0-04: zero adapter_svid rejected");
    snprintf(path, sizeof(path), "%s/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", root);
    (void)unlink(path);
    S2_CHK(w39_guard_step(&ctx, 14000LL, 14000ULL, &sn) == W39_OK &&
           !sn.pps_div4_unlock_active,
           "P0-04: unreadable adapter_svid rejected");
    s2_write(root, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "1234\n");

    /* 2d: Unwritable wired_chg_curr MUST block promotion BEFORE touching verified=1! */
    snprintf(path, sizeof(path), "%s/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", root);
    S2_CHK(chmod(path, 0444) == 0, "chmod 0444 wired_chg_curr");
    S2_CHK(w39_guard_step(&ctx, 15000LL, 15000ULL, &sn) == W39_OK &&
           !sn.pps_div4_unlock_active,
           "P0-04: failed wired_chg_curr write aborts promotion before verified=1");
    S2_CHK(s2_read_str(root, "/sys/class/xm_power/typec/strategy_pd_auth/verified",
                       buf, sizeof(buf)) == 0 && strcmp(buf, "0") == 0,
           "P0-04: verified stays 0 when wired_chg_curr write/readback fails");
    S2_CHK(chmod(path, 0644) == 0, "restore wired_chg_curr mode");

    /* 2e: Valid promotion -> wired_chg_curr=12200000 confirmed -> verified=1 confirmed */
    S2_CHK(w39_guard_step(&ctx, 16000LL, 16000ULL, &sn) == W39_OK &&
           sn.pps_div4_unlock_active && sn.pps_txn_state == W39_PPS_TXN_PROMOTED &&
           sn.eff_wired_chg_ua == 12200000,
           "P0-04: transactional Path B promotes 65W 3.25A with 12.2A confirmed cap");

    /* 2f: Demotion lock: if verified=0 write fails during SVID change, NEVER relax wired_chg_curr! */
    char vpath[PATH_MAX];
    snprintf(vpath, sizeof(vpath), "%s/sys/class/xm_power/typec/strategy_pd_auth/verified", root);
    S2_CHK(chmod(vpath, 0444) == 0, "chmod 0444 verified to simulate revoke failure");
    s2_write(root, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "5678\n");
    S2_CHK(w39_guard_step(&ctx, 17000LL, 17000ULL, &sn) == W39_OK &&
           !sn.pps_div4_unlock_active && sn.pps_txn_state == W39_PPS_TXN_DEMOTING &&
           sn.eff_wired_chg_ua <= 12200000,
           "P0-04: failed verified=0 stays DEMOTING and blocks current cap relaxation");
    S2_CHK(chmod(vpath, 0644) == 0, "restore verified mode");
    S2_CHK(w39_guard_step(&ctx, 18000LL, 18000ULL, &sn) == W39_OK &&
           sn.pps_txn_state == W39_PPS_TXN_IDLE &&
           s2_read_str(root, "/sys/class/xm_power/typec/strategy_pd_auth/verified",
                       buf, sizeof(buf)) == 0 && strcmp(buf, "0") == 0,
           "P0-04: demotion completes once verified=0 write+readback succeeds");

    /* 2g: Promote again and verify shutdown demotes verified=0 cleanly */
    s2_write(root, "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "1234\n");
    S2_CHK(w39_guard_step(&ctx, 19000LL, 19000ULL, &sn) == W39_OK &&
           sn.pps_div4_unlock_active && sn.pps_txn_state == W39_PPS_TXN_PROMOTED,
           "P0-04: re-promoted before shutdown");
    w39_guard_shutdown(&ctx, &sn);
    S2_CHK(s2_read_str(root, "/sys/class/xm_power/typec/strategy_pd_auth/verified",
                       buf, sizeof(buf)) == 0 && strcmp(buf, "0") == 0,
           "P0-04: shutdown cleanly revokes verified=0");
    w39_guard_destroy(&ctx);

    /* ---------- P0-05 + P1-01 + P1-02 + P2-01 ---------- */
    snprintf(root, sizeof(root), "%s/safety_tristate", base);
    s2_setup_full_xring_sysroot(root);
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", root);
    cfg.policy = W39_CHG_POLICY_NORMAL;
    cfg.requested_max_ma = 2600;
    cfg.charge_temp_limit = 1; /* P1-01: passive thermal pref MUST NOT slow active charging poll */

    S2_CHK(w39_guard_init(&ctx, &cfg) == W39_OK, "P0-05: guard init");
    S2_CHK(w39_guard_step(&ctx, 20000LL, 20000ULL, &sn) == W39_OK &&
           w39_guard_compute_poll_interval_ms(&ctx, &sn, 1000) == 1000,
           "P1-01: plugged active charging with charge_temp_limit=1 keeps fast 1000ms poll");

    /* P0-05: Trigger LPD fault -> then make lpd_status unreadable (UNKNOWN) -> latch MUST hold! */
    s2_write(root, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "1\n");
    S2_CHK(w39_guard_step(&ctx, 21000LL, 21000ULL, &sn) == W39_OK &&
           sn.typec_lpd_active && sn.lpd_tri_state == W39_TRI_FAULT &&
           sn.eff_charge_enable == 0 && sn.eff_input_suspend == 1,
           "P0-05: LPD fault latches charge cutoff + input_suspend");
    char lpd_p[PATH_MAX];
    snprintf(lpd_p, sizeof(lpd_p), "%s/sys/class/xm_power/hw_monitor/lpd/lpd_status", root);
    (void)unlink(lpd_p);
    S2_CHK(w39_guard_step(&ctx, 22000LL, 22000ULL, &sn) == W39_OK &&
           sn.typec_lpd_active && sn.lpd_tri_state == W39_TRI_UNKNOWN &&
           sn.eff_charge_enable == 0 && sn.eff_input_suspend == 1,
           "P0-05: UNKNOWN lpd_status NEVER clears active LPD latch!");

    /* P0-05: Shutdown while LPD latch active MUST preserve charge_enable=0 & input_suspend=1 */
    w39_guard_shutdown(&ctx, &sn);
    S2_CHK(s2_read_str(root, "/sys/class/xm_power/charger/charge_interface/charge_enable",
                       buf, sizeof(buf)) == 0 && strstr(buf, "buck 0") != NULL &&
           s2_read_str(root, "/sys/class/xm_power/charger/charge_interface/input_suspend",
                       buf, sizeof(buf)) == 0 && strstr(buf, "buck 1") != NULL,
           "P0-05: shutdown preserves active LPD hardware safety latch (no blind unlock!)");

    /* Restore lpd_status=0 -> clears latch cleanly */
    s2_write(root, "/sys/class/xm_power/hw_monitor/lpd/lpd_status", "0\n");
    S2_CHK(w39_guard_step(&ctx, 23000LL, 23000ULL, &sn) == W39_OK &&
           !sn.typec_lpd_active && sn.lpd_tri_state == W39_TRI_NORMAL &&
           sn.eff_charge_enable == 1 && sn.eff_input_suspend == 0,
           "P0-05: confirmed NORMAL lpd_status=0 clears latch");

    /* P0-05: Connector anti-burn uevent TTL + UNKNOWN cooldown rejection */
    static const char kConnHotUev[] =
        "ACTION=change\0SUBSYSTEM=xm_power\0DEVNAME=mca_event\0POWER_SUPPLY_NTC_ALARM=1\0";
    S2_CHK(w39_guard_ingest_uevent(&ctx, kConnHotUev, sizeof(kConnHotUev), 24000ULL),
           "P0-05: POWER_SUPPLY_NTC_ALARM uevent ingested");
    char conn_p1[PATH_MAX], conn_p2[PATH_MAX], conn_al[PATH_MAX], conn_tz[PATH_MAX];
    snprintf(conn_p1, sizeof(conn_p1), "%s/sys/class/xm_power/hw_monitor/connector/connector_temp_1", root);
    snprintf(conn_p2, sizeof(conn_p2), "%s/sys/class/xm_power/hw_monitor/connector/connector_temp_2", root);
    snprintf(conn_al, sizeof(conn_al), "%s/sys/class/xm_power/hw_monitor/connector/ntc_alarm", root);
    snprintf(conn_tz, sizeof(conn_tz), "%s/sys/class/thermal/thermal_zone6/temp", root);
    (void)unlink(conn_p1);
    (void)unlink(conn_p2);
    (void)unlink(conn_al);
    (void)unlink(conn_tz);
    S2_CHK(w39_guard_step(&ctx, 25000LL, 25000ULL, &sn) == W39_OK &&
           sn.typec_antiburn_active && sn.eff_input_suspend == 1,
           "P0-05: connector hot uevent latches anti-burn even when connector_temp unreadable");
    /* After 60s TTL, still unreadable -> MUST NOT clear without confirmed cooldown! */
    S2_CHK(w39_guard_step(&ctx, 90000LL, 90000ULL, &sn) == W39_OK &&
           sn.typec_antiburn_active && sn.antiburn_tri_state == W39_TRI_UNKNOWN,
           "P0-05: expired uevent TTL + UNKNOWN connector_temp NEVER clears anti-burn latch");
    /* Confirmed cool 35.0C + ntc_alarm=0 after TTL -> clears cleanly */
    s2_write(root, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1", "350\n");
    s2_write(root, "/sys/class/xm_power/hw_monitor/connector/connector_temp_2", "350\n");
    s2_write(root, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm", "0\n");
    s2_write(root, "/sys/class/thermal/thermal_zone6/temp", "35000\n");
    S2_CHK(w39_guard_step(&ctx, 91000LL, 91000ULL, &sn) == W39_OK &&
           !sn.typec_antiburn_active && sn.antiburn_tri_state == W39_TRI_NORMAL,
           "P0-05: confirmed cool connector_temp after TTL clears anti-burn latch");

    /* P0-05: Failed charge_enable write does NOT poison cache */
    char ce_p[PATH_MAX];
    snprintf(ce_p, sizeof(ce_p), "%s/sys/class/xm_power/charger/charge_interface/charge_enable", root);
    s2_write(root, "/sys/class/power_supply/battery/voltage_now", "4660000\n"); /* OVP fault */
    S2_CHK(chmod(ce_p, 0444) == 0, "chmod 0444 charge_enable");
    S2_CHK(w39_guard_step(&ctx, 92000LL, 92000ULL, &sn) == W39_OK &&
           sn.ovp_tri_state == W39_TRI_FAULT,
           "P0-05: OVP detected while charge_enable unwritable");
    S2_CHK(s2_read_str(root, "/sys/class/xm_power/charger/charge_interface/charge_enable",
                       buf, sizeof(buf)) == 0 && strstr(buf, "buck 1") != NULL,
           "P0-05: charge_enable still buck 1 while write failed");
    S2_CHK(chmod(ce_p, 0644) == 0, "restore charge_enable mode");
    S2_CHK(w39_guard_step(&ctx, 93000LL, 93000ULL, &sn) == W39_OK &&
           s2_read_str(root, "/sys/class/xm_power/charger/charge_interface/charge_enable",
                       buf, sizeof(buf)) == 0 && strstr(buf, "buck 0") != NULL,
           "P0-05: unpoisoned cache retries charge_enable=0 as soon as node writable");
    s2_write(root, "/sys/class/power_supply/battery/voltage_now", "4100000\n");
    S2_CHK(w39_guard_step(&ctx, 94000LL, 94000ULL, &sn) == W39_OK && sn.eff_charge_enable == 1,
           "P0-05: OVP clears when voltage normal");

    /* P2-01: Bounded netlink parsing rejects non-NUL truncated buffer cleanly (ASan verified!) */
    {
        const char *trunc = "ACTION=change\0SUBSYSTEM=xm_power";
        size_t tlen = strlen("ACTION=change") + 1U + strlen("SUBSYSTEM=xm_power"); /* NO trailing NUL! */
        char *exact = (char *)malloc(tlen);
        S2_CHK(exact != NULL, "malloc exact non-NUL netlink buf");
        if (exact) {
            memcpy(exact, trunc, tlen);
            S2_CHK(!w39_guard_ingest_uevent(&ctx, exact, tlen, 95000ULL),
                   "P2-01: truncated non-NUL netlink buffer rejected safely with zero OOB read");
            free(exact);
        }
    }

    /* P1-02: Wireless reverse charge: re-entry 30s timer after transfer, timeout latch all sources,
     * disable write failure retry + IPC ERR IO */
    s2_write(root, "/sys/class/power_supply/usb/online", "0\n");
    s2_write(root, "/sys/class/power_supply/wireless/online", "0\n");
    s2_write(root, "/sys/class/power_supply/battery/capacity", "70\n");
    S2_CHK(w39_pd_jeita_ipc_handle_line(&ctx, 100000LL, 100000ULL,
                                        "SET wireless_tx 1", resp, sizeof(resp)) == W39_OK,
           "P1-02: enable wireless_tx via IPC");
    /* Enter TRANSFER state (W39_MCA_REV_STATE_TRANSFER == 4) */
    s2_write(root, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "4\n");
    S2_CHK(w39_guard_step(&ctx, 105000LL, 105000ULL, &sn) == W39_OK && sn.eff_revchg_mode == 1,
           "P1-02: revchg TRANSFER active");
    /* Receiver removed -> re-enter no-load WAITPING (W39_MCA_REV_STATE_WAITPING == 5): MUST restart fresh 30s idle timer! */
    s2_write(root, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state", "5\n");
    S2_CHK(w39_guard_step(&ctx, 110000LL, 110000ULL, &sn) == W39_OK && sn.eff_revchg_mode == 1,
           "P1-02: re-entered no-load at t=110s -> timer starts fresh");
    S2_CHK(w39_guard_step(&ctx, 139000LL, 139000ULL, &sn) == W39_OK && sn.eff_revchg_mode == 1,
           "P1-02: at t=139s (29s no-load) still active");
    S2_CHK(w39_guard_step(&ctx, 141000LL, 141000ULL, &sn) == W39_OK && sn.eff_revchg_mode == 0,
           "P1-02: at t=141s (31s no-load after prior transfer!) auto-shuts off!");

    /* Timeout latch blocks re-enable from file source until explicitly toggled off/cleared */
    s2_write(root, "/data/vendor/dijun/charging_policy.conf", "reverse_10w_enabled=1\n");
    S2_CHK(w39_guard_step(&ctx, 142000LL, 142000ULL, &sn) == W39_OK && sn.eff_revchg_mode == 0,
           "P1-02: timeout latch blocks file-source auto-re-enable");

    /* Re-enable explicitly via IPC (first reset reverse_chg_state=5), then make reverse_chg_mode unwritable -> IPC SET 0 returns ERR IO! */
    S2_CHK(w39_pd_jeita_ipc_handle_line(&ctx, 143000LL, 143000ULL,
                                        "SET wireless_tx 1", resp, sizeof(resp)) == W39_OK &&
           w39_guard_get_snapshot(&ctx, &sn) == W39_OK &&
           sn.eff_revchg_mode == 1,
           "P1-02: explicit IPC re-enable works after timeout");
    char rev_p[PATH_MAX];
    snprintf(rev_p, sizeof(rev_p), "%s/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode", root);
    S2_CHK(chmod(rev_p, 0444) == 0, "chmod 0444 reverse_chg_mode");
    S2_CHK(w39_pd_jeita_ipc_handle_line(&ctx, 144000LL, 144000ULL,
                                        "SET wireless_tx 0", resp, sizeof(resp)) == W39_ERR_IO &&
           strstr(resp, "ERR IO") != NULL && ctx.revchg_disable_retry_pending,
           "P1-02: disable write failure returns ERR IO and arms revchg_disable_retry_pending");
    S2_CHK(w39_guard_get_snapshot(&ctx, &sn) == W39_OK &&
           w39_guard_compute_poll_interval_ms(&ctx, &sn, 1000) == 1000,
           "P1-02: revchg_disable_retry_pending blocks 60s backoff so retry runs fast");
    S2_CHK(chmod(rev_p, 0644) == 0, "restore reverse_chg_mode");
    S2_CHK(w39_guard_step(&ctx, 145000LL, 145000ULL, &sn) == W39_OK &&
           sn.eff_revchg_mode == 0 && !ctx.revchg_disable_retry_pending,
           "P1-02: retry cleanly turns off reverse_chg_mode once writable");

    w39_guard_destroy(&ctx);
}

/* ---------- Test 3: Cross-Track W4 Contract A -> Dual Consumers + Bypass Decoupling (P0-06/P1-03) ---------- */
static void test_s2_cross_track_contract_a_and_bypass(const char *base)
{
    char root[PATH_MAX], tsbuf[2048];
    snprintf(root, sizeof(root), "%s/contract_a", base);
    s2_setup_full_xring_sysroot(root);

    perf_ctx_t *pctx = (perf_ctx_t *)calloc(1U, sizeof(*pctx));
    S2_CHK(pctx != NULL && dijun_perf_daemon_init(pctx, root) == 0, "P0-06: perf init");

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", root);
    cfg.policy = W39_CHG_POLICY_NORMAL;
    cfg.requested_max_ma = 2600;
    cfg.auto_bypass_master = 0; /* Defer to charging_policy.conf normal_bypass_enable */
    s2_write(root, "/data/vendor/dijun/charging_policy.conf",
             "policy_source=user\nnormal_bypass_enable=0\n");
    w39_guard_ctx_t gctx;
    w39_guard_snapshot_t sn;
    S2_CHK(w39_guard_init(&gctx, &cfg) == W39_OK, "P0-06: guard init");

    /* 3a: Valid W4 Contract A v1 producer output -> BOTH consumers accept!
     * SOC=65%, normal_bypass=0, game_bypass=1, game_bypass_soc_min=60 -> game bypass engages! */
    s2_emit_contract_a_game_bridge(root, k_test_boot_id, 50000ULL, 15000U,
                                   1U, "launch", 4321, 10100U, 4322,
                                   90U, 120U, 2U, 1U, 60U);
    (void)dijun_perf_daemon_step(pctx, 50500ULL, true);
    S2_CHK(pctx->game_bridge_active && pctx->game_bridge_pid == 4321 &&
           pctx->game_bridge_render_tid == 4322 && pctx->game_bridge_min_fps == 90 &&
           pctx->game_bridge_perf_mode_val == 2U &&
           effective_perf_mode(pctx) == PERF_MODE_PERFORMANCE,
           "P0-06/P2-05: perf_daemon consumes Contract A v1 (active, pid, render_tid, min_fps, perf_mode)");

    /* Verify thermal_scene.state v2 emits schema_version=2, immutable origin=50000, NO deprecated keys */
    S2_CHK(s2_read_str(root, "/data/vendor/dijun/thermal_scene.state", tsbuf, sizeof(tsbuf)) == 0 &&
           strstr(tsbuf, "schema_version=2\n") != NULL &&
           strstr(tsbuf, "game_state_origin_mono_ms=50000\n") != NULL &&
           strstr(tsbuf, "perf_hb_mono_ms=50500\n") != NULL &&
           strstr(tsbuf, "tz_valid_mask=") != NULL &&
           strstr(tsbuf, "\ntimestamp_ms=") == NULL &&
           strstr(tsbuf, "\nbypass_soc_min=") == NULL,
           "P0-06: thermal_scene.state v2 emits Contract C + immutable game_state_origin_mono_ms (zero deprecated keys)");

    S2_CHK(w39_guard_step(&gctx, 51000LL, 51000ULL, &sn) == W39_OK &&
           sn.thermal_game_bypass_active && sn.eff_charge_enable == 0,
           "P1-03: normal_bypass_enable=0 NEVER blocks game_bypass_enable=1 at SOC=65% (>=60%)");

    /* 3b: Rewrite thermal_scene.state 5s/10s/16s later -> MUST NEVER extend expired game state! */
    (void)dijun_perf_daemon_step(pctx, 56000ULL, true);
    (void)dijun_perf_daemon_step(pctx, 61000ULL, true);
    /* Still within 15s TTL (61000 - 50000 = 11000 <= 15000): origin MUST remain 50000! */
    S2_CHK(s2_read_str(root, "/data/vendor/dijun/thermal_scene.state", tsbuf, sizeof(tsbuf)) == 0 &&
           strstr(tsbuf, "game_state_origin_mono_ms=50000\n") != NULL,
           "P0-06: periodic 5s thermal_scene.state rewrite preserves immutable game_state_origin_mono_ms=50000");

    /* Advance past TTL (66000 - 50000 = 16000 > 15000): BOTH perf_daemon and pd_jeita_guard MUST expire! */
    (void)dijun_perf_daemon_step(pctx, 66000ULL, true);
    S2_CHK(!pctx->game_bridge_active,
           "P0-06: perf_daemon expires stale game_bridge.state at now-origin=16000 > 15000");
    S2_CHK(w39_guard_step(&gctx, 66500LL, 66500ULL, &sn) == W39_OK &&
           !sn.thermal_game_bypass_active && sn.eff_charge_enable == 1,
           "P0-06: pd_jeita_guard expires game bypass (5s thermal_scene rewrite NEVER kept it alive)");

    /* 3c: Reject boot_id mismatch, deprecated keys (timestamp_ms/bypass_soc_min/bypass_threshold), future mono_ms */
    s2_emit_contract_a_game_bridge(root, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", 70000ULL, 15000U,
                                   1U, "launch", 4321, 10100U, 4322, 90U, 120U, 2U, 1U, 60U);
    (void)dijun_perf_daemon_step(pctx, 70500ULL, true);
    S2_CHK(!pctx->game_bridge_active, "P0-06: perf_daemon rejects cross-reboot boot_id mismatch");
    S2_CHK(w39_guard_step(&gctx, 70600LL, 70600ULL, &sn) == W39_OK && !sn.thermal_game_bypass_active,
           "P0-06: pd_jeita_guard rejects cross-reboot boot_id mismatch");

    /* Deprecated key timestamp_ms */
    s2_write(root, "/data/vendor/dijun/game_bridge.state",
             "schema_version=1\nboot_id=12345678-9abc-4def-8123-456789abcdef\n"
             "mono_ms=71000\ntimestamp_ms=71000\nttl_ms=15000\nactive=1\nevent_type=launch\n"
             "pid=4321\nuid=10100\nrender_tid=4322\nmin_fps=60\nmax_fps=120\nperf_mode=2\n"
             "game_bypass_enable=1\ngame_bypass_soc_min=60\n");
    (void)dijun_perf_daemon_step(pctx, 71500ULL, true);
    S2_CHK(!pctx->game_bridge_active, "P0-06: perf_daemon rejects deprecated timestamp_ms key");
    S2_CHK(w39_guard_step(&gctx, 71600LL, 71600ULL, &sn) == W39_OK && !sn.thermal_game_bypass_active,
           "P0-06: pd_jeita_guard rejects deprecated timestamp_ms key");

    /* Future mono_ms */
    s2_emit_contract_a_game_bridge(root, k_test_boot_id, 999999ULL, 15000U,
                                   1U, "launch", 4321, 10100U, 4322, 90U, 120U, 2U, 1U, 60U);
    (void)dijun_perf_daemon_step(pctx, 72500ULL, true);
    S2_CHK(!pctx->game_bridge_active, "P0-06: perf_daemon rejects future mono_ms");
    S2_CHK(w39_guard_step(&gctx, 72600LL, 72600ULL, &sn) == W39_OK && !sn.thermal_game_bypass_active,
           "P0-06: pd_jeita_guard rejects future mono_ms");

    /* 3d: Orthogonal decoupling reverse direction: normal_bypass_enable=1 engages at SOC=85% even when game_bypass_enable=0 */
    s2_write(root, "/sys/class/power_supply/battery/capacity", "85\n");
    s2_emit_contract_a_game_bridge(root, k_test_boot_id, 73000ULL, 15000U,
                                   1U, "launch", 4321, 10100U, 4322, 90U, 120U, 2U, 0U, 60U);
    s2_write(root, "/data/vendor/dijun/charging_policy.conf",
             "policy_source=user\nnormal_bypass_enable=1\n");
    S2_CHK(w39_guard_step(&gctx, 73600LL, 73600ULL, &sn) == W39_OK &&
           !sn.thermal_game_bypass_active && gctx.bypass80_paused && sn.eff_charge_enable == 0,
           "P1-03: game_bypass_enable=0 NEVER blocks normal_bypass_enable=1 at SOC=85%");

    w39_guard_destroy(&gctx);
    dijun_perf_daemon_destroy(pctx);
    free(pctx);
}

/* ---------- Test 4: Anti-Fight Watchdog, Thermal Validity, Cooler-Clip, GPU Fallback (P0-07/08, P2-06) ---------- */
static void test_s2_watchdog_thermal_valid_and_gpu_fallback(const char *base)
{
    char root[PATH_MAX], stbuf[4096];
    snprintf(root, sizeof(root), "%s/wd_therm", base);
    s2_setup_full_xring_sysroot(root);

    perf_ctx_t *pctx = (perf_ctx_t *)calloc(1U, sizeof(*pctx));
    S2_CHK(pctx != NULL && dijun_perf_daemon_init(pctx, root) == 0, "P0-07/08: perf init");

    /* 4a: First step writes perf_hb_mono_ms + tz_valid_mask; status < 2900B */
    (void)dijun_perf_daemon_step(pctx, 10000ULL, true);
    S2_CHK(read_text_file(pctx->status_path, stbuf, sizeof(stbuf)) > 0 &&
           strlen(stbuf) < 2900U &&
           strstr(stbuf, "perf_hb_mono_ms=10000\n") != NULL &&
           strstr(stbuf, "perf_hb_ttl_ms=5000\n") != NULL &&
           strstr(stbuf, "tz_valid_mask=") != NULL &&
           strstr(stbuf, "tz_recognized=") != NULL &&
           strstr(stbuf, "tz_valid=") != NULL &&
           strstr(stbuf, "tz_missing=") != NULL &&
           strstr(stbuf, "tz_dup=") != NULL,
           "P0-07/P2-06: perf_daemon.status < 2900B with heartbeat & real zone inventory");

    /* 4b: thermd consumes perf_daemon.status via monotonic heartbeat (immune to utime -3600s!) */
    dijun_thermd_config_t tcfg;
    dijun_thermd_config_defaults(&tcfg);
    snprintf(tcfg.sysfs_root, sizeof(tcfg.sysfs_root), "%s", root);
    snprintf(tcfg.perf_status_path, sizeof(tcfg.perf_status_path), "%s", pctx->status_path);
    snprintf(tcfg.status_path, sizeof(tcfg.status_path), "%s/data/vendor/thermal/thermd.status", root);
    snprintf(tcfg.ceiling_path, sizeof(tcfg.ceiling_path), "%s/data/vendor/dijun/thermal_ceiling.conf", root);
    tcfg.ceiling_mirror_path[0] = '\0';
    snprintf(tcfg.log_path, sizeof(tcfg.log_path), "%s/data/vendor/thermal/thermd.log", root);
    snprintf(tcfg.pid_path, sizeof(tcfg.pid_path), "%s/data/vendor/thermal/thermd.pid", root);
    tcfg.rise_debounce_ticks = 1U;
    tcfg.clear_debounce_ticks = 1U;

    dijun_thermd_ctx_t tctx;
    S2_CHK(dijun_thermd_init(&tctx, &tcfg) == 0, "P0-07: thermd init");

    struct utimbuf old_ut;
    old_ut.actime = time(NULL) - 3600;
    old_ut.modtime = time(NULL) - 3600;
    (void)utime(tcfg.perf_status_path, &old_ut);
    /* Heat SoC to 75C while perf_daemon heartbeat is fresh (11000 - 10000 = 1000 <= 5000) -> L0.5 stays L0! */
    s2_write(root, "/sys/class/thermal/thermal_zone2/temp", "75000\n");
    S2_CHK(dijun_thermd_step(&tctx, 11000ULL) == 0 && !tctx.l05_failover_active,
           "P0-07: wall-clock backdated perf_daemon.status with fresh mono_hb keeps L0.5 active");

    /* Now advance past 5000ms screen-on TTL (16000 - 10000 = 6000 > 5000) -> thermd MUST take over! */
    S2_CHK(dijun_thermd_step(&tctx, 16000ULL) >= 2 && tctx.l05_failover_active &&
           strcmp(tctx.l05_failover_reason, "hb_timeout") == 0,
           "P0-07: heartbeat timeout triggers immediate thermd failover (hb_timeout) and throttling!");

    /* Refresh perf_daemon heartbeat, then make panel backlight unreadable -> bri_unknown failover! */
    (void)dijun_perf_daemon_step(pctx, 17000ULL, true);
    char bri_p[PATH_MAX], abri_p[PATH_MAX];
    snprintf(bri_p, sizeof(bri_p), "%s/sys/class/backlight/panel0-backlight/brightness", root);
    snprintf(abri_p, sizeof(abri_p), "%s/sys/class/backlight/panel0-backlight/actual_brightness", root);
    (void)unlink(bri_p);
    (void)unlink(abri_p);
    S2_CHK(dijun_thermd_step(&tctx, 17500ULL) >= 2 && tctx.l05_failover_active &&
           strcmp(tctx.l05_failover_reason, "bri_unknown") == 0,
           "P0-07: unreadable panel backlight triggers immediate thermd failover (bri_unknown)");
    s2_write(root, "/sys/class/backlight/panel0-backlight/brightness", "180\n");
    s2_write(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "180\n");

    /* 4c: Missing critical thermal sensor (unlink quiet_therm) -> ZERO 25C/0 backfill, blocks COOLER_CLIP,
     * and thermd enforces tz_invalid conservative >=L2 floor! */
    s2_write(root, "/sys/class/thermal/thermal_zone2/temp", "72000\n");
    s2_write(root, "/sys/class/thermal/thermal_zone5/temp", "28000\n");
    char q_p[PATH_MAX];
    snprintf(q_p, sizeof(q_p), "%s/sys/class/thermal/thermal_zone1/temp", root);
    (void)unlink(q_p);
    /* Run multiple heavy steps with die=72C while quiet_therm is unreadable */
    for (uint64_t t = 18000ULL; t <= 25000ULL; t += 1000ULL) {
        (void)dijun_perf_daemon_step(pctx, t, true);
    }
    S2_CHK(!pctx->tz_critical_valid && pctx->quiet_temp_mc == TEMP_INVALID_MC &&
           !pctx->cooler_clip_active && pctx->ztt_budget_pct <= 65 &&
           pctx->therm >= THERM_WARN,
           "P0-08: missing quiet_therm never backfills 25C/0, blocks COOLER_CLIP, clamps conservative");
    S2_CHK(dijun_thermd_step(&tctx, 25500ULL) >= 2 && tctx.l05_failover_active &&
           strcmp(tctx.l05_failover_reason, "tz_invalid") == 0,
           "P0-07/08: invalid critical thermal zone triggers thermd tz_invalid failover (>=L2)");

    /* Restore quiet_therm -> verify COOLER_CLIP still blocked until zTT slope window filled! */
    s2_write(root, "/sys/class/thermal/thermal_zone1/temp", "29000\n");
    (void)dijun_perf_daemon_step(pctx, 26000ULL, true);
    S2_CHK(pctx->tz_critical_valid && !pctx->ztt_slope_valid && !pctx->cooler_clip_active,
           "P0-08: incomplete zTT slope sample window blocks premature COOLER_CLIP 100%");

    dijun_thermd_destroy(&tctx);
    dijun_perf_daemon_destroy(pctx);
    free(pctx);

    /* 4d: GPU zero-intersection with O1 whitelist -> conservative fallback tier (<=556.8MHz, NOT 1392MHz!) */
    {
        char groot[PATH_MAX];
        snprintf(groot, sizeof(groot), "%s/gpu_zero_isect", base);
        s2_setup_full_xring_sysroot(groot);
        s2_write(groot, "/sys/class/devfreq/gpufreq/available_frequencies", "111111111 222222222\n");
        perf_ctx_t *gctx = (perf_ctx_t *)calloc(1U, sizeof(*gctx));
        S2_CHK(gctx != NULL && dijun_perf_daemon_init(gctx, groot) == 0, "P0-08: gpu fallback init");
        if (gctx) {
            uint64_t gpu_top_hz = 0ULL;
            for (size_t di = 0U; di < gctx->devfreq_count; di++) {
                if (gctx->devfreqs[di].kind == DEVFREQ_KIND_GPU && gctx->devfreqs[di].opp_count > 0U) {
                    gpu_top_hz = gctx->devfreqs[di].opp_hz[gctx->devfreqs[di].opp_count - 1U];
                    break;
                }
            }
            S2_CHK(gctx->gpu_opp_conservative_fallback &&
                   gpu_top_hz > 0ULL && gpu_top_hz <= 556800000ULL,
                   "P0-08: GPU zero-intersection falls back to conservative tier (<=556.8MHz)");
            dijun_perf_daemon_destroy(gctx);
            free(gctx);
        }
    }
}

/* ---------- Test 5: WALT RTG persistent fd + real kernel vip_bridge, Pure-P FAS, MPAM (P1-14/15/16/17) ---------- */
struct s2_rtg_bridge_harness {
    struct dijun_vip_bridge_state st;
    struct dijun_vip_bridge_ops ops;
    struct dijun_vip_caller_ctx caller;
    int bind_cnt;
    int detach_cnt;
    int close_cnt;
    int last_tid;
    unsigned int last_gid;
    int inject_walt_err;
    bool saw_invalid_cmd;
};

static bool s2_vip_query(int tid, int *tgid, u32 *uid, u64 *start, void *ctx)
{
    (void)ctx;
    if (tgid) *tgid = tid;
    if (uid) *uid = 0U;
    if (start) *start = 9999ULL;
    return tid > 0;
}

static int s2_vip_set_walt(int tid, unsigned int gid, void *ctx)
{
    struct s2_rtg_bridge_harness *h = (struct s2_rtg_bridge_harness *)ctx;
    if (h->inject_walt_err != 0) return h->inject_walt_err;
    h->last_tid = tid;
    h->last_gid = gid;
    if (gid > 0U) h->bind_cnt++;
    else h->detach_cnt++;
    return 0;
}

static int s2_perf_rtg_hook(int *io_fd, struct perf_rtg_grp_data *gd, bool close_fd, void *user)
{
    struct s2_rtg_bridge_harness *h = (struct s2_rtg_bridge_harness *)user;
    if (close_fd) {
        if (*io_fd >= 0) {
            dijun_vip_bridge_on_owner_close(&h->st, h->caller.owner_tag, true, &h->ops);
            *io_fd = -1;
            h->close_cnt++;
        }
        return 0;
    }
    if (*io_fd < 0) {
        *io_fd = 9001; /* simulated open /dev/sched_rtg_ctrl fd */
    }
    struct dijun_rtg_grp_data kgd;
    memset(&kgd, 0, sizeof(kgd));
    kgd.rtg_cmd = gd->rtg_cmd;
    kgd.grp_id = gd->grp_id;
    kgd.grp_type = gd->grp_type;
    kgd.rt_cnt = gd->rt_cnt;
    kgd.tid_num = gd->tid_num;
    for (int i = 0; i < 5; i++) kgd.tids[i] = gd->tids[i];
    if (kgd.rtg_cmd < DIJUN_CMD_CREATE_RTG_GRP || kgd.rtg_cmd > DIJUN_CMD_DESTROY_RTG_GRP) {
        h->saw_invalid_cmd = true;
    }
    int rc = dijun_vip_bridge_handle_rtg_grp(&h->st, &kgd, &h->caller, &h->ops);
    gd->grp_id = kgd.grp_id;
    return rc;
}

struct mpam_tsan_arg {
    perf_ctx_t *ctx;
    int id;
    int ok_cnt;
};

static void *mpam_tsan_worker(void *arg)
{
    struct mpam_tsan_arg *a = (struct mpam_tsan_arg *)arg;
    for (int i = 0; i < 40; i++) {
        unsigned int pid = (a->id & 1) ? MPAM_PARTID_FG : MPAM_PARTID_BG;
        const char *hex = (a->id & 1) ? MPAM_CPBM_FG_FULL :
                          ((i & 1) ? MPAM_CPBM_BG_GAME : MPAM_CPBM_BG_DAILY);
        if (write_mpam_partid_cpbm(a->ctx, pid, hex)) {
            a->ok_cnt++;
        }
    }
    return NULL;
}

static void test_s2_walt_rtg_fas_mpam(const char *base)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/rtg_fas_mpam", base);
    s2_setup_full_xring_sysroot(root);

    /* Mock XRING O1 DSU-120 L3 MPAM sysfs (2-step select+cpbm + ctrl_dir) */
    s2_write(root, "/sys/devices/platform/eb210000.dsu_msc/mpam_partid_select", "0\n");
    s2_write(root, "/sys/devices/platform/eb210000.dsu_msc/mpam_cpbm", "0xffff\n");
    s2_write(root, "/sys/devices/system/cpu/mpam/mpam_enable", "0\n");
    s2_write(root, "/sys/devices/system/cpu/mpam/mpam_partid_map_cgroup", "\n");

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1U, sizeof(*ctx));
    S2_CHK(ctx != NULL && dijun_perf_daemon_init(ctx, root) == 0, "P1-14/16/17: perf init");
    if (!ctx) return;

    /* 5a: P1-14 + P1-15 WALT RTG persistent fd lifecycle against real kernel vip_bridge */
    struct s2_rtg_bridge_harness *h = (struct s2_rtg_bridge_harness *)calloc(1U, sizeof(*h));
    S2_CHK(h != NULL, "alloc rtg harness");
    if (h) {
        dijun_vip_bridge_state_init(&h->st);
        h->ops.query_task = s2_vip_query;
        h->ops.set_walt_group = s2_vip_set_walt;
        h->ops.ctx = h;
        h->caller.tid = 100;
        h->caller.tgid = 100;
        h->caller.uid = 0U;
        h->caller.cap_sys_nice = true;
        h->caller.owner_tag = 0xCAFEBABEULL;

        ctx->walt_rtg_ioctl_hook = s2_perf_rtg_hook;
        ctx->walt_rtg_ioctl_user = h;

        /* Active game -> binds render_tid=4322 AND keeps walt_rtg_fd open across steps! */
        s2_emit_contract_a_game_bridge(root, k_test_boot_id, 10000ULL, 15000U,
                                       1U, "launch", 4321, 10100U, 4322,
                                       90U, 120U, 2U, 0U, 80U);
        (void)dijun_perf_daemon_step(ctx, 10500ULL, true);
        S2_CHK(ctx->walt_rtg_fd >= 0 && ctx->walt_rtg_bound_tid == 4322 &&
               ctx->walt_rtg_grp_id >= 2 && h->bind_cnt == 1 && h->close_cnt == 0,
               "P1-14: persistent walt_rtg_fd stays open after binding render_tid=4322");
        (void)dijun_perf_daemon_step(ctx, 11500ULL, true);
        S2_CHK(ctx->walt_rtg_fd >= 0 && h->bind_cnt == 1 && h->close_cnt == 0 &&
               h->st.active_count == 1U,
               "P1-14: subsequent game step keeps same fd & RTG group alive (no premature close!)");

        /* Game exits, inject -EIO on unbind -> MUST retain walt_rtg_bound_tid & retry! */
        s2_emit_contract_a_game_bridge(root, k_test_boot_id, 12000ULL, 15000U,
                                       0U, "exit", 0, 0U, 0, 0U, 0U, 0U, 0U, 80U);
        h->inject_walt_err = -EIO;
        (void)dijun_perf_daemon_step(ctx, 12500ULL, true);
        S2_CHK(ctx->walt_rtg_bound_tid == 4322 && h->st.active_count == 1U,
               "P1-14/15: failed REMOVE_RTG_THREAD (-EIO) keeps local cache & kernel slot for retry");

        /* Clear error -> next step formally unbinds via REMOVE_RTG_THREAD, clears cache & closes fd! */
        h->inject_walt_err = 0;
        (void)dijun_perf_daemon_step(ctx, 13000ULL, true);
        S2_CHK(ctx->walt_rtg_bound_tid == 0 && ctx->walt_rtg_fd < 0 &&
               h->detach_cnt == 1 && h->close_cnt == 1 && h->st.active_count == 0U &&
               !h->saw_invalid_cmd,
               "P1-14/15: formal REMOVE_RTG_THREAD retry detaches cleanly, clears cache & closes fd");

        /* Bind again, then disable walt_rtg_enabled=false -> MUST clean residual association! */
        s2_emit_contract_a_game_bridge(root, k_test_boot_id, 14000ULL, 15000U,
                                       1U, "launch", 5555, 10100U, 5556,
                                       60U, 120U, 1U, 0U, 80U);
        (void)dijun_perf_daemon_step(ctx, 14500ULL, true);
        S2_CHK(ctx->walt_rtg_bound_tid == 5556 && ctx->walt_rtg_fd >= 0,
               "P1-14: bound second game render_tid=5556");
        ctx->walt_rtg_enabled = false;
        (void)dijun_perf_daemon_step(ctx, 15000ULL, true);
        S2_CHK(ctx->walt_rtg_bound_tid == 0 && ctx->walt_rtg_fd < 0 &&
               h->detach_cnt == 2 && h->st.active_count == 0U,
               "P1-14: disabling walt_rtg_enabled still cleans residual RTG association");

        ctx->walt_rtg_ioctl_hook = NULL;
        ctx->walt_rtg_ioctl_user = NULL;
        free(h);
    }

    /* 5b: P1-16 True Pure-P FAS (zero integral drift) + stale/future present_ts_ns rejection */
    {
        char ft_p[PATH_MAX], ft_dir[PATH_MAX];
        snprintf(ft_dir, sizeof(ft_dir), "%s/data/vendor/dijun", root);
        s2_mkdir_p(ft_dir);
        snprintf(ft_p, sizeof(ft_p), "%s%s", root, DIJUN_FRAME_TELEMETRY_PATH);
        int fd = open(ft_p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        S2_CHK(fd >= 0 && ftruncate(fd, (off_t)sizeof(struct dijun_frame_telemetry_page)) == 0,
               "P1-16: create telemetry mmap file");
        struct dijun_frame_telemetry_page *pg = (fd >= 0)
            ? (struct dijun_frame_telemetry_page *)mmap(NULL, sizeof(*pg),
                                                        PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)
            : MAP_FAILED;
        if (fd >= 0) close(fd);
        S2_CHK(pg != MAP_FAILED, "P1-16: mmap telemetry page");
        if (pg != MAP_FAILED) {
            memset(pg, 0, sizeof(*pg));
            struct dijun_frame_telemetry_sample sm;
            memset(&sm, 0, sizeof(sm));
            sm.active_refresh_hz = 120U;
            sm.target_period_ns = 8333333ULL;
            sm.display_power_on = 1U;
            sm.surface_layer_count = 3U;

            /* Stale historical page (present_ts=1000ms while now=20000ms) -> REJECTED! */
            sm.commit_ts_ns = 1000000000ULL;
            sm.present_ts_ns = 1000000000ULL;
            sm.actual_frame_ns = 16666667ULL;
            sm.total_commits = 1ULL;
            dijun_frame_telemetry_write(pg, &sm);
            (void)sample_and_update_pure_p_fas(ctx, 20000ULL);
            S2_CHK(!ctx->fas_stream_active && ctx->fas_opp_offset == 0 && ctx->fas_stale_rejects >= 1ULL,
                   "P1-16: stale residual telemetry page rejected (zero false scaling)");

            /* Cross-reboot future timestamp (present_ts=999000ms while now=20000ms) -> REJECTED! */
            sm.commit_ts_ns = 999000000000ULL;
            sm.present_ts_ns = 999000000000ULL;
            sm.total_commits = 2ULL;
            dijun_frame_telemetry_write(pg, &sm);
            (void)sample_and_update_pure_p_fas(ctx, 20000ULL);
            S2_CHK(!ctx->fas_stream_active && ctx->fas_stale_rejects >= 2ULL,
                   "P1-16: future cross-reboot present_ts_ns rejected");

            /* Fresh over-budget jank frame (12ms at 120Hz -> target=8.33ms, +44%) -> positive Pure-P offset */
            sm.commit_ts_ns = 21000000000ULL;
            sm.present_ts_ns = 21000000000ULL;
            sm.actual_frame_ns = 12000000ULL;
            sm.total_commits = 3ULL;
            dijun_frame_telemetry_write(pg, &sm);
            (void)sample_and_update_pure_p_fas(ctx, 21010ULL);
            S2_CHK(ctx->fas_stream_active && ctx->fas_opp_offset >= 2,
                   "P1-16: fresh jank frame raises Pure-P OPP offset immediately");

            /* Next frame lands cleanly on target inside deadband (8.33ms at 120Hz) -> Pure-P returns 0 (zero integral drift!) */
            sm.commit_ts_ns = 21020000000ULL;
            sm.present_ts_ns = 21020000000ULL;
            sm.actual_frame_ns = 8333333ULL;
            sm.total_commits = 4ULL;
            dijun_frame_telemetry_write(pg, &sm);
            (void)sample_and_update_pure_p_fas(ctx, 21030ULL);
            S2_CHK(ctx->fas_stream_active && ctx->fas_opp_offset == 0,
                   "P1-16: on-target deadband frame immediately yields offset==0 (zero integral drift)");

            munmap(pg, sizeof(*pg));
        }
    }

    /* 5c: P1-17 MPAM write+readback verification (failure stays pending) + 4-thread TSan serialization */
    {
        char cpbm_p[PATH_MAX];
        snprintf(cpbm_p, sizeof(cpbm_p), "%s/sys/devices/platform/eb210000.dsu_msc/mpam_cpbm", root);
        ctx->mpam_cgroups_mapped = false;
        ctx->mpam_enabled_written = false;
        ctx->last_mpam_bg_cpbm[0] = '\0';
        S2_CHK(chmod(cpbm_p, 0444) == 0, "P1-17: make mpam_cpbm unwritable");
        apply_mpam_policy(ctx, PERF_STATE_INTERACTION);
        S2_CHK(!ctx->mpam_cgroups_mapped && ctx->mpam_readback_failures >= 1ULL,
               "P1-17: failed mpam_cpbm write keeps mpam_cgroups_mapped=false for retry");

        S2_CHK(chmod(cpbm_p, 0644) == 0, "P1-17: restore mpam_cpbm writable");
        apply_mpam_policy(ctx, PERF_STATE_INTERACTION);
        S2_CHK(ctx->mpam_cgroups_mapped && ctx->mpam_enabled_written &&
               ctx->last_mpam_bg_cpbm[0] != '\0',
               "P1-17: retry succeeds with verified readback and latches mpam_cgroups_mapped=true");

        /* 4-thread TSan concurrent serialization test on 2-step select+cpbm writes */
        pthread_t th[4];
        struct mpam_tsan_arg args[4];
        perf_ctx_t *wctxs[4];
        for (int i = 0; i < 4; i++) {
            wctxs[i] = (perf_ctx_t *)calloc(1U, sizeof(*wctxs[i]));
            S2_CHK(wctxs[i] != NULL && dijun_perf_daemon_init(wctxs[i], root) == 0,
                   "P1-17: init worker perf ctx");
            args[i].ctx = wctxs[i];
            args[i].id = i;
            args[i].ok_cnt = 0;
            S2_CHK(pthread_create(&th[i], NULL, mpam_tsan_worker, &args[i]) == 0,
                   "P1-17: spawn MPAM TSan thread");
        }
        for (int i = 0; i < 4; i++) {
            pthread_join(th[i], NULL);
            S2_CHK(args[i].ok_cnt == 40,
                   "P1-17: serialized 2-step select+cpbm readback passed 40/40 under 4-thread contention");
            dijun_perf_daemon_destroy(wctxs[i]);
            free(wctxs[i]);
        }
    }

    dijun_perf_daemon_destroy(ctx);
    free(ctx);
}

int main(int argc, char **argv)
{
    const char *env_tmp = getenv("DIJUN_TEST_TMPDIR");
    const char *base_tmp = (env_tmp && env_tmp[0]) ? env_tmp : ".build_tmp";
    const char *bsp_root = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    s2_mkdir_p(base_tmp);

    char tpl[PATH_MAX];
    snprintf(tpl, sizeof(tpl), "%s/r4p10_s2_suite_XXXXXX", base_tmp);
    char *wd = mkdtemp(tpl);
    if (!wd) {
        perror("mkdtemp");
        return 2;
    }

    int fd_before = s2_count_open_fds();

    int kt_pass = 0, kt_fail = 0;
    (void)s2_run_ktuner_night_aod_tests(wd, &kt_pass, &kt_fail);
    atomic_fetch_add(&g_s2_pass, kt_pass);
    atomic_fetch_add(&g_s2_fail, kt_fail);

    int su_pass = 0, su_fail = 0;
    (void)s2_run_seed_and_onemirror_tests(wd, bsp_root, &su_pass, &su_fail);
    atomic_fetch_add(&g_s2_pass, su_pass);
    atomic_fetch_add(&g_s2_fail, su_fail);

    test_s2_night_aod_doze(wd);
    test_s2_pps_txn_and_safety_tristate(wd);
    test_s2_cross_track_contract_a_and_bypass(wd);
    test_s2_watchdog_thermal_valid_and_gpu_fallback(wd);
    test_s2_walt_rtg_fas_mpam(wd);

    /* 6. R4P10-r2 P0-06 (14-key + /proc UID/state/render_tid) & P0-07/08 (batt zone + perf tz_valid_mask) */
    {
        char r2root[PATH_MAX];
        snprintf(r2root, sizeof(r2root), "%s/r2_p06_p07", wd);
        s2_setup_full_xring_sysroot(r2root);
        s2_write(r2root, "/proc/.verify_proc", "1\n");
        s2_write(r2root, "/proc/4321/status", "Name:\tgame\nState:\tR (running)\nUid:\t10100\t10100\t10100\t10100\n");
        char task_dir[PATH_MAX];
        snprintf(task_dir, sizeof(task_dir), "%s/proc/4321/task/4322", r2root);
        s2_mkdir_p(task_dir);

        perf_ctx_t *pctx = (perf_ctx_t *)calloc(1U, sizeof(*pctx));
        S2_CHK(pctx != NULL && dijun_perf_daemon_init(pctx, r2root) == 0, "R2 P0-06: init perf_daemon");
        w39_guard_config_t gcfg;
        memset(&gcfg, 0, sizeof(gcfg));
        snprintf(gcfg.sysroot, sizeof(gcfg.sysroot), "%s", r2root);
        gcfg.policy = W39_CHG_POLICY_NORMAL;
        gcfg.requested_max_ma = 2600;
        gcfg.auto_bypass_master = 0;
        s2_write(r2root, "/data/vendor/dijun/charging_policy.conf",
                 "policy_source=user\nnormal_bypass_enable=0\n");
        w39_guard_ctx_t gctx;
        w39_guard_snapshot_t sn;
        S2_CHK(w39_guard_init(&gctx, &gcfg) == W39_OK, "R2 P0-06: init pd_jeita_guard");

        /* Valid 14-key + matching /proc/4321 UID=10100 + task/4322 -> ACCEPTED */
        s2_emit_contract_a_game_bridge(r2root, k_test_boot_id, 90000ULL, 15000U,
                                       1U, "launch", 4321, 10100U, 4322, 60U, 120U, 2U, 1U, 60U);
        (void)dijun_perf_daemon_step(pctx, 90500ULL, true);
        S2_CHK(pctx->game_bridge_active, "R2 P0-06: perf_daemon accepts valid 14-key + /proc UID/task match");
        S2_CHK(w39_guard_step(&gctx, 90600LL, 90600ULL, &sn) == W39_OK && sn.thermal_game_bypass_active,
               "R2 P0-06: pd_jeita_guard accepts valid 14-key + /proc UID/task match");

        /* Missing mandatory key (uid omitted) -> REJECTED by both */
        s2_write(r2root, "/data/vendor/dijun/game_bridge.state",
                 "schema_version=1\nboot_id=12345678-9abc-4def-8123-456789abcdef\n"
                 "mono_ms=91000\nttl_ms=15000\nactive=1\nevent_type=launch\n"
                 "pid=4321\nrender_tid=4322\nmin_fps=60\nmax_fps=120\nperf_mode=2\n"
                 "game_bypass_enable=1\ngame_bypass_soc_min=60\n");
        (void)dijun_perf_daemon_step(pctx, 91500ULL, true);
        S2_CHK(!pctx->game_bridge_active, "R2 P0-06: perf_daemon rejects missing mandatory uid key");
        S2_CHK(w39_guard_step(&gctx, 91600LL, 91600ULL, &sn) == W39_OK && !sn.thermal_game_bypass_active,
               "R2 P0-06: pd_jeita_guard rejects missing mandatory uid key");

        /* UID mismatch in /proc/4321/status -> REJECTED by both */
        s2_write(r2root, "/proc/4321/status", "Name:\tgame\nState:\tR (running)\nUid:\t2000\t2000\t2000\t2000\n");
        s2_emit_contract_a_game_bridge(r2root, k_test_boot_id, 92000ULL, 15000U,
                                       1U, "launch", 4321, 10100U, 4322, 60U, 120U, 2U, 1U, 60U);
        (void)dijun_perf_daemon_step(pctx, 92500ULL, true);
        S2_CHK(!pctx->game_bridge_active, "R2 P0-06: perf_daemon rejects /proc UID mismatch");
        S2_CHK(w39_guard_step(&gctx, 92600LL, 92600ULL, &sn) == W39_OK && !sn.thermal_game_bypass_active,
               "R2 P0-06: pd_jeita_guard rejects /proc UID mismatch");

        /* Zombie state in /proc/4321/status -> REJECTED by both */
        s2_write(r2root, "/proc/4321/status", "Name:\tgame\nState:\tZ (zombie)\nUid:\t10100\t10100\t10100\t10100\n");
        s2_emit_contract_a_game_bridge(r2root, k_test_boot_id, 93000ULL, 15000U,
                                       1U, "launch", 4321, 10100U, 4322, 60U, 120U, 2U, 1U, 60U);
        (void)dijun_perf_daemon_step(pctx, 93500ULL, true);
        S2_CHK(!pctx->game_bridge_active, "R2 P0-06: perf_daemon rejects Zombie PID");
        S2_CHK(w39_guard_step(&gctx, 93600LL, 93600ULL, &sn) == W39_OK && !sn.thermal_game_bypass_active,
               "R2 P0-06: pd_jeita_guard rejects Zombie PID");

        /* Missing render_tid task membership -> REJECTED by both */
        s2_write(r2root, "/proc/4321/status", "Name:\tgame\nState:\tR (running)\nUid:\t10100\t10100\t10100\t10100\n");
        s2_emit_contract_a_game_bridge(r2root, k_test_boot_id, 94000ULL, 15000U,
                                       1U, "launch", 4321, 10100U, 9999, 60U, 120U, 2U, 1U, 60U);
        (void)dijun_perf_daemon_step(pctx, 94500ULL, true);
        S2_CHK(!pctx->game_bridge_active, "R2 P0-06: perf_daemon rejects non-member render_tid");
        S2_CHK(w39_guard_step(&gctx, 94600LL, 94600ULL, &sn) == W39_OK && !sn.thermal_game_bypass_active,
               "R2 P0-06: pd_jeita_guard rejects non-member render_tid");

        w39_guard_destroy(&gctx);
        dijun_perf_daemon_destroy(pctx);
        free(pctx);

        /* P0-07/08: thermd fails over when alive perf_daemon omits tz_valid_mask, AND when battery zone is missing */
        dijun_thermd_config_t tcfg;
        dijun_thermd_config_defaults(&tcfg);
        snprintf(tcfg.sysfs_root, sizeof(tcfg.sysfs_root), "%s", r2root);
        snprintf(tcfg.perf_status_path, sizeof(tcfg.perf_status_path), "%s/data/vendor/dijun/perf_daemon.status", r2root);
        snprintf(tcfg.status_path, sizeof(tcfg.status_path), "%s/data/vendor/thermal/thermd.status", r2root);
        snprintf(tcfg.ceiling_path, sizeof(tcfg.ceiling_path), "%s/data/vendor/dijun/thermal_ceiling.conf", r2root);
        tcfg.ceiling_mirror_path[0] = '\0';
        snprintf(tcfg.log_path, sizeof(tcfg.log_path), "%s/data/vendor/thermal/thermd.log", r2root);
        snprintf(tcfg.pid_path, sizeof(tcfg.pid_path), "%s/data/vendor/thermal/thermd.pid", r2root);
        tcfg.once_mode = true;
        tcfg.l05_watchdog_mode = true;
        tcfg.rise_debounce_ticks = 1U;
        tcfg.clear_debounce_ticks = 1U;

        dijun_thermd_ctx_t *tctx = (dijun_thermd_ctx_t *)calloc(1U, sizeof(*tctx));
        S2_CHK(tctx != NULL && dijun_thermd_init(tctx, &tcfg) == 0, "R2 P0-07: init thermd");
        s2_write(r2root, "/data/vendor/dijun/perf_daemon.status",
                 "boot_id=12345678-9abc-4def-8123-456789abcdef\n"
                 "perf_hb_mono_ms=100000\nperf_hb_ttl_ms=5000\nstate=INTERACTION\nscreen_on=1\n");
        S2_CHK(dijun_thermd_step(tctx, 101000ULL) >= 2 &&
               tctx->l05_failover_active &&
               strcmp(tctx->l05_failover_reason, "tz_invalid") == 0,
               "R2 P0-07: alive perf_daemon omitting tz_valid_mask triggers tz_invalid failover & L2 floor");
        dijun_thermd_destroy(tctx);
        free(tctx);

        /* Missing battery thermal zone (thermal_zone0) -> critical_tz_ok == false & L2 floor */
        char batt_t[PATH_MAX], batt_v[PATH_MAX];
        snprintf(batt_t, sizeof(batt_t), "%s/sys/class/thermal/thermal_zone0/type", r2root);
        snprintf(batt_v, sizeof(batt_v), "%s/sys/class/thermal/thermal_zone0/temp", r2root);
        (void)unlink(batt_t);
        (void)unlink(batt_v);
        tctx = (dijun_thermd_ctx_t *)calloc(1U, sizeof(*tctx));
        S2_CHK(tctx != NULL && dijun_thermd_init(tctx, &tcfg) == 0, "R2 P0-08: init thermd without battery tz");
        S2_CHK(dijun_thermd_step(tctx, 102000ULL) >= 2 &&
               !tctx->critical_tz_ok,
               "R2 P0-08: missing battery thermal zone forces critical_tz_ok=false & L2 safety floor");
        dijun_thermd_destroy(tctx);
        free(tctx);
    }

    int fd_after = s2_count_open_fds();
    S2_CHK(fd_before >= 0 && fd_before == fd_after, "fd_delta == 0");

    s2_rm_tree(wd);

    int tp = atomic_load(&g_s2_pass);
    int tf = atomic_load(&g_s2_fail);
    printf("TEST_R4P10_S2_POWER_THERMAL_SEED: pass=%d fail=%d fd_delta=%d\n",
           tp, tf, fd_after - fd_before);
    return (tf == 0) ? 0 : 1;
}
#endif
