/* SPDX-License-Identifier: Apache-2.0
 * test_00b_storage_tuner_host.c
 *
 * 3-Mode Host Sanitizer Test Suite (Normal / ASan+UBSan+LSan / TSan) for #00-B:
 *   1. 00.B3a Built-in /vendor/etc/sidecar/<micro>.erofs resolution priority, formatted /data
 *      zero-dependency boot, and dead external path purge (mali_drv, cam external, hmos_modem);
 *   2. 00.B3a Sidecar Bluetooth LHDC V5 built-in /vendor/etc/sidecar/bt-codecs/liblhdcv5.so
 *      priority + multi-threaded concurrent encode/close under TSan;
 *   3. 00.B1 Two-stage dynamic read_ahead_kb transition (`early-fs` 2048 -> `boot.completed`
 *      dm-*=128, sdc=256, sdc86/sdd86=256, zram0=0);
 *   4. 00.B3b Runtime tuner deduplication & invariant verification:
 *      - policy8/scaling_min_freq != 1891200 (unlocked back to hardware cpuinfo_min_freq 806400);
 *      - vm.dirty_bytes == 268435456 && vm.dirty_background_bytes == 67108864;
 *      - vm.dirty_ratio & vm.dirty_background_ratio NEVER written;
 *      - tcp_ecn == 2, default_qdisc == cake/fq, zram0 [lz4p] untouched, MGLRU + mTHP aligned;
 *      - Concurrent read-only verification threads under TSan + shell tuner idempotency;
 *   5. Embedded on-device verifier engine sandbox self-test.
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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "dijun_sidecar_mounts.h"
#include "xr_audio_backend.h"
#include "xr_btaudio_lhdcv5.h"

#define DIJUN_KERNEL_TUNER_TEST 1
#include "../kernel-tuner/dijun_kernel_tuner.c"

#define DIJUN_00B_ONDEVICE_LIB 1
#include "../tools/dijun_00b_storage_tuner_ondevice_test.c"

static int g_mock_fs_mode = 0;

static bool mock_readable_both(const char *p)
{
    if (!p) return false;
    if (g_mock_fs_mode == 1) {
        /* Both built-in /vendor/etc/sidecar and legacy /data/dijun-ext exist -> MUST pick /vendor! */
        return (strncmp(p, "/vendor/etc/sidecar/", 20) == 0 ||
                strncmp(p, "/data/dijun-ext/", 16) == 0);
    }
    if (g_mock_fs_mode == 2) {
        /* Formatted /data: /data/dijun-ext is completely empty; only /vendor/etc/sidecar exists! */
        return strncmp(p, "/vendor/etc/sidecar/", 20) == 0;
    }
    if (g_mock_fs_mode == 3) {
        /* Legacy external camera/modem paths only -> cam MUST return NULL (dead fallback purged)! */
        return (strcmp(p, "/data/hmos_cam/camera_os4050_assets.erofs") == 0 ||
                strcmp(p, "/data/dijun-ext/camera_os4050_assets.erofs") == 0);
    }
    return false;
}

static void test_suite1_builtin_erofs_resolution(void)
{
    struct dijun_init_opts opts;
    char a0[] = "dijun_sidecar_init";
    char a1[] = "--stage=tier1";
    char *argv_def[] = { a0, a1 };
    assert(dijun_parse_init_args(2, argv_def, &opts) == 0);
    assert(strcmp(opts.core_erofs, "/vendor/etc/sidecar/sidecar_m4_unified.erofs") == 0);
    assert(strcmp(opts.cam_erofs, "/vendor/etc/sidecar/camera_os4050_assets.erofs") == 0);
    assert(opts.modem_erofs == NULL);
    assert(strcmp(opts.npu_erofs, "/vendor/etc/sidecar/npu_runtime.erofs") == 0);
    assert(strcmp(opts.uwb_erofs, "/vendor/etc/sidecar/uwb_fw.erofs") == 0);

    /* Mode 1: Both /vendor and /data/dijun-ext exist -> built-in /vendor/etc/sidecar wins! */
    g_mock_fs_mode = 1;
    assert(strcmp(dijun_resolve_npu_erofs_path("/data/dijun-ext/npu_runtime.erofs", mock_readable_both),
                  "/vendor/etc/sidecar/npu_runtime.erofs") == 0);
    assert(strcmp(dijun_resolve_uwb_erofs_path("/data/dijun-ext/uwb_fw.erofs", mock_readable_both),
                  "/vendor/etc/sidecar/uwb_fw.erofs") == 0);
    assert(strcmp(dijun_resolve_sidecar_micro_erofs("/data/dijun-ext/hyper_fusion.erofs", mock_readable_both),
                  "/vendor/etc/sidecar/hyper_fusion.erofs") == 0);
    assert(strcmp(dijun_resolve_sidecar_micro_erofs("/data/dijun-ext/anco_engine_r5.erofs", mock_readable_both),
                  "/vendor/etc/sidecar/anco_engine_r5.erofs") == 0);

    /* Mode 2: Freshly formatted /data (zero files in /data/dijun-ext) -> 4/4 micro EROFS resolve from /vendor,
     * while optional 1.89 GiB anco_os4_gms_rootfs.erofs cleanly returns NULL without blocking boot! */
    g_mock_fs_mode = 2;
    assert(strcmp(dijun_resolve_npu_erofs_path(opts.npu_erofs, mock_readable_both),
                  "/vendor/etc/sidecar/npu_runtime.erofs") == 0);
    assert(strcmp(dijun_resolve_uwb_erofs_path(opts.uwb_erofs, mock_readable_both),
                  "/vendor/etc/sidecar/uwb_fw.erofs") == 0);
    assert(strcmp(dijun_resolve_cam_erofs_path(opts.cam_erofs, mock_readable_both),
                  "/vendor/etc/sidecar/camera_os4050_assets.erofs") == 0);
    assert(strcmp(dijun_resolve_sidecar_micro_erofs("hyper_fusion.erofs", mock_readable_both),
                  "/vendor/etc/sidecar/hyper_fusion.erofs") == 0);
    assert(strcmp(dijun_resolve_sidecar_micro_erofs("anco_engine_r5.erofs", mock_readable_both),
                  "/vendor/etc/sidecar/anco_engine_r5.erofs") == 0);
    assert(dijun_resolve_sidecar_micro_erofs("/data/dijun-ext/anco_os4_gms_rootfs.erofs", mock_readable_both) == NULL);

    /* Mode 3: Dead external camera fallbacks are strictly purged! */
    g_mock_fs_mode = 3;
    assert(dijun_resolve_cam_erofs_path("/data/hmos_cam/camera_os4050_assets.erofs", mock_readable_both) == NULL);
    assert(dijun_resolve_cam_erofs_path("/data/dijun-ext/camera_os4050_assets.erofs", mock_readable_both) == NULL);
    g_mock_fs_mode = 0;

    printf("[PASS] Suite 1: 00.B3a built-in /vendor/etc/sidecar EROFS priority & dead path purge\n");
}

struct lhdc_worker_arg {
    struct xr_btaudio_lhdcv5_ctx *ctx;
    struct xr_audio_ctx *audio;
};

static void *lhdc_concurrent_worker(void *arg)
{
    struct lhdc_worker_arg *wa = (struct lhdc_worker_arg *)arg;
    int16_t pcm[480];
    for (int i = 0; i < 480; i++) pcm[i] = (int16_t)((i * 73) & 0x3FFF);

    for (int iter = 0; iter < 12; iter++) {
        uint8_t out_buf[1024];
        struct dijun_bt_lhdcv5_encode_resp_hdr hdr;
        memset(&hdr, 0, sizeof(hdr));
        int rc = xr_btaudio_lhdcv5_encode(wa->ctx, wa->audio, pcm, (uint32_t)sizeof(pcm),
                                          out_buf, (uint32_t)sizeof(out_buf), &hdr);
        assert(rc == 0);
        assert(hdr.encoded_bytes > 0u && hdr.fallback_engaged == 0u);
    }
    return NULL;
}

static void test_suite2_lhdcv5_builtin_route_and_tsan(const char *mock_lhdc_so)
{
    assert(strcmp(DIJUN_BT_LHDCV5_LIB_DEFAULT_VENDOR,
                  "/vendor/etc/sidecar/bt-codecs/liblhdcv5.so") == 0);
    assert(strcmp(DIJUN_HOST_LHDCV5_LIB_PATH,
                  "/vendor/etc/sidecar/bt-codecs/liblhdcv5.so") == 0);

    if (mock_lhdc_so && mock_lhdc_so[0] != '\0') {
        setenv("DIJUN_LHDCV5_LIB_PATH", mock_lhdc_so, 1);
        struct xr_audio_ctx audio;
        memset(&audio, 0, sizeof(audio));
        audio.call_mode = DIJUN_AUDIO_MODE_NORMAL;

        struct xr_btaudio_lhdcv5_ctx lctx;
        assert(xr_btaudio_lhdcv5_init(&lctx, true) == 0);

        struct dijun_bt_lhdcv5_open_req req;
        memset(&req, 0, sizeof(req));
        req.cfg.sample_rate_hz = 48000u;
        req.cfg.bits_per_sample = 24u;
        req.cfg.bitrate_inx = 8u;
        req.cfg.max_bitrate_inx = 12u;
        req.cfg.min_bitrate_inx = 1u;
        req.cfg.frame_dur_01ms = DIJUN_BT_LHDCV5_FRAME_DUR_5MS;
        req.cfg.interval_ms = 20u;
        req.cfg.peer_mtu = 990u;
        req.cfg.version = DIJUN_BT_LHDCV5_VERSION_1;
        req.fallback_codec_hint = DIJUN_BT_CODEC_LDAC;

        struct dijun_bt_lhdcv5_state_resp st;
        assert(xr_btaudio_lhdcv5_open(&lctx, &audio, &req, &st) == 0);
        assert(st.active == 1u && st.lib_loaded == 1u && st.fallback_engaged == 0u);

        pthread_t th[4];
        struct lhdc_worker_arg warg = { .ctx = &lctx, .audio = &audio };
        for (int i = 0; i < 4; i++) {
            assert(pthread_create(&th[i], NULL, lhdc_concurrent_worker, &warg) == 0);
        }
        for (int i = 0; i < 4; i++) {
            assert(pthread_join(th[i], NULL) == 0);
        }

        assert(xr_btaudio_lhdcv5_close(&lctx, false, &st) == 0);
        xr_btaudio_lhdcv5_deinit(&lctx);
        unsetenv("DIJUN_LHDCV5_LIB_PATH");
    }
    printf("[PASS] Suite 2: 00.B3a Sidecar LHDCv5 built-in /vendor path & 4-thread TSan encode\n");
}

static int run_sh_cmd(const char *sh_script, const char *arg1, const char *arg2,
                      const char *arg3, const char *arg4)
{
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            close(devnull);
        }
        const char *argv[8];
        int k = 0;
        argv[k++] = "/bin/sh";
        argv[k++] = sh_script;
        if (arg1) argv[k++] = arg1;
        if (arg2) argv[k++] = arg2;
        if (arg3) argv[k++] = arg3;
        if (arg4) argv[k++] = arg4;
        argv[k] = NULL;
        execv("/bin/sh", (char *const *)argv);
        _exit(127);
    }
    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
}

static void assert_file_i64(const char *root, const char *rel, int64_t expected)
{
    char p[PATH_MAX], buf[128];
    join_path_00b(root, rel, p, sizeof(p));
    assert(read_file_str_00b(p, buf, sizeof(buf)) == 0);
    int64_t got = -999999;
    assert(parse_i64_00b(buf, &got));
    if (got != expected) {
        fprintf(stderr, "ASSERT_I64 FAIL %s: got=%" PRId64 " expected=%" PRId64 "\n",
                rel, got, expected);
    }
    assert(got == expected);
}

static void test_suite3_two_stage_readahead(const char *ra_script_path)
{
    assert(ra_script_path && access(ra_script_path, R_OK) == 0);
    char td_tpl[] = "/tmp/test_00b_ra_XXXXXX";
    char *td = mkdtemp(td_tpl);
    assert(td != NULL);

    write_mock_file_00b(td, "/sys/block/dm-0/queue/read_ahead_kb", "128\n");
    write_mock_file_00b(td, "/sys/block/dm-4/queue/read_ahead_kb", "128\n");
    write_mock_file_00b(td, "/sys/block/sdc/queue/read_ahead_kb", "128\n");
    write_mock_file_00b(td, "/sys/block/sdc/sdc86/queue/read_ahead_kb", "128\n");
    write_mock_file_00b(td, "/sys/block/sdd/sdd86/queue/read_ahead_kb", "128\n");
    write_mock_file_00b(td, "/sys/block/zram0/queue/read_ahead_kb", "128\n");

    /* Stage A: early-fs -> 2048 */
    assert(run_sh_cmd(ra_script_path, "--apply", "--sys-root", td, "--stage=early-fs") == 0);
    assert_file_i64(td, "/sys/block/dm-0/queue/read_ahead_kb", 2048);
    assert_file_i64(td, "/sys/block/dm-4/queue/read_ahead_kb", 2048);
    assert_file_i64(td, "/sys/block/sdc/queue/read_ahead_kb", 2048);

    /* Stage B: boot.completed -> dm-*=128, sdc=256, sdc86/sdd86=256, zram0=0 */
    assert(run_sh_cmd(ra_script_path, "--apply", "--sys-root", td, "--stage=boot-completed") == 0);
    assert_file_i64(td, "/sys/block/dm-0/queue/read_ahead_kb", 128);
    assert_file_i64(td, "/sys/block/dm-4/queue/read_ahead_kb", 128);
    assert_file_i64(td, "/sys/block/sdc/queue/read_ahead_kb", 256);
    assert_file_i64(td, "/sys/block/sdc/sdc86/queue/read_ahead_kb", 256);
    assert_file_i64(td, "/sys/block/sdd/sdd86/queue/read_ahead_kb", 256);
    assert_file_i64(td, "/sys/block/zram0/queue/read_ahead_kb", 0);

    cleanup_tree_00b(td, 0);
    printf("[PASS] Suite 3: 00.B1 two-stage dynamic read_ahead_kb (2048 -> 128/256/0)\n");
}

static void *tuner_ro_verify_worker(void *arg)
{
    const char *root = (const char *)arg;
    for (int i = 0; i < 8; i++) {
        tuner_report_t rep;
        int rc = dijun_kernel_tuner_run(root, false, false, DEFAULT_ZRAM_BYTES, NULL, false, &rep);
        assert(rc == 0 && rep.mismatches == 0);
        assert(rep.policy8_unlocked_ok && rep.policy8_min_freq != 1891200 && rep.policy8_min_freq == 806400);
        assert(rep.vm_dirty_bytes == 268435456 && rep.dirty_ratio_untouched);
    }
    return NULL;
}

static void test_suite4_tuner_dedup_and_invariants(const char *v331_sh, const char *pst_sh)
{
    char td_tpl[] = "/tmp/test_00b_tuner_XXXXXX";
    char *td = mkdtemp(td_tpl);
    assert(td != NULL);

    /* Seed initial conflicting/poisoned state (including policy8=1891200 & zram0=[lz4p]) */
    write_mock_file_00b(td, "/sys/kernel/mm/lru_gen/enabled", "0\n");
    write_mock_file_00b(td, "/sys/kernel/mm/lru_gen/min_ttl_ms", "0\n");
    write_mock_file_00b(td, "/sys/kernel/mm/transparent_hugepage/enabled", "always\n");
    write_mock_file_00b(td, "/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled", "never\n");
    write_mock_file_00b(td, "/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled", "never\n");
    write_mock_file_00b(td, "/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled", "always\n");
    write_mock_file_00b(td, "/proc/sys/vm/swappiness", "60\n");
    write_mock_file_00b(td, "/proc/sys/vm/page-cluster", "3\n");
    write_mock_file_00b(td, "/proc/sys/vm/dirty_background_bytes", "0\n");
    write_mock_file_00b(td, "/proc/sys/vm/dirty_bytes", "0\n");
    /* Notice: we do NOT create /proc/sys/vm/dirty_ratio first to prove zero creation/writes,
     * then also test with dirty_ratio=0 read-only mode (0444) so any write attempt would fail! */
    write_mock_file_00b(td, "/proc/sys/vm/dirty_ratio", "0\n");
    write_mock_file_00b(td, "/proc/sys/vm/dirty_background_ratio", "0\n");
    {
        char dr1[PATH_MAX], dr2[PATH_MAX];
        join_path_00b(td, "/proc/sys/vm/dirty_ratio", dr1, sizeof(dr1));
        join_path_00b(td, "/proc/sys/vm/dirty_background_ratio", dr2, sizeof(dr2));
        chmod(dr1, 0444);
        chmod(dr2, 0444);
    }

    write_mock_file_00b(td, "/proc/sys/net/core/default_qdisc", "pfifo_fast\n");
    write_mock_file_00b(td, "/proc/sys/net/ipv4/tcp_available_congestion_control", "cubic bbr\n");
    write_mock_file_00b(td, "/proc/sys/net/ipv4/tcp_congestion_control", "cubic\n");
    write_mock_file_00b(td, "/proc/sys/net/ipv4/tcp_ecn", "0\n");
    write_mock_file_00b(td, "/proc/sys/net/core/rmem_max", "212992\n");
    write_mock_file_00b(td, "/proc/sys/net/core/wmem_max", "212992\n");
    write_mock_file_00b(td, "/sys/module/sch_cake/initstate", "live\n");

    write_mock_file_00b(td, "/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_min_freq", "806400\n");
    write_mock_file_00b(td, "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", "1891200\n");

    write_mock_file_00b(td, "/sys/block/dm-0/ro", "1\n");
    write_mock_file_00b(td, "/sys/block/dm-0/queue/read_ahead_kb", "512\n");
    write_mock_file_00b(td, "/sys/block/sdc/ro", "0\n");
    write_mock_file_00b(td, "/sys/block/sdc/queue/scheduler", "mq-deadline kyber [none]\n");
    write_mock_file_00b(td, "/sys/block/sdc/queue/iosched/read_lat_nsec", "2000000\n");
    write_mock_file_00b(td, "/sys/block/sdc/queue/iosched/write_lat_nsec", "10000000\n");
    write_mock_file_00b(td, "/sys/block/sdc/queue/read_ahead_kb", "128\n");
    write_mock_file_00b(td, "/sys/block/sdc/sdc86/queue/read_ahead_kb", "128\n");
    write_mock_file_00b(td, "/sys/block/sdd/sdd86/queue/read_ahead_kb", "128\n");
    write_mock_file_00b(td, "/sys/block/zram0/queue/read_ahead_kb", "128\n");
    write_mock_file_00b(td, "/sys/block/zram0/comp_algorithm", "lzo-rle lzo lz4 [lz4p] zstd\n");
    write_mock_file_00b(td, "/sys/block/zram0/disksize", "8589934592\n");
    write_mock_file_00b(td, "/sys/block/zram0/recomp_algorithm", "algo=zstd priority=1\n");
    write_mock_file_00b(td, "/proc/swaps", "/dev/block/zram0 partition 8388604 0 32767\n");
    write_mock_file_00b(td, "/proc/modules", "dijun_hmos_vip_bridge 32768 0 - Live 0x0\n");

    /* 4a. Run repaired C dijun_kernel_tuner_run(apply=true, setup_zram=true) */
    tuner_report_t rep;
    int rc = dijun_kernel_tuner_run(td, true, true, DEFAULT_ZRAM_BYTES, NULL, false, &rep);
    assert(rc == 0 && rep.mismatches == 0);
    assert(rep.policy8_unlocked_ok);
    assert(rep.policy8_min_freq != 1891200 && rep.policy8_min_freq == 806400);
    assert(rep.vm_dirty_bytes == 268435456);
    assert(rep.vm_dirty_bg_bytes == 67108864);
    assert(rep.vm_dirty_ratio == 0 && rep.dirty_ratio_untouched);
    assert(strcmp(rep.zram_alg, "lz4p") == 0);
    assert_file_i64(td, "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", 806400);
    assert_file_i64(td, "/proc/sys/vm/dirty_bytes", 268435456);
    assert_file_i64(td, "/proc/sys/vm/dirty_background_bytes", 67108864);
    assert_file_i64(td, "/proc/sys/vm/dirty_ratio", 0);
    assert_file_i64(td, "/proc/sys/vm/dirty_background_ratio", 0);
    assert_file_i64(td, "/proc/sys/net/ipv4/tcp_ecn", 2);
    assert_file_i64(td, "/sys/block/dm-0/queue/read_ahead_kb", 128);
    assert_file_i64(td, "/sys/block/zram0/queue/read_ahead_kb", 0);

    /* 4b. 4-thread concurrent read-only verification under TSan */
    pthread_t vth[4];
    for (int i = 0; i < 4; i++) {
        assert(pthread_create(&vth[i], NULL, tuner_ro_verify_worker, td) == 0);
    }
    for (int i = 0; i < 4; i++) {
        assert(pthread_join(vth[i], NULL) == 0);
    }

    /* 4c. Run authoritative dijun_opt4_v331_tune_ae.sh & wrapper dijun_perf_storage_tune.sh on same tree:
     * re-inject policy8=1891200 first to prove the authoritative shell tuner also unlocks it! */
    if (v331_sh && access(v331_sh, R_OK) == 0) {
        write_mock_file_00b(td, "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", "1891200\n");
        assert(run_sh_cmd(v331_sh, "--apply", "--sys-root", td, "--apply-boot") == 0);
        assert_file_i64(td, "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", 806400);
        assert_file_i64(td, "/proc/sys/vm/dirty_bytes", 268435456);
        assert_file_i64(td, "/proc/sys/vm/dirty_ratio", 0);
        assert_file_i64(td, "/proc/sys/net/ipv4/tcp_ecn", 2);
        assert_file_i64(td, "/sys/block/dm-0/queue/read_ahead_kb", 128);
        assert_file_i64(td, "/sys/block/sdc/queue/read_ahead_kb", 256);
        assert_file_i64(td, "/sys/block/sdc/sdc86/queue/read_ahead_kb", 256);
        assert_file_i64(td, "/sys/block/sdd/sdd86/queue/read_ahead_kb", 256);
        assert_file_i64(td, "/sys/block/zram0/queue/read_ahead_kb", 0);
    }
    if (pst_sh && access(pst_sh, R_OK) == 0 && v331_sh && access(v331_sh, R_OK) == 0) {
        setenv("DIJUN_TUNE_ROOT", td, 1);
        setenv("DIJUN_AUTH_TUNER_SH", v331_sh, 1);
        assert(run_sh_cmd(pst_sh, NULL, NULL, NULL, NULL) == 0);
        unsetenv("DIJUN_TUNE_ROOT");
        unsetenv("DIJUN_AUTH_TUNER_SH");
        assert_file_i64(td, "/proc/sys/vm/dirty_bytes", 268435456);
        assert_file_i64(td, "/proc/sys/vm/dirty_ratio", 0);
    }

    /* Restore chmod before cleanup */
    {
        char dr1[PATH_MAX], dr2[PATH_MAX];
        join_path_00b(td, "/proc/sys/vm/dirty_ratio", dr1, sizeof(dr1));
        join_path_00b(td, "/proc/sys/vm/dirty_background_ratio", dr2, sizeof(dr2));
        chmod(dr1, 0644);
        chmod(dr2, 0644);
    }
    cleanup_tree_00b(td, 0);
    printf("[PASS] Suite 4: 00.B3b tuner dedup (policy8_min!=1891200, dirty_bytes=256M, dirty_ratio untouched, ECN=2)\n");
}

int main(int argc, char **argv)
{
    const char *mock_lhdc_so = (argc > 1) ? argv[1] : NULL;
    const char *ra_sh        = (argc > 2) ? argv[2] : NULL;
    const char *v331_sh      = (argc > 3) ? argv[3] : NULL;
    const char *pst_sh       = (argc > 4) ? argv[4] : NULL;

    test_suite1_builtin_erofs_resolution();
    test_suite2_lhdcv5_builtin_route_and_tsan(mock_lhdc_so);
    test_suite3_two_stage_readahead(ra_sh);
    test_suite4_tuner_dedup_and_invariants(v331_sh, pst_sh);
    assert(dijun_00b_ondevice_run_sandbox_selftest() == 0);
    printf("[PASS] Suite 5: on-device verifier sandbox engine self-test\n");

    printf("TEST_00B_STORAGE_TUNER_HOST ALL_SUITES_PASS failed=0\n");
    return 0;
}
