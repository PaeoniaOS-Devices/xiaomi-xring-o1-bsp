/* SPDX-License-Identifier: Apache-2.0
 * dijun_00b_storage_tuner_ondevice_test.c
 *
 * Dedicated ARM64 OHOS musl on-device & sandbox verifier for #00-B:
 *   1. Built-in /vendor/etc/sidecar/{npu_runtime,uwb_fw,hyper_fusion,anco_engine_r5}.erofs
 *      and /vendor/etc/sidecar/bt-codecs/liblhdcv5.so readability & direct mount presence;
 *   2. Zero /data/dijun-ext hard boot dependency (passes cleanly on empty/formatted /data,
 *      and verifies init.dijun.m4.cfg carries zero dead /data/hmos_modem or external uwb flags);
 *   3. Two-stage read_ahead_kb contract (steady-state dm-*=128, sdc=256, sdc86/sdd86=256, zram0=0;
 *      or early-fs dm-*=2048, sdc=2048 under --expect-early-ra);
 *   4. Cortex-X925 policy8/scaling_min_freq < 1891200 (1.89 GHz standby lock poison eliminated);
 *   5. VM writeback non-conflict: dirty_bytes == 268435456 && dirty_ratio == 0
 *      (plus dirty_background_bytes == 67108864);
 *   6. ZRAM0 [lz4p] active + MGLRU lru_gen/enabled (0x0007/0x0003) + min_ttl_ms == 1000 + tcp_ecn == 2.
 *
 * Strictly zero abort() / assert() / fchmod() / __emutls symbols for OHOS musl ELF gate compliance.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define ONDEV_POLICY8_POISON_KHZ   1891200LL
#define ONDEV_DIRTY_BYTES_EXP      268435456LL
#define ONDEV_DIRTY_BG_BYTES_EXP   67108864LL

struct dijun_00b_verify_ctx {
    uint32_t total;
    uint32_t passed;
    uint32_t failed;
    bool quiet;
};

static void record_chk(struct dijun_00b_verify_ctx *ctx, bool ok, const char *name, const char *detail)
{
    if (!ctx) return;
    ctx->total++;
    if (ok) {
        ctx->passed++;
        if (!ctx->quiet) {
            printf("[PASS] %s (%s)\n", name, detail ? detail : "ok");
        }
    } else {
        ctx->failed++;
        printf("[FAIL] %s (%s)\n", name, detail ? detail : "mismatch");
    }
}

static void join_path_00b(const char *root, const char *rel, char *out, size_t cap)
{
    if (!root || root[0] == '\0' || strcmp(root, "/") == 0) {
        snprintf(out, cap, "%s", rel);
    } else {
        size_t rlen = strlen(root);
        while (rlen > 1 && root[rlen - 1] == '/') rlen--;
        snprintf(out, cap, "%.*s%s", (int)rlen, root, rel);
    }
}

static int read_file_str_00b(const char *path, char *buf, size_t cap)
{
    if (!path || !buf || cap == 0) return -EINVAL;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) {
        buf[0] = '\0';
        return -errno;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }
    return 0;
}

static bool parse_i64_00b(const char *s, int64_t *out)
{
    if (!s || !s[0] || !out) return false;
    while (*s == ' ' || *s == '\t') s++;
    errno = 0;
    char *end = NULL;
    long long v = strtoll(s, &end, 0);
    if (errno != 0 || end == s) return false;
    *out = (int64_t)v;
    return true;
}

static bool reg_file_nonempty_00b(const char *path)
{
    struct stat st;
    if (!path || stat(path, &st) != 0) return false;
    return S_ISREG(st.st_mode) && st.st_size > 0 && access(path, R_OK) == 0;
}

int dijun_00b_verify_root(const char *root, bool expect_early_ra, bool require_mounts,
                          struct dijun_00b_verify_ctx *out_ctx)
{
    struct dijun_00b_verify_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (out_ctx) ctx.quiet = out_ctx->quiet;

    /* 1. Built-in /vendor/etc/sidecar/<micro>.erofs & bt-codecs/liblhdcv5.so presence */
    static const char *const k_builtin_assets[] = {
        "/vendor/etc/sidecar/npu_runtime.erofs",
        "/vendor/etc/sidecar/uwb_fw.erofs",
        "/vendor/etc/sidecar/hyper_fusion.erofs",
        "/vendor/etc/sidecar/anco_engine_r5.erofs",
        "/vendor/etc/sidecar/bt-codecs/liblhdcv5.so",
    };
    for (size_t i = 0; i < sizeof(k_builtin_assets) / sizeof(k_builtin_assets[0]); i++) {
        char p[PATH_MAX];
        join_path_00b(root, k_builtin_assets[i], p, sizeof(p));
        record_chk(&ctx, reg_file_nonempty_00b(p), "builtin_asset_present", k_builtin_assets[i]);
    }

    /* Optional /proc/mounts check for direct erofs mount presence */
    char mnts_p[PATH_MAX], mnts_buf[16384];
    join_path_00b(root, "/proc/mounts", mnts_p, sizeof(mnts_p));
    if (read_file_str_00b(mnts_p, mnts_buf, sizeof(mnts_buf)) == 0) {
        if (require_mounts) {
            bool hf_ok = (strstr(mnts_buf, "/mnt/hyper_fusion erofs") != NULL);
            bool ae_ok = (strstr(mnts_buf, "/mnt/anco_ext erofs") != NULL);
            record_chk(&ctx, hf_ok, "mount_hyper_fusion_erofs", "/mnt/hyper_fusion");
            record_chk(&ctx, ae_ok, "mount_anco_engine_erofs", "/mnt/anco_ext");
        }
        bool no_dead_mali = (strstr(mnts_buf, "mali_drv.erofs") == NULL);
        record_chk(&ctx, no_dead_mali, "zero_dead_mali_drv_mount", "mali_drv.erofs absent");
    }

    /* 2. Zero /data/dijun-ext hard boot dependency in declarative init.dijun.sidecar.cfg / legacy m4.cfg */
    char cfg_sc_p[PATH_MAX], cfg_m4_p[PATH_MAX];
    join_path_00b(root, "/vendor/etc/init/init.dijun.sidecar.cfg", cfg_sc_p, sizeof(cfg_sc_p));
    join_path_00b(root, "/vendor/etc/init/init.dijun.m4.cfg", cfg_m4_p, sizeof(cfg_m4_p));
    const char *active_cfg_p = (access(cfg_sc_p, R_OK) == 0) ? cfg_sc_p : cfg_m4_p;
    int cfd = open(active_cfg_p, O_RDONLY | O_CLOEXEC);
    if (cfd >= 0) {
        char *cbuf = (char *)calloc(1u, 65536u);
        if (cbuf) {
            ssize_t cn = read(cfd, cbuf, 65535u);
            if (cn > 0) {
                cbuf[cn] = '\0';
                bool clean_cfg = (strstr(cbuf, "hmos_modem_m6.erofs") == NULL &&
                                  strstr(cbuf, "--uwb-erofs=/data/dijun-ext/uwb_fw.erofs") == NULL &&
                                  strstr(cbuf, "/vendor/etc/sidecar/uwb_fw.erofs") != NULL &&
                                  strstr(cbuf, "/vendor/etc/sidecar/npu_runtime.erofs") != NULL);
                if (active_cfg_p == cfg_sc_p && access(cfg_m4_p, R_OK) == 0) {
                    char m4_buf[4096];
                    if (read_file_str_00b(cfg_m4_p, m4_buf, sizeof(m4_buf)) == 0) {
                        if (strstr(m4_buf, "hmos_modem_m6.erofs") != NULL ||
                            strstr(m4_buf, "--uwb-erofs=/data/dijun-ext/uwb_fw.erofs") != NULL) {
                            clean_cfg = false;
                        }
                    }
                }
                record_chk(&ctx, clean_cfg, "init_cfg_zero_data_ext_dep", "builtin sidecar erofs wired");
            }
            free(cbuf);
        }
        close(cfd);
    }

    /* 3. Read-ahead contract: dm-*, sdc, sdc86/sdd86, zram0 */
    char blk_dir[PATH_MAX], vbuf[128];
    join_path_00b(root, "/sys/block", blk_dir, sizeof(blk_dir));
    int64_t exp_dm_ra = expect_early_ra ? 2048LL : 128LL;
    int64_t exp_sdc_ra = expect_early_ra ? 2048LL : 256LL;

    DIR *bd = opendir(blk_dir);
    uint32_t dm_seen = 0, dm_bad = 0;
    if (bd) {
        struct dirent *de;
        while ((de = readdir(bd)) != NULL) {
            if (strncmp(de->d_name, "dm-", 3) != 0) continue;
            char rap[PATH_MAX];
            snprintf(rap, sizeof(rap), "%s/%s/queue/read_ahead_kb", blk_dir, de->d_name);
            int64_t val = -1;
            if (read_file_str_00b(rap, vbuf, sizeof(vbuf)) == 0 && parse_i64_00b(vbuf, &val)) {
                dm_seen++;
                if (val != exp_dm_ra) dm_bad++;
            }
        }
        closedir(bd);
    }
    char dm_detail[96];
    snprintf(dm_detail, sizeof(dm_detail), "dm_seen=%u dm_bad=%u exp=%" PRId64, dm_seen, dm_bad, exp_dm_ra);
    record_chk(&ctx, dm_seen > 0 && dm_bad == 0, "dm_erofs_read_ahead_kb", dm_detail);

    char sdc_ra_p[PATH_MAX];
    join_path_00b(root, "/sys/block/sdc/queue/read_ahead_kb", sdc_ra_p, sizeof(sdc_ra_p));
    int64_t sdc_ra = -1;
    bool sdc_ok = (read_file_str_00b(sdc_ra_p, vbuf, sizeof(vbuf)) == 0 &&
                   parse_i64_00b(vbuf, &sdc_ra) && sdc_ra == exp_sdc_ra);
    snprintf(dm_detail, sizeof(dm_detail), "got=%" PRId64 " exp=%" PRId64, sdc_ra, exp_sdc_ra);
    record_chk(&ctx, sdc_ok, "sdc_read_ahead_kb", dm_detail);

    if (!expect_early_ra) {
        static const char *const k_ud_ra[] = {
            "/sys/block/sdc/sdc86/queue/read_ahead_kb",
            "/sys/class/block/sdc86/queue/read_ahead_kb",
            "/sys/block/sdd/sdd86/queue/read_ahead_kb",
            "/sys/class/block/sdd86/queue/read_ahead_kb",
        };
        for (size_t i = 0; i < sizeof(k_ud_ra) / sizeof(k_ud_ra[0]); i++) {
            char up[PATH_MAX];
            join_path_00b(root, k_ud_ra[i], up, sizeof(up));
            int64_t ura = -1;
            if (read_file_str_00b(up, vbuf, sizeof(vbuf)) == 0 && parse_i64_00b(vbuf, &ura)) {
                snprintf(dm_detail, sizeof(dm_detail), "%s=%" PRId64, k_ud_ra[i], ura);
                record_chk(&ctx, ura == 256LL, "userdata_part_read_ahead_kb", dm_detail);
            }
        }

        char zr_ra_p[PATH_MAX];
        join_path_00b(root, "/sys/block/zram0/queue/read_ahead_kb", zr_ra_p, sizeof(zr_ra_p));
        int64_t zra = -1;
        bool zra_ok = (read_file_str_00b(zr_ra_p, vbuf, sizeof(vbuf)) == 0 &&
                       parse_i64_00b(vbuf, &zra) && zra == 0LL);
        snprintf(dm_detail, sizeof(dm_detail), "zram0_ra=%" PRId64, zra);
        record_chk(&ctx, zra_ok, "zram0_read_ahead_zero", dm_detail);
    }

    /* 4. Cortex-X925 policy8/scaling_min_freq unlocked to hardware cpuinfo_min_freq */
    char p8_p[PATH_MAX], p8_hw_p[PATH_MAX];
    join_path_00b(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", p8_p, sizeof(p8_p));
    join_path_00b(root, "/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_min_freq", p8_hw_p, sizeof(p8_hw_p));
    int64_t p8_min = -1, p8_hw_min = -1;
    bool have_hw_min = (read_file_str_00b(p8_hw_p, vbuf, sizeof(vbuf)) == 0 &&
                        parse_i64_00b(vbuf, &p8_hw_min) && p8_hw_min > 0);
    bool have_cur_min = (read_file_str_00b(p8_p, vbuf, sizeof(vbuf)) == 0 &&
                         parse_i64_00b(vbuf, &p8_min) && p8_min > 0);
    bool p8_ok = have_cur_min && (have_hw_min ? (p8_min <= p8_hw_min) : (p8_min < ONDEV_POLICY8_POISON_KHZ));
    if (have_hw_min) {
        snprintf(dm_detail, sizeof(dm_detail), "policy8_min=%" PRId64 " hw_min=%" PRId64, p8_min, p8_hw_min);
    } else {
        snprintf(dm_detail, sizeof(dm_detail), "policy8_min=%" PRId64 " (<1891200)", p8_min);
    }
    record_chk(&ctx, p8_ok, "policy8_x925_min_freq_unlocked", dm_detail);

    /* 5. dirty_bytes == 268435456 && dirty_ratio == 0 */
    char db_p[PATH_MAX], dbb_p[PATH_MAX], dr_p[PATH_MAX];
    join_path_00b(root, "/proc/sys/vm/dirty_bytes", db_p, sizeof(db_p));
    join_path_00b(root, "/proc/sys/vm/dirty_background_bytes", dbb_p, sizeof(dbb_p));
    join_path_00b(root, "/proc/sys/vm/dirty_ratio", dr_p, sizeof(dr_p));
    int64_t db_v = -1, dbb_v = -1, dr_v = -1;
    bool db_ok = (read_file_str_00b(db_p, vbuf, sizeof(vbuf)) == 0 &&
                  parse_i64_00b(vbuf, &db_v) && db_v == ONDEV_DIRTY_BYTES_EXP);
    bool dbb_ok = (read_file_str_00b(dbb_p, vbuf, sizeof(vbuf)) == 0 &&
                   parse_i64_00b(vbuf, &dbb_v) && dbb_v == ONDEV_DIRTY_BG_BYTES_EXP);
    bool dr_ok = (read_file_str_00b(dr_p, vbuf, sizeof(vbuf)) == 0 &&
                  parse_i64_00b(vbuf, &dr_v) && dr_v == 0LL);
    snprintf(dm_detail, sizeof(dm_detail), "dirty_bytes=%" PRId64 " bg=%" PRId64 " dirty_ratio=%" PRId64,
             db_v, dbb_v, dr_v);
    record_chk(&ctx, db_ok && dbb_ok && dr_ok, "vm_dirty_bytes_256m_ratio_zero", dm_detail);

    /* 6. ZRAM0 [lz4p] + MGLRU lru_gen + tcp_ecn == 2 */
    char zc_p[PATH_MAX], mg_p[PATH_MAX], ttl_p[PATH_MAX], ecn_p[PATH_MAX];
    join_path_00b(root, "/sys/block/zram0/comp_algorithm", zc_p, sizeof(zc_p));
    join_path_00b(root, "/sys/kernel/mm/lru_gen/enabled", mg_p, sizeof(mg_p));
    join_path_00b(root, "/sys/kernel/mm/lru_gen/min_ttl_ms", ttl_p, sizeof(ttl_p));
    join_path_00b(root, "/proc/sys/net/ipv4/tcp_ecn", ecn_p, sizeof(ecn_p));

    bool zc_ok = (read_file_str_00b(zc_p, vbuf, sizeof(vbuf)) == 0 &&
                  (strstr(vbuf, "[lz4p]") != NULL || strcmp(vbuf, "lz4p") == 0));
    record_chk(&ctx, zc_ok, "zram0_lz4p_active", vbuf);

    int64_t mg_v = 0, ttl_v = -1, ecn_v = -1;
    bool mg_ok = (read_file_str_00b(mg_p, vbuf, sizeof(vbuf)) == 0 &&
                  parse_i64_00b(vbuf, &mg_v) && ((mg_v & 0x3LL) == 0x3LL));
    bool ttl_ok = (read_file_str_00b(ttl_p, vbuf, sizeof(vbuf)) == 0 &&
                   parse_i64_00b(vbuf, &ttl_v) && ttl_v == 1000LL);
    snprintf(dm_detail, sizeof(dm_detail), "lru_gen=0x%04" PRIx64 " min_ttl_ms=%" PRId64, (uint64_t)mg_v, ttl_v);
    record_chk(&ctx, mg_ok && ttl_ok, "mglru_enabled_and_ttl_1000", dm_detail);

    bool ecn_ok = (read_file_str_00b(ecn_p, vbuf, sizeof(vbuf)) == 0 &&
                   parse_i64_00b(vbuf, &ecn_v) && ecn_v == 2LL);
    snprintf(dm_detail, sizeof(dm_detail), "tcp_ecn=%" PRId64, ecn_v);
    record_chk(&ctx, ecn_ok, "net_tcp_ecn_passive_2", dm_detail);

    if (out_ctx) *out_ctx = ctx;
    return (ctx.failed == 0) ? 0 : 1;
}

static int mkdir_p_00b(const char *path)
{
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return -ENAMETOOLONG;
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -errno;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -errno;
    return 0;
}

static int write_mock_file_00b(const char *root, const char *rel, const char *content)
{
    char p[PATH_MAX], dir[PATH_MAX];
    join_path_00b(root, rel, p, sizeof(p));
    snprintf(dir, sizeof(dir), "%s", p);
    char *sl = strrchr(dir, '/');
    if (sl) {
        *sl = '\0';
        int mrc = mkdir_p_00b(dir);
        if (mrc != 0) return mrc;
    }
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t len = strlen(content);
    ssize_t w = write(fd, content, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -EIO;
}

static void cleanup_tree_00b(const char *dir_path, int depth)
{
    if (!dir_path || depth > 16) return;
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sub[PATH_MAX];
        snprintf(sub, sizeof(sub), "%s/%s", dir_path, de->d_name);
        struct stat st;
        if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode)) {
            cleanup_tree_00b(sub, depth + 1);
            (void)rmdir(sub);
        } else {
            (void)unlink(sub);
        }
    }
    closedir(d);
    if (depth == 0) (void)rmdir(dir_path);
}

int dijun_00b_ondevice_run_sandbox_selftest(void)
{
    const char *base_tmp = getenv("TMPDIR");
    if (!base_tmp || base_tmp[0] == '\0') {
        base_tmp = (access("/data/local/tmp", W_OK) == 0) ? "/data/local/tmp" : "/tmp";
    }
    char sb[PATH_MAX];
    snprintf(sb, sizeof(sb), "%s/dijun_00b_sb_%d", base_tmp, (int)getpid());
    cleanup_tree_00b(sb, 0);
    if (mkdir_p_00b(sb) != 0) return 1;

    /* Populate complete clean #00-B state with empty /data/dijun-ext (formatted /data simulation) */
    (void)mkdir_p_00b(sb);
    write_mock_file_00b(sb, "/vendor/etc/sidecar/npu_runtime.erofs", "EROFS_NPU");
    write_mock_file_00b(sb, "/vendor/etc/sidecar/uwb_fw.erofs", "EROFS_UWB");
    write_mock_file_00b(sb, "/vendor/etc/sidecar/hyper_fusion.erofs", "EROFS_HF");
    write_mock_file_00b(sb, "/vendor/etc/sidecar/anco_engine_r5.erofs", "EROFS_AE");
    write_mock_file_00b(sb, "/vendor/etc/sidecar/bt-codecs/liblhdcv5.so", "ELF_LHDCV5");
    write_mock_file_00b(sb, "/vendor/etc/init/init.dijun.m4.cfg",
                        "{\"jobs\": [], \"services\": []}\n");
    write_mock_file_00b(sb, "/vendor/etc/init/init.dijun.sidecar.cfg",
                        "{\"services\":[{\"name\":\"dijun_sidecar_init\",\"path\":["
                        "\"--npu-erofs=/vendor/etc/sidecar/npu_runtime.erofs\","
                        "\"--uwb-erofs=/vendor/etc/sidecar/uwb_fw.erofs\"]}]}\n");
    write_mock_file_00b(sb, "/proc/mounts",
                        "/vendor/etc/sidecar/hyper_fusion.erofs /mnt/hyper_fusion erofs ro,nodev 0 0\n"
                        "/vendor/etc/sidecar/anco_engine_r5.erofs /mnt/anco_ext erofs ro,nodev 0 0\n");
    write_mock_file_00b(sb, "/sys/block/dm-0/queue/read_ahead_kb", "2048\n");
    write_mock_file_00b(sb, "/sys/block/dm-2/queue/read_ahead_kb", "2048\n");
    write_mock_file_00b(sb, "/sys/block/sdc/queue/read_ahead_kb", "2048\n");
    write_mock_file_00b(sb, "/sys/block/sdc/sdc86/queue/read_ahead_kb", "256\n");
    write_mock_file_00b(sb, "/sys/block/sdd/sdd86/queue/read_ahead_kb", "256\n");
    write_mock_file_00b(sb, "/sys/block/zram0/queue/read_ahead_kb", "0\n");
    write_mock_file_00b(sb, "/sys/block/zram0/comp_algorithm", "lzo-rle lzo lz4 [lz4p] zstd\n");
    write_mock_file_00b(sb, "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", "806400\n");
    write_mock_file_00b(sb, "/proc/sys/vm/dirty_bytes", "268435456\n");
    write_mock_file_00b(sb, "/proc/sys/vm/dirty_background_bytes", "67108864\n");
    write_mock_file_00b(sb, "/proc/sys/vm/dirty_ratio", "0\n");
    write_mock_file_00b(sb, "/sys/kernel/mm/lru_gen/enabled", "0x0007\n");
    write_mock_file_00b(sb, "/sys/kernel/mm/lru_gen/min_ttl_ms", "1000\n");
    write_mock_file_00b(sb, "/proc/sys/net/ipv4/tcp_ecn", "2\n");

    struct dijun_00b_verify_ctx c_early = { .quiet = true };
    if (dijun_00b_verify_root(sb, true, true, &c_early) != 0) {
        cleanup_tree_00b(sb, 0);
        return 1;
    }

    /* Transition Stage A (2048) -> Stage B (boot.completed: dm-*=128, sdc=256) */
    write_mock_file_00b(sb, "/sys/block/dm-0/queue/read_ahead_kb", "128\n");
    write_mock_file_00b(sb, "/sys/block/dm-2/queue/read_ahead_kb", "128\n");
    write_mock_file_00b(sb, "/sys/block/sdc/queue/read_ahead_kb", "256\n");

    struct dijun_00b_verify_ctx c_steady = { .quiet = false };
    if (dijun_00b_verify_root(sb, false, true, &c_steady) != 0) {
        cleanup_tree_00b(sb, 0);
        return 1;
    }

    /* Negative injection 1: X925 1891200 lock must fail */
    write_mock_file_00b(sb, "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", "1891200\n");
    struct dijun_00b_verify_ctx c_neg1 = { .quiet = true };
    if (dijun_00b_verify_root(sb, false, true, &c_neg1) == 0 || c_neg1.failed == 0) {
        cleanup_tree_00b(sb, 0);
        return 1;
    }
    write_mock_file_00b(sb, "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", "806400\n");

    /* Negative injection 2: dirty_ratio=20 conflict must fail */
    write_mock_file_00b(sb, "/proc/sys/vm/dirty_ratio", "20\n");
    struct dijun_00b_verify_ctx c_neg2 = { .quiet = true };
    if (dijun_00b_verify_root(sb, false, true, &c_neg2) == 0 || c_neg2.failed == 0) {
        cleanup_tree_00b(sb, 0);
        return 1;
    }

    cleanup_tree_00b(sb, 0);
    return 0;
}

#ifndef DIJUN_00B_ONDEVICE_LIB
int main(int argc, char **argv)
{
    const char *root = "/";
    bool selftest = false;
    bool selftest_sandbox_only = false;
    bool expect_early_ra = false;
    bool require_mounts = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--selftest") == 0) {
            selftest = true;
        } else if (strcmp(argv[i], "--selftest-sandbox") == 0) {
            selftest = true;
            selftest_sandbox_only = true;
        } else if (strcmp(argv[i], "--verify-live") == 0) {
            selftest = false;
        } else if (strcmp(argv[i], "--expect-early-ra") == 0) {
            expect_early_ra = true;
        } else if (strcmp(argv[i], "--require-mounts") == 0) {
            require_mounts = true;
        } else if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            root = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: dijun_00b_storage_tuner_ondevice_test [--selftest|--selftest-sandbox|--verify-live] "
                   "[--root <dir>] [--expect-early-ra] [--require-mounts]\n");
            return 0;
        }
    }

    if (selftest) {
        int sb_rc = dijun_00b_ondevice_run_sandbox_selftest();
        if (sb_rc != 0) {
            printf("DIJUN_00B_ONDEVICE_SELFTEST=FAIL reason=sandbox\n");
            return 1;
        }
        if (!selftest_sandbox_only &&
            reg_file_nonempty_00b("/vendor/etc/sidecar/npu_runtime.erofs") &&
            access("/sys/block/zram0/comp_algorithm", R_OK) == 0) {
            struct dijun_00b_verify_ctx live_ctx = { .quiet = false };
            int live_rc = dijun_00b_verify_root("/", expect_early_ra, true, &live_ctx);
            printf("DIJUN_00B_ONDEVICE_SELFTEST=%s mode=live+sandbox passed=%u failed=%u\n",
                   (live_rc == 0) ? "PASS" : "FAIL", live_ctx.passed, live_ctx.failed);
            return live_rc;
        }
        printf("DIJUN_00B_ONDEVICE_SELFTEST=PASS mode=sandbox\n");
        return 0;
    }

    struct dijun_00b_verify_ctx vctx = { .quiet = false };
    int rc = dijun_00b_verify_root(root, expect_early_ra, require_mounts, &vctx);
    printf("DIJUN_00B_VERIFY_SUMMARY total=%u passed=%u failed=%u rc=%d\n",
           vctx.total, vctx.passed, vctx.failed, rc);
    return rc;
}
#endif
