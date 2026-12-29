/* SPDX-License-Identifier: Apache-2.0
 * test_mod10s_kmod_loader.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * unit & concurrency test suite for #10S 16-module post-stage2 DAG waves,
 * non-fatal isolation, EEXIST deduplication, blacklist/late-OTG guards,
 * and automatic devfreq l3_devfreq governor -> powersave switching.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DIJUN_KMOD_LOADER_UNIT_TEST 1
#include "../src/dijun_kmod_loader.c"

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

static void mkdir_p(const char *path)
{
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file_at(const char *root, const char *rel, const char *data, mode_t mode)
{
    char full[1024];
    join_sysroot(full, sizeof(full), root, rel);
    char parent[1024];
    snprintf(parent, sizeof(parent), "%s", full);
    char *sl = strrchr(parent, '/');
    if (sl && sl != parent) {
        *sl = '\0';
        mkdir_p(parent);
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    assert(fd >= 0);
    size_t n = strlen(data);
    if (n > 0) {
        ssize_t w = write(fd, data, n);
        assert(w == (ssize_t)n);
    }
    close(fd);
}

static void cleanup_tree(const char *dir_path)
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
            cleanup_tree(child);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
}

static void run_table_multithreaded(struct loader_ctx *ctx, const struct kmod_spec *tbl,
                                    size_t total, unsigned jobs)
{
    ctx->table = tbl;
    size_t pos = 0;
    while (pos < total) {
        unsigned w = tbl[pos].wave;
        size_t end = pos + 1;
        while (end < total && tbl[end].wave == w) end++;
        ctx->next_idx = pos;
        ctx->wave_end = end;
        size_t wlen = end - pos;
        unsigned nt = (jobs > 1 && wlen > 1) ? jobs : 1;
        if (nt > wlen) nt = (unsigned)wlen;
        if (nt <= 1) {
            for (size_t k = pos; k < end; k++) {
                load_one_spec(ctx, &tbl[k]);
            }
        } else {
            pthread_t th[8];
            for (unsigned t = 0; t < nt; t++) {
                assert(pthread_create(&th[t], NULL, wave_worker, ctx) == 0);
            }
            for (unsigned t = 0; t < nt; t++) {
                assert(pthread_join(th[t], NULL) == 0);
            }
        }
        pos = end;
    }
}

struct mock_finit_state {
    pthread_mutex_t mu;
    char order[256][64];
    unsigned order_count;
    const char *eexist_mod;
    const char *fail_mod;
    int fail_errno;
    const char *create_devfreq_root;
    char last_hwid_params[256];
    unsigned hwid_calls;
};

static int find_order_idx(const struct mock_finit_state *st, const char *mod)
{
    for (unsigned i = 0; i < st->order_count; i++) {
        if (strcmp(st->order[i], mod) == 0) return (int)i;
    }
    return -1;
}

static long mock_finit_cb(int fd, const char *ko_path, const char *mod_name,
                          const char *params, void *ud)
{
    struct mock_finit_state *st = (struct mock_finit_state *)ud;
    (void)ko_path;
    (void)params;
    assert(fd >= 0);

    if (st->fail_mod && strcmp(mod_name, st->fail_mod) == 0) {
        errno = st->fail_errno;
        return -1;
    }
    if (st->eexist_mod && strcmp(mod_name, st->eexist_mod) == 0) {
        errno = EEXIST;
        return -1;
    }

    if (st->create_devfreq_root && strcmp(mod_name, "l3_devfreq") == 0) {
        /* Simulate kernel creating devfreq l3_devfreq nodes during module_init */
        write_file_at(st->create_devfreq_root,
                      "/sys/class/devfreq/l3_devfreq/available_governors",
                      "simple_ondemand performance powersave userspace\n", 0444);
        write_file_at(st->create_devfreq_root,
                      "/sys/class/devfreq/l3_devfreq/governor",
                      "simple_ondemand\n", 0644);
        write_file_at(st->create_devfreq_root,
                      "/sys/class/devfreq/fffc0000.l3_devfreq/available_governors",
                      "performance powersave\n", 0444);
        write_file_at(st->create_devfreq_root,
                      "/sys/class/devfreq/fffc0000.l3_devfreq/governor",
                      "performance\n", 0644);
        /* Node without exact 'powersave' token (only misleading substring) must be skipped */
        write_file_at(st->create_devfreq_root,
                      "/sys/class/devfreq/mock_l3_devfreq_nopower/available_governors",
                      "performance my_powersave_fake\n", 0444);
        write_file_at(st->create_devfreq_root,
                      "/sys/class/devfreq/mock_l3_devfreq_nopower/governor",
                      "performance\n", 0644);
        /* Non-l3 devfreq node must never be touched */
        write_file_at(st->create_devfreq_root,
                      "/sys/class/devfreq/gpufreq/available_governors",
                      "performance powersave\n", 0444);
        write_file_at(st->create_devfreq_root,
                      "/sys/class/devfreq/gpufreq/governor",
                      "performance\n", 0644);
    }

    pthread_mutex_lock(&st->mu);
    if (strcmp(mod_name, "hwid") == 0) {
        snprintf(st->last_hwid_params, sizeof(st->last_hwid_params), "%s", params ? params : "");
        st->hwid_calls++;
    }
    if (st->order_count < 256u) {
        snprintf(st->order[st->order_count], sizeof(st->order[0]), "%s", mod_name);
        st->order_count++;
    }
    pthread_mutex_unlock(&st->mu);
    return 0;
}

/* T01: Selftest + DAG topology + 16 mod10s flags + blacklist + late-otg separation */
static void test_t01_dag_invariants_and_blacklist(void)
{
    assert(run_blacklist_selftest() == 0);
    assert(kmod_is_blacklisted("ex_pd_protocol"));
    assert(kmod_is_blacklisted("/vendor_dlkm/lib/modules/ex_pd_protocol.ko"));
    assert(!kmod_is_blacklisted("xring_mpam.ko"));
    assert(!kmod_is_blacklisted("l3_devfreq.ko"));

    /* Verify late OTG table remains isolated at */
    assert(sizeof(k_late_otg_mods) / sizeof(k_late_otg_mods[0]) == 1u);
    assert(k_late_otg_mods[0].wave == 11u);
    assert(strcmp(k_late_otg_mods[0].mod_name, "xring_xhci_hcd") == 0);

    /* Verify all 16 #10S modules have KMOD_F_NONFATAL and l3_devfreq has KMOD_F_L3_POWERSAVE */
    unsigned mod10s_cnt = 0u;
    bool saw_l3 = false;
    const size_t total = sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]);
    for (size_t i = 0; i < total; i++) {
        if (k_stage2_mods[i].wave >= DIJUN_MOD10S_FIRST_WAVE) {
            mod10s_cnt++;
            assert((k_stage2_mods[i].flags & KMOD_F_NONFATAL) != 0u);
            if (strcmp(k_stage2_mods[i].mod_name, "l3_devfreq") == 0) {
                assert((k_stage2_mods[i].flags & KMOD_F_L3_POWERSAVE) != 0u);
                saw_l3 = true;
            }
        } else {
            assert((k_stage2_mods[i].flags & KMOD_F_NONFATAL) == 0u);
        }
    }
    assert(total == 204u);
    assert(kmod_find_stage2_wave("omnisu") == 0);
    assert(kmod_find_stage2_wave("dijun_hmos_code_decrypt") == 0);
    assert(kmod_find_stage2_wave("dijun_hmos_ucollection") == 0);
    assert(kmod_find_stage2_wave("dijun_hmos_dubai") == 0);
    assert(kmod_find_stage2_wave("xhee2kvm") == -1);
    assert(!kmod_is_blacklisted("omnisu.ko"));
    assert(!kmod_is_blacklisted("dijun_hmos_code_decrypt.ko"));
    assert(!kmod_is_blacklisted("dijun_hmos_ucollection.ko"));
    assert(!kmod_is_blacklisted("dijun_hmos_dubai.ko"));
    assert(mod10s_cnt == 16u && saw_l3);
    assert(kmod_find_stage2_wave("dijun_pps_smartfv_unlock") == -1);
    assert(kmod_find_stage2_wave("sched_walt") < kmod_find_stage2_wave("dijun_hmos_vip_bridge"));
    /* Verify Stage-2 SHUB/ISP/ADE/VPU topological ordering (shub_boot strictly precedes shub_app_router) */
    assert(kmod_find_stage2_wave("shub_boot") < kmod_find_stage2_wave("shub_app_router"));
    assert(kmod_find_stage2_wave("shub_app_router") < kmod_find_stage2_wave("xr_isp"));
    assert(kmod_find_stage2_wave("xr_isp") < kmod_find_stage2_wave("xring_ade"));
    assert(kmod_find_stage2_wave("xr_isp") < kmod_find_stage2_wave("xring_audio_asoc"));
    assert(kmod_find_stage2_wave("xring_ade") < kmod_find_stage2_wave("xring_vdec"));
    assert(kmod_find_stage2_wave("xring_ade") < kmod_find_stage2_wave("xring_venc"));
    /* Verify #297 all45_v3 & #317 all96_v1 strict DAG wave fixes + #356 P0-F timesync_eap + preserved flags */
    assert(kmod_find_stage2_wave("securelib") == 0);
    assert(kmod_find_stage2_wave("xr_timestamp") == 1);
    assert(kmod_find_stage2_wave("vi5301") == 2);
    assert(kmod_find_stage2_wave("mtk_pcie_wwan") == 7);
    assert(kmod_find_stage2_wave("timesync_eap") == 8);
    assert(kmod_find_stage2_wave("mtk_pcie_wwan") < kmod_find_stage2_wave("timesync_eap"));
    assert(kmod_find_stage2_wave("os_cpu_qi") == 14);
    assert(kmod_find_stage2_wave("dynamic_readahead") == 15);
    assert(kmod_find_stage2_wave("xring_xhci_hcd") == -1);
    assert(!kmod_is_blacklisted("timesync_eap.ko"));
    /* Verify omnisu.ko lives in the reference baseline with KMOD_F_NONE and empty default params (zero-root Fail-Closed) */
    bool saw_omnisu = false;
    for (size_t i = 0; i < total; i++) {
        if (strcmp(k_stage2_mods[i].mod_name, "omnisu") == 0) {
            assert(k_stage2_mods[i].wave == 0u);
            assert(strcmp(k_stage2_mods[i].ko_file, "omnisu.ko") == 0);
            assert(k_stage2_mods[i].params[0] == '\0');
            assert(k_stage2_mods[i].flags == KMOD_F_NONE);
            saw_omnisu = true;
        }
    }
    assert(saw_omnisu);
    /* Verify USB gadget Stage-1 shared modules present in Stage-2 live in distinct waves */
    int w_ur = kmod_find_stage2_wave("xring_usb_reset");
    int w_us = kmod_find_stage2_wave("xring_usb");
    int w_up = kmod_find_stage2_wave("xring_usb_repeater");
    int w_uy = kmod_find_stage2_wave("xring_usb_phy");
    assert(w_ur == 0 && w_us == 4 && w_up == 5 && w_uy == 6);
    bool saw_vi = false, saw_dra = false, saw_tsync = false;
    for (size_t i = 0; i < total; i++) {
        if (strcmp(k_stage2_mods[i].mod_name, "vi5301") == 0) {
            assert(k_stage2_mods[i].flags == KMOD_F_NONE);
            assert(k_stage2_mods[i].params[0] == '\0');
            saw_vi = true;
        }
        if (strcmp(k_stage2_mods[i].mod_name, "timesync_eap") == 0) {
            assert(k_stage2_mods[i].flags == KMOD_F_NONE);
            assert(k_stage2_mods[i].params[0] == '\0');
            saw_tsync = true;
        }
        if (strcmp(k_stage2_mods[i].mod_name, "dynamic_readahead") == 0) {
            assert(k_stage2_mods[i].flags == KMOD_F_NONFATAL);
            assert(k_stage2_mods[i].params[0] == '\0');
            saw_dra = true;
        }
    }
    assert(saw_vi && saw_dra && saw_tsync);
}

/* T02: Full 16-module parallel load under 8 threads + strict DAG order + l3_devfreq powersave */
static void test_t02_full_16ko_load_and_l3_powersave(const char *tmp)
{
    char root[512], mod_dir[576], buf[64];
    snprintf(root, sizeof(root), "%s/t02", tmp);
    snprintf(mod_dir, sizeof(mod_dir), "%s/vendor_dlkm/lib/modules", root);

    write_file_at(root, "/sys/module/firmware_class/parameters/path", "stale\n", 0644);
    sanitize_firmware_path(root, false);
    char fw_p[640];
    join_sysroot(fw_p, sizeof(fw_p), root, "/sys/module/firmware_class/parameters/path");
    assert(kmod_read_small_reg_file(fw_p, buf, sizeof(buf)) > 0 && strcmp(buf, "/vendor/firmware") == 0);

    const size_t total = sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]);
    for (size_t i = 0; i < total; i++) {
        if (k_stage2_mods[i].wave >= DIJUN_MOD10S_FIRST_WAVE) {
            char rel[256];
            snprintf(rel, sizeof(rel), "/vendor_dlkm/lib/modules/%s", k_stage2_mods[i].ko_file);
            write_file_at(root, rel, "\x7f""ELF_MOD10S", 0644);
        }
    }
    /* Create a real-Linux style symlinked devfreq class dir (/sys/class/devfreq/<dev> -> ../../devices/...)
     * AND a malicious leaf symlink inside a matching *l3_devfreq* dir -> dir symlink MUST work, leaf symlink MUST be rejected! */
    write_file_at(root, "/sys/devices/platform/e0100000.l3_devfreq/available_governors",
                  "simple_ondemand powersave\n", 0444);
    write_file_at(root, "/sys/devices/platform/e0100000.l3_devfreq/governor",
                  "simple_ondemand\n", 0644);
    char df_root_dir[640], df_link[700];
    snprintf(df_root_dir, sizeof(df_root_dir), "%s/sys/class/devfreq", root);
    mkdir_p(df_root_dir);
    snprintf(df_link, sizeof(df_link), "%s/e0100000.l3_devfreq", df_root_dir);
    assert(symlink("../../devices/platform/e0100000.l3_devfreq", df_link) == 0);

    write_file_at(root, "/victim_file", "untouched\n", 0644);
    char sym_dir[640], sym_gov[700], victim_abs[640];
    snprintf(sym_dir, sizeof(sym_dir), "%s/sys/class/devfreq/evil_l3_devfreq_sym", root);
    mkdir_p(sym_dir);
    write_file_at(root, "/sys/class/devfreq/evil_l3_devfreq_sym/available_governors", "powersave\n", 0444);
    snprintf(sym_gov, sizeof(sym_gov), "%s/governor", sym_dir);
    snprintf(victim_abs, sizeof(victim_abs), "%s/victim_file", root);
    assert(symlink(victim_abs, sym_gov) == 0);

    struct mock_finit_state fst;
    memset(&fst, 0, sizeof(fst));
    pthread_mutex_init(&fst.mu, NULL);
    fst.create_devfreq_root = root;
    kmod_set_test_finit_hook(mock_finit_cb, &fst);

    struct loader_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sysroot = root;
    ctx.mod_dir = mod_dir;
    ctx.dry_run = false;
    pthread_mutex_init(&ctx.mu, NULL);

    run_table_multithreaded(&ctx, k_stage2_mods, total, 8u);
    kmod_set_test_finit_hook(NULL, NULL);

    assert(ctx.loaded == 16u);
    assert(ctx.failed == 0u);
    assert(ctx.nonfatal_failed == 0u);
    assert(ctx.blocked == 0u);
    assert(ctx.l3_gov_applied == 3u); /* l3_devfreq + fffc0000.l3_devfreq + symlinked e0100000.l3_devfreq */

    /* Verify strict runtime DAG ordering across wave barriers */
    assert(find_order_idx(&fst, "os_cpu_qi") < find_order_idx(&fst, "os_cpu_qs"));
    assert(find_order_idx(&fst, "os_cpu_qi") < find_order_idx(&fst, "xring_mpam"));
    assert(find_order_idx(&fst, "os_cpu_qi") < find_order_idx(&fst, "dynamic_readahead"));
    assert(find_order_idx(&fst, "l3_devfreq") < find_order_idx(&fst, "l3_lp_ctrl"));
    assert(find_order_idx(&fst, "xr_nv") < find_order_idx(&fst, "xring_avs"));
    assert(find_order_idx(&fst, "xr_cpuidle") < find_order_idx(&fst, "touch_boost"));

    /* Verify all 3 real *l3_devfreq* nodes (including symlinked class dir) switched cleanly to exact "powersave" */
    char p1[700], p2[700], p3[700], p4[700], p5[700];
    join_sysroot(p1, sizeof(p1), root, "/sys/class/devfreq/l3_devfreq/governor");
    join_sysroot(p2, sizeof(p2), root, "/sys/class/devfreq/fffc0000.l3_devfreq/governor");
    join_sysroot(p3, sizeof(p3), root, "/sys/class/devfreq/mock_l3_devfreq_nopower/governor");
    join_sysroot(p4, sizeof(p4), root, "/sys/class/devfreq/gpufreq/governor");
    join_sysroot(p5, sizeof(p5), root, "/sys/devices/platform/e0100000.l3_devfreq/governor");
    assert(kmod_read_small_reg_file(p1, buf, sizeof(buf)) > 0 && strcmp(buf, "powersave") == 0);
    assert(kmod_read_small_reg_file(p2, buf, sizeof(buf)) > 0 && strcmp(buf, "powersave") == 0);
    assert(kmod_read_small_reg_file(p3, buf, sizeof(buf)) > 0 && strcmp(buf, "performance") == 0);
    assert(kmod_read_small_reg_file(p4, buf, sizeof(buf)) > 0 && strcmp(buf, "performance") == 0);
    assert(kmod_read_small_reg_file(p5, buf, sizeof(buf)) > 0 && strcmp(buf, "powersave") == 0);
    /* Verify symlink victim was never overwritten */
    assert(kmod_read_small_reg_file(victim_abs, buf, sizeof(buf)) > 0 && strcmp(buf, "untouched") == 0);

    pthread_mutex_destroy(&ctx.mu);
    pthread_mutex_destroy(&fst.mu);
}

/* T03: EEXIST dedup + non-fatal failure isolation + l3_devfreq fail skips gov write + already fixes gov */
static void test_t03_eexist_nonfatal_and_edge_cases(const char *tmp)
{
    char root[512], mod_dir[576], buf[64], gov_p[700];
    snprintf(root, sizeof(root), "%s/t03", tmp);
    snprintf(mod_dir, sizeof(mod_dir), "%s/vendor_dlkm/lib/modules", root);

    write_file_at(root, "/vendor_dlkm/lib/modules/xring_amu.ko", "\x7f""ELF_AMU", 0644);
    write_file_at(root, "/vendor_dlkm/lib/modules/dsu_pmu.ko", "\x7f""ELF_DSU", 0644);
    write_file_at(root, "/vendor_dlkm/lib/modules/l3_devfreq.ko", "\x7f""ELF_L3", 0644);
    write_file_at(root, "/sys/class/devfreq/l3_devfreq/available_governors", "performance powersave\n", 0444);
    write_file_at(root, "/sys/class/devfreq/l3_devfreq/governor", "performance\n", 0644);

    /* Case A: l3_devfreq fails with ENOEXEC -> nonfatal_failed==1, failed==0, governor untouched! */
    struct mock_finit_state fst;
    memset(&fst, 0, sizeof(fst));
    pthread_mutex_init(&fst.mu, NULL);
    fst.eexist_mod = "dsu_pmu";
    fst.fail_mod = "l3_devfreq";
    fst.fail_errno = ENOEXEC;
    kmod_set_test_finit_hook(mock_finit_cb, &fst);

    struct loader_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sysroot = root;
    ctx.mod_dir = mod_dir;
    ctx.dry_run = false;
    pthread_mutex_init(&ctx.mu, NULL);

    const size_t total = sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]);
    run_table_multithreaded(&ctx, k_stage2_mods, total, 4u);
    kmod_set_test_finit_hook(NULL, NULL);

    assert(ctx.loaded == 1u);           /* xring_amu */
    assert(ctx.already == 1u);          /* dsu_pmu via EEXIST */
    assert(ctx.failed == 0u);           /* non-fatal must not bump fatal failed */
    assert(ctx.nonfatal_failed == 1u);  /* l3_devfreq */
    assert(ctx.l3_gov_applied == 0u);
    join_sysroot(gov_p, sizeof(gov_p), root, "/sys/class/devfreq/l3_devfreq/governor");
    assert(kmod_read_small_reg_file(gov_p, buf, sizeof(buf)) > 0 && strcmp(buf, "performance") == 0);
    pthread_mutex_destroy(&ctx.mu);
    pthread_mutex_destroy(&fst.mu);

    /* Case B: l3_devfreq already live in /proc/modules -> automatically fixes governor to powersave! */
    write_file_at(root, "/proc/modules", "l3_devfreq 32768 0 - Live 0x0000000000000000\n", 0444);
    memset(&ctx, 0, sizeof(ctx));
    ctx.sysroot = root;
    ctx.mod_dir = mod_dir;
    ctx.dry_run = false;
    pthread_mutex_init(&ctx.mu, NULL);
    memset(&fst, 0, sizeof(fst));
    pthread_mutex_init(&fst.mu, NULL);
    kmod_set_test_finit_hook(mock_finit_cb, &fst);
    run_table_multithreaded(&ctx, k_stage2_mods, total, 4u);
    kmod_set_test_finit_hook(NULL, NULL);

    assert(ctx.already == 1u);
    assert(ctx.loaded == 2u);
    assert(ctx.l3_gov_applied == 1u);
    assert(kmod_read_small_reg_file(gov_p, buf, sizeof(buf)) > 0 && strcmp(buf, "powersave") == 0);

    char rdy_p[640];
    snprintf(rdy_p, sizeof(rdy_p), "%s/kmod.ready", root);
    assert(write_ready_marker(rdy_p, &ctx) == 0);
    char rdy_txt[256];
    assert(kmod_read_small_reg_file(rdy_p, rdy_txt, sizeof(rdy_txt)) > 0);
    assert(strstr(rdy_txt, "nonfatal_failed=0") != NULL);
    assert(strstr(rdy_txt, "l3_gov_applied=1") != NULL);

    pthread_mutex_destroy(&ctx.mu);
    pthread_mutex_destroy(&fst.mu);
}

struct async_devfreq_arg {
    const char *root;
};

static void *async_devfreq_creator_thread(void *ud)
{
    const struct async_devfreq_arg *arg = (const struct async_devfreq_arg *)ud;
    struct timespec ts = { 0, 15L * 1000L * 1000L };
    (void)nanosleep(&ts, NULL);
    /* Create long (>300B) available_governors with powersave at tail + governor=performance */
    char long_avail[400];
    size_t off = 0u;
    for (int i = 0; i < 18; i++) {
        int n = snprintf(long_avail + off, sizeof(long_avail) - off, "custom_gov_extra_%02d ", i);
        assert(n > 0 && off + (size_t)n < sizeof(long_avail));
        off += (size_t)n;
    }
    int tail = snprintf(long_avail + off, sizeof(long_avail) - off, "powersave\n");
    assert(tail > 0 && off + (size_t)tail < sizeof(long_avail));
    assert(strlen(long_avail) > 300u);

    write_file_at(arg->root, "/sys/class/devfreq/async_l3_devfreq/available_governors",
                  long_avail, 0444);
    write_file_at(arg->root, "/sys/class/devfreq/async_l3_devfreq/governor",
                  "performance\n", 0644);
    return NULL;
}

/* T04: dry-run zero side-effects + >300B available_governors + async delayed devfreq probe retry */
static void test_t04_dryrun_long_avail_and_async_probe(const char *tmp)
{
    char root[512], mod_dir[576], buf[64], gov_p[700];
    snprintf(root, sizeof(root), "%s/t04", tmp);
    snprintf(mod_dir, sizeof(mod_dir), "%s/vendor_dlkm/lib/modules", root);

    /* Case A: --dry-run with already-live l3_devfreq and governor=powersave MUST report l3_gov_applied==0 */
    write_file_at(root, "/proc/modules", "l3_devfreq 32768 0 - Live 0x0\n", 0444);
    write_file_at(root, "/sys/class/devfreq/l3_devfreq/available_governors", "performance powersave\n", 0444);
    write_file_at(root, "/sys/class/devfreq/l3_devfreq/governor", "powersave\n", 0644);

    struct loader_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sysroot = root;
    ctx.mod_dir = mod_dir;
    ctx.dry_run = true;
    pthread_mutex_init(&ctx.mu, NULL);
    const size_t total = sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]);
    run_table_multithreaded(&ctx, k_stage2_mods, total, 4u);
    assert(ctx.already == 1u);
    assert(ctx.l3_gov_applied == 0u);
    pthread_mutex_destroy(&ctx.mu);

    /* Case B: Fresh finit_module(l3_devfreq)==0 with 15ms async probe delay & >300B available_governors */
    char root_b[512], mod_dir_b[576];
    snprintf(root_b, sizeof(root_b), "%s/t04b", tmp);
    snprintf(mod_dir_b, sizeof(mod_dir_b), "%s/vendor_dlkm/lib/modules", root_b);
    write_file_at(root_b, "/vendor_dlkm/lib/modules/l3_devfreq.ko", "\x7f""ELF_L3", 0644);
    char df_dir[640];
    snprintf(df_dir, sizeof(df_dir), "%s/sys/class/devfreq", root_b);
    mkdir_p(df_dir);

    struct mock_finit_state fst;
    memset(&fst, 0, sizeof(fst));
    pthread_mutex_init(&fst.mu, NULL);
    kmod_set_test_finit_hook(mock_finit_cb, &fst);

    struct async_devfreq_arg aarg = { root_b };
    pthread_t creator_th;
    assert(pthread_create(&creator_th, NULL, async_devfreq_creator_thread, &aarg) == 0);

    memset(&ctx, 0, sizeof(ctx));
    ctx.sysroot = root_b;
    ctx.mod_dir = mod_dir_b;
    ctx.dry_run = false;
    pthread_mutex_init(&ctx.mu, NULL);
    run_table_multithreaded(&ctx, k_stage2_mods, total, 4u);
    kmod_set_test_finit_hook(NULL, NULL);
    assert(pthread_join(creator_th, NULL) == 0);

    assert(ctx.loaded == 1u);
    assert(ctx.l3_gov_applied == 1u);
    join_sysroot(gov_p, sizeof(gov_p), root_b, "/sys/class/devfreq/async_l3_devfreq/governor");
    assert(kmod_read_small_reg_file(gov_p, buf, sizeof(buf)) > 0 && strcmp(buf, "powersave") == 0);

    pthread_mutex_destroy(&ctx.mu);
    pthread_mutex_destroy(&fst.mu);
}

/* T05: vi5301 barrier order, overlong /proc/modules line guard, symlink/dir/short-ko rejection,
 * ready-marker O_NOFOLLOW, USB shared-module EEXIST handling, and wlan ENOENT fallback. */
static void test_t05_vi5301_dag_and_hardening(const char *tmp)
{
    char root[512], mod_dir[576];
    snprintf(root, sizeof(root), "%s/t05", tmp);
    snprintf(mod_dir, sizeof(mod_dir), "%s/vendor_dlkm/lib/modules", root);

    write_file_at(root, "/vendor_dlkm/lib/modules/securelib.ko", "\x7f""ELF_SECLIB", 0644);
    write_file_at(root, "/vendor_dlkm/lib/modules/xr_timestamp.ko", "\x7f""ELF_TS", 0644);
    write_file_at(root, "/vendor_dlkm/lib/modules/vi5301.ko", "\x7f""ELF_VI5301", 0644);
    write_file_at(root, "/vendor_dlkm/lib/modules/xring_usb.ko", "\x7f""ELF_USB", 0644);
    write_file_at(root, "/vendor_dlkm/lib/modules/mtk_pcie_wwan.ko", "\x7f""ELF_WWAN", 0644);
    write_file_at(root, "/vendor_dlkm/lib/modules/timesync_eap.ko", "\x7f""ELF_TSYNC", 0644);

    /* Short (<4B) .ko, directory named like a .ko, and symlink .ko must be rejected */
    write_file_at(root, "/vendor_dlkm/lib/modules/short_mod.ko", "ABC", 0644);
    char dir_ko[640], real_ko[640], sym_ko[640], found[512];
    snprintf(dir_ko, sizeof(dir_ko), "%s/dir_mod.ko", mod_dir);
    mkdir_p(dir_ko);
    write_file_at(root, "/real_target.ko", "\x7f""ELF_SYM", 0644);
    snprintf(real_ko, sizeof(real_ko), "%s/real_target.ko", root);
    snprintf(sym_ko, sizeof(sym_ko), "%s/sym_mod.ko", mod_dir);
    assert(symlink(real_ko, sym_ko) == 0);
    assert(!find_ko_path(root, mod_dir, "short_mod.ko", found, sizeof(found)));
    assert(!find_ko_path(root, mod_dir, "dir_mod.ko", found, sizeof(found)));
    assert(!find_ko_path(root, mod_dir, "sym_mod.ko", found, sizeof(found)));
    assert(!find_ko_path(root, mod_dir, "../real_target.ko", found, sizeof(found)));
    assert(find_ko_path(root, mod_dir, "vi5301.ko", found, sizeof(found)));
    /* Tiny output buffer must fail cleanly instead of truncating */
    assert(!find_ko_path(root, mod_dir, "vi5301.ko", found, 8u));

    /* Overlong (>255B) /proc/modules line: column-0 module matches, tail continuation does NOT */
    char proc_buf[1024];
    memset(proc_buf, 0, sizeof(proc_buf));
    size_t po = 0u;
    po += (size_t)snprintf(proc_buf + po, sizeof(proc_buf) - po, "securelib_big 65536 99 ");
    while (po < 255u) {
        proc_buf[po++] = 'x';
    }
    po += (size_t)snprintf(proc_buf + po, sizeof(proc_buf) - po,
                           "vi5301 16384 0 - Live 0x0\nreal_live_mod 4096 0 - Live 0x0\n");
    assert(po < sizeof(proc_buf));
    write_file_at(root, "/proc/modules", proc_buf, 0444);
    assert(kmod_is_live(root, "securelib_big"));
    assert(!kmod_is_live(root, "vi5301"));
    assert(kmod_is_live(root, "real_live_mod"));
    assert(!kmod_is_live(root, ""));

    /* Embedded NUL inside a /proc/modules line must neither match nor swallow the next line */
    char nul_path[640];
    join_sysroot(nul_path, sizeof(nul_path), root, "/proc/modules");
    (void)unlink(nul_path);
    int nfd = open(nul_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(nfd >= 0);
    static const char kNulModules[] = "spoof_mod 16 \0 hidden\nafter_nul_mod 4096 0 - Live 0x0\n";
    assert(write(nfd, kNulModules, sizeof(kNulModules) - 1u) == (ssize_t)(sizeof(kNulModules) - 1u));
    close(nfd);
    assert(!kmod_is_live(root, "spoof_mod"));
    assert(kmod_is_live(root, "after_nul_mod"));
    /* Restore overlong line fixture for subsequent load test */
    (void)unlink(nul_path);
    write_file_at(root, "/proc/modules", proc_buf, 0444);

    /* Multithreaded load: securelib(W0) < xr_timestamp(W1) < vi5301(W2), xring_usb EEXIST -> already */
    struct mock_finit_state fst;
    memset(&fst, 0, sizeof(fst));
    pthread_mutex_init(&fst.mu, NULL);
    fst.eexist_mod = "xring_usb";
    kmod_set_test_finit_hook(mock_finit_cb, &fst);

    struct loader_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sysroot = root;
    ctx.mod_dir = mod_dir;
    ctx.dry_run = false;
    pthread_mutex_init(&ctx.mu, NULL);
    const size_t total = sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]);
    run_table_multithreaded(&ctx, k_stage2_mods, total, 8u);
    kmod_set_test_finit_hook(NULL, NULL);

    assert(ctx.loaded == 5u);
    assert(ctx.already == 1u);
    assert(ctx.failed == 0u);
    assert(ctx.nonfatal_failed == 0u);
    int idx_sec = find_order_idx(&fst, "securelib");
    int idx_ts = find_order_idx(&fst, "xr_timestamp");
    int idx_vi = find_order_idx(&fst, "vi5301");
    int idx_wwan = find_order_idx(&fst, "mtk_pcie_wwan");
    int idx_tsync = find_order_idx(&fst, "timesync_eap");
    assert(idx_sec >= 0 && idx_ts > idx_sec && idx_vi > idx_ts);
    assert(idx_wwan >= 0 && idx_tsync > idx_wwan);

    /* write_ready_marker must reject symlink target (O_NOFOLLOW) and preserve victim content */
    write_file_at(root, "/victim_ready", "keep_me\n", 0644);
    char victim_r[640], sym_r[640], good_r[640], rbuf[64];
    snprintf(victim_r, sizeof(victim_r), "%s/victim_ready", root);
    snprintf(sym_r, sizeof(sym_r), "%s/sym_ready", root);
    snprintf(good_r, sizeof(good_r), "%s/good_ready", root);
    assert(symlink(victim_r, sym_r) == 0);
    assert(write_ready_marker(sym_r, &ctx) < 0);
    assert(kmod_read_small_reg_file(victim_r, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "keep_me") == 0);
    assert(write_ready_marker(good_r, &ctx) == 0);
    struct stat gst;
    assert(stat(good_r, &gst) == 0 && (gst.st_mode & 0777) == 0644);

    /* wlan parameter whitelist override + overlong line injection rejection */
    write_file_at(root, "/vendor/etc/wifi/wlan_kmod_params.conf", "cn_6ghz_ext=0\n", 0644);
    char bad_wlan[256];
    memset(bad_wlan, 'a', 150);
    snprintf(bad_wlan + 150, sizeof(bad_wlan) - 150, " cn_fw_domain_us=1\ncn_fw_domain_us=1 badtok=1\n");
    write_file_at(root, "/data/vendor/dijun/wlan_kmod_params.conf", bad_wlan, 0644);
    struct kmod_spec wsp = { 8, "wlan_drv_gen4m_eap_6639", "wlan_drv_gen4m_eap_6639.ko",
                             "cn_6ghz_ext=1 cn_fw_domain_us=0", KMOD_F_NONE };
    char pbuf[128];
    const char *eff = kmod_resolve_params(root, &wsp, pbuf, sizeof(pbuf));
    assert(strcmp(eff, "cn_6ghz_ext=0 cn_fw_domain_us=0") == 0);
    assert(kmod_should_retry_empty_params(&wsp, eff, ENOENT));
    assert(!kmod_should_retry_empty_params(&wsp, "", ENOENT));
    assert(!kmod_should_retry_empty_params(&wsp, eff, EINVAL));

    /* Embedded NUL in wlan_kmod_params.conf must reject bad line (even at EOF) without swallowing next line */
    char wlan_cfg[640];
    assert(kmod_join_sysroot_checked(wlan_cfg, sizeof(wlan_cfg), root, "/vendor/etc/wifi/wlan_kmod_params.conf"));
    (void)unlink(wlan_cfg);
    assert(kmod_join_sysroot_checked(wlan_cfg, sizeof(wlan_cfg), root, "/data/vendor/dijun/wlan_kmod_params.conf"));
    (void)unlink(wlan_cfg);
    int wfd = open(wlan_cfg, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(wfd >= 0);
    static const char kWlanNulEof[] = "cn_6ghz_ext=0\0 badtok=1";
    assert(write(wfd, kWlanNulEof, sizeof(kWlanNulEof) - 1u) == (ssize_t)(sizeof(kWlanNulEof) - 1u));
    close(wfd);
    eff = kmod_resolve_params(root, &wsp, pbuf, sizeof(pbuf));
    assert(strcmp(eff, "cn_6ghz_ext=1 cn_fw_domain_us=0") == 0);

    wfd = open(wlan_cfg, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(wfd >= 0);
    static const char kWlanNulMid[] = "cn_6ghz_ext=0\0junk\ncn_fw_domain_us=1\n";
    assert(write(wfd, kWlanNulMid, sizeof(kWlanNulMid) - 1u) == (ssize_t)(sizeof(kWlanNulMid) - 1u));
    close(wfd);
    eff = kmod_resolve_params(root, &wsp, pbuf, sizeof(pbuf));
    assert(strcmp(eff, "cn_6ghz_ext=1 cn_fw_domain_us=1") == 0);

    /* Non-blocking rejection on FIFO ready-file and FIFO wlan_kmod_params.conf (must NEVER deadlock) */
    char fifo_r[640];
    snprintf(fifo_r, sizeof(fifo_r), "%s/fifo_ready", root);
    assert(mkfifo(fifo_r, 0644) == 0);
    assert(write_ready_marker(fifo_r, &ctx) < 0);
    (void)unlink(wlan_cfg);
    assert(mkfifo(wlan_cfg, 0644) == 0);
    eff = kmod_resolve_params(root, &wsp, pbuf, sizeof(pbuf));
    assert(strcmp(eff, "cn_6ghz_ext=1 cn_fw_domain_us=0") == 0);
    (void)unlink(wlan_cfg);

    /* Overlong sysroot (>511B) must NOT open a truncated prefix file in kmod_resolve_params / devfreq */
    char long_root[600];
    memset(long_root, 0, sizeof(long_root));
    size_t lpos = (size_t)snprintf(long_root, sizeof(long_root), "%s/lr", root);
    while (lpos + 2u < 520u) {
        long_root[lpos++] = '/';
        for (int k = 0; k < 40 && lpos + 1u < 520u; k++) long_root[lpos++] = 'a';
    }
    long_root[lpos] = '\0';
    eff = kmod_resolve_params(long_root, &wsp, pbuf, sizeof(pbuf));
    assert(strcmp(eff, "cn_6ghz_ext=1 cn_fw_domain_us=0") == 0);
    assert(kmod_apply_l3_devfreq_powersave(long_root, false) == 0u);

    /* /proc/modules Unloading state must not be reported as live; ".ko" normalizes to "" */
    (void)unlink(nul_path);
    write_file_at(root, "/proc/modules", "unloading_mod 16384 0 - Unloading 0x0\nlive_mod 16384 0 - Live 0x0\n", 0444);
    assert(!kmod_is_live(root, "unloading_mod"));
    assert(kmod_is_live(root, "live_mod"));
    char nempty[32];
    norm_mod_ident(".ko", nempty, sizeof(nempty));
    assert(nempty[0] == '\0');

    /* Strict --jobs parser rejects 64->32 wraparound, trailing junk, signs, and out-of-range */
    unsigned jv = 4u;
    assert(!kmod_parse_jobs_arg("4294967298", &jv) && jv == 4u);
    assert(!kmod_parse_jobs_arg("2abc", &jv) && jv == 4u);
    assert(!kmod_parse_jobs_arg("-1", &jv) && jv == 4u);
    assert(!kmod_parse_jobs_arg("0", &jv) && jv == 4u);
    assert(!kmod_parse_jobs_arg("9", &jv) && jv == 4u);
    assert(!kmod_parse_jobs_arg("", &jv) && jv == 4u);
    assert(kmod_parse_jobs_arg("1", &jv) && jv == 1u);
    assert(kmod_parse_jobs_arg("8", &jv) && jv == 8u);

    pthread_mutex_destroy(&ctx.mu);
    pthread_mutex_destroy(&fst.mu);
}

/* T06 (b000030 D1): hwid.ko /proc/bootconfig 4-param resolution, 256B param_buf, and negative injection tests */
static void test_t06_b000030_d1_hwid_bootconfig_params(const char *tmp)
{
    /* 1. Verify Stage-2 table default entry includes hwversion=1.9.0 & project_name=dijun (zero hwc/hwlevel) */
    const size_t total = sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]);
    const struct kmod_spec *hwid_sp = NULL;
    for (size_t i = 0; i < total; i++) {
        if (strcmp(k_stage2_mods[i].mod_name, "hwid") == 0) {
            hwid_sp = &k_stage2_mods[i];
            break;
        }
    }
    assert(hwid_sp != NULL);
    assert(strcmp(hwid_sp->params,
                  "hwid_value=0x90000 project=0x1 hwversion=1.9.0 project_name=dijun") == 0);
    assert(strstr(hwid_sp->params, "hwc=") == NULL);
    assert(strstr(hwid_sp->params, "hwlevel=") == NULL);

    char root[512], mod_dir[576];
    snprintf(root, sizeof(root), "%s/t06", tmp);
    snprintf(mod_dir, sizeof(mod_dir), "%s/vendor_dlkm/lib/modules", root);
    write_file_at(root, "/vendor_dlkm/lib/modules/hwid.ko", "\x7f""ELF_HWID", 0644);

    char pbuf[256];
    const char *eff = NULL;

    /* 2. Absent /proc/bootconfig -> exact 4-param fallback AND load_one_spec forwards it to finit_module */
    eff = kmod_resolve_params(root, hwid_sp, pbuf, sizeof(pbuf));
    assert(strcmp(eff, "hwid_value=0x90000 project=0x1 hwversion=1.9.0 project_name=dijun") == 0);

    struct mock_finit_state fst;
    memset(&fst, 0, sizeof(fst));
    pthread_mutex_init(&fst.mu, NULL);
    kmod_set_test_finit_hook(mock_finit_cb, &fst);
    struct loader_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sysroot = root;
    ctx.mod_dir = mod_dir;
    pthread_mutex_init(&ctx.mu, NULL);
    load_one_spec(&ctx, hwid_sp);
    kmod_set_test_finit_hook(NULL, NULL);
    assert(ctx.loaded == 1u && fst.hwid_calls == 1u);
    assert(strcmp(fst.last_hwid_params,
                  "hwid_value=0x90000 project=0x1 hwversion=1.9.0 project_name=dijun") == 0);

    /* 3. Real /proc/bootconfig override with quoted/unquoted values + forbidden hwc/hwlevel keys ignored */
    write_file_at(root, "/proc/bootconfig",
                  "# Xiaomi 15S Pro dijun bootconfig\n"
                  "androidboot.hwid_value = \"0x90F0008\"\n"
                  "androidboot.hwproject = 0x1;\n"
                  "androidboot.hwversion = \"1.9.0\"\n"
                  "androidboot.hwproductname = \"dijun\"\n"
                  "androidboot.hwc = \"CN\"\n"
                  "androidboot.hwlevel = \"MP\"\n",
                  0644);
    eff = kmod_resolve_params(root, hwid_sp, pbuf, sizeof(pbuf));
    assert(strcmp(eff, "hwid_value=0x90F0008 project=0x1 hwversion=1.9.0 project_name=dijun") == 0);
    assert(strstr(eff, "hwc=") == NULL && strstr(eff, "hwlevel=") == NULL);

    /* 4. load_one_spec passes overridden bootconfig 4-param string into finit_module */
    fst.hwid_calls = 0u;
    fst.last_hwid_params[0] = '\0';
    kmod_set_test_finit_hook(mock_finit_cb, &fst);
    load_one_spec(&ctx, hwid_sp);
    kmod_set_test_finit_hook(NULL, NULL);
    assert(fst.hwid_calls == 1u);
    assert(strcmp(fst.last_hwid_params,
                  "hwid_value=0x90F0008 project=0x1 hwversion=1.9.0 project_name=dijun") == 0);

    /* 5. Partial bootconfig (only hwversion set) -> other 3 fall back cleanly */
    write_file_at(root, "/proc/bootconfig", "androidboot.hwversion = \"1.2.0\"\n", 0644);
    eff = kmod_resolve_params(root, hwid_sp, pbuf, sizeof(pbuf));
    assert(strcmp(eff, "hwid_value=0x90000 project=0x1 hwversion=1.2.0 project_name=dijun") == 0);

    /* 6. Negative hardening: illegal chars, space/injection, unclosed quote, >31B value, trailing junk */
    write_file_at(root, "/proc/bootconfig",
                  "androidboot.hwid_value = \"0x90000 hwc=CN\"\n"
                  "androidboot.hwproject = 0x2;evil=1\n"
                  "androidboot.hwversion = \"1.9.0$bad\"\n"
                  "androidboot.hwproductname = \"unterminated\n"
                  "androidboot.hwversion = \"12345678901234567890123456789012_too_long\"\n"
                  "androidboot.hwproject = \"0x2\" extra_garbage\n",
                  0644);
    eff = kmod_resolve_params(root, hwid_sp, pbuf, sizeof(pbuf));
    assert(strcmp(eff, "hwid_value=0x90000 project=0x1 hwversion=1.9.0 project_name=dijun") == 0);
    assert(strstr(eff, "hwc=") == NULL && strstr(eff, "hwlevel=") == NULL &&
           strchr(eff, ';') == NULL && strchr(eff, '$') == NULL);

    /* 7. Embedded NUL & overlong (>1023B) lines rejected without swallowing subsequent valid line */
    char bc_p[640];
    assert(kmod_join_sysroot_checked(bc_p, sizeof(bc_p), root, "/proc/bootconfig"));
    (void)unlink(bc_p);
    int bfd = open(bc_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(bfd >= 0);
    static const char kBcNul[] = "androidboot.hwversion = \"9.9.9\"\0junk\nandroidboot.hwversion = \"1.9.0\"\n";
    assert(write(bfd, kBcNul, sizeof(kBcNul) - 1u) == (ssize_t)(sizeof(kBcNul) - 1u));
    char overlong[1100];
    memset(overlong, 'x', 1050);
    snprintf(overlong + 1050, sizeof(overlong) - 1050, "\nandroidboot.hwproductname = \"dijun_o1\"\n");
    assert(write(bfd, overlong, strlen(overlong)) == (ssize_t)strlen(overlong));
    close(bfd);
    eff = kmod_resolve_params(root, hwid_sp, pbuf, sizeof(pbuf));
    assert(strcmp(eff, "hwid_value=0x90000 project=0x1 hwversion=1.9.0 project_name=dijun_o1") == 0);

    /* 8. Symlink & FIFO /proc/bootconfig rejected Fail-Closed without blocking */
    write_file_at(root, "/fake_bc_target", "androidboot.hwversion = \"8.8.8\"\n", 0644);
    char fake_tgt[640];
    snprintf(fake_tgt, sizeof(fake_tgt), "%s/fake_bc_target", root);
    (void)unlink(bc_p);
    assert(symlink(fake_tgt, bc_p) == 0);
    eff = kmod_resolve_params(root, hwid_sp, pbuf, sizeof(pbuf));
    assert(strcmp(eff, "hwid_value=0x90000 project=0x1 hwversion=1.9.0 project_name=dijun") == 0);
    (void)unlink(bc_p);
    assert(mkfifo(bc_p, 0644) == 0);
    eff = kmod_resolve_params(root, hwid_sp, pbuf, sizeof(pbuf));
    assert(strcmp(eff, "hwid_value=0x90000 project=0x1 hwversion=1.9.0 project_name=dijun") == 0);
    (void)unlink(bc_p);

    /* 9. 256B param_buf capacity (>128B full 4-param string fits without truncation) + tiny cap fallback */
    write_file_at(root, "/proc/bootconfig",
                  "androidboot.hwid_value = \"0x11111111111111111111111111111\"\n"
                  "androidboot.hwproject = \"0x22222222222222222222222222222\"\n"
                  "androidboot.hwversion = \"3.3.3.3.3.3.3.3.3.3.3.3.3.3.3.3\"\n"
                  "androidboot.hwproductname = \"dijun_product_name_31_chars_ok1\"\n",
                  0644);
    eff = kmod_resolve_params(root, hwid_sp, pbuf, sizeof(pbuf));
    assert(strlen(eff) > 150u && strlen(eff) < 256u);
    assert(strstr(eff, "project_name=dijun_product_name_31_chars_ok1") != NULL);
    char tiny[32];
    const char *eff_tiny = kmod_resolve_params(root, hwid_sp, tiny, sizeof(tiny));
    assert(strcmp(eff_tiny, hwid_sp->params) == 0);

    pthread_mutex_destroy(&ctx.mu);
    pthread_mutex_destroy(&fst.mu);
}

int main(void)
{
    int fd0 = count_open_fds();
    assert(fd0 >= 0);

    const char *tbase = getenv("TMPDIR");
    if (!tbase || !tbase[0]) tbase = "/tmp";
    char tmpl[512];
    int tn = snprintf(tmpl, sizeof(tmpl), "%s/test_mod10s_kmod_XXXXXX", tbase);
    assert(tn > 0 && (size_t)tn < sizeof(tmpl));
    char *tmp = mkdtemp(tmpl);
    assert(tmp != NULL);

    test_t01_dag_invariants_and_blacklist();
    test_t02_full_16ko_load_and_l3_powersave(tmp);
    test_t03_eexist_nonfatal_and_edge_cases(tmp);
    test_t04_dryrun_long_avail_and_async_probe(tmp);
    test_t05_vi5301_dag_and_hardening(tmp);
    test_t06_b000030_d1_hwid_bootconfig_params(tmp);

    cleanup_tree(tmp);
    (void)rmdir(tmp);

    int fd1 = count_open_fds();
    assert(fd1 == fd0);
    printf("TEST_MOD10S_KMOD_LOADER=PASS T01..T06 OK fd_delta=%d\n", fd1 - fd0);
    return 0;
}
