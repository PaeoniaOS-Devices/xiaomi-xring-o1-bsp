/* SPDX-License-Identifier: Apache-2.0
 * test_b000028_t2_sidecar_pipe_and_vndsm.c - 3-mode host sanitizer test
 * (Normal / ASan+UBSan+LSan / TSan, fd_delta=0) for b000028 Track-2 fixes in
 * `bsp/sidecar-init/dijun_sidecar_init.c` + `cam_provider_sidecar_ctrl.c`:
 *   P1: Clean `k_ld_config_txt` (zero SDK 35 vendor contamination in
 *       namespace.system.link.default.shared_libs).
 *   P2: Async non-blocking pipe captures Provider stdout/stderr lines to sc_log
 *       on premature exit (exit_code=42), alongside WIFEXITED=1 exit_code=42.
 *   P3: Rate limiter caps flood stderr output (120 lines -> <=24 + suppression
 *       summary) without stalling event loop or leaking pipe fds (fd_delta=0).
 *   P4: Provider killed by SIGABRT (6) -> captures stderr + WIFSIGNALED=1 term_sig=6.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../src/cam_provider_sidecar_ctrl.h"

extern const char *dijun_sidecar_ld_config_for_test(void);
extern void dijun_test_cam_prov_set_pipe_log_cb(
    void (*cb)(const char *slot_tag, const char *line, void *ctx),
    void *ctx);
extern int dijun_test_cam_prov_hook_run_premature_exit(
    const char *conf_path,
    const struct cam_prov_sys_ops *override_ops,
    void *ops_ctx,
    struct cam_prov_snapshot *out_snap);

static int g_pass = 0;
static int g_fail = 0;

#define PCHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static void write_file_perm(const char *path, const char *content, mode_t mode)
{
    (void)unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd >= 0) {
        if (content && content[0]) {
            ssize_t w = write(fd, content, strlen(content));
            (void)w;
        }
        close(fd);
        (void)chmod(path, mode);
    }
}

struct pipe_capture_ctx {
    pthread_mutex_t mu;
    int pipe_lines;
    int prov_lines;
    int rate_limit_notices;
    char pipe_buf[16384];
    size_t pipe_len;
    char ctrl_buf[8192];
    size_t ctrl_len;
};

static void on_pipe_line(const char *slot_tag, const char *line, void *ctx)
{
    struct pipe_capture_ctx *c = (struct pipe_capture_ctx *)ctx;
    if (!c || !slot_tag || !line) return;
    pthread_mutex_lock(&c->mu);
    c->pipe_lines++;
    if (strstr(slot_tag, "provider-service") != NULL) {
        c->prov_lines++;
    }
    if (strstr(line, "(rate-limited ") != NULL) {
        c->rate_limit_notices++;
    }
    int n = snprintf(c->pipe_buf + c->pipe_len, sizeof(c->pipe_buf) - c->pipe_len,
                     "[%s] %s\n", slot_tag, line);
    if (n > 0 && c->pipe_len + (size_t)n < sizeof(c->pipe_buf)) {
        c->pipe_len += (size_t)n;
    }
    pthread_mutex_unlock(&c->mu);
}

static void on_ctrl_log(const char *msg, void *ctx)
{
    struct pipe_capture_ctx *c = (struct pipe_capture_ctx *)ctx;
    if (!c || !msg) return;
    pthread_mutex_lock(&c->mu);
    int n = snprintf(c->ctrl_buf + c->ctrl_len, sizeof(c->ctrl_buf) - c->ctrl_len, "%s\n", msg);
    if (n > 0 && c->ctrl_len + (size_t)n < sizeof(c->ctrl_buf)) {
        c->ctrl_len += (size_t)n;
    }
    pthread_mutex_unlock(&c->mu);
}

static int mock_mount_bf(const char *dir, uint32_t *maj, void *ctx)
{
    (void)ctx;
    (void)mkdir(dir, 0755);
    if (maj) *maj = 511u;
    return 0;
}

static int mock_umount_bf(const char *dir, void *ctx)
{
    (void)ctx;
    (void)rmdir(dir);
    return 0;
}

static int mock_probe_pending(const char *dir, const char *name, void *ctx)
{
    (void)dir;
    (void)name;
    (void)ctx;
    return -EAGAIN;
}

static void build_case_tree(const char *td, const char *tag, const char *prov_script,
                            char *out_conf, size_t conf_cap)
{
    char cdir[144], bdir[160], pdir[160], sdir[160], spath[160];
    char bin_p[160], bin_sm[160], so_hc[160], so_ma[160];
    snprintf(cdir, sizeof(cdir), "%s/%s", td, tag);
    (void)mkdir(cdir, 0755);
    snprintf(bdir, sizeof(bdir), "%s/bfs", cdir);
    snprintf(pdir, sizeof(pdir), "%s/plg", cdir);
    snprintf(sdir, sizeof(sdir), "%s/sui", cdir);
    (void)mkdir(pdir, 0755);
    (void)mkdir(sdir, 0755);
    snprintf(spath, sizeof(spath), "%s/cp.v1", cdir);
    snprintf(bin_p, sizeof(bin_p), "%s/prov", cdir);
    snprintf(bin_sm, sizeof(bin_sm), "%s/sm", cdir);
    snprintf(so_hc, sizeof(so_hc), "%s/hc.so", cdir);
    snprintf(so_ma, sizeof(so_ma), "%s/ma.so", cdir);
    snprintf(out_conf, conf_cap, "%s/cp.conf", cdir);

    write_file_perm(bin_p, prov_script, 0755);
    write_file_perm(bin_sm, "#!/bin/sh\ntrap 'exit 0' TERM INT\nsleep 15\n", 0755);
    write_file_perm(so_hc, "HC", 0644);
    write_file_perm(so_ma, "MA", 0644);
    for (unsigned i = 0; i < 20u; i++) {
        char fp[192];
        snprintf(fp, sizeof(fp), "%s/p%02u.so", pdir, i);
        write_file_perm(fp, "P", 0644);
    }
    for (unsigned i = 0; i < 15u; i++) {
        char fp[192];
        snprintf(fp, sizeof(fp), "%s/s%02u.so", sdir, i);
        write_file_perm(fp, "S", 0644);
    }
    char conf_txt[1536];
    snprintf(conf_txt, sizeof(conf_txt),
             "enable=1\n"
             "backend_mode=aidl_dual\n"
             "isolate_mount_ns=0\n"
             "binderfs_mount_dir=%s\n"
             "control_sock_path=%s\n"
             "provider_bin=%s\n"
             "servicemanager_bin=%s\n"
             "vndservicemanager_bin=none\n"
             "allocator_bin=none\n"
             "hal_core_so=%s\n"
             "mialgo_so=%s\n"
             "mivi_plugins_dir=%s\n"
             "mivi_suite_dir=%s\n"
             "idle_timeout_ms=100\n"
             "probe_interval_ms=10\n"
             "stop_grace_ms=200\n",
             bdir, spath, bin_p, bin_sm, so_hc, so_ma, pdir, sdir);
    write_file_perm(out_conf, conf_txt, 0644);
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    char td[96];
    snprintf(td, sizeof(td), "%s/sp_%ld", base, (long)getpid());
    (void)mkdir(td, 0755);

    int fd0 = count_open_fds();

    /* P1: Verify k_ld_config_txt removes SDK 35 vendor cross-contamination from namespace.system */
    {
        const char *ldcfg = dijun_sidecar_ld_config_for_test();
        PCHECK(ldcfg != NULL, "P1 ldcfg non-NULL");
        PCHECK(strstr(ldcfg, "namespace.system.link.default.shared_libs = libc.so:libm.so:libdl.so\n") != NULL,
               "P1 clean namespace.system.link.default.shared_libs == libc.so:libm.so:libdl.so");
        PCHECK(strstr(ldcfg, "libstagefright_foundation.so") == NULL,
               "P1 zero libstagefright_foundation.so SDK35 cross-link in k_ld_config_txt");
        PCHECK(strstr(ldcfg, "libdmabufheap.so") == NULL,
               "P1 zero libdmabufheap.so SDK35 cross-link in k_ld_config_txt");
    }

    /* P2: Premature exit_code=42 with stdout+stderr forwarded via async pipe */
    {
        char confp[192];
        build_case_tree(td, "p2",
                        "#!/bin/sh\n"
                        "echo 'PROV_STDOUT_BANNER_OK'\n"
                        "echo 'linker: CANNOT LINK TEST_TOKEN_42' >&2\n"
                        "exit 42\n",
                        confp, sizeof(confp));
        struct pipe_capture_ctx cap;
        memset(&cap, 0, sizeof(cap));
        pthread_mutex_init(&cap.mu, NULL);
        dijun_test_cam_prov_set_pipe_log_cb(on_pipe_line, &cap);

        struct cam_prov_sys_ops ops;
        memset(&ops, 0, sizeof(ops));
        ops.mount_binderfs = mock_mount_bf;
        ops.umount_binderfs = mock_umount_bf;
        ops.probe_aidl_service = mock_probe_pending;
        ops.log_line = on_ctrl_log;

        struct cam_prov_snapshot snap;
        memset(&snap, 0, sizeof(snap));
        int rc = dijun_test_cam_prov_hook_run_premature_exit(confp, &ops, &cap, &snap);
        dijun_test_cam_prov_set_pipe_log_cb(NULL, NULL);

        PCHECK(rc == 0 && snap.state == CAM_PROV_STATE_BACKOFF && snap.resident_procs == 0u,
               "P2 premature exit settled cleanly into BACKOFF with resident=0");
        PCHECK(strstr(cap.pipe_buf, "PROV_STDOUT_BANNER_OK") != NULL,
               "P2 async pipe captured provider stdout");
        PCHECK(strstr(cap.pipe_buf, "linker: CANNOT LINK TEST_TOKEN_42") != NULL,
               "P2 async pipe captured provider stderr");
        PCHECK(strstr(cap.ctrl_buf, "WIFEXITED=1 WIFSIGNALED=0 exit_code=42") != NULL,
               "P2 ctrl log captured exact WIFEXITED=1 exit_code=42");
        pthread_mutex_destroy(&cap.mu);
    }

    /* P3: Flood stderr rate-limiting (120 lines -> capped at 24 + suppression summary) */
    {
        char confp[192];
        build_case_tree(td, "p3",
                        "#!/bin/sh\n"
                        "i=1\n"
                        "while [ $i -le 120 ]; do echo \"FLOOD_LINE_$i\" >&2; i=$((i+1)); done\n"
                        "exit 9\n",
                        confp, sizeof(confp));
        struct pipe_capture_ctx cap;
        memset(&cap, 0, sizeof(cap));
        pthread_mutex_init(&cap.mu, NULL);
        dijun_test_cam_prov_set_pipe_log_cb(on_pipe_line, &cap);

        struct cam_prov_sys_ops ops;
        memset(&ops, 0, sizeof(ops));
        ops.mount_binderfs = mock_mount_bf;
        ops.umount_binderfs = mock_umount_bf;
        ops.probe_aidl_service = mock_probe_pending;
        ops.log_line = on_ctrl_log;

        struct cam_prov_snapshot snap;
        memset(&snap, 0, sizeof(snap));
        int rc = dijun_test_cam_prov_hook_run_premature_exit(confp, &ops, &cap, &snap);
        dijun_test_cam_prov_set_pipe_log_cb(NULL, NULL);

        PCHECK(rc == 0 && snap.resident_procs == 0u, "P3 flood provider reclaimed cleanly");
        PCHECK(cap.prov_lines <= 26 && cap.rate_limit_notices >= 1,
               "P3 rate-limiter capped 120 flood lines to <=24 + suppression notice");
        PCHECK(strstr(cap.pipe_buf, "FLOOD_LINE_1\n") != NULL &&
               strstr(cap.pipe_buf, "(rate-limited ") != NULL,
               "P3 first lines forwarded + suppression summary emitted");
        PCHECK(strstr(cap.ctrl_buf, "WIFEXITED=1 WIFSIGNALED=0 exit_code=9") != NULL,
               "P3 exact exit_code=9 logged");
        pthread_mutex_destroy(&cap.mu);
    }

    /* P4: Signal termination (SIGABRT=6) with stderr message captured before abort */
    {
        char confp[192];
        build_case_tree(td, "p4",
                        "#!/bin/sh\n"
                        "echo 'FATAL_BEFORE_SIGABRT' >&2\n"
                        "kill -6 $$\n"
                        "sleep 1\n",
                        confp, sizeof(confp));
        struct pipe_capture_ctx cap;
        memset(&cap, 0, sizeof(cap));
        pthread_mutex_init(&cap.mu, NULL);
        dijun_test_cam_prov_set_pipe_log_cb(on_pipe_line, &cap);

        struct cam_prov_sys_ops ops;
        memset(&ops, 0, sizeof(ops));
        ops.mount_binderfs = mock_mount_bf;
        ops.umount_binderfs = mock_umount_bf;
        ops.probe_aidl_service = mock_probe_pending;
        ops.log_line = on_ctrl_log;

        struct cam_prov_snapshot snap;
        memset(&snap, 0, sizeof(snap));
        int rc = dijun_test_cam_prov_hook_run_premature_exit(confp, &ops, &cap, &snap);
        dijun_test_cam_prov_set_pipe_log_cb(NULL, NULL);

        PCHECK(rc == 0 && snap.resident_procs == 0u, "P4 SIGABRT provider reclaimed cleanly");
        PCHECK(strstr(cap.pipe_buf, "FATAL_BEFORE_SIGABRT") != NULL,
               "P4 stderr line captured prior to SIGABRT");
        PCHECK(strstr(cap.ctrl_buf, "WIFEXITED=0 WIFSIGNALED=1 term_sig=6") != NULL,
               "P4 exact WIFSIGNALED=1 term_sig=6 logged");
        pthread_mutex_destroy(&cap.mu);
    }

    /* P5 (P1-4): >96 KiB burst (>64 KiB Linux pipe capacity) never blocks provider or leaks fds */
    {
        char confp[192];
        build_case_tree(td, "p5",
                        "#!/bin/sh\n"
                        "i=1\n"
                        "while [ $i -le 1400 ]; do\n"
                        "  echo \"BURST_OVER_64K_LINE_${i}_01234567890123456789012345678901234567890123456789\" >&2\n"
                        "  i=$((i+1))\n"
                        "done\n"
                        "exit 7\n",
                        confp, sizeof(confp));
        struct pipe_capture_ctx cap;
        memset(&cap, 0, sizeof(cap));
        pthread_mutex_init(&cap.mu, NULL);
        dijun_test_cam_prov_set_pipe_log_cb(on_pipe_line, &cap);

        struct cam_prov_sys_ops ops;
        memset(&ops, 0, sizeof(ops));
        ops.mount_binderfs = mock_mount_bf;
        ops.umount_binderfs = mock_umount_bf;
        ops.probe_aidl_service = mock_probe_pending;
        ops.log_line = on_ctrl_log;

        struct cam_prov_snapshot snap;
        memset(&snap, 0, sizeof(snap));
        int rc = dijun_test_cam_prov_hook_run_premature_exit(confp, &ops, &cap, &snap);
        dijun_test_cam_prov_set_pipe_log_cb(NULL, NULL);

        PCHECK(rc == 0 && snap.state == CAM_PROV_STATE_BACKOFF && snap.resident_procs == 0u,
               "P5 >96KiB stderr burst completed without 64KB pipe deadlock");
        PCHECK(cap.rate_limit_notices >= 1 && cap.prov_lines <= 32,
               "P5 burst rate-limited while pipe fully drained to EAGAIN/EOF");
        PCHECK(strstr(cap.ctrl_buf, "WIFEXITED=1 WIFSIGNALED=0 exit_code=7") != NULL,
               "P5 exact exit_code=7 logged after >96KiB burst");
        pthread_mutex_destroy(&cap.mu);
    }

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    PCHECK(fd_delta == 0, "strict fd_delta == 0");
    printf("TEST_B000028_T2_SIDECAR_PIPE_AND_VNDSM pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
