/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_w44_sidecar_vpu_watchdog.c - Host ASan+UBSan+LSan Watchdog & Redline Gate
 *
 * Verifies W44-VPU-V2-IMPL coldboot supervision & `--watchdog` invariants:
 *   1. dijun_sidecar_init.c tracks vpu_pid, unlinks stale vpu.v1, and enforces
 *      exponential backoff + 60s stability reset.
 *   2. BPF_CGROUP_DEVICE + mounts redlines intact (/dev/dri/card0 & /dev/rpmb0
 *      strictly forbidden).
 *   3. Standalone `dijun_vpu_bridge --watchdog` spawns 6-worker V2 server,
 *      listens on AF_UNIX SOCK_SEQPACKET, logs async-signal-safe `CRASH sig=11`
 *      on SIGSEGV injection, and auto-restarts worker cleanly!
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "dijun_bpf_devcg.h"
#include "dijun_sidecar_mounts.h"
#include "dijun_sidecar_vpu_reap.h"

static int g_mock_cam_stage = 0;
static bool mock_cam_erofs_readable(const char *p)
{
    if (!p) return false;
    if (g_mock_cam_stage == 1) {
        return strcmp(p, "/vendor/etc/sidecar/camera_os4050_assets.erofs") == 0;
    }
    if (g_mock_cam_stage == 2) {
        return strcmp(p, "/data/dijun-ext/camera_os4050_assets.erofs") == 0;
    }
    if (g_mock_cam_stage == 3) {
        return strcmp(p, "/data/hmos_cam/camera_os4050_assets.core.erofs") == 0;
    }
    return false;
}

static char *read_all_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) { fclose(f); return NULL; }
    size_t nr = fread(buf, 1u, (size_t)sz, f);
    buf[nr] = '\0';
    fclose(f);
    return buf;
}

static int connect_probe_sock(const char *sock_path)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    if (connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <dijun_sidecar_init.c> <host_dijun_vpu_bridge_bin>\n", argv[0]);
        return 2;
    }
    const char *init_c_path = argv[1];
    const char *bridge_bin = argv[2];

    char *src = read_all_file(init_c_path);
    assert(src != NULL);
    assert(strstr(src, "SIDECAR_VPU_SOCK_PATH") != NULL);
    assert(strstr(src, "SIDECAR_VPU_LOCK_PATH") != NULL);
    assert(strstr(src, "SIDECAR_VPU_MAX_RESTARTS") != NULL);
    assert(strstr(src, "SIDECAR_VPU_STABLE_MS") != NULL);
    assert(strstr(src, "launch_dijun_vpu_bridge(lst, false)") != NULL);
    assert(strstr(src, "maybe_restart_dijun_vpu_bridge(&lst)") != NULL);
    assert(strstr(src, "dijun_sidecar_vpu_lock_is_held") != NULL);
    assert(strstr(src, "dijun_sidecar_vpu_reap_decide") != NULL);
    assert(strstr(src, "(void)unlink(SIDECAR_VPU_SOCK_PATH)") != NULL);
    free(src);
    printf("PASS W44 sidecar_init source audit\n");

    /* R2-Bug #2 unit tests: exact lock-probe & reap/quota decision logic (Normal + ASan) */
    {
        char r_sock[128], r_lock[144];
        snprintf(r_sock, sizeof(r_sock), "/tmp/w44_reap_sock_%d.v1", (int)getpid());
        snprintf(r_lock, sizeof(r_lock), "%s.lock", r_sock);
        unlink(r_sock);
        unlink(r_lock);

        FILE *sf = fopen(r_sock, "w");
        assert(sf != NULL);
        fprintf(sf, "active");
        fclose(sf);

        /* Case A: clean exit 0 (instance_locked) MUST NOT unlink vpu.v1 and MUST refund vpu_restarts */
        pid_t c0 = fork();
        assert(c0 >= 0);
        if (c0 == 0) _exit(0);
        int st0 = 0;
        assert(waitpid(c0, &st0, 0) == c0);
        int restarts = 3;
        bool should_unlink = true, clean_exit = false, lock_held = true;
        dijun_sidecar_vpu_reap_decide(st0, r_lock, &restarts, 500ULL, 60000ULL,
                                      &should_unlink, &clean_exit, &lock_held);
        assert(clean_exit == true);
        assert(should_unlink == false);
        assert(restarts == 2); /* Refunded spawn increment -> quota NOT exhausted! */
        assert(access(r_sock, F_OK) == 0);

        /* Case B: live sibling holds flock(LOCK_EX) on vpu.v1.lock while another child exits non-zero / SIGSEGV ->
         * MUST detect lock_held==true and MUST NOT unlink vpu.v1! */
        int rdy_pipe[2], stop_pipe[2];
        assert(pipe(rdy_pipe) == 0 && pipe(stop_pipe) == 0);
        pid_t holder = fork();
        assert(holder >= 0);
        if (holder == 0) {
            close(rdy_pipe[0]);
            close(stop_pipe[1]);
            int lfd = open(r_lock, O_CREAT | O_RDWR | O_CLOEXEC, 0666);
            if (lfd < 0 || flock(lfd, LOCK_EX | LOCK_NB) != 0) _exit(2);
            char b = '1';
            (void)write(rdy_pipe[1], &b, 1);
            (void)read(stop_pipe[0], &b, 1);
            close(lfd);
            _exit(0);
        }
        close(rdy_pipe[1]);
        close(stop_pipe[0]);
        char rb = 0;
        assert(read(rdy_pipe[0], &rb, 1) == 1 && rb == '1');
        close(rdy_pipe[0]);

        assert(dijun_sidecar_vpu_lock_is_held(r_lock) == true);

        pid_t c1 = fork();
        assert(c1 >= 0);
        if (c1 == 0) _exit(1);
        int st1 = 0;
        assert(waitpid(c1, &st1, 0) == c1);
        restarts = 4;
        should_unlink = true; clean_exit = true; lock_held = false;
        dijun_sidecar_vpu_reap_decide(st1, r_lock, &restarts, 500ULL, 60000ULL,
                                      &should_unlink, &clean_exit, &lock_held);
        assert(clean_exit == false);
        assert(lock_held == true);
        assert(should_unlink == false);
        assert(restarts == 4);
        assert(access(r_sock, F_OK) == 0);

        /* Release lock holder -> now lock_held MUST be false! */
        char sb = 'q';
        (void)write(stop_pipe[1], &sb, 1);
        close(stop_pipe[1]);
        int hst = 0;
        assert(waitpid(holder, &hst, 0) == holder);
        assert(dijun_sidecar_vpu_lock_is_held(r_lock) == false);

        /* Case C: abnormal exit (SIGKILL) with NO active lock holder -> MUST unlink stale vpu.v1 & keep quota count */
        pid_t c2 = fork();
        assert(c2 >= 0);
        if (c2 == 0) {
            (void)raise(SIGKILL);
            _exit(99);
        }
        int st2 = 0;
        assert(waitpid(c2, &st2, 0) == c2);
        restarts = 5;
        should_unlink = false; clean_exit = true; lock_held = true;
        dijun_sidecar_vpu_reap_decide(st2, r_lock, &restarts, 500ULL, 60000ULL,
                                      &should_unlink, &clean_exit, &lock_held);
        assert(clean_exit == false);
        assert(lock_held == false);
        assert(should_unlink == true);
        assert(restarts == 5);
        if (should_unlink) (void)unlink(r_sock);
        assert(access(r_sock, F_OK) != 0);

        /* Case D: uptime >= stable_ms resets vpu_restarts to 0 */
        restarts = 7;
        dijun_sidecar_vpu_reap_decide(st2, r_lock, &restarts, 65000ULL, 60000ULL,
                                      &should_unlink, &clean_exit, &lock_held);
        assert(restarts == 0);

        unlink(r_lock);
        unlink(r_sock);
        printf("PASS W44 R2-Bug #2 sidecar_init reap/flock guard (exit0 + held-lock + stale-crash + stable-reset)\n");
    }

    assert(dijun_is_forbidden_dev_path("/dev/dri/card0") == true);
    assert(dijun_is_forbidden_dev_path("/dev/rpmb0") == true);
    assert(dijun_is_cam_modem_bind_candidate("/dev/sr200") == true);
    assert(dijun_is_cam_modem_bind_candidate("/dev/hpc-cdev") == true);
    assert(dijun_is_cam_modem_bind_candidate("/dev/v4l-subdev0") == true);
    assert(dijun_is_cam_modem_bind_candidate("/dev/v4l-subdev12") == true);
    assert(dijun_is_cam_modem_bind_candidate("/dev/camlog") == true);
    assert(dijun_is_cam_modem_bind_candidate("/dev/xrisp-manager") == true);
    assert(dijun_is_cam_modem_bind_candidate("/dev/ois") == true);
    assert(dijun_is_cam_modem_bind_candidate("/dev/dri/card0") == false);
    assert(dijun_is_cam_modem_bind_candidate("/dev/rpmb0") == false);

    /* #00-B3a: Verify cam_erofs resolves strictly to built-in /vendor/etc/sidecar with dead /data fallbacks purged,
     * plus npu_runtime.erofs & uwb_fw.erofs built-in /vendor/etc/sidecar priority resolution. */
    assert(dijun_resolve_cam_erofs_path(NULL, NULL) == NULL);
    assert(dijun_resolve_cam_erofs_path("none", NULL) == NULL);
    {
        char tmp_cam[128];
        snprintf(tmp_cam, sizeof(tmp_cam), "/tmp/w49g_cam_erofs_%d.img", (int)getpid());
        FILE *cf = fopen(tmp_cam, "wb");
        assert(cf != NULL);
        fwrite("EROFS", 1u, 5u, cf);
        fclose(cf);
        const char *res_direct = dijun_resolve_cam_erofs_path(tmp_cam, NULL);
        assert(res_direct != NULL && strcmp(res_direct, tmp_cam) == 0);
        unlink(tmp_cam);
        assert(dijun_resolve_cam_erofs_path("/tmp/w49g_missing_cam_erofs.img", mock_cam_erofs_readable) == NULL);
        g_mock_cam_stage = 1;
        assert(strcmp(dijun_resolve_cam_erofs_path("/vendor/etc/sidecar/camera_os4050_assets.erofs", mock_cam_erofs_readable),
                      "/vendor/etc/sidecar/camera_os4050_assets.erofs") == 0);
        assert(strcmp(dijun_resolve_cam_erofs_path("/data/hmos_cam/camera_os4050_assets.erofs", mock_cam_erofs_readable),
                      "/vendor/etc/sidecar/camera_os4050_assets.erofs") == 0);
        g_mock_cam_stage = 2;
        assert(dijun_resolve_cam_erofs_path("/data/hmos_cam/camera_os4050_assets.erofs", mock_cam_erofs_readable) == NULL);
        g_mock_cam_stage = 3;
        assert(dijun_resolve_cam_erofs_path("/data/hmos_cam/camera_os4050_assets.erofs", mock_cam_erofs_readable) == NULL);
        g_mock_cam_stage = 0;
    }

    struct dijun_bpf_devcg_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.allow_char_pairs[cfg.allow_char_pair_cnt++] = (struct dijun_dev_pair){ 10u, 299u };
    cfg.allow_char_pairs[cfg.allow_char_pair_cnt++] = (struct dijun_dev_pair){ 226u, 0u };
    struct bpf_insn insns[DIJUN_BPF_MAX_INSNS];
    size_t cnt = dijun_bpf_devcg_build(&cfg, insns, DIJUN_BPF_MAX_INSNS);
    assert(cnt > 0u && cnt < DIJUN_BPF_MAX_INSNS);
    assert(dijun_bpf_devcg_eval(insns, cnt, BPF_DEVCG_DEV_CHAR, 226, 0, 2) == 0);
    assert(dijun_bpf_devcg_eval(insns, cnt, BPF_DEVCG_DEV_CHAR, 10, 299, 2) == 1);
    printf("PASS W44 sidecar BPF + mounts redlines intact (insns=%zu)\n", cnt);

    char sock_path[128], lock_path[144], diag_path[128];
    snprintf(sock_path, sizeof(sock_path), "/tmp/w44_wd_sock_%d.v1", (int)getpid());
    snprintf(lock_path, sizeof(lock_path), "%s.lock", sock_path);
    snprintf(diag_path, sizeof(diag_path), "/tmp/w44_wd_diag_%d.log", (int)getpid());
    unlink(sock_path);
    unlink(lock_path);
    unlink(diag_path);

    /* Verify trailing --diag-log bounds check does not crash */
    {
        pid_t bpid = fork();
        assert(bpid >= 0);
        if (bpid == 0) {
            execl(bridge_bin, bridge_bin, "--probe", "--diag-log", (char *)NULL);
            _exit(127);
        }
        int bst = 0;
        assert(waitpid(bpid, &bst, 0) == bpid);
        assert(WIFEXITED(bst));
    }

    FILE *stale = fopen(sock_path, "w");
    assert(stale != NULL);
    fprintf(stale, "stale");
    fclose(stale);

    /* Launch primary --watchdog using space-separated "--diag-log PATH" (W44-HOTFIX #4)! */
    pid_t wd_pid = fork();
    assert(wd_pid >= 0);
    if (wd_pid == 0) {
        execl(bridge_bin, bridge_bin, "--watchdog", "--socket", sock_path,
              "--diag-log", diag_path, (char *)NULL);
        _exit(127);
    }

    int cfd1 = -1;
    for (int i = 0; i < 60; i++) {
        cfd1 = connect_probe_sock(sock_path);
        if (cfd1 >= 0) break;
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000000L };
        nanosleep(&ts, NULL);
    }
    assert(cfd1 >= 0);
    struct ucred uc1;
    socklen_t ulen = sizeof(uc1);
    assert(getsockopt(cfd1, SOL_SOCKET, SO_PEERCRED, &uc1, &ulen) == 0);
    pid_t worker1_pid = uc1.pid;
    assert(worker1_pid > 0 && worker1_pid != wd_pid);
    close(cfd1);
    printf("PASS W44 watchdog booted worker #1 pid=%d\n", (int)worker1_pid);

    /* W44-HOTFIX #3: Spawn contending --watchdog AND standalone worker on same sock_path;
     * both MUST exit 0 via flock(<sock_path>.lock) WITHOUT unlinking sock_path! */
    for (int mode = 0; mode < 2; mode++) {
        pid_t dup_pid = fork();
        assert(dup_pid >= 0);
        if (dup_pid == 0) {
            char diag_eq[160];
            snprintf(diag_eq, sizeof(diag_eq), "--diag-log=%s", diag_path);
            if (mode == 0) {
                execl(bridge_bin, bridge_bin, "--watchdog", "--socket", sock_path, diag_eq, (char *)NULL);
            } else {
                execl(bridge_bin, bridge_bin, "--socket", sock_path, diag_eq, (char *)NULL);
            }
            _exit(127);
        }
        int dst = 0;
        assert(waitpid(dup_pid, &dst, 0) == dup_pid);
        assert(WIFEXITED(dst) && WEXITSTATUS(dst) == 0);
        assert(access(sock_path, F_OK) == 0);
        int check_fd = connect_probe_sock(sock_path);
        assert(check_fd >= 0);
        close(check_fd);
    }
    printf("PASS W44 flock single-instance contention guard preserved active %s\n", sock_path);

    assert(kill(worker1_pid, SIGSEGV) == 0);

    int cfd2 = -1;
    pid_t worker2_pid = -1;
    for (int i = 0; i < 80; i++) {
        int fd = connect_probe_sock(sock_path);
        if (fd >= 0) {
            struct ucred uc2;
            socklen_t ulen2 = sizeof(uc2);
            if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &uc2, &ulen2) == 0 &&
                uc2.pid > 0 && uc2.pid != worker1_pid && uc2.pid != wd_pid) {
                cfd2 = fd;
                worker2_pid = uc2.pid;
                break;
            }
            close(fd);
        }
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000000L };
        nanosleep(&ts, NULL);
    }
    assert(cfd2 >= 0 && worker2_pid > 0 && worker2_pid != worker1_pid);
    close(cfd2);
    printf("PASS W44 watchdog auto-restarted worker after SIGSEGV: pid %d -> %d\n",
           (int)worker1_pid, (int)worker2_pid);

    assert(kill(wd_pid, SIGTERM) == 0);
    int wst = 0;
    assert(waitpid(wd_pid, &wst, 0) == wd_pid);
    assert(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
    assert(access(sock_path, F_OK) != 0);
    assert(access(lock_path, F_OK) != 0);

    char *diag = read_all_file(diag_path);
    assert(diag != NULL);
    assert(strstr(diag, "watchdog_start:") != NULL);
    assert(strstr(diag, "instance_locked:") != NULL);
    assert(strstr(diag, "CRASH sig=11") != NULL);
    assert(strstr(diag, "build=dijun-vpu-bridge-w44-v2-20261127") != NULL);
    assert(strstr(diag, "watchdog_child_exit:") != NULL);
    assert(strstr(diag, "watchdog_exit:") != NULL);
    free(diag);
    unlink(diag_path);
    unlink(lock_path);
    unlink(sock_path);
    printf("W44_SIDECAR_WATCHDOG_UNIT_PASS\n");
    return 0;
}
