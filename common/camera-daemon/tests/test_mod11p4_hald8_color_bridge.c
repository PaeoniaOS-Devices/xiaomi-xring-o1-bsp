/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun #11.4 Hald8Color Camera Fail-Closed Arbiter Bridge — Host 3-Mode Verification Suite
 *
 * Verified under:
 *   1. Clang Normal -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror
 *   2. Clang ASan + UBSan + LSan (-fsanitize=address,undefined -fno-sanitize-recover=all)
 *   3. Clang TSan (-fsanitize=thread) x3 consecutive runs
 *
 * Strictly checks fd_delta == 0 on EVERY test case.
 */

#define _GNU_SOURCE

#include "dijun_hald8_color_cam_arbiter.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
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

static int g_failures = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') {
            n++;
        }
    }
    closedir(d);
    return n;
}

static void sleep_ms(uint32_t ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

/* ============================================================================
 * Mock cam.v1 Server (binary wire compatible with xring_cam_host cam_server_core.cpp)
 * Supports both in-process thread (for TSan multi-thread tests) and separate
 * process (for fork-clean supervised SIGKILL/preempt tests).
 * ============================================================================ */

struct mock_cam_opts {
    const char *sock_path;
    mode_t      sock_mode;
    uint32_t    acquire_delay_ms;
    int         refuse_isp_yield;       /* Keep isp_worker_pid != 0 to test Fail-Closed */
    uint32_t    preempt_after_ms;       /* Push DIJUN_LCA_EVT_PREEMPTED after acquire */
    uint32_t    reclaim_diag_delay_ms;  /* Simulates xring_cam_host WaitIspWorkerReadyBounded(1500u) */
    const char *stats_file;             /* Optional file written on exit/updates */
};

struct mock_cam_state {
    uint32_t active_route;
    uint32_t active_priority;
    uint64_t active_sid;
    uint64_t next_sid;
    uint32_t isp_yielded;
    int32_t  isp_worker_pid;
    uint32_t handover_cnt;
    uint32_t reclaim_cnt;
    int      owner_fd;
    uint64_t preempt_fire_ms;
    int      reclaim_pending_delay;
};

static uint64_t test_mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void mock_write_stats(const char *path, const struct mock_cam_state *st)
{
    if (!path || !path[0]) return;
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return;
    char buf[256];
    int n = snprintf(
        buf, sizeof(buf),
        "active_route=%u\nisp_yielded=%u\nisp_worker_pid=%d\nhandover_cnt=%u\nreclaim_cnt=%u\n",
        st->active_route,
        st->isp_yielded,
        st->isp_worker_pid,
        st->handover_cnt,
        st->reclaim_cnt);
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
    close(fd);
}

static int mock_send_frame(int fd, uint16_t op, uint16_t flags, uint32_t seq, int32_t status, const void *pay, uint32_t plen)
{
    struct dijun_lca_sc_hdr24 h;
    memset(&h, 0, sizeof(h));
    h.magic = DIJUN_LCA_SC_MAGIC;
    h.version = DIJUN_LCA_SC_VERSION;
    h.subsys = DIJUN_LCA_SUBSYS_CAM;
    h.opcode = op;
    h.flags = flags;
    h.seq_id = seq;
    h.status = status;
    h.payload_len = plen;

    struct iovec iov[2];
    iov[0].iov_base = &h;
    iov[0].iov_len = sizeof(h);
    iov[1].iov_base = (void *)pay;
    iov[1].iov_len = plen;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = plen ? 2u : 1u;
    ssize_t s = sendmsg(fd, &msg, MSG_NOSIGNAL);
    return (s == (ssize_t)(sizeof(h) + plen)) ? 0 : -1;
}

static void mock_handle_client_msg(int cfd, const struct mock_cam_opts *opts, struct mock_cam_state *st, const uint8_t *buf, ssize_t n)
{
    if (n < (ssize_t)sizeof(struct dijun_lca_sc_hdr24)) return;
    struct dijun_lca_sc_hdr24 h;
    memcpy(&h, buf, sizeof(h));
    if (h.magic != DIJUN_LCA_SC_MAGIC) return;

    const uint8_t *pay = buf + sizeof(h);
    if (h.opcode == DIJUN_LCA_OP_ACQUIRE_SESSION && h.payload_len >= sizeof(struct dijun_lca_acquire_req)) {
        if (opts->acquire_delay_ms > 0u) {
            sleep_ms(opts->acquire_delay_ms);
        }
        struct dijun_lca_acquire_req req;
        memcpy(&req, pay, sizeof(req));
        st->active_sid = st->next_sid++;
        st->active_route = req.route;
        st->active_priority = req.priority;
        st->owner_fd = cfd;
        if (req.route == DIJUN_LCA_ROUTE_ANCO_B) {
            st->handover_cnt++;
            if (opts->refuse_isp_yield) {
                st->isp_yielded = 0u;
                st->isp_worker_pid = 9999;
            } else {
                st->isp_yielded = 1u;
                st->isp_worker_pid = 0;
            }
            if (opts->preempt_after_ms > 0u) {
                st->preempt_fire_ms = test_mono_ms() + opts->preempt_after_ms;
            }
        }
        struct dijun_lca_acquire_resp resp;
        memset(&resp, 0, sizeof(resp));
        resp.session_id = st->active_sid;
        resp.granted_route = st->active_route;
        resp.sensor_mask = 0x1Fu;
        resp.isp_hw_version = 0x00010100u;
        (void)mock_send_frame(cfd, h.opcode, DIJUN_LCA_FLAG_RESP, h.seq_id, 0, &resp, sizeof(resp));
        mock_write_stats(opts->stats_file, st);
    } else if (h.opcode == DIJUN_LCA_OP_RELEASE_SESSION && h.payload_len >= sizeof(struct dijun_lca_release_req)) {
        if (st->active_route == DIJUN_LCA_ROUTE_ANCO_B) {
            st->reclaim_cnt++;
        }
        st->active_route = DIJUN_LCA_ROUTE_HMOS_A;
        st->active_priority = DIJUN_LCA_PRIO_HMOS_A;
        st->active_sid = 0ULL;
        st->isp_yielded = 0u;
        st->isp_worker_pid = 4242;
        st->owner_fd = -1;
        st->preempt_fire_ms = 0ULL;
        if (opts->reclaim_diag_delay_ms > 0u) {
            st->reclaim_pending_delay = 1;
        }
        (void)mock_send_frame(cfd, h.opcode, DIJUN_LCA_FLAG_RESP, h.seq_id, 0, NULL, 0u);
        mock_write_stats(opts->stats_file, st);
    } else if (h.opcode == DIJUN_LCA_OP_GET_ARBITER_DIAG) {
        if (st->reclaim_pending_delay && opts->reclaim_diag_delay_ms > 0u) {
            st->reclaim_pending_delay = 0;
            sleep_ms(opts->reclaim_diag_delay_ms);
        }
        struct dijun_lca_arbiter_diag_resp diag;
        memset(&diag, 0, sizeof(diag));
        diag.active_route = st->active_route;
        diag.active_priority = st->active_priority;
        diag.active_session_id = st->active_sid;
        diag.isp_yielded_to_route_b = st->isp_yielded;
        diag.route_b_handover_count = st->handover_cnt;
        diag.route_a_reclaim_count = st->reclaim_cnt;
        diag.last_handover_us = 1200ULL;
        diag.isp_worker_pid = st->isp_worker_pid;
        (void)mock_send_frame(cfd, h.opcode, DIJUN_LCA_FLAG_RESP, h.seq_id, 0, &diag, sizeof(diag));
    }
}

static int mock_server_run(const struct mock_cam_opts *opts, int ready_wr_fd, volatile int *stop_flag)
{
    (void)unlink(opts->sock_path);
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (lfd < 0) return 1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", opts->sock_path);
    if (bind(lfd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(lfd);
        return 1;
    }
    (void)chmod(opts->sock_path, opts->sock_mode);
    if (listen(lfd, 8) != 0) {
        close(lfd);
        (void)unlink(opts->sock_path);
        return 1;
    }
    if (ready_wr_fd >= 0) {
        char ok = 'R';
        ssize_t w = write(ready_wr_fd, &ok, 1u);
        (void)w;
        close(ready_wr_fd);
    }

    struct mock_cam_state st;
    memset(&st, 0, sizeof(st));
    st.active_route = DIJUN_LCA_ROUTE_HMOS_A;
    st.active_priority = DIJUN_LCA_PRIO_HMOS_A;
    st.next_sid = 1001ULL;
    st.isp_worker_pid = 4242;
    st.owner_fd = -1;
    mock_write_stats(opts->stats_file, &st);

    int clients[16];
    for (int i = 0; i < 16; ++i) clients[i] = -1;

    while (!stop_flag || !__atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) {
        if (st.preempt_fire_ms > 0ULL && st.owner_fd >= 0 && test_mono_ms() >= st.preempt_fire_ms) {
            struct dijun_lca_preempt_evt evt;
            memset(&evt, 0, sizeof(evt));
            evt.victim_session_id = st.active_sid;
            evt.new_owner_route = DIJUN_LCA_ROUTE_HMOS_A;
            evt.deadline_ms = 50u;
            (void)mock_send_frame(st.owner_fd, DIJUN_LCA_EVT_PREEMPTED, DIJUN_LCA_FLAG_EVT, 0u, 0, &evt, sizeof(evt));
            st.preempt_fire_ms = 0ULL;
        }

        struct pollfd pfds[17];
        nfds_t nfds = 0;
        pfds[nfds].fd = lfd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
        int map_idx[17];
        map_idx[0] = -1;
        for (int i = 0; i < 16; ++i) {
            if (clients[i] >= 0) {
                pfds[nfds].fd = clients[i];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                map_idx[nfds] = i;
                nfds++;
            }
        }
        int pr = poll(pfds, nfds, 10);
        if (pr <= 0) continue;

        if ((pfds[0].revents & POLLIN) != 0) {
            int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (cfd >= 0) {
                int placed = 0;
                for (int i = 0; i < 16; ++i) {
                    if (clients[i] < 0) {
                        clients[i] = cfd;
                        placed = 1;
                        break;
                    }
                }
                if (!placed) close(cfd);
            }
        }
        for (nfds_t k = 1; k < nfds; ++k) {
            if ((pfds[k].revents & (POLLIN | POLLHUP | POLLERR)) == 0) continue;
            int idx = map_idx[k];
            int cfd = clients[idx];
            uint8_t buf[512];
            ssize_t r = recv(cfd, buf, sizeof(buf), MSG_DONTWAIT);
            if (r <= 0) {
                if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                close(cfd);
                clients[idx] = -1;
            } else {
                mock_handle_client_msg(cfd, opts, &st, buf, r);
            }
        }
    }

    for (int i = 0; i < 16; ++i) {
        if (clients[i] >= 0) close(clients[i]);
    }
    close(lfd);
    (void)unlink(opts->sock_path);
    return 0;
}

static volatile sig_atomic_t g_proc_srv_stop = 0;
static void proc_srv_sig(int s)
{
    (void)s;
    g_proc_srv_stop = 1;
}

static pid_t spawn_mock_server_proc_ex(
    const char *self_exe,
    const char *sock_path,
    const char *mode_oct,
    const char *delay_ms,
    const char *refuse_yield,
    const char *preempt_ms,
    const char *reclaim_diag_delay_ms,
    const char *stats_file)
{
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        char rfd_s[32];
        snprintf(rfd_s, sizeof(rfd_s), "%d", pfd[1]);
        char *const av[] = {
            (char *)self_exe,
            (char *)"--helper-mock-server",
            (char *)sock_path,
            (char *)mode_oct,
            (char *)delay_ms,
            (char *)refuse_yield,
            (char *)preempt_ms,
            (char *)reclaim_diag_delay_ms,
            (char *)stats_file,
            rfd_s,
            NULL,
        };
        execv(self_exe, av);
        _exit(127);
    }
    close(pfd[1]);
    char ch = 0;
    struct pollfd pf;
    pf.fd = pfd[0];
    pf.events = POLLIN;
    pf.revents = 0;
    if (poll(&pf, 1u, 3000) > 0) {
        ssize_t r = read(pfd[0], &ch, 1u);
        (void)r;
    }
    close(pfd[0]);
    return (ch == 'R') ? pid : -1;
}

static pid_t spawn_mock_server_proc(
    const char *self_exe,
    const char *sock_path,
    const char *mode_oct,
    const char *delay_ms,
    const char *refuse_yield,
    const char *preempt_ms,
    const char *stats_file)
{
    return spawn_mock_server_proc_ex(
        self_exe, sock_path, mode_oct, delay_ms, refuse_yield, preempt_ms, "0", stats_file);
}

static void stop_mock_server_proc(pid_t pid)
{
    if (pid <= 0) return;
    (void)kill(pid, SIGTERM);
    int wst = 0;
    for (int i = 0; i < 100; ++i) {
        if (waitpid(pid, &wst, WNOHANG) == pid) return;
        sleep_ms(10u);
    }
    (void)kill(pid, SIGKILL);
    (void)waitpid(pid, &wst, 0);
}

static int read_stat_key(const char *path, const char *key, int *val_out)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    const char *p = strstr(buf, key);
    if (!p) return -1;
    *val_out = atoi(p + strlen(key));
    return 0;
}

/* ============================================================================
 * TSan Multi-Thread Stress Worker (fork-free phase!)
 * ============================================================================ */

struct tsan_thread_ctx {
    struct dijun_lca_cfg cfg;
    volatile int        *srv_stop;
    int                  ready_fd;
    struct mock_cam_opts srv_opts;
};

static void *tsan_mock_srv_thread(void *arg)
{
    struct tsan_thread_ctx *tc = (struct tsan_thread_ctx *)arg;
    (void)mock_server_run(&tc->srv_opts, tc->ready_fd, tc->srv_stop);
    return NULL;
}

static void *tsan_client_worker(void *arg)
{
    const struct dijun_lca_cfg *cfg = (const struct dijun_lca_cfg *)arg;
    for (int i = 0; i < 15; ++i) {
        struct dijun_lca_status_result st;
        int rc = dijun_lca_status(cfg, &st);
        CHECK(rc == 0, "tsan concurrent status rc == 0");

        int lfd = -1;
        int frc = dijun_lca_acquire_flock(cfg->lock_path, &lfd);
        if (frc == 0) {
            sleep_ms(1u);
            (void)flock(lfd, LOCK_UN);
            close(lfd);
        } else {
            CHECK(frc == -EBUSY, "tsan flock contention returns -EBUSY");
        }
    }
    return NULL;
}

/* ============================================================================
 * Main Test Runner + Self-Re-Exec Helpers
 * ============================================================================ */

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);

    /* Self-re-exec helper modes (zero external /bin/sh needed) */
    if (argc >= 10 && strcmp(argv[1], "--helper-mock-server") == 0) {
        signal(SIGTERM, proc_srv_sig);
        signal(SIGINT, proc_srv_sig);
        struct mock_cam_opts opts;
        memset(&opts, 0, sizeof(opts));
        opts.sock_path = argv[2];
        opts.sock_mode = (mode_t)strtoul(argv[3], NULL, 8);
        opts.acquire_delay_ms = (uint32_t)strtoul(argv[4], NULL, 10);
        opts.refuse_isp_yield = atoi(argv[5]);
        opts.preempt_after_ms = (uint32_t)strtoul(argv[6], NULL, 10);
        opts.reclaim_diag_delay_ms = (uint32_t)strtoul(argv[7], NULL, 10);
        opts.stats_file = argv[8];
        int rfd = atoi(argv[9]);
        return mock_server_run(&opts, rfd, (volatile int *)&g_proc_srv_stop);
    }
    if (argc >= 3 && strcmp(argv[1], "--helper-touch-ok") == 0) {
        int fd = open(argv[2], O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) {
            ssize_t w = write(fd, "OK\n", 3u);
            (void)w;
            close(fd);
            return 0;
        }
        return 1;
    }
    if (argc >= 2 && strcmp(argv[1], "--helper-fail") == 0) {
        return 7;
    }
    if (argc >= 3 && strcmp(argv[1], "--helper-child-sigkill") == 0) {
        int fd = open(argv[2], O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) {
            ssize_t w = write(fd, "KILLING\n", 8u);
            (void)w;
            close(fd);
        }
        (void)kill(getpid(), SIGKILL);
        _exit(99);
    }
    if (argc >= 3 && strcmp(argv[1], "--helper-child-sleep") == 0) {
        int fd = open(argv[2], O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) {
            ssize_t w = write(fd, "SLEEPING\n", 9u);
            (void)w;
            close(fd);
        }
        sleep_ms(3000u);
        return 0;
    }

    /* Resolve self executable path (canonical, short temp dir on NVMe .build_tmp or argument) */
    const char *work_dir = (argc >= 2) ? argv[1] : "/tmp";
    char exe_buf[4096];
    ssize_t elen = readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1u);
    CHECK(elen > 0, "readlink /proc/self/exe");
    if (elen <= 0) return 1;
    exe_buf[elen] = '\0';

    char td_tmpl[128];
    snprintf(td_tmpl, sizeof(td_tmpl), "%s/uXXXXXX", work_dir);
    char *td = mkdtemp(td_tmpl);
    CHECK(td != NULL, "mkdtemp test dir");
    if (!td) return 1;

    char sock_ok[108], sock_badmode[108], sock_slow[108], sock_noyield[108], sock_preempt[108];
    char lock_p[128], state_p[128], stats_p[128], mnt_mk[128], umnt_mk[128], child_mk[128];
    snprintf(sock_ok, sizeof(sock_ok), "%s/c.v1", td);
    snprintf(sock_badmode, sizeof(sock_badmode), "%s/b.v1", td);
    snprintf(sock_slow, sizeof(sock_slow), "%s/s.v1", td);
    snprintf(sock_noyield, sizeof(sock_noyield), "%s/n.v1", td);
    snprintf(sock_preempt, sizeof(sock_preempt), "%s/p.v1", td);
    snprintf(lock_p, sizeof(lock_p), "%s/arb.lock", td);
    snprintf(state_p, sizeof(state_p), "%s/arb.state", td);
    snprintf(stats_p, sizeof(stats_p), "%s/srv.stats", td);
    snprintf(mnt_mk, sizeof(mnt_mk), "%s/mnt.ok", td);
    snprintf(umnt_mk, sizeof(umnt_mk), "%s/umnt.ok", td);
    snprintf(child_mk, sizeof(child_mk), "%s/child.ok", td);

    /* ========================================================================
     * PHASE 1 (Single-Threaded): All fork/exec supervised + IPC + Security Tests
     * ======================================================================== */

    /* TEST 1: Path validation & security gate negative tests */
    {
        int fd0 = count_open_fds();
        CHECK(dijun_lca_validate_abs_path(NULL, 108) == -EINVAL, "reject NULL path");
        CHECK(dijun_lca_validate_abs_path("relative/cam.v1", 108) == -EINVAL, "reject relative path");
        CHECK(dijun_lca_validate_abs_path("/tmp/../cam.v1", 108) == -EINVAL, "reject .. traversal");
        CHECK(dijun_lca_validate_abs_path("/tmp//cam.v1", 108) == -EINVAL, "reject double slash");
        CHECK(dijun_lca_validate_abs_path("/tmp/./cam.v1", 108) == -EINVAL, "reject dot segment");
        CHECK(dijun_lca_validate_abs_path("/tmp/cam.v1/", 108) == -EINVAL, "reject trailing slash");

        /* Regular file with 0660 at socket path -> -ENOTSOCK */
        char reg_p[108];
        snprintf(reg_p, sizeof(reg_p), "%s/reg.v1", td);
        int rfd = open(reg_p, O_CREAT | O_WRONLY | O_CLOEXEC, 0660);
        if (rfd >= 0) close(rfd);
        (void)chmod(reg_p, 0660);

        struct dijun_lca_cfg cfg;
        dijun_lca_cfg_init(&cfg);
        cfg.socket_path = reg_p;
        cfg.allow_self_cred = 1;
        int sfd = -1;
        CHECK(dijun_lca_connect_verified(&cfg, &sfd, NULL, NULL, NULL) == -ENOTSOCK, "reject regular file");
        CHECK(sfd == -1, "sfd remains -1");
        (void)unlink(reg_p);
        CHECK(count_open_fds() == fd0, "TEST 1 fd_delta == 0");
    }

    /* TEST 2: Normal <120ms handover, status, release, symlink & 0666 & SO_PEERCRED blocking */
    {
        int fd0 = count_open_fds();
        pid_t srv = spawn_mock_server_proc(exe_buf, sock_ok, "0660", "0", "0", "0", stats_p);
        CHECK(srv > 0, "spawn mock server 0660");

        /* 2a. Normal <120ms PAUSE_EXCLUSIVE + status + RESUME_NATIVE */
        struct dijun_lca_cfg cfg;
        dijun_lca_cfg_init(&cfg);
        cfg.socket_path = sock_ok;
        cfg.lock_path = lock_p;
        cfg.state_path = state_p;
        cfg.timeout_ms = 120u;
        cfg.allow_self_cred = 1;

        struct dijun_lca_acquire_result ares;
        int rc = dijun_lca_acquire(&cfg, &ares);
        CHECK(rc == 0, "normal acquire rc == 0");
        CHECK(ares.session_id != 0ULL, "session_id assigned");
        CHECK(ares.granted_route == DIJUN_LCA_ROUTE_ANCO_B, "granted_route == ANCO_B");
        CHECK(ares.isp_yielded_to_route_b == 1u, "isp_yielded_to_route_b == 1");
        CHECK(ares.isp_worker_pid == 0, "isp_worker_pid == 0");
        CHECK(ares.handover_us < 120000ULL, "handover_us < 120ms");
        CHECK(ares.peer_uid == geteuid() && ares.peer_gid == getegid(), "peer cred verified");

        struct dijun_lca_status_result st;
        rc = dijun_lca_status(&cfg, &st);
        CHECK(rc == 0, "status rc == 0");
        CHECK(st.active_route == DIJUN_LCA_ROUTE_ANCO_B, "status shows ANCO_B");
        CHECK(st.lock_busy == 0, "lock not busy after one-shot acquire");

        rc = dijun_lca_release(&cfg, ares.session_id, 0u);
        CHECK(rc == 0, "release rc == 0");
        rc = dijun_lca_status(&cfg, &st);
        CHECK(rc == 0 && st.active_route == DIJUN_LCA_ROUTE_HMOS_A, "native Route A restored");

        /* 2b. Symlink leaf pointing to valid 0660 socket -> -ELOOP */
        char sym_leaf[108];
        snprintf(sym_leaf, sizeof(sym_leaf), "%s/sym.v1", td);
        CHECK(symlink(sock_ok, sym_leaf) == 0, "create symlink leaf");
        cfg.socket_path = sym_leaf;
        int sfd = -1;
        CHECK(dijun_lca_connect_verified(&cfg, &sfd, NULL, NULL, NULL) == -ELOOP, "reject symlink leaf (-ELOOP)");
        (void)unlink(sym_leaf);

        /* 2c. Symlink intermediate directory -> -ELOOP */
        char sym_dir[96], via_symdir[108];
        snprintf(sym_dir, sizeof(sym_dir), "%s/sd", td);
        snprintf(via_symdir, sizeof(via_symdir), "%s/c.v1", sym_dir);
        CHECK(symlink(td, sym_dir) == 0, "create symlink dir");
        cfg.socket_path = via_symdir;
        CHECK(dijun_lca_connect_verified(&cfg, &sfd, NULL, NULL, NULL) == -ELOOP, "reject symlink intermediate dir");
        (void)unlink(sym_dir);

        /* 2d. Disallowed SO_PEERCRED UID/GID -> -EACCES */
        cfg.socket_path = sock_ok;
        cfg.allow_self_cred = 0;
        cfg.allowed_uids[0] = 65530u;
        cfg.allowed_uid_count = 1u;
        cfg.allowed_gids[0] = 65530u;
        cfg.allowed_gid_count = 1u;
        CHECK(dijun_lca_connect_verified(&cfg, &sfd, NULL, NULL, NULL) == -EACCES, "reject disallowed UID/GID");

        /* 2e. Non-0660 socket mode (0666 and 0644) -> -EPERM */
        pid_t srv_bad = spawn_mock_server_proc(exe_buf, sock_badmode, "0666", "0", "0", "0", stats_p);
        CHECK(srv_bad > 0, "spawn mock server 0666");
        dijun_lca_cfg_init(&cfg);
        cfg.socket_path = sock_badmode;
        cfg.allow_self_cred = 1;
        CHECK(dijun_lca_connect_verified(&cfg, &sfd, NULL, NULL, NULL) == -EPERM, "reject 0666 socket");
        (void)chmod(sock_badmode, 0644);
        CHECK(dijun_lca_connect_verified(&cfg, &sfd, NULL, NULL, NULL) == -EPERM, "reject 0644 socket");
        stop_mock_server_proc(srv_bad);

        stop_mock_server_proc(srv);
        CHECK(count_open_fds() == fd0, "TEST 2 fd_delta == 0");
    }

    /* TEST 3: Timeout >120ms Fail-Closed & ISP-not-yielded Fail-Closed */
    {
        int fd0 = count_open_fds();
        pid_t srv_slow = spawn_mock_server_proc(exe_buf, sock_slow, "0660", "180", "0", "0", stats_p);
        CHECK(srv_slow > 0, "spawn slow mock server");
        struct dijun_lca_cfg cfg;
        dijun_lca_cfg_init(&cfg);
        cfg.socket_path = sock_slow;
        cfg.lock_path = lock_p;
        cfg.timeout_ms = 60u;
        cfg.allow_self_cred = 1;
        struct dijun_lca_acquire_result ares;
        int rc = dijun_lca_acquire(&cfg, &ares);
        CHECK(rc == -ETIMEDOUT, "slow server triggers Fail-Closed -ETIMEDOUT");
        stop_mock_server_proc(srv_slow);

        pid_t srv_ny = spawn_mock_server_proc(exe_buf, sock_noyield, "0660", "0", "1", "0", stats_p);
        CHECK(srv_ny > 0, "spawn no-yield mock server");
        cfg.socket_path = sock_noyield;
        cfg.timeout_ms = 120u;
        rc = dijun_lca_acquire(&cfg, &ares);
        CHECK(rc == -EBUSY, "unreleased ISP triggers Fail-Closed -EBUSY");
        int reclaim_cnt = 0;
        CHECK(read_stat_key(stats_p, "reclaim_cnt=", &reclaim_cnt) == 0 && reclaim_cnt >= 1,
              "compensating release sent when ISP yield verification fails");
        stop_mock_server_proc(srv_ny);
        CHECK(count_open_fds() == fd0, "TEST 3 fd_delta == 0");
    }

    /* TEST 4: Supervised lifecycle (Normal exit, Child SIGKILL crash, Mount fail, Dual-instance flock, Preemption) */
    {
        int fd0 = count_open_fds();
        pid_t srv = spawn_mock_server_proc(exe_buf, sock_ok, "0660", "0", "0", "0", stats_p);
        CHECK(srv > 0, "spawn mock server for supervised tests");

        const char *mnt_av[] = {exe_buf, "--helper-touch-ok", mnt_mk, NULL};
        const char *umnt_av[] = {exe_buf, "--helper-touch-ok", umnt_mk, NULL};
        const char *child_ok_av[] = {exe_buf, "--helper-touch-ok", child_mk, NULL};
        const char *child_kill_av[] = {exe_buf, "--helper-child-sigkill", child_mk, NULL};
        const char *mnt_fail_av[] = {exe_buf, "--helper-fail", NULL};

        struct dijun_lca_cfg cfg;
        dijun_lca_cfg_init(&cfg);
        cfg.socket_path = sock_ok;
        cfg.lock_path = lock_p;
        cfg.state_path = state_p;
        cfg.timeout_ms = 120u;
        cfg.allow_self_cred = 1;
        cfg.mount_argv = mnt_av;
        cfg.umount_argv = umnt_av;

        /* 4a. Normal child exit -> mount + child + umount + RESUME_NATIVE */
        (void)unlink(mnt_mk);
        (void)unlink(umnt_mk);
        (void)unlink(child_mk);
        struct dijun_lca_supervised_result sres;
        int rc = dijun_lca_run_supervised(&cfg, child_ok_av, &sres);
        CHECK(rc == 0, "supervised normal rc == 0");
        CHECK(sres.child_spawned == 1 && sres.child_exit_code == 0, "supervised child exited 0");
        CHECK(sres.umount_ran == 1 && sres.umount_rc == 0, "umount ran cleanly");
        CHECK(sres.resume_ran == 1 && sres.resume_rc == 0, "RESUME_NATIVE ran cleanly");
        CHECK(access(mnt_mk, F_OK) == 0 && access(umnt_mk, F_OK) == 0 && access(child_mk, F_OK) == 0,
              "mount, child, and umount markers all created");

        /* 4b. Child killed by SIGKILL -> 100% auto umount + auto RESUME_NATIVE */
        (void)unlink(mnt_mk);
        (void)unlink(umnt_mk);
        (void)unlink(child_mk);
        rc = dijun_lca_run_supervised(&cfg, child_kill_av, &sres);
        CHECK(rc == 0, "supervised cleanup succeeded despite child SIGKILL");
        CHECK(sres.child_term_sig == SIGKILL, "observed child_term_sig == SIGKILL");
        CHECK(sres.umount_ran == 1 && sres.umount_rc == 0 && access(umnt_mk, F_OK) == 0,
              "umount 100% executed after child SIGKILL");
        CHECK(sres.resume_ran == 1 && sres.resume_rc == 0,
              "RESUME_NATIVE 100% executed after child SIGKILL");
        int ar = -1, rc_cnt = 0;
        CHECK(read_stat_key(stats_p, "active_route=", &ar) == 0 && ar == (int)DIJUN_LCA_ROUTE_HMOS_A,
              "native camera active_route restored after child SIGKILL");
        CHECK(read_stat_key(stats_p, "reclaim_cnt=", &rc_cnt) == 0 && rc_cnt == 2,
              "reclaim_cnt == 2 after 2 supervised cycles");

        /* 4c. Dual-instance exclusion via flock */
        int held_lock = -1;
        CHECK(dijun_lca_acquire_flock(lock_p, &held_lock) == 0, "acquire exclusive lock");
        (void)unlink(mnt_mk);
        rc = dijun_lca_run_supervised(&cfg, child_ok_av, &sres);
        CHECK(rc == -EBUSY, "second concurrent instance rejected -EBUSY");
        CHECK(sres.child_spawned == 0 && access(mnt_mk, F_OK) != 0, "second instance did not mount or spawn");
        (void)flock(held_lock, LOCK_UN);
        close(held_lock);

        /* 4d. Mount failure -> child never spawned, umount + RESUME_NATIVE unwind */
        (void)unlink(umnt_mk);
        (void)unlink(child_mk);
        cfg.mount_argv = mnt_fail_av;
        rc = dijun_lca_run_supervised(&cfg, child_ok_av, &sres);
        CHECK(rc != 0 && sres.mount_rc != 0, "mount failure propagated");
        CHECK(sres.child_spawned == 0 && access(child_mk, F_OK) != 0, "child not spawned on mount fail");
        CHECK(sres.umount_ran == 1 && access(umnt_mk, F_OK) == 0, "umount ran on mount fail unwind");
        CHECK(sres.resume_ran == 1 && sres.resume_rc == 0, "RESUME_NATIVE ran on mount fail unwind");

        stop_mock_server_proc(srv);

        /* 4e. Server-pushed DIJUN_LCA_EVT_PREEMPTED (cellular call preemption) */
        pid_t srv_pre = spawn_mock_server_proc(exe_buf, sock_preempt, "0660", "0", "0", "40", stats_p);
        CHECK(srv_pre > 0, "spawn preempt mock server");
        const char *child_sleep_av[] = {exe_buf, "--helper-child-sleep", child_mk, NULL};
        (void)unlink(mnt_mk);
        (void)unlink(umnt_mk);
        (void)unlink(child_mk);
        cfg.socket_path = sock_preempt;
        cfg.mount_argv = mnt_av;
        cfg.umount_argv = umnt_av;
        rc = dijun_lca_run_supervised(&cfg, child_sleep_av, &sres);
        CHECK(rc == 0 && sres.preempted == 1, "preempt event cleanly terminated child");
        CHECK(sres.umount_ran == 1 && access(umnt_mk, F_OK) == 0, "umount ran after preemption");
        CHECK(sres.resume_ran == 1 && sres.resume_rc == 0, "RESUME_NATIVE sent after preemption");
        stop_mock_server_proc(srv_pre);

        /* 4f. External SIGTERM sent to supervisor -> terminates child + umount + RESUME_NATIVE */
        pid_t srv_sig = spawn_mock_server_proc(exe_buf, sock_ok, "0660", "0", "0", "0", stats_p);
        CHECK(srv_sig > 0, "spawn mock server for SIGTERM test");
        (void)unlink(mnt_mk);
        (void)unlink(umnt_mk);
        (void)unlink(child_mk);
        pid_t sup_pid = fork();
        CHECK(sup_pid >= 0, "fork supervisor child for SIGTERM test");
        if (sup_pid == 0) {
            cfg.socket_path = sock_ok;
            cfg.mount_argv = mnt_av;
            cfg.umount_argv = umnt_av;
            struct dijun_lca_supervised_result sr2;
            int src2 = dijun_lca_run_supervised(&cfg, child_sleep_av, &sr2);
            _exit((src2 == 0 && sr2.signal_received == SIGTERM && sr2.umount_ran == 1 && sr2.resume_ran == 1) ? 0 : 11);
        }
        for (int i = 0; i < 100 && access(child_mk, F_OK) != 0; ++i) {
            sleep_ms(10u);
        }
        CHECK(access(child_mk, F_OK) == 0, "sleeping child started before SIGTERM");
        (void)kill(sup_pid, SIGTERM);
        int sup_wst = 0;
        CHECK(waitpid(sup_pid, &sup_wst, 0) == sup_pid && WIFEXITED(sup_wst) && WEXITSTATUS(sup_wst) == 0,
              "supervisor handled SIGTERM with guaranteed umount + RESUME_NATIVE");
        CHECK(access(umnt_mk, F_OK) == 0, "umount marker present after supervisor SIGTERM");
        int ar_sig = -1, rc_sig = 0;
        CHECK(read_stat_key(stats_p, "active_route=", &ar_sig) == 0 && ar_sig == (int)DIJUN_LCA_ROUTE_HMOS_A,
              "native camera restored after supervisor SIGTERM");
        CHECK(read_stat_key(stats_p, "reclaim_cnt=", &rc_sig) == 0 && rc_sig >= 1,
              "reclaim_cnt >= 1 after supervisor SIGTERM");
        stop_mock_server_proc(srv_sig);

        /* 4g. Regression B1+B2+B3: post-release WaitIspWorkerReadyBounded(380ms) succeeds,
         * pre_umount_argv runs on child SIGKILL, symlinked child_argv rejected -ELOOP,
         * FIFO state_path non-blocking, and read-only lock_path status probe works. */
        {
            char pre_mk[128], sym_exe[128], fifo_st[128], ro_lock[128];
            snprintf(pre_mk, sizeof(pre_mk), "%s/pre.ok", td);
            snprintf(sym_exe, sizeof(sym_exe), "%s/sym_exec", td);
            snprintf(fifo_st, sizeof(fifo_st), "%s/st.fifo", td);
            snprintf(ro_lock, sizeof(ro_lock), "%s/ro.lock", td);

            pid_t srv_reclaim = spawn_mock_server_proc_ex(
                exe_buf, sock_ok, "0660", "0", "0", "0", "380", stats_p);
            CHECK(srv_reclaim > 0, "spawn mock server with 380ms WaitIspWorkerReadyBounded delay");

            const char *pre_av[] = {exe_buf, "--helper-touch-ok", pre_mk, NULL};
            (void)unlink(mnt_mk);
            (void)unlink(pre_mk);
            (void)unlink(umnt_mk);
            (void)unlink(child_mk);

            struct dijun_lca_cfg rcfg;
            dijun_lca_cfg_init(&rcfg);
            rcfg.socket_path = sock_ok;
            rcfg.lock_path = lock_p;
            rcfg.state_path = state_p;
            rcfg.timeout_ms = 120u;
            rcfg.allow_self_cred = 1;
            rcfg.mount_argv = mnt_av;
            rcfg.pre_umount_argv = pre_av;
            rcfg.umount_argv = umnt_av;

            struct dijun_lca_supervised_result sr_rec;
            int rrc = dijun_lca_run_supervised(&rcfg, child_kill_av, &sr_rec);
            CHECK(rrc == 0, "supervised succeeds despite 380ms post-release ISP worker respawn delay");
            CHECK(sr_rec.pre_umount_ran == 1 && sr_rec.pre_umount_rc == 0 && access(pre_mk, F_OK) == 0,
                  "pre_umount hook executed on child SIGKILL");
            CHECK(sr_rec.umount_ran == 1 && sr_rec.umount_rc == 0 && access(umnt_mk, F_OK) == 0,
                  "umount executed after pre_umount");
            CHECK(sr_rec.resume_ran == 1 && sr_rec.resume_rc == 0,
                  "RESUME_NATIVE succeeded within reclaim_verify_timeout_ms");

            /* Symlinked child executable rejected with -ELOOP */
            (void)unlink(sym_exe);
            CHECK(symlink(exe_buf, sym_exe) == 0, "create symlink executable");
            const char *sym_child_av[] = {sym_exe, "--helper-touch-ok", child_mk, NULL};
            CHECK(dijun_lca_run_supervised(&rcfg, sym_child_av, &sr_rec) == -ELOOP,
                  "symlinked child_argv[0] rejected -ELOOP");
            (void)unlink(sym_exe);

            /* FIFO at state_path MUST NOT hang on --acquire / --release */
            (void)unlink(fifo_st);
            CHECK(mkfifo(fifo_st, 0660) == 0, "create FIFO at state_path");
            rcfg.state_path = fifo_st;
            struct dijun_lca_acquire_result fa_res;
            CHECK(dijun_lca_acquire(&rcfg, &fa_res) == 0, "acquire does not hang on FIFO state_path");
            CHECK(dijun_lca_release(&rcfg, fa_res.session_id, 0u) == 0, "release does not hang on FIFO state_path");
            (void)unlink(fifo_st);

            /* Read-only 0440 lockfile still accurately reports lock_busy via O_RDONLY */
            (void)unlink(ro_lock);
            int rlfd = open(ro_lock, O_CREAT | O_RDWR | O_CLOEXEC, 0660);
            CHECK(rlfd >= 0, "create lock file for ro status test");
            if (rlfd >= 0) {
                CHECK(flock(rlfd, LOCK_EX | LOCK_NB) == 0, "hold flock on ro_lock");
                (void)chmod(ro_lock, 0440);
                struct dijun_lca_cfg scfg;
                dijun_lca_cfg_init(&scfg);
                scfg.socket_path = sock_ok;
                scfg.lock_path = ro_lock;
                scfg.allow_self_cred = 1;
                struct dijun_lca_status_result st_ro;
                CHECK(dijun_lca_status(&scfg, &st_ro) == 0 && st_ro.lock_busy == 1,
                      "status detects lock_busy==1 on read-only 0440 lockfile");
                (void)flock(rlfd, LOCK_UN);
                close(rlfd);
                (void)chmod(ro_lock, 0600);
                (void)unlink(ro_lock);
            }
            (void)unlink(pre_mk);
            stop_mock_server_proc(srv_reclaim);
        }

        CHECK(count_open_fds() == fd0, "TEST 4 fd_delta == 0");
    }

    /* ========================================================================
     * PHASE 2 (Multi-Threaded, Fork-Free): TSan Concurrent Contention Stress
     * ======================================================================== */
    {
        int fd0 = count_open_fds();
        int rp[2];
        CHECK(pipe(rp) == 0, "pipe for tsan server");
        volatile int srv_stop = 0;

        struct tsan_thread_ctx tctx;
        memset(&tctx, 0, sizeof(tctx));
        dijun_lca_cfg_init(&tctx.cfg);
        tctx.cfg.socket_path = sock_ok;
        tctx.cfg.lock_path = lock_p;
        tctx.cfg.timeout_ms = 200u;
        tctx.cfg.allow_self_cred = 1;
        tctx.srv_stop = &srv_stop;
        tctx.ready_fd = rp[1];
        tctx.srv_opts.sock_path = sock_ok;
        tctx.srv_opts.sock_mode = 0660;
        tctx.srv_opts.stats_file = stats_p;

        pthread_t srv_tid;
        CHECK(pthread_create(&srv_tid, NULL, tsan_mock_srv_thread, &tctx) == 0, "start tsan srv thread");
        char ch = 0;
        ssize_t r = read(rp[0], &ch, 1u);
        (void)r;
        close(rp[0]);
        CHECK(ch == 'R', "tsan server ready");

        pthread_t workers[4];
        for (int i = 0; i < 4; ++i) {
            CHECK(pthread_create(&workers[i], NULL, tsan_client_worker, &tctx.cfg) == 0, "start tsan worker");
        }
        for (int i = 0; i < 4; ++i) {
            (void)pthread_join(workers[i], NULL);
        }
        __atomic_store_n(&srv_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(srv_tid, NULL);

        CHECK(count_open_fds() == fd0, "TEST 5 (TSan concurrent) fd_delta == 0");
    }

    /* Cleanup temp files */
    (void)unlink(sock_ok);
    (void)unlink(sock_badmode);
    (void)unlink(sock_slow);
    (void)unlink(sock_noyield);
    (void)unlink(sock_preempt);
    (void)unlink(lock_p);
    (void)unlink(state_p);
    (void)unlink(stats_p);
    (void)unlink(mnt_mk);
    (void)unlink(umnt_mk);
    (void)unlink(child_mk);
    (void)rmdir(td);

    if (g_failures == 0) {
        printf("MOD11P4_HALD8_COLOR_BRIDGE_C_TESTS_ALL_PASS fd_delta=0 failures=0\n");
        return 0;
    }
    fprintf(stderr, "MOD11P4_HALD8_COLOR_BRIDGE_C_TESTS_FAILED failures=%d\n", g_failures);
    return 1;
}
