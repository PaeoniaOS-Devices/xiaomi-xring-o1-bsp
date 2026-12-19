/* SPDX-License-Identifier: Apache-2.0
 * test_r8r4_vdi_sock_client.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * regression tests for R8-r4 BSP patch 0008 (vdi_sock_client.c):
 *   T1: Repeated EINTR during dijun_vdi_recv does not extend CLOCK_MONOTONIC deadline.
 *   T2: Repeated EINTR during dijun_vdi_send on full socket honors monotonic deadline.
 *   T3: -ETIMEDOUT on reused (!fresh) KM connection does NOT retry and closes old fd
 *       so a delayed response is never misread by the subsequent RPC.
 *   T4: -ECONNRESET/EOF on reused (!fresh) KM connection still auto-reconnects once.
 *   T5: Continuous DIJUN_MSG_ASYNC_EVT frames do not extend overall RPC deadline.
 *   T6: Concurrent KM RPC lock waits are bounded by CLOCK_MONOTONIC timeout without
 *       cascading queue amplification or double-unlock.
 *   T7: Zero-timeout poll, negative-timeout blocking recv, and non-KM -ETIMEDOUT map.
 *   T8: Strict fd_delta == 0 after closing persistent connection.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "vdi_sock_client.h"

#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;
static volatile sig_atomic_t g_sigusr1_hits = 0;

#define RCHECK(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add(&g_pass, 1); \
    } else { \
        atomic_fetch_add(&g_fail, 1); \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        return; \
    } \
} while (0)

static void on_sigusr1(int sig)
{
    (void)sig;
    g_sigusr1_hits++;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms_exact(unsigned ms)
{
    uint64_t end = mono_ms() + (uint64_t)ms;
    for (;;) {
        uint64_t now = mono_ms();
        if (now >= end) break;
        uint64_t rem = end - now;
        struct timespec ts;
        ts.tv_sec = (time_t)(rem / 1000ULL);
        ts.tv_nsec = (long)(rem % 1000ULL) * 1000000L;
        (void)nanosleep(&ts, NULL);
    }
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int bind_listen(const char *path)
{
    struct sockaddr_un addr;
    if (strlen(path) >= sizeof(addr.sun_path)) return -1;
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_raw_frame(int fd, uint8_t subsys, uint8_t mtype, uint16_t op,
                          uint32_t req_id, int32_t status, const char *str)
{
    uint32_t plen = str ? (uint32_t)strlen(str) : 0u;
    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.version = DIJUN_SC_VERSION;
    hdr.subsys = subsys;
    hdr.msg_type = mtype;
    hdr.opcode = op;
    hdr.req_id = req_id;
    hdr.payload_len = plen;
    hdr.status = status;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len = sizeof(hdr);
    iov[1].iov_base = (void *)str;
    iov[1].iov_len = plen;
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = plen ? 2 : 1;
    ssize_t n;
    do {
        n = sendmsg(fd, &msg, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    return (n == (ssize_t)(sizeof(hdr) + plen)) ? 0 : -errno;
}

static ssize_t recv_raw_frame(int fd, struct dijun_sc_hdr *hdr, char *buf, size_t cap, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    uint64_t end = mono_ms() + (uint64_t)timeout_ms;
    for (;;) {
        uint64_t now = mono_ms();
        if (now >= end) return -ETIMEDOUT;
        int prc = poll(&pfd, 1, (int)(end - now));
        if (prc == 0) return -ETIMEDOUT;
        if (prc < 0 && errno == EINTR) continue;
        if (prc < 0) return -errno;
        break;
    }
    uint8_t raw[1024];
    ssize_t n = recv(fd, raw, sizeof(raw), 0);
    if (n <= 0) return n;
    if ((size_t)n < sizeof(*hdr)) return -EBADMSG;
    memcpy(hdr, raw, sizeof(*hdr));
    size_t plen = (size_t)n - sizeof(*hdr);
    if (buf && cap > 0u) {
        size_t cp = (plen < cap - 1u) ? plen : (cap - 1u);
        memcpy(buf, raw + sizeof(*hdr), cp);
        buf[cp] = '\0';
    }
    return n;
}

struct sig_poker {
    pthread_t target;
    atomic_bool stop;
    unsigned period_ms;
    unsigned max_ms;
};

static void *sig_poker_fn(void *vp)
{
    struct sig_poker *sp = (struct sig_poker *)vp;
    uint64_t t0 = mono_ms();
    while (!atomic_load(&sp->stop)) {
        if (mono_ms() - t0 >= sp->max_ms) break;
        sleep_ms_exact(sp->period_ms);
        if (atomic_load(&sp->stop)) break;
        (void)pthread_kill(sp->target, SIGUSR1);
    }
    return NULL;
}

/* T1: Repeated EINTR during dijun_vdi_recv does not extend deadline */
static void test_t1_recv_eintr_monotonic(void)
{
    int sv[2] = { -1, -1 };
    RCHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "T1 socketpair");

    g_sigusr1_hits = 0;
    struct sig_poker sp = { .target = pthread_self(), .period_ms = 20u, .max_ms = 2000u };
    atomic_init(&sp.stop, false);
    pthread_t pt;
    RCHECK(pthread_create(&pt, NULL, sig_poker_fn, &sp) == 0, "T1 pthread_create");

    struct dijun_sc_hdr hdr;
    uint8_t buf[64];
    uint64_t t0 = mono_ms();
    int rc = dijun_vdi_recv(sv[0], &hdr, buf, sizeof(buf), 220);
    uint64_t dt = mono_ms() - t0;

    atomic_store(&sp.stop, true);
    pthread_join(pt, NULL);
    close(sv[0]);
    close(sv[1]);

    RCHECK(rc == -ETIMEDOUT, "T1 recv returns -ETIMEDOUT");
    RCHECK(g_sigusr1_hits >= 3, "T1 received multiple SIGUSR1 interrupts");
    RCHECK(dt >= 180ULL && dt <= 1000ULL, "T1 deadline not extended by EINTR");
}

/* T2: Repeated EINTR during dijun_vdi_send on full socket honors deadline */
static void test_t2_send_eintr_monotonic(void)
{
    int sv[2] = { -1, -1 };
    RCHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "T2 socketpair");

    int sbuf = 8192;
    (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sbuf, sizeof(sbuf));
    (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &sbuf, sizeof(sbuf));

    uint8_t fill[1024];
    memset(fill, 0x5A, sizeof(fill));
    int filled = 0;
    for (int i = 0; i < 512; ++i) {
        ssize_t n = send(sv[0], fill, sizeof(fill), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            filled = 1;
            break;
        }
    }
    RCHECK(filled == 1, "T2 filled socket send buffer");

    setenv("DIJUN_VDI_SEND_TIMEOUT_MS", "200", 1);
    g_sigusr1_hits = 0;
    struct sig_poker sp = { .target = pthread_self(), .period_ms = 20u, .max_ms = 2000u };
    atomic_init(&sp.stop, false);
    pthread_t pt;
    RCHECK(pthread_create(&pt, NULL, sig_poker_fn, &sp) == 0, "T2 pthread_create");

    uint64_t t0 = mono_ms();
    int rc = dijun_vdi_send(sv[0], DIJUN_SUBSYS_KM, DIJUN_MSG_REQ, 1u, 1u, fill, sizeof(fill));
    uint64_t dt = mono_ms() - t0;

    atomic_store(&sp.stop, true);
    pthread_join(pt, NULL);
    unsetenv("DIJUN_VDI_SEND_TIMEOUT_MS");
    close(sv[0]);
    close(sv[1]);

    RCHECK(rc == -ETIMEDOUT, "T2 send returns -ETIMEDOUT");
    RCHECK(g_sigusr1_hits >= 3, "T2 received multiple SIGUSR1 interrupts");
    RCHECK(dt >= 160ULL && dt <= 1000ULL, "T2 send deadline not extended by EINTR");
}

struct t3_srv_state {
    int lfd;
    atomic_int accepts;
    atomic_int slow_req_count;
    atomic_int late_send_rc;
    atomic_bool conn2_done;
};

struct t3_late_arg {
    int cfd;
    uint32_t req_id;
    atomic_int *out_rc;
};

static void *t3_late_reply_fn(void *vp)
{
    struct t3_late_arg *la = (struct t3_late_arg *)vp;
    sleep_ms_exact(420u);
    int rc = send_raw_frame(la->cfd, DIJUN_SUBSYS_KM, DIJUN_MSG_RESP,
                            DIJUN_KM_OP_GENERATE_KEY, la->req_id, 0, "STALE_LATE_REPLY");
    atomic_store(la->out_rc, rc);
    close(la->cfd);
    return NULL;
}

static void *t3_srv_fn(void *vp)
{
    struct t3_srv_state *st = (struct t3_srv_state *)vp;
    int c1 = accept4(st->lfd, NULL, NULL, SOCK_CLOEXEC);
    if (c1 < 0) return NULL;
    atomic_fetch_add(&st->accepts, 1);

    struct dijun_sc_hdr hdr;
    char body[128];
    if (recv_raw_frame(c1, &hdr, body, sizeof(body), 3000) > 0) {
        (void)send_raw_frame(c1, DIJUN_SUBSYS_KM, DIJUN_MSG_RESP,
                             hdr.opcode, hdr.req_id, 0, "WARM_OK");
    }

    struct t3_late_arg late_arg;
    memset(&late_arg, 0, sizeof(late_arg));
    pthread_t late_tid;
    bool late_started = false;
    if (recv_raw_frame(c1, &hdr, body, sizeof(body), 3000) > 0) {
        if (strcmp(body, "GEN_KEY_ONCE") == 0) {
            atomic_fetch_add(&st->slow_req_count, 1);
        }
        late_arg.cfd = c1;
        late_arg.req_id = hdr.req_id;
        late_arg.out_rc = &st->late_send_rc;
        if (pthread_create(&late_tid, NULL, t3_late_reply_fn, &late_arg) == 0) {
            late_started = true;
        } else {
            close(c1);
        }
    } else {
        close(c1);
    }

    struct pollfd pfd = { .fd = st->lfd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1, 3000) > 0) {
        int c2 = accept4(st->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (c2 >= 0) {
            atomic_fetch_add(&st->accepts, 1);
            if (recv_raw_frame(c2, &hdr, body, sizeof(body), 3000) > 0) {
                if (strcmp(body, "GEN_KEY_ONCE") == 0) {
                    atomic_fetch_add(&st->slow_req_count, 1);
                }
                (void)send_raw_frame(c2, DIJUN_SUBSYS_KM, DIJUN_MSG_RESP,
                                     hdr.opcode, hdr.req_id, 0, "FRESH_CONN2_OK");
                atomic_store(&st->conn2_done, true);
            }
            close(c2);
        }
    }
    if (late_started) {
        pthread_join(late_tid, NULL);
    }
    return NULL;
}

/* T3: -ETIMEDOUT on !fresh does NOT retry and closes old fd */
static void test_t3_timeout_no_retry_and_no_desync(const char *sdir)
{
    char spath[104];
    snprintf(spath, sizeof(spath), "%s/%s", sdir, DIJUN_KM_SOCK_NAME);
    int lfd = bind_listen(spath);
    RCHECK(lfd >= 0, "T3 bind_listen");

    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_VDI_RPC_TIMEOUT_MS", "200", 1);
    setenv("DIJUN_VDI_LOCK_TIMEOUT_MS", "2000", 1);
    dijun_vdi_close_persistent();

    struct t3_srv_state st;
    st.lfd = lfd;
    atomic_init(&st.accepts, 0);
    atomic_init(&st.slow_req_count, 0);
    atomic_init(&st.late_send_rc, 0);
    atomic_init(&st.conn2_done, false);

    pthread_t srv;
    RCHECK(pthread_create(&srv, NULL, t3_srv_fn, &st) == 0, "T3 pthread_create");

    uint8_t resp[128];
    uint32_t rlen = 0;
    int32_t rc1 = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_MODULE_INIT,
                                "WARM", 4u, resp, sizeof(resp), &rlen, NULL, NULL);
    RCHECK(rc1 == 0 && rlen == 7u && memcmp(resp, "WARM_OK", 7u) == 0, "T3 warm-up RPC");

    uint64_t t0 = mono_ms();
    int32_t rc2 = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_GENERATE_KEY,
                                "GEN_KEY_ONCE", 12u, resp, sizeof(resp), &rlen, NULL, NULL);
    uint64_t dt = mono_ms() - t0;

    /* Next RPC must open conn2 and never read the delayed reply from conn1 */
    int32_t rc3 = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_MODULE_INIT,
                                "NEXT", 4u, resp, sizeof(resp), &rlen, NULL, NULL);

    pthread_join(srv, NULL);
    dijun_vdi_close_persistent();
    close(lfd);
    (void)unlink(spath);
    unsetenv("DIJUN_VDI_RPC_TIMEOUT_MS");
    unsetenv("DIJUN_VDI_LOCK_TIMEOUT_MS");

    RCHECK(rc2 == HKS_ERROR_COMMUNICATION_FAILURE, "T3 timeout maps to -9");
    RCHECK(dt >= 160ULL && dt < 390ULL, "T3 single timeout window (no 2x retry)");
    RCHECK(atomic_load(&st.slow_req_count) == 1, "T3 server received GEN_KEY_ONCE exactly once");
    RCHECK(atomic_load(&st.accepts) == 2, "T3 old fd closed and new conn opened");
    RCHECK(rc3 == 0 && rlen == 14u && memcmp(resp, "FRESH_CONN2_OK", 14u) == 0,
           "T3 subsequent RPC got fresh reply (zero late-reply desync)");
    RCHECK(atomic_load(&st.late_send_rc) == -EPIPE || atomic_load(&st.late_send_rc) == -ECONNRESET,
           "T3 delayed reply rejected by closed peer socket");
}

struct t4_srv_state {
    int lfd;
    atomic_int accepts;
    atomic_bool c1_closed;
};

static void *t4_srv_fn(void *vp)
{
    struct t4_srv_state *st = (struct t4_srv_state *)vp;
    int c1 = accept4(st->lfd, NULL, NULL, SOCK_CLOEXEC);
    if (c1 >= 0) {
        atomic_fetch_add(&st->accepts, 1);
        struct dijun_sc_hdr hdr;
        if (recv_raw_frame(c1, &hdr, NULL, 0, 3000) > 0) {
            (void)send_raw_frame(c1, DIJUN_SUBSYS_KM, DIJUN_MSG_RESP,
                                 hdr.opcode, hdr.req_id, 0, "OK1");
        }
        close(c1);
        atomic_store(&st->c1_closed, true);
    }
    int c2 = accept4(st->lfd, NULL, NULL, SOCK_CLOEXEC);
    if (c2 >= 0) {
        atomic_fetch_add(&st->accepts, 1);
        struct dijun_sc_hdr hdr;
        if (recv_raw_frame(c2, &hdr, NULL, 0, 3000) > 0) {
            (void)send_raw_frame(c2, DIJUN_SUBSYS_KM, DIJUN_MSG_RESP,
                                 hdr.opcode, hdr.req_id, 0, "OK2");
        }
        close(c2);
    }
    return NULL;
}

/* T4: -EPIPE/EOF on !fresh still auto-reconnects once */
static void test_t4_disconnect_still_retries(const char *sdir)
{
    char spath[104];
    snprintf(spath, sizeof(spath), "%s/%s", sdir, DIJUN_KM_SOCK_NAME);
    int lfd = bind_listen(spath);
    RCHECK(lfd >= 0, "T4 bind_listen");

    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_VDI_RPC_TIMEOUT_MS", "1500", 1);
    dijun_vdi_close_persistent();

    struct t4_srv_state st = { .lfd = lfd };
    atomic_init(&st.accepts, 0);
    atomic_init(&st.c1_closed, false);

    pthread_t srv;
    RCHECK(pthread_create(&srv, NULL, t4_srv_fn, &st) == 0, "T4 pthread_create");

    uint8_t resp[64];
    uint32_t rlen = 0;
    int32_t rc1 = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_MODULE_INIT,
                                "P1", 2u, resp, sizeof(resp), &rlen, NULL, NULL);
    RCHECK(rc1 == 0 && rlen == 3u && memcmp(resp, "OK1", 3u) == 0, "T4 warm-up OK1");

    for (int i = 0; i < 100 && !atomic_load(&st.c1_closed); ++i) {
        sleep_ms_exact(5u);
    }
    sleep_ms_exact(25u);

    int32_t rc2 = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_MODULE_INIT,
                                "P2", 2u, resp, sizeof(resp), &rlen, NULL, NULL);

    pthread_join(srv, NULL);
    dijun_vdi_close_persistent();
    close(lfd);
    (void)unlink(spath);
    unsetenv("DIJUN_VDI_RPC_TIMEOUT_MS");

    RCHECK(rc2 == 0 && rlen == 3u && memcmp(resp, "OK2", 3u) == 0, "T4 auto-reconnect succeeded");
    RCHECK(atomic_load(&st.accepts) == 2, "T4 server accepted 2 connections");
}

struct t5_srv_state {
    int lfd;
    atomic_bool stop;
};

static void *t5_srv_fn(void *vp)
{
    struct t5_srv_state *st = (struct t5_srv_state *)vp;
    int c1 = accept4(st->lfd, NULL, NULL, SOCK_CLOEXEC);
    if (c1 < 0) return NULL;
    struct dijun_sc_hdr hdr;
    if (recv_raw_frame(c1, &hdr, NULL, 0, 3000) > 0) {
        for (int i = 0; i < 40 && !atomic_load(&st->stop); ++i) {
            if (send_raw_frame(c1, DIJUN_SUBSYS_KM, DIJUN_MSG_ASYNC_EVT, 0u, 0u, 0, "EVT") != 0) {
                break;
            }
            sleep_ms_exact(35u);
        }
    }
    close(c1);
    return NULL;
}

static void t5_evt_cb(const struct dijun_sc_hdr *hdr, const uint8_t *p, uint32_t len, void *ctx)
{
    (void)hdr; (void)p; (void)len;
    atomic_fetch_add((atomic_int *)ctx, 1);
}

/* T5: Async event flood cannot extend overall RPC deadline */
static void test_t5_async_evt_flood_bounded(const char *sdir)
{
    char spath[104];
    snprintf(spath, sizeof(spath), "%s/%s", sdir, DIJUN_KM_SOCK_NAME);
    int lfd = bind_listen(spath);
    RCHECK(lfd >= 0, "T5 bind_listen");

    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_VDI_RPC_TIMEOUT_MS", "220", 1);
    dijun_vdi_close_persistent();

    struct t5_srv_state st = { .lfd = lfd };
    atomic_init(&st.stop, false);
    pthread_t srv;
    RCHECK(pthread_create(&srv, NULL, t5_srv_fn, &st) == 0, "T5 pthread_create");

    atomic_int evts = 0;
    uint8_t resp[64];
    uint32_t rlen = 0;
    uint64_t t0 = mono_ms();
    int32_t rc = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_MODULE_INIT,
                               "FLOOD", 5u, resp, sizeof(resp), &rlen, t5_evt_cb, &evts);
    uint64_t dt = mono_ms() - t0;

    atomic_store(&st.stop, true);
    pthread_join(srv, NULL);
    dijun_vdi_close_persistent();
    close(lfd);
    (void)unlink(spath);
    unsetenv("DIJUN_VDI_RPC_TIMEOUT_MS");

    RCHECK(rc == HKS_ERROR_COMMUNICATION_FAILURE, "T5 flood times out with -9");
    RCHECK(atomic_load(&evts) >= 2, "T5 processed async events before deadline");
    RCHECK(dt >= 180ULL && dt <= 900ULL, "T5 overall RPC deadline preserved");
}

struct t6_srv_state {
    int lfd;
    atomic_bool first_arrived;
    atomic_bool stop;
};

static void *t6_srv_fn(void *vp)
{
    struct t6_srv_state *st = (struct t6_srv_state *)vp;
    int c1 = accept4(st->lfd, NULL, NULL, SOCK_CLOEXEC);
    if (c1 < 0) return NULL;
    struct dijun_sc_hdr hdr;
    char body[64];
    if (recv_raw_frame(c1, &hdr, body, sizeof(body), 3000) > 0) {
        atomic_store(&st->first_arrived, true);
        sleep_ms_exact(600u);
        (void)send_raw_frame(c1, DIJUN_SUBSYS_KM, DIJUN_MSG_RESP,
                             hdr.opcode, hdr.req_id, 0, "T0_OK");
    }
    if (recv_raw_frame(c1, &hdr, body, sizeof(body), 3000) > 0) {
        (void)send_raw_frame(c1, DIJUN_SUBSYS_KM, DIJUN_MSG_RESP,
                             hdr.opcode, hdr.req_id, 0, "AFTER_OK");
    }
    close(c1);
    return NULL;
}

struct t6_caller {
    const char *tag;
    int32_t rc;
    uint64_t dt_ms;
    char resp[32];
};

static void *t6_caller_fn(void *vp)
{
    struct t6_caller *c = (struct t6_caller *)vp;
    uint8_t buf[32];
    uint32_t rlen = 0;
    uint64_t t0 = mono_ms();
    c->rc = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_MODULE_INIT,
                          c->tag, (uint32_t)strlen(c->tag), buf, sizeof(buf) - 1u, &rlen, NULL, NULL);
    c->dt_ms = mono_ms() - t0;
    if (rlen > 0u && rlen < sizeof(c->resp)) {
        memcpy(c->resp, buf, rlen);
        c->resp[rlen] = '\0';
    }
    return NULL;
}

/* T6: Bounded lock wait prevents cascading amplification */
static void test_t6_concurrent_lock_timeout_bounded(const char *sdir)
{
    char spath[104];
    snprintf(spath, sizeof(spath), "%s/%s", sdir, DIJUN_KM_SOCK_NAME);
    int lfd = bind_listen(spath);
    RCHECK(lfd >= 0, "T6 bind_listen");

    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_VDI_RPC_TIMEOUT_MS", "2000", 1);
    setenv("DIJUN_VDI_LOCK_TIMEOUT_MS", "160", 1);
    dijun_vdi_close_persistent();

    struct t6_srv_state st = { .lfd = lfd };
    atomic_init(&st.first_arrived, false);
    atomic_init(&st.stop, false);
    pthread_t srv;
    RCHECK(pthread_create(&srv, NULL, t6_srv_fn, &st) == 0, "T6 pthread_create srv");

    struct t6_caller c[4];
    memset(c, 0, sizeof(c));
    c[0].tag = "HOLD";
    c[1].tag = "W1";
    c[2].tag = "W2";
    c[3].tag = "W3";
    pthread_t ct[4];
    RCHECK(pthread_create(&ct[0], NULL, t6_caller_fn, &c[0]) == 0, "T6 holder");
    for (int i = 0; i < 200 && !atomic_load(&st.first_arrived); ++i) {
        sleep_ms_exact(5u);
    }
    RCHECK(atomic_load(&st.first_arrived), "T6 holder reached server");

    for (int i = 1; i < 4; ++i) {
        RCHECK(pthread_create(&ct[i], NULL, t6_caller_fn, &c[i]) == 0, "T6 waiter");
    }
    for (int i = 1; i < 4; ++i) {
        pthread_join(ct[i], NULL);
    }
    pthread_join(ct[0], NULL);

    uint8_t resp[32];
    uint32_t rlen = 0;
    int32_t rc_after = dijun_vdi_rpc(DIJUN_KM_SOCK_NAME, DIJUN_SUBSYS_KM, DIJUN_KM_OP_MODULE_INIT,
                                     "AFTER", 5u, resp, sizeof(resp), &rlen, NULL, NULL);

    pthread_join(srv, NULL);
    dijun_vdi_close_persistent();
    close(lfd);
    (void)unlink(spath);
    unsetenv("DIJUN_VDI_RPC_TIMEOUT_MS");
    unsetenv("DIJUN_VDI_LOCK_TIMEOUT_MS");

    RCHECK(c[0].rc == 0 && strcmp(c[0].resp, "T0_OK") == 0, "T6 holder succeeded");
    for (int i = 1; i < 4; ++i) {
        RCHECK(c[i].rc == HKS_ERROR_COMMUNICATION_FAILURE, "T6 waiter failed closed with -9");
        RCHECK(c[i].dt_ms >= 120ULL && c[i].dt_ms <= 450ULL, "T6 waiter lock wait bounded");
    }
    RCHECK(rc_after == 0 && rlen == 8u && memcmp(resp, "AFTER_OK", 8u) == 0,
           "T6 lock cleanly released after holder + waiter timeouts");
}

static void *t7_delayed_sender_fn(void *vp)
{
    int fd = *(int *)vp;
    sleep_ms_exact(60u);
    (void)send_raw_frame(fd, DIJUN_SUBSYS_GK, DIJUN_MSG_RESP, 1u, 1u, 0, "NEG_OK");
    return NULL;
}

static void *t7_gk_hang_srv_fn(void *vp)
{
    int lfd = *(int *)vp;
    int c1 = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
    if (c1 >= 0) {
        struct dijun_sc_hdr hdr;
        (void)recv_raw_frame(c1, &hdr, NULL, 0, 2000);
        sleep_ms_exact(280u);
        close(c1);
    }
    return NULL;
}

/* T7: Zero timeout, negative blocking timeout, and non-KM -ETIMEDOUT */
static void test_t7_edge_timeouts_and_gk_rc(const char *sdir)
{
    int sv[2] = { -1, -1 };
    RCHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "T7 socketpair");

    struct dijun_sc_hdr hdr;
    uint8_t buf[64];
    int rc0 = dijun_vdi_recv(sv[0], &hdr, buf, sizeof(buf), 0);
    RCHECK(rc0 == -ETIMEDOUT, "T7 timeout_ms=0 empty -> -ETIMEDOUT");

    RCHECK(send_raw_frame(sv[1], DIJUN_SUBSYS_GK, DIJUN_MSG_RESP, 1u, 1u, 0, "READY") == 0, "T7 send");
    int rcr = dijun_vdi_recv(sv[0], &hdr, buf, sizeof(buf), 0);
    RCHECK(rcr == 0 && hdr.payload_len == 5u && memcmp(buf, "READY", 5u) == 0,
           "T7 timeout_ms=0 ready -> 0");

    pthread_t pt;
    RCHECK(pthread_create(&pt, NULL, t7_delayed_sender_fn, &sv[1]) == 0, "T7 sender");
    int rcn = dijun_vdi_recv(sv[0], &hdr, buf, sizeof(buf), -1);
    pthread_join(pt, NULL);
    RCHECK(rcn == 0 && hdr.payload_len == 6u && memcmp(buf, "NEG_OK", 6u) == 0,
           "T7 timeout_ms<0 waits and receives");
    close(sv[0]);
    close(sv[1]);

    char spath[104];
    snprintf(spath, sizeof(spath), "%s/%s", sdir, DIJUN_GK_SOCK_NAME);
    int lfd = bind_listen(spath);
    RCHECK(lfd >= 0, "T7 bind GK");
    setenv("DIJUN_SC_SOCK_DIR_OVERRIDE", sdir, 1);
    setenv("DIJUN_VDI_RPC_TIMEOUT_MS", "120", 1);

    pthread_t srv;
    RCHECK(pthread_create(&srv, NULL, t7_gk_hang_srv_fn, &lfd) == 0, "T7 GK srv");
    uint32_t rlen = 0;
    int32_t rcg = dijun_vdi_rpc(DIJUN_GK_SOCK_NAME, DIJUN_SUBSYS_GK, DIJUN_GK_OP_GET_EXECUTOR_INFO,
                                NULL, 0u, buf, sizeof(buf), &rlen, NULL, NULL);
    pthread_join(srv, NULL);
    close(lfd);
    (void)unlink(spath);
    unsetenv("DIJUN_VDI_RPC_TIMEOUT_MS");

    RCHECK(rcg == -ETIMEDOUT, "T7 non-KM RPC timeout preserves -ETIMEDOUT");
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    char sdir[64];
    snprintf(sdir, sizeof(sdir), "%s/vdi_%ld", base, (long)getpid());
    (void)mkdir(sdir, 0755);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigusr1;
    sa.sa_flags = 0; /* no SA_RESTART */
    sigaction(SIGUSR1, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    int fd0 = count_open_fds();
    test_t1_recv_eintr_monotonic();
    test_t2_send_eintr_monotonic();
    test_t3_timeout_no_retry_and_no_desync(sdir);
    test_t4_disconnect_still_retries(sdir);
    test_t5_async_evt_flood_bounded(sdir);
    test_t6_concurrent_lock_timeout_bounded(sdir);
    test_t7_edge_timeouts_and_gk_rc(sdir);
    dijun_vdi_close_persistent();
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    if (fd_delta == 0) {
        atomic_fetch_add(&g_pass, 1);
    } else {
        atomic_fetch_add(&g_fail, 1);
        fprintf(stderr, "[FAIL] T8 fd_delta=%d (fd0=%d fd1=%d)\n", fd_delta, fd0, fd1);
    }

    (void)rmdir(sdir);
    int pass = atomic_load(&g_pass);
    int fail = atomic_load(&g_fail);
    printf("TEST_R8R4_VDI_SOCK_CLIENT pass=%d fail=%d fd_delta=%d\n", pass, fail, fd_delta);
    return (fail == 0) ? 0 : 1;
}
