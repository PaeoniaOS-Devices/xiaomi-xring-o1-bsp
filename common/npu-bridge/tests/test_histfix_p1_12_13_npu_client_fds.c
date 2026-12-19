/* SPDX-License-Identifier: Apache-2.0
 * test_histfix_p1_12_13_npu_client_fds.c - Adversarial tests for P1-12 & P1-13:
 *   P1-12: NPU client connect/RPC monotonic deadlines, lock-free cancel wakeup on
 *          dijun_npu_client_close, waiting for in-flight RPC exit before free,
 *          and stale reply draining after timeout.
 *   P1-13: Server/protocol takes ownership of ALL SCM_RIGHTS FDs BEFORE header
 *          validation, checks MSG_CTRUNC and hdr.fd_count == rf_cnt, and funnels
 *          every malformed/error/opcode path through a unified FD cleanup exit.
 */
#define _GNU_SOURCE
#define DIJUN_NPU_BRIDGE_EMBED 1

#include "../src/bridge/dijun_npu_bridge.c"
#include "../src/include/dijun_npu_client.h"

#include <dirent.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int make_raw_send_with_fds(int fd, const void *buf, size_t len, const int *fds, size_t nfds)
{
    struct iovec iov = { .iov_base = (void *)(uintptr_t)buf, .iov_len = len };
    uint8_t cbuf[CMSG_SPACE(sizeof(int) * 24u)];
    memset(cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1u;
    if (nfds > 0u && fds) {
        msg.msg_control = cbuf;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
        memcpy(CMSG_DATA(cm), fds, sizeof(int) * nfds);
    }
    ssize_t n = sendmsg(fd, &msg, MSG_NOSIGNAL);
    return (n == (ssize_t)len) ? 0 : -errno;
}

struct silent_server_ctx {
    int lfd;
    atomic_int stop;
    int accepted_fds[16];
    int accepted_cnt;
    pthread_mutex_t mu;
};

static void *silent_server_thread(void *vp)
{
    struct silent_server_ctx *s = (struct silent_server_ctx *)vp;
    while (!atomic_load(&s->stop)) {
        struct pollfd pfd = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 20);
        if (pr <= 0) continue;
        int cfd = accept4(s->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd >= 0) {
            pthread_mutex_lock(&s->mu);
            if (s->accepted_cnt < 16) s->accepted_fds[s->accepted_cnt++] = cfd;
            else close(cfd);
            pthread_mutex_unlock(&s->mu);
        }
    }
    pthread_mutex_lock(&s->mu);
    for (int i = 0; i < s->accepted_cnt; i++) {
        if (s->accepted_fds[i] >= 0) close(s->accepted_fds[i]);
    }
    pthread_mutex_unlock(&s->mu);
    return NULL;
}

struct cancel_rpc_arg {
    dijun_npu_client_t *cli;
    atomic_int started;
    atomic_int done;
    int rc;
};

static void *cancel_rpc_worker(void *vp)
{
    struct cancel_rpc_arg *a = (struct cancel_rpc_arg *)vp;
    atomic_store(&a->started, 1);
    a->rc = dijun_npu_client_ping(a->cli);
    atomic_store(&a->done, 1);
    return NULL;
}

struct delayed_reply_server_ctx {
    int lfd;
    atomic_int stop;
    atomic_int req1_sent_late;
    uint32_t delay_ms;
    int attach_fd_on_late;
};

static void *delayed_reply_server_thread(void *vp)
{
    struct delayed_reply_server_ctx *s = (struct delayed_reply_server_ctx *)vp;
    while (!atomic_load(&s->stop)) {
        struct pollfd pfd = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 20);
        if (pr <= 0) continue;
        int cfd = accept4(s->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;

        while (!atomic_load(&s->stop)) {
            struct dijun_npu_hdr hdr;
            uint8_t pbuf[512];
            uint16_t nfds = 0u;
            int rrc = dijun_npu_recv_msg_timed(cfd, &hdr, pbuf, sizeof(pbuf), NULL, &nfds, 50u, -1);
            if (rrc == -ETIMEDOUT) continue;
            if (rrc != 0) break;

            if (hdr.opcode == DIJUN_NPU_OP_PROBE_STATUS) {
                /* Delay beyond client timeout, then send a large probe response payload */
                usleep((useconds_t)s->delay_ms * 1000u);
                struct dijun_npu_probe_resp prsp;
                memset(&prsp, 0, sizeof(prsp));
                prsp.abi_version = 2u;
                prsp.dev_open_mask = 1u;
                struct dijun_npu_hdr rh;
                int ppipe[2] = { -1, -1 };
                uint16_t out_nf = 0u;
                if (s->attach_fd_on_late && pipe2(ppipe, O_CLOEXEC) == 0) {
                    out_nf = 1u;
                }
                dijun_npu_hdr_init(&rh, DIJUN_NPU_MSG_RESP, DIJUN_NPU_OP_PROBE_STATUS,
                                   hdr.req_id, out_nf, (uint32_t)sizeof(prsp), 0);
                (void)dijun_npu_send_msg(cfd, &rh, &prsp, out_nf ? &ppipe[0] : NULL, out_nf);
                if (ppipe[0] >= 0) close(ppipe[0]);
                if (ppipe[1] >= 0) close(ppipe[1]);
                atomic_store(&s->req1_sent_late, 1);
            } else if (hdr.msg_type == DIJUN_NPU_MSG_PING_PONG) {
                struct dijun_npu_hdr rh;
                dijun_npu_hdr_init(&rh, DIJUN_NPU_MSG_PING_PONG, 0u, hdr.req_id, 0u, 0u, 0);
                (void)dijun_npu_send_msg(cfd, &rh, NULL, NULL, 0u);
            }
        }
        close(cfd);
    }
    return NULL;
}

struct queued_rpc_arg {
    dijun_npu_client_t *cli;
    int is_probe;
    int rc;
    uint64_t elapsed_ms;
    atomic_int started;
};

static void *queued_rpc_worker(void *vp)
{
    struct queued_rpc_arg *a = (struct queued_rpc_arg *)vp;
    atomic_store(&a->started, 1);
    uint64_t t0 = dijun_npu_mono_ms();
    if (a->is_probe) {
        struct dijun_npu_probe_resp prsp;
        a->rc = dijun_npu_client_probe(a->cli, 0u, &prsp);
    } else {
        a->rc = dijun_npu_client_ping(a->cli);
    }
    a->elapsed_ms = dijun_npu_mono_ms() - t0;
    return NULL;
}

static void *bridge_serve_once_thread(void *vp)
{
    int cfd = *(int *)vp;
    npu_serve_client(cfd);
    close(cfd);
    return NULL;
}

int main(void)
{
    int fd0 = count_open_fds();
    EXPECT(fd0 >= 0, "baseline fd count");

    const char *tmp = getenv("TMPDIR");
    if (!tmp || !tmp[0]) tmp = "/tmp";
    char sock_path[108];
    snprintf(sock_path, sizeof(sock_path), "%s/p1_12_npu_%d.sock", tmp, (int)getpid());
    (void)unlink(sock_path);

    /* ---------- P1-12: Client RPC deadline & lock-free close cancel ---------- */
    {
        int lfd = dijun_npu_bridge_create_listener(sock_path);
        EXPECT(lfd >= 0, "create silent listener");

        struct silent_server_ctx sctx;
        memset(&sctx, 0, sizeof(sctx));
        sctx.lfd = lfd;
        atomic_init(&sctx.stop, 0);
        pthread_mutex_init(&sctx.mu, NULL);
        pthread_t sth;
        EXPECT(pthread_create(&sth, NULL, silent_server_thread, &sctx) == 0, "start silent server");

        dijun_npu_client_set_connect_timeout_ms(200u);
        dijun_npu_client_t *cli = NULL;
        EXPECT(dijun_npu_client_open(sock_path, &cli) == 0 && cli != NULL, "client open");

        /* 1. RPC timeout deadline */
        EXPECT(dijun_npu_client_set_rpc_timeout_ms(cli, 60u) == 0, "set 60ms rpc timeout");
        uint64_t t0 = dijun_npu_mono_ms();
        int prc = dijun_npu_client_ping(cli);
        uint64_t dt = dijun_npu_mono_ms() - t0;
        EXPECT(prc == -ETIMEDOUT, "silent server ping returns -ETIMEDOUT");
        EXPECT(dt >= 45ULL && dt < 500ULL, "ping timeout bounded near 60ms");

        /* 2. Concurrent in-flight RPCs woken immediately by lock-free close() */
        EXPECT(dijun_npu_client_set_rpc_timeout_ms(cli, 5000u) == 0, "set 5000ms rpc timeout");
        struct cancel_rpc_arg r1 = { .cli = cli, .rc = 0 };
        struct cancel_rpc_arg r2 = { .cli = cli, .rc = 0 };
        atomic_init(&r1.started, 0); atomic_init(&r1.done, 0);
        atomic_init(&r2.started, 0); atomic_init(&r2.done, 0);
        pthread_t t1, t2;
        EXPECT(pthread_create(&t1, NULL, cancel_rpc_worker, &r1) == 0, "spawn rpc thread 1");
        EXPECT(pthread_create(&t2, NULL, cancel_rpc_worker, &r2) == 0, "spawn rpc thread 2");

        while (!atomic_load(&r1.started) || !atomic_load(&r2.started)) {
            usleep(1000);
        }
        usleep(30000); /* Both threads are now blocked inside RPC / io_lock */

        uint64_t ct0 = dijun_npu_mono_ms();
        dijun_npu_client_close(cli);
        uint64_t cdt = dijun_npu_mono_ms() - ct0;
        EXPECT(cdt < 500ULL, "client_close cancels blocked RPCs promptly (<500ms, not 5000ms)");

        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        EXPECT(r1.rc == -ECANCELED || r1.rc == -ECONNRESET || r1.rc == -EPIPE, "r1 cancelled cleanly");
        EXPECT(r2.rc == -ECANCELED || r2.rc == -ECONNRESET || r2.rc == -EPIPE, "r2 cancelled cleanly");

        atomic_store(&sctx.stop, 1);
        pthread_join(sth, NULL);
        pthread_mutex_destroy(&sctx.mu);
        close(lfd);
        (void)unlink(sock_path);
        dijun_npu_client_set_connect_timeout_ms(0u);
    }

    /* ---------- R2 P1-12: Queued monotonic deadline & stale large reply draining before 0B Ping ---------- */
    {
        char late_sock[108];
        snprintf(late_sock, sizeof(late_sock), "%s/p1_12_late_%d.sock", tmp, (int)getpid());
        (void)unlink(late_sock);
        int lfd = dijun_npu_bridge_create_listener(late_sock);
        EXPECT(lfd >= 0, "R2 P1-12: create delayed-reply listener");

        struct delayed_reply_server_ctx dctx;
        memset(&dctx, 0, sizeof(dctx));
        dctx.lfd = lfd;
        atomic_init(&dctx.stop, 0);
        atomic_init(&dctx.req1_sent_late, 0);
        dctx.delay_ms = 140u;
        dctx.attach_fd_on_late = 1;
        pthread_t dth;
        EXPECT(pthread_create(&dth, NULL, delayed_reply_server_thread, &dctx) == 0,
               "R2 P1-12: start delayed-reply server");

        dijun_npu_client_t *cli = NULL;
        EXPECT(dijun_npu_client_open(late_sock, &cli) == 0 && cli != NULL,
               "R2 P1-12: client open delayed-reply server");

        /* Case 1: Timed-out PROBE_STATUS emits a late large reply (+1 SCM_RIGHTS FD);
         * subsequent 0-byte-capacity Ping MUST drain stale large reply without -EMSGSIZE and return 0! */
        EXPECT(dijun_npu_client_set_rpc_timeout_ms(cli, 50u) == 0, "R2 P1-12: set 50ms probe timeout");
        struct dijun_npu_probe_resp prsp;
        int rc_probe = dijun_npu_client_probe(cli, 0u, &prsp);
        EXPECT(rc_probe == -ETIMEDOUT, "R2 P1-12: slow probe times out with -ETIMEDOUT");

        /* Wait for server to push the late large PROBE_STATUS reply into our SEQPACKET socket */
        for (int w = 0; w < 60 && !atomic_load(&dctx.req1_sent_late); w++) {
            usleep(5000);
        }
        EXPECT(atomic_load(&dctx.req1_sent_late) == 1, "R2 P1-12: late large probe reply enqueued on wire");
        usleep(10000);

        EXPECT(dijun_npu_client_set_rpc_timeout_ms(cli, 250u) == 0, "R2 P1-12: set 250ms ping timeout");
        int rc_ping = dijun_npu_client_ping(cli);
        EXPECT(rc_ping == 0, "R2 P1-12: 0-cap Ping drains late large probe reply and succeeds (rc==0)");

        /* Case 2: Total monotonic deadline includes waiting for io turn behind a slow prior RPC */
        dctx.delay_ms = 240u;
        dctx.attach_fd_on_late = 0;
        EXPECT(dijun_npu_client_set_rpc_timeout_ms(cli, 300u) == 0, "R2 P1-12: set 300ms for slow req1");
        struct queued_rpc_arg q1 = { .cli = cli, .is_probe = 1, .rc = 0, .elapsed_ms = 0 };
        struct queued_rpc_arg q2 = { .cli = cli, .is_probe = 0, .rc = 0, .elapsed_ms = 0 };
        atomic_init(&q1.started, 0);
        atomic_init(&q2.started, 0);
        pthread_t qt1, qt2;
        EXPECT(pthread_create(&qt1, NULL, queued_rpc_worker, &q1) == 0, "R2 P1-12: spawn slow req1");
        while (!atomic_load(&q1.started)) usleep(1000);
        usleep(25000); /* q1 now holds io turn waiting on 240ms delayed server reply */

        EXPECT(dijun_npu_client_set_rpc_timeout_ms(cli, 60u) == 0, "R2 P1-12: set 60ms for queued req2");
        EXPECT(pthread_create(&qt2, NULL, queued_rpc_worker, &q2) == 0, "R2 P1-12: spawn queued req2");
        pthread_join(qt2, NULL);
        pthread_join(qt1, NULL);

        EXPECT(q1.rc == 0, "R2 P1-12: slow req1 completes within its 300ms budget");
        EXPECT(q2.rc == -ETIMEDOUT, "R2 P1-12: queued req2 times out while waiting for io turn");
        EXPECT(q2.elapsed_ms >= 45ULL && q2.elapsed_ms < 160ULL,
               "R2 P1-12: queued req2 total elapsed bounded by 60ms budget (not 240ms + 60ms)");

        dijun_npu_client_close(cli);
        atomic_store(&dctx.stop, 1);
        pthread_join(dth, NULL);
        close(lfd);
        (void)unlink(late_sock);
    }

    /* ---------- P1-13: Protocol SCM_RIGHTS ownership-before-validate & FD cleanup ---------- */
    {
        int sv[2] = { -1, -1 };
        EXPECT(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "proto socketpair");

        int p1[2], p2[2];
        EXPECT(pipe2(p1, O_CLOEXEC) == 0 && pipe2(p2, O_CLOEXEC) == 0, "create test pipes");
        int send_fds[4] = { p1[0], p1[1], p2[0], p2[1] };

        int before_proto_fds = count_open_fds();

        /* Case A: Truncated frame (< sizeof(hdr)) carrying 4 SCM_RIGHTS FDs */
        uint8_t tiny[4] = { 1, 2, 3, 4 };
        EXPECT(make_raw_send_with_fds(sv[0], tiny, sizeof(tiny), send_fds, 4u) == 0, "send tiny+4fds");
        struct dijun_npu_hdr hdr;
        uint8_t payload[64];
        int rx_fds[DIJUN_NPU_MAX_FDS];
        uint16_t rx_nfds = 99u;
        int rc = dijun_npu_recv_msg(sv[1], &hdr, payload, sizeof(payload), rx_fds, &rx_nfds);
        EXPECT(rc == -EBADMSG && rx_nfds == 0u, "tiny frame rejected with -EBADMSG and 0 leaked FDs");
        EXPECT(count_open_fds() == before_proto_fds, "Case A zero FD leak");

        /* Case B: Header claims fd_count=1, peer attaches 3 SCM_RIGHTS FDs */
        struct dijun_npu_hdr bad_cnt;
        dijun_npu_hdr_init(&bad_cnt, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_INFER_DMABUF, 7u, 1u, 0u, 0);
        EXPECT(make_raw_send_with_fds(sv[0], &bad_cnt, sizeof(bad_cnt), send_fds, 3u) == 0, "send fd_count mismatch");
        rc = dijun_npu_recv_msg(sv[1], &hdr, payload, sizeof(payload), rx_fds, &rx_nfds);
        EXPECT(rc == -EPROTO && rx_nfds == 0u, "fd_count mismatch rejected with -EPROTO");
        EXPECT(count_open_fds() == before_proto_fds, "Case B zero FD leak");

        /* Case C: Header claims fd_count=3, peer attaches 1 SCM_RIGHTS FD */
        dijun_npu_hdr_init(&bad_cnt, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_INFER_DMABUF, 8u, 3u, 0u, 0);
        EXPECT(make_raw_send_with_fds(sv[0], &bad_cnt, sizeof(bad_cnt), send_fds, 1u) == 0, "send fd_count underflow");
        rc = dijun_npu_recv_msg(sv[1], &hdr, payload, sizeof(payload), rx_fds, &rx_nfds);
        EXPECT(rc == -EPROTO && rx_nfds == 0u, "fd_count underflow rejected with -EPROTO");
        EXPECT(count_open_fds() == before_proto_fds, "Case C zero FD leak");

        /* Case D: Invalid magic with 2 SCM_RIGHTS FDs */
        struct dijun_npu_hdr bad_magic;
        dijun_npu_hdr_init(&bad_magic, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_PROBE_STATUS, 9u, 2u, 0u, 0);
        bad_magic.magic = 0xDEADBEEFu;
        EXPECT(make_raw_send_with_fds(sv[0], &bad_magic, sizeof(bad_magic), send_fds, 2u) == 0, "send bad magic+2fds");
        rc = dijun_npu_recv_msg(sv[1], &hdr, payload, sizeof(payload), rx_fds, &rx_nfds);
        EXPECT(rc == -EPROTO && rx_nfds == 0u, "bad magic rejected with -EPROTO");
        EXPECT(count_open_fds() == before_proto_fds, "Case D zero FD leak");

        /* Case E: MSG_CTRUNC (> DIJUN_NPU_MAX_FDS = 16 FDs, e.g. 20 FDs) */
        int many_fds[20];
        for (int i = 0; i < 20; i++) many_fds[i] = send_fds[i % 4];
        struct dijun_npu_hdr ctrunc_hdr;
        dijun_npu_hdr_init(&ctrunc_hdr, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_INFER_DMABUF, 10u, 20u, 0u, 0);
        EXPECT(make_raw_send_with_fds(sv[0], &ctrunc_hdr, sizeof(ctrunc_hdr), many_fds, 20u) == 0, "send 20 fds");
        rc = dijun_npu_recv_msg(sv[1], &hdr, payload, sizeof(payload), rx_fds, &rx_nfds);
        EXPECT((rc == -ENOBUFS || rc == -EMSGSIZE || rc == -EPROTO) && rx_nfds == 0u,
               "MSG_CTRUNC/overflow rejected");
        EXPECT(count_open_fds() == before_proto_fds, "Case E MSG_CTRUNC zero FD leak");

        /* Case F: Server npu_serve_client unified cleanup across bad opcodes / unexpected FDs */
        int ssv[2] = { -1, -1 };
        EXPECT(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ssv) == 0, "server socketpair");
        pthread_t srv_th;
        EXPECT(pthread_create(&srv_th, NULL, bridge_serve_once_thread, &ssv[1]) == 0, "start npu_serve_client");

        /* Unexpected FD on PING_PONG, PROBE_STATUS, LOAD_MODEL(>1 fd), and unknown opcode */
        struct dijun_npu_hdr reqs[4];
        dijun_npu_hdr_init(&reqs[0], DIJUN_NPU_MSG_PING_PONG, 0u, 101u, 1u, 0u, 0);
        dijun_npu_hdr_init(&reqs[1], DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_PROBE_STATUS, 102u, 2u, 0u, 0);
        dijun_npu_hdr_init(&reqs[2], DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_LOAD_MODEL, 103u, 2u, 0u, 0);
        dijun_npu_hdr_init(&reqs[3], DIJUN_NPU_MSG_REQ, 0x999u, 104u, 3u, 0u, 0);
        for (int i = 0; i < 4; i++) {
            EXPECT(dijun_npu_send_msg(ssv[0], &reqs[i], NULL, send_fds, reqs[i].fd_count) == 0,
                   "send adversarial server req");
            struct dijun_npu_hdr rsp;
            uint8_t rbuf[256];
            uint16_t rn = 0u;
            EXPECT(dijun_npu_recv_msg(ssv[0], &rsp, rbuf, sizeof(rbuf), NULL, &rn) == 0,
                   "recv server error rsp");
            EXPECT(rsp.status < 0, "server rejects unexpected-fd/bad request");
        }
        close(ssv[0]);
        pthread_join(srv_th, NULL);

        close(p1[0]); close(p1[1]);
        close(p2[0]); close(p2[1]);
        close(sv[0]); close(sv[1]);
    }

    dijun_npu_bridge_shutdown();

    int fd1 = count_open_fds();
    int fd_delta = fd1 - fd0;
    EXPECT(fd_delta == 0, "overall fd_delta == 0");

    printf("test_histfix_p1_12_13_npu_client_fds: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
