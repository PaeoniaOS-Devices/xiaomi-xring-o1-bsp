/* SPDX-License-Identifier: Apache-2.0
 * test_histfix_p1_07_vpu_shutdown.c - Adversarial test for P1-07:
 *   VPU IPC server tracks all active client threads & in-flight requests,
 *   stops accepting new clients on shutdown, wakes active client sockets via
 *   shutdown(SHUT_RDWR), joins every client thread before destroying sessions,
 *   affinity workers, and mutex/condvar, with zero UAF and fd_delta == 0.
 */
#define _GNU_SOURCE
#define DIJUN_VPU_BRIDGE_EMBED 1

#include "../src/vpu_ipc/dijun_vpu_ipc_server.c"

#include <dirent.h>
#include <stdatomic.h>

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

struct peer_driver_arg {
    int peer_fd;
    int active_traffic;
    atomic_int *stop_peer;
    atomic_int *requests_ok;
};

static void *peer_driver_thread(void *vp)
{
    struct peer_driver_arg *a = (struct peer_driver_arg *)vp;
    uint32_t seq = 1u;
    if (!a->active_traffic) {
        /* Idle connected client: stays connected until server shutdown wakes & closes it. */
        struct pollfd pfd = { .fd = a->peer_fd, .events = POLLIN, .revents = 0 };
        while (!atomic_load(a->stop_peer)) {
            int pr = poll(&pfd, 1, 50);
            if (pr > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLIN))) {
                char tmp[16];
                if (recv(a->peer_fd, tmp, sizeof(tmp), MSG_DONTWAIT) <= 0) {
                    break;
                }
            }
        }
        return NULL;
    }

    while (!atomic_load(a->stop_peer)) {
        struct dijun_vpu_hdr req;
        dijun_vpu_hdr_init_ver(&req, DIJUN_VPU_PROTO_VER, DIJUN_VPU_MSG_REQ,
                               DIJUN_VPU_OP_QUERY_CAPS, seq++, 0u, 0u, 0);
        if (dijun_vpu_send_msg(a->peer_fd, &req, NULL, NULL, 0u) != 0) {
            break;
        }
        struct dijun_vpu_hdr resp;
        struct dijun_vpu_probe_resp_v2 caps;
        uint16_t nfds = 0u;
        if (dijun_vpu_recv_msg(a->peer_fd, &resp, &caps, sizeof(caps), NULL, &nfds) != 0) {
            break;
        }
        atomic_fetch_add(a->requests_ok, 1);
    }
    return NULL;
}

int main(void)
{
    int fd0 = count_open_fds();
    EXPECT(fd0 >= 0, "count_open_fds baseline");

    for (int round = 0; round < 3; round++) {
        struct dijun_vpu_server_state srv;
        vpu_server_init(&srv, NULL);

        enum { N_CLIENTS = 6 };
        int peer_fds[N_CLIENTS];
        pthread_t peer_th[N_CLIENTS];
        struct peer_driver_arg pargs[N_CLIENTS];
        atomic_int stop_peer = 0;
        atomic_int reqs_ok = 0;

        for (int i = 0; i < N_CLIENTS; i++) {
            int sv[2] = { -1, -1 };
            EXPECT(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "socketpair");
            peer_fds[i] = sv[0];
            EXPECT(vpu_server_spawn_client(&srv, sv[1]) == 0, "spawn registered client");
            pargs[i].peer_fd = peer_fds[i];
            pargs[i].active_traffic = (i % 2 == 0) ? 1 : 0;
            pargs[i].stop_peer = &stop_peer;
            pargs[i].requests_ok = &reqs_ok;
            EXPECT(pthread_create(&peer_th[i], NULL, peer_driver_thread, &pargs[i]) == 0, "create peer driver");
        }

        /* Let active clients hammer in-flight requests while idle clients block in poll() */
        for (int w = 0; w < 50 && atomic_load(&reqs_ok) < 12; w++) {
            usleep(2000);
        }
        EXPECT(atomic_load(&reqs_ok) >= 3, "in-flight requests served before shutdown");

        /* Destroy server mid-flight: MUST wake idle & busy clients, drain all in-flight ops,
         * join every client thread BEFORE freeing sessions, workers, and locks. */
        vpu_server_stop_and_drain_clients(&srv);

        /* New connections after stop MUST be rejected with -ESHUTDOWN */
        int extra_sv[2] = { -1, -1 };
        EXPECT(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, extra_sv) == 0, "extra socketpair");
        EXPECT(vpu_server_spawn_client(&srv, extra_sv[1]) == -ESHUTDOWN, "reject client after stop");
        close(extra_sv[0]);

        pthread_mutex_lock(&srv.client_mu);
        uint32_t rem_clients = srv.active_clients;
        uint32_t rem_inflight = srv.inflight_client_reqs;
        pthread_mutex_unlock(&srv.client_mu);
        EXPECT(rem_clients == 0u, "active_clients == 0 after drain");
        EXPECT(rem_inflight == 0u, "inflight_client_reqs == 0 after drain");

        vpu_server_destroy(&srv);

        atomic_store(&stop_peer, 1);
        for (int i = 0; i < N_CLIENTS; i++) {
            (void)shutdown(peer_fds[i], SHUT_RDWR);
            pthread_join(peer_th[i], NULL);
            close(peer_fds[i]);
        }
    }

    int fd1 = count_open_fds();
    int fd_delta = fd1 - fd0;
    EXPECT(fd_delta == 0, "fd_delta == 0");

    printf("test_histfix_p1_07_vpu_shutdown: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
