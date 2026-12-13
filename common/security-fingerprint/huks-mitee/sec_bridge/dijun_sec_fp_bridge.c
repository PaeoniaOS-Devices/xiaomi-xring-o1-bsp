/* SPDX-License-Identifier: Apache-2.0
 * dijun_sec_fp_bridge.c — Sidecar W1 (KeyMint@3.0 + Gatekeeper) & W5 (Goodix Ultrasonic FP)
 * 24-byte SOCK_SEQPACKET + SO_PEERCRED Server + SessionReaper.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_sec_fp_bridge.h"
#include "crypto_dyn.h"
#include "bionic_hal_adapter.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

__attribute__((used))
static const char kDijunBridgeFullTag[] = "dijun-sec-fp-hw-unified-w43-fp-failclosed-20261126";
#define MAX_BRIDGE_CLIENTS 64

struct client_slot {
    bool     active;
    int      fd;
    uint8_t  subsys;
    uint32_t peer_uid;
    uint32_t peer_pid;
};

struct dijun_sec_bridge {
    char     sock_dir[256];
    char     state_dir[256];
    int      epfd;
    int      stop_efd;
    int      listen_km;
    int      listen_gk;
    int      listen_fp;
    ino_t    ino_km;
    ino_t    ino_gk;
    ino_t    ino_fp;
    uint64_t start_ms;
    atomic_bool stop_flag;
#ifdef DIJUN_HOST_TEST_BUILD
    bool     has_test_allow_uid;
    uint32_t test_allow_uid;
#endif
    _Atomic uint64_t stat_accepted_clients;
    _Atomic uint64_t stat_rejected_uids;
    _Atomic uint64_t stat_total_requests;
    _Atomic uint64_t stat_reaped_sessions;
    struct client_slot clients[MAX_BRIDGE_CLIENTS];
};

static uint64_t now_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static bool is_uid_authorized(const struct dijun_sec_bridge *br, uint8_t subsys, uint32_t uid)
{
#ifdef DIJUN_HOST_TEST_BUILD
    if (br->has_test_allow_uid && uid == br->test_allow_uid) {
        return true;
    }
#else
    (void)br;
#endif
    if (subsys == DIJUN_SUBSYS_KM) {
        return (uid == DIJUN_UID_ROOT || uid == DIJUN_UID_HUKS_SERVICE);
    }
    if (subsys == DIJUN_SUBSYS_GK) {
        return (uid == DIJUN_UID_USERIAM ||
                uid == DIJUN_UID_USER_AUTH_HOST ||
                uid == DIJUN_UID_PIN_AUTH_HOST);
    }
    if (subsys == DIJUN_SUBSYS_FP) {
        return (uid == DIJUN_UID_USERIAM ||
                uid == DIJUN_UID_USER_AUTH_HOST ||
                uid == DIJUN_UID_FP_AUTH_HOST);
    }
    return false;
}

static int send_frame(int fd,
                      uint8_t subsys,
                      uint8_t msg_type,
                      uint16_t opcode,
                      uint32_t req_id,
                      int32_t status,
                      const void *payload,
                      uint32_t payload_len)
{
    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_SC_MAGIC;
    hdr.version     = DIJUN_SC_VERSION;
    hdr.subsys      = subsys;
    hdr.msg_type    = msg_type;
    hdr.opcode      = opcode;
    hdr.fd_count    = 0;
    hdr.req_id      = req_id;
    hdr.payload_len = payload_len;
    hdr.status      = status;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len  = sizeof(hdr);
    iov[1].iov_base = (void *)payload;
    iov[1].iov_len  = payload_len;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov    = iov;
    msg.msg_iovlen = (payload && payload_len > 0) ? 2 : 1;

    ssize_t n;
    do {
        n = sendmsg(fd, &msg, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    return (n == (ssize_t)(sizeof(hdr) + payload_len)) ? 0 : -EIO;
}

static int bridge_send_async_evt(int client_fd, uint8_t subsys, uint16_t opcode,
                                 const void *payload, uint32_t len)
{
    return send_frame(client_fd, subsys, DIJUN_MSG_ASYNC_EVT, opcode, 0u, 0, payload, len);
}

static void bridge_secure_zero(void *ptr, size_t len)
{
    if (!ptr || len == 0u) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0u;
    }
}

static bool has_external_seqpacket_listener(const char *dir, const char *name)
{
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    int plen = snprintf(sun.sun_path, sizeof(sun.sun_path), "%s/%s", dir, name);
    if (plen <= 0 || (size_t)plen >= sizeof(sun.sun_path)) {
        return false;
    }
    struct stat st;
    if (lstat(sun.sun_path, &st) != 0 || !S_ISSOCK(st.st_mode)) {
        return false;
    }
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return false;
    }
    int rc = connect(fd, (struct sockaddr *)&sun, sizeof(sun));
    int err = errno;
    close(fd);
    if (rc == 0 || err == EAGAIN || err == EINPROGRESS || err == EACCES || err == EPERM) {
        return true;
    }
    return false;
}

static pthread_mutex_t g_sock_umask_mu = PTHREAD_MUTEX_INITIALIZER;

static int create_seqpacket_listener(const char *dir,
                                     const char *name,
                                     gid_t sock_gid,
                                     int epfd,
                                     ino_t *out_ino)
{
    if (out_ino) *out_ino = 0;
    if (!dir || !dir[0] || !name || !name[0]) {
        return -EINVAL;
    }
    struct stat dst;
    if (lstat(dir, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        return -ENOTDIR;
    }
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    int plen = snprintf(sun.sun_path, sizeof(sun.sun_path), "%s/%s", dir, name);
    if (plen <= 0 || (size_t)plen >= sizeof(sun.sun_path)) {
        return -ENAMETOOLONG;
    }
    (void)unlink(sun.sun_path);

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return -errno;
    }
    /* Create socket inode atomically with 0700 (owner-only, before listen()) via
     * mutex-serialized umask(0077): zero transient group/world exposure, never widens
     * another thread's umask, and keeps S_IXUSR intact so concurrent mkdir() calls
     * cannot produce un-traversable 0640/0600 directories. */
    pthread_mutex_lock(&g_sock_umask_mu);
    mode_t old_um = umask(0077);
    int brc = bind(fd, (struct sockaddr *)&sun, sizeof(sun));
    int berr = errno;
    (void)umask(old_um);
    pthread_mutex_unlock(&g_sock_umask_mu);
    if (brc < 0) {
        close(fd);
        return -berr;
    }
    struct stat bst;
    if (lstat(sun.sun_path, &bst) != 0 || !S_ISSOCK(bst.st_mode)) {
        close(fd);
        (void)unlink(sun.sun_path);
        return -EPERM;
    }
    const ino_t bound_ino = bst.st_ino;
    if (geteuid() == 0 && sock_gid != (gid_t)-1) {
        if (lchown(sun.sun_path, 0, sock_gid) != 0) {
            dijun_sec_diag_log_event("bridge", "SOCK_CHOWN_FAIL", -errno, 0u,
                                     0u, (uint32_t)sock_gid, 0u, name);
        }
    }
    /* Socket perms strictly 0660 (zero world access); real authorization via kernel SO_PEERCRED.
     * Grants group rw only after lchown() and verifies inode identity did not change;
     * uses chmod() rather than fchmod() to comply with OHOS/dijun ELF fchmod=0 gate. */
    errno = 0;
    if (((bst.st_mode & 0777) != 0660 && chmod(sun.sun_path, 0660) != 0) ||
        lstat(sun.sun_path, &bst) != 0 ||
        !S_ISSOCK(bst.st_mode) ||
        bst.st_ino != bound_ino ||
        (bst.st_mode & 0777) != 0660) {
        int e = errno ? -errno : -EPERM;
        close(fd);
        (void)unlink(sun.sun_path);
        return e;
    }
    if (out_ino) {
        *out_ino = bst.st_ino;
    }
    if (listen(fd, 32) < 0) {
        int e = -errno;
        close(fd);
        unlink(sun.sun_path);
        return e;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events  = EPOLLIN;
    ev.data.fd = fd;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
        int e = -errno;
        close(fd);
        unlink(sun.sun_path);
        return e;
    }
    return fd;
}

static void close_and_reap_client(struct dijun_sec_bridge *br, struct client_slot *cs)
{
    if (!cs->active) {
        return;
    }
    epoll_ctl(br->epfd, EPOLL_CTL_DEL, cs->fd, NULL);
    uint32_t r_km = dijun_km_reap_client_sessions(cs->fd);
    uint32_t r_fp = dijun_fp_reap_client_ops(cs->fd);
    atomic_fetch_add_explicit(&br->stat_reaped_sessions, (uint64_t)(r_km + r_fp), memory_order_release);
    close(cs->fd);
    memset(cs, 0, sizeof(*cs));
}

static void handle_accept(struct dijun_sec_bridge *br, int lfd, uint8_t subsys)
{
    for (;;) {
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (cfd < 0) {
            break;
        }
        struct ucred cred;
        socklen_t clen = sizeof(cred);
        memset(&cred, 0xFF, sizeof(cred));
        if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) < 0 ||
            clen != sizeof(cred) ||
            !is_uid_authorized(br, subsys, cred.uid)) {
            atomic_fetch_add_explicit(&br->stat_rejected_uids, 1u, memory_order_release);
            dijun_sec_diag_log_event("bridge", "ACCEPT_DENY", -EPERM, cred.uid,
                                     subsys, (uint32_t)cred.pid, 0u, "so_peercred");
            /* Emit explicit -EPERM rejection frame then tear down immediately */
            send_frame(cfd, subsys, DIJUN_MSG_RESP, 0, 0, -EPERM, NULL, 0);
            shutdown(cfd, SHUT_RDWR);
            close(cfd);
            continue;
        }

        struct client_slot *slot = NULL;
        for (int i = 0; i < MAX_BRIDGE_CLIENTS; ++i) {
            if (!br->clients[i].active) {
                slot = &br->clients[i];
                break;
            }
        }
        if (!slot) {
            send_frame(cfd, subsys, DIJUN_MSG_RESP, 0, 0, -EBUSY, NULL, 0);
            close(cfd);
            continue;
        }

        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events  = EPOLLIN | EPOLLRDHUP;
        ev.data.fd = cfd;
        if (epoll_ctl(br->epfd, EPOLL_CTL_ADD, cfd, &ev) < 0) {
            close(cfd);
            continue;
        }
        slot->active   = true;
        slot->fd       = cfd;
        slot->subsys   = subsys;
        slot->peer_uid = cred.uid;
        slot->peer_pid = (uint32_t)cred.pid;
        atomic_fetch_add_explicit(&br->stat_accepted_clients, 1u, memory_order_release);
    }
}

static void close_ancillary_fds(struct msghdr *msg)
{
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg); cmsg != NULL; cmsg = CMSG_NXTHDR(msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            size_t fd_bytes = cmsg->cmsg_len - CMSG_LEN(0);
            int count = (int)(fd_bytes / sizeof(int));
            int *fds = (int *)CMSG_DATA(cmsg);
            for (int i = 0; i < count; ++i) {
                if (fds[i] >= 0) close(fds[i]);
            }
        }
    }
}

static void handle_client_frame(struct dijun_sec_bridge *br, struct client_slot *cs)
{
    uint8_t rx_buf[sizeof(struct dijun_sc_hdr) + DIJUN_SC_MAX_PAYLOAD];
    uint8_t cmsg_buf[CMSG_SPACE(sizeof(int) * DIJUN_SC_MAX_FDS)];
    struct iovec iov = { .iov_base = rx_buf, .iov_len = sizeof(rx_buf) };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov        = &iov;
    msg.msg_iovlen     = 1;
    msg.msg_control    = cmsg_buf;
    msg.msg_controllen = sizeof(cmsg_buf);

    ssize_t n;
    do {
        n = recvmsg(cs->fd, &msg, MSG_CMSG_CLOEXEC);
    } while (n < 0 && errno == EINTR);

    close_ancillary_fds(&msg);

    if (n <= 0) {
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return;
        }
        close_and_reap_client(br, cs);
        return;
    }

    size_t rx_wipe = ((size_t)n <= sizeof(rx_buf)) ? (size_t)n : sizeof(rx_buf);

    if ((size_t)n < sizeof(struct dijun_sc_hdr) || (msg.msg_flags & MSG_TRUNC)) {
        send_frame(cs->fd, cs->subsys, DIJUN_MSG_RESP, 0, 0, -EBADMSG, NULL, 0);
        bridge_secure_zero(rx_buf, rx_wipe);
        close_and_reap_client(br, cs);
        return;
    }

    struct dijun_sc_hdr hdr;
    memcpy(&hdr, rx_buf, sizeof(hdr));
    if (hdr.magic != DIJUN_SC_MAGIC || hdr.version != DIJUN_SC_VERSION ||
        hdr.payload_len > DIJUN_SC_MAX_PAYLOAD ||
        sizeof(hdr) + hdr.payload_len != (size_t)n) {
        send_frame(cs->fd, cs->subsys, DIJUN_MSG_RESP, hdr.opcode, hdr.req_id, -EPROTO, NULL, 0);
        bridge_secure_zero(rx_buf, rx_wipe);
        close_and_reap_client(br, cs);
        return;
    }

    atomic_fetch_add_explicit(&br->stat_total_requests, 1u, memory_order_release);

    if (hdr.msg_type == DIJUN_MSG_PING_PONG) {
        struct dijun_ping_resp pr;
        memset(&pr, 0, sizeof(pr));
        pr.bridge_pid      = (uint32_t)getpid();
        pr.active_sessions = dijun_km_active_session_count() + dijun_fp_active_op_count();
        pr.reaped_sessions = (uint32_t)atomic_load_explicit(&br->stat_reaped_sessions, memory_order_relaxed);
        pr.stage_mask      = (1u << DIJUN_SUBSYS_KM) | (1u << DIJUN_SUBSYS_GK) | (1u << DIJUN_SUBSYS_FP);
        pr.uptime_ms       = now_mono_ms() - br->start_ms;
        snprintf(pr.build_tag, sizeof(pr.build_tag), "dijun-sec-fp-w43-failclosed-20261126");
        send_frame(cs->fd, cs->subsys, DIJUN_MSG_PING_PONG, hdr.opcode, hdr.req_id, 0, &pr, sizeof(pr));
        bridge_secure_zero(rx_buf, rx_wipe);
        return;
    }

    if (hdr.subsys != cs->subsys) {
        send_frame(cs->fd, cs->subsys, DIJUN_MSG_RESP, hdr.opcode, hdr.req_id, -EACCES, NULL, 0);
        bridge_secure_zero(rx_buf, rx_wipe);
        return;
    }

    uint8_t tx_payload[DIJUN_SC_MAX_PAYLOAD];
    uint32_t tx_len = 0;
    int32_t status = -ENOTSUP;
    const uint8_t *req_p = rx_buf + sizeof(hdr);

    if (cs->subsys == DIJUN_SUBSYS_KM) {
        status = dijun_km_dispatch(cs->fd, cs->peer_uid, hdr.opcode,
                                   req_p, hdr.payload_len,
                                   tx_payload, sizeof(tx_payload), &tx_len);
    } else if (cs->subsys == DIJUN_SUBSYS_GK) {
        status = dijun_gk_dispatch(cs->peer_uid, hdr.opcode,
                                   req_p, hdr.payload_len,
                                   tx_payload, sizeof(tx_payload), &tx_len);
    } else if (cs->subsys == DIJUN_SUBSYS_FP) {
        status = dijun_fp_dispatch(cs->fd, cs->peer_uid, hdr.opcode,
                                   req_p, hdr.payload_len,
                                   tx_payload, sizeof(tx_payload), &tx_len,
                                   bridge_send_async_evt);
    }

    if (tx_len > sizeof(tx_payload)) {
        status = -EOVERFLOW;
        tx_len = 0u;
    }
    send_frame(cs->fd, cs->subsys, DIJUN_MSG_RESP, hdr.opcode, hdr.req_id, status,
               tx_len > 0u ? tx_payload : NULL, tx_len);
    bridge_secure_zero(rx_buf, rx_wipe);
    bridge_secure_zero(tx_payload, sizeof(tx_payload));
}

static void mkdir_p_dir(const char *path, mode_t mode)
{
    if (!path || !path[0]) return;
    char tmp[256];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) return;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, mode);
            *p = '/';
        }
    }
    mkdir(tmp, mode);
}

int dijun_sec_bridge_create(const struct dijun_sec_bridge_cfg *cfg, struct dijun_sec_bridge **out)
{
    if (!cfg || !out) {
        return -EINVAL;
    }
    const char *sdir = (cfg->sock_dir && cfg->sock_dir[0]) ? cfg->sock_dir : DIJUN_SC_SOCK_DIR;
    const char *stdir = (cfg->state_dir && cfg->state_dir[0]) ? cfg->state_dir : sdir;

    mkdir_p_dir(sdir, 0755);
    mkdir_p_dir(stdir, 0700);

    struct dijun_hal_probe_state hstate;
    memset(&hstate, 0, sizeof(hstate));
    /* Initialize crypto first so CSPRNG & hardware TEE readiness are configured before HAL state init */
    const char *req_env = getenv("DIJUN_REQUIRE_HW_TEE");
    bool require_hw = (!req_env || strcmp(req_env, "0") != 0);
    int rc = dijun_crypto_global_init(stdir, require_hw);
    if (rc != 0) {
        return rc;
    }
    dijun_hal_global_init(stdir, &hstate);
    dijun_sec_diag_log_event("sec", "BRIDGE_BOOT", 0, 0u, 0u, 0u, 0u, kDijunBridgeFullTag);

    struct dijun_sec_bridge *br = (struct dijun_sec_bridge *)calloc(1, sizeof(*br));
    if (!br) {
        dijun_hal_global_cleanup();
        dijun_crypto_global_cleanup();
        return -ENOMEM;
    }
    snprintf(br->sock_dir, sizeof(br->sock_dir), "%s", sdir);
    snprintf(br->state_dir, sizeof(br->state_dir), "%s", stdir);
    br->epfd      = -1;
    br->stop_efd  = -1;
    br->listen_km = -1;
    br->listen_gk = -1;
    br->listen_fp = -1;
    br->start_ms  = now_mono_ms();
    atomic_init(&br->stop_flag, false);
#ifdef DIJUN_HOST_TEST_BUILD
    br->has_test_allow_uid = cfg->has_test_allow_uid;
    br->test_allow_uid     = cfg->test_allow_uid;
#endif

    br->epfd = epoll_create1(EPOLL_CLOEXEC);
    br->stop_efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (br->epfd < 0 || br->stop_efd < 0) {
        dijun_sec_bridge_destroy(br);
        return -errno;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events  = EPOLLIN;
    ev.data.fd = br->stop_efd;
    epoll_ctl(br->epfd, EPOLL_CTL_ADD, br->stop_efd, &ev);

    br->listen_km = create_seqpacket_listener(sdir, DIJUN_KM_SOCK_NAME,
                                              (gid_t)DIJUN_UID_HUKS_SERVICE, br->epfd, &br->ino_km);
    br->listen_gk = create_seqpacket_listener(sdir, DIJUN_GK_SOCK_NAME,
                                              (gid_t)DIJUN_UID_PIN_AUTH_HOST, br->epfd, &br->ino_gk);
    if (cfg->disable_fp || has_external_seqpacket_listener(sdir, DIJUN_FP_SOCK_NAME)) {
        br->listen_fp = -1;
        br->ino_fp = 0;
        dijun_sec_diag_log_event("fp", "SOCK_DEFER", 0, 0u,
                                 cfg->disable_fp ? 1u : 0u, 1u, 0u, "external_fp_preserved");
    } else {
        br->listen_fp = create_seqpacket_listener(sdir, DIJUN_FP_SOCK_NAME,
                                                  (gid_t)DIJUN_UID_FP_AUTH_HOST, br->epfd, &br->ino_fp);
    }
    if (br->listen_km < 0 || br->listen_gk < 0 ||
        (!cfg->disable_fp && br->listen_fp < 0 && !has_external_seqpacket_listener(sdir, DIJUN_FP_SOCK_NAME))) {
        int err = (br->listen_km < 0) ? br->listen_km :
                  (br->listen_gk < 0) ? br->listen_gk : br->listen_fp;
        dijun_sec_bridge_destroy(br);
        return err;
    }

    *out = br;
    return 0;
}

int dijun_sec_bridge_run(struct dijun_sec_bridge *br)
{
    if (!br) {
        return -EINVAL;
    }
    struct epoll_event events[32];
    while (!atomic_load(&br->stop_flag)) {
        int n = epoll_wait(br->epfd, events, 32, 500);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        for (int i = 0; i < n; ++i) {
            int fd = events[i].data.fd;
            if (fd == br->stop_efd) {
                uint64_t val = 0;
                (void)!read(br->stop_efd, &val, sizeof(val));
                return 0;
            }
            if (fd == br->listen_km) {
                handle_accept(br, br->listen_km, DIJUN_SUBSYS_KM);
            } else if (fd == br->listen_gk) {
                handle_accept(br, br->listen_gk, DIJUN_SUBSYS_GK);
            } else if (fd == br->listen_fp) {
                handle_accept(br, br->listen_fp, DIJUN_SUBSYS_FP);
            } else {
                struct client_slot *cs = NULL;
                for (int k = 0; k < MAX_BRIDGE_CLIENTS; ++k) {
                    if (br->clients[k].active && br->clients[k].fd == fd) {
                        cs = &br->clients[k];
                        break;
                    }
                }
                if (!cs) continue;
                if (events[i].events & EPOLLIN) {
                    handle_client_frame(br, cs);
                }
                if (cs->active && (events[i].events & (EPOLLHUP | EPOLLERR | EPOLLRDHUP))) {
                    close_and_reap_client(br, cs);
                }
            }
        }
    }
    return 0;
}

void dijun_sec_bridge_request_stop(struct dijun_sec_bridge *br)
{
    if (!br) return;
    atomic_store(&br->stop_flag, true);
    if (br->stop_efd >= 0) {
        uint64_t one = 1;
        (void)!write(br->stop_efd, &one, sizeof(one));
    }
}

void dijun_sec_bridge_get_stats(struct dijun_sec_bridge *br, struct dijun_sec_bridge_stats *out)
{
    if (br && out) {
        out->accepted_clients = atomic_load_explicit(&br->stat_accepted_clients, memory_order_acquire);
        out->rejected_uids    = atomic_load_explicit(&br->stat_rejected_uids, memory_order_acquire);
        out->total_requests   = atomic_load_explicit(&br->stat_total_requests, memory_order_acquire);
        out->reaped_sessions  = atomic_load_explicit(&br->stat_reaped_sessions, memory_order_acquire);
    }
}

void dijun_sec_bridge_destroy(struct dijun_sec_bridge *br)
{
    if (!br) return;
    for (int i = 0; i < MAX_BRIDGE_CLIENTS; ++i) {
        if (br->clients[i].active) {
            close_and_reap_client(br, &br->clients[i]);
        }
    }
    char path[320];
    struct stat st;
    if (br->listen_km >= 0) {
        close(br->listen_km);
        snprintf(path, sizeof(path), "%s/%s", br->sock_dir, DIJUN_KM_SOCK_NAME);
        if (br->ino_km != 0 && lstat(path, &st) == 0 && st.st_ino == br->ino_km) {
            unlink(path);
        }
    }
    if (br->listen_gk >= 0) {
        close(br->listen_gk);
        snprintf(path, sizeof(path), "%s/%s", br->sock_dir, DIJUN_GK_SOCK_NAME);
        if (br->ino_gk != 0 && lstat(path, &st) == 0 && st.st_ino == br->ino_gk) {
            unlink(path);
        }
    }
    if (br->listen_fp >= 0) {
        close(br->listen_fp);
        snprintf(path, sizeof(path), "%s/%s", br->sock_dir, DIJUN_FP_SOCK_NAME);
        /* Only unlink fp.v1 if its inode still belongs to this daemon (never delete dijun_fp_sidecar_bridge's socket!) */
        if (br->ino_fp != 0 && lstat(path, &st) == 0 && st.st_ino == br->ino_fp) {
            unlink(path);
        }
    }
    if (br->stop_efd >= 0) close(br->stop_efd);
    if (br->epfd >= 0) close(br->epfd);
    free(br);
    dijun_hal_global_cleanup();
    dijun_crypto_global_cleanup();
}
