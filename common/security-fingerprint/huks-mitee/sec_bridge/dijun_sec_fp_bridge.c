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
#include <limits.h>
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
#define MAX_BRIDGE_CLIENTS              64
#define WORKER_REQ_QUEUE_CAP            64u
#define WORKER_RING_CAP                 (WORKER_REQ_QUEUE_CAP + (uint32_t)MAX_BRIDGE_CLIENTS)
#define DIJUN_WDOG_INTERVAL_DEFAULT_MS  2000u
#define DIJUN_WDOG_THRESHOLD_DEFAULT_MS 5000u

enum bridge_worker_idx {
    WIDX_KM    = 0,
    WIDX_GK    = 1,
    WIDX_FP    = 2,
    WIDX_COUNT = 3,
};

enum client_slot_state {
    CSLOT_FREE    = 0,
    CSLOT_ACTIVE  = 1,
    CSLOT_CLOSING = 2,
};

enum work_kind {
    WORK_REQ        = 1,
    WORK_REAP_CLOSE = 2,
};

struct work_item {
    enum work_kind kind;
    int            slot_idx;
    int            fd;
    uint8_t        subsys;
    uint16_t       opcode;
    uint32_t       peer_uid;
    uint32_t       req_id;
    uint32_t       payload_len;
    uint8_t       *payload;
};

struct dijun_sec_bridge;

struct subsys_worker {
    struct dijun_sec_bridge *br;
    uint8_t                  subsys;
    pthread_t                tid;
    bool                     tid_valid;
    pthread_mutex_t          mu;
    pthread_cond_t           cv;
    bool                     sync_ready;
    bool                     stop;
    uint32_t                 head;
    uint32_t                 tail;
    uint32_t                 count;
    uint32_t                 req_count;
    struct work_item         ring[WORKER_RING_CAP];
};

struct client_slot {
    atomic_int state;
    int        fd;
    uint8_t    subsys;
    uint32_t   peer_uid;
    uint32_t   peer_pid;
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
    uint32_t req_queue_cap;
    uint32_t wdog_interval_ms;
    uint32_t wdog_threshold_ms;
    bool     workers_started;
    atomic_bool stop_flag;
#ifdef DIJUN_HOST_TEST_BUILD
    bool     has_test_allow_uid;
    uint32_t test_allow_uid;
#endif
    _Atomic uint64_t stat_accepted_clients;
    _Atomic uint64_t stat_rejected_uids;
    _Atomic uint64_t stat_total_requests;
    _Atomic uint64_t stat_reaped_sessions;
    struct client_slot   clients[MAX_BRIDGE_CLIENTS];
    struct subsys_worker workers[WIDX_COUNT];
    pthread_t            wdog_tid;
    bool                 wdog_tid_valid;
    pthread_mutex_t      wdog_mu;
    pthread_cond_t       wdog_cv;
    bool                 wdog_sync_ready;
    bool                 wdog_stop;
};

static uint32_t bridge_env_u32(const char *name, uint32_t def_v, uint32_t min_v, uint32_t max_v)
{
#ifdef DIJUN_HOST_TEST_BUILD
    const char *ov = getenv(name);
    if (ov && ov[0] != '\0') {
        char *ep = NULL;
        unsigned long v = strtoul(ov, &ep, 10);
        if (ep != ov && *ep == '\0') {
            if (v < (unsigned long)min_v) return min_v;
            if (v > (unsigned long)max_v) return max_v;
            return (uint32_t)v;
        }
    }
#else
    (void)name;
    (void)min_v;
    (void)max_v;
#endif
    return def_v;
}

static int subsys_to_widx(uint8_t subsys)
{
    if (subsys == DIJUN_SUBSYS_KM) return WIDX_KM;
    if (subsys == DIJUN_SUBSYS_GK) return WIDX_GK;
    if (subsys == DIJUN_SUBSYS_FP) return WIDX_FP;
    return -1;
}

static bool bridge_cond_init_mono(pthread_cond_t *cv)
{
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) != 0) {
        return false;
    }
    bool ok = (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0 &&
               pthread_cond_init(cv, &attr) == 0);
    (void)pthread_condattr_destroy(&attr);
    return ok;
}

static bool bridge_make_mono_abs_ts(uint32_t timeout_ms, struct timespec *out)
{
    if (!out || clock_gettime(CLOCK_MONOTONIC, out) != 0 || out->tv_sec < 0) {
        return false;
    }
    uint64_t add_sec = (uint64_t)(timeout_ms / 1000u);
    uint64_t nsec = (uint64_t)out->tv_nsec + (uint64_t)(timeout_ms % 1000u) * 1000000ULL;
    add_sec += nsec / 1000000000ULL;
    nsec %= 1000000000ULL;
    const uint64_t max_sec = (uint64_t)INT64_MAX - 1ULL;
    uint64_t cur_sec = (uint64_t)out->tv_sec;
    out->tv_sec = (cur_sec > max_sec - add_sec) ? (time_t)max_sec : (time_t)(cur_sec + add_sec);
    out->tv_nsec = (long)nsec;
    return true;
}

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

static void close_and_reap_client_sync(struct dijun_sec_bridge *br, struct client_slot *cs)
{
    if (atomic_load_explicit(&cs->state, memory_order_acquire) != CSLOT_ACTIVE) {
        return;
    }
    int fd = cs->fd;
    uint8_t subsys = cs->subsys;
    if (br->epfd >= 0) {
        epoll_ctl(br->epfd, EPOLL_CTL_DEL, fd, NULL);
    }
    if (subsys == DIJUN_SUBSYS_KM) {
        uint32_t r_km = dijun_km_reap_client_sessions(fd);
        atomic_fetch_add_explicit(&br->stat_reaped_sessions, (uint64_t)r_km, memory_order_release);
    } else if (subsys == DIJUN_SUBSYS_FP) {
        uint32_t r_fp = dijun_fp_reap_client_ops(fd);
        atomic_fetch_add_explicit(&br->stat_reaped_sessions, (uint64_t)r_fp, memory_order_release);
    }
    close(fd);
    cs->fd = -1;
    cs->subsys = 0u;
    cs->peer_uid = 0u;
    cs->peer_pid = 0u;
    atomic_store_explicit(&cs->state, CSLOT_FREE, memory_order_release);
}

static bool worker_enqueue_reap(struct subsys_worker *w, int slot_idx, int fd, uint8_t subsys)
{
    pthread_mutex_lock(&w->mu);
    if (w->count >= WORKER_RING_CAP) {
        pthread_mutex_unlock(&w->mu);
        return false;
    }
    struct work_item *dst = &w->ring[w->tail];
    memset(dst, 0, sizeof(*dst));
    dst->kind     = WORK_REAP_CLOSE;
    dst->slot_idx = slot_idx;
    dst->fd       = fd;
    dst->subsys   = subsys;
    w->tail = (w->tail + 1u) % WORKER_RING_CAP;
    w->count++;
    pthread_cond_signal(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return true;
}

static int worker_enqueue_req(struct subsys_worker *w, const struct work_item *src)
{
    pthread_mutex_lock(&w->mu);
    if (w->stop || w->req_count >= w->br->req_queue_cap || w->count >= WORKER_RING_CAP) {
        pthread_mutex_unlock(&w->mu);
        return -EBUSY;
    }
    w->ring[w->tail] = *src;
    w->tail = (w->tail + 1u) % WORKER_RING_CAP;
    w->count++;
    w->req_count++;
    pthread_cond_signal(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return 0;
}

/* Route client teardown through the subsystem's FIFO worker so:
 *  1) the epoll loop never blocks on g_km_mu when KM is stuck in KeyMint, and
 *  2) fd stays open (and cannot be reused by accept4) until every previously
 *     queued WORK_REQ on that fd completes and its sessions are reaped. */
static void close_and_reap_client(struct dijun_sec_bridge *br, struct client_slot *cs)
{
    if (atomic_load_explicit(&cs->state, memory_order_acquire) != CSLOT_ACTIVE) {
        return;
    }
    int widx = subsys_to_widx(cs->subsys);
    if (!br->workers_started || widx < 0) {
        close_and_reap_client_sync(br, cs);
        return;
    }
    int slot_idx = (int)(cs - br->clients);
    int fd = cs->fd;
    uint8_t subsys = cs->subsys;
    if (br->epfd >= 0) {
        epoll_ctl(br->epfd, EPOLL_CTL_DEL, fd, NULL);
    }
    cs->fd = -1;
    atomic_store_explicit(&cs->state, CSLOT_CLOSING, memory_order_release);
    if (!worker_enqueue_reap(&br->workers[widx], slot_idx, fd, subsys)) {
        cs->fd = fd;
        atomic_store_explicit(&cs->state, CSLOT_ACTIVE, memory_order_release);
        close_and_reap_client_sync(br, cs);
    }
}

/* Map bridge-layer bare -errno codes into OHOS HKS_ERROR_* for DIJUN_SUBSYS_KM
 * so clients never conflate -EBUSY(-16)/-ENOMEM(-12)/-ENOTSUP with unrelated HUKS codes.
 * Only invoke on bridge-layer rejections, never on dijun_km_dispatch() return values. */
static int32_t bridge_map_status(uint8_t subsys, int32_t rc)
{
    if (subsys == DIJUN_SUBSYS_KM) {
        switch (rc) {
        case -EBUSY:
            return HKS_ERROR_SESSION_REACHED_LIMIT;
        case -ENOMEM:
            return HKS_ERROR_INSUFFICIENT_MEMORY;
        case -ENOTSUP:
            return HKS_ERROR_NOT_SUPPORTED;
        case -EBADMSG:
            return HKS_ERROR_INVALID_ARGUMENT;
        case -EPROTO:
            return HKS_ERROR_COMMUNICATION_FAILURE;
        case -EACCES:
            return HKS_ERROR_NO_PERMISSION;
        case -EOVERFLOW:
            return HKS_ERROR_BUFFER_TOO_SMALL;
        default:
            break;
        }
    }
    return rc;
}

#ifdef DIJUN_HOST_TEST_BUILD
int32_t dijun_sec_bridge_map_status_for_test(uint8_t subsys, int32_t rc)
{
    return bridge_map_status(subsys, rc);
}
#endif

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
            if (atomic_load_explicit(&br->clients[i].state, memory_order_acquire) == CSLOT_FREE) {
                slot = &br->clients[i];
                break;
            }
        }
        if (!slot) {
            send_frame(cfd, subsys, DIJUN_MSG_RESP, 0, 0,
                       bridge_map_status(subsys, -EBUSY), NULL, 0);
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
        slot->fd       = cfd;
        slot->subsys   = subsys;
        slot->peer_uid = cred.uid;
        slot->peer_pid = (uint32_t)cred.pid;
        atomic_store_explicit(&slot->state, CSLOT_ACTIVE, memory_order_release);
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
        send_frame(cs->fd, cs->subsys, DIJUN_MSG_RESP, 0, 0,
                   bridge_map_status(cs->subsys, -EBADMSG), NULL, 0);
        bridge_secure_zero(rx_buf, rx_wipe);
        close_and_reap_client(br, cs);
        return;
    }

    struct dijun_sc_hdr hdr;
    memcpy(&hdr, rx_buf, sizeof(hdr));
    if (hdr.magic != DIJUN_SC_MAGIC || hdr.version != DIJUN_SC_VERSION ||
        hdr.payload_len > DIJUN_SC_MAX_PAYLOAD ||
        sizeof(hdr) + hdr.payload_len != (size_t)n) {
        send_frame(cs->fd, cs->subsys, DIJUN_MSG_RESP, hdr.opcode, hdr.req_id,
                   bridge_map_status(cs->subsys, -EPROTO), NULL, 0);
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
        pr.stage_mask      = (1u << DIJUN_SUBSYS_KM) | (1u << DIJUN_SUBSYS_GK) |
                             ((br->listen_fp >= 0) ? (1u << DIJUN_SUBSYS_FP) : 0u);
        pr.uptime_ms       = now_mono_ms() - br->start_ms;
        snprintf(pr.build_tag, sizeof(pr.build_tag), "dijun-sec-fp-w43-failclosed-20261126");
        send_frame(cs->fd, cs->subsys, DIJUN_MSG_PING_PONG, hdr.opcode, hdr.req_id, 0, &pr, sizeof(pr));
        bridge_secure_zero(rx_buf, rx_wipe);
        return;
    }

    if (hdr.subsys != cs->subsys) {
        send_frame(cs->fd, cs->subsys, DIJUN_MSG_RESP, hdr.opcode, hdr.req_id,
                   bridge_map_status(cs->subsys, -EACCES), NULL, 0);
        bridge_secure_zero(rx_buf, rx_wipe);
        return;
    }

    int widx = subsys_to_widx(cs->subsys);
    if (!br->workers_started || widx < 0) {
        send_frame(cs->fd, cs->subsys, DIJUN_MSG_RESP, hdr.opcode, hdr.req_id,
                   bridge_map_status(cs->subsys, -ENOTSUP), NULL, 0);
        bridge_secure_zero(rx_buf, rx_wipe);
        return;
    }

    uint8_t *copy = NULL;
    if (hdr.payload_len > 0u) {
        copy = (uint8_t *)malloc(hdr.payload_len);
        if (!copy) {
            send_frame(cs->fd, cs->subsys, DIJUN_MSG_RESP, hdr.opcode, hdr.req_id,
                       bridge_map_status(cs->subsys, -ENOMEM), NULL, 0);
            bridge_secure_zero(rx_buf, rx_wipe);
            return;
        }
        memcpy(copy, rx_buf + sizeof(hdr), hdr.payload_len);
    }

    struct work_item item;
    memset(&item, 0, sizeof(item));
    item.kind        = WORK_REQ;
    item.slot_idx    = (int)(cs - br->clients);
    item.fd          = cs->fd;
    item.subsys      = cs->subsys;
    item.opcode      = hdr.opcode;
    item.peer_uid    = cs->peer_uid;
    item.req_id      = hdr.req_id;
    item.payload_len = hdr.payload_len;
    item.payload     = copy;

    int qrc = worker_enqueue_req(&br->workers[widx], &item);
    if (qrc != 0) {
        if (copy) {
            bridge_secure_zero(copy, hdr.payload_len);
            free(copy);
        }
        send_frame(cs->fd, cs->subsys, DIJUN_MSG_RESP, hdr.opcode, hdr.req_id,
                   bridge_map_status(cs->subsys, qrc), NULL, 0);
    }
    bridge_secure_zero(rx_buf, rx_wipe);
}

static void *worker_thread_main(void *vp)
{
    struct subsys_worker *w = (struct subsys_worker *)vp;
    struct dijun_sec_bridge *br = w->br;
    uint8_t *tx_payload = (uint8_t *)malloc(DIJUN_SC_MAX_PAYLOAD);

    for (;;) {
        pthread_mutex_lock(&w->mu);
        while (w->count == 0u && !w->stop) {
            (void)pthread_cond_wait(&w->cv, &w->mu);
        }
        if (w->count == 0u && w->stop) {
            pthread_mutex_unlock(&w->mu);
            break;
        }
        struct work_item item = w->ring[w->head];
        memset(&w->ring[w->head], 0, sizeof(w->ring[w->head]));
        w->head = (w->head + 1u) % WORKER_RING_CAP;
        w->count--;
        if (item.kind == WORK_REQ && w->req_count > 0u) {
            w->req_count--;
        }
        bool stopping = w->stop;
        pthread_mutex_unlock(&w->mu);

        if (item.kind == WORK_REQ) {
            if (!stopping) {
                uint32_t tx_len = 0u;
                int32_t status = bridge_map_status(item.subsys, -ENOTSUP);
                if (!tx_payload) {
                    status = bridge_map_status(item.subsys, -ENOMEM);
                } else if (item.subsys == DIJUN_SUBSYS_KM) {
                    status = dijun_km_dispatch(item.fd, item.peer_uid, item.opcode,
                                               item.payload, item.payload_len,
                                               tx_payload, DIJUN_SC_MAX_PAYLOAD, &tx_len);
                } else if (item.subsys == DIJUN_SUBSYS_GK) {
                    status = dijun_gk_dispatch(item.peer_uid, item.opcode,
                                               item.payload, item.payload_len,
                                               tx_payload, DIJUN_SC_MAX_PAYLOAD, &tx_len);
                } else if (item.subsys == DIJUN_SUBSYS_FP) {
                    status = dijun_fp_dispatch(item.fd, item.peer_uid, item.opcode,
                                               item.payload, item.payload_len,
                                               tx_payload, DIJUN_SC_MAX_PAYLOAD, &tx_len,
                                               bridge_send_async_evt);
                }
                if (tx_len > DIJUN_SC_MAX_PAYLOAD) {
                    status = bridge_map_status(item.subsys, -EOVERFLOW);
                    tx_len = 0u;
                }
                send_frame(item.fd, item.subsys, DIJUN_MSG_RESP, item.opcode, item.req_id, status,
                           tx_len > 0u ? tx_payload : NULL, tx_len);
                if (tx_payload) {
                    bridge_secure_zero(tx_payload, DIJUN_SC_MAX_PAYLOAD);
                }
            }
            if (item.payload) {
                bridge_secure_zero(item.payload, item.payload_len);
                free(item.payload);
            }
        } else if (item.kind == WORK_REAP_CLOSE) {
            if (item.subsys == DIJUN_SUBSYS_KM) {
                uint32_t r_km = dijun_km_reap_client_sessions(item.fd);
                atomic_fetch_add_explicit(&br->stat_reaped_sessions, (uint64_t)r_km, memory_order_release);
            } else if (item.subsys == DIJUN_SUBSYS_FP) {
                uint32_t r_fp = dijun_fp_reap_client_ops(item.fd);
                atomic_fetch_add_explicit(&br->stat_reaped_sessions, (uint64_t)r_fp, memory_order_release);
            }
            close(item.fd);
            if (item.slot_idx >= 0 && item.slot_idx < MAX_BRIDGE_CLIENTS) {
                atomic_store_explicit(&br->clients[item.slot_idx].state, CSLOT_FREE, memory_order_release);
            }
        }
    }

    if (tx_payload) {
        bridge_secure_zero(tx_payload, DIJUN_SC_MAX_PAYLOAD);
        free(tx_payload);
    }
    return NULL;
}

static void *wdog_thread_main(void *vp)
{
    struct dijun_sec_bridge *br = (struct dijun_sec_bridge *)vp;
    uint32_t last_seq = 0u;
    uint64_t next_log_ms = 0ULL;

    for (;;) {
        pthread_mutex_lock(&br->wdog_mu);
        if (br->wdog_stop) {
            pthread_mutex_unlock(&br->wdog_mu);
            break;
        }
        struct timespec dl;
        if (bridge_make_mono_abs_ts(br->wdog_interval_ms, &dl)) {
            (void)pthread_cond_timedwait(&br->wdog_cv, &br->wdog_mu, &dl);
        } else {
            (void)pthread_cond_wait(&br->wdog_cv, &br->wdog_mu);
        }
        bool stopping = br->wdog_stop;
        pthread_mutex_unlock(&br->wdog_mu);
        if (stopping) {
            break;
        }

        struct dijun_km_inflight_snap snap;
        if (!dijun_km_get_inflight_snapshot(&snap) || !snap.active) {
            last_seq = 0u;
            next_log_ms = 0ULL;
            continue;
        }
        uint64_t now = now_mono_ms();
        uint64_t age = (now >= snap.start_mono_ms) ? (now - snap.start_mono_ms) : 0ULL;
        if (age < (uint64_t)br->wdog_threshold_ms) {
            continue;
        }
        if (snap.seq == last_seq && now < next_log_ms) {
            continue;
        }
        last_seq = snap.seq;
        next_log_ms = now + (uint64_t)br->wdog_threshold_ms;
        uint32_t age32 = (age > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)age;
        char det[32];
        snprintf(det, sizeof(det), "uid=%u", snap.uid);
        dijun_sec_diag_log_event_ex("wdog", "STALL", -110,
                                    snap.seq, snap.op, snap.stage, age32, det,
                                    true, true);
    }
    return NULL;
}

static void stop_and_join_workers(struct dijun_sec_bridge *br)
{
    if (br->wdog_sync_ready) {
        pthread_mutex_lock(&br->wdog_mu);
        br->wdog_stop = true;
        pthread_cond_broadcast(&br->wdog_cv);
        pthread_mutex_unlock(&br->wdog_mu);
    }
    if (br->wdog_tid_valid) {
        (void)pthread_join(br->wdog_tid, NULL);
        br->wdog_tid_valid = false;
    }
    if (br->wdog_sync_ready) {
        (void)pthread_cond_destroy(&br->wdog_cv);
        (void)pthread_mutex_destroy(&br->wdog_mu);
        br->wdog_sync_ready = false;
    }

    for (int i = 0; i < WIDX_COUNT; ++i) {
        struct subsys_worker *w = &br->workers[i];
        if (w->sync_ready) {
            pthread_mutex_lock(&w->mu);
            w->stop = true;
            pthread_cond_broadcast(&w->cv);
            pthread_mutex_unlock(&w->mu);
        }
        if (w->tid_valid) {
            (void)pthread_join(w->tid, NULL);
            w->tid_valid = false;
        }
        /* Defensive drain if thread failed to spawn after enqueueing */
        while (w->count > 0u) {
            struct work_item *it = &w->ring[w->head];
            if (it->kind == WORK_REQ && it->payload) {
                bridge_secure_zero(it->payload, it->payload_len);
                free(it->payload);
                it->payload = NULL;
            } else if (it->kind == WORK_REAP_CLOSE && it->fd >= 0) {
                close(it->fd);
                if (it->slot_idx >= 0 && it->slot_idx < MAX_BRIDGE_CLIENTS) {
                    atomic_store_explicit(&br->clients[it->slot_idx].state, CSLOT_FREE, memory_order_release);
                }
            }
            w->head = (w->head + 1u) % WORKER_RING_CAP;
            w->count--;
        }
        w->req_count = 0u;
        w->head = 0u;
        w->tail = 0u;
        w->stop = false;
        if (w->sync_ready) {
            (void)pthread_cond_destroy(&w->cv);
            (void)pthread_mutex_destroy(&w->mu);
            w->sync_ready = false;
        }
    }
    br->wdog_stop = false;
    br->workers_started = false;
}

static int start_workers_and_watchdog(struct dijun_sec_bridge *br)
{
    static const uint8_t k_subsys[WIDX_COUNT] = {
        DIJUN_SUBSYS_KM, DIJUN_SUBSYS_GK, DIJUN_SUBSYS_FP
    };
    for (int i = 0; i < WIDX_COUNT; ++i) {
        struct subsys_worker *w = &br->workers[i];
        memset(w, 0, sizeof(*w));
        w->br = br;
        w->subsys = k_subsys[i];
        if (pthread_mutex_init(&w->mu, NULL) != 0) {
            stop_and_join_workers(br);
            return -ENOMEM;
        }
        if (!bridge_cond_init_mono(&w->cv)) {
            (void)pthread_mutex_destroy(&w->mu);
            stop_and_join_workers(br);
            return -ENOMEM;
        }
        w->sync_ready = true;
        int prc = pthread_create(&w->tid, NULL, worker_thread_main, w);
        if (prc != 0) {
            stop_and_join_workers(br);
            return -prc;
        }
        w->tid_valid = true;
    }

    br->wdog_stop = false;
    if (pthread_mutex_init(&br->wdog_mu, NULL) != 0) {
        stop_and_join_workers(br);
        return -ENOMEM;
    }
    if (!bridge_cond_init_mono(&br->wdog_cv)) {
        (void)pthread_mutex_destroy(&br->wdog_mu);
        stop_and_join_workers(br);
        return -ENOMEM;
    }
    br->wdog_sync_ready = true;
    int wrc = pthread_create(&br->wdog_tid, NULL, wdog_thread_main, br);
    if (wrc != 0) {
        stop_and_join_workers(br);
        return -wrc;
    }
    br->wdog_tid_valid = true;
    br->workers_started = true;
    return 0;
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
    br->start_ms          = now_mono_ms();
    br->req_queue_cap     = bridge_env_u32("DIJUN_BRIDGE_REQ_CAP", WORKER_REQ_QUEUE_CAP, 1u, WORKER_REQ_QUEUE_CAP);
    br->wdog_interval_ms  = bridge_env_u32("DIJUN_WDOG_INTERVAL_MS", DIJUN_WDOG_INTERVAL_DEFAULT_MS, 10u, 60000u);
    br->wdog_threshold_ms = bridge_env_u32("DIJUN_WDOG_THRESHOLD_MS", DIJUN_WDOG_THRESHOLD_DEFAULT_MS, 10u, 60000u);
    br->workers_started   = false;
    atomic_init(&br->stop_flag, false);
    for (int i = 0; i < MAX_BRIDGE_CLIENTS; ++i) {
        atomic_init(&br->clients[i].state, CSLOT_FREE);
        br->clients[i].fd = -1;
    }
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
    int src = start_workers_and_watchdog(br);
    if (src != 0) {
        return src;
    }
    int ret = 0;
    struct epoll_event events[32];
    while (!atomic_load(&br->stop_flag)) {
        int n = epoll_wait(br->epfd, events, 32, 500);
        if (n < 0) {
            if (errno == EINTR) continue;
            ret = -errno;
            break;
        }
        bool saw_stop = false;
        for (int i = 0; i < n; ++i) {
            int fd = events[i].data.fd;
            if (fd == br->stop_efd) {
                uint64_t val = 0;
                (void)!read(br->stop_efd, &val, sizeof(val));
                saw_stop = true;
                break;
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
                    if (atomic_load_explicit(&br->clients[k].state, memory_order_relaxed) == CSLOT_ACTIVE &&
                        br->clients[k].fd == fd) {
                        cs = &br->clients[k];
                        break;
                    }
                }
                if (!cs) continue;
                if (events[i].events & EPOLLIN) {
                    handle_client_frame(br, cs);
                }
                if (atomic_load_explicit(&cs->state, memory_order_relaxed) == CSLOT_ACTIVE &&
                    (events[i].events & (EPOLLHUP | EPOLLERR | EPOLLRDHUP))) {
                    close_and_reap_client(br, cs);
                }
            }
        }
        if (saw_stop) {
            break;
        }
    }
    stop_and_join_workers(br);
    return ret;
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
    if (br->workers_started) {
        stop_and_join_workers(br);
    }
    for (int i = 0; i < MAX_BRIDGE_CLIENTS; ++i) {
        if (atomic_load_explicit(&br->clients[i].state, memory_order_acquire) == CSLOT_ACTIVE) {
            close_and_reap_client_sync(br, &br->clients[i]);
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
