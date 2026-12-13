/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun #11.4 Zero-Daemon On-Demand Hald8Color Camera (<120ms) Fail-Closed Arbiter Bridge
 *
 * Pure C11 implementation (zero background daemon, zero fchmod/fchmodat, zero abort/assert,
 * zero __emutls, zero system/popen shell invocation, strict fd_delta == 0 on all paths).
 */

#define _GNU_SOURCE

#include "dijun_hald8_color_cam_arbiter.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* ============================================================================
 * Internal Timing, Safe Copy, and Signal Self-Pipe Helpers
 * ============================================================================ */

static uint64_t lca_mono_us(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

static uint64_t lca_mono_ms(void)
{
    return lca_mono_us() / 1000ULL;
}

static void lca_copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1u;
    }
    if (n > 0u) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

/* Global lock-free self-pipe write fd & active guard for supervised signal delivery. */
static int g_sig_pipe_wr = -1;
static int g_supervised_active = 0;

static void lca_signal_handler(int sig)
{
    int saved = errno;
    int fd = __atomic_load_n(&g_sig_pipe_wr, __ATOMIC_RELAXED);
    if (fd >= 0) {
        unsigned char b = (unsigned char)(sig & 0xFF);
        ssize_t w = write(fd, &b, 1u);
        (void)w;
    }
    errno = saved;
}

/* ============================================================================
 * Path Validation, O_NOFOLLOW Component Traversal, and Credential Gates
 * ============================================================================ */

void dijun_lca_cfg_init(struct dijun_lca_cfg *cfg)
{
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->socket_path = DIJUN_LCA_DEFAULT_SOCKET_PATH;
    cfg->lock_path = DIJUN_LCA_DEFAULT_LOCK_PATH;
    cfg->state_path = NULL;
    cfg->timeout_ms = DIJUN_LCA_DEFAULT_TIMEOUT_MS;
    cfg->sensor_id = 0u;
    cfg->priority = DIJUN_LCA_PRIO_ANCO_HALD8_COLOR_B;

    /* Default UID allowlist matching dijun_sidecar_wire.h: root, media, camhost, camera */
    cfg->allowed_uids[0] = 0u;
    cfg->allowed_uids[1] = 1013u;
    cfg->allowed_uids[2] = 1047u;
    cfg->allowed_uids[3] = 3028u;
    cfg->allowed_uid_count = 4u;

    /* Default GID allowlist: root, system, media, camhost, camera */
    cfg->allowed_gids[0] = 0u;
    cfg->allowed_gids[1] = 1000u;
    cfg->allowed_gids[2] = 1013u;
    cfg->allowed_gids[3] = 1047u;
    cfg->allowed_gids[4] = 3028u;
    cfg->allowed_gid_count = 5u;

    cfg->allow_self_cred = 0;
    cfg->require_0660_mode = 1;
    cfg->child_kill_grace_ms = 250u;
    cfg->max_runtime_ms = 0u;
    cfg->reclaim_verify_timeout_ms = DIJUN_LCA_DEFAULT_RECLAIM_TIMEOUT_MS;
    cfg->mount_point = NULL;
    cfg->mount_argv = NULL;
    cfg->pre_umount_argv = NULL;
    cfg->umount_argv = NULL;
}

int dijun_lca_validate_abs_path(const char *path, size_t max_len)
{
    if (!path || path[0] != '/') {
        return -EINVAL;
    }
    size_t len = strlen(path);
    if (len < 2u || len >= max_len) {
        return -EINVAL;
    }
    if (path[len - 1u] == '/') {
        return -EINVAL;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7fu) {
            return -EINVAL;
        }
        if (c == '/' && i + 1u < len && path[i + 1u] == '/') {
            return -EINVAL;
        }
    }
    const char *p = path + 1;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t seg_len = slash ? (size_t)(slash - p) : strlen(p);
        if (seg_len == 0u || seg_len >= 256u) {
            return -EINVAL;
        }
        if ((seg_len == 1u && p[0] == '.') ||
            (seg_len == 2u && p[0] == '.' && p[1] == '.')) {
            return -EINVAL;
        }
        if (!slash) {
            break;
        }
        p = slash + 1;
    }
    return 0;
}

static int lca_open_parent_dir_nofollow(
    const char *abs_path,
    int *parent_fd_out,
    char *leaf_out,
    size_t leaf_cap)
{
    if (!abs_path || !parent_fd_out || !leaf_out || leaf_cap < 2u) {
        return -EINVAL;
    }
    *parent_fd_out = -1;
    leaf_out[0] = '\0';

    int vrc = dijun_lca_validate_abs_path(abs_path, PATH_MAX);
    if (vrc != 0) {
        return vrc;
    }

    int cur_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cur_fd < 0) {
        return -errno;
    }

    const char *p = abs_path + 1;
    for (;;) {
        const char *slash = strchr(p, '/');
        if (!slash) {
            size_t llen = strlen(p);
            if (llen == 0u || llen >= leaf_cap) {
                close(cur_fd);
                return -ENAMETOOLONG;
            }
            memcpy(leaf_out, p, llen + 1u);
            *parent_fd_out = cur_fd;
            return 0;
        }
        size_t seg_len = (size_t)(slash - p);
        char seg[256];
        if (seg_len == 0u || seg_len >= sizeof(seg)) {
            close(cur_fd);
            return -EINVAL;
        }
        memcpy(seg, p, seg_len);
        seg[seg_len] = '\0';

        int next_fd = openat(cur_fd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            int err = -errno;
            if (err == -ENOTDIR) {
                struct stat st;
                memset(&st, 0, sizeof(st));
                if (fstatat(cur_fd, seg, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode)) {
                    err = -ELOOP;
                }
            }
            close(cur_fd);
            return err;
        }
        close(cur_fd);
        cur_fd = next_fd;
        p = slash + 1;
    }
}

static int lca_uid_allowed(const struct dijun_lca_cfg *cfg, uid_t uid)
{
    if (cfg->allow_self_cred && uid == geteuid()) {
        return 1;
    }
    size_t cnt = cfg->allowed_uid_count;
    if (cnt > DIJUN_LCA_MAX_ALLOWLIST) {
        cnt = DIJUN_LCA_MAX_ALLOWLIST;
    }
    for (size_t i = 0; i < cnt; ++i) {
        if (cfg->allowed_uids[i] == uid) {
            return 1;
        }
    }
    return 0;
}

static int lca_gid_allowed(const struct dijun_lca_cfg *cfg, gid_t gid)
{
    if (cfg->allow_self_cred && gid == getegid()) {
        return 1;
    }
    size_t cnt = cfg->allowed_gid_count;
    if (cnt > DIJUN_LCA_MAX_ALLOWLIST) {
        cnt = DIJUN_LCA_MAX_ALLOWLIST;
    }
    for (size_t i = 0; i < cnt; ++i) {
        if (cfg->allowed_gids[i] == gid) {
            return 1;
        }
    }
    return 0;
}

/* ============================================================================
 * SOCK_SEQPACKET Wire I/O (24-byte dijun_sc_hdr24, zero FD leaks)
 * ============================================================================ */

static int lca_sc_send(
    int sock_fd,
    uint16_t opcode,
    uint16_t flags,
    uint32_t seq_id,
    const void *payload,
    uint32_t payload_len)
{
    if (sock_fd < 0 || payload_len > 4096u || (payload_len > 0u && !payload)) {
        return -EINVAL;
    }
    struct dijun_lca_sc_hdr24 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_LCA_SC_MAGIC;
    hdr.version = DIJUN_LCA_SC_VERSION;
    hdr.subsys = DIJUN_LCA_SUBSYS_CAM;
    hdr.fd_count = 0u;
    hdr.opcode = opcode;
    hdr.flags = flags;
    hdr.seq_id = seq_id;
    hdr.status = 0;
    hdr.payload_len = payload_len;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len = sizeof(hdr);
    iov[1].iov_base = (void *)payload;
    iov[1].iov_len = payload_len;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = (payload_len > 0u) ? 2u : 1u;

    ssize_t sent;
    do {
        sent = sendmsg(sock_fd, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);

    if (sent < 0) {
        return -errno;
    }
    if ((size_t)sent != sizeof(hdr) + (size_t)payload_len) {
        return -EIO;
    }
    return 0;
}

static int lca_sc_recv_one(
    int sock_fd,
    struct dijun_lca_sc_hdr24 *hdr_out,
    void *payload_buf,
    size_t payload_cap,
    int nonblock)
{
    if (sock_fd < 0 || !hdr_out) {
        return -EINVAL;
    }
    uint8_t frame[40u + 4096u];
    struct iovec iov;
    iov.iov_base = frame;
    iov.iov_len = sizeof(frame);

    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * 8u)];
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1u;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    int rflags = MSG_CMSG_CLOEXEC | MSG_TRUNC | (nonblock ? MSG_DONTWAIT : 0);
    ssize_t n;
    do {
        n = recvmsg(sock_fd, &msg, rflags);
    } while (n < 0 && errno == EINTR);

    /* Close any unexpected SCM_RIGHTS fds immediately to guarantee fd_delta == 0 */
    if (n > 0) {
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#endif
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                size_t data_len = (size_t)(cm->cmsg_len - CMSG_LEN(0));
                size_t cnt = data_len / sizeof(int);
                const int *fds = (const int *)CMSG_DATA(cm);
                for (size_t i = 0; i < cnt; ++i) {
                    if (fds[i] >= 0) {
                        close(fds[i]);
                    }
                }
            }
        }
    }

    if (n < 0) {
        return -errno;
    }
    if (n == 0) {
        return -ECONNRESET;
    }
    if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 || (size_t)n < sizeof(struct dijun_lca_sc_hdr24)) {
        return -EMSGSIZE;
    }

    struct dijun_lca_sc_hdr24 h24;
    memcpy(&h24, frame, sizeof(h24));
    if (h24.magic != DIJUN_LCA_SC_MAGIC ||
        h24.version != DIJUN_LCA_SC_VERSION ||
        h24.subsys != DIJUN_LCA_SUBSYS_CAM ||
        h24.payload_len > 4096u) {
        return -EBADMSG;
    }

    size_t hdr_sz = 0u;
    if ((size_t)n == sizeof(struct dijun_lca_sc_hdr24) + (size_t)h24.payload_len &&
        (h24.flags & DIJUN_LCA_FLAG_EXT40) == 0u) {
        hdr_sz = sizeof(struct dijun_lca_sc_hdr24);
    } else if ((size_t)n == 40u + (size_t)h24.payload_len) {
        hdr_sz = 40u;
    } else {
        return -EBADMSG;
    }

    if (h24.payload_len > 0u) {
        if (!payload_buf || h24.payload_len > payload_cap) {
            return -ENOBUFS;
        }
        memcpy(payload_buf, frame + hdr_sz, h24.payload_len);
    }
    *hdr_out = h24;
    return 0;
}

static int lca_wait_reply_until(
    int sock_fd,
    uint16_t expected_opcode,
    uint32_t expected_seq,
    uint64_t deadline_us,
    struct dijun_lca_sc_hdr24 *hdr_out,
    void *payload_out,
    size_t payload_cap)
{
    uint8_t scratch[4096];
    for (;;) {
        uint64_t now_us = lca_mono_us();
        if (now_us >= deadline_us) {
            return -ETIMEDOUT;
        }
        uint64_t rem_us = deadline_us - now_us;
        int wait_ms = (int)((rem_us + 999ULL) / 1000ULL);
        if (wait_ms < 1) {
            wait_ms = 1;
        }
        struct pollfd pfd;
        memset(&pfd, 0, sizeof(pfd));
        pfd.fd = sock_fd;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1u, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (pr == 0) {
            return -ETIMEDOUT;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) {
            return -ECONNRESET;
        }
        struct dijun_lca_sc_hdr24 h;
        memset(&h, 0, sizeof(h));
        int rc = lca_sc_recv_one(sock_fd, &h, scratch, sizeof(scratch), 1);
        if (rc == -EAGAIN || rc == -EWOULDBLOCK) {
            continue;
        }
        if (rc != 0) {
            return rc;
        }
        /* Ignore unrelated async server events while awaiting matching RPC reply */
        if ((h.flags & DIJUN_LCA_FLAG_EVT) != 0u && h.seq_id == 0u) {
            continue;
        }
        if (h.opcode == expected_opcode && h.seq_id == expected_seq) {
            if (h.payload_len > 0u) {
                if (!payload_out || h.payload_len > payload_cap) {
                    return -ENOBUFS;
                }
                memcpy(payload_out, scratch, h.payload_len);
            }
            *hdr_out = h;
            return 0;
        }
    }
}

/* ============================================================================
 * Verified Socket Connect & Exclusive flock Implementation
 * ============================================================================ */

int dijun_lca_connect_verified(
    const struct dijun_lca_cfg *cfg,
    int *sock_fd_out,
    uid_t *peer_uid_out,
    gid_t *peer_gid_out,
    pid_t *peer_pid_out)
{
    if (!cfg || !sock_fd_out) {
        return -EINVAL;
    }
    *sock_fd_out = -1;
    if (peer_uid_out) *peer_uid_out = (uid_t)-1;
    if (peer_gid_out) *peer_gid_out = (gid_t)-1;
    if (peer_pid_out) *peer_pid_out = -1;

    const char *sock_path = (cfg->socket_path && cfg->socket_path[0])
                                ? cfg->socket_path
                                : DIJUN_LCA_DEFAULT_SOCKET_PATH;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    int vrc = dijun_lca_validate_abs_path(sock_path, sizeof(addr.sun_path));
    if (vrc != 0) {
        return vrc;
    }

    int parent_fd = -1;
    char leaf[256];
    int prc = lca_open_parent_dir_nofollow(sock_path, &parent_fd, leaf, sizeof(leaf));
    if (prc != 0) {
        return prc;
    }

    struct stat st_before;
    memset(&st_before, 0, sizeof(st_before));
    if (fstatat(parent_fd, leaf, &st_before, AT_SYMLINK_NOFOLLOW) != 0) {
        int err = -errno;
        close(parent_fd);
        return err;
    }
    if (S_ISLNK(st_before.st_mode)) {
        close(parent_fd);
        return -ELOOP;
    }
    if (!S_ISSOCK(st_before.st_mode)) {
        close(parent_fd);
        return -ENOTSOCK;
    }
    if (cfg->require_0660_mode && ((st_before.st_mode & 07777u) != DIJUN_LCA_REQUIRED_SOCK_MODE)) {
        close(parent_fd);
        return -EPERM;
    }
    if (!lca_uid_allowed(cfg, st_before.st_uid) || !lca_gid_allowed(cfg, st_before.st_gid)) {
        close(parent_fd);
        return -EACCES;
    }

    int sfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (sfd < 0) {
        int err = -errno;
        close(parent_fd);
        return err;
    }

    addr.sun_family = AF_UNIX;
    lca_copy_str(addr.sun_path, sizeof(addr.sun_path), sock_path);

    int crc = connect(sfd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    if (crc != 0) {
        if (errno == EINPROGRESS || errno == EAGAIN) {
            uint32_t tmo = cfg->timeout_ms ? cfg->timeout_ms : DIJUN_LCA_DEFAULT_TIMEOUT_MS;
            uint64_t deadline_us = lca_mono_us() + (uint64_t)tmo * 1000ULL;
            int pr = 0;
            for (;;) {
                uint64_t now_us = lca_mono_us();
                if (now_us >= deadline_us) {
                    pr = 0;
                    break;
                }
                int wait_ms = (int)(((deadline_us - now_us) + 999ULL) / 1000ULL);
                if (wait_ms < 1) {
                    wait_ms = 1;
                }
                struct pollfd pfd;
                memset(&pfd, 0, sizeof(pfd));
                pfd.fd = sfd;
                pfd.events = POLLOUT;
                pr = poll(&pfd, 1u, wait_ms);
                if (pr < 0 && errno == EINTR) {
                    continue;
                }
                break;
            }
            if (pr <= 0) {
                int err = (pr == 0) ? -ETIMEDOUT : -errno;
                close(sfd);
                close(parent_fd);
                return err;
            }
            int so_err = 0;
            socklen_t slen = (socklen_t)sizeof(so_err);
            if (getsockopt(sfd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                int err = so_err ? -so_err : -ECONNREFUSED;
                close(sfd);
                close(parent_fd);
                return err;
            }
        } else {
            int err = -errno;
            close(sfd);
            close(parent_fd);
            return err;
        }
    }

    /* Post-connect inode & mode re-verification to eliminate TOCTOU swap */
    struct stat st_after;
    memset(&st_after, 0, sizeof(st_after));
    if (fstatat(parent_fd, leaf, &st_after, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISSOCK(st_after.st_mode) ||
        st_after.st_dev != st_before.st_dev ||
        st_after.st_ino != st_before.st_ino ||
        (st_after.st_mode & 07777u) != (st_before.st_mode & 07777u)) {
        close(sfd);
        close(parent_fd);
        return -EPERM;
    }
    close(parent_fd);

    /* Mandatory SO_PEERCRED UID + GID verification */
    struct ucred cred;
    socklen_t clen = (socklen_t)sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(sfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
        int err = -errno;
        close(sfd);
        return err;
    }
    if (cred.pid <= 0 || !lca_uid_allowed(cfg, cred.uid) || !lca_gid_allowed(cfg, cred.gid)) {
        close(sfd);
        return -EACCES;
    }

    if (peer_uid_out) *peer_uid_out = cred.uid;
    if (peer_gid_out) *peer_gid_out = cred.gid;
    if (peer_pid_out) *peer_pid_out = cred.pid;
    *sock_fd_out = sfd;
    return 0;
}

int dijun_lca_acquire_flock(const char *lock_path, int *lock_fd_out)
{
    if (!lock_path || !lock_fd_out) {
        return -EINVAL;
    }
    *lock_fd_out = -1;

    int parent_fd = -1;
    char leaf[256];
    int prc = lca_open_parent_dir_nofollow(lock_path, &parent_fd, leaf, sizeof(leaf));
    if (prc != 0) {
        return prc;
    }

    int lfd = openat(parent_fd, leaf, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0660);
    int saved_err = errno;
    close(parent_fd);
    if (lfd < 0) {
        return -saved_err;
    }

    struct stat lst;
    memset(&lst, 0, sizeof(lst));
    if (fstat(lfd, &lst) != 0 || !S_ISREG(lst.st_mode)) {
        close(lfd);
        return -EINVAL;
    }
    if ((lst.st_mode & 0007u) != 0u) {
        close(lfd);
        return -EPERM;
    }

    int frc;
    do {
        frc = flock(lfd, LOCK_EX | LOCK_NB);
    } while (frc != 0 && errno == EINTR);
    if (frc != 0) {
        int err = (errno == EWOULDBLOCK || errno == EAGAIN) ? -EBUSY : -errno;
        close(lfd);
        return err;
    }

    /* Record lock holder PID (best-effort, non-fatal) */
    char pid_buf[64];
    int pn = snprintf(pid_buf, sizeof(pid_buf), "pid=%d\n", (int)getpid());
    if (pn > 0 && (size_t)pn < sizeof(pid_buf)) {
        if (ftruncate(lfd, 0) == 0) {
            ssize_t wr = pwrite(lfd, pid_buf, (size_t)pn, 0);
            (void)wr;
        }
    }

    *lock_fd_out = lfd;
    return 0;
}

static int lca_probe_lock_busy(const char *lock_path)
{
    if (!lock_path || !lock_path[0]) {
        return 0;
    }
    int parent_fd = -1;
    char leaf[256];
    if (lca_open_parent_dir_nofollow(lock_path, &parent_fd, leaf, sizeof(leaf)) != 0) {
        return 0;
    }
    int lfd = openat(parent_fd, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    close(parent_fd);
    if (lfd < 0) {
        return 0;
    }
    struct stat lst;
    memset(&lst, 0, sizeof(lst));
    if (fstat(lfd, &lst) != 0 || !S_ISREG(lst.st_mode)) {
        close(lfd);
        return 0;
    }
    int busy = 0;
    if (flock(lfd, LOCK_EX | LOCK_NB) != 0) {
        if (errno == EWOULDBLOCK || errno == EAGAIN) {
            busy = 1;
        }
    } else {
        (void)flock(lfd, LOCK_UN);
    }
    close(lfd);
    return busy;
}

static void lca_write_state_file(const char *state_path, uint64_t sid, uint32_t route, uint64_t handover_us)
{
    if (!state_path || !state_path[0]) {
        return;
    }
    int parent_fd = -1;
    char leaf[256];
    if (lca_open_parent_dir_nofollow(state_path, &parent_fd, leaf, sizeof(leaf)) != 0) {
        return;
    }
    int fd = openat(parent_fd, leaf, O_CREAT | O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0660);
    close(parent_fd);
    if (fd < 0) {
        return;
    }
    struct stat sst;
    memset(&sst, 0, sizeof(sst));
    if (fstat(fd, &sst) != 0 || !S_ISREG(sst.st_mode) || (sst.st_mode & 0007u) != 0u) {
        close(fd);
        return;
    }
    if (ftruncate(fd, 0) != 0) {
        close(fd);
        return;
    }
    char buf[192];
    int n = snprintf(
        buf, sizeof(buf),
        "session_id=%llu\nroute=%u\nhandover_us=%llu\npid=%d\n",
        (unsigned long long)sid,
        route,
        (unsigned long long)handover_us,
        (int)getpid());
    if (n > 0 && (size_t)n < sizeof(buf)) {
        ssize_t wr = pwrite(fd, buf, (size_t)n, 0);
        (void)wr;
    }
    close(fd);
}

static uint64_t lca_read_state_sid(const char *state_path)
{
    if (!state_path || !state_path[0]) {
        return 0ULL;
    }
    int parent_fd = -1;
    char leaf[256];
    if (lca_open_parent_dir_nofollow(state_path, &parent_fd, leaf, sizeof(leaf)) != 0) {
        return 0ULL;
    }
    int fd = openat(parent_fd, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    close(parent_fd);
    if (fd < 0) {
        return 0ULL;
    }
    struct stat sst;
    memset(&sst, 0, sizeof(sst));
    if (fstat(fd, &sst) != 0 || !S_ISREG(sst.st_mode) || (sst.st_mode & 0007u) != 0u) {
        close(fd);
        return 0ULL;
    }
    char buf[192];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) {
        return 0ULL;
    }
    buf[n] = '\0';
    const char *p = strstr(buf, "session_id=");
    if (!p) {
        return 0ULL;
    }
    return strtoull(p + 11, NULL, 10);
}

/* ============================================================================
 * Protocol Operations: PAUSE_EXCLUSIVE (<120ms), RESUME_NATIVE, STATUS
 * ============================================================================ */

int dijun_lca_acquire_on_fd(
    int sock_fd,
    const struct dijun_lca_cfg *cfg,
    struct dijun_lca_acquire_result *res_out)
{
    if (sock_fd < 0 || !cfg) {
        return -EINVAL;
    }
    if (res_out) {
        memset(res_out, 0, sizeof(*res_out));
    }

    uint32_t timeout_ms = cfg->timeout_ms ? cfg->timeout_ms : DIJUN_LCA_DEFAULT_TIMEOUT_MS;
    uint64_t t0_us = lca_mono_us();
    uint64_t deadline_us = t0_us + (uint64_t)timeout_ms * 1000ULL;

    struct dijun_lca_acquire_req req;
    memset(&req, 0, sizeof(req));
    req.route = DIJUN_LCA_ROUTE_ANCO_B;
    req.priority = cfg->priority ? cfg->priority : DIJUN_LCA_PRIO_ANCO_HALD8_COLOR_B;
    req.client_pid = (int32_t)getpid();
    req.sensor_id = (cfg->sensor_id <= 4u) ? cfg->sensor_id : 0u;
    (void)snprintf(req.camera_id, sizeof(req.camera_id), "device/%u", req.sensor_id);

    int rc = lca_sc_send(
        sock_fd,
        DIJUN_LCA_OP_ACQUIRE_SESSION,
        DIJUN_LCA_FLAG_REQ,
        1u,
        &req,
        (uint32_t)sizeof(req));
    if (rc != 0) {
        return rc;
    }

    struct dijun_lca_sc_hdr24 rhdr;
    struct dijun_lca_acquire_resp aresp;
    memset(&rhdr, 0, sizeof(rhdr));
    memset(&aresp, 0, sizeof(aresp));
    rc = lca_wait_reply_until(
        sock_fd,
        DIJUN_LCA_OP_ACQUIRE_SESSION,
        1u,
        deadline_us,
        &rhdr,
        &aresp,
        sizeof(aresp));
    if (rc != 0) {
        return rc;
    }
    if (rhdr.status != 0) {
        return (rhdr.status < 0) ? rhdr.status : -EIO;
    }
    if (rhdr.payload_len < sizeof(aresp) ||
        aresp.session_id == 0ULL ||
        aresp.granted_route != DIJUN_LCA_ROUTE_ANCO_B) {
        return -EPROTO;
    }

    /* Mandatory verification within the SAME <120ms budget: confirm native ISP handle released */
    rc = lca_sc_send(sock_fd, DIJUN_LCA_OP_GET_ARBITER_DIAG, DIJUN_LCA_FLAG_REQ, 2u, NULL, 0u);
    if (rc != 0) {
        (void)dijun_lca_release_on_fd(sock_fd, aresp.session_id, 0u, timeout_ms, NULL);
        return rc;
    }

    struct dijun_lca_sc_hdr24 dhdr;
    struct dijun_lca_arbiter_diag_resp diag;
    memset(&dhdr, 0, sizeof(dhdr));
    memset(&diag, 0, sizeof(diag));
    rc = lca_wait_reply_until(
        sock_fd,
        DIJUN_LCA_OP_GET_ARBITER_DIAG,
        2u,
        deadline_us,
        &dhdr,
        &diag,
        sizeof(diag));
    if (rc != 0) {
        (void)dijun_lca_release_on_fd(sock_fd, aresp.session_id, 0u, timeout_ms, NULL);
        return rc;
    }

    uint64_t elapsed_us = lca_mono_us() - t0_us;
    if (dhdr.status != 0 ||
        dhdr.payload_len < sizeof(diag) ||
        diag.active_route != DIJUN_LCA_ROUTE_ANCO_B ||
        diag.active_session_id != aresp.session_id ||
        diag.isp_yielded_to_route_b == 0u ||
        diag.isp_worker_pid != 0) {
        (void)dijun_lca_release_on_fd(sock_fd, aresp.session_id, 0u, timeout_ms, NULL);
        return -EBUSY;
    }
    if (elapsed_us > (uint64_t)timeout_ms * 1000ULL) {
        (void)dijun_lca_release_on_fd(sock_fd, aresp.session_id, 0u, timeout_ms, NULL);
        return -ETIMEDOUT;
    }

    if (res_out) {
        res_out->session_id = aresp.session_id;
        res_out->granted_route = aresp.granted_route;
        res_out->isp_yielded_to_route_b = diag.isp_yielded_to_route_b;
        res_out->isp_worker_pid = diag.isp_worker_pid;
        res_out->handover_us = elapsed_us ? elapsed_us : 1ULL;
    }
    return 0;
}

int dijun_lca_release_on_fd_ex(
    int sock_fd,
    uint64_t session_id,
    uint32_t reason,
    uint32_t release_timeout_ms,
    uint32_t diag_timeout_ms,
    struct dijun_lca_arbiter_diag_resp *diag_out)
{
    if (sock_fd < 0) {
        return -EINVAL;
    }
    uint32_t rel_tmo = release_timeout_ms ? release_timeout_ms : DIJUN_LCA_DEFAULT_TIMEOUT_MS;
    uint32_t d_tmo = diag_timeout_ms ? diag_timeout_ms : DIJUN_LCA_DEFAULT_RECLAIM_TIMEOUT_MS;
    uint64_t deadline_us = lca_mono_us() + (uint64_t)rel_tmo * 1000ULL;

    struct dijun_lca_release_req rreq;
    memset(&rreq, 0, sizeof(rreq));
    rreq.session_id = session_id;
    rreq.reason = reason;

    int rc = lca_sc_send(
        sock_fd,
        DIJUN_LCA_OP_RELEASE_SESSION,
        DIJUN_LCA_FLAG_REQ,
        10u,
        &rreq,
        (uint32_t)sizeof(rreq));
    if (rc != 0) {
        return rc;
    }

    struct dijun_lca_sc_hdr24 rhdr;
    memset(&rhdr, 0, sizeof(rhdr));
    rc = lca_wait_reply_until(
        sock_fd,
        DIJUN_LCA_OP_RELEASE_SESSION,
        10u,
        deadline_us,
        &rhdr,
        NULL,
        0u);
    if (rc != 0) {
        return rc;
    }
    if (rhdr.status != 0) {
        return (rhdr.status < 0) ? rhdr.status : -EIO;
    }

    /* Confirm Route B released on server (accommodates xring_cam_host WaitIspWorkerReadyBounded(1500u)) */
    uint64_t diag_deadline = lca_mono_us() + (uint64_t)d_tmo * 1000ULL;
    rc = lca_sc_send(sock_fd, DIJUN_LCA_OP_GET_ARBITER_DIAG, DIJUN_LCA_FLAG_REQ, 11u, NULL, 0u);
    if (rc != 0) {
        return rc;
    }
    struct dijun_lca_sc_hdr24 dhdr;
    struct dijun_lca_arbiter_diag_resp diag;
    memset(&dhdr, 0, sizeof(dhdr));
    memset(&diag, 0, sizeof(diag));
    rc = lca_wait_reply_until(
        sock_fd,
        DIJUN_LCA_OP_GET_ARBITER_DIAG,
        11u,
        diag_deadline,
        &dhdr,
        &diag,
        sizeof(diag));
    if (rc != 0) {
        return rc;
    }
    if (diag_out) {
        *diag_out = diag;
    }
    if (dhdr.status != 0 || dhdr.payload_len < sizeof(diag)) {
        return -EPROTO;
    }
    if (diag.active_route == DIJUN_LCA_ROUTE_ANCO_B) {
        return -EBUSY;
    }
    return 0;
}

int dijun_lca_release_on_fd(
    int sock_fd,
    uint64_t session_id,
    uint32_t reason,
    uint32_t timeout_ms,
    struct dijun_lca_arbiter_diag_resp *diag_out)
{
    uint32_t rel_tmo = timeout_ms ? timeout_ms : DIJUN_LCA_DEFAULT_TIMEOUT_MS;
    uint32_t diag_tmo = (rel_tmo < DIJUN_LCA_DEFAULT_RECLAIM_TIMEOUT_MS)
                            ? DIJUN_LCA_DEFAULT_RECLAIM_TIMEOUT_MS
                            : rel_tmo;
    return dijun_lca_release_on_fd_ex(sock_fd, session_id, reason, rel_tmo, diag_tmo, diag_out);
}

int dijun_lca_acquire(
    const struct dijun_lca_cfg *cfg,
    struct dijun_lca_acquire_result *res_out)
{
    if (!cfg) {
        return -EINVAL;
    }
    int lock_fd = -1;
    if (cfg->lock_path && cfg->lock_path[0]) {
        int lrc = dijun_lca_acquire_flock(cfg->lock_path, &lock_fd);
        if (lrc != 0) {
            return lrc;
        }
    }

    int sfd = -1;
    uid_t puid = (uid_t)-1;
    gid_t pgid = (gid_t)-1;
    pid_t ppid = -1;
    int rc = dijun_lca_connect_verified(cfg, &sfd, &puid, &pgid, &ppid);
    if (rc == 0) {
        struct dijun_lca_acquire_result local_res;
        memset(&local_res, 0, sizeof(local_res));
        rc = dijun_lca_acquire_on_fd(sfd, cfg, &local_res);
        if (rc == 0) {
            local_res.peer_uid = puid;
            local_res.peer_gid = pgid;
            local_res.peer_pid = ppid;
            if (cfg->state_path && cfg->state_path[0]) {
                lca_write_state_file(cfg->state_path, local_res.session_id, local_res.granted_route, local_res.handover_us);
            }
            if (res_out) {
                *res_out = local_res;
            }
        }
        close(sfd);
    }
    if (lock_fd >= 0) {
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
    }
    return rc;
}

int dijun_lca_release(
    const struct dijun_lca_cfg *cfg,
    uint64_t session_id,
    uint32_t reason)
{
    if (!cfg) {
        return -EINVAL;
    }
    uint64_t sid = session_id;
    if (sid == 0ULL && cfg->state_path && cfg->state_path[0]) {
        sid = lca_read_state_sid(cfg->state_path);
    }
    int sfd = -1;
    int rc = dijun_lca_connect_verified(cfg, &sfd, NULL, NULL, NULL);
    if (rc != 0) {
        return rc;
    }
    uint32_t diag_tmo = cfg->reclaim_verify_timeout_ms
                            ? cfg->reclaim_verify_timeout_ms
                            : DIJUN_LCA_DEFAULT_RECLAIM_TIMEOUT_MS;
    rc = dijun_lca_release_on_fd_ex(sfd, sid, reason, cfg->timeout_ms, diag_tmo, NULL);
    close(sfd);
    if (rc == 0 && cfg->state_path && cfg->state_path[0]) {
        lca_write_state_file(cfg->state_path, 0ULL, DIJUN_LCA_ROUTE_NONE, 0ULL);
    }
    return rc;
}

int dijun_lca_status(
    const struct dijun_lca_cfg *cfg,
    struct dijun_lca_status_result *res_out)
{
    if (!cfg || !res_out) {
        return -EINVAL;
    }
    memset(res_out, 0, sizeof(*res_out));
    res_out->lock_busy = lca_probe_lock_busy(cfg->lock_path);

    int sfd = -1;
    uid_t puid = (uid_t)-1;
    gid_t pgid = (gid_t)-1;
    pid_t ppid = -1;
    int rc = dijun_lca_connect_verified(cfg, &sfd, &puid, &pgid, &ppid);
    if (rc != 0) {
        return rc;
    }

    uint32_t tmo = cfg->timeout_ms ? cfg->timeout_ms : DIJUN_LCA_DEFAULT_TIMEOUT_MS;
    uint64_t deadline_us = lca_mono_us() + (uint64_t)tmo * 1000ULL;
    rc = lca_sc_send(sfd, DIJUN_LCA_OP_GET_ARBITER_DIAG, DIJUN_LCA_FLAG_REQ, 20u, NULL, 0u);
    if (rc == 0) {
        struct dijun_lca_sc_hdr24 dhdr;
        struct dijun_lca_arbiter_diag_resp diag;
        memset(&dhdr, 0, sizeof(dhdr));
        memset(&diag, 0, sizeof(diag));
        rc = lca_wait_reply_until(
            sfd,
            DIJUN_LCA_OP_GET_ARBITER_DIAG,
            20u,
            deadline_us,
            &dhdr,
            &diag,
            sizeof(diag));
        if (rc == 0) {
            if (dhdr.status != 0 || dhdr.payload_len < sizeof(diag)) {
                rc = -EPROTO;
            } else {
                res_out->active_route = diag.active_route;
                res_out->active_priority = diag.active_priority;
                res_out->active_session_id = diag.active_session_id;
                res_out->isp_yielded_to_route_b = diag.isp_yielded_to_route_b;
                res_out->isp_worker_pid = diag.isp_worker_pid;
                res_out->last_handover_us = diag.last_handover_us;
                res_out->route_b_handover_count = diag.route_b_handover_count;
                res_out->route_a_reclaim_count = diag.route_a_reclaim_count;
                res_out->peer_uid = puid;
                res_out->peer_gid = pgid;
                res_out->peer_pid = ppid;
            }
        }
    }
    close(sfd);
    return rc;
}

/* ============================================================================
 * Zero-Daemon Supervised Lifecycle (--run-supervised)
 * ============================================================================ */

static int lca_validate_exec_leaf(const char *path)
{
    int vrc = dijun_lca_validate_abs_path(path, PATH_MAX);
    if (vrc != 0) {
        return vrc;
    }
    struct stat st;
    memset(&st, 0, sizeof(st));
    if (lstat(path, &st) != 0) {
        return -errno;
    }
    if (S_ISLNK(st.st_mode)) {
        return -ELOOP;
    }
    if (!S_ISREG(st.st_mode)) {
        return -EACCES;
    }
    if (access(path, X_OK) != 0) {
        return -errno;
    }
    return 0;
}

static int lca_run_helper_argv(const char *const *argv, uint32_t timeout_ms)
{
    if (!argv || !argv[0]) {
        return 0;
    }
    int vrc = lca_validate_exec_leaf(argv[0]);
    if (vrc != 0) {
        return vrc;
    }
    pid_t pid = fork();
    if (pid < 0) {
        return -errno;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        signal(SIGINT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        signal(SIGHUP, SIG_DFL);
        signal(SIGCHLD, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    (void)setpgid(pid, pid);

    uint64_t deadline_ms = lca_mono_ms() + (timeout_ms ? (uint64_t)timeout_ms : 5000ULL);
    int wstatus = 0;
    for (;;) {
        pid_t r = waitpid(pid, &wstatus, WNOHANG);
        if (r == pid) {
            if (WIFEXITED(wstatus)) {
                return (WEXITSTATUS(wstatus) == 0) ? 0 : -EIO;
            }
            return -EIO;
        }
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (lca_mono_ms() >= deadline_ms) {
            (void)kill(-pid, SIGKILL);
            (void)waitpid(pid, &wstatus, 0);
            return -ETIMEDOUT;
        }
        struct timespec slp;
        slp.tv_sec = 0;
        slp.tv_nsec = 5000000L; /* 5 ms */
        (void)nanosleep(&slp, NULL);
    }
}

static void lca_terminate_child_pgrp(pid_t child_pid, uint32_t grace_ms, int *exit_code_out, int *term_sig_out)
{
    if (child_pid <= 0) {
        return;
    }
    int wstatus = 0;
    pid_t r = waitpid(child_pid, &wstatus, WNOHANG);
    if (r == child_pid) {
        if (WIFEXITED(wstatus)) *exit_code_out = WEXITSTATUS(wstatus);
        else if (WIFSIGNALED(wstatus)) *term_sig_out = WTERMSIG(wstatus);
        return;
    }

    (void)kill(-child_pid, SIGTERM);
    uint64_t deadline_ms = lca_mono_ms() + (grace_ms ? (uint64_t)grace_ms : 250ULL);
    for (;;) {
        r = waitpid(child_pid, &wstatus, WNOHANG);
        if (r == child_pid) {
            if (WIFEXITED(wstatus)) *exit_code_out = WEXITSTATUS(wstatus);
            else if (WIFSIGNALED(wstatus)) *term_sig_out = WTERMSIG(wstatus);
            return;
        }
        if (r < 0 && errno != EINTR) {
            return;
        }
        if (lca_mono_ms() >= deadline_ms) {
            break;
        }
        struct timespec slp;
        slp.tv_sec = 0;
        slp.tv_nsec = 5000000L;
        (void)nanosleep(&slp, NULL);
    }

    (void)kill(-child_pid, SIGKILL);
    for (;;) {
        r = waitpid(child_pid, &wstatus, 0);
        if (r == child_pid) {
            if (WIFEXITED(wstatus)) *exit_code_out = WEXITSTATUS(wstatus);
            else if (WIFSIGNALED(wstatus)) *term_sig_out = WTERMSIG(wstatus);
            break;
        }
        if (r < 0 && errno != EINTR) {
            break;
        }
    }
}

static int lca_perform_umount(const struct dijun_lca_cfg *cfg)
{
    if (cfg->umount_argv && cfg->umount_argv[0]) {
        return lca_run_helper_argv(cfg->umount_argv, 5000u);
    }
    if (cfg->mount_point && cfg->mount_point[0]) {
        int vrc = dijun_lca_validate_abs_path(cfg->mount_point, PATH_MAX);
        if (vrc != 0) {
            return vrc;
        }
        if (umount2(cfg->mount_point, MNT_DETACH) != 0) {
            if (errno == EINVAL || errno == ENOENT) {
                return 0; /* Already unmounted */
            }
            return -errno;
        }
        return 0;
    }
    return 0;
}

int dijun_lca_run_supervised(
    const struct dijun_lca_cfg *cfg,
    const char *const *child_argv,
    struct dijun_lca_supervised_result *res_out)
{
    struct dijun_lca_supervised_result res;
    memset(&res, 0, sizeof(res));
    res.child_exit_code = -1;

    if (!cfg || !child_argv || !child_argv[0]) {
        if (res_out) *res_out = res;
        return -EINVAL;
    }
    int cvrc = lca_validate_exec_leaf(child_argv[0]);
    if (cvrc != 0) {
        if (res_out) *res_out = res;
        return cvrc;
    }
    if (cfg->mount_argv && cfg->mount_argv[0]) {
        int mvrc = lca_validate_exec_leaf(cfg->mount_argv[0]);
        if (mvrc != 0) {
            if (res_out) *res_out = res;
            return mvrc;
        }
    }
    if (cfg->pre_umount_argv && cfg->pre_umount_argv[0]) {
        int pvrc = lca_validate_exec_leaf(cfg->pre_umount_argv[0]);
        if (pvrc != 0) {
            if (res_out) *res_out = res;
            return pvrc;
        }
    }
    if (cfg->umount_argv && cfg->umount_argv[0]) {
        int uvrc = lca_validate_exec_leaf(cfg->umount_argv[0]);
        if (uvrc != 0) {
            if (res_out) *res_out = res;
            return uvrc;
        }
    }

    /* 1. Exclusive non-blocking flock: reject dual concurrent Hald8Color sessions Fail-Closed */
    int lock_fd = -1;
    const char *lock_path = (cfg->lock_path && cfg->lock_path[0])
                                ? cfg->lock_path
                                : DIJUN_LCA_DEFAULT_LOCK_PATH;
    int rc = dijun_lca_acquire_flock(lock_path, &lock_fd);
    if (rc != 0) {
        res.acquire_rc = rc;
        if (res_out) *res_out = res;
        return rc;
    }

    /* 2. Verified cam.v1 connection (O_NOFOLLOW + 0660 + SO_PEERCRED) */
    int cam_fd = -1;
    rc = dijun_lca_connect_verified(cfg, &cam_fd, NULL, NULL, NULL);
    if (rc != 0) {
        res.acquire_rc = rc;
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
        if (res_out) *res_out = res;
        return rc;
    }

    /* 3. PAUSE_EXCLUSIVE within <120ms Fail-Closed budget */
    struct dijun_lca_acquire_result acq;
    memset(&acq, 0, sizeof(acq));
    rc = dijun_lca_acquire_on_fd(cam_fd, cfg, &acq);
    res.acquire_rc = rc;
    if (rc != 0) {
        close(cam_fd);
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
        if (res_out) *res_out = res;
        return rc;
    }
    res.session_id = acq.session_id;
    res.handover_us = acq.handover_us;
    if (cfg->state_path && cfg->state_path[0]) {
        lca_write_state_file(cfg->state_path, acq.session_id, acq.granted_route, acq.handover_us);
    }

    /* 4. Optional on-demand container mount (Fail-Closed: failure triggers full unwind) */
    int did_mount_attempt = 0;
    if (cfg->mount_argv && cfg->mount_argv[0]) {
        did_mount_attempt = 1;
        res.mount_rc = lca_run_helper_argv(cfg->mount_argv, 5000u);
        if (res.mount_rc != 0) {
            rc = res.mount_rc;
            goto cleanup_teardown;
        }
    }

    /* 5. Setup self-pipe & install signal handlers before fork (atomic guard prevents in-process clobber) */
    int expected_inactive = 0;
    if (!__atomic_compare_exchange_n(
            &g_supervised_active, &expected_inactive, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        rc = -EBUSY;
        goto cleanup_teardown;
    }

    int sig_pipe[2] = {-1, -1};
    if (pipe(sig_pipe) != 0) {
        rc = -errno;
        __atomic_store_n(&g_supervised_active, 0, __ATOMIC_RELEASE);
        goto cleanup_teardown;
    }
    for (int i = 0; i < 2; ++i) {
        int fl = fcntl(sig_pipe[i], F_GETFD);
        if (fl >= 0) (void)fcntl(sig_pipe[i], F_SETFD, fl | FD_CLOEXEC);
        int sf = fcntl(sig_pipe[i], F_GETFL);
        if (sf >= 0) (void)fcntl(sig_pipe[i], F_SETFL, sf | O_NONBLOCK);
    }

    struct sigaction old_int, old_term, old_hup, old_chld;
    memset(&old_int, 0, sizeof(old_int));
    memset(&old_term, 0, sizeof(old_term));
    memset(&old_hup, 0, sizeof(old_hup));
    memset(&old_chld, 0, sizeof(old_chld));

    __atomic_store_n(&g_sig_pipe_wr, sig_pipe[1], __ATOMIC_RELEASE);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = lca_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    (void)sigaction(SIGINT, &sa, &old_int);
    (void)sigaction(SIGTERM, &sa, &old_term);
    (void)sigaction(SIGHUP, &sa, &old_hup);
    (void)sigaction(SIGCHLD, &sa, &old_chld);

    /* 6. Fork & exec supervised Hald8Color camera session in isolated process group */
    pid_t child_pid = fork();
    if (child_pid < 0) {
        rc = -errno;
        goto cleanup_signals;
    }
    if (child_pid == 0) {
        (void)setpgid(0, 0);
        signal(SIGINT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        signal(SIGHUP, SIG_DFL);
        signal(SIGCHLD, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        execv(child_argv[0], (char *const *)child_argv);
        _exit(127);
    }
    (void)setpgid(child_pid, child_pid);
    res.child_spawned = 1;

    /* 7. Supervise child exit/crash, parent signals, and cam.v1 preemption */
    uint64_t start_ms = lca_mono_ms();
    int child_done = 0;
    while (!child_done) {
        int wstatus = 0;
        pid_t wr = waitpid(child_pid, &wstatus, WNOHANG);
        if (wr == child_pid) {
            child_done = 1;
            if (WIFEXITED(wstatus)) res.child_exit_code = WEXITSTATUS(wstatus);
            else if (WIFSIGNALED(wstatus)) res.child_term_sig = WTERMSIG(wstatus);
            break;
        }
        if (wr < 0 && errno != EINTR) {
            child_done = 1;
            break;
        }

        int wait_ms = 50;
        if (cfg->max_runtime_ms > 0u) {
            uint64_t elapsed = lca_mono_ms() - start_ms;
            if (elapsed >= (uint64_t)cfg->max_runtime_ms) {
                res.signal_received = SIGALRM;
                lca_terminate_child_pgrp(child_pid, cfg->child_kill_grace_ms, &res.child_exit_code, &res.child_term_sig);
                child_done = 1;
                break;
            }
            uint64_t rem = (uint64_t)cfg->max_runtime_ms - elapsed;
            if (rem < (uint64_t)wait_ms) {
                wait_ms = (int)rem;
            }
        }

        struct pollfd pfds[2];
        memset(pfds, 0, sizeof(pfds));
        pfds[0].fd = sig_pipe[0];
        pfds[0].events = POLLIN;
        pfds[1].fd = cam_fd;
        pfds[1].events = POLLIN;

        int pr = poll(pfds, 2u, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            unsigned char sbuf[32];
            for (;;) {
                ssize_t sr = read(sig_pipe[0], sbuf, sizeof(sbuf));
                if (sr <= 0) {
                    break;
                }
                for (ssize_t i = 0; i < sr; ++i) {
                    int s = (int)sbuf[i];
                    if (s == SIGINT || s == SIGTERM || s == SIGHUP) {
                        res.signal_received = s;
                    }
                }
            }
            if (res.signal_received != 0) {
                lca_terminate_child_pgrp(child_pid, cfg->child_kill_grace_ms, &res.child_exit_code, &res.child_term_sig);
                child_done = 1;
                break;
            }
        }

        if ((pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            struct dijun_lca_sc_hdr24 ehdr;
            uint8_t epay[128];
            memset(&ehdr, 0, sizeof(ehdr));
            int erc = lca_sc_recv_one(cam_fd, &ehdr, epay, sizeof(epay), 1);
            if (erc == 0 && ehdr.opcode == DIJUN_LCA_EVT_PREEMPTED) {
                res.preempted = 1;
                lca_terminate_child_pgrp(child_pid, cfg->child_kill_grace_ms, &res.child_exit_code, &res.child_term_sig);
                child_done = 1;
                break;
            } else if (erc == -ECONNRESET || (pfds[1].revents & (POLLHUP | POLLERR)) != 0) {
                /* Native camera server died/disconnected -> Fail-Closed tear down child */
                res.preempted = 1;
                lca_terminate_child_pgrp(child_pid, cfg->child_kill_grace_ms, &res.child_exit_code, &res.child_term_sig);
                child_done = 1;
                break;
            }
        }
    }

    /* Guarantee zero leaked processes in child process group */
    if (child_pid > 0) {
        (void)kill(-child_pid, SIGKILL);
    }

cleanup_signals:
    (void)sigaction(SIGINT, &old_int, NULL);
    (void)sigaction(SIGTERM, &old_term, NULL);
    (void)sigaction(SIGHUP, &old_hup, NULL);
    (void)sigaction(SIGCHLD, &old_chld, NULL);
    __atomic_store_n(&g_sig_pipe_wr, -1, __ATOMIC_RELEASE);
    if (sig_pipe[0] >= 0) close(sig_pipe[0]);
    if (sig_pipe[1] >= 0) close(sig_pipe[1]);
    __atomic_store_n(&g_supervised_active, 0, __ATOMIC_RELEASE);

cleanup_teardown:
    /* 8a. Optional pre-umount teardown hook (e.g. stop container camera provider before umount) */
    if ((res.child_spawned || did_mount_attempt) && cfg->pre_umount_argv && cfg->pre_umount_argv[0]) {
        res.pre_umount_ran = 1;
        res.pre_umount_rc = lca_run_helper_argv(cfg->pre_umount_argv, 5000u);
    }

    /* 8b. Guaranteed on-demand container umount (runs on normal exit, SIGKILL, signal, or mount fail) */
    if (did_mount_attempt || (cfg->umount_argv && cfg->umount_argv[0]) || (cfg->mount_point && cfg->mount_point[0])) {
        res.umount_ran = 1;
        res.umount_rc = lca_perform_umount(cfg);
    }

    /* 9. Guaranteed RESUME_NATIVE over cam.v1 (accommodates xring_cam_host WaitIspWorkerReadyBounded(1500u)) */
    res.resume_ran = 1;
    uint32_t rel_tmo = cfg->timeout_ms ? cfg->timeout_ms : DIJUN_LCA_DEFAULT_TIMEOUT_MS;
    if (rel_tmo < 250u) {
        rel_tmo = 250u;
    }
    uint32_t diag_tmo = cfg->reclaim_verify_timeout_ms
                            ? cfg->reclaim_verify_timeout_ms
                            : DIJUN_LCA_DEFAULT_RECLAIM_TIMEOUT_MS;
    res.resume_rc = dijun_lca_release_on_fd_ex(
        cam_fd,
        res.session_id,
        res.preempted ? 1u : 0u,
        rel_tmo,
        diag_tmo,
        NULL);

    if (cfg->state_path && cfg->state_path[0]) {
        lca_write_state_file(cfg->state_path, 0ULL, DIJUN_LCA_ROUTE_NONE, 0ULL);
    }

    close(cam_fd);
    (void)flock(lock_fd, LOCK_UN);
    close(lock_fd);

    if (res_out) {
        *res_out = res;
    }
    if (rc != 0) {
        return rc;
    }
    if (res.resume_rc != 0 && !res.preempted) {
        return res.resume_rc;
    }
    if (res.umount_rc != 0) {
        return res.umount_rc;
    }
    return 0;
}

/* ============================================================================
 * Zero-Daemon Standalone CLI Entrypoint
 * ============================================================================ */

#ifndef DIJUN_LCA_NO_MAIN

static int lca_parse_u32_strict(const char *s, uint32_t min_v, uint32_t max_v, uint32_t *out)
{
    if (!s || !s[0] || !out) {
        return -EINVAL;
    }
    for (const char *p = s; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return -EINVAL;
        }
    }
    errno = 0;
    char *endp = NULL;
    unsigned long long v = strtoull(s, &endp, 10);
    if (errno == ERANGE || !endp || *endp != '\0' || v < (unsigned long long)min_v || v > (unsigned long long)max_v) {
        return -EINVAL;
    }
    *out = (uint32_t)v;
    return 0;
}

static int lca_parse_u64_strict(const char *s, uint64_t *out)
{
    if (!s || !s[0] || !out) {
        return -EINVAL;
    }
    for (const char *p = s; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return -EINVAL;
        }
    }
    errno = 0;
    char *endp = NULL;
    unsigned long long v = strtoull(s, &endp, 10);
    if (errno == ERANGE || !endp || *endp != '\0') {
        return -EINVAL;
    }
    *out = (uint64_t)v;
    return 0;
}

static void lca_usage(void)
{
    printf(
        "Usage: dijun_hald8_color_cam_arbiter <mode> [options] [-- <child_cmd> [args...]]\n"
        "Modes (zero background daemon):\n"
        "  --acquire                Acquire PAUSE_EXCLUSIVE (<120ms) on cam.v1\n"
        "  --release                Send RESUME_NATIVE to cam.v1\n"
        "  --status                 Query flock & cam.v1 arbiter diagnostics\n"
        "  --run-supervised         flock + PAUSE_EXCLUSIVE + mount + supervise child + pre-umount + umount + RESUME_NATIVE\n"
        "Options:\n"
        "  --socket PATH            cam.v1 socket path (default: %s)\n"
        "  --lock-file PATH         flock path (default: %s)\n"
        "  --state-file PATH        optional session state file\n"
        "  --timeout-ms N           Fail-Closed handover budget in ms (default: %u)\n"
        "  --reclaim-timeout-ms N   Post-release diag verify budget in ms (default: %u)\n"
        "  --sensor-id N            sensor id 0..4 (default: 0)\n"
        "  --session-id N           explicit session id for --release\n"
        "  --mount-cmd PATH         on-demand mount executable (no shell)\n"
        "  --mount-arg ARG          append argument to --mount-cmd\n"
        "  --pre-umount-cmd PATH    optional teardown executable run before umount (no shell)\n"
        "  --pre-umount-arg ARG     append argument to --pre-umount-cmd\n"
        "  --umount-cmd PATH        on-demand umount executable (no shell)\n"
        "  --umount-arg ARG         append argument to --umount-cmd\n"
        "  --mount-point PATH       real kernel mountpoint for umount2(MNT_DETACH)\n"
        "  --max-runtime-ms N       optional supervised runtime limit in ms\n"
        "  --allow-self-cred        allow current EUID/EGID (unprivileged test mode)\n",
        DIJUN_LCA_DEFAULT_SOCKET_PATH,
        DIJUN_LCA_DEFAULT_LOCK_PATH,
        DIJUN_LCA_DEFAULT_TIMEOUT_MS,
        DIJUN_LCA_DEFAULT_RECLAIM_TIMEOUT_MS);
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);

    struct dijun_lca_cfg cfg;
    dijun_lca_cfg_init(&cfg);

    enum { MODE_NONE = 0, MODE_ACQ, MODE_REL, MODE_STATUS, MODE_SUPERVISED } mode = MODE_NONE;
    uint64_t rel_sid = 0ULL;
    const char *mount_argv[16];
    size_t mount_argc = 0u;
    const char *pre_umount_argv[16];
    size_t pre_umount_argc = 0u;
    const char *umount_argv[16];
    size_t umount_argc = 0u;
    const char *const *child_argv = NULL;

    memset(mount_argv, 0, sizeof(mount_argv));
    memset(pre_umount_argv, 0, sizeof(pre_umount_argv));
    memset(umount_argv, 0, sizeof(umount_argv));

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--") == 0) {
            if (i + 1 < argc) {
                child_argv = (const char *const *)&argv[i + 1];
            }
            break;
        } else if (strcmp(argv[i], "--acquire") == 0) {
            mode = MODE_ACQ;
        } else if (strcmp(argv[i], "--release") == 0) {
            mode = MODE_REL;
        } else if (strcmp(argv[i], "--status") == 0) {
            mode = MODE_STATUS;
        } else if (strcmp(argv[i], "--run-supervised") == 0) {
            mode = MODE_SUPERVISED;
        } else if (strcmp(argv[i], "--socket") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --socket requires a value\n"); return 2; }
            cfg.socket_path = argv[++i];
        } else if (strcmp(argv[i], "--lock-file") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --lock-file requires a value\n"); return 2; }
            cfg.lock_path = argv[++i];
        } else if (strcmp(argv[i], "--state-file") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --state-file requires a value\n"); return 2; }
            cfg.state_path = argv[++i];
        } else if (strcmp(argv[i], "--timeout-ms") == 0) {
            if (i + 1 >= argc || lca_parse_u32_strict(argv[++i], 1u, 30000u, &cfg.timeout_ms) != 0) {
                fprintf(stderr, "ERROR: invalid --timeout-ms\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--reclaim-timeout-ms") == 0) {
            if (i + 1 >= argc || lca_parse_u32_strict(argv[++i], 1u, 30000u, &cfg.reclaim_verify_timeout_ms) != 0) {
                fprintf(stderr, "ERROR: invalid --reclaim-timeout-ms\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--sensor-id") == 0) {
            if (i + 1 >= argc || lca_parse_u32_strict(argv[++i], 0u, 4u, &cfg.sensor_id) != 0) {
                fprintf(stderr, "ERROR: invalid --sensor-id\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--session-id") == 0) {
            if (i + 1 >= argc || lca_parse_u64_strict(argv[++i], &rel_sid) != 0) {
                fprintf(stderr, "ERROR: invalid --session-id\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--mount-cmd") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --mount-cmd requires a value\n"); return 2; }
            mount_argv[0] = argv[++i];
            if (mount_argc == 0u) mount_argc = 1u;
        } else if (strcmp(argv[i], "--mount-arg") == 0) {
            if (i + 1 >= argc || mount_argc == 0u || mount_argc + 1u >= 16u) {
                fprintf(stderr, "ERROR: --mount-arg requires --mount-cmd (max 14 args)\n");
                return 2;
            }
            mount_argv[mount_argc++] = argv[++i];
        } else if (strcmp(argv[i], "--pre-umount-cmd") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --pre-umount-cmd requires a value\n"); return 2; }
            pre_umount_argv[0] = argv[++i];
            if (pre_umount_argc == 0u) pre_umount_argc = 1u;
        } else if (strcmp(argv[i], "--pre-umount-arg") == 0) {
            if (i + 1 >= argc || pre_umount_argc == 0u || pre_umount_argc + 1u >= 16u) {
                fprintf(stderr, "ERROR: --pre-umount-arg requires --pre-umount-cmd (max 14 args)\n");
                return 2;
            }
            pre_umount_argv[pre_umount_argc++] = argv[++i];
        } else if (strcmp(argv[i], "--umount-cmd") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --umount-cmd requires a value\n"); return 2; }
            umount_argv[0] = argv[++i];
            if (umount_argc == 0u) umount_argc = 1u;
        } else if (strcmp(argv[i], "--umount-arg") == 0) {
            if (i + 1 >= argc || umount_argc == 0u || umount_argc + 1u >= 16u) {
                fprintf(stderr, "ERROR: --umount-arg requires --umount-cmd (max 14 args)\n");
                return 2;
            }
            umount_argv[umount_argc++] = argv[++i];
        } else if (strcmp(argv[i], "--mount-point") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "ERROR: --mount-point requires a value\n"); return 2; }
            cfg.mount_point = argv[++i];
        } else if (strcmp(argv[i], "--max-runtime-ms") == 0) {
            if (i + 1 >= argc || lca_parse_u32_strict(argv[++i], 0u, 3600000u, &cfg.max_runtime_ms) != 0) {
                fprintf(stderr, "ERROR: invalid --max-runtime-ms\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--allow-self-cred") == 0) {
            cfg.allow_self_cred = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            lca_usage();
            return 0;
        } else {
            fprintf(stderr, "ERROR: unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (mount_argc > 0u) {
        mount_argv[mount_argc] = NULL;
        cfg.mount_argv = mount_argv;
    }
    if (pre_umount_argc > 0u) {
        pre_umount_argv[pre_umount_argc] = NULL;
        cfg.pre_umount_argv = pre_umount_argv;
    }
    if (umount_argc > 0u) {
        umount_argv[umount_argc] = NULL;
        cfg.umount_argv = umount_argv;
    }

    if (mode == MODE_ACQ) {
        struct dijun_lca_acquire_result res;
        int rc = dijun_lca_acquire(&cfg, &res);
        if (rc != 0) {
            fprintf(stderr, "HALD8_COLOR_ARBITER_ACQUIRE_FAIL rc=%d\n", rc);
            return (rc == -EBUSY) ? 3 : 1;
        }
        printf(
            "HALD8_COLOR_ARBITER_ACQUIRE_OK session_id=%llu granted_route=%u isp_yielded=%u "
            "isp_worker_pid=%d handover_us=%llu peer_uid=%u peer_gid=%u peer_pid=%d\n",
            (unsigned long long)res.session_id,
            res.granted_route,
            res.isp_yielded_to_route_b,
            res.isp_worker_pid,
            (unsigned long long)res.handover_us,
            (unsigned)res.peer_uid,
            (unsigned)res.peer_gid,
            (int)res.peer_pid);
        return 0;
    }

    if (mode == MODE_REL) {
        int rc = dijun_lca_release(&cfg, rel_sid, 0u);
        if (rc != 0) {
            fprintf(stderr, "HALD8_COLOR_ARBITER_RELEASE_FAIL rc=%d\n", rc);
            return 1;
        }
        printf("HALD8_COLOR_ARBITER_RELEASE_OK session_id=%llu\n", (unsigned long long)rel_sid);
        return 0;
    }

    if (mode == MODE_STATUS) {
        struct dijun_lca_status_result st;
        int rc = dijun_lca_status(&cfg, &st);
        if (rc != 0) {
            fprintf(stderr, "HALD8_COLOR_ARBITER_STATUS_FAIL rc=%d\n", rc);
            return 1;
        }
        printf(
            "HALD8_COLOR_ARBITER_STATUS_OK lock_busy=%d active_route=%u active_priority=%u "
            "active_session_id=%llu isp_yielded=%u isp_worker_pid=%d last_handover_us=%llu "
            "route_b_handovers=%u route_a_reclaims=%u peer_uid=%u peer_gid=%u peer_pid=%d\n",
            st.lock_busy,
            st.active_route,
            st.active_priority,
            (unsigned long long)st.active_session_id,
            st.isp_yielded_to_route_b,
            st.isp_worker_pid,
            (unsigned long long)st.last_handover_us,
            st.route_b_handover_count,
            st.route_a_reclaim_count,
            (unsigned)st.peer_uid,
            (unsigned)st.peer_gid,
            (int)st.peer_pid);
        return 0;
    }

    if (mode == MODE_SUPERVISED) {
        if (!child_argv || !child_argv[0]) {
            fprintf(stderr, "ERROR: --run-supervised requires -- <child_cmd> [args...]\n");
            return 2;
        }
        struct dijun_lca_supervised_result sres;
        int rc = dijun_lca_run_supervised(&cfg, child_argv, &sres);
        printf(
            "HALD8_COLOR_ARBITER_SUPERVISED_DONE rc=%d acquire_rc=%d mount_rc=%d child_spawned=%d "
            "child_exit=%d child_sig=%d preempted=%d signal=%d pre_umount_ran=%d pre_umount_rc=%d "
            "umount_ran=%d umount_rc=%d resume_ran=%d resume_rc=%d handover_us=%llu session_id=%llu\n",
            rc,
            sres.acquire_rc,
            sres.mount_rc,
            sres.child_spawned,
            sres.child_exit_code,
            sres.child_term_sig,
            sres.preempted,
            sres.signal_received,
            sres.pre_umount_ran,
            sres.pre_umount_rc,
            sres.umount_ran,
            sres.umount_rc,
            sres.resume_ran,
            sres.resume_rc,
            (unsigned long long)sres.handover_us,
            (unsigned long long)sres.session_id);
        if (rc == -EBUSY) {
            return 3;
        }
        if (rc != 0) {
            return 1;
        }
        if (sres.child_term_sig > 0) {
            return 128 + sres.child_term_sig;
        }
        return (sres.child_exit_code >= 0) ? sres.child_exit_code : 0;
    }

    lca_usage();
    return 2;
}

#endif /* DIJUN_LCA_NO_MAIN */
