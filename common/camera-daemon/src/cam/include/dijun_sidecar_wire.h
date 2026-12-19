/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_SIDECAR_WIRE_H
#define DIJUN_SIDECAR_WIRE_H

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Unified dijun Bionic Sidecar SOCK_SEQPACKET + SCM_RIGHTS Wire Framing
 *
 * Endpoints:
 *   - RIL (W4):    /dev/unix/socket/dijun/ril.v1   (UID allowlist: 0, 1001, 3032)
 *   - Camera (W6): /dev/unix/socket/dijun/cam.v1   (UID allowlist: 0, 1013, 1047, 3028)
 *
 * Wire Compatibility:
 *   Supports BOTH the 24-byte compact SOCK_SEQPACKET header (dijun_sc_hdr24,
 *   default wire frame) AND the 40-byte extended header (dijun_sc_hdr40 with
 *   session_handle + fd_roles[8] per U1 R2 §5.2). Because SOCK_SEQPACKET
 *   preserves exact datagram length `n` and `payload_len` sits at byte offset
 *   +20 in both headers, `n == 24 + payload_len` vs `n == 40 + payload_len`
 *   disambiguates 100% deterministically.
 * ============================================================================ */

#define DIJUN_SC_MAGIC          0x444A5343u /* "DJSC" little-endian */
#define DIJUN_SC_VERSION        0x0001u
#define DIJUN_SC_MAX_FDS        8u
#define DIJUN_SC_MAX_INLINE     (64u * 1024u)

#define DIJUN_RIL_SOCKET_PATH   "/dev/unix/socket/dijun/ril.v1"
#define DIJUN_CAM_SOCKET_PATH   "/dev/unix/socket/dijun/cam.v1"
#define DIJUN_AUDIO_SOCKET_PATH "/dev/unix/socket/dijun/audio.v1"

enum dijun_sc_subsys {
    DIJUN_SC_SUBSYS_KM    = 1,
    DIJUN_SC_SUBSYS_GK    = 2,
    DIJUN_SC_SUBSYS_FP    = 3,
    DIJUN_SC_SUBSYS_AUDIO = 4,
    DIJUN_SC_SUBSYS_RIL   = 5,
    DIJUN_SC_SUBSYS_CAM   = 6,
};

enum dijun_sc_flags {
    DIJUN_SC_FLAG_REQ         = 1u << 0,
    DIJUN_SC_FLAG_RESP        = 1u << 1,
    DIJUN_SC_FLAG_EVT         = 1u << 2,
    DIJUN_SC_FLAG_CANCEL      = 1u << 3,
    DIJUN_SC_FLAG_PING        = 1u << 4,
    DIJUN_SC_FLAG_SHM_PAYLOAD = 1u << 5,
    DIJUN_SC_FLAG_EXT40       = 1u << 8, /* Indicates 40B extended header */
};

enum dijun_sc_fd_role {
    DIJUN_SC_FD_NONE         = 0,
    DIJUN_SC_FD_DMABUF       = 1,
    DIJUN_SC_FD_ACQ_FENCE    = 2,
    DIJUN_SC_FD_REL_FENCE    = 3,
    DIJUN_SC_FD_SEALED_MEMFD = 4,
    DIJUN_SC_FD_RING_SHM     = 5,
    DIJUN_SC_FD_EVENTFD      = 6,
};

/* 24-byte compact SOCK_SEQPACKET frame header */
struct dijun_sc_hdr24 {
    uint32_t magic;       /* +0x00: DIJUN_SC_MAGIC (0x444A5343) */
    uint16_t version;     /* +0x04: DIJUN_SC_VERSION (0x0001) */
    uint8_t  subsys;      /* +0x06: dijun_sc_subsys (5=RIL, 6=CAM) */
    uint8_t  fd_count;    /* +0x07: exact SCM_RIGHTS fd count (0..8) */
    uint16_t opcode;      /* +0x08: subsystem method / event ID */
    uint16_t flags;       /* +0x0a: dijun_sc_flags bitmask */
    uint32_t seq_id;      /* +0x0c: monotonic sequence ID (0 for async EVT) */
    int32_t  status;      /* +0x10: 0 on REQ/ok, negative errno/service code on error */
    uint32_t payload_len; /* +0x14: inline payload byte count (<= 65536) */
};

/* 40-byte extended SOCK_SEQPACKET frame header (U1 R2 §5.2 superset) */
struct dijun_sc_hdr40 {
    uint32_t magic;          /* +0x00 */
    uint16_t version;        /* +0x04 */
    uint8_t  subsys;         /* +0x06 */
    uint8_t  fd_count;       /* +0x07 */
    uint16_t opcode;         /* +0x08 */
    uint16_t flags;          /* +0x0a */
    uint32_t seq_id;         /* +0x0c */
    int32_t  status;         /* +0x10 */
    uint32_t payload_len;    /* +0x14 */
    uint64_t session_handle; /* +0x18 */
    uint8_t  fd_roles[8];    /* +0x20 */
};

#if defined(__cplusplus)
static_assert(sizeof(struct dijun_sc_hdr24) == 24, "dijun_sc_hdr24 must be 24 bytes");
static_assert(sizeof(struct dijun_sc_hdr40) == 40, "dijun_sc_hdr40 must be 40 bytes");
#else
_Static_assert(sizeof(struct dijun_sc_hdr24) == 24, "dijun_sc_hdr24 must be 24 bytes");
_Static_assert(sizeof(struct dijun_sc_hdr40) == 40, "dijun_sc_hdr40 must be 40 bytes");
#endif

static inline void dijun_close_fds(int *fds, size_t count)
{
    if (!fds) {
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        if (fds[i] >= 0) {
            close(fds[i]);
            fds[i] = -1;
        }
    }
}

static inline int64_t dijun_sc_mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static inline int dijun_sc_poll_wait(int sock_fd, short events, int cancel_fd,
                                     int has_deadline, int64_t deadline_ms)
{
    for (;;) {
        int wait_ms = -1;
        if (has_deadline) {
            int64_t now = dijun_sc_mono_ms();
            if (now >= deadline_ms) {
                return -ETIMEDOUT;
            }
            int64_t rem = deadline_ms - now;
            wait_ms = (rem > 60000LL) ? 60000 : (int)rem;
        }
        struct pollfd pfds[2];
        nfds_t nf = 0u;
        pfds[nf].fd = sock_fd;
        pfds[nf].events = events;
        pfds[nf].revents = 0;
        nf++;
        if (cancel_fd >= 0) {
            pfds[nf].fd = cancel_fd;
            pfds[nf].events = POLLIN;
            pfds[nf].revents = 0;
            nf++;
        }
        int pr = poll(pfds, nf, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (pr == 0) {
            if (has_deadline && dijun_sc_mono_ms() >= deadline_ms) {
                return -ETIMEDOUT;
            }
            continue;
        }
        if (cancel_fd >= 0 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
            return -ECANCELED;
        }
        if ((pfds[0].revents & (events | POLLERR | POLLHUP | POLLNVAL)) != 0) {
            return 0;
        }
    }
}

/* Non-blocking SEQPACKET connect with monotonic deadline and optional cancel_fd wakeup (P1-16). */
static inline int dijun_sc_connect_timed(
    const char *sock_path,
    int timeout_ms,
    int cancel_fd,
    int *out_fd)
{
    if (!sock_path || !sock_path[0] || !out_fd) {
        return -EINVAL;
    }
    *out_fd = -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return -ENAMETOOLONG;
    }
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return -errno;
    }
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1u);

    int has_deadline = (timeout_ms > 0) ? 1 : 0;
    int64_t deadline_ms = has_deadline ? (dijun_sc_mono_ms() + (int64_t)timeout_ms) : 0LL;

    int rc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    if (rc != 0) {
        int ce = errno;
        if (ce == EINPROGRESS || ce == EAGAIN || ce == EINTR) {
            int prc = dijun_sc_poll_wait(fd, POLLOUT, cancel_fd, has_deadline, deadline_ms);
            if (prc != 0) {
                close(fd);
                return prc;
            }
            int so_err = 0;
            socklen_t so_len = (socklen_t)sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0) {
                int ge = -errno;
                close(fd);
                return ge;
            }
            if (so_err != 0) {
                close(fd);
                return -so_err;
            }
        } else {
            close(fd);
            return -ce;
        }
    }
    *out_fd = fd;
    return 0;
}

/* Send a 24-byte (default) or 40-byte SEQPACKET frame with monotonic deadline & optional cancel_fd (P1-16). */
static inline int dijun_sc_send_timed(
    int sock_fd,
    const struct dijun_sc_hdr40 *hdr_in,
    const void *payload,
    const int *fds,
    int use_ext40,
    int timeout_ms,
    int cancel_fd)
{
    if (sock_fd < 0 || !hdr_in) {
        return -EINVAL;
    }
    if (hdr_in->fd_count > DIJUN_SC_MAX_FDS || hdr_in->payload_len > DIJUN_SC_MAX_INLINE) {
        return -EINVAL;
    }
    if (hdr_in->payload_len > 0 && !payload) {
        return -EINVAL;
    }
    if (hdr_in->fd_count > 0 && !fds) {
        return -EINVAL;
    }

    struct dijun_sc_hdr40 h40 = *hdr_in;
    h40.magic = DIJUN_SC_MAGIC;
    h40.version = DIJUN_SC_VERSION;
    if (use_ext40) {
        h40.flags |= DIJUN_SC_FLAG_EXT40;
    } else {
        h40.flags &= (uint16_t)(~DIJUN_SC_FLAG_EXT40);
    }

    size_t hdr_sz = use_ext40 ? sizeof(struct dijun_sc_hdr40) : sizeof(struct dijun_sc_hdr24);
    struct iovec iov[2];
    iov[0].iov_base = &h40;
    iov[0].iov_len = hdr_sz;
    iov[1].iov_base = (void *)payload;
    iov[1].iov_len = h40.payload_len;

    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * DIJUN_SC_MAX_FDS)];
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = (h40.payload_len > 0) ? 2 : 1;

    if (h40.fd_count > 0) {
        size_t fd_bytes = sizeof(int) * (size_t)h40.fd_count;
        msg.msg_control = cmsg_u.buf;
        msg.msg_controllen = CMSG_SPACE(fd_bytes);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(fd_bytes);
        memcpy(CMSG_DATA(cm), fds, fd_bytes);
    }

    int use_poll = (timeout_ms > 0 || cancel_fd >= 0) ? 1 : 0;
    int has_deadline = (timeout_ms > 0) ? 1 : 0;
    int64_t deadline_ms = has_deadline ? (dijun_sc_mono_ms() + (int64_t)timeout_ms) : 0LL;
    int sflags = MSG_NOSIGNAL | (use_poll ? MSG_DONTWAIT : 0);

    ssize_t sent;
    for (;;) {
        if (use_poll) {
            int prc = dijun_sc_poll_wait(sock_fd, POLLOUT, cancel_fd, has_deadline, deadline_ms);
            if (prc != 0) {
                return prc;
            }
        }
        sent = sendmsg(sock_fd, &msg, sflags);
        if (sent < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (use_poll && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                continue;
            }
            return -errno;
        }
        break;
    }

    if ((size_t)sent != hdr_sz + (size_t)h40.payload_len) {
        return -EIO;
    }
    return 0;
}

/* Send a 24-byte (default) or 40-byte (when use_ext40 != 0) SEQPACKET frame with optional SCM_RIGHTS fds */
static inline int dijun_sc_send(
    int sock_fd,
    const struct dijun_sc_hdr40 *hdr_in,
    const void *payload,
    const int *fds,
    int use_ext40)
{
    return dijun_sc_send_timed(sock_fd, hdr_in, payload, fds, use_ext40, 0, -1);
}

/* Receive a 24B or 40B SEQPACKET frame; strictly closes all SCM_RIGHTS fds on ANY framing/truncation error */
static inline int dijun_sc_recv(
    int sock_fd,
    struct dijun_sc_hdr40 *hdr_out,
    void *payload_buf,
    size_t payload_cap,
    int *fds_out,
    int *was_ext40_out)
{
    if (sock_fd < 0 || !hdr_out) {
        return -EINVAL;
    }
    if (fds_out) {
        for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) {
            fds_out[i] = -1;
        }
    }

    /* Stack buffer for header + inline payload (up to 64 KiB + 40 B) */
    uint8_t frame[sizeof(struct dijun_sc_hdr40) + DIJUN_SC_MAX_INLINE];
    struct iovec iov;
    iov.iov_base = frame;
    iov.iov_len = sizeof(frame);

    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * DIJUN_SC_MAX_FDS)];
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    ssize_t n;
    do {
        n = recvmsg(sock_fd, &msg, MSG_CMSG_CLOEXEC | MSG_TRUNC);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
        return -errno;
    }
    if (n == 0) {
        return -ECONNRESET;
    }

    /* Extract all received SCM_RIGHTS fds immediately so we never leak on error */
    int rx_fds[DIJUN_SC_MAX_FDS];
    size_t rx_fd_cnt = 0;
    int fd_overflow = 0;
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#endif
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t data_len = cm->cmsg_len - CMSG_LEN(0);
            size_t cnt = data_len / sizeof(int);
            const int *raw_fds = (const int *)CMSG_DATA(cm);
            for (size_t i = 0; i < cnt; ++i) {
                if (rx_fd_cnt < DIJUN_SC_MAX_FDS) {
                    rx_fds[rx_fd_cnt++] = raw_fds[i];
                } else {
                    if (raw_fds[i] >= 0) {
                        close(raw_fds[i]);
                    }
                    fd_overflow = 1;
                }
            }
        }
    }

    if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || fd_overflow || (size_t)n < sizeof(struct dijun_sc_hdr24)) {
        dijun_close_fds(rx_fds, rx_fd_cnt);
        return -EMSGSIZE;
    }

    struct dijun_sc_hdr24 h24;
    memcpy(&h24, frame, sizeof(h24));
    if (h24.magic != DIJUN_SC_MAGIC || h24.version != DIJUN_SC_VERSION ||
        h24.fd_count > DIJUN_SC_MAX_FDS || h24.payload_len > DIJUN_SC_MAX_INLINE) {
        dijun_close_fds(rx_fds, rx_fd_cnt);
        return -EBADMSG;
    }

    size_t hdr_sz = 0;
    int is_ext40 = 0;
    if ((size_t)n == sizeof(struct dijun_sc_hdr24) + (size_t)h24.payload_len &&
        !(h24.flags & DIJUN_SC_FLAG_EXT40)) {
        hdr_sz = sizeof(struct dijun_sc_hdr24);
        is_ext40 = 0;
    } else if ((size_t)n == sizeof(struct dijun_sc_hdr40) + (size_t)h24.payload_len) {
        hdr_sz = sizeof(struct dijun_sc_hdr40);
        is_ext40 = 1;
    } else {
        dijun_close_fds(rx_fds, rx_fd_cnt);
        return -EBADMSG;
    }

    if (rx_fd_cnt != (size_t)h24.fd_count) {
        dijun_close_fds(rx_fds, rx_fd_cnt);
        return -EBADMSG;
    }
    if (h24.payload_len > payload_cap || (h24.payload_len > 0 && !payload_buf)) {
        dijun_close_fds(rx_fds, rx_fd_cnt);
        return -ENOBUFS;
    }
    if (rx_fd_cnt > 0 && !fds_out) {
        dijun_close_fds(rx_fds, rx_fd_cnt);
        return -EINVAL;
    }

    memset(hdr_out, 0, sizeof(*hdr_out));
    memcpy(hdr_out, frame, hdr_sz);
    if (h24.payload_len > 0) {
        memcpy(payload_buf, frame + hdr_sz, h24.payload_len);
    }
    for (size_t i = 0; i < rx_fd_cnt; ++i) {
        fds_out[i] = rx_fds[i];
    }
    if (was_ext40_out) {
        *was_ext40_out = is_ext40;
    }
    return 0;
}

/* Verify SO_PEERCRED UID against subsystem allowlist */
static inline int dijun_sc_check_peercred(
    int client_fd,
    const uid_t *allowed_uids,
    size_t allowed_count,
    int allow_self_uid_for_test,
    uid_t *peer_uid_out,
    pid_t *peer_pid_out)
{
    struct ucred cr;
    socklen_t len = (socklen_t)sizeof(cr);
    memset(&cr, 0, sizeof(cr));
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) != 0) {
        return -errno;
    }
    if (peer_uid_out) {
        *peer_uid_out = cr.uid;
    }
    if (peer_pid_out) {
        *peer_pid_out = cr.pid;
    }
    for (size_t i = 0; i < allowed_count; ++i) {
        if (cr.uid == allowed_uids[i]) {
            return 0;
        }
    }
    if (allow_self_uid_for_test && cr.uid == geteuid()) {
        return 0;
    }
    return -EACCES;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SIDECAR_WIRE_H */
