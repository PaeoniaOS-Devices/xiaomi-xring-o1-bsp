/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_sock_client.c - Pure OHOS musl SOCK_SEQPACKET Client (zero abort, zero fchmod)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_fp_sock_client.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static uint64_t fp_sock_mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int resolve_connect_wait_cap(int requested_ms)
{
    if (requested_ms <= 0) {
        return 0;
    }
    int cap = requested_ms > 15000 ? 15000 : requested_ms;
    const char *env = getenv("DIJUN_FP_CONNECT_MAX_MS");
    if (env && env[0] != '\0') {
        char *endp = NULL;
        long v = strtol(env, &endp, 10);
        if (endp != env && v >= 0) {
            if (v > 15000L) v = 15000L;
            if ((int)v < cap) cap = (int)v;
        }
    }
    return cap;
}

static const char *resolve_sock_dir(void)
{
    const char *env = getenv("DIJUN_SIDECAR_SOCK_DIR");
    if (env && env[0] != '\0') {
        return env;
    }
    return DIJUN_SC_SOCK_DIR;
}

static int poll_fd_bounded(int fd, short events, int timeout_ms, short *out_revents)
{
    uint64_t t0 = (timeout_ms > 0) ? fp_sock_mono_ms() : 0ULL;
    int remain = timeout_ms;
    for (;;) {
        struct pollfd pfd;
        pfd.fd      = fd;
        pfd.events  = events;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, remain);
        if (prc < 0 && errno == EINTR) {
            if (timeout_ms < 0) {
                continue;
            }
            if (timeout_ms == 0) {
                if (out_revents) *out_revents = 0;
                return 0;
            }
            uint64_t now = fp_sock_mono_ms();
            uint64_t elapsed = (now >= t0) ? (now - t0) : 0ULL;
            if (elapsed >= (uint64_t)timeout_ms) {
                if (out_revents) *out_revents = 0;
                return 0;
            }
            remain = timeout_ms - (int)elapsed;
            continue;
        }
        if (out_revents) *out_revents = pfd.revents;
        return prc;
    }
}

static int poll_out_bounded(int fd, int timeout_ms, short *out_revents)
{
    return poll_fd_bounded(fd, POLLOUT, timeout_ms, out_revents);
}

static int connect_nonblock_bounded(const struct sockaddr_un *addr, int wait_ms)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    int crc = connect(fd, (const struct sockaddr *)addr, sizeof(*addr));
    if (crc != 0) {
        int e = errno;
        if (e == EINPROGRESS && wait_ms > 0) {
            int prc = poll_out_bounded(fd, wait_ms, NULL);
            if (prc == 0) {
                close(fd);
                return -EAGAIN;
            }
            if (prc < 0) {
                int pe = -errno;
                close(fd);
                return pe;
            }
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0) {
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
            return -((e == EINPROGRESS) ? EAGAIN : e);
        }
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK) != 0) {
        (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    }
    struct timeval tv;
    tv.tv_sec  = 2;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
}

int dijun_fp_sock_connect(const char *sock_name)
{
    if (!sock_name || !sock_name[0]) {
        return -EINVAL;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", resolve_sock_dir(), sock_name);
    if (n <= 0 || (size_t)n >= sizeof(addr.sun_path)) {
        return -ENAMETOOLONG;
    }
    /* Non-blocking AF_UNIX SEQPACKET connect returns -EAGAIN immediately if the server's
     * listen() backlog is full, preventing unbounded unix_wait_for_peer() hangs in IPC pools. */
    return connect_nonblock_bounded(&addr, 0);
}

int dijun_fp_sock_connect_retry(const char *sock_name, int max_wait_ms)
{
    int fd = dijun_fp_sock_connect(sock_name);
    if (fd >= 0) {
        return fd;
    }
    int cap_ms = resolve_connect_wait_cap(max_wait_ms);
    if (cap_ms <= 0 || (fd != -ENOENT && fd != -ECONNREFUSED && fd != -EAGAIN)) {
        return fd;
    }
    uint64_t t0 = fp_sock_mono_ms();
    int backoff_ms = 10;
    for (;;) {
        uint64_t now_c = fp_sock_mono_ms();
        uint64_t elapsed = (now_c >= t0) ? (now_c - t0) : 0ULL;
        if (elapsed >= (uint64_t)cap_ms) {
            break;
        }
        int remain = cap_ms - (int)elapsed;
        int wait_now = backoff_ms < remain ? backoff_ms : remain;
        if (wait_now > 0) {
            (void)poll(NULL, 0, wait_now);
        }
        fd = dijun_fp_sock_connect(sock_name);
        if (fd >= 0) {
            return fd;
        }
        if (fd != -ENOENT && fd != -ECONNREFUSED && fd != -EAGAIN) {
            return fd;
        }
        if (backoff_ms < 160) {
            backoff_ms *= 2;
        }
    }
    return fd;
}

int dijun_fp_sock_send(int fd,
                       uint8_t subsys,
                       uint8_t msg_type,
                       uint16_t opcode,
                       uint32_t req_id,
                       const void *payload,
                       uint32_t payload_len)
{
    if (fd < 0 || payload_len > DIJUN_SC_MAX_PAYLOAD) {
        return -EINVAL;
    }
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
    hdr.status      = 0;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len  = sizeof(hdr);
    size_t iovcnt = 1;
    if (payload && payload_len > 0u) {
        iov[1].iov_base = (void *)(uintptr_t)payload;
        iov[1].iov_len  = payload_len;
        iovcnt = 2;
    }

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov    = iov;
    msg.msg_iovlen = iovcnt;

    int send_timeout_ms = 2000;
#ifdef DIJUN_HOST_TEST_BUILD
    {
        const char *ov = getenv("DIJUN_FP_SEND_TIMEOUT_MS");
        if (ov && ov[0] != '\0') {
            char *ep = NULL;
            long v = strtol(ov, &ep, 10);
            if (ep != ov && *ep == '\0') {
                if (v < 20L) v = 20L;
                if (v > 15000L) v = 15000L;
                send_timeout_ms = (int)v;
            }
        }
    }
#endif
    uint64_t deadline = fp_sock_mono_ms() + (uint64_t)send_timeout_ms;
    ssize_t w = -1;
    int first = 1;
    for (;;) {
        uint64_t now = fp_sock_mono_ms();
        int remain = first ? send_timeout_ms : ((now < deadline) ? (int)(deadline - now) : 0);
        if (!first && remain <= 0) {
            return -ETIMEDOUT;
        }
        first = 0;
        short revents = 0;
        int prc = poll_out_bounded(fd, remain, &revents);
        if (prc == 0) {
            return -ETIMEDOUT;
        }
        if (prc < 0) {
            return -errno;
        }
        if ((revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (revents & POLLOUT) == 0) {
            return -EPIPE;
        }

        w = sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (fp_sock_mono_ms() >= deadline) {
                return -ETIMEDOUT;
            }
            continue;
        }
        break;
    }

    if (w < 0) {
        return -errno;
    }
    if ((size_t)w != sizeof(hdr) + (size_t)payload_len) {
        return -EIO;
    }
    return 0;
}

int dijun_fp_sock_recv(int fd,
                       struct dijun_sc_hdr *out_hdr,
                       uint8_t *out_payload,
                       uint32_t payload_cap,
                       int timeout_ms)
{
    if (fd < 0 || !out_hdr) {
        return -EINVAL;
    }
    uint8_t scratch[64];
    struct iovec iov[2];
    iov[0].iov_base = out_hdr;
    iov[0].iov_len  = sizeof(*out_hdr);
    iov[1].iov_base = (out_payload && payload_cap > 0u) ? out_payload : scratch;
    iov[1].iov_len  = (out_payload && payload_cap > 0u) ? payload_cap : sizeof(scratch);

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov    = iov;
    msg.msg_iovlen = 2;

    ssize_t r = -1;
    if (timeout_ms >= 0) {
        uint64_t deadline = fp_sock_mono_ms() + (uint64_t)timeout_ms;
        int first = 1;
        for (;;) {
            uint64_t now = fp_sock_mono_ms();
            int remain = first ? timeout_ms : ((now < deadline) ? (int)(deadline - now) : 0);
            if (!first && remain <= 0) {
                return -ETIMEDOUT;
            }
            first = 0;
            short revents = 0;
            int prc = poll_fd_bounded(fd, POLLIN, remain, &revents);
            if (prc == 0) {
                return -ETIMEDOUT;
            }
            if (prc < 0) {
                return -errno;
            }
            if ((revents & POLLIN) == 0) {
                return -ECONNRESET;
            }
            msg.msg_flags = 0;
            r = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
            if (r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (timeout_ms == 0 || fp_sock_mono_ms() >= deadline) {
                    return -ETIMEDOUT;
                }
                continue;
            }
            break;
        }
    } else {
        for (;;) {
            short revents = 0;
            int prc = poll_fd_bounded(fd, POLLIN, -1, &revents);
            if (prc < 0) {
                return -errno;
            }
            if ((revents & POLLIN) == 0) {
                return -ECONNRESET;
            }
            msg.msg_flags = 0;
            r = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
            if (r < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
    }

    if (r == 0) {
        return -ECONNRESET;
    }
    if (r < 0) {
        return -errno;
    }
    if ((size_t)r < sizeof(*out_hdr)) {
        return -EPROTO;
    }
    if (out_hdr->magic != DIJUN_SC_MAGIC || out_hdr->version != DIJUN_SC_VERSION) {
        return -EPROTO;
    }
    if ((msg.msg_flags & MSG_TRUNC) != 0) {
        return -EMSGSIZE;
    }
    if (out_hdr->payload_len > (uint32_t)((size_t)r - sizeof(*out_hdr))) {
        return -EPROTO;
    }
    return 0;
}

int32_t dijun_fp_sock_rpc_retry(const char *sock_name,
                                uint8_t subsys,
                                uint16_t opcode,
                                const void *req_payload,
                                uint32_t req_len,
                                uint8_t *resp_payload,
                                uint32_t resp_cap,
                                uint32_t *out_resp_len,
                                dijun_fp_evt_cb evt_cb,
                                void *evt_ctx,
                                int max_wait_ms)
{
    if (out_resp_len) {
        *out_resp_len = 0u;
    }
    int fd = dijun_fp_sock_connect_retry(sock_name, max_wait_ms);
    if (fd < 0) {
        return fd;
    }
    int rc = dijun_fp_sock_send(fd, subsys, DIJUN_MSG_REQ, opcode, 1u, req_payload, req_len);
    if (rc != 0) {
        close(fd);
        return rc;
    }

    uint64_t total_budget_ms = 5000ULL;
#ifdef DIJUN_HOST_TEST_BUILD
    {
        const char *tenv = getenv("DIJUN_FP_RPC_TOTAL_TIMEOUT_MS");
        if (tenv && tenv[0] != '\0') {
            char *endp = NULL;
            long tv = strtol(tenv, &endp, 10);
            if (endp != tenv && tv >= 10L && tv <= 300000L) {
                total_budget_ms = (uint64_t)tv;
            }
        }
    }
#endif
    uint64_t rpc_t0 = fp_sock_mono_ms();
    uint8_t rx_buf[1024];
    for (int iter = 0; iter < 64; ++iter) {
        uint64_t now_r = fp_sock_mono_ms();
        uint64_t elapsed_r = (now_r >= rpc_t0) ? (now_r - rpc_t0) : 0ULL;
        if (elapsed_r >= total_budget_ms) {
            close(fd);
            return -ETIMEDOUT;
        }
        uint64_t rem_r = total_budget_ms - elapsed_r;
        int step_ms = (rem_r > 0x7fffffffULL) ? 0x7fffffff : (int)rem_r;
        struct dijun_sc_hdr rhdr;
        memset(&rhdr, 0, sizeof(rhdr));
        uint8_t *dst = rx_buf;
        uint32_t cap = (uint32_t)sizeof(rx_buf);
        if (resp_payload && resp_cap > cap) {
            dst = resp_payload;
            cap = resp_cap;
        }
        rc = dijun_fp_sock_recv(fd, &rhdr, dst, cap, step_ms);
        if (rc != 0) {
            close(fd);
            return rc;
        }
        if (rhdr.msg_type == DIJUN_MSG_ASYNC_EVT) {
            if (evt_cb) {
                evt_cb(&rhdr, dst, rhdr.payload_len, evt_ctx);
            }
            continue;
        }
        if (rhdr.msg_type == DIJUN_MSG_RESP) {
            if (resp_payload && resp_cap > 0u && dst != resp_payload && rhdr.payload_len > 0u) {
                uint32_t copy_n = rhdr.payload_len < resp_cap ? rhdr.payload_len : resp_cap;
                memcpy(resp_payload, dst, copy_n);
            }
            if (out_resp_len) {
                *out_resp_len = rhdr.payload_len;
            }
            close(fd);
            return rhdr.status;
        }
    }
    close(fd);
    return -EPROTO;
}

int32_t dijun_fp_sock_rpc(const char *sock_name,
                          uint8_t subsys,
                          uint16_t opcode,
                          const void *req_payload,
                          uint32_t req_len,
                          uint8_t *resp_payload,
                          uint32_t resp_cap,
                          uint32_t *out_resp_len,
                          dijun_fp_evt_cb evt_cb,
                          void *evt_ctx)
{
    return dijun_fp_sock_rpc_retry(sock_name, subsys, opcode, req_payload, req_len,
                                   resp_payload, resp_cap, out_resp_len, evt_cb, evt_ctx, 350);
}
