/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_sock_client.c - Pure OHOS musl SOCK_SEQPACKET Client (zero abort, zero fchmod)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_fp_sock_client.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    return fd;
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
        uint64_t elapsed = fp_sock_mono_ms() - t0;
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

    ssize_t w;
    do {
        w = sendmsg(fd, &msg, MSG_NOSIGNAL);
    } while (w < 0 && errno == EINTR);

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
    struct pollfd pfd;
    pfd.fd      = fd;
    pfd.events  = POLLIN;
    pfd.revents = 0;

    int prc;
    do {
        prc = poll(&pfd, 1, timeout_ms);
    } while (prc < 0 && errno == EINTR);

    if (prc == 0) {
        return -ETIMEDOUT;
    }
    if (prc < 0) {
        return -errno;
    }
    if ((pfd.revents & POLLIN) == 0) {
        return -ECONNRESET;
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

    ssize_t r;
    do {
        r = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    } while (r < 0 && errno == EINTR);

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

    uint8_t rx_buf[1024];
    for (int iter = 0; iter < 64; ++iter) {
        struct dijun_sc_hdr rhdr;
        memset(&rhdr, 0, sizeof(rhdr));
        uint8_t *dst = rx_buf;
        uint32_t cap = (uint32_t)sizeof(rx_buf);
        if (resp_payload && resp_cap > cap) {
            dst = resp_payload;
            cap = resp_cap;
        }
        rc = dijun_fp_sock_recv(fd, &rhdr, dst, cap, 5000);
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
