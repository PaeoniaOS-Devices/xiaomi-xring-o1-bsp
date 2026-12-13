/* SPDX-License-Identifier: Apache-2.0
 * vdi_sock_client.c — Pure C11 no-abort SOCK_SEQPACKET client for HMOS HUKS/UserIAM VDIs
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "vdi_sock_client.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

static uint32_t g_req_seq = 1u;
static pthread_mutex_t g_km_conn_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_km_persistent_fd = -1;
static pid_t g_km_persistent_pid = -1;

static const char *resolve_sock_dir(void)
{
#ifdef DIJUN_HOST_TEST_BUILD
    const char *ov = getenv("DIJUN_SC_SOCK_DIR_OVERRIDE");
    if (ov && ov[0] != '\0') {
        return ov;
    }
#endif
    return DIJUN_SC_SOCK_DIR;
}

void dijun_vdi_close_persistent(void)
{
    pthread_mutex_lock(&g_km_conn_mu);
    if (g_km_persistent_fd >= 0) {
        close(g_km_persistent_fd);
        g_km_persistent_fd = -1;
    }
    g_km_persistent_pid = -1;
    pthread_mutex_unlock(&g_km_conn_mu);
}

int dijun_vdi_connect(const char *sock_name)
{
    if (!sock_name || !sock_name[0]) {
        return -EINVAL;
    }
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    int plen = snprintf(sun.sun_path, sizeof(sun.sun_path), "%s/%s", resolve_sock_dir(), sock_name);
    if (plen <= 0 || (size_t)plen >= sizeof(sun.sun_path)) {
        return -ENAMETOOLONG;
    }

    for (int attempt = 0; attempt < 3; ++attempt) {
        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return -errno;
        }
        if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == 0) {
            return fd;
        }
        int err = -errno;
        close(fd);
        if ((err == -ENOENT || err == -ECONNREFUSED || err == -EAGAIN) && attempt < 2) {
            (void)poll(NULL, 0, 15);
            continue;
        }
        return err;
    }
    return -ECONNREFUSED;
}

int dijun_vdi_send(int fd,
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

    if (n < 0) {
        return -errno;
    }
    return ((size_t)n == sizeof(hdr) + payload_len) ? 0 : -EIO;
}

static void vdi_secure_zero(void *ptr, size_t len)
{
    if (!ptr || len == 0u) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0u;
    }
}

int dijun_vdi_recv(int fd,
                   struct dijun_sc_hdr *out_hdr,
                   uint8_t *out_payload,
                   uint32_t payload_cap,
                   int timeout_ms)
{
    if (fd < 0 || !out_hdr) {
        return -EINVAL;
    }
    if (timeout_ms >= 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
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
    }

    uint8_t rx_buf[sizeof(struct dijun_sc_hdr) + DIJUN_SC_MAX_PAYLOAD];
    struct iovec iov = { .iov_base = rx_buf, .iov_len = sizeof(rx_buf) };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov    = &iov;
    msg.msg_iovlen = 1;

    ssize_t n;
    do {
        n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    } while (n < 0 && errno == EINTR);

    if (n == 0) {
        return -ECONNRESET;
    }
    if (n < 0) {
        return -errno;
    }
    size_t wipe_len = ((size_t)n <= sizeof(rx_buf)) ? (size_t)n : sizeof(rx_buf);
    int rret = 0;
    if ((size_t)n < sizeof(struct dijun_sc_hdr) || (msg.msg_flags & MSG_TRUNC)) {
        rret = -EBADMSG;
    } else {
        memcpy(out_hdr, rx_buf, sizeof(*out_hdr));
        if (out_hdr->magic != DIJUN_SC_MAGIC || out_hdr->version != DIJUN_SC_VERSION ||
            sizeof(*out_hdr) + out_hdr->payload_len != (size_t)n) {
            rret = -EPROTO;
        } else if (out_hdr->payload_len > 0) {
            if (!out_payload || out_hdr->payload_len > payload_cap) {
                rret = -ENOSPC;
            } else {
                memcpy(out_payload, rx_buf + sizeof(*out_hdr), out_hdr->payload_len);
            }
        }
    }
    vdi_secure_zero(rx_buf, wipe_len);
    return rret;
}

static int32_t rpc_on_fd(int fd,
                         uint8_t subsys,
                         uint16_t opcode,
                         const void *req_payload,
                         uint32_t req_len,
                         uint8_t *resp_payload,
                         uint32_t resp_cap,
                         uint32_t *out_resp_len,
                         dijun_vdi_evt_cb evt_cb,
                         void *evt_ctx,
                         bool *out_io_broken)
{
    *out_io_broken = false;
    uint32_t req_id = __atomic_fetch_add(&g_req_seq, 1u, __ATOMIC_RELAXED);
    int s_rc = dijun_vdi_send(fd, subsys, DIJUN_MSG_REQ, opcode, req_id, req_payload, req_len);
    if (s_rc != 0) {
        *out_io_broken = true;
        struct dijun_sc_hdr ehdr;
        if (dijun_vdi_recv(fd, &ehdr, NULL, 0, 50) == 0 && ehdr.status < 0) {
            return (ehdr.status == -EPERM && subsys == DIJUN_SUBSYS_KM) ? HKS_ERROR_NO_PERMISSION : ehdr.status;
        }
        return (subsys == DIJUN_SUBSYS_KM) ? HKS_ERROR_COMMUNICATION_FAILURE : s_rc;
    }

    uint8_t evt_buf[4096];
    for (;;) {
        struct dijun_sc_hdr rhdr;
        uint8_t *dst = resp_payload ? resp_payload : evt_buf;
        uint32_t cap = resp_payload ? resp_cap : (uint32_t)sizeof(evt_buf);
        int r_rc = dijun_vdi_recv(fd, &rhdr, dst, cap, 15000);
        if (r_rc != 0) {
            *out_io_broken = true;
            return (subsys == DIJUN_SUBSYS_KM) ? HKS_ERROR_COMMUNICATION_FAILURE : r_rc;
        }
        if (rhdr.msg_type == DIJUN_MSG_ASYNC_EVT) {
            if (evt_cb) {
                evt_cb(&rhdr, dst, rhdr.payload_len, evt_ctx);
            }
            continue;
        }
        if (rhdr.status == -EPERM) {
            *out_io_broken = true;
            return (subsys == DIJUN_SUBSYS_KM) ? HKS_ERROR_NO_PERMISSION : -EPERM;
        }
        if (rhdr.status == 0 && out_resp_len) {
            *out_resp_len = rhdr.payload_len;
        }
        return rhdr.status;
    }
}

int32_t dijun_vdi_rpc(const char *sock_name,
                      uint8_t subsys,
                      uint16_t opcode,
                      const void *req_payload,
                      uint32_t req_len,
                      uint8_t *resp_payload,
                      uint32_t resp_cap,
                      uint32_t *out_resp_len,
                      dijun_vdi_evt_cb evt_cb,
                      void *evt_ctx)
{
    if (out_resp_len) {
        *out_resp_len = 0;
    }

    if (subsys == DIJUN_SUBSYS_KM) {
        pid_t cur_pid = getpid();
        pthread_mutex_lock(&g_km_conn_mu);
        if (g_km_persistent_fd >= 0 && g_km_persistent_pid != cur_pid) {
            close(g_km_persistent_fd);
            g_km_persistent_fd = -1;
            g_km_persistent_pid = -1;
        }
        for (int attempt = 0; attempt < 2; ++attempt) {
            bool fresh = false;
            if (g_km_persistent_fd < 0) {
                g_km_persistent_fd = dijun_vdi_connect(sock_name);
                if (g_km_persistent_fd < 0) {
                    pthread_mutex_unlock(&g_km_conn_mu);
                    return HKS_ERROR_COMMUNICATION_FAILURE;
                }
                g_km_persistent_pid = cur_pid;
                fresh = true;
            }
            bool broken = false;
            int32_t rc = rpc_on_fd(g_km_persistent_fd, subsys, opcode,
                                   req_payload, req_len, resp_payload, resp_cap,
                                   out_resp_len, evt_cb, evt_ctx, &broken);
            if (broken) {
                close(g_km_persistent_fd);
                g_km_persistent_fd = -1;
                g_km_persistent_pid = -1;
                if (!fresh && rc != HKS_ERROR_NO_PERMISSION) {
                    continue; /* Auto-reconnect once if stale socket broke */
                }
            }
            pthread_mutex_unlock(&g_km_conn_mu);
            return rc;
        }
        pthread_mutex_unlock(&g_km_conn_mu);
        return HKS_ERROR_COMMUNICATION_FAILURE;
    }

    int fd = dijun_vdi_connect(sock_name);
    if (fd < 0) {
        return fd;
    }
    bool broken = false;
    int32_t rc = rpc_on_fd(fd, subsys, opcode, req_payload, req_len,
                           resp_payload, resp_cap, out_resp_len, evt_cb, evt_ctx, &broken);
    close(fd);
    return rc;
}
