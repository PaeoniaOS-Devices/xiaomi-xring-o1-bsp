/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_npu_stock_proxy.c - Lazy-connect SOCK_SEQPACKET + SCM_RIGHTS stock
 * backend proxy speaking the exact mainline dijun_npu_proto.h wire ABI.
 *
 * Strictly zero closed .so dependencies; never connects while OSS_STRICT runs.
 */
#define _GNU_SOURCE
#include "dijun_npu_dual_server.h"
#include "dijun_npu_oss_backend.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001u
#endif

struct stock_unix_proxy_ctx {
    pthread_mutex_t lock;
    char            sock_path[108];
    int             sock_fd;
    uint32_t        next_req_id;
};

static int proxy_connect_locked(struct stock_unix_proxy_ctx *p)
{
    struct sockaddr_un addr;
    struct timeval tv;
    int fd;

    if (p->sock_fd >= 0) {
        return 0;
    }
    fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, p->sock_path, strlen(p->sock_path) + 1u);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    p->sock_fd = fd;
    return 0;
}

static void proxy_reset_locked(struct stock_unix_proxy_ctx *p)
{
    if (p->sock_fd >= 0) {
        close(p->sock_fd);
        p->sock_fd = -1;
    }
}

static int proxy_rpc_locked(struct stock_unix_proxy_ctx *p,
                            uint16_t opcode,
                            const void *req_payload, uint32_t req_len,
                            const int *send_fds, uint16_t send_nfds,
                            void *resp_payload, size_t resp_cap,
                            uint32_t *out_resp_len)
{
    struct dijun_npu_dual_wire_hdr req_hdr;
    struct dijun_npu_dual_wire_hdr resp_hdr;
    uint16_t recv_nfds = 0u;
    int rc;

    rc = proxy_connect_locked(p);
    if (rc != 0) {
        return rc;
    }

    memset(&req_hdr, 0, sizeof(req_hdr));
    req_hdr.magic = DIJUN_NPU_DUAL_PROTO_MAGIC;
    req_hdr.version = DIJUN_NPU_DUAL_PROTO_VER_V2;
    req_hdr.subsys = DIJUN_NPU_DUAL_SUBSYS_NPU;
    req_hdr.msg_type = DIJUN_NPU_DUAL_MSG_REQ;
    req_hdr.opcode = opcode;
    req_hdr.fd_count = send_nfds;
    req_hdr.req_id = ++p->next_req_id;
    req_hdr.payload_len = req_len;
    req_hdr.status = 0;

    rc = dijun_npu_dual_wire_send(p->sock_fd, &req_hdr, req_payload, send_fds, send_nfds);
    if (rc != 0) {
        proxy_reset_locked(p);
        return rc;
    }

    memset(&resp_hdr, 0, sizeof(resp_hdr));
    rc = dijun_npu_dual_wire_recv(p->sock_fd, &resp_hdr, resp_payload, resp_cap,
                                  NULL, &recv_nfds);
    if (rc != 0) {
        proxy_reset_locked(p);
        return rc;
    }
    if (resp_hdr.msg_type != DIJUN_NPU_DUAL_MSG_RESP ||
        resp_hdr.opcode != opcode ||
        resp_hdr.req_id != req_hdr.req_id) {
        proxy_reset_locked(p);
        return -EPROTO;
    }
    if (out_resp_len) {
        *out_resp_len = resp_hdr.payload_len;
    }
    return resp_hdr.status;
}

static int create_nbg_memfd(const uint8_t *buf, size_t len)
{
    int fd;
    size_t off = 0u;

    if (!buf || len == 0u || len > DIJUN_NPU_OSS_MAX_NBG_BYTES) {
        return -EINVAL;
    }
#ifdef SYS_memfd_create
    fd = (int)syscall(SYS_memfd_create, "dijun_nbg", (unsigned int)MFD_CLOEXEC);
#else
    fd = -1;
    errno = ENOSYS;
#endif
    if (fd < 0) {
        return -errno;
    }
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (w == 0) {
            close(fd);
            return -EIO;
        }
        off += (size_t)w;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static int proxy_probe(void *raw, uint32_t *out_dev_mask, int32_t *out_boot_status,
                       int32_t *out_temp_mc, uint32_t *out_ready)
{
    struct stock_unix_proxy_ctx *p = (struct stock_unix_proxy_ctx *)raw;
    struct dijun_npu_dual_wire_probe_resp wp;
    uint32_t rlen = 0u;
    int rc;

    if (!p) return -EINVAL;
    memset(&wp, 0, sizeof(wp));
    pthread_mutex_lock(&p->lock);
    rc = proxy_rpc_locked(p, DIJUN_NPU_DUAL_OP_PROBE_STATUS, NULL, 0u, NULL, 0u,
                          &wp, sizeof(wp), &rlen);
    pthread_mutex_unlock(&p->lock);
    if (rc != 0) {
        return rc;
    }
    if (rlen != sizeof(wp)) {
        return -EPROTO;
    }
    if (out_dev_mask) *out_dev_mask = wp.dev_open_mask;
    if (out_boot_status) *out_boot_status = wp.hpc_boot_status;
    if (out_temp_mc) *out_temp_mc = wp.npu_temp_mc;
    if (out_ready) *out_ready = (wp.runtime_dl_ready || wp.ko_modules_ready) ? 1u : 0u;
    return 0;
}

static int proxy_load_model(void *raw, const uint8_t *nbg_buf, size_t nbg_len,
                            uint32_t flags, uint32_t *out_stock_handle,
                            uint32_t *out_in_cnt, uint32_t *out_out_cnt)
{
    struct stock_unix_proxy_ctx *p = (struct stock_unix_proxy_ctx *)raw;
    struct dijun_npu_dual_wire_load_req lreq;
    struct dijun_npu_dual_wire_load_resp lresp;
    uint32_t rlen = 0u;
    int nbg_fd;
    int rc;

    if (!p || !nbg_buf || nbg_len == 0u || !out_stock_handle) {
        return -EINVAL;
    }
    nbg_fd = create_nbg_memfd(nbg_buf, nbg_len);
    if (nbg_fd < 0) {
        return nbg_fd;
    }
    memset(&lreq, 0, sizeof(lreq));
    lreq.flags = flags;
    lreq.nbg_bytes = (uint32_t)nbg_len;
    memset(&lresp, 0, sizeof(lresp));

    pthread_mutex_lock(&p->lock);
    rc = proxy_rpc_locked(p, DIJUN_NPU_DUAL_OP_LOAD_MODEL, &lreq, (uint32_t)sizeof(lreq),
                          &nbg_fd, 1u, &lresp, sizeof(lresp), &rlen);
    pthread_mutex_unlock(&p->lock);
    close(nbg_fd);

    if (rc != 0) {
        return rc;
    }
    if (rlen != sizeof(lresp) || lresp.model_handle == 0u) {
        return -EPROTO;
    }
    *out_stock_handle = lresp.model_handle;
    if (out_in_cnt) *out_in_cnt = lresp.input_count;
    if (out_out_cnt) *out_out_cnt = lresp.output_count;
    return 0;
}

static int proxy_infer_dmabuf(void *raw, uint32_t stock_handle,
                              const int *in_fds,
                              const struct dijun_npu_dual_tensor_desc *in_descs,
                              uint32_t num_inputs,
                              const int *out_fds,
                              const struct dijun_npu_dual_tensor_desc *out_descs,
                              uint32_t num_outputs,
                              enum dijun_npu_oss_perf_level perf_level,
                              uint32_t *out_latency_us,
                              uint32_t *out_voted_mhz)
{
    struct stock_unix_proxy_ctx *p = (struct stock_unix_proxy_ctx *)raw;
    struct dijun_npu_dual_wire_infer_v2_req ireq;
    struct dijun_npu_dual_wire_infer_v2_resp iresp;
    int all_fds[DIJUN_NPU_DUAL_MAX_FDS];
    uint32_t rlen = 0u;
    int rc;

    if (!p || !in_fds || !in_descs || !out_fds || !out_descs) {
        return -EINVAL;
    }
    if (num_inputs == 0u || num_inputs > DIJUN_NPU_OSS_MAX_IN_TENSORS ||
        num_outputs == 0u || num_outputs > DIJUN_NPU_OSS_MAX_OUT_TENSORS) {
        return -EINVAL;
    }

    memset(&ireq, 0, sizeof(ireq));
    ireq.model_handle = stock_handle;
    ireq.num_inputs = num_inputs;
    ireq.num_outputs = num_outputs;
    ireq.perf_level = (uint32_t)perf_level;
    for (uint32_t i = 0u; i < num_inputs; i++) {
        ireq.inputs[i] = in_descs[i];
        all_fds[i] = in_fds[i];
    }
    for (uint32_t j = 0u; j < num_outputs; j++) {
        ireq.outputs[j] = out_descs[j];
        all_fds[num_inputs + j] = out_fds[j];
    }

    memset(&iresp, 0, sizeof(iresp));
    pthread_mutex_lock(&p->lock);
    rc = proxy_rpc_locked(p, DIJUN_NPU_DUAL_OP_INFER_DMABUF,
                          &ireq, (uint32_t)sizeof(ireq),
                          all_fds, (uint16_t)(num_inputs + num_outputs),
                          &iresp, sizeof(iresp), &rlen);
    pthread_mutex_unlock(&p->lock);
    if (rc != 0) {
        return rc;
    }
    if (rlen != sizeof(iresp)) {
        return -EPROTO;
    }
    if (out_latency_us) *out_latency_us = iresp.latency_us;
    if (out_voted_mhz) *out_voted_mhz = iresp.voted_freq_mhz;
    return 0;
}

static int proxy_unload_model(void *raw, uint32_t stock_handle)
{
    struct stock_unix_proxy_ctx *p = (struct stock_unix_proxy_ctx *)raw;
    struct dijun_npu_dual_wire_unload_req ureq;
    struct dijun_npu_dual_wire_unload_resp uresp;
    uint32_t rlen = 0u;
    int rc;

    if (!p || stock_handle == 0u) return -EINVAL;
    memset(&ureq, 0, sizeof(ureq));
    ureq.model_handle = stock_handle;
    memset(&uresp, 0, sizeof(uresp));

    pthread_mutex_lock(&p->lock);
    rc = proxy_rpc_locked(p, DIJUN_NPU_DUAL_OP_UNLOAD_MODEL,
                          &ureq, (uint32_t)sizeof(ureq), NULL, 0u,
                          &uresp, sizeof(uresp), &rlen);
    pthread_mutex_unlock(&p->lock);
    return rc;
}

static int proxy_set_freq(void *raw, enum dijun_npu_oss_perf_level perf_level,
                          uint32_t explicit_mhz, uint32_t *out_applied_mhz)
{
    struct stock_unix_proxy_ctx *p = (struct stock_unix_proxy_ctx *)raw;
    struct dijun_npu_dual_wire_freq_req freq;
    struct dijun_npu_dual_wire_freq_resp fresp;
    uint32_t rlen = 0u;
    int rc;

    if (!p) return -EINVAL;
    memset(&freq, 0, sizeof(freq));
    freq.perf_level = (uint32_t)perf_level;
    freq.freq_mhz = explicit_mhz;
    memset(&fresp, 0, sizeof(fresp));

    pthread_mutex_lock(&p->lock);
    rc = proxy_rpc_locked(p, DIJUN_NPU_DUAL_OP_SET_FREQ,
                          &freq, (uint32_t)sizeof(freq), NULL, 0u,
                          &fresp, sizeof(fresp), &rlen);
    pthread_mutex_unlock(&p->lock);
    if (rc == 0 && out_applied_mhz) {
        *out_applied_mhz = fresp.applied_freq_mhz;
    }
    return rc;
}

static int proxy_release_idle(void *raw, bool force_now)
{
    struct stock_unix_proxy_ctx *p = (struct stock_unix_proxy_ctx *)raw;
    if (!p) return -EINVAL;
    if (force_now) {
        pthread_mutex_lock(&p->lock);
        if (p->sock_fd >= 0) {
            struct dijun_npu_dual_wire_freq_req freq;
            struct dijun_npu_dual_wire_freq_resp fresp;
            uint32_t rlen = 0u;
            memset(&freq, 0, sizeof(freq));
            (void)proxy_rpc_locked(p, DIJUN_NPU_DUAL_OP_SET_FREQ,
                                   &freq, (uint32_t)sizeof(freq), NULL, 0u,
                                   &fresp, sizeof(fresp), &rlen);
            proxy_reset_locked(p);
        }
        pthread_mutex_unlock(&p->lock);
    }
    return 0;
}

static void proxy_destroy(void *raw)
{
    struct stock_unix_proxy_ctx *p = (struct stock_unix_proxy_ctx *)raw;
    if (!p) return;
    pthread_mutex_lock(&p->lock);
    proxy_reset_locked(p);
    pthread_mutex_unlock(&p->lock);
    pthread_mutex_destroy(&p->lock);
    free(p);
}

int dijun_npu_stock_bind_unix_proxy(const char *stock_sock_path,
                                    struct dijun_npu_stock_ops *out_ops)
{
    struct stock_unix_proxy_ctx *p;
    size_t slen;
    int prc;

    if (!stock_sock_path || stock_sock_path[0] == '\0' || !out_ops) {
        return -EINVAL;
    }
    slen = strlen(stock_sock_path);
    if (slen >= sizeof(p->sock_path)) {
        return -ENAMETOOLONG;
    }
    for (size_t i = 0u; i < slen; i++) {
        unsigned char c = (unsigned char)stock_sock_path[i];
        if (c < 0x20u || c == 0x7fu) return -EINVAL;
        if (c == '.' && i + 1u < slen && stock_sock_path[i + 1u] == '.') {
            bool ps = (i == 0u || stock_sock_path[i - 1u] == '/');
            bool ns = (i + 2u == slen || stock_sock_path[i + 2u] == '/');
            if (ps && ns) return -EPERM;
        }
    }

    memset(out_ops, 0, sizeof(*out_ops));
    p = (struct stock_unix_proxy_ctx *)calloc(1u, sizeof(*p));
    if (!p) return -ENOMEM;

    prc = pthread_mutex_init(&p->lock, NULL);
    if (prc != 0) {
        free(p);
        return -prc;
    }
    memcpy(p->sock_path, stock_sock_path, slen + 1u);
    p->sock_fd = -1;

    out_ops->ctx = p;
    out_ops->probe_fn = proxy_probe;
    out_ops->load_model_fn = proxy_load_model;
    out_ops->infer_dmabuf_fn = proxy_infer_dmabuf;
    out_ops->unload_model_fn = proxy_unload_model;
    out_ops->set_freq_fn = proxy_set_freq;
    out_ops->release_idle_fn = proxy_release_idle;
    out_ops->destroy_fn = proxy_destroy;
    return 0;
}
