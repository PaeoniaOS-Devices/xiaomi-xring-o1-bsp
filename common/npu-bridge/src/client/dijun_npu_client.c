/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_npu_client.c - Pure OHOS Musl ARM64 XRING O1 NPU v2 Client Library
 *
 * Task: W45-NPU-FULL-IMPL (offline build)
 * DT_NEEDED: [libc.so] ONLY; zero abort/assert/exit/fchmod/chmod/emutls.
 * Aligned with dijun_vpu_codec_vdi.c style (mutex-guarded RPC, 4K __cfi_check).
 * ============================================================================ */

#define _GNU_SOURCE
#include "dijun_npu_client.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static const char g_dijun_npu_client_build_tag[] __attribute__((used)) =
    "dijun-npu-client-w45-v2-20261127";

#if defined(__aarch64__) && defined(__OHOS__)
/* 4096-byte aligned CFI check stub required by OHOS musl dynamic loader */
__attribute__((visibility("default"), aligned(4096), used))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag_data;
}
#endif

struct dijun_npu_client {
    pthread_mutex_t lock;
    int             sock_fd;
    uint32_t        next_req_id;
    char            sock_path[108];
};

static pthread_mutex_t g_sock_override_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_sock_override[108] = {0};

void dijun_npu_client_set_socket_override(const char *sock_path)
{
    pthread_mutex_lock(&g_sock_override_lock);
    if (sock_path && sock_path[0]) {
        snprintf(g_sock_override, sizeof(g_sock_override), "%s", sock_path);
    } else {
        g_sock_override[0] = '\0';
    }
    pthread_mutex_unlock(&g_sock_override_lock);
}

static void npu_resolve_socket_path(const char *arg_path, char out[108])
{
    if (arg_path && arg_path[0]) {
        snprintf(out, 108u, "%s", arg_path);
        return;
    }
    pthread_mutex_lock(&g_sock_override_lock);
    if (g_sock_override[0]) {
        snprintf(out, 108u, "%s", g_sock_override);
        pthread_mutex_unlock(&g_sock_override_lock);
        return;
    }
    pthread_mutex_unlock(&g_sock_override_lock);

    const char *env_p = getenv("DIJUN_NPU_SOCKET");
    if (env_p && env_p[0]) {
        snprintf(out, 108u, "%s", env_p);
        return;
    }
    snprintf(out, 108u, "%s", DIJUN_NPU_SOCKET_PATH);
}

static int npu_client_rpc_Locked(dijun_npu_client_t *cli,
                                 uint8_t msg_type,
                                 uint16_t opcode,
                                 const void *req_payload,
                                 uint32_t req_len,
                                 const int *fds,
                                 uint16_t nfds,
                                 void *resp_payload,
                                 size_t resp_cap,
                                 uint32_t *out_resp_len)
{
    if (!cli || cli->sock_fd < 0) return -ENOTCONN;
    uint32_t rid = ++cli->next_req_id;

    struct dijun_npu_hdr shdr;
    dijun_npu_hdr_init(&shdr, msg_type, opcode, rid, nfds, req_len, 0);
    int src = dijun_npu_send_msg(cli->sock_fd, &shdr, req_payload, fds, nfds);
    if (src != 0) return src;

    struct dijun_npu_hdr rhdr;
    uint16_t r_nfds = 0u;
    int rrc = dijun_npu_recv_msg(cli->sock_fd, &rhdr, resp_payload, resp_cap, NULL, &r_nfds);
    if (rrc != 0) return rrc;
    if (rhdr.req_id != rid || rhdr.opcode != opcode) return -EPROTO;
    if (out_resp_len) *out_resp_len = rhdr.payload_len;
    return rhdr.status;
}

int dijun_npu_client_open(const char *sock_path, dijun_npu_client_t **out_cli)
{
    if (!out_cli) return -EINVAL;
    *out_cli = NULL;

    char path[108];
    npu_resolve_socket_path(sock_path, path);

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }

    dijun_npu_client_t *cli = (dijun_npu_client_t *)calloc(1u, sizeof(*cli));
    if (!cli) {
        close(fd);
        return -ENOMEM;
    }
    if (pthread_mutex_init(&cli->lock, NULL) != 0) {
        close(fd);
        free(cli);
        return -ENOMEM;
    }
    cli->sock_fd = fd;
    cli->next_req_id = 0u;
    snprintf(cli->sock_path, sizeof(cli->sock_path), "%s", path);
    *out_cli = cli;
    return 0;
}

void dijun_npu_client_close(dijun_npu_client_t *cli)
{
    if (!cli) return;
    pthread_mutex_lock(&cli->lock);
    if (cli->sock_fd >= 0) {
        close(cli->sock_fd);
        cli->sock_fd = -1;
    }
    pthread_mutex_unlock(&cli->lock);
    pthread_mutex_destroy(&cli->lock);
    free(cli);
}

int dijun_npu_client_ping(dijun_npu_client_t *cli)
{
    if (!cli) return -EINVAL;
    pthread_mutex_lock(&cli->lock);
    int rc = npu_client_rpc_Locked(cli, DIJUN_NPU_MSG_PING_PONG, 0u,
                                   NULL, 0u, NULL, 0u, NULL, 0u, NULL);
    pthread_mutex_unlock(&cli->lock);
    return rc;
}

int dijun_npu_client_probe(dijun_npu_client_t *cli, uint32_t force_reprobe,
                           struct dijun_npu_probe_resp *out_resp)
{
    if (out_resp) memset(out_resp, 0, sizeof(*out_resp));
    if (!cli || !out_resp) return -EINVAL;
    uint32_t rlen = 0u;
    pthread_mutex_lock(&cli->lock);
    int rc = npu_client_rpc_Locked(cli, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_PROBE_STATUS,
                                   &force_reprobe, (uint32_t)sizeof(force_reprobe),
                                   NULL, 0u, out_resp, sizeof(*out_resp), &rlen);
    pthread_mutex_unlock(&cli->lock);
    if (rc == 0 && rlen < offsetof(struct dijun_npu_probe_resp, abi_version)) {
        return -EBADMSG;
    }
    return rc;
}

int dijun_npu_client_query_gate(dijun_npu_client_t *cli,
                                const struct dijun_npu_gate_req *req,
                                struct dijun_npu_gate_resp *out_resp)
{
    if (out_resp) memset(out_resp, 0, sizeof(*out_resp));
    if (!cli || !req || !out_resp) return -EINVAL;
    uint32_t rlen = 0u;
    pthread_mutex_lock(&cli->lock);
    int rc = npu_client_rpc_Locked(cli, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_EVAL_AIAWB_GATE,
                                   req, (uint32_t)sizeof(*req),
                                   NULL, 0u, out_resp, sizeof(*out_resp), &rlen);
    pthread_mutex_unlock(&cli->lock);
    if (rc == 0 && rlen < sizeof(uint32_t) * 2u) return -EBADMSG;
    return rc;
}

int dijun_npu_client_load_nbg(dijun_npu_client_t *cli,
                              const char *model_path,
                              int nbg_fd,
                              uint32_t flags,
                              struct dijun_npu_load_resp *out_resp)
{
    if (out_resp) memset(out_resp, 0, sizeof(*out_resp));
    if (!cli || !out_resp) return -EINVAL;
    if ((!model_path || !model_path[0]) && nbg_fd < 0) return -EINVAL;

    struct dijun_npu_load_req lreq;
    memset(&lreq, 0, sizeof(lreq));
    lreq.flags = flags;
    if (model_path && model_path[0]) {
        snprintf(lreq.model_rel_path, sizeof(lreq.model_rel_path), "%s", model_path);
    }

    int fd_arr[1] = { nbg_fd };
    uint16_t nfds = (nbg_fd >= 0) ? 1u : 0u;
    uint32_t rlen = 0u;

    pthread_mutex_lock(&cli->lock);
    int rc = npu_client_rpc_Locked(cli, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_LOAD_MODEL,
                                   &lreq, (uint32_t)sizeof(lreq),
                                   nfds ? fd_arr : NULL, nfds,
                                   out_resp, sizeof(*out_resp), &rlen);
    pthread_mutex_unlock(&cli->lock);
    if (rc != 0) {
        memset(out_resp, 0, sizeof(*out_resp));
        return (rc < 0) ? rc : -EIO;
    }
    if (rlen < sizeof(*out_resp)) {
        memset(out_resp, 0, sizeof(*out_resp));
        return -EBADMSG;
    }
    return 0;
}

int dijun_npu_client_infer_multi_dmabuf(dijun_npu_client_t *cli,
                                        uint32_t model_handle,
                                        const int *in_fds,
                                        const struct dijun_npu_tensor_desc *in_descs,
                                        uint32_t num_inputs,
                                        const int *out_fds,
                                        const struct dijun_npu_tensor_desc *out_descs,
                                        uint32_t num_outputs,
                                        uint32_t perf_level,
                                        uint32_t flags,
                                        struct dijun_npu_infer_v2_resp *out_resp)
{
    if (out_resp) memset(out_resp, 0, sizeof(*out_resp));
    if (!cli || !in_fds || !in_descs || !out_fds || !out_descs || !out_resp) return -EINVAL;
    if (model_handle == 0u) return -EINVAL;
    if (num_inputs == 0u || num_inputs > DIJUN_NPU_MAX_IN_TENSORS) return -EINVAL;
    if (num_outputs == 0u || num_outputs > DIJUN_NPU_MAX_OUT_TENSORS) return -EINVAL;

    struct dijun_npu_infer_v2_req ireq;
    memset(&ireq, 0, sizeof(ireq));
    ireq.model_handle = model_handle;
    ireq.num_inputs = num_inputs;
    ireq.num_outputs = num_outputs;
    ireq.perf_level = perf_level;
    ireq.flags = flags;

    int send_fds[DIJUN_NPU_MAX_FDS];
    for (uint32_t i = 0; i < num_inputs; i++) {
        if (in_fds[i] < 0 || in_descs[i].bytes == 0u) return -EINVAL;
        ireq.inputs[i] = in_descs[i];
        send_fds[i] = in_fds[i];
    }
    for (uint32_t j = 0; j < num_outputs; j++) {
        if (out_fds[j] < 0 || out_descs[j].bytes == 0u) return -EINVAL;
        ireq.outputs[j] = out_descs[j];
        send_fds[num_inputs + j] = out_fds[j];
    }

    uint32_t rlen = 0u;
    pthread_mutex_lock(&cli->lock);
    int rc = npu_client_rpc_Locked(cli, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_INFER_DMABUF,
                                   &ireq, (uint32_t)sizeof(ireq),
                                   send_fds, (uint16_t)(num_inputs + num_outputs),
                                   out_resp, sizeof(*out_resp), &rlen);
    pthread_mutex_unlock(&cli->lock);
    if (rc != 0) {
        memset(out_resp, 0, sizeof(*out_resp));
        return (rc < 0) ? rc : -EIO;
    }
    if (rlen < sizeof(*out_resp) || out_resp->out_bytes_written == 0u) {
        memset(out_resp, 0, sizeof(*out_resp));
        return (rlen < sizeof(*out_resp)) ? -EBADMSG : -EIO;
    }
    return 0;
}

int dijun_npu_client_unload(dijun_npu_client_t *cli, uint32_t model_handle)
{
    if (!cli || model_handle == 0u) return -EINVAL;
    struct dijun_npu_unload_req ureq = { .model_handle = model_handle, .reserved = 0u };
    struct dijun_npu_unload_resp uresp;
    memset(&uresp, 0, sizeof(uresp));
    uint32_t rlen = 0u;
    pthread_mutex_lock(&cli->lock);
    int rc = npu_client_rpc_Locked(cli, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_UNLOAD_MODEL,
                                   &ureq, (uint32_t)sizeof(ureq),
                                   NULL, 0u, &uresp, sizeof(uresp), &rlen);
    pthread_mutex_unlock(&cli->lock);
    if (rc == 0 && uresp.unloaded != 1u) return -EIO;
    return rc;
}

int dijun_npu_client_set_freq(dijun_npu_client_t *cli,
                              uint32_t perf_level,
                              uint32_t freq_mhz,
                              uint32_t query_only,
                              struct dijun_npu_freq_resp *out_resp)
{
    if (out_resp) memset(out_resp, 0, sizeof(*out_resp));
    if (!cli || !out_resp) return -EINVAL;
    struct dijun_npu_freq_req freq_req = {
        .perf_level = perf_level,
        .freq_mhz = freq_mhz,
        .flags = query_only ? 1u : 0u,
        .reserved = 0u,
    };
    uint32_t rlen = 0u;
    pthread_mutex_lock(&cli->lock);
    int rc = npu_client_rpc_Locked(cli, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_SET_FREQ,
                                   &freq_req, (uint32_t)sizeof(freq_req),
                                   NULL, 0u, out_resp, sizeof(*out_resp), &rlen);
    pthread_mutex_unlock(&cli->lock);
    if (rc == 0 && rlen < sizeof(*out_resp)) return -EBADMSG;
    return rc;
}
