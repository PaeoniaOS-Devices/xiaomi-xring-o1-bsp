/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_codec_vdi.c - Pure OHOS Musl VPU Bridge v1/v2 Client + CB1 Helpers
 *
 * Task: W44-VPU-V2-IMPL (offline build)
 * Zero abort/assert/exit/fchmod/chmod/emutls, strict Unix Socket + SCM_RIGHTS.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_vpu_codec_vdi.h"
#include "../vpu_ipc/dijun_vpu_wire_io.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>

static pthread_mutex_t g_sock_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_sock_override[128];

__attribute__((used))
static const char g_dijun_vpu_vdi_build_tag[] = "dijun-vpu-vdi-w44-v2-20261127";
__attribute__((used))
static const char g_dijun_vpu_vdi_compat_tag[] = "dijun-vpu-vdi-w43-20261126";

void dijun_vpu_set_socket_override(const char *path)
{
    pthread_mutex_lock(&g_sock_mu);
    if (path && path[0]) {
        snprintf(g_sock_override, sizeof(g_sock_override), "%s", path);
    } else {
        g_sock_override[0] = '\0';
    }
    pthread_mutex_unlock(&g_sock_mu);
}

static void resolve_sock_path(const char *arg, char *out, size_t out_sz)
{
    if (arg && arg[0]) {
        snprintf(out, out_sz, "%s", arg);
        return;
    }
    const char *env = getenv("DIJUN_VPU_SOCKET");
    if (env && env[0]) {
        snprintf(out, out_sz, "%s", env);
        return;
    }
    pthread_mutex_lock(&g_sock_mu);
    if (g_sock_override[0]) {
        snprintf(out, out_sz, "%s", g_sock_override);
    } else {
        snprintf(out, out_sz, "%s", DIJUN_VPU_SOCKET_PATH);
    }
    pthread_mutex_unlock(&g_sock_mu);
}

int dijun_vpu_client_connect(struct dijun_vpu_client *cli, const char *path)
{
    if (!cli) return -EINVAL;
    memset(cli, 0, sizeof(*cli));
    cli->sock_fd = -1;
    cli->next_req_id = 1u;
    resolve_sock_path(path, cli->sock_path, sizeof(cli->sock_path));
    if (strlen(cli->sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -ENAMETOOLONG;
    }

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", cli->sock_path);
    if (connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    cli->sock_fd = fd;
    return 0;
}

void dijun_vpu_client_close(struct dijun_vpu_client *cli)
{
    if (!cli) return;
    if (cli->sock_fd >= 0) {
        close(cli->sock_fd);
        cli->sock_fd = -1;
    }
}

static int client_rpc_ver(struct dijun_vpu_client *cli, uint16_t ver, uint16_t opcode,
                          const void *req_pl, uint32_t req_len,
                          const int *send_fds, uint16_t send_nfds,
                          void *resp_pl, size_t resp_cap, uint32_t *out_resp_len,
                          int *recv_fds, uint16_t *out_recv_nfds)
{
    if (!cli || cli->sock_fd < 0) return -ENOTCONN;
    uint32_t rid = cli->next_req_id++;
    if (cli->next_req_id == 0u) cli->next_req_id = 1u;

    struct dijun_vpu_hdr h;
    dijun_vpu_hdr_init_ver(&h, ver, DIJUN_VPU_MSG_REQ, opcode, rid, send_nfds, req_len, 0);
    int rc = dijun_vpu_send_msg(cli->sock_fd, &h, req_pl, send_fds, send_nfds);
    if (rc != 0) return rc;

    struct dijun_vpu_hdr rh;
    uint8_t raw[DIJUN_VPU_MAX_PAYLOAD];
    uint16_t rnfds = 0u;
    int rfds[DIJUN_VPU_MAX_FDS];
    for (size_t i = 0u; i < DIJUN_VPU_MAX_FDS; i++) rfds[i] = -1;

    rc = dijun_vpu_recv_msg(cli->sock_fd, &rh, raw, sizeof(raw), rfds, &rnfds);
    if (rc != 0) return rc;

    if (rh.msg_type != DIJUN_VPU_MSG_RESP || rh.req_id != rid) {
        for (uint16_t i = 0u; i < rnfds; i++) if (rfds[i] >= 0) close(rfds[i]);
        return -EPROTO;
    }
    if (rh.status != 0) {
        if (rh.status == -ESHUTDOWN && rh.payload_len > 0u &&
            rh.payload_len <= resp_cap && resp_pl != NULL) {
            memcpy(resp_pl, raw, rh.payload_len);
            if (out_resp_len) *out_resp_len = rh.payload_len;
        }
        for (uint16_t i = 0u; i < rnfds; i++) if (rfds[i] >= 0) close(rfds[i]);
        return rh.status;
    }
    if (rh.payload_len > resp_cap) {
        for (uint16_t i = 0u; i < rnfds; i++) if (rfds[i] >= 0) close(rfds[i]);
        return -EMSGSIZE;
    }
    if (rh.payload_len > 0u && resp_pl) {
        memcpy(resp_pl, raw, rh.payload_len);
    }
    if (out_resp_len) *out_resp_len = rh.payload_len;
    if (recv_fds && out_recv_nfds) {
        for (uint16_t i = 0u; i < rnfds; i++) recv_fds[i] = rfds[i];
        *out_recv_nfds = rnfds;
    } else {
        for (uint16_t i = 0u; i < rnfds; i++) if (rfds[i] >= 0) close(rfds[i]);
    }
    return 0;
}

int dijun_vpu_client_probe(struct dijun_vpu_client *cli, struct dijun_vpu_probe_resp *out)
{
    if (!out) return -EINVAL;
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER, DIJUN_VPU_OP_PROBE, NULL, 0u, NULL, 0u,
                            out, sizeof(*out), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    return (rlen == sizeof(*out)) ? 0 : -EPROTO;
}

int dijun_vpu_client_query_caps(struct dijun_vpu_client *cli,
                                struct dijun_vpu_probe_resp_v2 *out)
{
    if (!out) return -EINVAL;
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER_V2, DIJUN_VPU_OP_QUERY_CAPS, NULL, 0u, NULL, 0u,
                            out, sizeof(*out), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    return (rlen == sizeof(*out)) ? 0 : -EPROTO;
}

int dijun_vpu_client_alloc_dmabuf_ex(struct dijun_vpu_client *cli, uint32_t size,
                                     int *out_fd, uint32_t *out_heap_used)
{
    if (!out_fd) return -EINVAL;
    *out_fd = -1;
    if (out_heap_used) *out_heap_used = DIJUN_VPU_HEAP_NONE;
    struct dijun_vpu_alloc_req req = { .size = size, .flags = 0u, .alignment = 4096u, .reserved = 0u };
    struct dijun_vpu_alloc_resp resp;
    memset(&resp, 0, sizeof(resp));
    uint32_t rlen = 0u;
    int rfds[DIJUN_VPU_MAX_FDS];
    uint16_t rnfds = 0u;
    for (size_t i = 0u; i < DIJUN_VPU_MAX_FDS; i++) rfds[i] = -1;

    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER, DIJUN_VPU_OP_ALLOC_DMABUF,
                            &req, sizeof(req), NULL, 0u,
                            &resp, sizeof(resp), &rlen, rfds, &rnfds);
    if (rc != 0) return rc;
    if (rlen != sizeof(resp) || rnfds != 1u || rfds[0] < 0) {
        for (uint16_t i = 0u; i < rnfds; i++) if (rfds[i] >= 0) close(rfds[i]);
        return -EPROTO;
    }
    *out_fd = rfds[0];
    if (out_heap_used) *out_heap_used = resp.heap_used;
    return 0;
}

int dijun_vpu_client_alloc_dmabuf(struct dijun_vpu_client *cli, uint32_t size, int *out_fd)
{
    return dijun_vpu_client_alloc_dmabuf_ex(cli, size, out_fd, NULL);
}

int dijun_vpu_client_create_session(struct dijun_vpu_client *cli,
                                    const struct dijun_vpu_create_req *req,
                                    struct dijun_vpu_create_resp *resp)
{
    if (!req || !resp) return -EINVAL;
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER, DIJUN_VPU_OP_CREATE_SESSION,
                            req, sizeof(*req), NULL, 0u,
                            resp, sizeof(*resp), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    return (rlen == sizeof(*resp)) ? 0 : -EPROTO;
}

int dijun_vpu_client_create_session_v2(struct dijun_vpu_client *cli,
                                       const struct dijun_vpu_create_req_v2 *req,
                                       struct dijun_vpu_create_resp_v2 *resp)
{
    if (!req || !resp) return -EINVAL;
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER_V2, DIJUN_VPU_OP_CREATE_SESSION,
                            req, sizeof(*req), NULL, 0u,
                            resp, sizeof(*resp), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    return (rlen == sizeof(*resp)) ? 0 : -EPROTO;
}

int dijun_vpu_client_reg_out_buf(struct dijun_vpu_client *cli,
                                 const struct dijun_vpu_reg_buf_req *req,
                                 int dmabuf_fd,
                                 struct dijun_vpu_reg_buf_resp *resp)
{
    if (!req || dmabuf_fd < 0) return -EINVAL;
    struct dijun_vpu_reg_buf_resp local_resp;
    uint32_t rlen = 0u;
    int fds[1] = { dmabuf_fd };
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER_V2, DIJUN_VPU_OP_REG_OUT_BUF,
                            req, sizeof(*req), fds, 1u,
                            &local_resp, sizeof(local_resp), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    if (rlen != sizeof(local_resp)) return -EPROTO;
    if (resp) *resp = local_resp;
    return 0;
}

int dijun_vpu_client_return_out_buf(struct dijun_vpu_client *cli,
                                    uint32_t session_id, uint32_t pool_gen, uint32_t buf_id)
{
    struct dijun_vpu_return_buf_req req = {
        .session_id = session_id,
        .pool_gen = pool_gen,
        .buf_id = buf_id,
        .flags = 0u,
    };
    struct dijun_vpu_return_buf_resp resp;
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER_V2, DIJUN_VPU_OP_RETURN_OUT_BUF,
                            &req, sizeof(req), NULL, 0u,
                            &resp, sizeof(resp), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    return (rlen == sizeof(resp)) ? 0 : -EPROTO;
}

int dijun_vpu_client_unreg_out_pool(struct dijun_vpu_client *cli,
                                    uint32_t session_id, uint32_t pool_gen,
                                    struct dijun_vpu_unreg_pool_resp *resp)
{
    struct dijun_vpu_unreg_pool_req req = { .session_id = session_id, .pool_gen = pool_gen };
    struct dijun_vpu_unreg_pool_resp local_resp;
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER_V2, DIJUN_VPU_OP_UNREG_OUT_POOL,
                            &req, sizeof(req), NULL, 0u,
                            &local_resp, sizeof(local_resp), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    if (rlen != sizeof(local_resp)) return -EPROTO;
    if (resp) *resp = local_resp;
    return 0;
}

int dijun_vpu_client_process_frame(struct dijun_vpu_client *cli,
                                   const struct dijun_vpu_process_req *req,
                                   int in_fd, int out_fd,
                                   struct dijun_vpu_process_resp *resp)
{
    if (!req || !resp || in_fd < 0 || out_fd < 0) return -EINVAL;
    int fds[2] = { in_fd, out_fd };
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER, DIJUN_VPU_OP_PROCESS_FRAME,
                            req, sizeof(*req), fds, 2u,
                            resp, sizeof(*resp), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    return (rlen == sizeof(*resp)) ? 0 : -EPROTO;
}

int dijun_vpu_client_process_frame_v2(struct dijun_vpu_client *cli,
                                      const struct dijun_vpu_process_req_v2 *req,
                                      int in_fd, int out_fd,
                                      struct dijun_vpu_process_resp_v2 *resp,
                                      uint8_t *out_rpu, uint32_t rpu_cap)
{
    if (!req || !resp) return -EINVAL;
    int fds[2];
    uint16_t nfds = 0u;
    if (in_fd >= 0) fds[nfds++] = in_fd;
    if (out_fd >= 0) fds[nfds++] = out_fd;

    uint8_t raw[sizeof(struct dijun_vpu_process_resp_v2) + DIJUN_VPU_MAX_RPU_BYTES];
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER_V2, DIJUN_VPU_OP_PROCESS_FRAME,
                            req, sizeof(*req), (nfds > 0u) ? fds : NULL, nfds,
                            raw, sizeof(raw), &rlen, NULL, NULL);
    if (rc != 0) {
        if (rc == -ESHUTDOWN && rlen >= sizeof(*resp)) {
            memcpy(resp, raw, sizeof(*resp));
        }
        return rc;
    }
    if (rlen < sizeof(*resp)) return -EPROTO;
    memcpy(resp, raw, sizeof(*resp));
    if (resp->rpu_len > 0u && sizeof(*resp) + resp->rpu_len <= rlen) {
        if (out_rpu && rpu_cap > 0u) {
            uint32_t cpy = (resp->rpu_len <= rpu_cap) ? resp->rpu_len : rpu_cap;
            memcpy(out_rpu, raw + sizeof(*resp), cpy);
        }
    } else {
        resp->rpu_len = 0u;
    }
    return 0;
}

int dijun_vpu_client_flush_session(struct dijun_vpu_client *cli, uint32_t session_id, uint32_t port_mask)
{
    struct dijun_vpu_flush_req req = { .session_id = session_id, .port_mask = port_mask };
    struct dijun_vpu_flush_resp resp;
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER, DIJUN_VPU_OP_FLUSH_SESSION,
                            &req, sizeof(req), NULL, 0u,
                            &resp, sizeof(resp), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    return (rlen == sizeof(resp)) ? 0 : -EPROTO;
}

int dijun_vpu_client_drain_eos(struct dijun_vpu_client *cli,
                               const struct dijun_vpu_process_req *req,
                               int out_fd,
                               struct dijun_vpu_process_resp *resp)
{
    if (!req || !resp || out_fd < 0) return -EINVAL;
    int fds[1] = { out_fd };
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER, DIJUN_VPU_OP_DRAIN_EOS,
                            req, sizeof(*req), fds, 1u,
                            resp, sizeof(*resp), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    return (rlen == sizeof(*resp)) ? 0 : -EPROTO;
}

int dijun_vpu_client_drain_eos_v2(struct dijun_vpu_client *cli,
                                  const struct dijun_vpu_process_req_v2 *req,
                                  int out_fd,
                                  struct dijun_vpu_process_resp_v2 *resp,
                                  uint8_t *out_rpu, uint32_t rpu_cap)
{
    if (!req || !resp) return -EINVAL;
    int fds[1];
    uint16_t nfds = 0u;
    if (out_fd >= 0) fds[nfds++] = out_fd;

    uint8_t raw[sizeof(struct dijun_vpu_process_resp_v2) + DIJUN_VPU_MAX_RPU_BYTES];
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER_V2, DIJUN_VPU_OP_DRAIN_EOS,
                            req, sizeof(*req), (nfds > 0u) ? fds : NULL, nfds,
                            raw, sizeof(raw), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    if (rlen < sizeof(*resp)) return -EPROTO;
    memcpy(resp, raw, sizeof(*resp));
    if (resp->rpu_len > 0u && sizeof(*resp) + resp->rpu_len <= rlen) {
        if (out_rpu && rpu_cap > 0u) {
            uint32_t cpy = (resp->rpu_len <= rpu_cap) ? resp->rpu_len : rpu_cap;
            memcpy(out_rpu, raw + sizeof(*resp), cpy);
        }
    } else {
        resp->rpu_len = 0u;
    }
    return 0;
}

int dijun_vpu_client_set_dyn_hdr_rpu(struct dijun_vpu_client *cli,
                                  uint32_t session_id, uint8_t profile,
                                  int verify_crc,
                                  const uint8_t *rpu_buf, uint32_t rpu_len,
                                  struct dijun_vpu_set_dyn_hdr_rpu_resp *resp)
{
    if (!cli || !rpu_buf || rpu_len == 0u || rpu_len > DIJUN_VPU_MAX_RPU_BYTES) {
        return -EINVAL;
    }
    uint8_t req_buf[sizeof(struct dijun_vpu_set_dyn_hdr_rpu_req) + DIJUN_VPU_MAX_RPU_BYTES];
    struct dijun_vpu_set_dyn_hdr_rpu_req req = {
        .session_id = session_id,
        .profile = (uint32_t)profile,
        .verify_crc = verify_crc ? 1u : 0u,
        .rpu_len = rpu_len,
    };
    memcpy(req_buf, &req, sizeof(req));
    memcpy(req_buf + sizeof(req), rpu_buf, rpu_len);

    struct dijun_vpu_set_dyn_hdr_rpu_resp local_resp;
    memset(&local_resp, 0, sizeof(local_resp));
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER_V2, DIJUN_VPU_OP_SET_DYN_HDR_RPU,
                            req_buf, (uint32_t)(sizeof(req) + rpu_len), NULL, 0u,
                            &local_resp, sizeof(local_resp), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    if (rlen != sizeof(local_resp)) return -EPROTO;
    if (resp) *resp = local_resp;
    return 0;
}

int dijun_vpu_client_query_thermal(struct dijun_vpu_client *cli,
                                   uint32_t session_id,
                                   struct dijun_vpu_thermal_state_resp *out)
{
    if (!cli || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER_V2, DIJUN_VPU_OP_QUERY_THERMAL,
                            &session_id, sizeof(session_id), NULL, 0u,
                            out, sizeof(*out), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    return (rlen == sizeof(*out)) ? 0 : -EPROTO;
}

int dijun_vpu_client_destroy_session(struct dijun_vpu_client *cli, uint32_t session_id)
{
    struct dijun_vpu_destroy_req req = { .session_id = session_id, .reserved = 0u };
    struct dijun_vpu_destroy_resp resp;
    uint32_t rlen = 0u;
    int rc = client_rpc_ver(cli, DIJUN_VPU_PROTO_VER, DIJUN_VPU_OP_DESTROY_SESSION,
                            &req, sizeof(req), NULL, 0u,
                            &resp, sizeof(resp), &rlen, NULL, NULL);
    if (rc != 0) return rc;
    return (rlen == sizeof(resp)) ? 0 : -EPROTO;
}

int dijun_vpu_probe_host(struct dijun_vpu_probe_resp *out)
{
    if (!out) return -EINVAL;
    struct dijun_vpu_client cli;
    if (dijun_vpu_client_connect(&cli, NULL) == 0) {
        int rc = dijun_vpu_client_probe(&cli, out);
        dijun_vpu_client_close(&cli);
        if (rc == 0) return 0;
    }
    return dijun_vpu_probe_hw(NULL, out);
}

/* Matches `dijun_cb1_dyn_hdr.h::dijun_cb1_unpack_p010`: MSB-aligned 16-bit P010 -> 10-bit codes [0..1023] */
int dijun_vpu_unpack_p010_msb_to_u16(const uint16_t *p010_y, const uint16_t *p010_uv,
                                     uint32_t width, uint32_t height, uint32_t stride_bytes,
                                     uint16_t *out_y, uint16_t *out_cb, uint16_t *out_cr)
{
    if (!p010_y || !p010_uv || !out_y || !out_cb || !out_cr ||
        width < 2u || height < 2u || (width & 1u) != 0u || (height & 1u) != 0u) {
        return -EINVAL;
    }
    uint32_t stride_u16 = (stride_bytes >= width * 2u) ? (stride_bytes / 2u) : width;
    for (uint32_t y = 0u; y < height; y++) {
        const uint16_t *sr = p010_y + (size_t)y * stride_u16;
        uint16_t *dr = out_y + (size_t)y * width;
        for (uint32_t x = 0u; x < width; x++) {
            dr[x] = (uint16_t)((sr[x] >> 6) & 0x3FFu);
        }
    }
    uint32_t cw = width / 2u;
    uint32_t ch = height / 2u;
    for (uint32_t y = 0u; y < ch; y++) {
        const uint16_t *sr = p010_uv + (size_t)y * stride_u16;
        uint16_t *dcb = out_cb + (size_t)y * cw;
        uint16_t *dcr = out_cr + (size_t)y * cw;
        for (uint32_t x = 0u; x < cw; x++) {
            dcb[x] = (uint16_t)((sr[x * 2u] >> 6) & 0x3FFu);
            dcr[x] = (uint16_t)((sr[x * 2u + 1u] >> 6) & 0x3FFu);
        }
    }
    return 0;
}

static int32_t jpeg_init_stub(void) { return 0; }
static int32_t jpeg_deinit_stub(void) { return 0; }
static int32_t jpeg_alloc_stub(void **buf, uint32_t sz)
{
    (void)buf;
    (void)sz;
    return DIJUN_HDF_ERR_NOT_SUPPORT;
}
static int32_t jpeg_free_stub(void *buf)
{
    (void)buf;
    return 0;
}
static int32_t jpeg_decode_stub(void *in_b, void *out_b, const void *info)
{
    (void)in_b;
    (void)out_b;
    (void)info;
    return DIJUN_HDF_ERR_NOT_SUPPORT;
}
static int32_t jpeg_power_stub(void) { return 0; }

static struct CodecJpegHwi g_jpeg_hwi = {
    .JpegInit = jpeg_init_stub,
    .JpegDeInit = jpeg_deinit_stub,
    .AllocateInBuffer = jpeg_alloc_stub,
    .FreeInBuffer = jpeg_free_stub,
    .DoDecode = jpeg_decode_stub,
    .NotifyPowerOn = jpeg_power_stub,
};

struct CodecJpegHwi *GetCodecJpegHwi(void)
{
    return &g_jpeg_hwi;
}

int dijun_vpu_vdi_get_engine_status(char *out_buf, size_t out_cap)
{
    dijun_vpu_oss_ctx_t *ctx = dijun_vpu_oss_global_ctx();
    if (!ctx || !out_buf || out_cap == 0u) return -EINVAL;
    struct dijun_vpu_oss_telemetry tel;
    int rc = dijun_vpu_oss_ctx_get_telemetry(ctx, &tel);
    if (rc != 0) return rc;
    return dijun_vpu_oss_format_status(&tel, out_buf, out_cap, NULL);
}

static int check_still_oss_gate(dijun_vpu_oss_ctx_t **out_ctx)
{
    dijun_vpu_oss_ctx_t *ctx = dijun_vpu_oss_global_ctx();
    if (!ctx) return -ENOMEM;
    struct dijun_vpu_engine_config cfg;
    int rc = dijun_vpu_oss_ctx_get_config(ctx, &cfg);
    if (rc != 0) return rc;
    if (dijun_vpu_oss_select_still_route(&cfg) != DIJUN_VPU_ROUTE_OSS) {
        return -ENOTSUP; /* Default stock mode preserves legacy disabled still-image HDI */
    }
    *out_ctx = ctx;
    return 0;
}

int dijun_vpu_vdi_still_jpeg_decode(const uint8_t *jpeg_data, size_t jpeg_len,
                                    const struct dijun_vpu_oss_jpeg_dec_req *req,
                                    uint8_t **out_pix, size_t *out_pix_len,
                                    struct dijun_vpu_oss_jpeg_dec_meta *out_meta)
{
    dijun_vpu_oss_ctx_t *ctx = NULL;
    int rc = check_still_oss_gate(&ctx);
    if (rc != 0) return rc;
    return dijun_vpu_oss_jpeg_decode(ctx, jpeg_data, jpeg_len, req, out_pix, out_pix_len, out_meta);
}

int dijun_vpu_vdi_still_jpeg_encode(const uint8_t *raw_in, size_t raw_in_len,
                                    const struct dijun_vpu_oss_jpeg_enc_req *req,
                                    uint8_t **out_jpeg, size_t *out_jpeg_len,
                                    struct dijun_vpu_oss_jpeg_enc_meta *out_meta)
{
    dijun_vpu_oss_ctx_t *ctx = NULL;
    int rc = check_still_oss_gate(&ctx);
    if (rc != 0) return rc;
    return dijun_vpu_oss_jpeg_encode(ctx, raw_in, raw_in_len, req, out_jpeg, out_jpeg_len, out_meta);
}

int dijun_vpu_vdi_still_heif_decode(const uint8_t *heif_data, size_t heif_len,
                                    const struct dijun_vpu_oss_heif_dec_req *req,
                                    uint8_t **out_pix, size_t *out_pix_len,
                                    struct dijun_vpu_oss_heif_dec_meta *out_meta)
{
    dijun_vpu_oss_ctx_t *ctx = NULL;
    int rc = check_still_oss_gate(&ctx);
    if (rc != 0) return rc;
    return dijun_vpu_oss_heif_decode(ctx, heif_data, heif_len, req, out_pix, out_pix_len, out_meta);
}

int dijun_vpu_vdi_still_heif_encode(const uint8_t *raw_in, size_t raw_in_len,
                                    const struct dijun_vpu_oss_heif_enc_req *req,
                                    uint8_t **out_heif, size_t *out_heif_len,
                                    struct dijun_vpu_oss_heif_enc_meta *out_meta)
{
    dijun_vpu_oss_ctx_t *ctx = NULL;
    int rc = check_still_oss_gate(&ctx);
    if (rc != 0) return rc;
    return dijun_vpu_oss_heif_encode(ctx, raw_in, raw_in_len, req, out_heif, out_heif_len, out_meta);
}

void dijun_vpu_vdi_still_free(void *ptr)
{
    dijun_vpu_oss_buffer_free(ptr);
}
