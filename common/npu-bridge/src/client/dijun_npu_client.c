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
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_NPU_DEFAULT_CONNECT_TIMEOUT_MS 2000u
#define DIJUN_NPU_DEFAULT_RPC_TIMEOUT_MS     5000u
#define DIJUN_NPU_MIN_TIMEOUT_MS             20u
#define DIJUN_NPU_MAX_TIMEOUT_MS             60000u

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
    pthread_mutex_t state_lock;
    pthread_cond_t  state_cv;   /* CLOCK_MONOTONIC condvar for bounded IO turn + close drain */
    int             io_busy;
    int             sock_fd;
    int             cancel_pipe[2];
    int             closing;
    uint32_t        in_flight;
    uint32_t        next_req_id;
    uint32_t        rpc_timeout_ms;
    char            sock_path[108];
};

static pthread_mutex_t g_sock_override_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_sock_override[108] = {0};
static uint32_t g_connect_timeout_override_ms = 0u;

static uint32_t npu_clamp_timeout_ms(uint32_t ms, uint32_t def_ms)
{
    if (ms == 0u) return def_ms;
    if (ms < DIJUN_NPU_MIN_TIMEOUT_MS) return DIJUN_NPU_MIN_TIMEOUT_MS;
    if (ms > DIJUN_NPU_MAX_TIMEOUT_MS) return DIJUN_NPU_MAX_TIMEOUT_MS;
    return ms;
}

static uint32_t npu_resolve_timeout_ms(const char *env_name, uint32_t override_ms, uint32_t def_ms)
{
    if (override_ms != 0u) return npu_clamp_timeout_ms(override_ms, def_ms);
    const char *env_v = getenv(env_name);
    if (env_v && env_v[0]) {
        char *endp = NULL;
        unsigned long parsed = strtoul(env_v, &endp, 10);
        if (endp && endp != env_v && *endp == '\0' && parsed > 0ul && parsed <= DIJUN_NPU_MAX_TIMEOUT_MS) {
            return npu_clamp_timeout_ms((uint32_t)parsed, def_ms);
        }
    }
    return def_ms;
}

void dijun_npu_client_set_connect_timeout_ms(uint32_t timeout_ms)
{
    pthread_mutex_lock(&g_sock_override_lock);
    g_connect_timeout_override_ms = timeout_ms;
    pthread_mutex_unlock(&g_sock_override_lock);
}

int dijun_npu_client_set_rpc_timeout_ms(dijun_npu_client_t *cli, uint32_t timeout_ms)
{
    if (!cli) return -EINVAL;
    pthread_mutex_lock(&cli->state_lock);
    cli->rpc_timeout_ms = npu_clamp_timeout_ms(timeout_ms, DIJUN_NPU_DEFAULT_RPC_TIMEOUT_MS);
    pthread_mutex_unlock(&cli->state_lock);
    return 0;
}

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

static int npu_client_rpc(dijun_npu_client_t *cli,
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
    if (!cli) return -EINVAL;

    int sfd = -1;
    int cancel_rfd = -1;
    uint32_t timeout_ms = DIJUN_NPU_DEFAULT_RPC_TIMEOUT_MS;
    int owns_io = 0;

    pthread_mutex_lock(&cli->state_lock);
    if (__atomic_load_n(&cli->closing, __ATOMIC_ACQUIRE) != 0) {
        pthread_mutex_unlock(&cli->state_lock);
        return -ECANCELED;
    }
    if (cli->sock_fd < 0) {
        pthread_mutex_unlock(&cli->state_lock);
        return -ENOTCONN;
    }
    timeout_ms = cli->rpc_timeout_ms;

    /* P1-12: Capture absolute CLOCK_MONOTONIC deadline BEFORE waiting for IO turn
     * so queueing behind a prior in-flight RPC is strictly counted inside rpc_timeout_ms. */
    struct timespec dl_ts;
    memset(&dl_ts, 0, sizeof(dl_ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &dl_ts);
    uint64_t total_ns = (uint64_t)dl_ts.tv_nsec + (uint64_t)(timeout_ms % 1000u) * 1000000ULL;
    dl_ts.tv_sec += (time_t)(timeout_ms / 1000u) + (time_t)(total_ns / 1000000000ULL);
    dl_ts.tv_nsec = (long)(total_ns % 1000000000ULL);
    uint64_t deadline_ms = (uint64_t)dl_ts.tv_sec * 1000ULL + (uint64_t)(dl_ts.tv_nsec / 1000000L);

    cli->in_flight++;
    while (cli->io_busy && __atomic_load_n(&cli->closing, __ATOMIC_ACQUIRE) == 0) {
        int wrc = pthread_cond_timedwait(&cli->state_cv, &cli->state_lock, &dl_ts);
        if (wrc == ETIMEDOUT) {
            break;
        }
    }

    int rc = 0;
    if (__atomic_load_n(&cli->closing, __ATOMIC_ACQUIRE) != 0) {
        rc = -ECANCELED;
    } else if (cli->io_busy) {
        rc = -ETIMEDOUT;
    } else {
        cli->io_busy = 1;
        owns_io = 1;
        sfd = cli->sock_fd;
        cancel_rfd = cli->cancel_pipe[0];
    }
    pthread_mutex_unlock(&cli->state_lock);

    if (owns_io) {
        uint64_t now_ms = dijun_npu_mono_ms();
        if (__atomic_load_n(&cli->closing, __ATOMIC_ACQUIRE) != 0) {
            rc = -ECANCELED;
        } else if (now_ms >= deadline_ms) {
            rc = -ETIMEDOUT;
        } else {
            uint32_t rid = ++cli->next_req_id;
            if (rid == 0u) rid = ++cli->next_req_id;
            uint64_t rem64 = deadline_ms - now_ms;
            uint32_t rem_ms = (rem64 > 60000ULL) ? 60000u : (uint32_t)rem64;
            if (rem_ms == 0u) rem_ms = 1u;

            struct dijun_npu_hdr shdr;
            dijun_npu_hdr_init(&shdr, msg_type, opcode, rid, nfds, req_len, 0);
            rc = dijun_npu_send_msg_timed(sfd, &shdr, req_payload, fds, nfds,
                                          rem_ms, cancel_rfd);
            if (rc == 0) {
                for (;;) {
                    if (__atomic_load_n(&cli->closing, __ATOMIC_ACQUIRE) != 0) {
                        rc = -ECANCELED;
                        break;
                    }
                    now_ms = dijun_npu_mono_ms();
                    if (now_ms >= deadline_ms) {
                        rc = -ETIMEDOUT;
                        break;
                    }
                    rem64 = deadline_ms - now_ms;
                    rem_ms = (rem64 > 60000ULL) ? 60000u : (uint32_t)rem64;
                    if (rem_ms == 0u) rem_ms = 1u;

                    struct dijun_npu_hdr rhdr;
                    uint16_t r_nfds = 0u;
                    int rrc = dijun_npu_recv_msg_timed_ex(sfd, &rhdr, resp_payload, resp_cap,
                                                          NULL, &r_nfds, rem_ms, cancel_rfd,
                                                          1, rid);
                    if (rrc == 1) {
                        /* Stale late reply (even with payload > resp_cap) drained; keep waiting */
                        continue;
                    }
                    if (rrc != 0) {
                        rc = rrc;
                        break;
                    }
                    if (rhdr.req_id != rid || rhdr.opcode != opcode) {
                        rc = -EPROTO;
                        break;
                    }
                    if (out_resp_len) *out_resp_len = rhdr.payload_len;
                    rc = rhdr.status;
                    break;
                }
            }
        }
    }

    pthread_mutex_lock(&cli->state_lock);
    if (owns_io) cli->io_busy = 0;
    if (cli->in_flight > 0u) cli->in_flight--;
    pthread_cond_broadcast(&cli->state_cv);
    pthread_mutex_unlock(&cli->state_lock);
    return rc;
}

int dijun_npu_client_open(const char *sock_path, dijun_npu_client_t **out_cli)
{
    if (!out_cli) return -EINVAL;
    *out_cli = NULL;

    char path[108];
    npu_resolve_socket_path(sock_path, path);

    pthread_mutex_lock(&g_sock_override_lock);
    uint32_t conn_ovr = g_connect_timeout_override_ms;
    pthread_mutex_unlock(&g_sock_override_lock);
    uint32_t conn_timeout_ms = npu_resolve_timeout_ms(
        "DIJUN_NPU_CONNECT_TIMEOUT_MS", conn_ovr, DIJUN_NPU_DEFAULT_CONNECT_TIMEOUT_MS);

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -errno;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

    uint64_t conn_deadline_ms = dijun_npu_mono_ms() + (uint64_t)conn_timeout_ms;
    int crc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (crc != 0) {
        int ce = errno;
        if (ce == EINPROGRESS || ce == EAGAIN || ce == EINTR) {
            int prc = dijun_npu_poll_wait(fd, POLLOUT, -1, 1, conn_deadline_ms);
            if (prc != 0) {
                close(fd);
                return prc;
            }
            int so_err = 0;
            socklen_t so_len = sizeof(so_err);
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

    int cpipe[2] = { -1, -1 };
    if (pipe2(cpipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        int pe = -errno;
        close(fd);
        return pe;
    }

    dijun_npu_client_t *cli = (dijun_npu_client_t *)calloc(1u, sizeof(*cli));
    if (!cli) {
        close(cpipe[0]);
        close(cpipe[1]);
        close(fd);
        return -ENOMEM;
    }
    if (pthread_mutex_init(&cli->state_lock, NULL) != 0) {
        close(cpipe[0]);
        close(cpipe[1]);
        close(fd);
        free(cli);
        return -ENOMEM;
    }
    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) != 0) {
        pthread_mutex_destroy(&cli->state_lock);
        close(cpipe[0]);
        close(cpipe[1]);
        close(fd);
        free(cli);
        return -ENOMEM;
    }
    int clk_rc = pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    int cv_rc = (clk_rc == 0) ? pthread_cond_init(&cli->state_cv, &cattr) : -1;
    pthread_condattr_destroy(&cattr);
    if (cv_rc != 0) {
        pthread_mutex_destroy(&cli->state_lock);
        close(cpipe[0]);
        close(cpipe[1]);
        close(fd);
        free(cli);
        return -ENOMEM;
    }
    cli->io_busy = 0;
    cli->sock_fd = fd;
    cli->cancel_pipe[0] = cpipe[0];
    cli->cancel_pipe[1] = cpipe[1];
    cli->closing = 0;
    cli->in_flight = 0u;
    cli->next_req_id = 0u;
    cli->rpc_timeout_ms = npu_resolve_timeout_ms(
        "DIJUN_NPU_RPC_TIMEOUT_MS", 0u, DIJUN_NPU_DEFAULT_RPC_TIMEOUT_MS);
    snprintf(cli->sock_path, sizeof(cli->sock_path), "%s", path);
    *out_cli = cli;
    return 0;
}

void dijun_npu_client_close(dijun_npu_client_t *cli)
{
    if (!cli) return;

    /* 1. Mark closing under lightweight state_lock and wake queued IO waiters immediately */
    pthread_mutex_lock(&cli->state_lock);
    __atomic_store_n(&cli->closing, 1, __ATOMIC_RELEASE);
    pthread_cond_broadcast(&cli->state_cv);
    int cwfd = cli->cancel_pipe[1];
    int sfd = cli->sock_fd;
    pthread_mutex_unlock(&cli->state_lock);

    /* 2. Lock-free cancel wakeup: signal cancel_pipe and shutdown socket outside locks */
    if (cwfd >= 0) {
        uint8_t b = 1u;
        ssize_t wr = write(cwfd, &b, sizeof(b));
        (void)wr;
    }
    if (sfd >= 0) {
        (void)shutdown(sfd, SHUT_RDWR);
    }

    /* 3. Wait until all in-flight RPCs exit before closing fds or destroying locks */
    pthread_mutex_lock(&cli->state_lock);
    while (cli->in_flight > 0u) {
        pthread_cond_wait(&cli->state_cv, &cli->state_lock);
    }
    if (cli->sock_fd >= 0) {
        close(cli->sock_fd);
        cli->sock_fd = -1;
    }
    if (cli->cancel_pipe[0] >= 0) {
        close(cli->cancel_pipe[0]);
        cli->cancel_pipe[0] = -1;
    }
    if (cli->cancel_pipe[1] >= 0) {
        close(cli->cancel_pipe[1]);
        cli->cancel_pipe[1] = -1;
    }
    pthread_mutex_unlock(&cli->state_lock);

    pthread_cond_destroy(&cli->state_cv);
    pthread_mutex_destroy(&cli->state_lock);
    free(cli);
}

int dijun_npu_client_ping(dijun_npu_client_t *cli)
{
    if (!cli) return -EINVAL;
    return npu_client_rpc(cli, DIJUN_NPU_MSG_PING_PONG, 0u,
                          NULL, 0u, NULL, 0u, NULL, 0u, NULL);
}

int dijun_npu_client_probe(dijun_npu_client_t *cli, uint32_t force_reprobe,
                           struct dijun_npu_probe_resp *out_resp)
{
    if (out_resp) memset(out_resp, 0, sizeof(*out_resp));
    if (!cli || !out_resp) return -EINVAL;
    uint32_t rlen = 0u;
    int rc = npu_client_rpc(cli, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_PROBE_STATUS,
                            &force_reprobe, (uint32_t)sizeof(force_reprobe),
                            NULL, 0u, out_resp, sizeof(*out_resp), &rlen);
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
    int rc = npu_client_rpc(cli, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_EVAL_AIAWB_GATE,
                            req, (uint32_t)sizeof(*req),
                            NULL, 0u, out_resp, sizeof(*out_resp), &rlen);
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

    int rc = npu_client_rpc(cli, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_LOAD_MODEL,
                            &lreq, (uint32_t)sizeof(lreq),
                            nfds ? fd_arr : NULL, nfds,
                            out_resp, sizeof(*out_resp), &rlen);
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
    int rc = npu_client_rpc(cli, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_INFER_DMABUF,
                            &ireq, (uint32_t)sizeof(ireq),
                            send_fds, (uint16_t)(num_inputs + num_outputs),
                            out_resp, sizeof(*out_resp), &rlen);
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
    int rc = npu_client_rpc(cli, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_UNLOAD_MODEL,
                            &ureq, (uint32_t)sizeof(ureq),
                            NULL, 0u, &uresp, sizeof(uresp), &rlen);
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
    int rc = npu_client_rpc(cli, DIJUN_NPU_MSG_REQ, DIJUN_NPU_OP_SET_FREQ,
                            &freq_req, (uint32_t)sizeof(freq_req),
                            NULL, 0u, out_resp, sizeof(*out_resp), &rlen);
    if (rc == 0 && rlen < sizeof(*out_resp)) return -EBADMSG;
    return rc;
}
