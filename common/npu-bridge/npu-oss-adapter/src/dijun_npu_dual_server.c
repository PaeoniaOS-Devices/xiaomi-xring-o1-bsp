/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_npu_dual_server.c - Wire-compatible dijun_npu_bridge v1/v2
 * SOCK_SEQPACKET + SCM_RIGHTS server backed by libdijun_npu_oss_backend.
 *
 * Hardened invariants:
 *   - Zero SCM_RIGHTS fd leaks on short/zero/MSG_TRUNC/MSG_CTRUNC/bad packets.
 *   - Bounded idle_grace_ms timer releasing NPU power + /dev/hpc-cdev wakelock,
 *     then returning to 0 Hz poll(-1) for deep-sleep compliance.
 *   - 0660 socket bind (no world-writable 0666), SO_PEERCRED auth on OP_SET_MODE,
 *     and openat(O_DIRECTORY|O_NOFOLLOW) component traversal under model_root.
 *   - Joinable worker pool (zero detached UAF) with signal-masked workers.
 */
#define _GNU_SOURCE
#include "dijun_npu_dual_server.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define DIJUN_DUAL_MAX_CLIENTS 32

#define WORKER_FREE     0u
#define WORKER_RUNNING  1u
#define WORKER_FINISHED 2u
#define WORKER_JOINING  3u

struct dijun_npu_dual_wire_infer_v1_req {
    uint32_t model_handle;
    uint32_t in_bytes;
    uint32_t in_offset;
    uint32_t out_capacity;
    uint32_t out_offset;
    uint32_t flags;
};

struct dijun_npu_dual_wire_infer_v1_resp {
    uint32_t out_bytes_written;
    uint32_t latency_us;
    uint32_t zerocopy_mapped;
    uint32_t backend_hw;
};

struct dijun_npu_dual_server {
    struct dijun_npu_dual_ctx *dual;
    int                        listen_fd;
    bool                       adopted_fd;
    bool                       has_bound_st;
    struct stat                bound_st;
    char                       sock_path[108];
    char                       model_root[256];
    int                        wake_pipe[2];
    atomic_int                 stop_flag;
    atomic_int                 active_clients;
    pthread_mutex_t            cfd_lock;
    int                        client_fds[DIJUN_DUAL_MAX_CLIENTS];
    pthread_t                  worker_tids[DIJUN_DUAL_MAX_CLIENTS];
    uint8_t                    worker_state[DIJUN_DUAL_MAX_CLIENTS];
};

static void notify_wake_pipe(struct dijun_npu_dual_server *srv)
{
    uint8_t b = 1u;
    if (srv && srv->wake_pipe[1] >= 0) {
        ssize_t wrc = write(srv->wake_pipe[1], &b, 1u);
        (void)wrc;
    }
}

static int validate_server_path(const char *p)
{
    size_t len;
    if (!p || p[0] == '\0') return -EINVAL;
    len = strlen(p);
    if (len >= 256u) return -ENAMETOOLONG;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c < 0x20u || c == 0x7fu) return -EINVAL;
        if (c == '/' && i + 1u < len && p[i + 1u] == '/') return -EINVAL;
        if (c == '.' && i + 1u < len && p[i + 1u] == '.') {
            bool ps = (i == 0u || p[i - 1u] == '/');
            bool ns = (i + 2u == len || p[i + 2u] == '/');
            if (ps && ns) return -EPERM;
        }
    }
    return 0;
}

/* Open a strictly relative path beneath root_dir component-by-component with
 * O_NOFOLLOW on every directory and the final file (blocks symlink escapes). */
static int open_rel_under_root_nofollow(const char *root_dir, const char *rel)
{
    int dirfd;
    const char *p;

    if (!root_dir || root_dir[0] == '\0' || !rel || rel[0] == '\0') {
        return -EINVAL;
    }
    if (rel[0] == '/') {
        return -EPERM;
    }
    if (validate_server_path(rel) != 0) {
        return -EPERM;
    }

    dirfd = open(root_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        return -errno;
    }

    p = rel;
    for (;;) {
        const char *slash = strchr(p, '/');
        char comp[256];
        size_t clen = slash ? (size_t)(slash - p) : strlen(p);

        if (clen == 0u || clen >= sizeof(comp)) {
            close(dirfd);
            return -EINVAL;
        }
        if ((clen == 1u && p[0] == '.') ||
            (clen == 2u && p[0] == '.' && p[1] == '.')) {
            close(dirfd);
            return -EPERM;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';

        if (slash) {
            int next_dir = openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            close(dirfd);
            if (next_dir < 0) {
                return -errno;
            }
            dirfd = next_dir;
            p = slash + 1;
        } else {
            int ffd = openat(dirfd, comp, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            int saved = errno;
            close(dirfd);
            if (ffd < 0) {
                return -saved;
            }
            return ffd;
        }
    }
}

static void mkdir_parents_safe(const char *path)
{
    char tmp[108];
    size_t len = strlen(path);
    if (len == 0u || len >= sizeof(tmp)) return;
    memcpy(tmp, path, len + 1u);
    mode_t prev = umask(0022);
    for (char *q = tmp + 1; *q; q++) {
        if (*q == '/') {
            *q = '\0';
            (void)mkdir(tmp, 0755);
            *q = '/';
        }
    }
    umask(prev);
}

static int try_adopt_ondemand_fd(const char *env_name)
{
    const char *val;
    char *endp = NULL;
    long fd_val;
    int fd;
    int stype = 0;
    socklen_t slen = sizeof(stype);
    int fl;

    if (!env_name || env_name[0] == '\0') {
        return -1;
    }
    val = getenv(env_name);
    if (!val || val[0] == '\0') {
        return -1;
    }
    errno = 0;
    fd_val = strtol(val, &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || fd_val < 0 || fd_val > INT_MAX) {
        return -1;
    }
    fd = (int)fd_val;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0 || stype != SOCK_SEQPACKET) {
        return -1;
    }
    fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }
    fl = fcntl(fd, F_GETFD, 0);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
    }
    return fd;
}

int dijun_npu_dual_wire_send(int sock_fd, const struct dijun_npu_dual_wire_hdr *hdr,
                             const void *payload, const int *fds, uint16_t nfds)
{
    struct iovec iov[2];
    size_t iov_cnt = 1u;
    uint8_t cbuf[CMSG_SPACE(sizeof(int) * DIJUN_NPU_DUAL_MAX_FDS)];
    struct msghdr msg;
    ssize_t n;

    if (sock_fd < 0 || !hdr || nfds > DIJUN_NPU_DUAL_MAX_FDS ||
        hdr->payload_len > DIJUN_NPU_DUAL_MAX_PAYLOAD) {
        return -EINVAL;
    }
    /* Fail-Closed before sendmsg() if caller omits required payload or fd array. */
    if (hdr->payload_len > 0u && !payload) {
        return -EINVAL;
    }
    if (nfds > 0u && !fds) {
        return -EINVAL;
    }
    if (hdr->fd_count != nfds) {
        return -EINVAL;
    }

    iov[0].iov_base = (void *)(uintptr_t)hdr;
    iov[0].iov_len = sizeof(*hdr);
    if (hdr->payload_len > 0u) {
        iov[1].iov_base = (void *)(uintptr_t)payload;
        iov[1].iov_len = hdr->payload_len;
        iov_cnt = 2u;
    }
    memset(cbuf, 0, sizeof(cbuf));
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = iov_cnt;
    if (nfds > 0u) {
        struct cmsghdr *cm;
        msg.msg_control = cbuf;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)nfds);
        cm = CMSG_FIRSTHDR(&msg);
        if (!cm) return -EINVAL;
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)nfds);
        memcpy(CMSG_DATA(cm), fds, sizeof(int) * (size_t)nfds);
    }
    do {
        n = sendmsg(sock_fd, &msg, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return -errno;
    return ((size_t)n == sizeof(*hdr) + (size_t)hdr->payload_len) ? 0 : -EIO;
}

int dijun_npu_dual_wire_recv(int sock_fd, struct dijun_npu_dual_wire_hdr *hdr,
                             void *payload, size_t payload_cap,
                             int *out_fds, uint16_t *out_nfds)
{
    uint8_t raw[sizeof(*hdr) + DIJUN_NPU_DUAL_MAX_PAYLOAD];
    uint8_t cbuf[CMSG_SPACE(sizeof(int) * DIJUN_NPU_DUAL_MAX_FDS)];
    struct iovec iov;
    struct msghdr msg;
    int recv_fds[DIJUN_NPU_DUAL_MAX_FDS];
    uint16_t rf_cnt = 0u;
    bool extra_fds_overflow = false;
    ssize_t n;
    int err = 0;

    if (sock_fd < 0 || !hdr || !out_nfds) return -EINVAL;
    *out_nfds = 0u;

    iov.iov_base = raw;
    iov.iov_len = sizeof(raw);
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1u;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    do {
        n = recvmsg(sock_fd, &msg, MSG_CMSG_CLOEXEC);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return -errno;

    /* ALWAYS harvest all received SCM_RIGHTS fds BEFORE any error return
     * (prevents fd-exhaustion DoS via 0-byte / short / truncated packets). */
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#endif
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
            cm->cmsg_len >= CMSG_LEN(0)) {
            size_t bytes = (size_t)cm->cmsg_len - CMSG_LEN(0);
            size_t cnt = bytes / sizeof(int);
            const int *src = (const int *)CMSG_DATA(cm);
            for (size_t i = 0u; i < cnt; i++) {
                if (rf_cnt < DIJUN_NPU_DUAL_MAX_FDS) {
                    recv_fds[rf_cnt++] = src[i];
                } else {
                    extra_fds_overflow = true;
                    if (src[i] >= 0) close(src[i]);
                }
            }
        }
    }

    if (n == 0) {
        err = -ECONNRESET;
    } else if ((msg.msg_flags & MSG_TRUNC) != 0) {
        err = -EMSGSIZE;
    } else if ((msg.msg_flags & MSG_CTRUNC) != 0 || extra_fds_overflow) {
        err = -ENOBUFS;
    } else if ((size_t)n < sizeof(*hdr)) {
        err = -EBADMSG;
    } else {
        memcpy(hdr, raw, sizeof(*hdr));
        if (hdr->magic != DIJUN_NPU_DUAL_PROTO_MAGIC ||
            (hdr->version != DIJUN_NPU_DUAL_PROTO_VER_V2 &&
             hdr->version != DIJUN_NPU_DUAL_PROTO_VER_V1) ||
            hdr->subsys != DIJUN_NPU_DUAL_SUBSYS_NPU) {
            err = -EPROTO;
        } else if (hdr->payload_len > payload_cap ||
                   sizeof(*hdr) + (size_t)hdr->payload_len != (size_t)n) {
            err = -EMSGSIZE;
        } else if (hdr->fd_count != rf_cnt) {
            err = -EBADMSG;
        }
    }

    if (err != 0) {
        for (uint16_t i = 0u; i < rf_cnt; i++) {
            if (recv_fds[i] >= 0) close(recv_fds[i]);
        }
        return err;
    }

    if (hdr->payload_len > 0u && payload) {
        memcpy(payload, raw + sizeof(*hdr), hdr->payload_len);
    }
    if (out_fds) {
        for (uint16_t i = 0u; i < rf_cnt; i++) out_fds[i] = recv_fds[i];
        *out_nfds = rf_cnt;
    } else {
        for (uint16_t i = 0u; i < rf_cnt; i++) {
            if (recv_fds[i] >= 0) close(recv_fds[i]);
        }
    }
    return 0;
}

static int read_fd_all_bounded(int fd, uint8_t **out_buf, size_t *out_len)
{
    struct stat st;
    uint8_t *buf;
    size_t got = 0u;
    size_t sz;

    if (fd < 0 || !out_buf || !out_len) return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    if (fstat(fd, &st) != 0) return -errno;
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > DIJUN_NPU_OSS_MAX_NBG_BYTES) {
        return -EINVAL;
    }
    sz = (size_t)st.st_size;
    buf = (uint8_t *)malloc(sz);
    if (!buf) return -ENOMEM;

    while (got < sz) {
        ssize_t n = pread(fd, buf + got, sz - got, (off_t)got);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            free(buf);
            return e;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    if (got != sz) {
        free(buf);
        return -EIO;
    }
    *out_buf = buf;
    *out_len = sz;
    return 0;
}

static void fill_wire_probe_resp(const struct dijun_npu_dual_probe_resp *dp,
                                 struct dijun_npu_dual_wire_probe_resp *wp)
{
    bool active_ready = false;
    uint32_t stage = 0u;

    memset(wp, 0, sizeof(*wp));
    if (dp->active_mode == DIJUN_NPU_MODE_STOCK_ONLY) {
        active_ready = (dp->stock_engine_ready != 0u);
        wp->umd_abi_mode = active_ready ? DIJUN_NPU_DUAL_ABI_STOCK_C : DIJUN_NPU_DUAL_ABI_NONE;
    } else if (dp->active_mode == DIJUN_NPU_MODE_OSS_STRICT) {
        active_ready = (dp->oss_engine_ready != 0u);
        wp->umd_abi_mode = active_ready ? DIJUN_NPU_DUAL_ABI_OSS_XRING : DIJUN_NPU_DUAL_ABI_NONE;
    } else {
        if (dp->oss_engine_ready != 0u) {
            active_ready = true;
            wp->umd_abi_mode = DIJUN_NPU_DUAL_ABI_OSS_XRING;
        } else if (dp->stock_engine_ready != 0u) {
            active_ready = true;
            wp->umd_abi_mode = DIJUN_NPU_DUAL_ABI_STOCK_C;
        } else {
            wp->umd_abi_mode = DIJUN_NPU_DUAL_ABI_NONE;
        }
    }

    if (dp->dev_open_mask != 0u) stage |= (1u << 0);
    if (active_ready) stage |= (1u << 2) | (1u << 3) | (1u << 4);

    wp->ko_modules_ready = (dp->dev_open_mask != 0u || active_ready) ? 1u : 0u;
    wp->dev_open_mask = dp->dev_open_mask;
    wp->hpc_boot_status = dp->hpc_boot_status;
    wp->npu_temp_mc = dp->npu_temp_mc;
    wp->runtime_dl_ready = active_ready ? 1u : 0u;
    wp->canary_passed = active_ready ? 1u : 0u;
    wp->aiawb_gate_allow = active_ready ? 1u : 0u;
    wp->hw_target_pid = DIJUN_NPU_OSS_HW_TARGET_O1;
    wp->active_models = dp->active_models;
    wp->abi_version = DIJUN_NPU_DUAL_PROTO_VER_V2;
    wp->mem_map_flags_selected = 0x7u;
    wp->mem_map_flags_passed_mask = active_ready ? 0x7u : 0u;
    wp->current_freq_mhz = dp->current_freq_mhz;
    wp->max_freq_mhz = dp->max_freq_mhz;
    wp->idle_grace_ms = 1000u;
    wp->hpc_wakelock_held = dp->wakelock_held ? 1u : 0u;
    wp->stage_bitmap = stage;
    wp->max_in_tensors = DIJUN_NPU_OSS_MAX_IN_TENSORS;
    wp->max_out_tensors = DIJUN_NPU_OSS_MAX_OUT_TENSORS;
    wp->rpmsg_eio_guard_active = 1u;
    snprintf(wp->reason, sizeof(wp->reason),
             "dual_adapter:mode=%s,oss=%u,stock=%u",
             dijun_npu_mode_name(dp->active_mode),
             dp->oss_engine_ready, dp->stock_engine_ready);
}

static void init_resp_hdr(struct dijun_npu_dual_wire_hdr *h,
                          uint16_t ver, uint8_t mtype, uint16_t op,
                          uint32_t req_id, uint32_t plen, int32_t status)
{
    memset(h, 0, sizeof(*h));
    h->magic = DIJUN_NPU_DUAL_PROTO_MAGIC;
    h->version = ver;
    h->subsys = DIJUN_NPU_DUAL_SUBSYS_NPU;
    h->msg_type = mtype;
    h->opcode = op;
    h->req_id = req_id;
    h->payload_len = plen;
    h->status = status;
}

static void handle_client_connection(struct dijun_npu_dual_server *srv, int cfd)
{
    uint8_t req_buf[DIJUN_NPU_DUAL_MAX_PAYLOAD];
    uint8_t resp_buf[DIJUN_NPU_DUAL_MAX_PAYLOAD];
    int fds[DIJUN_NPU_DUAL_MAX_FDS];
    uint16_t nfds = 0u;
    struct dijun_npu_dual_wire_hdr req_hdr;
    struct dijun_npu_dual_wire_hdr resp_hdr;

    while (!atomic_load_explicit(&srv->stop_flag, memory_order_acquire)) {
        int rrc = dijun_npu_dual_wire_recv(cfd, &req_hdr, req_buf, sizeof(req_buf), fds, &nfds);
        if (rrc != 0) {
            break;
        }

        uint32_t resp_len = 0u;
        int32_t status = 0;
        bool touch_idle_timer = false;

        if (req_hdr.msg_type == DIJUN_NPU_DUAL_MSG_PING_PONG) {
            init_resp_hdr(&resp_hdr, req_hdr.version, DIJUN_NPU_DUAL_MSG_PING_PONG,
                          req_hdr.opcode, req_hdr.req_id, 0u, 0);
            (void)dijun_npu_dual_wire_send(cfd, &resp_hdr, NULL, NULL, 0u);
            for (uint16_t i = 0u; i < nfds; i++) {
                if (fds[i] >= 0) close(fds[i]);
            }
            continue;
        }

        memset(resp_buf, 0, sizeof(resp_buf));

        switch (req_hdr.opcode) {
        case DIJUN_NPU_DUAL_OP_PROBE_STATUS: {
            struct dijun_npu_dual_probe_resp dp;
            struct dijun_npu_dual_wire_probe_resp wp;
            memset(&dp, 0, sizeof(dp));
            status = dijun_npu_dual_probe(srv->dual, &dp);
            if (status == 0) {
                fill_wire_probe_resp(&dp, &wp);
                memcpy(resp_buf, &wp, sizeof(wp));
                resp_len = (uint32_t)sizeof(wp);
            }
            break;
        }
        case DIJUN_NPU_DUAL_OP_EVAL_AIAWB_GATE: {
            struct dijun_npu_dual_wire_gate_req greq;
            struct dijun_npu_dual_wire_gate_resp gresp;
            struct dijun_npu_dual_probe_resp dp;
            if (req_hdr.payload_len != sizeof(greq)) {
                status = -EINVAL;
                break;
            }
            memcpy(&greq, req_buf, sizeof(greq));
            (void)greq;
            memset(&dp, 0, sizeof(dp));
            status = dijun_npu_dual_probe(srv->dual, &dp);
            if (status == 0) {
                memset(&gresp, 0, sizeof(gresp));
                fill_wire_probe_resp(&dp, &gresp.probe);
                gresp.enable_aiawb_value = gresp.probe.aiawb_gate_allow;
                gresp.file_updated = 0u;
                memcpy(resp_buf, &gresp, sizeof(gresp));
                resp_len = (uint32_t)sizeof(gresp);
            }
            break;
        }
        case DIJUN_NPU_DUAL_OP_LOAD_MODEL: {
            struct dijun_npu_dual_wire_load_req lreq;
            struct dijun_npu_dual_load_resp dlr;
            struct dijun_npu_dual_wire_load_resp wlr;
            uint8_t *nbg = NULL;
            size_t nbg_len = 0u;

            if (req_hdr.payload_len != sizeof(lreq)) {
                status = -EINVAL;
                break;
            }
            memcpy(&lreq, req_buf, sizeof(lreq));
            lreq.model_rel_path[sizeof(lreq.model_rel_path) - 1u] = '\0';
            if (nfds >= 1u && fds[0] >= 0) {
                status = read_fd_all_bounded(fds[0], &nbg, &nbg_len);
            } else if (lreq.model_rel_path[0] != '\0') {
                int ffd = open_rel_under_root_nofollow(srv->model_root, lreq.model_rel_path);
                if (ffd < 0) {
                    status = ffd;
                    break;
                }
                status = read_fd_all_bounded(ffd, &nbg, &nbg_len);
                close(ffd);
            } else {
                status = -EINVAL;
            }
            if (status == 0) {
                memset(&dlr, 0, sizeof(dlr));
                status = dijun_npu_dual_load_model(srv->dual, nbg, nbg_len, lreq.flags, &dlr);
                if (status == 0) {
                    memset(&wlr, 0, sizeof(wlr));
                    wlr.model_handle = dlr.model_handle;
                    wlr.hw_target = dlr.hw_target;
                    wlr.input_count = dlr.input_count;
                    wlr.output_count = dlr.output_count;
                    wlr.nbg_bytes = dlr.nbg_bytes;
                    wlr.backend_hw = dlr.backend_hw;
                    memcpy(resp_buf, &wlr, sizeof(wlr));
                    resp_len = (uint32_t)sizeof(wlr);
                    touch_idle_timer = true;
                }
            }
            free(nbg);
            break;
        }
        case DIJUN_NPU_DUAL_OP_INFER_DMABUF: {
            struct dijun_npu_dual_infer_req dreq;
            struct dijun_npu_dual_infer_resp dres;
            memset(&dreq, 0, sizeof(dreq));
            memset(&dres, 0, sizeof(dres));

            if (req_hdr.payload_len == sizeof(struct dijun_npu_dual_wire_infer_v2_req)) {
                struct dijun_npu_dual_wire_infer_v2_req wreq;
                memcpy(&wreq, req_buf, sizeof(wreq));
                if (wreq.num_inputs == 0u || wreq.num_inputs > DIJUN_NPU_OSS_MAX_IN_TENSORS ||
                    wreq.num_outputs == 0u || wreq.num_outputs > DIJUN_NPU_OSS_MAX_OUT_TENSORS ||
                    (uint32_t)nfds != wreq.num_inputs + wreq.num_outputs) {
                    status = -EINVAL;
                    break;
                }
                dreq.model_handle = wreq.model_handle;
                dreq.num_inputs = wreq.num_inputs;
                dreq.num_outputs = wreq.num_outputs;
                dreq.perf_level = (enum dijun_npu_oss_perf_level)wreq.perf_level;
                dreq.flags = wreq.flags;
                memcpy(dreq.inputs, wreq.inputs, sizeof(dreq.inputs));
                memcpy(dreq.outputs, wreq.outputs, sizeof(dreq.outputs));

                status = dijun_npu_dual_infer_dmabuf(srv->dual, &dreq,
                                                     fds, fds + wreq.num_inputs, &dres);
                if (status == 0) {
                    struct dijun_npu_dual_wire_infer_v2_resp wresp;
                    memset(&wresp, 0, sizeof(wresp));
                    wresp.out_bytes_written = dres.out_bytes_written;
                    wresp.latency_us = dres.latency_us;
                    wresp.zerocopy_mapped = dres.zerocopy_mapped;
                    wresp.backend_hw = dres.backend_hw;
                    wresp.inputs_bound = dres.inputs_bound;
                    wresp.outputs_bound = dres.outputs_bound;
                    wresp.voted_freq_mhz = dres.voted_freq_mhz;
                    wresp.mem_map_flags_used = dres.mem_map_flags_used;
                    memcpy(wresp.out_tensor_bytes, dres.out_tensor_bytes,
                           sizeof(wresp.out_tensor_bytes));
                    memcpy(resp_buf, &wresp, sizeof(wresp));
                    resp_len = (uint32_t)sizeof(wresp);
                    touch_idle_timer = true;
                }
            } else if (req_hdr.payload_len == sizeof(struct dijun_npu_dual_wire_infer_v1_req)) {
                struct dijun_npu_dual_wire_infer_v1_req v1req;
                memcpy(&v1req, req_buf, sizeof(v1req));
                if (nfds != 2u) {
                    status = -EINVAL;
                    break;
                }
                dreq.model_handle = v1req.model_handle;
                dreq.num_inputs = 1u;
                dreq.num_outputs = 1u;
                /* Match mainline dijun_npu_bridge v1 default OPP: PERF_LOW (177 MHz). */
                dreq.perf_level = DIJUN_NPU_OSS_PERF_LOW;
                dreq.flags = v1req.flags;
                dreq.inputs[0].offset = v1req.in_offset;
                dreq.inputs[0].bytes = v1req.in_bytes;
                dreq.outputs[0].offset = v1req.out_offset;
                dreq.outputs[0].bytes = v1req.out_capacity;

                status = dijun_npu_dual_infer_dmabuf(srv->dual, &dreq,
                                                     &fds[0], &fds[1], &dres);
                if (status == 0) {
                    struct dijun_npu_dual_wire_infer_v1_resp v1resp;
                    memset(&v1resp, 0, sizeof(v1resp));
                    v1resp.out_bytes_written = dres.out_bytes_written;
                    v1resp.latency_us = dres.latency_us;
                    v1resp.zerocopy_mapped = dres.zerocopy_mapped;
                    v1resp.backend_hw = dres.backend_hw;
                    memcpy(resp_buf, &v1resp, sizeof(v1resp));
                    resp_len = (uint32_t)sizeof(v1resp);
                    touch_idle_timer = true;
                }
            } else {
                status = -EINVAL;
            }
            break;
        }
        case DIJUN_NPU_DUAL_OP_UNLOAD_MODEL: {
            struct dijun_npu_dual_wire_unload_req ureq;
            struct dijun_npu_dual_wire_unload_resp uresp;
            if (req_hdr.payload_len != sizeof(ureq)) { status = -EINVAL; break; }
            memcpy(&ureq, req_buf, sizeof(ureq));
            status = dijun_npu_dual_unload_model(srv->dual, ureq.model_handle);
            if (status == 0) {
                memset(&uresp, 0, sizeof(uresp));
                uresp.unloaded = 1u;
                memcpy(resp_buf, &uresp, sizeof(uresp));
                resp_len = (uint32_t)sizeof(uresp);
                touch_idle_timer = true;
            }
            break;
        }
        case DIJUN_NPU_DUAL_OP_SET_FREQ: {
            struct dijun_npu_dual_wire_freq_req freq;
            struct dijun_npu_dual_wire_freq_resp fresp;
            uint32_t applied = 0u;
            if (req_hdr.payload_len != sizeof(freq)) { status = -EINVAL; break; }
            memcpy(&freq, req_buf, sizeof(freq));
            status = dijun_npu_dual_set_freq(srv->dual,
                                             (enum dijun_npu_oss_perf_level)freq.perf_level,
                                             freq.freq_mhz,
                                             (freq.flags & 1u) != 0u,
                                             &applied);
            if (status == 0) {
                memset(&fresp, 0, sizeof(fresp));
                fresp.applied_freq_mhz = applied;
                fresp.qos_fd_active = (applied > 0u) ? 1u : 0u;
                memcpy(resp_buf, &fresp, sizeof(fresp));
                resp_len = (uint32_t)sizeof(fresp);
                touch_idle_timer = true;
            }
            break;
        }
        case DIJUN_NPU_DUAL_OP_GET_MODE: {
            struct dijun_npu_dual_wire_mode_msg mm;
            enum dijun_npu_backend_mode m = dijun_npu_dual_get_mode(srv->dual);
            struct dijun_npu_switch_cfg sw = dijun_npu_mode_to_switch(m);
            memset(&mm, 0, sizeof(mm));
            mm.mode = (uint32_t)m;
            mm.oss_backend = sw.oss_backend;
            mm.fallback_stock = sw.fallback_stock;
            memcpy(resp_buf, &mm, sizeof(mm));
            resp_len = (uint32_t)sizeof(mm);
            break;
        }
        case DIJUN_NPU_DUAL_OP_SET_MODE: {
            struct dijun_npu_dual_wire_mode_msg mm;
            struct ucred cred;
            socklen_t clen = sizeof(cred);
            if (req_hdr.payload_len != sizeof(mm)) { status = -EINVAL; break; }
            if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
                clen != sizeof(cred) ||
                (cred.uid != 0u && cred.uid != geteuid())) {
                status = -EPERM;
                break;
            }
            memcpy(&mm, req_buf, sizeof(mm));
            if (mm.reserved != 0u) {
                status = -EINVAL;
                break;
            }
            status = dijun_npu_dual_set_mode(srv->dual, (enum dijun_npu_backend_mode)mm.mode);
            if (status == 0) {
                enum dijun_npu_backend_mode cur = dijun_npu_dual_get_mode(srv->dual);
                struct dijun_npu_switch_cfg sw = dijun_npu_mode_to_switch(cur);
                memset(&mm, 0, sizeof(mm));
                mm.mode = (uint32_t)cur;
                mm.oss_backend = sw.oss_backend;
                mm.fallback_stock = sw.fallback_stock;
                memcpy(resp_buf, &mm, sizeof(mm));
                resp_len = (uint32_t)sizeof(mm);
            }
            break;
        }
        case DIJUN_NPU_DUAL_OP_GET_STATS: {
            struct dijun_npu_dual_stats st;
            status = dijun_npu_dual_get_stats(srv->dual, &st);
            if (status == 0) {
                memcpy(resp_buf, &st, sizeof(st));
                resp_len = (uint32_t)sizeof(st);
            }
            break;
        }
        case DIJUN_NPU_DUAL_OP_GET_DUAL_EXT_STATS: {
            struct dijun_npu_dual_ext_stats ext;
            status = dijun_npu_dual_get_ext_stats(srv->dual, &ext);
            if (status == 0) {
                memcpy(resp_buf, &ext, sizeof(ext));
                resp_len = (uint32_t)sizeof(ext);
            }
            break;
        }
        default:
            status = -ENOSYS;
            break;
        }

        for (uint16_t i = 0u; i < nfds; i++) {
            if (fds[i] >= 0) close(fds[i]);
        }

        if (touch_idle_timer) {
            notify_wake_pipe(srv);
        }

        init_resp_hdr(&resp_hdr, req_hdr.version, DIJUN_NPU_DUAL_MSG_RESP,
                      req_hdr.opcode, req_hdr.req_id, resp_len, status);
        if (dijun_npu_dual_wire_send(cfd, &resp_hdr, resp_len ? resp_buf : NULL, NULL, 0u) != 0) {
            break;
        }
    }
}

struct client_worker_arg {
    struct dijun_npu_dual_server *srv;
    int                           cfd;
    int                           slot;
};

static void *client_worker_thread(void *raw)
{
    struct client_worker_arg *a = (struct client_worker_arg *)raw;
    struct dijun_npu_dual_server *srv = a->srv;
    int cfd = a->cfd;
    int slot = a->slot;
    free(a);

    handle_client_connection(srv, cfd);

    pthread_mutex_lock(&srv->cfd_lock);
    if (slot >= 0 && slot < DIJUN_DUAL_MAX_CLIENTS) {
        if (srv->client_fds[slot] == cfd) {
            srv->client_fds[slot] = -1;
        }
        /* Do NOT overwrite WORKER_JOINING set by reap_workers(join_all=true). */
        if (srv->worker_state[slot] == WORKER_RUNNING) {
            srv->worker_state[slot] = WORKER_FINISHED;
        }
    }
    pthread_mutex_unlock(&srv->cfd_lock);
    close(cfd);
    atomic_fetch_sub_explicit(&srv->active_clients, 1, memory_order_release);
    notify_wake_pipe(srv);
    return NULL;
}

static void reap_workers(struct dijun_npu_dual_server *srv, bool join_all)
{
    pthread_t to_join[DIJUN_DUAL_MAX_CLIENTS];
    int slot_ids[DIJUN_DUAL_MAX_CLIENTS];
    int n_join = 0;

    pthread_mutex_lock(&srv->cfd_lock);
    for (int i = 0; i < DIJUN_DUAL_MAX_CLIENTS; i++) {
        if (srv->worker_state[i] == WORKER_FINISHED ||
            (join_all && srv->worker_state[i] == WORKER_RUNNING)) {
            to_join[n_join] = srv->worker_tids[i];
            slot_ids[n_join] = i;
            n_join++;
            srv->worker_state[i] = WORKER_JOINING;
            if (join_all && srv->client_fds[i] >= 0) {
                (void)shutdown(srv->client_fds[i], SHUT_RDWR);
            }
        }
    }
    pthread_mutex_unlock(&srv->cfd_lock);

    for (int i = 0; i < n_join; i++) {
        (void)pthread_join(to_join[i], NULL);
    }

    if (n_join > 0) {
        pthread_mutex_lock(&srv->cfd_lock);
        for (int i = 0; i < n_join; i++) {
            int s = slot_ids[i];
            srv->worker_state[s] = WORKER_FREE;
            srv->client_fds[s] = -1;
        }
        pthread_mutex_unlock(&srv->cfd_lock);
    }
}

int dijun_npu_dual_server_create(struct dijun_npu_dual_ctx *dual_ctx,
                                 const char *sock_path,
                                 const char *ondemand_env_name,
                                 const char *model_root,
                                 struct dijun_npu_dual_server **out_srv)
{
    struct dijun_npu_dual_server *srv;
    const char *sp = (sock_path && sock_path[0]) ? sock_path : DIJUN_NPU_DUAL_DEFAULT_SOCK;
    const char *mr = (model_root && model_root[0]) ? model_root : "/vendor/etc/npu";
    int adopted;
    int lfd = -1;
    int rc;

    if (!dual_ctx || !out_srv) return -EINVAL;
    *out_srv = NULL;

    srv = (struct dijun_npu_dual_server *)calloc(1u, sizeof(*srv));
    if (!srv) return -ENOMEM;

    srv->dual = dual_ctx;
    srv->listen_fd = -1;
    srv->wake_pipe[0] = -1;
    srv->wake_pipe[1] = -1;
    atomic_init(&srv->stop_flag, 0);
    atomic_init(&srv->active_clients, 0);
    for (int i = 0; i < DIJUN_DUAL_MAX_CLIENTS; i++) {
        srv->client_fds[i] = -1;
        srv->worker_state[i] = WORKER_FREE;
    }
    rc = pthread_mutex_init(&srv->cfd_lock, NULL);
    if (rc != 0) {
        free(srv);
        return -rc;
    }
    if (pipe2(srv->wake_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        rc = -errno;
        pthread_mutex_destroy(&srv->cfd_lock);
        free(srv);
        return rc;
    }

    {
        size_t mlen = strlen(mr);
        if (mlen >= sizeof(srv->model_root)) {
            rc = -ENAMETOOLONG;
            goto fail;
        }
        memcpy(srv->model_root, mr, mlen + 1u);
    }

    adopted = try_adopt_ondemand_fd(ondemand_env_name ? ondemand_env_name
                                                      : DIJUN_NPU_DUAL_ONDEMAND_ENV);
    if (adopted >= 0) {
        srv->listen_fd = adopted;
        srv->adopted_fd = true;
        *out_srv = srv;
        return 0;
    }

    if (strlen(sp) >= sizeof(srv->sock_path)) {
        rc = -ENAMETOOLONG;
        goto fail;
    }
    rc = validate_server_path(sp);
    if (rc != 0) {
        goto fail;
    }
    memcpy(srv->sock_path, sp, strlen(sp) + 1u);

    mkdir_parents_safe(sp);
    {
        struct stat existing;
        if (lstat(sp, &existing) == 0) {
            if (!S_ISSOCK(existing.st_mode)) {
                rc = -EEXIST;
                goto fail;
            }
            (void)unlink(sp);
        }
    }

    lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (lfd < 0) {
        rc = -errno;
        goto fail;
    }

    {
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, srv->sock_path, strlen(srv->sock_path) + 1u);
        /* 0660 owner+group socket (zero world-writable 0666). */
        mode_t prev = umask(0117);
        int brc = bind(lfd, (struct sockaddr *)&addr, sizeof(addr));
        umask(prev);
        if (brc != 0) {
            rc = -errno;
            close(lfd);
            goto fail;
        }
    }
    if (listen(lfd, 32) != 0) {
        rc = -errno;
        close(lfd);
        (void)unlink(srv->sock_path);
        goto fail;
    }
    if (lstat(srv->sock_path, &srv->bound_st) == 0 && S_ISSOCK(srv->bound_st.st_mode)) {
        srv->has_bound_st = true;
    }

    srv->listen_fd = lfd;
    srv->adopted_fd = false;
    *out_srv = srv;
    return 0;

fail:
    if (srv->wake_pipe[0] >= 0) close(srv->wake_pipe[0]);
    if (srv->wake_pipe[1] >= 0) close(srv->wake_pipe[1]);
    pthread_mutex_destroy(&srv->cfd_lock);
    free(srv);
    return rc;
}

void dijun_npu_dual_server_request_stop(struct dijun_npu_dual_server *srv)
{
    if (!srv) return;
    atomic_store_explicit(&srv->stop_flag, 1, memory_order_release);
    notify_wake_pipe(srv);
}

int dijun_npu_dual_server_wake_fd(const struct dijun_npu_dual_server *srv)
{
    return srv ? srv->wake_pipe[1] : -1;
}

bool dijun_npu_dual_server_adopted_fd(const struct dijun_npu_dual_server *srv)
{
    return srv ? srv->adopted_fd : false;
}

int dijun_npu_dual_server_run(struct dijun_npu_dual_server *srv)
{
    if (!srv || srv->listen_fd < 0) return -EINVAL;

    while (!atomic_load_explicit(&srv->stop_flag, memory_order_acquire)) {
        struct pollfd pfds[2];
        int poll_ms;

        reap_workers(srv, false);

        /* Bounded idle grace timer when NPU recently ran and active_models==0;
         * returns -1 (0 Hz wakeup) once hardware is powered down & wakelock released. */
        poll_ms = dijun_npu_dual_idle_grace_timeout_ms(srv->dual);

        pfds[0].fd = srv->listen_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = srv->wake_pipe[0];
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int prc = poll(pfds, 2u, poll_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if ((pfds[1].revents & POLLIN) != 0) {
            uint8_t drain[32];
            ssize_t dn;
            while ((dn = read(srv->wake_pipe[0], drain, sizeof(drain))) > 0) {
                for (ssize_t k = 0; k < dn; k++) {
                    if (drain[k] == 0xffu) {
                        atomic_store_explicit(&srv->stop_flag, 1, memory_order_release);
                    }
                }
            }
        }
        if (atomic_load_explicit(&srv->stop_flag, memory_order_acquire)) {
            break;
        }
        if (prc == 0) {
            /* Idle grace deadline fired: next loop iteration powers down NPU. */
            continue;
        }
        if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfds[0].revents & POLLIN) == 0) {
            break;
        }
        if ((pfds[0].revents & POLLIN) == 0) {
            continue;
        }

        for (;;) {
            int cfd = accept4(srv->listen_fd, NULL, NULL, SOCK_CLOEXEC);
            if (cfd < 0) {
                if (errno == EINTR) continue;
                break;
            }
            reap_workers(srv, false);

            int slot = -1;
            pthread_mutex_lock(&srv->cfd_lock);
            for (int i = 0; i < DIJUN_DUAL_MAX_CLIENTS; i++) {
                if (srv->worker_state[i] == WORKER_FREE && srv->client_fds[i] < 0) {
                    srv->client_fds[i] = cfd;
                    srv->worker_state[i] = WORKER_RUNNING;
                    slot = i;
                    break;
                }
            }
            pthread_mutex_unlock(&srv->cfd_lock);
            if (slot < 0) {
                close(cfd);
                continue;
            }

            struct client_worker_arg *wa = (struct client_worker_arg *)malloc(sizeof(*wa));
            if (!wa) {
                pthread_mutex_lock(&srv->cfd_lock);
                srv->client_fds[slot] = -1;
                srv->worker_state[slot] = WORKER_FREE;
                pthread_mutex_unlock(&srv->cfd_lock);
                close(cfd);
                continue;
            }
            wa->srv = srv;
            wa->cfd = cfd;
            wa->slot = slot;

            /* Block termination signals in worker thread so only main thread handles them. */
            sigset_t blk, oldmask;
            sigemptyset(&blk);
            sigaddset(&blk, SIGTERM);
            sigaddset(&blk, SIGINT);
            (void)pthread_sigmask(SIG_BLOCK, &blk, &oldmask);

            pthread_t th;
            atomic_fetch_add_explicit(&srv->active_clients, 1, memory_order_acq_rel);
            int crc = pthread_create(&th, NULL, client_worker_thread, wa);
            (void)pthread_sigmask(SIG_SETMASK, &oldmask, NULL);

            if (crc == 0) {
                pthread_mutex_lock(&srv->cfd_lock);
                srv->worker_tids[slot] = th;
                pthread_mutex_unlock(&srv->cfd_lock);
            } else {
                atomic_fetch_sub_explicit(&srv->active_clients, 1, memory_order_release);
                free(wa);
                handle_client_connection(srv, cfd);
                pthread_mutex_lock(&srv->cfd_lock);
                srv->client_fds[slot] = -1;
                srv->worker_state[slot] = WORKER_FREE;
                pthread_mutex_unlock(&srv->cfd_lock);
                close(cfd);
            }
        }
    }

    /* Shut down all active client sockets and deterministically join EVERY worker
     * before returning so srv and dual can never suffer post-free UAF. */
    reap_workers(srv, true);

    (void)dijun_npu_dual_release_idle(srv->dual, true, NULL);
    return 0;
}

void dijun_npu_dual_server_destroy(struct dijun_npu_dual_server *srv)
{
    if (!srv) return;
    dijun_npu_dual_server_request_stop(srv);
    reap_workers(srv, true);

    if (srv->listen_fd >= 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    /* Never unlink an OHOS init ondemand inherited socket! */
    if (!srv->adopted_fd && srv->has_bound_st && srv->sock_path[0] != '\0') {
        struct stat cur;
        if (lstat(srv->sock_path, &cur) == 0 && S_ISSOCK(cur.st_mode) &&
            cur.st_dev == srv->bound_st.st_dev && cur.st_ino == srv->bound_st.st_ino) {
            (void)unlink(srv->sock_path);
        }
    }
    if (srv->wake_pipe[0] >= 0) close(srv->wake_pipe[0]);
    if (srv->wake_pipe[1] >= 0) close(srv->wake_pipe[1]);
    pthread_mutex_destroy(&srv->cfd_lock);
    free(srv);
}
