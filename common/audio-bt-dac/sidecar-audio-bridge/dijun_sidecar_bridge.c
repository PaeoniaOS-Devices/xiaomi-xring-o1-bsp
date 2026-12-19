/* SPDX-License-Identifier: Apache-2.0
 * dijun_sidecar_bridge.c - 24B SOCK_SEQPACKET + SCM_RIGHTS + SO_PEERCRED server
 * with deterministic SessionReaper, XRING O1 Post-W48 full-power dual-speaker acoustics,
 * Original/SpatialDap spatial toggle, landscape 180-deg L/R rotation, 200% outdoor vocal boost,
 * Type-C zero-pop mute-ramp, USB DAC Bit-Perfect passthrough, Track D silent incall-rec,
 * and W47 BT Audio Grand Slam (LHDC V5 + LDAC + L2HC + LC3 + ASHA + AAC + SBC).
 */
#define _GNU_SOURCE
#include "dijun_sidecar_bridge.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define BRIDGE_BUILD_TAG              "r8r6-audio-r2-20261217"
#define TAG_LISTEN_BASE               0x10000u
#define TAG_SESS_BASE                 0x20000u
#define TAG_CAP_DONE                  0x30000u
#define TAG_RENDER_DONE               0x30001u
#define TAG_CTRL_TIMER                0x30002u
#define DIJUN_BRIDGE_DEFERRED         1
#define DIJUN_RENDER_SHUTDOWN_WAIT_MS 2000u

static pthread_mutex_t g_bridge_umask_mu = PTHREAD_MUTEX_INITIALIZER;

/* R8-r5: Private per-server async render worker state (keeps dijun_sidecar_bridge.h ABI intact).
 * Offloads blocking COMMIT_RENDER from the epoll loop so STATUS / PRE_ROUTE_MUTE / SET_ROUTE
 * remain responsive even if card0 pcm_writei stalls. Strict leaf locks:
 *   g_render_tbl_mu (list lookup/insert/remove only, never calls audio/IPC/q_lock)
 *   rw->q_lock      (queue ring ops only, never held across xr_audio_* or sendmsg). */
struct dijun_render_job {
    size_t   slot;
    uint32_t session_gen;
    int      client_fd;
    uint32_t req_id;
    uint32_t stream_id;
    uint32_t max_frames;
    bool     is_bp_drain;
};

struct dijun_render_done {
    size_t   slot;
    uint32_t session_gen;
    int      send_rc;
};

struct dijun_pending_route {
    size_t   slot;
    uint32_t session_gen;
    uint32_t req_id;
    uint32_t route_id;
    uint64_t deadline_ms;
};

struct dijun_render_worker_ctx {
    struct dijun_render_worker_ctx *next;
    struct dijun_bridge_server     *srv;
    int                             done_efd;
    int                             ctrl_tfd;
    bool                            lock_inited;
    bool                            worker_started;
    bool                            stop;
    bool                            route_barrier; /* guarded by q_lock */
    bool                            exited;        /* guarded by q_lock */
    pthread_mutex_t                 q_lock;
    pthread_cond_t                  q_cv;
    pthread_cond_t                  exit_cv;       /* CLOCK_MONOTONIC, paired with q_lock */
    pthread_t                       tid;
    struct dijun_render_job         req_q[DIJUN_BRIDGE_MAX_SESSIONS];
    uint32_t                        req_head;
    uint32_t                        req_tail;
    uint32_t                        req_count;
    struct dijun_render_done        done_q[DIJUN_BRIDGE_MAX_SESSIONS];
    uint32_t                        done_head;
    uint32_t                        done_tail;
    uint32_t                        done_count;
    bool                            sess_inflight[DIJUN_BRIDGE_MAX_SESSIONS]; /* epoll thread only */
    bool                            pm_active;     /* epoll thread only */
    size_t                          pm_slot;
    uint32_t                        pm_gen;
    uint32_t                        pm_req_id;
    uint64_t                        pm_deadline_ms;
    struct dijun_pending_route      route_q[DIJUN_BRIDGE_MAX_SESSIONS]; /* epoll thread only */
    uint32_t                        route_head;
    uint32_t                        route_tail;
    uint32_t                        route_count;
};

static pthread_mutex_t g_render_tbl_mu = PTHREAD_MUTEX_INITIALIZER;
static struct dijun_render_worker_ctx *g_render_tbl_head = NULL;

static struct dijun_render_worker_ctx *render_ctx_find(const struct dijun_bridge_server *srv) {
    if (!srv) return NULL;
    pthread_mutex_lock(&g_render_tbl_mu);
    struct dijun_render_worker_ctx *cur = g_render_tbl_head;
    while (cur && cur->srv != srv) cur = cur->next;
    pthread_mutex_unlock(&g_render_tbl_mu);
    return cur;
}

static struct dijun_render_worker_ctx *render_ctx_detach(const struct dijun_bridge_server *srv) {
    if (!srv) return NULL;
    pthread_mutex_lock(&g_render_tbl_mu);
    struct dijun_render_worker_ctx **pp = &g_render_tbl_head;
    struct dijun_render_worker_ctx *found = NULL;
    while (*pp) {
        if ((*pp)->srv == srv) {
            found = *pp;
            *pp = found->next;
            found->next = NULL;
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&g_render_tbl_mu);
    return found;
}

static bool render_sess_inflight(const struct dijun_bridge_server *srv, size_t slot) {
    if (!srv || slot >= DIJUN_BRIDGE_MAX_SESSIONS) return false;
    struct dijun_render_worker_ctx *rw = render_ctx_find(srv);
    return rw ? rw->sess_inflight[slot] : false;
}

struct endpoint_def {
    const char *name;
    uint8_t     subsys;
    mode_t      mode;
    uid_t       owner_uid;
    gid_t       owner_gid;
    uid_t       uid_whitelist[5];
    size_t      uid_count;
};

/* Exact endpoint table (security endpoints strictly 0660; zero world access) */
static const struct endpoint_def k_endpoints[DIJUN_BRIDGE_ENDPOINTS] = {
    { "keymint.v1",    DIJUN_SUBSYS_KM,    0660, 0,    3510, { 0, 3510, 0, 0, 0 },       2 },
    { "gatekeeper.v1", DIJUN_SUBSYS_GK,    0660, 0,    1113, { 0, 1088, 1112, 1113, 0 }, 4 },
    { "fp.v1",         DIJUN_SUBSYS_FP,    0660, 0,    1115, { 0, 1088, 1115, 0, 0 },    3 },
    { "audio.v1",      DIJUN_SUBSYS_AUDIO, 0666, 1041, 3127, { 0, 1002, 1041, 3127, 0 }, 4 },
    { "ril.v1",        DIJUN_SUBSYS_RIL,   0666, 1001, 1001, { 0, 1001, 0, 0, 0 },       2 },
    { "cam.v1",        DIJUN_SUBSYS_CAM,   0666, 1013, 1013, { 0, 1013, 0, 0, 0 },       2 },
};

static uint64_t mono_ms(void) {
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

int dijun_sc_send_frame(int fd, const struct dijun_sc_hdr *hdr,
                        const void *payload, const int *fds, size_t fd_cnt) {
    if (!hdr || fd_cnt > DIJUN_SC_MAX_FDS || hdr->payload_len > DIJUN_SC_MAX_PAYLOAD)
        return -EINVAL;
    if (hdr->fd_count != fd_cnt) return -EINVAL;

    struct iovec iov[2];
    iov[0].iov_base = (void *)hdr;
    iov[0].iov_len = sizeof(*hdr);
    iov[1].iov_base = (void *)payload;
    iov[1].iov_len = hdr->payload_len;

    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * DIJUN_SC_MAX_FDS)];
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = hdr->payload_len > 0 ? 2 : 1;

    if (fd_cnt > 0) {
        if (!fds) return -EINVAL;
        msg.msg_control = cmsg_u.buf;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * fd_cnt);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int) * fd_cnt);
        memcpy(CMSG_DATA(cm), fds, sizeof(int) * fd_cnt);
    }

    size_t expected = sizeof(*hdr) + hdr->payload_len;
    for (;;) {
        ssize_t n = sendmsg(fd, &msg, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        return ((size_t)n == expected) ? 0 : -EIO;
    }
}

int dijun_sc_recv_frame(int fd, struct dijun_sc_hdr *hdr,
                        void *payload_buf, size_t payload_cap,
                        int *out_fds, size_t max_fds, size_t *out_fd_cnt) {
    if (!hdr || !out_fd_cnt) return -EINVAL;
    *out_fd_cnt = 0;

    uint8_t frame_buf[sizeof(struct dijun_sc_hdr) + DIJUN_SC_MAX_PAYLOAD];
    struct iovec iov = { .iov_base = frame_buf, .iov_len = sizeof(frame_buf) };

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
    for (;;) {
        n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC | MSG_TRUNC);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        break;
    }
    if (n == 0) return -ECONNRESET;

    int tmp_fds[DIJUN_SC_MAX_FDS];
    size_t got_fds = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t data_bytes = cm->cmsg_len - CMSG_LEN(0);
            size_t cnt = data_bytes / sizeof(int);
            const int *arr = (const int *)CMSG_DATA(cm);
            for (size_t i = 0; i < cnt; i++) {
                if (got_fds < DIJUN_SC_MAX_FDS) tmp_fds[got_fds++] = arr[i];
                else close(arr[i]);
            }
        }
    }

    if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
        (size_t)n < sizeof(struct dijun_sc_hdr)) {
        for (size_t i = 0; i < got_fds; i++) close(tmp_fds[i]);
        return -EPROTO;
    }

    memcpy(hdr, frame_buf, sizeof(*hdr));
    if (hdr->magic != DIJUN_SC_MAGIC ||
        hdr->version != DIJUN_SC_VERSION ||
        hdr->payload_len > DIJUN_SC_MAX_PAYLOAD ||
        (size_t)n != sizeof(*hdr) + hdr->payload_len ||
        hdr->fd_count != got_fds ||
        got_fds > max_fds ||
        (hdr->payload_len > 0 && (!payload_buf || hdr->payload_len > payload_cap))) {
        for (size_t i = 0; i < got_fds; i++) close(tmp_fds[i]);
        return -EPROTO;
    }

    if (hdr->payload_len > 0) {
        memcpy(payload_buf, frame_buf + sizeof(*hdr), hdr->payload_len);
    }
    if (got_fds > 0 && out_fds) {
        memcpy(out_fds, tmp_fds, sizeof(int) * got_fds);
    } else {
        for (size_t i = 0; i < got_fds; i++) close(tmp_fds[i]);
        got_fds = 0;
    }
    *out_fd_cnt = got_fds;
    return 0;
}

static bool uid_allowed_for_endpoint(const struct dijun_bridge_server *srv,
                                     size_t ep_idx, uid_t uid) {
    const struct endpoint_def *ep = &k_endpoints[ep_idx];
    for (size_t i = 0; i < ep->uid_count; i++) {
        if (ep->uid_whitelist[i] == uid) return true;
    }
    if (srv->cfg.enable_extra_uid &&
        uid == srv->cfg.extra_allowed_uid &&
        (int)ep->subsys != srv->cfg.deny_endpoint_subsys) {
        return true;
    }
    return false;
}

static void reap_session(struct dijun_bridge_server *srv, size_t slot) {
    struct dijun_client_session *s = &srv->sessions[slot];
    if (!s->active) return;

    for (size_t i = 0; i < DIJUN_SESSION_MAX_STREAMS; i++) {
        if (s->audio_streams[i] != 0) {
            if (xr_audio_close_stream(&srv->audio, s->audio_streams[i]) == 0)
                srv->reaped_streams++;
            s->audio_streams[i] = 0;
        }
    }
    if (s->owns_bt_offload) {
        (void)xr_btaudio_offload_stop(&srv->audio.bt_offload, &srv->audio, true, NULL);
        s->owns_bt_offload = false;
    }
    if (s->owns_bt_lhdcv5) {
        (void)xr_btaudio_lhdcv5_close(&srv->audio.bt_lhdcv5, true, NULL);
        s->owns_bt_lhdcv5 = false;
    }
    if (s->owns_spatial_mutex) {
        if (s->spatial_mutex_token != 0ull) {
            xr_audio_release_spatial_mutex_by_token(&srv->audio, s->spatial_mutex_token);
        } else {
            xr_audio_release_spatial_mutex_on_reap(&srv->audio, (uint32_t)s->peer_pid);
        }
        s->owns_spatial_mutex = false;
        s->spatial_mutex_token = 0ull;
    }
    for (size_t i = 0; i < DIJUN_SESSION_MAX_FDS; i++) {
        if (s->held_fds[i] >= 0) {
            close(s->held_fds[i]);
            s->held_fds[i] = -1;
        }
    }
    if (s->fd >= 0) {
        (void)epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, s->fd, NULL);
        close(s->fd);
        s->fd = -1;
    }
    s->active = false;
    s->session_gen++;
    if (s->session_gen == 0u) s->session_gen++;
    if (srv->active_sessions > 0) srv->active_sessions--;
    srv->reaped_sessions++;
}

static bool session_has_stream_slot(const struct dijun_client_session *s) {
    for (size_t i = 0; i < DIJUN_SESSION_MAX_STREAMS; i++) {
        if (s->audio_streams[i] == 0) return true;
    }
    return false;
}

static void session_track_stream(struct dijun_client_session *s, uint32_t stream_id) {
    for (size_t i = 0; i < DIJUN_SESSION_MAX_STREAMS; i++) {
        if (s->audio_streams[i] == 0) {
            s->audio_streams[i] = stream_id;
            return;
        }
    }
}

static void session_untrack_stream(struct dijun_client_session *s, uint32_t stream_id) {
    for (size_t i = 0; i < DIJUN_SESSION_MAX_STREAMS; i++) {
        if (s->audio_streams[i] == stream_id) s->audio_streams[i] = 0;
    }
}

static bool session_owns_stream(const struct dijun_client_session *s, uint32_t stream_id) {
    if (stream_id == 0) return false;
    for (size_t i = 0; i < DIJUN_SESSION_MAX_STREAMS; i++) {
        if (s->audio_streams[i] == stream_id) return true;
    }
    return false;
}

/* R3.5.7-H: Dedicated capture worker thread so blocking PULL_CAPTURE (pcm_wait 20-80ms)
 * never stalls COMMIT_RENDER, SET_ROUTE, or SET_CALL_MODE on the single epoll loop.
 * Worker accesses ONLY copied job fields and srv->audio; it NEVER touches srv->sessions[]
 * or srv->epoll_fd. cap_q_lock is a strict leaf lock (never held across any audio/IPC call). */
static void *cap_worker_main(void *arg) {
    struct dijun_bridge_server *srv = (struct dijun_bridge_server *)arg;
    for (;;) {
        struct dijun_cap_job job;
        pthread_mutex_lock(&srv->cap_q_lock);
        while (!srv->cap_stop && srv->cap_req_count == 0u) {
            pthread_cond_wait(&srv->cap_q_cv, &srv->cap_q_lock);
        }
        if (srv->cap_stop) {
            pthread_mutex_unlock(&srv->cap_q_lock);
            break;
        }
        job = srv->cap_req_q[srv->cap_req_head];
        srv->cap_req_head = (srv->cap_req_head + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
        srv->cap_req_count--;
        pthread_mutex_unlock(&srv->cap_q_lock);

        struct dijun_audio_xfer_resp xresp;
        memset(&xresp, 0, sizeof(xresp));
        int rc = xr_audio_pull_capture(&srv->audio, job.stream_id, job.req_frames, &xresp);

        struct dijun_sc_hdr resp_hdr;
        memset(&resp_hdr, 0, sizeof(resp_hdr));
        resp_hdr.magic = DIJUN_SC_MAGIC;
        resp_hdr.version = DIJUN_SC_VERSION;
        resp_hdr.subsys = DIJUN_SUBSYS_AUDIO;
        resp_hdr.msg_type = DIJUN_MSG_RESP;
        resp_hdr.opcode = DIJUN_AUDIO_OP_PULL_CAPTURE;
        resp_hdr.req_id = job.req_id;
        resp_hdr.status = rc;
        resp_hdr.payload_len = (rc == 0) ? (uint32_t)sizeof(xresp) : 0u;

        int s_rc = dijun_sc_send_frame(job.client_fd, &resp_hdr,
                                       (rc == 0) ? &xresp : NULL, NULL, 0);

        pthread_mutex_lock(&srv->cap_q_lock);
        if (srv->cap_done_count < DIJUN_BRIDGE_MAX_SESSIONS) {
            srv->cap_done_q[srv->cap_done_tail].slot = job.slot;
            srv->cap_done_q[srv->cap_done_tail].session_gen = job.session_gen;
            srv->cap_done_q[srv->cap_done_tail].send_rc = s_rc;
            srv->cap_done_tail = (srv->cap_done_tail + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
            srv->cap_done_count++;
        }
        pthread_mutex_unlock(&srv->cap_q_lock);

        if (srv->cap_done_efd >= 0) {
            uint64_t one = 1ull;
            ssize_t wr = write(srv->cap_done_efd, &one, sizeof(one));
            (void)wr;
        }
    }
    return NULL;
}

static bool ensure_cap_worker_started(struct dijun_bridge_server *srv) {
    if (srv->cap_worker_started) return true;
    if (!srv->cap_lock_inited || srv->epoll_fd < 0) return false;
    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) return false;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u32 = TAG_CAP_DONE;
    if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_ADD, efd, &ev) != 0) {
        close(efd);
        return false;
    }
    srv->cap_done_efd = efd;
    pthread_mutex_lock(&srv->cap_q_lock);
    srv->cap_stop = false;
    pthread_mutex_unlock(&srv->cap_q_lock);
    if (pthread_create(&srv->cap_tid, NULL, cap_worker_main, srv) != 0) {
        (void)epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, efd, NULL);
        close(efd);
        srv->cap_done_efd = -1;
        return false;
    }
    srv->cap_worker_started = true;
    return true;
}

static void drain_cap_done(struct dijun_bridge_server *srv) {
    if (srv->cap_done_efd >= 0) {
        uint64_t cnt = 0;
        while (read(srv->cap_done_efd, &cnt, sizeof(cnt)) > 0) {
        }
    }
    for (;;) {
        struct dijun_cap_done item;
        bool has_item = false;
        pthread_mutex_lock(&srv->cap_q_lock);
        if (srv->cap_done_count > 0u) {
            item = srv->cap_done_q[srv->cap_done_head];
            srv->cap_done_head = (srv->cap_done_head + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
            srv->cap_done_count--;
            has_item = true;
        }
        pthread_mutex_unlock(&srv->cap_q_lock);
        if (!has_item) break;
        if (item.slot >= DIJUN_BRIDGE_MAX_SESSIONS) continue;
        struct dijun_client_session *sess = &srv->sessions[item.slot];
        if (!sess->active || item.session_gen == 0u || item.session_gen != sess->session_gen) {
            continue;
        }
        sess->cap_inflight = false;
        if (render_sess_inflight(srv, item.slot)) {
            continue;
        }
        if (item.send_rc != 0 || sess->fd < 0) {
            reap_session(srv, item.slot);
            continue;
        }
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR;
        ev.data.u32 = TAG_SESS_BASE + (uint32_t)item.slot;
        if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_ADD, sess->fd, &ev) != 0) {
            reap_session(srv, item.slot);
        }
    }
}

static int init_cond_monotonic(pthread_cond_t *cv) {
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) != 0) return -1;
    (void)pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    int rc = pthread_cond_init(cv, &attr);
    pthread_condattr_destroy(&attr);
    return rc;
}

static void rearm_ctrl_timer(struct dijun_render_worker_ctx *rw) {
    if (!rw || rw->ctrl_tfd < 0) return;
    uint64_t earliest = UINT64_MAX;
    if (rw->pm_active && rw->pm_deadline_ms < earliest) {
        earliest = rw->pm_deadline_ms;
    }
    if (rw->route_count > 0u && rw->route_q[rw->route_head].deadline_ms < earliest) {
        earliest = rw->route_q[rw->route_head].deadline_ms;
    }
    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    if (earliest != UINT64_MAX) {
        uint64_t now = mono_ms();
        if (earliest <= now) {
            its.it_value.tv_nsec = 1l;
        } else {
            uint64_t diff = earliest - now;
            if (rw->route_count > 0u && diff > 2ull) {
                diff = 2ull;
            }
            its.it_value.tv_sec = (time_t)(diff / 1000ull);
            its.it_value.tv_nsec = (long)((diff % 1000ull) * 1000000l);
        }
    }
    (void)timerfd_settime(rw->ctrl_tfd, 0, &its, NULL);
}

static void resume_deferred_session(struct dijun_bridge_server *srv,
                                    struct dijun_render_worker_ctx *rw,
                                    size_t slot, uint32_t gen, int send_rc) {
    if (slot >= DIJUN_BRIDGE_MAX_SESSIONS) return;
    struct dijun_client_session *sess = &srv->sessions[slot];
    if (!sess->active || gen == 0u || gen != sess->session_gen) return;
    if (rw) rw->sess_inflight[slot] = false;
    if (sess->cap_inflight) return;
    if (send_rc != 0 || sess->fd < 0) {
        reap_session(srv, slot);
        return;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR;
    ev.data.u32 = TAG_SESS_BASE + (uint32_t)slot;
    if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_ADD, sess->fd, &ev) != 0) {
        reap_session(srv, slot);
    }
}

static int send_pm_reply(int fd, uint32_t req_id, int status, uint32_t drain_ms) {
    struct dijun_sc_hdr resp_hdr;
    memset(&resp_hdr, 0, sizeof(resp_hdr));
    resp_hdr.magic = DIJUN_SC_MAGIC;
    resp_hdr.version = DIJUN_SC_VERSION;
    resp_hdr.subsys = DIJUN_SUBSYS_AUDIO;
    resp_hdr.msg_type = DIJUN_MSG_RESP;
    resp_hdr.opcode = DIJUN_AUDIO_OP_PRE_ROUTE_MUTE;
    resp_hdr.req_id = req_id;
    resp_hdr.status = status;
    resp_hdr.payload_len = (status == 0) ? (uint32_t)sizeof(drain_ms) : 0u;
    return dijun_sc_send_frame(fd, &resp_hdr, (status == 0) ? &drain_ms : NULL, NULL, 0);
}

static int send_route_reply(int fd, uint32_t req_id, int status) {
    struct dijun_sc_hdr resp_hdr;
    memset(&resp_hdr, 0, sizeof(resp_hdr));
    resp_hdr.magic = DIJUN_SC_MAGIC;
    resp_hdr.version = DIJUN_SC_VERSION;
    resp_hdr.subsys = DIJUN_SUBSYS_AUDIO;
    resp_hdr.msg_type = DIJUN_MSG_RESP;
    resp_hdr.opcode = DIJUN_AUDIO_OP_SET_ROUTE;
    resp_hdr.req_id = req_id;
    resp_hdr.status = status;
    return dijun_sc_send_frame(fd, &resp_hdr, NULL, NULL, 0);
}

static void *render_worker_main(void *arg) {
    struct dijun_render_worker_ctx *rw = (struct dijun_render_worker_ctx *)arg;
    struct dijun_bridge_server *srv = rw->srv;
    for (;;) {
        struct dijun_render_job job;
        pthread_mutex_lock(&rw->q_lock);
        while (!rw->stop && (rw->req_count == 0u || rw->route_barrier)) {
            pthread_cond_wait(&rw->q_cv, &rw->q_lock);
        }
        if (rw->stop) {
            pthread_mutex_unlock(&rw->q_lock);
            break;
        }
        job = rw->req_q[rw->req_head];
        rw->req_head = (rw->req_head + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
        rw->req_count--;
        pthread_mutex_unlock(&rw->q_lock);

        int s_rc;
        if (job.is_bp_drain) {
            xr_audio_drain_bp_preroute_silence(&srv->audio);
            s_rc = send_pm_reply(job.client_fd, job.req_id, 0, 0u);
        } else {
            struct dijun_audio_xfer_resp xresp;
            memset(&xresp, 0, sizeof(xresp));
            int rc = xr_audio_commit_render(&srv->audio, job.stream_id, job.max_frames, &xresp);

            struct dijun_sc_hdr resp_hdr;
            memset(&resp_hdr, 0, sizeof(resp_hdr));
            resp_hdr.magic = DIJUN_SC_MAGIC;
            resp_hdr.version = DIJUN_SC_VERSION;
            resp_hdr.subsys = DIJUN_SUBSYS_AUDIO;
            resp_hdr.msg_type = DIJUN_MSG_RESP;
            resp_hdr.opcode = DIJUN_AUDIO_OP_COMMIT_RENDER;
            resp_hdr.req_id = job.req_id;
            resp_hdr.status = rc;
            resp_hdr.payload_len = (rc == 0) ? (uint32_t)sizeof(xresp) : 0u;

            s_rc = dijun_sc_send_frame(job.client_fd, &resp_hdr,
                                       (rc == 0) ? &xresp : NULL, NULL, 0);
        }

        pthread_mutex_lock(&rw->q_lock);
        if (rw->done_count < DIJUN_BRIDGE_MAX_SESSIONS) {
            rw->done_q[rw->done_tail].slot = job.slot;
            rw->done_q[rw->done_tail].session_gen = job.session_gen;
            rw->done_q[rw->done_tail].send_rc = s_rc;
            rw->done_tail = (rw->done_tail + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
            rw->done_count++;
        }
        int efd = rw->stop ? -1 : rw->done_efd;
        pthread_mutex_unlock(&rw->q_lock);

        if (efd >= 0) {
            uint64_t one = 1ull;
            ssize_t wr = write(efd, &one, sizeof(one));
            (void)wr;
        }
    }
    pthread_mutex_lock(&rw->q_lock);
    rw->exited = true;
    pthread_cond_broadcast(&rw->exit_cv);
    pthread_mutex_unlock(&rw->q_lock);
    return NULL;
}

static struct dijun_render_worker_ctx *ensure_render_ctx_inited(struct dijun_bridge_server *srv) {
    if (!srv || srv->epoll_fd < 0) return NULL;
    struct dijun_render_worker_ctx *rw = render_ctx_find(srv);
    if (!rw) {
        rw = (struct dijun_render_worker_ctx *)calloc(1u, sizeof(*rw));
        if (!rw) return NULL;
        rw->srv = srv;
        rw->done_efd = -1;
        rw->ctrl_tfd = -1;
        if (pthread_mutex_init(&rw->q_lock, NULL) != 0) {
            free(rw);
            return NULL;
        }
        if (pthread_cond_init(&rw->q_cv, NULL) != 0) {
            pthread_mutex_destroy(&rw->q_lock);
            free(rw);
            return NULL;
        }
        if (init_cond_monotonic(&rw->exit_cv) != 0) {
            pthread_cond_destroy(&rw->q_cv);
            pthread_mutex_destroy(&rw->q_lock);
            free(rw);
            return NULL;
        }
        rw->lock_inited = true;
        pthread_mutex_lock(&g_render_tbl_mu);
        rw->next = g_render_tbl_head;
        g_render_tbl_head = rw;
        pthread_mutex_unlock(&g_render_tbl_mu);
    }
    if (rw->ctrl_tfd < 0) {
        int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
        if (tfd >= 0) {
            struct epoll_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.events = EPOLLIN;
            ev.data.u32 = TAG_CTRL_TIMER;
            if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_ADD, tfd, &ev) != 0) {
                close(tfd);
            } else {
                rw->ctrl_tfd = tfd;
            }
        }
    }
    return rw;
}

static struct dijun_render_worker_ctx *ensure_render_worker_started(struct dijun_bridge_server *srv) {
    struct dijun_render_worker_ctx *rw = ensure_render_ctx_inited(srv);
    if (!rw) return NULL;
    if (rw->worker_started) return rw;
    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) return NULL;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u32 = TAG_RENDER_DONE;
    if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_ADD, efd, &ev) != 0) {
        close(efd);
        return NULL;
    }
    pthread_mutex_lock(&rw->q_lock);
    rw->done_efd = efd;
    rw->stop = false;
    rw->exited = false;
    pthread_mutex_unlock(&rw->q_lock);
    if (pthread_create(&rw->tid, NULL, render_worker_main, rw) != 0) {
        (void)epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, efd, NULL);
        pthread_mutex_lock(&rw->q_lock);
        rw->done_efd = -1;
        pthread_mutex_unlock(&rw->q_lock);
        close(efd);
        return NULL;
    }
    rw->worker_started = true;
    return rw;
}

static void preempt_pending_pm(struct dijun_bridge_server *srv, bool force_zero) {
    struct dijun_render_worker_ctx *rw = render_ctx_find(srv);
    if (!rw || !rw->pm_active) return;
    size_t slot = rw->pm_slot;
    uint32_t gen = rw->pm_gen;
    uint32_t req_id = rw->pm_req_id;
    uint64_t dl = rw->pm_deadline_ms;
    rw->pm_active = false;
    uint64_t now = mono_ms();
    uint32_t rem = (force_zero || now >= dl) ? 0u : (uint32_t)(dl - now);
    if (slot < DIJUN_BRIDGE_MAX_SESSIONS) {
        struct dijun_client_session *sess = &srv->sessions[slot];
        if (sess->active && sess->session_gen == gen && sess->fd >= 0) {
            int s_rc = send_pm_reply(sess->fd, req_id, 0, rem);
            resume_deferred_session(srv, rw, slot, gen, s_rc);
        }
    }
    rearm_ctrl_timer(rw);
}

static void service_pending_ctrl(struct dijun_bridge_server *srv) {
    struct dijun_render_worker_ctx *rw = render_ctx_find(srv);
    if (!rw) return;
    if (rw->ctrl_tfd >= 0) {
        uint64_t exp = 0;
        while (read(rw->ctrl_tfd, &exp, sizeof(exp)) > 0) {
        }
    }
    uint64_t now = mono_ms();
    if (rw->pm_active && now >= rw->pm_deadline_ms) {
        size_t slot = rw->pm_slot;
        uint32_t gen = rw->pm_gen;
        uint32_t req_id = rw->pm_req_id;
        rw->pm_active = false;
        if (slot < DIJUN_BRIDGE_MAX_SESSIONS) {
            struct dijun_client_session *sess = &srv->sessions[slot];
            if (sess->active && sess->session_gen == gen && sess->fd >= 0) {
                bool queued = false;
                if (xr_audio_has_bp_preroute_drain(&srv->audio) &&
                    ensure_render_worker_started(srv) != NULL) {
                    pthread_mutex_lock(&rw->q_lock);
                    if (!rw->stop && rw->req_count < DIJUN_BRIDGE_MAX_SESSIONS) {
                        rw->req_q[rw->req_tail] = (struct dijun_render_job){
                            .slot = slot,
                            .session_gen = gen,
                            .client_fd = sess->fd,
                            .req_id = req_id,
                            .is_bp_drain = true,
                        };
                        rw->req_tail = (rw->req_tail + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
                        rw->req_count++;
                        pthread_cond_signal(&rw->q_cv);
                        queued = true;
                    }
                    pthread_mutex_unlock(&rw->q_lock);
                }
                if (!queued) {
                    int s_rc = send_pm_reply(sess->fd, req_id, 0, 0u);
                    resume_deferred_session(srv, rw, slot, gen, s_rc);
                }
            }
        }
    }
    while (rw->route_count > 0u) {
        struct dijun_pending_route *head = &rw->route_q[rw->route_head];
        now = mono_ms();
        if (xr_audio_has_render_inflight(&srv->audio) && now < head->deadline_ms) {
            break;
        }
        struct dijun_pending_route item = *head;
        rw->route_head = (rw->route_head + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
        rw->route_count--;
        int rc = xr_audio_set_route_ex(&srv->audio, item.route_id, 0u);
        if (item.slot < DIJUN_BRIDGE_MAX_SESSIONS) {
            struct dijun_client_session *sess = &srv->sessions[item.slot];
            if (sess->active && sess->session_gen == item.session_gen && sess->fd >= 0) {
                int s_rc = send_route_reply(sess->fd, item.req_id, rc);
                resume_deferred_session(srv, rw, item.slot, item.session_gen, s_rc);
            }
        }
        if (rw->route_count == 0u) {
            __atomic_fetch_sub(&srv->audio.route_switch_waiters, 1u, __ATOMIC_RELEASE);
            pthread_mutex_lock(&rw->q_lock);
            rw->route_barrier = false;
            pthread_cond_broadcast(&rw->q_cv);
            pthread_mutex_unlock(&rw->q_lock);
        }
    }
    rearm_ctrl_timer(rw);
}

static void drain_render_done(struct dijun_bridge_server *srv) {
    struct dijun_render_worker_ctx *rw = render_ctx_find(srv);
    if (!rw) return;
    if (rw->done_efd >= 0) {
        uint64_t cnt = 0;
        while (read(rw->done_efd, &cnt, sizeof(cnt)) > 0) {
        }
    }
    for (;;) {
        struct dijun_render_done item;
        bool has_item = false;
        pthread_mutex_lock(&rw->q_lock);
        if (rw->done_count > 0u) {
            item = rw->done_q[rw->done_head];
            rw->done_head = (rw->done_head + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
            rw->done_count--;
            has_item = true;
        }
        pthread_mutex_unlock(&rw->q_lock);
        if (!has_item) break;
        resume_deferred_session(srv, rw, item.slot, item.session_gen, item.send_rc);
    }
    service_pending_ctrl(srv);
}

static int handle_audio_request(struct dijun_bridge_server *srv,
                                struct dijun_client_session *sess,
                                size_t slot,
                                const struct dijun_sc_hdr *req_hdr,
                                const uint8_t *req_payload) {
    struct dijun_sc_hdr resp_hdr;
    memset(&resp_hdr, 0, sizeof(resp_hdr));
    resp_hdr.magic = DIJUN_SC_MAGIC;
    resp_hdr.version = DIJUN_SC_VERSION;
    resp_hdr.subsys = DIJUN_SUBSYS_AUDIO;
    resp_hdr.msg_type = DIJUN_MSG_RESP;
    resp_hdr.opcode = req_hdr->opcode;
    resp_hdr.req_id = req_hdr->req_id;

    uint8_t resp_payload[sizeof(struct dijun_bt_lhdcv5_encode_resp_hdr) + DIJUN_BT_LHDCV5_MAX_OUT_BYTES];
    memset(resp_payload, 0, 256u);
    int out_fds[2] = { -1, -1 };
    size_t out_fd_cnt = 0;
    int rc = 0;

    switch (req_hdr->opcode) {
    case DIJUN_AUDIO_OP_STATUS: {
        struct dijun_audio_status_resp st;
        xr_audio_get_status(&srv->audio, &st);
        memcpy(resp_payload, &st, sizeof(st));
        resp_hdr.payload_len = sizeof(st);
        break;
    }
    case DIJUN_AUDIO_OP_OPEN_RENDER:
    case DIJUN_AUDIO_OP_OPEN_CAPTURE: {
        if (req_hdr->payload_len != sizeof(struct dijun_audio_open_req)) {
            rc = -EINVAL;
            break;
        }
        if (!session_has_stream_slot(sess)) {
            rc = -ENOSPC;
            break;
        }
        bool is_cap = (req_hdr->opcode == DIJUN_AUDIO_OP_OPEN_CAPTURE);
        struct dijun_audio_open_req oreq;
        struct dijun_audio_open_resp oresp;
        memcpy(&oreq, req_payload, sizeof(oreq));
        memset(&oresp, 0, sizeof(oresp));
        rc = xr_audio_open_stream(&srv->audio, is_cap, &oreq, &oresp, &out_fds[0], &out_fds[1]);
        if (rc == 0) {
            session_track_stream(sess, oresp.stream_id);
            memcpy(resp_payload, &oresp, sizeof(oresp));
            resp_hdr.payload_len = sizeof(oresp);
            resp_hdr.fd_count = 2;
            out_fd_cnt = 2;
        }
        break;
    }
    case DIJUN_AUDIO_OP_CLOSE_RENDER:
    case DIJUN_AUDIO_OP_CLOSE_CAPTURE: {
        if (req_hdr->payload_len != sizeof(struct dijun_audio_stream_cmd)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_audio_stream_cmd cmd;
        memcpy(&cmd, req_payload, sizeof(cmd));
        if (!session_owns_stream(sess, cmd.stream_id)) {
            rc = -EPERM;
            break;
        }
        if (req_hdr->opcode == DIJUN_AUDIO_OP_CLOSE_RENDER) {
            preempt_pending_pm(srv, false);
        }
        rc = xr_audio_close_stream(&srv->audio, cmd.stream_id);
        session_untrack_stream(sess, cmd.stream_id);
        break;
    }
    case DIJUN_AUDIO_OP_START_RENDER:
    case DIJUN_AUDIO_OP_STOP_RENDER:
    case DIJUN_AUDIO_OP_PAUSE_RENDER:
    case DIJUN_AUDIO_OP_RESUME_RENDER:
    case DIJUN_AUDIO_OP_FLUSH_RENDER:
    case DIJUN_AUDIO_OP_SET_VOLUME:
    case DIJUN_AUDIO_OP_SET_MUTE:
    case DIJUN_AUDIO_OP_START_CAPTURE:
    case DIJUN_AUDIO_OP_STOP_CAPTURE: {
        if (req_hdr->payload_len != sizeof(struct dijun_audio_stream_cmd)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_audio_stream_cmd cmd;
        memcpy(&cmd, req_payload, sizeof(cmd));
        if (!session_owns_stream(sess, cmd.stream_id)) {
            rc = -EPERM;
            break;
        }
        rc = xr_audio_stream_ctl(&srv->audio, req_hdr->opcode, cmd.stream_id, cmd.arg_u32);
        break;
    }
    case DIJUN_AUDIO_OP_SET_MIC_MUTE:
    case DIJUN_AUDIO_OP_SET_VOICE_VOL: {
        if (req_hdr->payload_len != sizeof(struct dijun_audio_stream_cmd)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_audio_stream_cmd cmd;
        memcpy(&cmd, req_payload, sizeof(cmd));
        rc = xr_audio_stream_ctl(&srv->audio, req_hdr->opcode, 0, cmd.arg_u32);
        break;
    }
    case DIJUN_AUDIO_OP_GET_MIC_MUTE: {
        uint32_t muted = __atomic_load_n(&srv->audio.mic_muted, __ATOMIC_ACQUIRE) ? 1u : 0u;
        memcpy(resp_payload, &muted, sizeof(muted));
        resp_hdr.payload_len = sizeof(muted);
        break;
    }
    case DIJUN_AUDIO_OP_COMMIT_RENDER: {
        if (req_hdr->payload_len != sizeof(struct dijun_audio_stream_cmd)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_audio_stream_cmd cmd;
        memcpy(&cmd, req_payload, sizeof(cmd));
        if (!session_owns_stream(sess, cmd.stream_id)) {
            rc = -EPERM;
            break;
        }
        if (sess->cap_inflight || render_sess_inflight(srv, slot)) {
            rc = -EAGAIN;
            break;
        }
        struct dijun_render_worker_ctx *rw = ensure_render_worker_started(srv);
        if (rw) {
            bool queued = false;
            bool q_full = false;
            bool del_failed = false;
            pthread_mutex_lock(&rw->q_lock);
            if (!rw->stop) {
                if (rw->req_count >= DIJUN_BRIDGE_MAX_SESSIONS) {
                    q_full = true;
                } else if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, sess->fd, NULL) != 0 &&
                           errno != ENOENT) {
                    rc = -errno;
                    del_failed = true;
                } else {
                    rw->sess_inflight[slot] = true;
                    rw->req_q[rw->req_tail] = (struct dijun_render_job){
                        .slot = slot,
                        .session_gen = sess->session_gen,
                        .client_fd = sess->fd,
                        .req_id = req_hdr->req_id,
                        .stream_id = cmd.stream_id,
                        .max_frames = cmd.arg_u32,
                    };
                    rw->req_tail = (rw->req_tail + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
                    rw->req_count++;
                    pthread_cond_signal(&rw->q_cv);
                    queued = true;
                }
            }
            pthread_mutex_unlock(&rw->q_lock);
            if (del_failed) break;
            if (q_full) {
                rc = -EAGAIN;
                break;
            }
            if (queued) return DIJUN_BRIDGE_DEFERRED;
        }
        struct dijun_audio_xfer_resp xresp;
        memset(&xresp, 0, sizeof(xresp));
        rc = xr_audio_commit_render(&srv->audio, cmd.stream_id, cmd.arg_u32, &xresp);
        if (rc == 0) {
            memcpy(resp_payload, &xresp, sizeof(xresp));
            resp_hdr.payload_len = sizeof(xresp);
        }
        break;
    }
    case DIJUN_AUDIO_OP_PULL_CAPTURE: {
        if (req_hdr->payload_len != sizeof(struct dijun_audio_stream_cmd)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_audio_stream_cmd cmd;
        memcpy(&cmd, req_payload, sizeof(cmd));
        if (!session_owns_stream(sess, cmd.stream_id)) {
            rc = -EPERM;
            break;
        }
        if (!sess->cap_inflight && !render_sess_inflight(srv, slot) && ensure_cap_worker_started(srv)) {
            bool queued = false;
            bool del_failed = false;
            pthread_mutex_lock(&srv->cap_q_lock);
            if (!srv->cap_stop && srv->cap_req_count < DIJUN_BRIDGE_MAX_SESSIONS) {
                if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, sess->fd, NULL) != 0 && errno != ENOENT) {
                    rc = -errno;
                    del_failed = true;
                } else {
                    sess->cap_inflight = true;
                    srv->cap_req_q[srv->cap_req_tail] = (struct dijun_cap_job){
                        .slot = slot,
                        .session_gen = sess->session_gen,
                        .client_fd = sess->fd,
                        .req_id = req_hdr->req_id,
                        .stream_id = cmd.stream_id,
                        .req_frames = cmd.arg_u32,
                    };
                    srv->cap_req_tail = (srv->cap_req_tail + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
                    srv->cap_req_count++;
                    pthread_cond_signal(&srv->cap_q_cv);
                    queued = true;
                }
            }
            pthread_mutex_unlock(&srv->cap_q_lock);
            if (del_failed) {
                break;
            }
            if (queued) {
                return DIJUN_BRIDGE_DEFERRED;
            }
        }
        struct dijun_audio_xfer_resp xresp;
        memset(&xresp, 0, sizeof(xresp));
        rc = xr_audio_pull_capture(&srv->audio, cmd.stream_id, cmd.arg_u32, &xresp);
        if (rc == 0) {
            memcpy(resp_payload, &xresp, sizeof(xresp));
            resp_hdr.payload_len = sizeof(xresp);
        }
        break;
    }
    case DIJUN_AUDIO_OP_SET_ROUTE: {
        if (req_hdr->payload_len != sizeof(struct dijun_audio_route_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_audio_route_req rreq;
        memcpy(&rreq, req_payload, sizeof(rreq));
        preempt_pending_pm(srv, false);
        if (rreq.route_id >= 1u && rreq.route_id <= DIJUN_AUDIO_ROUTE_DP_AUX &&
            !sess->cap_inflight && !render_sess_inflight(srv, slot)) {
            struct dijun_render_worker_ctx *cur_rw = render_ctx_find(srv);
            uint32_t cur_out = __atomic_load_n(&srv->audio.active_out_route, __ATOMIC_ACQUIRE);
            bool need_wait = (cur_rw && cur_rw->route_count > 0u) ||
                             (rreq.route_id != cur_out && xr_audio_has_render_inflight(&srv->audio));
            if (need_wait) {
                struct dijun_render_worker_ctx *rw = ensure_render_ctx_inited(srv);
                if (rw && rw->ctrl_tfd >= 0 && rw->route_count < DIJUN_BRIDGE_MAX_SESSIONS) {
                    if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, sess->fd, NULL) != 0 &&
                        errno != ENOENT) {
                        rc = -errno;
                        break;
                    }
                    rw->sess_inflight[slot] = true;
                    rw->route_q[rw->route_tail] = (struct dijun_pending_route){
                        .slot = slot,
                        .session_gen = sess->session_gen,
                        .req_id = req_hdr->req_id,
                        .route_id = rreq.route_id,
                        .deadline_ms = mono_ms() + XR_AUDIO_SET_ROUTE_WAIT_MS,
                    };
                    rw->route_tail = (rw->route_tail + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
                    rw->route_count++;
                    if (rw->route_count == 1u) {
                        __atomic_fetch_add(&srv->audio.route_switch_waiters, 1u, __ATOMIC_ACQ_REL);
                        xr_audio_preempt_render_for_route(&srv->audio);
                        pthread_mutex_lock(&rw->q_lock);
                        rw->route_barrier = true;
                        pthread_mutex_unlock(&rw->q_lock);
                    }
                    rearm_ctrl_timer(rw);
                    return DIJUN_BRIDGE_DEFERRED;
                }
            }
        }
        rc = xr_audio_set_route_ex(&srv->audio, rreq.route_id, 0u);
        break;
    }
    case DIJUN_AUDIO_OP_SET_CALL_MODE: {
        if (req_hdr->payload_len != sizeof(struct dijun_audio_route_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_audio_route_req rreq;
        memcpy(&rreq, req_payload, sizeof(rreq));
        preempt_pending_pm(srv, false);
        rc = xr_audio_set_call_mode_with_route(&srv->audio, rreq.call_mode, rreq.route_id);
        break;
    }
    /* W47 BT Offload + HFP + ASHA + Experimental LE Audio */
    case DIJUN_AUDIO_OP_BT_OFFLOAD_START: {
        if (req_hdr->payload_len != sizeof(struct dijun_bt_offload_codec_cfg)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_bt_offload_codec_cfg bcfg;
        struct dijun_bt_offload_state_resp bst;
        memcpy(&bcfg, req_payload, sizeof(bcfg));
        memset(&bst, 0, sizeof(bst));
        rc = xr_btaudio_offload_start(&srv->audio.bt_offload, &srv->audio, &bcfg, &bst);
        sess->owns_bt_offload = (rc == 0);
        memcpy(resp_payload, &bst, sizeof(bst));
        resp_hdr.payload_len = sizeof(bst);
        break;
    }
    case DIJUN_AUDIO_OP_BT_OFFLOAD_UPDATE_CONFIG: {
        if (req_hdr->payload_len != sizeof(struct dijun_bt_offload_codec_cfg)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_bt_offload_codec_cfg bcfg;
        struct dijun_bt_offload_state_resp bst;
        memcpy(&bcfg, req_payload, sizeof(bcfg));
        memset(&bst, 0, sizeof(bst));
        rc = xr_btaudio_offload_update(&srv->audio.bt_offload, &srv->audio, &bcfg, &bst);
        sess->owns_bt_offload = (rc == 0);
        memcpy(resp_payload, &bst, sizeof(bst));
        resp_hdr.payload_len = sizeof(bst);
        break;
    }
    case DIJUN_AUDIO_OP_BT_OFFLOAD_SUSPEND: {
        struct dijun_bt_offload_state_resp bst;
        memset(&bst, 0, sizeof(bst));
        rc = xr_btaudio_offload_suspend(&srv->audio.bt_offload, &srv->audio, &bst);
        memcpy(resp_payload, &bst, sizeof(bst));
        resp_hdr.payload_len = sizeof(bst);
        break;
    }
    case DIJUN_AUDIO_OP_BT_OFFLOAD_STOP: {
        struct dijun_bt_offload_state_resp bst;
        memset(&bst, 0, sizeof(bst));
        rc = xr_btaudio_offload_stop(&srv->audio.bt_offload, &srv->audio, false, &bst);
        sess->owns_bt_offload = false;
        memcpy(resp_payload, &bst, sizeof(bst));
        resp_hdr.payload_len = sizeof(bst);
        break;
    }
    case DIJUN_AUDIO_OP_BT_OFFLOAD_GET_STATE: {
        struct dijun_bt_offload_state_resp bst;
        xr_btaudio_offload_get_state(&srv->audio.bt_offload, &bst);
        memcpy(resp_payload, &bst, sizeof(bst));
        resp_hdr.payload_len = sizeof(bst);
        break;
    }
    case DIJUN_AUDIO_OP_BT_OFFLOAD_SET_EXT_CFG: {
        if (req_hdr->payload_len != sizeof(struct dijun_bt_offload_ext_cfg_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_bt_offload_ext_cfg_req ereq;
        struct dijun_bt_offload_state_resp bst;
        memcpy(&ereq, req_payload, sizeof(ereq));
        memset(&bst, 0, sizeof(bst));
        rc = xr_btaudio_offload_set_ext_cfg(&srv->audio.bt_offload, &srv->audio, &ereq, &bst);
        sess->owns_bt_offload = (rc == 0);
        memcpy(resp_payload, &bst, sizeof(bst));
        resp_hdr.payload_len = sizeof(bst);
        break;
    }
    case DIJUN_AUDIO_OP_BT_SET_LEA_EXPERIMENTAL: {
        if (req_hdr->payload_len != sizeof(struct dijun_bt_lea_toggle_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_bt_lea_toggle_req treq;
        struct dijun_bt_dsp_info_resp dinfo;
        memcpy(&treq, req_payload, sizeof(treq));
        memset(&dinfo, 0, sizeof(dinfo));
        rc = xr_btaudio_offload_set_lea_experimental(&srv->audio.bt_offload,
                                                    treq.enable != 0u, &dinfo);
        memcpy(resp_payload, &dinfo, sizeof(dinfo));
        resp_hdr.payload_len = sizeof(dinfo);
        break;
    }
    case DIJUN_AUDIO_OP_BT_ISO_SETUP: {
        if (req_hdr->payload_len != sizeof(struct dijun_bt_iso_setup_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_bt_iso_setup_req ireq;
        struct dijun_bt_dsp_info_resp dinfo;
        memcpy(&ireq, req_payload, sizeof(ireq));
        memset(&dinfo, 0, sizeof(dinfo));
        rc = xr_btaudio_offload_iso_setup(&srv->audio.bt_offload, &srv->audio, &ireq, &dinfo);
        memcpy(resp_payload, &dinfo, sizeof(dinfo));
        resp_hdr.payload_len = sizeof(dinfo);
        break;
    }
    case DIJUN_AUDIO_OP_BT_SET_HFP_AT_BAC: {
        if (req_hdr->payload_len != sizeof(struct dijun_bt_hfp_atbac_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_bt_hfp_atbac_req hreq;
        struct dijun_bt_offload_state_resp bst;
        memcpy(&hreq, req_payload, sizeof(hreq));
        memset(&bst, 0, sizeof(bst));
        rc = xr_btaudio_offload_set_hfp_at_bac(&srv->audio.bt_offload, &srv->audio, &hreq, &bst);
        sess->owns_bt_offload = (rc == 0);
        memcpy(resp_payload, &bst, sizeof(bst));
        resp_hdr.payload_len = sizeof(bst);
        break;
    }
    case DIJUN_AUDIO_OP_BT_GET_DSP_INFO: {
        struct dijun_bt_dsp_info_resp dinfo;
        xr_btaudio_offload_get_dsp_info(&srv->audio.bt_offload, &dinfo);
        memcpy(resp_payload, &dinfo, sizeof(dinfo));
        resp_hdr.payload_len = sizeof(dinfo);
        break;
    }
    /* W47 v3 LHDC V5 Sidecar Encoder Bridge */
    case DIJUN_AUDIO_OP_BT_LHDCV5_OPEN: {
        if (req_hdr->payload_len != sizeof(struct dijun_bt_lhdcv5_open_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_bt_lhdcv5_open_req lreq;
        struct dijun_bt_lhdcv5_state_resp lst;
        memcpy(&lreq, req_payload, sizeof(lreq));
        memset(&lst, 0, sizeof(lst));
        rc = xr_btaudio_lhdcv5_open(&srv->audio.bt_lhdcv5, &srv->audio, &lreq, &lst);
        sess->owns_bt_lhdcv5 = (rc == 0);
        memcpy(resp_payload, &lst, sizeof(lst));
        resp_hdr.payload_len = sizeof(lst);
        break;
    }
    case DIJUN_AUDIO_OP_BT_LHDCV5_ENCODE: {
        if (req_hdr->payload_len < sizeof(struct dijun_bt_lhdcv5_encode_req_hdr)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_bt_lhdcv5_encode_req_hdr ehdr;
        memcpy(&ehdr, req_payload, sizeof(ehdr));
        if (ehdr.pcm_bytes == 0u || ehdr.pcm_bytes > DIJUN_BT_LHDCV5_MAX_PCM_BYTES ||
            req_hdr->payload_len != sizeof(ehdr) + ehdr.pcm_bytes) {
            rc = -EINVAL;
            break;
        }
        uint32_t cap = ehdr.max_out_bytes;
        if (cap == 0u || cap > DIJUN_BT_LHDCV5_MAX_OUT_BYTES) {
            cap = DIJUN_BT_LHDCV5_MAX_OUT_BYTES;
        }
        struct dijun_bt_lhdcv5_encode_resp_hdr rh;
        memset(&rh, 0, sizeof(rh));
        uint8_t *enc_dst = resp_payload + sizeof(rh);
        rc = xr_btaudio_lhdcv5_encode(&srv->audio.bt_lhdcv5, &srv->audio,
                                      req_payload + sizeof(ehdr), ehdr.pcm_bytes,
                                      enc_dst, cap, &rh);
        if (rc != 0) {
            sess->owns_bt_lhdcv5 = false;
            rh.encoded_bytes = 0u;
        }
        memcpy(resp_payload, &rh, sizeof(rh));
        resp_hdr.payload_len = (uint32_t)(sizeof(rh) + rh.encoded_bytes);
        break;
    }
    case DIJUN_AUDIO_OP_BT_LHDCV5_SET_BITRATE: {
        if (req_hdr->payload_len != sizeof(struct dijun_bt_lhdcv5_bitrate_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_bt_lhdcv5_bitrate_req breq;
        struct dijun_bt_lhdcv5_state_resp lst;
        memcpy(&breq, req_payload, sizeof(breq));
        memset(&lst, 0, sizeof(lst));
        rc = xr_btaudio_lhdcv5_set_bitrate(&srv->audio.bt_lhdcv5, &breq, &lst);
        memcpy(resp_payload, &lst, sizeof(lst));
        resp_hdr.payload_len = sizeof(lst);
        break;
    }
    case DIJUN_AUDIO_OP_BT_LHDCV5_CLOSE: {
        struct dijun_bt_lhdcv5_state_resp lst;
        memset(&lst, 0, sizeof(lst));
        rc = xr_btaudio_lhdcv5_close(&srv->audio.bt_lhdcv5, false, &lst);
        sess->owns_bt_lhdcv5 = false;
        memcpy(resp_payload, &lst, sizeof(lst));
        resp_hdr.payload_len = sizeof(lst);
        break;
    }
    case DIJUN_AUDIO_OP_BT_LHDCV5_GET_STATE: {
        struct dijun_bt_lhdcv5_state_resp lst;
        xr_btaudio_lhdcv5_get_state(&srv->audio.bt_lhdcv5, &lst);
        memcpy(resp_payload, &lst, sizeof(lst));
        resp_hdr.payload_len = sizeof(lst);
        break;
    }
    /* Post-W48 Full-Power Acoustics, SpatialDap Spatial, Anti-Pop Mute & USB DAC Bit-Perfect */
    case DIJUN_AUDIO_OP_SET_AUDIO_PROFILE: {
        if (req_hdr->payload_len != sizeof(struct dijun_audio_profile_cfg)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_audio_profile_cfg pcfg;
        memcpy(&pcfg, req_payload, sizeof(pcfg));
        rc = xr_audio_set_profile(&srv->audio, &pcfg);
        struct dijun_audio_profile_cfg out_cfg;
        xr_audio_get_profile(&srv->audio, &out_cfg);
        memcpy(resp_payload, &out_cfg, sizeof(out_cfg));
        resp_hdr.payload_len = sizeof(out_cfg);
        break;
    }
    case DIJUN_AUDIO_OP_GET_AUDIO_PROFILE: {
        struct dijun_audio_profile_cfg out_cfg;
        xr_audio_get_profile(&srv->audio, &out_cfg);
        memcpy(resp_payload, &out_cfg, sizeof(out_cfg));
        resp_hdr.payload_len = sizeof(out_cfg);
        break;
    }
    case DIJUN_AUDIO_OP_PRE_ROUTE_MUTE: {
        if (req_hdr->payload_len != sizeof(struct dijun_audio_preroute_mute_req)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_audio_preroute_mute_req mreq;
        memcpy(&mreq, req_payload, sizeof(mreq));
        bool mute_down = ((mreq.flags & 1u) != 0u);
        preempt_pending_pm(srv, !mute_down);
        uint32_t drain_ms = 0u;
        rc = xr_audio_pre_route_mute_ex(&srv->audio, &mreq, &drain_ms);
        if (rc == 0) {
            if (mute_down && drain_ms > 0u &&
                !sess->cap_inflight && !render_sess_inflight(srv, slot)) {
                struct dijun_render_worker_ctx *rw = ensure_render_ctx_inited(srv);
                if (rw && rw->ctrl_tfd >= 0) {
                    if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, sess->fd, NULL) == 0 ||
                        errno == ENOENT) {
                        rw->sess_inflight[slot] = true;
                        rw->pm_active = true;
                        rw->pm_slot = slot;
                        rw->pm_gen = sess->session_gen;
                        rw->pm_req_id = req_hdr->req_id;
                        rw->pm_deadline_ms = mono_ms() + drain_ms;
                        rearm_ctrl_timer(rw);
                        return DIJUN_BRIDGE_DEFERRED;
                    }
                }
            }
            memcpy(resp_payload, &drain_ms, sizeof(drain_ms));
            resp_hdr.payload_len = (uint32_t)sizeof(drain_ms);
        }
        break;
    }
    case DIJUN_AUDIO_OP_GET_USB_DAC_STATE: {
        struct dijun_usb_dac_state_resp dresp;
        memset(&dresp, 0, sizeof(dresp));
        rc = xr_audio_get_usb_dac_state(&srv->audio, &dresp);
        memcpy(resp_payload, &dresp, sizeof(dresp));
        resp_hdr.payload_len = sizeof(dresp);
        break;
    }
    case DIJUN_AUDIO_OP_SET_SPATIAL_MUTEX: {
        if (req_hdr->payload_len != sizeof(struct dijun_audio_spatial_mutex_cfg)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_audio_spatial_mutex_cfg mreq, mresp;
        memcpy(&mreq, req_payload, sizeof(mreq));
        memset(&mresp, 0, sizeof(mresp));
        uint64_t owner_token = (((uint64_t)(slot + 1u)) << 32) | (uint64_t)sess->session_gen;
        rc = xr_audio_set_spatial_mutex_owned(&srv->audio, &mreq, (uint32_t)sess->peer_pid,
                                              owner_token, &mresp);
        if (rc == 0) {
            if (mresp.dax3_spatial_bypass != 0u) {
                for (size_t i = 0; i < DIJUN_BRIDGE_MAX_SESSIONS; i++) {
                    if (&srv->sessions[i] != sess && srv->sessions[i].owns_spatial_mutex) {
                        srv->sessions[i].owns_spatial_mutex = false;
                        srv->sessions[i].spatial_mutex_token = 0ull;
                    }
                }
                sess->owns_spatial_mutex = true;
                sess->spatial_mutex_token = owner_token;
            } else {
                for (size_t i = 0; i < DIJUN_BRIDGE_MAX_SESSIONS; i++) {
                    if (srv->sessions[i].owns_spatial_mutex) {
                        srv->sessions[i].owns_spatial_mutex = false;
                        srv->sessions[i].spatial_mutex_token = 0ull;
                    }
                }
            }
        }
        memcpy(resp_payload, &mresp, sizeof(mresp));
        resp_hdr.payload_len = sizeof(mresp);
        break;
    }
    case DIJUN_AUDIO_OP_GET_SPATIAL_MUTEX: {
        struct dijun_audio_spatial_mutex_cfg mresp;
        xr_audio_get_spatial_mutex(&srv->audio, &mresp);
        memcpy(resp_payload, &mresp, sizeof(mresp));
        resp_hdr.payload_len = sizeof(mresp);
        break;
    }
    default:
        rc = -ENOTSUP;
        break;
    }

    resp_hdr.status = rc;
    int s_rc = dijun_sc_send_frame(sess->fd, &resp_hdr, resp_payload,
                                   out_fd_cnt ? out_fds : NULL, out_fd_cnt);
    for (size_t i = 0; i < out_fd_cnt; i++) {
        if (out_fds[i] >= 0) close(out_fds[i]);
    }
    return s_rc;
}

static int handle_session_readable(struct dijun_bridge_server *srv, size_t slot) {
    struct dijun_client_session *sess = &srv->sessions[slot];
    struct dijun_sc_hdr hdr;
    uint8_t payload[DIJUN_SC_MAX_PAYLOAD];
    int in_fds[DIJUN_SC_MAX_FDS];
    size_t in_fd_cnt = 0;

    int rc = dijun_sc_recv_frame(sess->fd, &hdr, payload, sizeof(payload),
                                 in_fds, DIJUN_SC_MAX_FDS, &in_fd_cnt);
    if (rc != 0) {
        if (rc == -EPROTO) srv->rejected_FormatOrCred++;
        reap_session(srv, slot);
        return rc;
    }

    for (size_t i = 0; i < in_fd_cnt; i++) {
        if (in_fds[i] >= 0) close(in_fds[i]);
    }

    if (hdr.msg_type == DIJUN_MSG_PING_PONG) {
        struct dijun_ping_resp pong;
        memset(&pong, 0, sizeof(pong));
        pong.bridge_pid = (uint32_t)getpid();
        pong.active_sessions = srv->active_sessions;
        pong.reaped_sessions = srv->reaped_sessions;
        pong.stage_mask = srv->cfg.stage_mask;
        pong.uptime_ms = mono_ms() - srv->start_mono_ms;
        snprintf(pong.build_tag, sizeof(pong.build_tag), "%s", BRIDGE_BUILD_TAG);

        struct dijun_sc_hdr rhdr = {
            .magic = DIJUN_SC_MAGIC,
            .version = DIJUN_SC_VERSION,
            .subsys = hdr.subsys,
            .msg_type = DIJUN_MSG_PING_PONG,
            .opcode = hdr.opcode,
            .fd_count = 0,
            .req_id = hdr.req_id,
            .payload_len = sizeof(pong),
            .status = 0,
        };
        if (dijun_sc_send_frame(sess->fd, &rhdr, &pong, NULL, 0) != 0)
            reap_session(srv, slot);
        return 0;
    }

    if (sess->endpoint_subsys == DIJUN_SUBSYS_AUDIO && hdr.subsys == DIJUN_SUBSYS_AUDIO) {
        int arc = handle_audio_request(srv, sess, slot, &hdr, payload);
        if (arc == DIJUN_BRIDGE_DEFERRED) return 0;
        if (arc != 0) reap_session(srv, slot);
        return 0;
    }

    struct dijun_sc_hdr rhdr = {
        .magic = DIJUN_SC_MAGIC,
        .version = DIJUN_SC_VERSION,
        .subsys = hdr.subsys,
        .msg_type = DIJUN_MSG_RESP,
        .opcode = hdr.opcode,
        .fd_count = 0,
        .req_id = hdr.req_id,
        .payload_len = 0,
        .status = -ENOTSUP,
    };
    if (dijun_sc_send_frame(sess->fd, &rhdr, NULL, NULL, 0) != 0)
        reap_session(srv, slot);
    return 0;
}

static void accept_on_endpoint(struct dijun_bridge_server *srv, size_t ep_idx) {
    int lfd = srv->listen_fds[ep_idx];
    for (;;) {
        int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) break;

        struct ucred cred;
        memset(&cred, 0, sizeof(cred));
        socklen_t clen = sizeof(cred);
        if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
            !uid_allowed_for_endpoint(srv, ep_idx, cred.uid)) {
            srv->rejected_FormatOrCred++;
            close(cfd);
            continue;
        }

        ssize_t slot = -1;
        for (size_t i = 0; i < DIJUN_BRIDGE_MAX_SESSIONS; i++) {
            if (!srv->sessions[i].active) { slot = (ssize_t)i; break; }
        }
        if (slot < 0) {
            close(cfd);
            continue;
        }

        struct dijun_client_session *s = &srv->sessions[slot];
        memset(s, 0, sizeof(*s));
        uint32_t next_gen = ++srv->next_session_gen;
        if (next_gen == 0u) next_gen = ++srv->next_session_gen;
        s->active = true;
        s->session_gen = next_gen;
        s->fd = cfd;
        s->endpoint_subsys = k_endpoints[ep_idx].subsys;
        s->peer_uid = cred.uid;
        s->peer_gid = cred.gid;
        s->peer_pid = cred.pid;
        for (size_t k = 0; k < DIJUN_SESSION_MAX_FDS; k++) s->held_fds[k] = -1;
        {
            struct dijun_render_worker_ctx *rw = render_ctx_find(srv);
            if (rw) rw->sess_inflight[slot] = false;
        }

        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR;
        ev.data.u32 = TAG_SESS_BASE + (uint32_t)slot;
        if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_ADD, cfd, &ev) != 0) {
            close(cfd);
            s->active = false;
            continue;
        }
        srv->active_sessions++;
    }
}

static int normalize_sock_dir_path(const char *src, char *out, size_t cap) {
    if (!src || !src[0] || !out || cap < 2u) return -EINVAL;
    size_t len = strlen(src);
    while (len > 1u && src[len - 1u] == '/') len--;
    if (len >= cap) return -ENAMETOOLONG;
    memcpy(out, src, len);
    out[len] = '\0';
    return 0;
}

int dijun_bridge_init(struct dijun_bridge_server *srv, const struct dijun_bridge_cfg *cfg) {
    if (!srv || !cfg) return -EINVAL;
    memset(srv, 0, sizeof(*srv));
    srv->cfg = *cfg;
    if (!srv->cfg.sock_dir) srv->cfg.sock_dir = DIJUN_SC_SOCK_DIR;
    srv->epoll_fd = -1;
    srv->cap_done_efd = -1;
    for (size_t i = 0; i < DIJUN_BRIDGE_ENDPOINTS; i++) srv->listen_fds[i] = -1;
    srv->start_mono_ms = mono_ms();
    pthread_mutex_init(&srv->cap_q_lock, NULL);
    pthread_cond_init(&srv->cap_q_cv, NULL);
    srv->cap_lock_inited = true;

    char norm_dir[256];
    int nrc = normalize_sock_dir_path(srv->cfg.sock_dir, norm_dir, sizeof(norm_dir));
    if (nrc != 0) {
        dijun_bridge_shutdown(srv);
        return nrc;
    }
    if (mkdir(norm_dir, 0775) != 0 && errno != EEXIST) {
        int e = -errno;
        dijun_bridge_shutdown(srv);
        return e;
    }
    {
        struct stat dst;
        if (lstat(norm_dir, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
            dijun_bridge_shutdown(srv);
            return -ENOTDIR;
        }
    }
    (void)chmod(norm_dir, 0775);

    int rc = xr_audio_init(&srv->audio, srv->cfg.mock_audio);
    if (rc != 0) {
        dijun_bridge_shutdown(srv);
        return rc;
    }

    srv->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (srv->epoll_fd < 0) {
        int e = -errno;
        dijun_bridge_shutdown(srv);
        return e;
    }

    for (size_t i = 0; i < DIJUN_BRIDGE_ENDPOINTS; i++) {
        if (srv->cfg.audio_only && k_endpoints[i].subsys != DIJUN_SUBSYS_AUDIO)
            continue;

        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        int n = snprintf(srv->listen_paths[i], sizeof(srv->listen_paths[i]),
                         "%s/%s", norm_dir, k_endpoints[i].name);
        if (n <= 0 || (size_t)n >= sizeof(addr.sun_path)) {
            dijun_bridge_shutdown(srv);
            return -ENAMETOOLONG;
        }
        memcpy(addr.sun_path, srv->listen_paths[i], (size_t)n + 1u);
        (void)unlink(addr.sun_path);

        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            int e = -errno;
            dijun_bridge_shutdown(srv);
            return e;
        }
        int brc;
        int berr = 0;
        if ((k_endpoints[i].mode & 0007) == 0) {
            /* Atomic owner-only bind via mutex-serialized umask(0077) before lchown+chmod+listen
             * so security sockets never have a transient world-accessible window. */
            pthread_mutex_lock(&g_bridge_umask_mu);
            mode_t prev_um = umask(0077);
            brc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
            berr = errno;
            (void)umask(prev_um);
            pthread_mutex_unlock(&g_bridge_umask_mu);
        } else {
            brc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
            berr = errno;
        }
        if (brc != 0) {
            close(fd);
            dijun_bridge_shutdown(srv);
            return -berr;
        }
        struct stat bst;
        if (lstat(addr.sun_path, &bst) != 0 || !S_ISSOCK(bst.st_mode)) {
            close(fd);
            (void)unlink(addr.sun_path);
            dijun_bridge_shutdown(srv);
            return -EPERM;
        }
        ino_t bound_ino = bst.st_ino;
        if (geteuid() == 0) {
            if (lchown(addr.sun_path, k_endpoints[i].owner_uid, k_endpoints[i].owner_gid) != 0 &&
                (k_endpoints[i].mode & 0007) == 0) {
                int e = -errno;
                close(fd);
                (void)unlink(addr.sun_path);
                dijun_bridge_shutdown(srv);
                return e;
            }
        }
        errno = 0;
        if (chmod(addr.sun_path, k_endpoints[i].mode) != 0 ||
            lstat(addr.sun_path, &bst) != 0 ||
            !S_ISSOCK(bst.st_mode) ||
            bst.st_ino != bound_ino ||
            (bst.st_mode & 0777) != k_endpoints[i].mode) {
            int e = errno ? -errno : -EPERM;
            close(fd);
            (void)unlink(addr.sun_path);
            dijun_bridge_shutdown(srv);
            return e;
        }
        if (listen(fd, 16) != 0) {
            int e = -errno;
            close(fd);
            (void)unlink(addr.sun_path);
            dijun_bridge_shutdown(srv);
            return e;
        }

        srv->listen_fds[i] = fd;
        srv->listen_subsys[i] = k_endpoints[i].subsys;

        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.u32 = TAG_LISTEN_BASE + (uint32_t)i;
        if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_ADD, fd, &ev) != 0) {
            int e = -errno;
            dijun_bridge_shutdown(srv);
            return e;
        }
    }
    return 0;
}

int dijun_bridge_poll_once(struct dijun_bridge_server *srv, int timeout_ms) {
    if (!srv || srv->epoll_fd < 0) return -EINVAL;
    struct epoll_event events[16];
    int n = epoll_wait(srv->epoll_fd, events, 16, timeout_ms);
    if (n < 0) return (errno == EINTR) ? 0 : -errno;

    for (int i = 0; i < n; i++) {
        uint32_t tag = events[i].data.u32;
        uint32_t ev = events[i].events;
        if (tag == TAG_CAP_DONE) {
            drain_cap_done(srv);
        } else if (tag == TAG_RENDER_DONE) {
            drain_render_done(srv);
        } else if (tag == TAG_CTRL_TIMER) {
            service_pending_ctrl(srv);
        } else if (tag >= TAG_LISTEN_BASE && tag < TAG_LISTEN_BASE + DIJUN_BRIDGE_ENDPOINTS) {
            accept_on_endpoint(srv, tag - TAG_LISTEN_BASE);
        } else if (tag >= TAG_SESS_BASE && tag < TAG_SESS_BASE + DIJUN_BRIDGE_MAX_SESSIONS) {
            size_t slot = tag - TAG_SESS_BASE;
            if (!srv->sessions[slot].active) continue;
            if (ev & EPOLLIN) {
                (void)handle_session_readable(srv, slot);
            }
            if (srv->sessions[slot].active && !srv->sessions[slot].cap_inflight &&
                !render_sess_inflight(srv, slot) &&
                (ev & (EPOLLHUP | EPOLLRDHUP | EPOLLERR))) {
                reap_session(srv, slot);
            }
        }
    }
    return n;
}

bool dijun_bridge_shutdown(struct dijun_bridge_server *srv) {
    if (!srv) return false;
    bool worker_stuck = false;
    struct dijun_render_worker_ctx *rw = render_ctx_detach(srv);
    if (rw) {
        rw->pm_active = false;
        if (rw->route_count > 0u) {
            rw->route_count = 0u;
            __atomic_fetch_sub(&srv->audio.route_switch_waiters, 1u, __ATOMIC_RELEASE);
        }
        if (rw->ctrl_tfd >= 0) {
            if (srv->epoll_fd >= 0) {
                (void)epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, rw->ctrl_tfd, NULL);
            }
            close(rw->ctrl_tfd);
            rw->ctrl_tfd = -1;
        }
        if (rw->worker_started) {
            pthread_mutex_lock(&rw->q_lock);
            rw->stop = true;
            rw->route_barrier = false;
            pthread_cond_broadcast(&rw->q_cv);
            pthread_mutex_unlock(&rw->q_lock);

            xr_audio_interrupt_render_io(&srv->audio);

            struct timespec dl;
            clock_gettime(CLOCK_MONOTONIC, &dl);
            uint64_t add_ns = (uint64_t)DIJUN_RENDER_SHUTDOWN_WAIT_MS * 1000000ull;
            dl.tv_sec += (time_t)(add_ns / 1000000000ull);
            dl.tv_nsec += (long)(add_ns % 1000000000ull);
            if (dl.tv_nsec >= 1000000000l) {
                dl.tv_sec += 1;
                dl.tv_nsec -= 1000000000l;
            }
            pthread_mutex_lock(&rw->q_lock);
            while (!rw->exited) {
                int wrc = pthread_cond_timedwait(&rw->exit_cv, &rw->q_lock, &dl);
                if (wrc != 0 && wrc != EINTR) break;
            }
            bool exited = rw->exited;
            pthread_mutex_unlock(&rw->q_lock);
            if (exited) {
                (void)pthread_join(rw->tid, NULL);
            } else {
                (void)pthread_detach(rw->tid);
                worker_stuck = true;
            }
            rw->worker_started = false;
        }
        if (!worker_stuck && rw->done_efd >= 0) {
            if (srv->epoll_fd >= 0) {
                (void)epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, rw->done_efd, NULL);
            }
            close(rw->done_efd);
            rw->done_efd = -1;
        }
    }
    if (srv->cap_worker_started) {
        pthread_mutex_lock(&srv->cap_q_lock);
        srv->cap_stop = true;
        pthread_cond_broadcast(&srv->cap_q_cv);
        pthread_mutex_unlock(&srv->cap_q_lock);
        (void)pthread_join(srv->cap_tid, NULL);
        srv->cap_worker_started = false;
    }
    if (srv->cap_done_efd >= 0) {
        if (srv->epoll_fd >= 0) {
            (void)epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, srv->cap_done_efd, NULL);
        }
        close(srv->cap_done_efd);
        srv->cap_done_efd = -1;
    }
    if (!worker_stuck) {
        for (size_t i = 0; i < DIJUN_BRIDGE_MAX_SESSIONS; i++) {
            srv->sessions[i].cap_inflight = false;
            if (srv->sessions[i].active) reap_session(srv, i);
        }
    }
    for (size_t i = 0; i < DIJUN_BRIDGE_ENDPOINTS; i++) {
        if (srv->listen_fds[i] >= 0) {
            close(srv->listen_fds[i]);
            srv->listen_fds[i] = -1;
            if (srv->listen_paths[i][0] != '\0') (void)unlink(srv->listen_paths[i]);
        }
    }
    if (srv->epoll_fd >= 0) {
        close(srv->epoll_fd);
        srv->epoll_fd = -1;
    }
    if (!worker_stuck) {
        xr_audio_deinit(&srv->audio);
    }
    if (srv->cap_lock_inited) {
        pthread_cond_destroy(&srv->cap_q_cv);
        pthread_mutex_destroy(&srv->cap_q_lock);
        srv->cap_lock_inited = false;
    }
    if (rw && !worker_stuck) {
        if (rw->lock_inited) {
            pthread_cond_destroy(&rw->exit_cv);
            pthread_cond_destroy(&rw->q_cv);
            pthread_mutex_destroy(&rw->q_lock);
            rw->lock_inited = false;
        }
        free(rw);
    }
    return worker_stuck;
}
