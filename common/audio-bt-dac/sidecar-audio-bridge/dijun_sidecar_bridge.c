/* SPDX-License-Identifier: Apache-2.0
 * dijun_sidecar_bridge.c - 24B SOCK_SEQPACKET + SCM_RIGHTS + SO_PEERCRED server
 * with deterministic SessionReaper, XRING O1 Post-W48 full-power dual-speaker acoustics,
 * Original/SpatialDap spatial toggle, landscape 180-deg L/R rotation, 200% outdoor vocal boost,
 * Type-C zero-pop mute-ramp, USB DAC Bit-Perfect passthrough, Track D silent incall-rec,
 * and W47 BT Audio Grand Slam (LHDC V5 + LDAC + L2HC + LC3 + ASHA + AAC + SBC).
 */
#define _GNU_SOURCE
#include "dijun_sidecar_bridge.h"
#include "dijun_seaaudio_protocol.h"
#include "xr_ozo_bridge.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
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
#define TAG_B11_DONE                  0x30003u
#define DIJUN_BRIDGE_DEFERRED         1
#define DIJUN_RENDER_SHUTDOWN_WAIT_MS 2000u

static pthread_mutex_t g_bridge_umask_mu = PTHREAD_MUTEX_INITIALIZER;

/* Wave H4 B-11: Private per-server state table (keeps dijun_sidecar_bridge.h ABI intact).
 * Strictly isolates libRecordCNN.so inside external seaaudio.v1 worker process; audio.v1
 * only hosts libozoaudio.so (0 strong clashes vs libswdapaidl.so) and Track A fallbacks. */
struct dijun_b11_job {
    size_t              slot;
    uint32_t            session_gen;
    int                 client_fd;
    int                 in_fd; /* -1 or transferred memfd owned by worker */
    struct dijun_sc_hdr req_hdr;
    uint8_t             payload[DIJUN_SC_MAX_PAYLOAD];
};

struct dijun_b11_done {
    size_t   slot;
    uint32_t session_gen;
    int      send_rc;
};

struct dijun_b11_bridge_ctx {
    struct dijun_bridge_server  *srv;
    struct dijun_b11_bridge_ctx *next;
    pthread_mutex_t              mu;
    /* Async worker queue (keeps audio.v1 epoll loop 100% non-blocking) */
    pthread_mutex_t              q_lock;
    pthread_cond_t               q_cv;
    pthread_t                    tid;
    int                          done_efd;
    bool                         worker_started;
    bool                         stop;
    struct dijun_b11_job         req_q[DIJUN_BRIDGE_MAX_SESSIONS];
    uint32_t                     req_head;
    uint32_t                     req_tail;
    uint32_t                     req_count;
    struct dijun_b11_done        done_q[DIJUN_BRIDGE_MAX_SESSIONS];
    uint32_t                     done_head;
    uint32_t                     done_tail;
    uint32_t                     done_count;
    bool                         sess_inflight[DIJUN_BRIDGE_MAX_SESSIONS]; /* epoll thread only */
    /* MiSound telemetry & config snapshot */
    struct dijun_misound_cfg_v1  ms_cfg;
    uint64_t                     ms_gen;
    uint64_t                     ms_frames;
    uint64_t                     ms_bypassed;
    uint32_t                     ms_last_us;
    uint32_t                     ms_rms_q16;
    /* OZO Track B (libozoaudio.so inside audio.v1) + Track A fallback */
    struct xr_ozo_ctx            ozo;
    /* seaaudio Track B proxy client (-> isolated seaaudio.v1) + Track A fallback */
    char                         sea_sock_path[256];
    int                          sea_fd;
    uint32_t                     sea_seq;
    bool                         sea_configured;
    uint32_t                     sea_configured_pid;
    uint32_t                     sea_configured_sr;
    uint32_t                     sea_configured_ch;
    uint32_t                     sea_configured_bw;
    uint32_t                     sea_configured_pref;
    struct dijun_seaaudio_cfg_v1 sea_cfg;
    struct dijun_seaaudio_state_v1 sea_last_st;
    struct dijun_capture_dsp_ctx sea_track_a;
    uint64_t                     sea_frames_a;
    uint64_t                     sea_frames_b;
    uint64_t                     sea_frames_fb;
    uint32_t                     sea_fallbacks;
    uint32_t                     sea_last_us_a;
    uint32_t                     sea_last_us_b;
    uint32_t                     sea_rtf_q16_b;
    uint32_t                     sea_rms_q16_a;
    uint32_t                     sea_rms_q16_b;
    uint32_t                     sea_active_track;
    uint32_t                     sea_restarts_seen;
    uint32_t                     sea_last_pid;
    int32_t                      sea_last_err;
};

static pthread_mutex_t g_b11_tbl_mu = PTHREAD_MUTEX_INITIALIZER;
static struct dijun_b11_bridge_ctx *g_b11_tbl_head = NULL;

static uint64_t b11_mono_us(void) {
    struct timespec ts = { 0, 0 };
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000l);
}

static uint32_t b11_rms_q16_s16(const int16_t *pcm, size_t samples) {
    if (!pcm || samples == 0u) return 0u;
    double acc = 0.0;
    for (size_t i = 0u; i < samples; i++) {
        double v = (double)pcm[i] / 32768.0;
        acc += v * v;
    }
    double r = dijun_cd_sqrt_d(acc / (double)samples);
    if (r > 1.0) r = 1.0;
    return (uint32_t)(r * 65536.0 + 0.5);
}

static struct dijun_b11_bridge_ctx *b11_ctx_get(struct dijun_bridge_server *srv) {
    if (!srv) return NULL;
    pthread_mutex_lock(&g_b11_tbl_mu);
    struct dijun_b11_bridge_ctx *p = g_b11_tbl_head;
    while (p) {
        if (p->srv == srv) {
            pthread_mutex_unlock(&g_b11_tbl_mu);
            return p;
        }
        p = p->next;
    }
    struct dijun_b11_bridge_ctx *c = (struct dijun_b11_bridge_ctx *)calloc(1u, sizeof(*c));
    if (!c) {
        pthread_mutex_unlock(&g_b11_tbl_mu);
        return NULL;
    }
    c->srv = srv;
    c->sea_fd = -1;
    c->done_efd = -1;
    for (size_t i = 0u; i < DIJUN_BRIDGE_MAX_SESSIONS; i++) {
        c->req_q[i].in_fd = -1;
    }
    c->ms_cfg.version = 1u;
    c->sea_cfg.version = 1u;
    c->sea_cfg.sample_rate = 48000u;
    c->sea_cfg.channels = 1u;
    c->sea_cfg.bit_width_flags = 16u;
    pthread_mutex_init(&c->mu, NULL);
    pthread_mutex_init(&c->q_lock, NULL);
    pthread_cond_init(&c->q_cv, NULL);
    (void)xr_ozo_init(&c->ozo, NULL, NULL);
    dijun_capture_dsp_init(&c->sea_track_a, 48000u);
    const char *env_sea = getenv("DIJUN_SEAAUDIO_SOCK_PATH");
    snprintf(c->sea_sock_path, sizeof(c->sea_sock_path), "%s",
             (env_sea && env_sea[0]) ? env_sea : DIJUN_SEAAUDIO_SOCK_PATH);
    c->next = g_b11_tbl_head;
    g_b11_tbl_head = c;
    pthread_mutex_unlock(&g_b11_tbl_mu);
    return c;
}

static struct dijun_b11_bridge_ctx *b11_ctx_find(const struct dijun_bridge_server *srv) {
    if (!srv) return NULL;
    pthread_mutex_lock(&g_b11_tbl_mu);
    struct dijun_b11_bridge_ctx *p = g_b11_tbl_head;
    while (p && p->srv != srv) p = p->next;
    pthread_mutex_unlock(&g_b11_tbl_mu);
    return p;
}

static bool b11_sess_inflight(const struct dijun_bridge_server *srv, size_t slot) {
    if (!srv || slot >= DIJUN_BRIDGE_MAX_SESSIONS) return false;
    struct dijun_b11_bridge_ctx *b = b11_ctx_find(srv);
    return b ? b->sess_inflight[slot] : false;
}

static void b11_stop_worker(struct dijun_bridge_server *srv) {
    struct dijun_b11_bridge_ctx *b = b11_ctx_find(srv);
    if (!b) return;
    if (b->worker_started) {
        pthread_mutex_lock(&b->q_lock);
        b->stop = true;
        pthread_cond_broadcast(&b->q_cv);
        pthread_mutex_unlock(&b->q_lock);
        (void)pthread_join(b->tid, NULL);
        b->worker_started = false;
    }
    pthread_mutex_lock(&b->q_lock);
    while (b->req_count > 0u) {
        if (b->req_q[b->req_head].in_fd >= 0) {
            close(b->req_q[b->req_head].in_fd);
            b->req_q[b->req_head].in_fd = -1;
        }
        b->req_head = (b->req_head + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
        b->req_count--;
    }
    pthread_mutex_unlock(&b->q_lock);
    if (b->done_efd >= 0) {
        if (srv->epoll_fd >= 0) {
            (void)epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, b->done_efd, NULL);
        }
        close(b->done_efd);
        b->done_efd = -1;
    }
}

static void b11_ctx_destroy(struct dijun_bridge_server *srv) {
    if (!srv) return;
    b11_stop_worker(srv);
    struct dijun_b11_bridge_ctx *victim = NULL;
    pthread_mutex_lock(&g_b11_tbl_mu);
    struct dijun_b11_bridge_ctx **pp = &g_b11_tbl_head;
    while (*pp) {
        if ((*pp)->srv == srv) {
            victim = *pp;
            *pp = victim->next;
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&g_b11_tbl_mu);
    if (!victim) return;
    pthread_mutex_lock(&victim->mu);
    if (victim->sea_fd >= 0) {
        close(victim->sea_fd);
        victim->sea_fd = -1;
    }
    pthread_mutex_unlock(&victim->mu);
    xr_ozo_deinit(&victim->ozo);
    pthread_cond_destroy(&victim->q_cv);
    pthread_mutex_destroy(&victim->q_lock);
    pthread_mutex_destroy(&victim->mu);
    free(victim);
}

static int b11_sea_connect_locked(struct dijun_b11_bridge_ctx *b) {
    if (b->sea_fd >= 0) return 0;
    if (b->sea_sock_path[0] == '\0' || strlen(b->sea_sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -ENOENT;
    }
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct timeval tv = { .tv_sec = 0, .tv_usec = 250000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", b->sea_sock_path);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    b->sea_fd = fd;
    return 0;
}

static void b11_sea_drop_locked(struct dijun_b11_bridge_ctx *b) {
    if (b->sea_fd >= 0) {
        close(b->sea_fd);
        b->sea_fd = -1;
    }
    /* Force fresh CONFIGURE after any disconnect or worker restart */
    b->sea_configured = false;
    b->sea_configured_pid = 0u;
}

static int b11_sea_rpc_locked(struct dijun_b11_bridge_ctx *b,
                              uint16_t opcode,
                              const void *req_pay, uint32_t req_len,
                              int send_fd,
                              void *resp_pay, uint32_t resp_cap, uint32_t *out_len) {
    int crc = b11_sea_connect_locked(b);
    if (crc != 0) return crc;

    struct dijun_sea_ipc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_SEAAUDIO_IPC_MAGIC;
    hdr.version = DIJUN_SEAAUDIO_IPC_VERSION;
    hdr.opcode = opcode;
    hdr.req_id = ++b->sea_seq;
    hdr.payload_len = req_len;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len = sizeof(hdr);
    size_t n_iov = 1u;
    if (req_pay && req_len > 0u) {
        iov[1].iov_base = (void *)req_pay;
        iov[1].iov_len = req_len;
        n_iov = 2u;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = n_iov;
    char cbuf[CMSG_SPACE(sizeof(int))];
    if (send_fd >= 0) {
        memset(cbuf, 0, sizeof(cbuf));
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &send_fd, sizeof(int));
    }
    ssize_t sn = sendmsg(b->sea_fd, &msg, MSG_NOSIGNAL);
    if (sn != (ssize_t)(sizeof(hdr) + req_len)) {
        b11_sea_drop_locked(b);
        return -ECONNRESET;
    }
    uint8_t rbuf[sizeof(hdr) + 256u];
    struct iovec riov = { .iov_base = rbuf, .iov_len = sizeof(rbuf) };
    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov = &riov;
    rmsg.msg_iovlen = 1u;
    ssize_t rn = recvmsg(b->sea_fd, &rmsg, MSG_CMSG_CLOEXEC | MSG_TRUNC);
    if (rn < (ssize_t)sizeof(hdr) || (rmsg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 ||
        (size_t)rn > sizeof(rbuf)) {
        b11_sea_drop_locked(b);
        return -ECONNRESET;
    }
    struct dijun_sea_ipc_hdr rhdr;
    memcpy(&rhdr, rbuf, sizeof(rhdr));
    if (rhdr.magic != DIJUN_SEAAUDIO_IPC_MAGIC || rhdr.version != DIJUN_SEAAUDIO_IPC_VERSION ||
        sizeof(rhdr) + rhdr.payload_len > (size_t)rn) {
        b11_sea_drop_locked(b);
        return -EPROTO;
    }
    if (rhdr.payload_len > 0u && resp_pay && rhdr.payload_len <= resp_cap) {
        memcpy(resp_pay, rbuf + sizeof(rhdr), rhdr.payload_len);
    }
    if (out_len) *out_len = rhdr.payload_len;
    return rhdr.status;
}

static int b11_sea_send_cfg_locked(struct dijun_b11_bridge_ctx *b,
                                   const struct dijun_seaaudio_cfg_v1 *cfg,
                                   struct dijun_seaaudio_state_v1 *out_st) {
    struct dijun_sea_cfg_req creq;
    memset(&creq, 0, sizeof(creq));
    creq.sample_rate = cfg->sample_rate;
    creq.channels = cfg->channels;
    creq.bit_width_flags = cfg->bit_width_flags;
    creq.backend_pref = cfg->backend_pref;
    const char *env_m = getenv("DIJUN_SEAAUDIO_MODEL_PATH");
    if (env_m && env_m[0] && strlen(env_m) < sizeof(creq.model_path)) {
        creq.model_path_len = (uint32_t)strlen(env_m);
        memcpy(creq.model_path, env_m, creq.model_path_len);
    }
    uint32_t rlen = 0u;
    int rc = b11_sea_rpc_locked(b, DIJUN_SEA_OP_CONFIGURE, &creq, sizeof(creq), -1,
                                out_st, sizeof(*out_st), &rlen);
    if (rc == 0 && out_st && out_st->worker_pid != 0u) {
        if (b->sea_last_pid != 0u && b->sea_last_pid != out_st->worker_pid) {
            b->sea_restarts_seen++;
        }
        b->sea_last_pid = out_st->worker_pid;
        b->sea_last_st = *out_st;
        if (out_st->model_loaded != 0u) {
            b->sea_configured = true;
            b->sea_configured_pid = out_st->worker_pid;
            b->sea_configured_sr = cfg->sample_rate;
            b->sea_configured_ch = cfg->channels;
            b->sea_configured_bw = cfg->bit_width_flags;
            b->sea_configured_pref = cfg->backend_pref;
        } else {
            b->sea_configured = false;
            b->sea_configured_pid = 0u;
        }
    } else {
        b->sea_configured = false;
        b->sea_configured_pid = 0u;
    }
    return rc;
}

static void b11_sea_run_track_a_s16_locked(struct dijun_b11_bridge_ctx *b,
                                           const int16_t *in_pcm,
                                           int16_t *out_pcm,
                                           uint32_t frames,
                                           uint32_t sr,
                                           uint32_t ch);

static int b11_validate_sealed_memfd(int mfd, size_t need_bytes, size_t *out_map_sz) {
    if (mfd < 0 || !out_map_sz) return -EINVAL;
    struct stat st;
    if (fstat(mfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (size_t)st.st_size > DIJUN_SEAAUDIO_MAX_MEMFD_BYTES) {
        return -EINVAL;
    }
    int seals = fcntl(mfd, F_GET_SEALS);
    if (seals < 0 || (seals & F_SEAL_SHRINK) == 0) {
        return -EPERM;
    }
    if (need_bytes == 0u || need_bytes > (size_t)st.st_size) {
        return -EINVAL;
    }
    *out_map_sz = (size_t)st.st_size;
    return 0;
}

static int b11_execute_deferred_op(struct dijun_b11_bridge_ctx *b11,
                                   const struct dijun_sc_hdr *req_hdr,
                                   const uint8_t *req_payload,
                                   int in_fd,
                                   struct dijun_sc_hdr *resp_hdr,
                                   uint8_t *resp_payload) {
    int rc = 0;
    resp_hdr->payload_len = 0u;
    switch (req_hdr->opcode) {
    case DIJUN_AUDIO_OP_OZO_SET_CFG: {
        if (req_hdr->payload_len != sizeof(struct dijun_ozo_cfg_v1)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_ozo_cfg_v1 ocfg;
        memcpy(&ocfg, req_payload, sizeof(ocfg));
        rc = xr_ozo_set_cfg(&b11->ozo, &ocfg);
        break;
    }
    case DIJUN_AUDIO_OP_OZO_PROCESS_PCM: {
        if (req_hdr->payload_len < sizeof(struct dijun_b11_pcm_req_hdr)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_b11_pcm_req_hdr ph;
        memcpy(&ph, req_payload, sizeof(ph));
        if (ph.frames == 0u || ph.frames > XR_OZO_MAX_BLOCK_FRAMES ||
            ph.channels < 1u || ph.channels > 2u) {
            rc = -EINVAL;
            break;
        }
        size_t pbytes = (size_t)ph.frames * (size_t)ph.channels * sizeof(int16_t);
        struct dijun_b11_pcm_resp_hdr rh;
        memset(&rh, 0, sizeof(rh));
        if (in_fd >= 0 && req_hdr->payload_len == sizeof(ph)) {
            /* Zero-copy sealed memfd mode */
            size_t map_sz = 0u;
            rc = b11_validate_sealed_memfd(in_fd, pbytes, &map_sz);
            if (rc != 0) break;
            void *map = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
            if (map == MAP_FAILED) { rc = -ENOMEM; break; }
            rc = xr_ozo_process_s16(&b11->ozo, (const int16_t *)map, (int16_t *)map,
                                    ph.frames, ph.sample_rate, ph.channels,
                                    ph.track_mode, &rh);
            munmap(map, map_sz);
            if (rc == 0) {
                memcpy(resp_payload, &rh, sizeof(rh));
                resp_hdr->payload_len = (uint32_t)sizeof(rh);
            }
        } else {
            if (pbytes > DIJUN_B11_MAX_INLINE_PCM_BYTES ||
                req_hdr->payload_len != sizeof(ph) + pbytes) {
                rc = -EINVAL;
                break;
            }
            rc = xr_ozo_process_s16(&b11->ozo,
                                    (const int16_t *)(req_payload + sizeof(ph)),
                                    (int16_t *)(resp_payload + sizeof(rh)),
                                    ph.frames, ph.sample_rate, ph.channels,
                                    ph.track_mode, &rh);
            if (rc == 0) {
                memcpy(resp_payload, &rh, sizeof(rh));
                resp_hdr->payload_len = (uint32_t)(sizeof(rh) + pbytes);
            }
        }
        break;
    }
    case DIJUN_AUDIO_OP_SEAAUDIO_SET_CFG: {
        if (req_hdr->payload_len != sizeof(struct dijun_seaaudio_cfg_v1)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_seaaudio_cfg_v1 scfg;
        memcpy(&scfg, req_payload, sizeof(scfg));
        if ((scfg.version != 0u && scfg.version != 1u) ||
            scfg.track_mode > DIJUN_B11_TRACK_FORCE_SEED ||
            scfg.backend_pref > 3u) {
            rc = -EINVAL;
            break;
        }
        scfg.version = 1u;
        pthread_mutex_lock(&b11->mu);
        b11->sea_cfg = scfg;
        if (scfg.enable == 0u) {
            b11->sea_active_track = DIJUN_B11_ACTIVE_TRACK_OFF;
            b11->sea_track_a.sea.enabled = false;
            rc = 0;
        } else if (scfg.track_mode == DIJUN_B11_TRACK_FORCE_OPEN) {
            b11->sea_active_track = DIJUN_B11_ACTIVE_TRACK_A;
            b11->sea_track_a.sea.enabled = true;
            rc = 0;
        } else {
            struct dijun_seaaudio_state_v1 wst;
            memset(&wst, 0, sizeof(wst));
            int wrc = b11_sea_send_cfg_locked(b11, &scfg, &wst);
            if (wrc == 0 && wst.model_loaded != 0u) {
                b11->sea_active_track = DIJUN_B11_ACTIVE_TRACK_B;
                b11->sea_last_err = 0;
                rc = 0;
            } else {
                b11->sea_last_err = wrc ? wrc : -ENOENT;
                if (scfg.track_mode == DIJUN_B11_TRACK_FORCE_SEED) {
                    b11->sea_active_track = DIJUN_B11_ACTIVE_TRACK_OFF;
                    rc = b11->sea_last_err;
                } else {
                    b11->sea_fallbacks++;
                    b11->sea_active_track = DIJUN_B11_ACTIVE_TRACK_A;
                    b11->sea_track_a.sea.enabled = true;
                    rc = 0;
                }
            }
        }
        pthread_mutex_unlock(&b11->mu);
        break;
    }
    case DIJUN_AUDIO_OP_SEAAUDIO_GET_STATE: {
        struct dijun_seaaudio_state_v1 st;
        memset(&st, 0, sizeof(st));
        st.version = 1u;
        pthread_mutex_lock(&b11->mu);
        struct dijun_seaaudio_state_v1 wst;
        memset(&wst, 0, sizeof(wst));
        uint32_t rlen = 0u;
        if (b11_sea_rpc_locked(b11, DIJUN_SEA_OP_GET_STATE, NULL, 0u, -1,
                               &wst, sizeof(wst), &rlen) == 0 && rlen == sizeof(wst)) {
            if (b11->sea_last_pid != 0u && wst.worker_pid != 0u && b11->sea_last_pid != wst.worker_pid) {
                b11->sea_restarts_seen++;
            }
            if (wst.worker_pid != 0u) b11->sea_last_pid = wst.worker_pid;
            /* Invalidate configured flag whenever worker restarted or lost its model */
            if (wst.worker_pid != b11->sea_configured_pid || wst.model_loaded == 0u) {
                b11->sea_configured = false;
                b11->sea_configured_pid = 0u;
            }
            b11->sea_last_st = wst;
            st = wst;
        } else {
            st.version = 1u;
            st.worker_alive = 0u;
            st.last_err = b11->sea_last_err;
        }
        st.active_track = b11->sea_active_track;
        st.frames_processed = b11->sea_frames_a + b11->sea_frames_b;
        st.frames_fallback = b11->sea_frames_fb;
        st.fallback_count = b11->sea_fallbacks;
        if (b11->sea_active_track == DIJUN_B11_ACTIVE_TRACK_A) {
            st.last_frame_us = b11->sea_last_us_a;
        } else if (b11->sea_last_us_b > 0u) {
            st.last_frame_us = b11->sea_last_us_b;
            st.rtf_q16 = b11->sea_rtf_q16_b;
        }
        pthread_mutex_unlock(&b11->mu);
        memcpy(resp_payload, &st, sizeof(st));
        resp_hdr->payload_len = sizeof(st);
        break;
    }
    case DIJUN_AUDIO_OP_SEAAUDIO_PROCESS_PCM: {
        if (req_hdr->payload_len < sizeof(struct dijun_b11_pcm_req_hdr)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_b11_pcm_req_hdr ph;
        memcpy(&ph, req_payload, sizeof(ph));
        uint32_t bw = ph.bit_width_flags ? ph.bit_width_flags : 16u;
        uint32_t bps = dijun_sea_bit_width_bytes(bw);
        if (ph.frames == 0u || ph.channels < 1u || ph.channels > 2u || bps == 0u) {
            rc = -EINVAL;
            break;
        }
        size_t pbytes = (size_t)ph.frames * (size_t)ph.channels * (size_t)bps;
        bool memfd_mode = (in_fd >= 0 && req_hdr->payload_len == sizeof(ph));
        size_t map_sz = 0u;
        void *map = NULL;
        int work_fd = -1;
        bool owns_work_fd = false;

        if (memfd_mode) {
            rc = b11_validate_sealed_memfd(in_fd, pbytes, &map_sz);
            if (rc != 0) break;
            work_fd = in_fd;
        } else {
            if (pbytes > DIJUN_B11_MAX_INLINE_PCM_BYTES ||
                req_hdr->payload_len != sizeof(ph) + pbytes) {
                rc = -EINVAL;
                break;
            }
        }

        struct dijun_b11_pcm_resp_hdr rh;
        memset(&rh, 0, sizeof(rh));
        uint8_t *out_pcm = resp_payload + sizeof(rh);
        if (!memfd_mode) memcpy(out_pcm, req_payload + sizeof(ph), pbytes);

        pthread_mutex_lock(&b11->mu);
        uint32_t mode = (ph.track_mode <= DIJUN_B11_TRACK_FORCE_SEED)
                            ? ph.track_mode
                            : b11->sea_cfg.track_mode;
        uint64_t t0 = b11_mono_us();
        bool did_b = false;
        int b_err = 0;

        if (b11->sea_cfg.enable == 0u) {
            rh.frames = ph.frames;
            rh.channels = ph.channels;
            rh.active_track = DIJUN_B11_ACTIVE_TRACK_OFF;
            pthread_mutex_unlock(&b11->mu);
            memcpy(resp_payload, &rh, sizeof(rh));
            resp_hdr->payload_len = (uint32_t)(memfd_mode ? sizeof(rh) : (sizeof(rh) + pbytes));
            break;
        }

        if (mode != DIJUN_B11_TRACK_FORCE_OPEN) {
            if (!memfd_mode) {
                work_fd = memfd_create("b11_sea_pcm", MFD_CLOEXEC | MFD_ALLOW_SEALING);
                if (work_fd >= 0 && ftruncate(work_fd, (off_t)pbytes) == 0) {
                    owns_work_fd = true;
                    map_sz = pbytes;
                    map = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, work_fd, 0);
                    if (map != MAP_FAILED) {
                        memcpy(map, out_pcm, pbytes);
                        (void)fcntl(work_fd, F_ADD_SEALS,
                                    F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL);
                    } else {
                        map = NULL;
                        b_err = -ENOMEM;
                    }
                } else {
                    b_err = work_fd < 0 ? -errno : -EIO;
                }
            }
            if (work_fd >= 0 && (memfd_mode || map != NULL)) {
                bool need_cfg = (b11->sea_fd < 0) ||
                                (!b11->sea_configured) ||
                                (b11->sea_configured_pid == 0u) ||
                                (b11->sea_configured_sr != ph.sample_rate) ||
                                (b11->sea_configured_ch != ph.channels) ||
                                (b11->sea_configured_bw != bw);
                for (int attempt = 0; attempt < 2 && !did_b; attempt++) {
                    if (need_cfg || attempt > 0) {
                        struct dijun_seaaudio_state_v1 wst;
                        memset(&wst, 0, sizeof(wst));
                        struct dijun_seaaudio_cfg_v1 tmpc = b11->sea_cfg;
                        tmpc.sample_rate = ph.sample_rate;
                        tmpc.channels = ph.channels;
                        tmpc.bit_width_flags = bw;
                        int crc = b11_sea_send_cfg_locked(b11, &tmpc, &wst);
                        if (crc != 0 || wst.model_loaded == 0u) {
                            b_err = crc ? crc : -ENOENT;
                            break;
                        }
                    }
                    struct dijun_sea_memfd_req mreq = {
                        .frame_bytes = (uint32_t)pbytes,
                        .sample_rate = ph.sample_rate,
                        .channels = ph.channels,
                        .flags = 0u,
                    };
                    struct dijun_sea_memfd_resp mresp;
                    memset(&mresp, 0, sizeof(mresp));
                    uint32_t rlen = 0u;
                    b_err = b11_sea_rpc_locked(b11, DIJUN_SEA_OP_PROCESS_MEMFD,
                                               &mreq, sizeof(mreq), work_fd,
                                               &mresp, sizeof(mresp), &rlen);
                    if (b_err == 0 && rlen == sizeof(mresp) && mresp.fallback_used == 0u) {
                        if (!memfd_mode && map) memcpy(out_pcm, map, pbytes);
                        did_b = true;
                        uint32_t dt = (uint32_t)(b11_mono_us() - t0);
                        uint32_t fdur = (uint32_t)(((uint64_t)ph.frames * 1000000ull) / (ph.sample_rate ? ph.sample_rate : 48000u));
                        b11->sea_last_us_b = dt;
                        b11->sea_rtf_q16_b = fdur ? (uint32_t)(((uint64_t)dt << 16) / fdur) : 0u;
                        if (bps == 2u) {
                            const int16_t *pcm_ref = memfd_mode ? NULL : (const int16_t *)out_pcm;
                            if (memfd_mode) {
                                void *rmap = mmap(NULL, map_sz, PROT_READ, MAP_SHARED, work_fd, 0);
                                if (rmap != MAP_FAILED) {
                                    b11->sea_rms_q16_b = b11_rms_q16_s16((const int16_t *)rmap,
                                                                         (size_t)ph.frames * (size_t)ph.channels);
                                    munmap(rmap, map_sz);
                                }
                            } else {
                                b11->sea_rms_q16_b = b11_rms_q16_s16(pcm_ref,
                                                                     (size_t)ph.frames * (size_t)ph.channels);
                            }
                        }
                        b11->sea_frames_b += ph.frames;
                        b11->sea_active_track = DIJUN_B11_ACTIVE_TRACK_B;
                        b11->sea_last_err = 0;
                        rh.active_track = DIJUN_B11_ACTIVE_TRACK_B;
                        rh.proc_us = dt;
                    } else if (b_err == 0 && rlen == sizeof(mresp) && mresp.fallback_used != 0u) {
                        /* Worker restarted or lost config: clear flag and retry CONFIGURE once */
                        b11->sea_configured = false;
                        b11->sea_configured_pid = 0u;
                        b_err = -ENOENT;
                    } else {
                        break;
                    }
                }
            }
            if (map) munmap(map, map_sz);
            if (owns_work_fd && work_fd >= 0) close(work_fd);
        }

        if (!did_b) {
            if (mode == DIJUN_B11_TRACK_FORCE_SEED) {
                b11->sea_last_err = b_err ? b_err : -ENOENT;
                pthread_mutex_unlock(&b11->mu);
                rc = b11->sea_last_err;
                break;
            }
            if (mode != DIJUN_B11_TRACK_FORCE_OPEN) {
                b11->sea_fallbacks++;
                b11->sea_frames_fb += ph.frames;
                b11->sea_last_err = b_err;
                rh.fallback_triggered = 1u;
            }
            if (bps == 2u) {
                if (memfd_mode) {
                    void *wmap = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
                    if (wmap != MAP_FAILED) {
                        b11_sea_run_track_a_s16_locked(b11, (const int16_t *)wmap, (int16_t *)wmap,
                                                       ph.frames, ph.sample_rate, ph.channels);
                        b11->sea_rms_q16_a = b11_rms_q16_s16((const int16_t *)wmap,
                                                             (size_t)ph.frames * (size_t)ph.channels);
                        munmap(wmap, map_sz);
                    }
                } else {
                    b11_sea_run_track_a_s16_locked(b11, (const int16_t *)out_pcm, (int16_t *)out_pcm,
                                                   ph.frames, ph.sample_rate, ph.channels);
                    b11->sea_rms_q16_a = b11_rms_q16_s16((const int16_t *)out_pcm,
                                                         (size_t)ph.frames * (size_t)ph.channels);
                }
            }
            uint32_t dt_a = (uint32_t)(b11_mono_us() - t0);
            b11->sea_last_us_a = dt_a;
            b11->sea_frames_a += ph.frames;
            b11->sea_active_track = DIJUN_B11_ACTIVE_TRACK_A;
            rh.active_track = DIJUN_B11_ACTIVE_TRACK_A;
            rh.proc_us = dt_a;
        }
        pthread_mutex_unlock(&b11->mu);
        rh.frames = ph.frames;
        rh.channels = ph.channels;
        memcpy(resp_payload, &rh, sizeof(rh));
        resp_hdr->payload_len = (uint32_t)(memfd_mode ? sizeof(rh) : (sizeof(rh) + pbytes));
        break;
    }
    default:
        rc = -ENOTSUP;
        break;
    }
    resp_hdr->status = rc;
    return rc;
}

static void *b11_worker_main(void *arg) {
    struct dijun_b11_bridge_ctx *b = (struct dijun_b11_bridge_ctx *)arg;
    for (;;) {
        struct dijun_b11_job job;
        pthread_mutex_lock(&b->q_lock);
        while (!b->stop && b->req_count == 0u) {
            pthread_cond_wait(&b->q_cv, &b->q_lock);
        }
        if (b->stop) {
            pthread_mutex_unlock(&b->q_lock);
            break;
        }
        job = b->req_q[b->req_head];
        b->req_q[b->req_head].in_fd = -1;
        b->req_head = (b->req_head + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
        b->req_count--;
        pthread_mutex_unlock(&b->q_lock);

        struct dijun_sc_hdr resp_hdr;
        memset(&resp_hdr, 0, sizeof(resp_hdr));
        resp_hdr.magic = DIJUN_SC_MAGIC;
        resp_hdr.version = DIJUN_SC_VERSION;
        resp_hdr.subsys = DIJUN_SUBSYS_AUDIO;
        resp_hdr.msg_type = DIJUN_MSG_RESP;
        resp_hdr.opcode = job.req_hdr.opcode;
        resp_hdr.req_id = job.req_hdr.req_id;
        uint8_t resp_payload[DIJUN_SC_MAX_PAYLOAD];
        memset(resp_payload, 0, sizeof(resp_payload));

        (void)b11_execute_deferred_op(b, &job.req_hdr, job.payload, job.in_fd,
                                      &resp_hdr, resp_payload);
        if (job.in_fd >= 0) {
            close(job.in_fd);
            job.in_fd = -1;
        }
        int s_rc = dijun_sc_send_frame(job.client_fd, &resp_hdr, resp_payload, NULL, 0u);

        pthread_mutex_lock(&b->q_lock);
        if (b->done_count < DIJUN_BRIDGE_MAX_SESSIONS) {
            b->done_q[b->done_tail].slot = job.slot;
            b->done_q[b->done_tail].session_gen = job.session_gen;
            b->done_q[b->done_tail].send_rc = s_rc;
            b->done_tail = (b->done_tail + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
            b->done_count++;
        }
        pthread_mutex_unlock(&b->q_lock);

        if (b->done_efd >= 0) {
            uint64_t one = 1ull;
            ssize_t wr = write(b->done_efd, &one, sizeof(one));
            (void)wr;
        }
    }
    return NULL;
}

static bool b11_ensure_worker_started(struct dijun_bridge_server *srv,
                                      struct dijun_b11_bridge_ctx *b) {
    if (!srv || !b) return false;
    if (b->worker_started) return true;
    if (srv->epoll_fd < 0) return false;
    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) return false;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u32 = TAG_B11_DONE;
    if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_ADD, efd, &ev) != 0) {
        close(efd);
        return false;
    }
    b->done_efd = efd;
    pthread_mutex_lock(&b->q_lock);
    b->stop = false;
    pthread_mutex_unlock(&b->q_lock);
    if (pthread_create(&b->tid, NULL, b11_worker_main, b) != 0) {
        (void)epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, efd, NULL);
        close(efd);
        b->done_efd = -1;
        return false;
    }
    b->worker_started = true;
    return true;
}

static bool render_sess_inflight(const struct dijun_bridge_server *srv, size_t slot);
static void reap_session(struct dijun_bridge_server *srv, size_t slot);

static void drain_b11_done(struct dijun_bridge_server *srv) {
    struct dijun_b11_bridge_ctx *b = b11_ctx_find(srv);
    if (!b) return;
    if (b->done_efd >= 0) {
        uint64_t cnt = 0ull;
        while (read(b->done_efd, &cnt, sizeof(cnt)) > 0) {
        }
    }
    for (;;) {
        struct dijun_b11_done item;
        bool has_item = false;
        pthread_mutex_lock(&b->q_lock);
        if (b->done_count > 0u) {
            item = b->done_q[b->done_head];
            b->done_head = (b->done_head + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
            b->done_count--;
            has_item = true;
        }
        pthread_mutex_unlock(&b->q_lock);
        if (!has_item) break;
        if (item.slot >= DIJUN_BRIDGE_MAX_SESSIONS) continue;
        b->sess_inflight[item.slot] = false;
        struct dijun_client_session *sess = &srv->sessions[item.slot];
        if (!sess->active || item.session_gen == 0u || item.session_gen != sess->session_gen) {
            continue;
        }
        if (sess->cap_inflight || render_sess_inflight(srv, item.slot)) {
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
        (void)epoll_ctl(srv->epoll_fd, EPOLL_CTL_ADD, sess->fd, &ev);
    }
}

static bool b11_is_async_opcode(uint16_t opcode) {
    return (opcode == DIJUN_AUDIO_OP_OZO_SET_CFG ||
            opcode == DIJUN_AUDIO_OP_OZO_PROCESS_PCM ||
            opcode == DIJUN_AUDIO_OP_SEAAUDIO_SET_CFG ||
            opcode == DIJUN_AUDIO_OP_SEAAUDIO_GET_STATE ||
            opcode == DIJUN_AUDIO_OP_SEAAUDIO_PROCESS_PCM);
}

static int b11_dispatch_async(struct dijun_bridge_server *srv,
                              struct dijun_client_session *sess,
                              size_t slot,
                              const struct dijun_sc_hdr *hdr,
                              const uint8_t *payload,
                              int *io_in_fd) {
    int fd_in = io_in_fd ? *io_in_fd : -1;
    struct dijun_b11_bridge_ctx *b = b11_ctx_get(srv);
    if (!b || !b11_ensure_worker_started(srv, b)) {
        if (fd_in >= 0) { close(fd_in); *io_in_fd = -1; }
        return -ENOMEM;
    }
    if (epoll_ctl(srv->epoll_fd, EPOLL_CTL_DEL, sess->fd, NULL) != 0 && errno != ENOENT) {
        if (fd_in >= 0) { close(fd_in); *io_in_fd = -1; }
        return -errno;
    }
    pthread_mutex_lock(&b->q_lock);
    if (b->req_count >= DIJUN_BRIDGE_MAX_SESSIONS) {
        pthread_mutex_unlock(&b->q_lock);
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR;
        ev.data.u32 = TAG_SESS_BASE + (uint32_t)slot;
        (void)epoll_ctl(srv->epoll_fd, EPOLL_CTL_ADD, sess->fd, &ev);
        if (fd_in >= 0) { close(fd_in); *io_in_fd = -1; }
        return -EAGAIN;
    }
    struct dijun_b11_job *j = &b->req_q[b->req_tail];
    j->slot = slot;
    j->session_gen = sess->session_gen;
    j->client_fd = sess->fd;
    j->in_fd = fd_in;
    if (io_in_fd) *io_in_fd = -1;
    j->req_hdr = *hdr;
    if (hdr->payload_len > 0u && hdr->payload_len <= sizeof(j->payload)) {
        memcpy(j->payload, payload, hdr->payload_len);
    }
    b->req_tail = (b->req_tail + 1u) % DIJUN_BRIDGE_MAX_SESSIONS;
    b->req_count++;
    pthread_cond_signal(&b->q_cv);
    pthread_mutex_unlock(&b->q_lock);
    b->sess_inflight[slot] = true;
    return DIJUN_BRIDGE_DEFERRED;
}

static void b11_sea_run_track_a_s16_locked(struct dijun_b11_bridge_ctx *b,
                                           const int16_t *in_pcm,
                                           int16_t *out_pcm,
                                           uint32_t frames,
                                           uint32_t sr,
                                           uint32_t ch) {
    if (b->sea_track_a.sea.sample_rate != sr) {
        dijun_sea_track_a_init(&b->sea_track_a.sea, sr);
    }
    b->sea_track_a.sea.enabled = true;
    size_t n_samp = (size_t)frames * (size_t)ch;
    if (in_pcm != out_pcm) memcpy(out_pcm, in_pcm, n_samp * sizeof(int16_t));
    dijun_capture_dsp_process_s16(&b->sea_track_a, out_pcm, frames, ch);
}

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
    /* ---------------- Wave H4 B-11 Flagship Audio Trio (0x0050..0x0058) ---------------- */
    case DIJUN_AUDIO_OP_OZO_GET_STATE: {
        struct dijun_b11_bridge_ctx *b11 = b11_ctx_get(srv);
        if (!b11) { rc = -ENOMEM; break; }
        struct dijun_ozo_state_v1 ost;
        xr_ozo_get_state(&b11->ozo, &ost);
        memcpy(resp_payload, &ost, sizeof(ost));
        resp_hdr.payload_len = sizeof(ost);
        break;
    }
    case DIJUN_AUDIO_OP_MISOUND_SET_CFG: {
        if (req_hdr->payload_len != sizeof(struct dijun_misound_cfg_v1)) {
            rc = -EINVAL;
            break;
        }
        struct dijun_b11_bridge_ctx *b11 = b11_ctx_get(srv);
        if (!b11) { rc = -ENOMEM; break; }
        struct dijun_misound_cfg_v1 mcfg;
        memcpy(&mcfg, req_payload, sizeof(mcfg));
        if ((mcfg.version != 0u && mcfg.version != 1u) || mcfg.age_preset > 3u) {
            rc = -EINVAL;
            break;
        }
        mcfg.version = 1u;
        pthread_mutex_lock(&b11->mu);
        b11->ms_cfg = mcfg;
        b11->ms_gen++;
        pthread_mutex_unlock(&b11->mu);
        break;
    }
    case DIJUN_AUDIO_OP_MISOUND_GET_STATE: {
        struct dijun_b11_bridge_ctx *b11 = b11_ctx_get(srv);
        if (!b11) { rc = -ENOMEM; break; }
        struct dijun_misound_state_v1 mst;
        memset(&mst, 0, sizeof(mst));
        mst.version = 1u;
        pthread_mutex_lock(&b11->mu);
        mst.active = (b11->ms_cfg.enable_mask != 0u) ? 1u : 0u;
        mst.frames_processed = b11->ms_frames;
        mst.frames_bypassed = b11->ms_bypassed;
        mst.config_gen = b11->ms_gen;
        mst.cfg = b11->ms_cfg;
        pthread_mutex_unlock(&b11->mu);
        memcpy(resp_payload, &mst, sizeof(mst));
        resp_hdr.payload_len = sizeof(mst);
        break;
    }
    case DIJUN_AUDIO_OP_OZO_SET_CFG:
    case DIJUN_AUDIO_OP_OZO_PROCESS_PCM:
    case DIJUN_AUDIO_OP_SEAAUDIO_SET_CFG:
    case DIJUN_AUDIO_OP_SEAAUDIO_GET_STATE:
    case DIJUN_AUDIO_OP_SEAAUDIO_PROCESS_PCM: {
        struct dijun_b11_bridge_ctx *b11 = b11_ctx_get(srv);
        if (!b11) { rc = -ENOMEM; break; }
        rc = b11_execute_deferred_op(b11, req_hdr, req_payload, -1, &resp_hdr, resp_payload);
        break;
    }
    case DIJUN_AUDIO_OP_B11_AB_TELEMETRY: {
        struct dijun_b11_bridge_ctx *b11 = b11_ctx_get(srv);
        if (!b11) { rc = -ENOMEM; break; }
        struct dijun_b11_ab_telemetry_v1 tel;
        memset(&tel, 0, sizeof(tel));
        tel.version = 1u;
        uint32_t sea_trk = DIJUN_B11_ACTIVE_TRACK_OFF;
        pthread_mutex_lock(&b11->mu);
        sea_trk = b11->sea_active_track;
        if (b11->ms_cfg.enable_mask != 0u) tel.active_flags |= DIJUN_AUDIO_FLAG_MISOUND_ACTIVE;
        if (sea_trk != DIJUN_B11_ACTIVE_TRACK_OFF) tel.active_flags |= DIJUN_AUDIO_FLAG_SEAAUDIO_ACTIVE;
        tel.misound_frames = b11->ms_frames;
        tel.misound_bypassed = b11->ms_bypassed;
        tel.misound_last_us = b11->ms_last_us;
        tel.misound_rms_q16 = b11->ms_rms_q16;
        tel.sea_track_a_frames = b11->sea_frames_a;
        tel.sea_track_b_frames = b11->sea_frames_b;
        tel.sea_fallbacks = b11->sea_fallbacks;
        tel.sea_last_us_a = b11->sea_last_us_a;
        tel.sea_last_us_b = b11->sea_last_us_b;
        tel.sea_rtf_q16_b = b11->sea_rtf_q16_b;
        tel.sea_rms_q16_a = b11->sea_rms_q16_a;
        tel.sea_rms_q16_b = b11->sea_rms_q16_b;
        tel.sea_worker_restarts = b11->sea_restarts_seen;
        tel.sea_worker_alive = (b11->sea_fd >= 0) ? 1u : 0u;
        tel.sea_rss_kib = b11->sea_last_st.rss_kib;
        pthread_mutex_unlock(&b11->mu);

        pthread_mutex_lock(&b11->ozo.lock);
        if (b11->ozo.active_track != DIJUN_B11_ACTIVE_TRACK_OFF) tel.active_flags |= DIJUN_AUDIO_FLAG_OZO_ACTIVE;
        if (b11->ozo.active_track == DIJUN_B11_ACTIVE_TRACK_B ||
            sea_trk == DIJUN_B11_ACTIVE_TRACK_B) {
            tel.active_flags |= DIJUN_AUDIO_FLAG_B11_SEEDED_PREFER;
        }
        tel.ozo_track_a_frames = b11->ozo.frames_track_a;
        tel.ozo_track_b_frames = b11->ozo.frames_track_b;
        tel.ozo_fallbacks = b11->ozo.fallback_count;
        tel.ozo_last_us_a = b11->ozo.last_us_a;
        tel.ozo_last_us_b = b11->ozo.last_us_b;
        tel.ozo_rtf_q16_b = b11->ozo.rtf_q16_b;
        tel.ozo_rms_q16_a = b11->ozo.rms_q16_a;
        tel.ozo_rms_q16_b = b11->ozo.rms_q16_b;
        pthread_mutex_unlock(&b11->ozo.lock);

        memcpy(resp_payload, &tel, sizeof(tel));
        resp_hdr.payload_len = sizeof(tel);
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

    int b11_in_fd = -1;
    bool keep_first_fd = (sess->endpoint_subsys == DIJUN_SUBSYS_AUDIO &&
                          hdr.subsys == DIJUN_SUBSYS_AUDIO &&
                          (hdr.opcode == DIJUN_AUDIO_OP_OZO_PROCESS_PCM ||
                           hdr.opcode == DIJUN_AUDIO_OP_SEAAUDIO_PROCESS_PCM) &&
                          in_fd_cnt == 1u);
    if (keep_first_fd) {
        b11_in_fd = in_fds[0];
        in_fds[0] = -1;
    }
    for (size_t i = 0; i < in_fd_cnt; i++) {
        if (in_fds[i] >= 0) close(in_fds[i]);
    }

    if (hdr.msg_type == DIJUN_MSG_PING_PONG) {
        if (b11_in_fd >= 0) close(b11_in_fd);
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
        if (b11_is_async_opcode(hdr.opcode)) {
            int drc = b11_dispatch_async(srv, sess, slot, &hdr, payload, &b11_in_fd);
            if (b11_in_fd >= 0) close(b11_in_fd);
            if (drc == DIJUN_BRIDGE_DEFERRED) return 0;
            struct dijun_sc_hdr ehdr = {
                .magic = DIJUN_SC_MAGIC,
                .version = DIJUN_SC_VERSION,
                .subsys = hdr.subsys,
                .msg_type = DIJUN_MSG_RESP,
                .opcode = hdr.opcode,
                .fd_count = 0,
                .req_id = hdr.req_id,
                .payload_len = 0,
                .status = drc,
            };
            if (dijun_sc_send_frame(sess->fd, &ehdr, NULL, NULL, 0) != 0)
                reap_session(srv, slot);
            return 0;
        }
        if (b11_in_fd >= 0) close(b11_in_fd);
        int arc = handle_audio_request(srv, sess, slot, &hdr, payload);
        if (arc == DIJUN_BRIDGE_DEFERRED) return 0;
        if (arc != 0) reap_session(srv, slot);
        return 0;
    }
    if (b11_in_fd >= 0) close(b11_in_fd);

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
    xr_audio_enable_bt_spat_async(&srv->audio, norm_dir);
    xr_audio_reload_profile_conf(&srv->audio, true);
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
        } else if (tag == TAG_B11_DONE) {
            drain_b11_done(srv);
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
                !render_sess_inflight(srv, slot) && !b11_sess_inflight(srv, slot) &&
                (ev & (EPOLLHUP | EPOLLRDHUP | EPOLLERR))) {
                reap_session(srv, slot);
            }
        }
    }
    if (srv->audio.initialized) {
        xr_audio_reload_profile_conf(&srv->audio, false);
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
    b11_stop_worker(srv);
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
        xr_audio_stop_bt_spat_worker(&srv->audio);
        xr_audio_deinit(&srv->audio);
    }
    b11_ctx_destroy(srv);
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
