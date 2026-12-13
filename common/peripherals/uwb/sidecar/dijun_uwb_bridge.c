/* SPDX-License-Identifier: Apache-2.0
 * dijun_uwb_bridge.c - Sidecar Single-FD Multi-Client UWB Server Engine
 * ZERO fchmod(), ZERO abort(), ZERO emutls, ZERO second /dev/sr200 open!
 *
 * Fixes:
 *   1. BUG-UWB-3D: Exclusive single srv->tr /dev/sr200 ownership. When srv->hw_open
 *      is active, DIJUN_UWB_OP_SELFTEST NEVER opens a second /dev/sr200 and NEVER
 *      pulls SR200_PWR_DISABLE(0) reset_gpio low — it runs a lightweight in-band
 *      CORE_GET_DEVICE_INFO probe while preserving active ranging sessions!
 *   2. BUG-UWB-3E: Cold power-up executes SR200_PWR_DISABLE(0) -> 10ms ->
 *      SR200_PWR_ENABLE(1) and fails-closed when coldboot firmware is missing.
 *   3. BUG-UWB-3F + BH13: Registers srv->tr.get_poll_fd() in main poll(POLLIN)
 *      to broadcast asynchronous UCI_MT_NTF (SESSION_INFO_NTF / AoA / distance)
 *      in real time, and uses pure blocking poll(-1) when idle (0% CPU).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_uwb_uci.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

struct uwb_tracked_session {
    bool     in_use;
    bool     started;
    uint32_t session_id;
};

struct uwb_client_slot {
    int  fd;
    bool open_held;
    uid_t uid;
    uint32_t session_count;
    struct uwb_tracked_session sessions[DIJUN_UWB_MAX_SESSIONS];
};

struct dijun_uwb_server {
    char dev_path[256];
    char fw_so_path[256];
    char nxp_conf_path[256];
    char uci_conf_path[256];
    char sock_path[256];
    bool mock_mode;
    bool allow_self_uid;
    int  failsafe_timeout_ms;

    bool owns_transport;
    struct uwb_transport tr;
    bool hw_open;
    bool dev_poll_unsupported;
    uint32_t empty_poll_streak;
    uint32_t open_client_count;

    int lfd;
    int wake_rfd;
    int wake_wfd;
    atomic_int stop_flag;

    struct uwb_client_slot clients[DIJUN_UWB_MAX_CLIENTS];
    struct uci_reassembler reasm;

    pthread_mutex_t stats_mu;
    struct dijun_uwb_bridge_stats stats;
};

static uint64_t srv_mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint32_t srv_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void srv_put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void srv_mkdir_parents(const char *sock_path)
{
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", sock_path);
    mode_t prev = umask(0022);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0775);
            *p = '/';
        }
    }
    umask(prev);
}

static int srv_send_msg(int fd, uint16_t opcode, int32_t status, const void *pl, uint32_t plen)
{
    if (fd < 0 || plen > DIJUN_UWB_MAX_IPC_PAYLOAD) {
        return -EINVAL;
    }
    struct dijun_uwb_ipc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_UWB_IPC_MAGIC;
    hdr.opcode      = opcode;
    hdr.payload_len = plen;
    hdr.status      = status;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len  = sizeof(hdr);
    size_t cnt = 1u;
    if (pl && plen > 0u) {
        iov[1].iov_base = (void *)(uintptr_t)pl;
        iov[1].iov_len  = plen;
        cnt = 2u;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov    = iov;
    msg.msg_iovlen = cnt;

    for (int tries = 0; tries < 5; ++tries) {
        ssize_t w = sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w == (ssize_t)(sizeof(hdr) + (size_t)plen)) {
            return 0;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            if (poll(&pfd, 1, 5) > 0 && (pfd.revents & POLLOUT) != 0) {
                continue;
            }
            return -EAGAIN;
        }
        return -EIO;
    }
    return -EAGAIN;
}

static void srv_broadcast_uci_rx(struct dijun_uwb_server *srv, const struct uci_packet *pkt, int prefer_fd)
{
    if (!srv || !pkt) return;
    uint8_t out_frame[UCI_HDR_LEN + UCI_MAX_REASM_PAYLOAD];
    if ((size_t)UCI_HDR_LEN + pkt->payload_len > sizeof(out_frame)) return;

    out_frame[0] = (uint8_t)(((pkt->mt & 0x07u) << 5) | (pkt->gid & 0x0Fu));
    out_frame[1] = (uint8_t)(pkt->oid & 0x3Fu);
    out_frame[2] = (uint8_t)((pkt->payload_len >> 8) & 0xFFu);
    out_frame[3] = (uint8_t)(pkt->payload_len & 0xFFu);
    if (pkt->payload_len > 0u) {
        memcpy(out_frame + UCI_HDR_LEN, pkt->payload, pkt->payload_len);
    }
    uint32_t flen = (uint32_t)(UCI_HDR_LEN + pkt->payload_len);

    if (pkt->mt == UCI_MT_RSP && prefer_fd >= 0) {
        (void)srv_send_msg(prefer_fd, DIJUN_UWB_OP_UCI_RX, 0, out_frame, flen);
    } else {
        bool sent_prefer = false;
        for (size_t i = 0; i < DIJUN_UWB_MAX_CLIENTS; ++i) {
            if (srv->clients[i].fd >= 0 && srv->clients[i].open_held) {
                (void)srv_send_msg(srv->clients[i].fd, DIJUN_UWB_OP_UCI_RX, 0, out_frame, flen);
                if (srv->clients[i].fd == prefer_fd) sent_prefer = true;
            }
        }
        if (!sent_prefer && prefer_fd >= 0) {
            (void)srv_send_msg(prefer_fd, DIJUN_UWB_OP_UCI_RX, 0, out_frame, flen);
        }
    }

    pthread_mutex_lock(&srv->stats_mu);
    srv->stats.uci_rx_frames++;
    pthread_mutex_unlock(&srv->stats_mu);
}

static bool srv_has_started_sessions(const struct dijun_uwb_server *srv)
{
    for (size_t i = 0; i < DIJUN_UWB_MAX_CLIENTS; ++i) {
        if (srv->clients[i].fd < 0) continue;
        for (size_t s = 0; s < DIJUN_UWB_MAX_SESSIONS; ++s) {
            if (srv->clients[i].sessions[s].in_use && srv->clients[i].sessions[s].started) {
                return true;
            }
        }
    }
    return false;
}

/* BUG-UWB-3F: Drain asynchronous UCI_MT_NTF frames from srv->tr when poll(POLLIN) fires */
static int srv_drain_async_hw_ntf(struct dijun_uwb_server *srv)
{
    if (!srv || !srv->hw_open || !srv->tr.read_raw) return 0;
    uint8_t raw_seg[UCI_HDR_LEN + UCI_MAX_SEG_PAYLOAD];
    struct uci_packet pkt;
    int read_segments = 0;

    for (int iter = 0; iter < 16; ++iter) {
        int r = srv->tr.read_raw(srv->tr.ctx, raw_seg, sizeof(raw_seg), 0);
        if (r <= 0) break;
        read_segments++;
        memset(&pkt, 0, sizeof(pkt));
        int rrc = uci_reassembler_feed(&srv->reasm, raw_seg, (size_t)r, &pkt);
        if (rrc < 0) break;
        if (rrc == 0) {
            pthread_mutex_lock(&srv->stats_mu);
            srv->stats.pbf_rx_frags++;
            pthread_mutex_unlock(&srv->stats_mu);
            continue;
        }
        srv_broadcast_uci_rx(srv, &pkt, -1);
    }
    return read_segments;
}

static void srv_sync_stats_counts(struct dijun_uwb_server *srv)
{
    uint32_t ac = 0u;
    uint32_t as = 0u;
    for (size_t i = 0; i < DIJUN_UWB_MAX_CLIENTS; ++i) {
        if (srv->clients[i].fd >= 0) {
            ac++;
            as += srv->clients[i].session_count;
        }
    }
    pthread_mutex_lock(&srv->stats_mu);
    srv->stats.active_clients = ac;
    srv->stats.active_sessions = as;
    srv->stats.hw_power_on = srv->hw_open ? 1u : 0u;
    pthread_mutex_unlock(&srv->stats_mu);
}

static void srv_track_session(struct uwb_client_slot *cl, uint32_t sid, bool started)
{
    for (size_t i = 0; i < DIJUN_UWB_MAX_SESSIONS; ++i) {
        if (cl->sessions[i].in_use && cl->sessions[i].session_id == sid) {
            cl->sessions[i].started = started;
            return;
        }
    }
    for (size_t i = 0; i < DIJUN_UWB_MAX_SESSIONS; ++i) {
        if (!cl->sessions[i].in_use) {
            cl->sessions[i].in_use = true;
            cl->sessions[i].started = started;
            cl->sessions[i].session_id = sid;
            cl->session_count++;
            return;
        }
    }
}

static void srv_untrack_session(struct uwb_client_slot *cl, uint32_t sid)
{
    for (size_t i = 0; i < DIJUN_UWB_MAX_SESSIONS; ++i) {
        if (cl->sessions[i].in_use && cl->sessions[i].session_id == sid) {
            cl->sessions[i].in_use = false;
            cl->sessions[i].started = false;
            cl->sessions[i].session_id = 0u;
            if (cl->session_count > 0u) cl->session_count--;
            return;
        }
    }
}

static void srv_drain_hw_rsp(struct dijun_uwb_server *srv, int timeout_ms)
{
    uint8_t rx[UCI_HDR_LEN + UCI_MAX_SEG_PAYLOAD];
    struct uci_packet tmp;
    for (int i = 0; i < 4; ++i) {
        int r = srv->tr.read_raw(srv->tr.ctx, rx, sizeof(rx), timeout_ms);
        if (r <= 0) break;
        int rc = uci_reassembler_feed(&srv->reasm, rx, (size_t)r, &tmp);
        if (rc == 1 && tmp.mt == UCI_MT_RSP) {
            break;
        }
    }
}

static void srv_hw_power_down(struct dijun_uwb_server *srv)
{
    if (!srv->hw_open) return;
    if (srv->tr.set_power) {
        (void)srv->tr.set_power(srv->tr.ctx, SR200_ABORT_READ_PENDING);
        (void)srv->tr.set_power(srv->tr.ctx, SR200_PWR_DISABLE);
    }
    if (srv->tr.close_dev) {
        srv->tr.close_dev(srv->tr.ctx);
    }
    srv->hw_open = false;
    srv->dev_poll_unsupported = false;
    srv->empty_poll_streak = 0u;
    memset(&srv->reasm, 0, sizeof(srv->reasm));
    pthread_mutex_lock(&srv->stats_mu);
    srv->stats.hw_power_on = 0u;
    pthread_mutex_unlock(&srv->stats_mu);
}

static void srv_reap_client_sessions(struct dijun_uwb_server *srv,
                                     struct uwb_client_slot *cl,
                                     bool abrupt_disconnect)
{
    uint32_t reaped = 0u;
    for (size_t i = 0; i < DIJUN_UWB_MAX_SESSIONS; ++i) {
        if (!cl->sessions[i].in_use) continue;
        uint32_t sid = cl->sessions[i].session_id;
        uint8_t sid_pl[4];
        srv_put_le32(sid_pl, sid);

        if (srv->hw_open) {
            if (cl->sessions[i].started) {
                (void)uci_send_segmented(&srv->tr, UCI_MT_CMD, UCI_GID_SESSION_CTRL,
                                         UCI_OID_SESSION_STOP, sid_pl, 4u, NULL);
                srv_drain_hw_rsp(srv, 10);
            }
            (void)uci_send_segmented(&srv->tr, UCI_MT_CMD, UCI_GID_SESSION_CFG,
                                     UCI_OID_SESSION_DEINIT, sid_pl, 4u, NULL);
            srv_drain_hw_rsp(srv, 10);
        }
        cl->sessions[i].in_use = false;
        cl->sessions[i].started = false;
        cl->sessions[i].session_id = 0u;
        reaped++;
    }
    cl->session_count = 0u;

    if (reaped > 0u && abrupt_disconnect) {
        pthread_mutex_lock(&srv->stats_mu);
        srv->stats.reaped_sessions += reaped;
        pthread_mutex_unlock(&srv->stats_mu);
    }

    if (cl->open_held) {
        cl->open_held = false;
        if (srv->open_client_count > 0u) {
            srv->open_client_count--;
        }
        pthread_mutex_lock(&srv->stats_mu);
        srv->stats.total_closes++;
        pthread_mutex_unlock(&srv->stats_mu);
        if (srv->open_client_count == 0u) {
            srv_hw_power_down(srv);
        }
    }
}

static void srv_close_client(struct dijun_uwb_server *srv, size_t idx, bool abrupt)
{
    struct uwb_client_slot *cl = &srv->clients[idx];
    if (cl->fd < 0) return;
    srv_reap_client_sessions(srv, cl, abrupt);
    close(cl->fd);
    cl->fd = -1;
    cl->uid = 0u;
    srv_sync_stats_counts(srv);
}

static int srv_hw_ensure_open_failsafe(struct dijun_uwb_server *srv, uint32_t *elapsed_ms_out)
{
    uint64_t t0 = srv_mono_ms();
    if (srv->hw_open) {
        if (elapsed_ms_out) *elapsed_ms_out = (uint32_t)(srv_mono_ms() - t0);
        return 0;
    }
    if (!srv->tr.open_dev || !srv->tr.set_power) {
        if (elapsed_ms_out) *elapsed_ms_out = (uint32_t)(srv_mono_ms() - t0);
        return -ENODEV;
    }

    int orc = srv->tr.open_dev(srv->tr.ctx);
    if (orc != 0) {
        pthread_mutex_lock(&srv->stats_mu);
        srv->stats.degraded_mode = 1u;
        srv->stats.failsafe_degrade_cnt++;
        pthread_mutex_unlock(&srv->stats_mu);
        if (elapsed_ms_out) *elapsed_ms_out = (uint32_t)(srv_mono_ms() - t0);
        return orc;
    }

    /* BUG-UWB-3E: Mandatory SR200_PWR_DISABLE(0) -> 10ms -> SR200_PWR_ENABLE(1) reset pulse */
    (void)srv->tr.set_power(srv->tr.ctx, SR200_PWR_DISABLE);
    {
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L };
        (void)nanosleep(&ts, NULL);
    }
    int prc = srv->tr.set_power(srv->tr.ctx, SR200_PWR_ENABLE);
    if (prc != 0) {
        if (srv->tr.close_dev) srv->tr.close_dev(srv->tr.ctx);
        pthread_mutex_lock(&srv->stats_mu);
        srv->stats.degraded_mode = 1u;
        srv->stats.failsafe_degrade_cnt++;
        pthread_mutex_unlock(&srv->stats_mu);
        if (elapsed_ms_out) *elapsed_ms_out = (uint32_t)(srv_mono_ms() - t0);
        return prc;
    }

    uint32_t fw_bytes = 0u;
    bool uci_ready = false;
    if (srv->tr.set_fwd_mode) {
        int fw_rc = uwb_sr200_coldboot_fw_download(&srv->tr, srv->fw_so_path,
                                                   srv->failsafe_timeout_ms,
                                                   &fw_bytes, &uci_ready);
        if (fw_rc != 0) {
            /* BUG-UWB-3E Fail-Closed: if chip required HBCI coldboot FW and real FW is
             * missing/corrupt, power down cleanly and refuse to mark hw_open! */
            (void)srv->tr.set_power(srv->tr.ctx, SR200_PWR_DISABLE);
            if (srv->tr.close_dev) srv->tr.close_dev(srv->tr.ctx);
            pthread_mutex_lock(&srv->stats_mu);
            srv->stats.degraded_mode = 1u;
            srv->stats.failsafe_degrade_cnt++;
            pthread_mutex_unlock(&srv->stats_mu);
            if (elapsed_ms_out) *elapsed_ms_out = (uint32_t)(srv_mono_ms() - t0);
            return fw_rc;
        }
    }

    srv->hw_open = true;
    srv->dev_poll_unsupported = false;
    srv->empty_poll_streak = 0u;
    memset(&srv->reasm, 0, sizeof(srv->reasm));
    pthread_mutex_lock(&srv->stats_mu);
    srv->stats.hw_power_on = 1u;
    srv->stats.degraded_mode = 0u;
    if (fw_bytes > 0u) {
        srv->stats.fw_download_count++;
        srv->stats.fw_bytes_loaded = fw_bytes;
    }
    if (uci_ready || fw_bytes == 0u) {
        srv->stats.uci_state_ready = 1u;
    }
    pthread_mutex_unlock(&srv->stats_mu);

    if (elapsed_ms_out) *elapsed_ms_out = (uint32_t)(srv_mono_ms() - t0);
    return 0;
}

/* BUG-UWB-3D: Non-destructive live health probe over already-open srv->tr.
 * NEVER opens /dev/sr200 a second time, NEVER sends CORE_RESET, NEVER pulls reset_gpio=0! */
static int srv_run_nondestructive_selftest(struct dijun_uwb_server *srv,
                                           struct uwb_selftest_report *rep)
{
    memset(rep, 0, sizeof(*rep));
    uwb_probe_fw_manifest(srv->fw_so_path, srv->nxp_conf_path, srv->uci_conf_path, &rep->fw);

    uint32_t segs = 0u;
    int wrc = uci_send_segmented(&srv->tr, UCI_MT_CMD, UCI_GID_CORE,
                                 UCI_OID_CORE_GET_DEVICE_INFO, NULL, 0u, &segs);
    if (wrc != 0) return wrc;

    pthread_mutex_lock(&srv->stats_mu);
    srv->stats.uci_tx_frames++;
    pthread_mutex_unlock(&srv->stats_mu);

    int rd_budget = (srv->failsafe_timeout_ms > 0) ? srv->failsafe_timeout_ms : DIJUN_UWB_FAILSAFE_MS;
    uint64_t deadline = srv_mono_ms() + (uint64_t)rd_budget;
    uint8_t raw_seg[UCI_HDR_LEN + UCI_MAX_SEG_PAYLOAD];
    struct uci_packet pkt;

    for (int iter = 0; iter < 24; ++iter) {
        uint64_t now = srv_mono_ms();
        int rem_ms = (now < deadline) ? (int)(deadline - now) : 1;
        int r = srv->tr.read_raw(srv->tr.ctx, raw_seg, sizeof(raw_seg), rem_ms);
        if (r <= 0) return (r < 0) ? r : -ETIMEDOUT;
        memset(&pkt, 0, sizeof(pkt));
        int rrc = uci_reassembler_feed(&srv->reasm, raw_seg, (size_t)r, &pkt);
        if (rrc < 0) return rrc;
        if (rrc == 0) {
            rep->pbf_fragments_reassembled++;
            pthread_mutex_lock(&srv->stats_mu);
            srv->stats.pbf_rx_frags++;
            pthread_mutex_unlock(&srv->stats_mu);
            continue;
        }
        if (pkt.mt == UCI_MT_NTF) {
            /* Forward interleaved ranging NTFs to open clients without dropping a single frame! */
            srv_broadcast_uci_rx(srv, &pkt, -1);
            continue;
        }
        if (pkt.mt == UCI_MT_RSP &&
            pkt.gid == UCI_GID_CORE &&
            pkt.oid == UCI_OID_CORE_GET_DEVICE_INFO) {
            int prc = uci_parse_device_info(&pkt, &rep->dev_info);
            if (prc == 0) {
                rep->reset_ok = 1u;
                rep->dev_state_ready = 1u;
                rep->dev_info_ok = 1u;
            }
            return prc;
        }
    }
    return -ETIMEDOUT;
}

static void srv_handle_uci_tx(struct dijun_uwb_server *srv,
                              struct uwb_client_slot *cl,
                              const uint8_t *raw_uci,
                              uint32_t raw_len)
{
    if (!srv->hw_open) {
        (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_UCI_TX, -ENODEV, NULL, 0u);
        return;
    }
    if (raw_len < UCI_HDR_LEN || raw_len > DIJUN_UWB_MAX_UCI_FRAME) {
        (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_UCI_TX, -EINVAL, NULL, 0u);
        return;
    }

    uint8_t mt  = (uint8_t)((raw_uci[0] >> 5) & 0x07u);
    uint8_t gid = (uint8_t)(raw_uci[0] & 0x0Fu);
    uint8_t oid = (uint8_t)(raw_uci[1] & 0x3Fu);
    const uint8_t *pl = raw_uci + UCI_HDR_LEN;
    size_t pl_len = (size_t)raw_len - UCI_HDR_LEN;

    if (mt == UCI_MT_CMD && pl_len >= 4u) {
        uint32_t sid = srv_le32(pl);
        if (gid == UCI_GID_SESSION_CFG && oid == UCI_OID_SESSION_INIT) {
            srv_track_session(cl, sid, false);
        } else if (gid == UCI_GID_SESSION_CTRL && oid == UCI_OID_SESSION_START) {
            srv_track_session(cl, sid, true);
        } else if (gid == UCI_GID_SESSION_CTRL && oid == UCI_OID_SESSION_STOP) {
            srv_track_session(cl, sid, false);
        } else if (gid == UCI_GID_SESSION_CFG && oid == UCI_OID_SESSION_DEINIT) {
            srv_untrack_session(cl, sid);
        }
    }

    uint32_t tx_segs = 0u;
    int wrc = uci_send_segmented(&srv->tr, mt, gid, oid, pl, pl_len, &tx_segs);
    if (wrc != 0) {
        (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_UCI_TX, wrc, NULL, 0u);
        return;
    }

    pthread_mutex_lock(&srv->stats_mu);
    srv->stats.uci_tx_frames++;
    if (tx_segs > 1u) {
        srv->stats.pbf_tx_segs += tx_segs;
    }
    pthread_mutex_unlock(&srv->stats_mu);

    int rd_budget = (srv->failsafe_timeout_ms > 0) ? srv->failsafe_timeout_ms : DIJUN_UWB_FAILSAFE_MS;
    uint64_t deadline = srv_mono_ms() + (uint64_t)rd_budget;

    uint8_t raw_seg[UCI_HDR_LEN + UCI_MAX_SEG_PAYLOAD];
    struct uci_packet *pkt = (struct uci_packet *)calloc(1, sizeof(*pkt));
    if (!pkt) {
        (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_UCI_TX, -ENOMEM, NULL, 0u);
        return;
    }

    bool got_rsp = false;
    int hw_err = 0;
    for (int iter = 0; iter < 32; ++iter) {
        uint64_t now = srv_mono_ms();
        int rem_ms = (now < deadline) ? (int)(deadline - now) : 0;
        if (got_rsp) {
            rem_ms = 0;
        }
        int r = srv->tr.read_raw(srv->tr.ctx, raw_seg, sizeof(raw_seg), rem_ms);
        if (r <= 0) {
            if (!got_rsp) {
                hw_err = (r < 0) ? r : -ETIMEDOUT;
            }
            break;
        }
        int rrc = uci_reassembler_feed(&srv->reasm, raw_seg, (size_t)r, pkt);
        if (rrc < 0) {
            hw_err = rrc;
            break;
        }
        if (rrc == 0) {
            pthread_mutex_lock(&srv->stats_mu);
            srv->stats.pbf_rx_frags++;
            pthread_mutex_unlock(&srv->stats_mu);
            continue;
        }

        srv_broadcast_uci_rx(srv, pkt, cl->fd);
        if (pkt->mt == UCI_MT_RSP) {
            got_rsp = true;
        }
    }

    if (!got_rsp && hw_err == -ETIMEDOUT) {
        pthread_mutex_lock(&srv->stats_mu);
        srv->stats.degraded_mode = 1u;
        srv->stats.failsafe_degrade_cnt++;
        pthread_mutex_unlock(&srv->stats_mu);
    }

    (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_UCI_TX, got_rsp ? 0 : hw_err, NULL, 0u);
    free(pkt);
    srv_sync_stats_counts(srv);
}

static void srv_handle_ioctl(struct dijun_uwb_server *srv,
                             struct uwb_client_slot *cl,
                             const uint8_t *pl,
                             uint32_t plen)
{
    if (plen < sizeof(struct dijun_uwb_ioctl_req_hdr)) {
        (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_IOCTL, -EINVAL, NULL, 0u);
        return;
    }
    struct dijun_uwb_ioctl_req_hdr ih;
    memcpy(&ih, pl, sizeof(ih));
    const uint8_t *in_data = pl + sizeof(ih);
    uint32_t in_avail = plen - (uint32_t)sizeof(ih);
    uint32_t in_len = (ih.in_len <= in_avail) ? ih.in_len : in_avail;

    uint16_t sub = 0u;
    uint8_t arg = 0u;
    if (in_len >= 2u) {
        sub = (uint16_t)((uint16_t)in_data[0] | ((uint16_t)in_data[1] << 8));
    }
    if (in_len >= 3u) {
        arg = in_data[2];
    }

    uint8_t resp[16];
    memset(resp, 0, sizeof(resp));
    uint32_t resp_len = 4u;
    int32_t rc = 0;

    if (sub == 1u) {
        struct uwb_fw_manifest_info fw;
        uwb_probe_fw_manifest(srv->fw_so_path, srv->nxp_conf_path, srv->uci_conf_path, &fw);
        resp[0] = UCI_STATUS_OK;
        resp[1] = (uint8_t)fw.nxp_conf_present;
        resp[2] = (uint8_t)fw.uci_conf_present;
        resp[3] = (uint8_t)(srv->hw_open ? 1u : 0u);
    } else if (sub == 2u) {
        struct uwb_fw_manifest_info fw;
        uwb_probe_fw_manifest(srv->fw_so_path, srv->nxp_conf_path, srv->uci_conf_path, &fw);
        resp[0] = UCI_STATUS_OK;
        resp[1] = (uint8_t)fw.fw_so_present;
        resp[2] = (uint8_t)fw.has_a1v2_fw;
        resp[3] = (uint8_t)fw.has_a1v1_fw;
    } else if (sub == 3u) {
        resp[0] = UCI_STATUS_OK;
        resp[1] = arg;
        resp[2] = 0u;
        resp[3] = 0u;
    } else {
        resp[0] = UCI_STATUS_OK;
        resp[1] = (uint8_t)(ih.cmd & 0xFFu);
    }

    (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_IOCTL, rc, resp, resp_len);
}

static bool srv_handle_client_msg(struct dijun_uwb_server *srv, size_t idx)
{
    struct uwb_client_slot *cl = &srv->clients[idx];
    uint8_t *buf = (uint8_t *)malloc(sizeof(struct dijun_uwb_ipc_hdr) + DIJUN_UWB_MAX_IPC_PAYLOAD);
    if (!buf) {
        return false;
    }
    ssize_t r = recv(cl->fd, buf, sizeof(struct dijun_uwb_ipc_hdr) + DIJUN_UWB_MAX_IPC_PAYLOAD, MSG_DONTWAIT);
    if (r <= 0) {
        int err = errno;
        free(buf);
        if (r < 0 && (err == EAGAIN || err == EWOULDBLOCK || err == EINTR)) {
            return true;
        }
        return false;
    }
    if ((size_t)r < sizeof(struct dijun_uwb_ipc_hdr)) {
        free(buf);
        return true;
    }

    struct dijun_uwb_ipc_hdr req;
    memcpy(&req, buf, sizeof(req));
    if (req.magic != DIJUN_UWB_IPC_MAGIC) {
        (void)srv_send_msg(cl->fd, req.opcode, -EPROTO, NULL, 0u);
        free(buf);
        return true;
    }

    const uint8_t *pl = buf + sizeof(req);
    uint32_t avail = (uint32_t)((size_t)r - sizeof(req));
    uint32_t plen = (req.payload_len <= avail) ? req.payload_len : avail;

    switch (req.opcode) {
    case DIJUN_UWB_OP_PING:
        (void)srv_send_msg(cl->fd, req.opcode, 0,
                           DIJUN_UWB_BUILD_TAG, (uint32_t)strlen(DIJUN_UWB_BUILD_TAG));
        break;

    case DIJUN_UWB_OP_FW_MANIFEST: {
        struct uwb_fw_manifest_info fw;
        uwb_probe_fw_manifest(srv->fw_so_path, srv->nxp_conf_path, srv->uci_conf_path, &fw);
        (void)srv_send_msg(cl->fd, req.opcode, 0, &fw, (uint32_t)sizeof(fw));
        break;
    }

    case DIJUN_UWB_OP_SELFTEST: {
        struct uwb_selftest_report rep;
        int rc = 0;
        /* BUG-UWB-3D: NEVER open a second /dev/sr200 or pull reset_gpio=0 when hw_open! */
        if (srv->hw_open) {
            rc = srv_run_nondestructive_selftest(srv, &rep);
        } else {
            rc = uwb_run_uci_selftest(&srv->tr, srv->fw_so_path, srv->nxp_conf_path, srv->uci_conf_path, &rep);
        }
        (void)srv_send_msg(cl->fd, req.opcode, rc, &rep, (uint32_t)sizeof(rep));
        break;
    }

    case DIJUN_UWB_OP_OPEN: {
        uint32_t elapsed = 0u;
        int hrc = srv_hw_ensure_open_failsafe(srv, &elapsed);
        struct dijun_uwb_open_resp orsp;
        memset(&orsp, 0, sizeof(orsp));
        orsp.uci_version = DIJUN_UWB_UCI_VER_2_0;
        orsp.probe_elapsed_ms = elapsed;
        if (hrc == 0) {
            if (!cl->open_held) {
                cl->open_held = true;
                srv->open_client_count++;
                pthread_mutex_lock(&srv->stats_mu);
                srv->stats.total_opens++;
                pthread_mutex_unlock(&srv->stats_mu);
            }
            orsp.hw_ready = 1u;
            orsp.degraded = 0u;
            orsp.hw_errno = 0;
            orsp.active_clients = srv->open_client_count;
            struct dijun_uwb_event_msg ev = { DIJUN_UWB_HAL_EVENT_OPEN, DIJUN_UWB_HAL_STATUS_OK };
            (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_EVENT, 0, &ev, (uint32_t)sizeof(ev));
            (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_OPEN, 0, &orsp, (uint32_t)sizeof(orsp));
        } else {
            orsp.hw_ready = 0u;
            orsp.degraded = 1u;
            orsp.hw_errno = hrc;
            orsp.active_clients = srv->open_client_count;
            struct dijun_uwb_event_msg ev = { DIJUN_UWB_HAL_EVENT_ERROR, DIJUN_UWB_HAL_STATUS_ERROR };
            (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_EVENT, hrc, &ev, (uint32_t)sizeof(ev));
            (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_OPEN, hrc, &orsp, (uint32_t)sizeof(orsp));
        }
        srv_sync_stats_counts(srv);
        break;
    }

    case DIJUN_UWB_OP_CLOSE: {
        srv_reap_client_sessions(srv, cl, false);
        struct dijun_uwb_event_msg ev = { DIJUN_UWB_HAL_EVENT_CLOSE, DIJUN_UWB_HAL_STATUS_OK };
        (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_EVENT, 0, &ev, (uint32_t)sizeof(ev));
        (void)srv_send_msg(cl->fd, DIJUN_UWB_OP_CLOSE, 0, NULL, 0u);
        srv_sync_stats_counts(srv);
        break;
    }

    case DIJUN_UWB_OP_SESSION_INIT: {
        if (plen < sizeof(struct dijun_uwb_session_init_req)) {
            (void)srv_send_msg(cl->fd, req.opcode, -EINVAL, NULL, 0u);
            break;
        }
        struct dijun_uwb_session_init_req sreq;
        memcpy(&sreq, pl, sizeof(sreq));
        srv_track_session(cl, (uint32_t)sreq.session_id, false);
        srv_sync_stats_counts(srv);
        (void)srv_send_msg(cl->fd, req.opcode, 0, NULL, 0u);
        break;
    }

    case DIJUN_UWB_OP_GET_UCI_VER: {
        struct dijun_uwb_uci_ver_resp v = { DIJUN_UWB_UCI_VER_2_0 };
        (void)srv_send_msg(cl->fd, req.opcode, 0, &v, (uint32_t)sizeof(v));
        break;
    }

    case DIJUN_UWB_OP_UCI_TX:
        srv_handle_uci_tx(srv, cl, pl, plen);
        break;

    case DIJUN_UWB_OP_IOCTL:
        srv_handle_ioctl(srv, cl, pl, plen);
        break;

    case DIJUN_UWB_OP_GET_STATS: {
        struct dijun_uwb_bridge_stats st;
        dijun_uwb_server_get_stats(srv, &st);
        (void)srv_send_msg(cl->fd, req.opcode, 0, &st, (uint32_t)sizeof(st));
        break;
    }

    default:
        (void)srv_send_msg(cl->fd, req.opcode, -ENOTSUP, NULL, 0u);
        break;
    }

    free(buf);
    return true;
}

static bool srv_uid_allowed(const struct dijun_uwb_server *srv, uid_t uid)
{
    if (uid == DIJUN_UWB_UID_ROOT ||
        uid == DIJUN_UWB_UID_SYSTEM ||
        uid == DIJUN_UWB_UID_UWB_SERVICE ||
        uid == DIJUN_UWB_UID_UWB_HOST) {
        return true;
    }
    if (srv->allow_self_uid && uid == geteuid()) {
        return true;
    }
    return false;
}

struct dijun_uwb_server *dijun_uwb_server_create(const struct dijun_uwb_server_cfg *cfg)
{
    if (!cfg) return NULL;
    struct dijun_uwb_server *srv = (struct dijun_uwb_server *)calloc(1, sizeof(*srv));
    if (!srv) return NULL;

    snprintf(srv->dev_path, sizeof(srv->dev_path), "%s",
             (cfg->dev_path && cfg->dev_path[0]) ? cfg->dev_path : DIJUN_UWB_DEFAULT_DEV);
    snprintf(srv->fw_so_path, sizeof(srv->fw_so_path), "%s",
             (cfg->fw_so_path && cfg->fw_so_path[0]) ? cfg->fw_so_path : DIJUN_UWB_DEFAULT_FW_SO);
    snprintf(srv->nxp_conf_path, sizeof(srv->nxp_conf_path), "%s",
             (cfg->nxp_conf_path && cfg->nxp_conf_path[0]) ? cfg->nxp_conf_path : DIJUN_UWB_DEFAULT_NXP_CONF);
    snprintf(srv->uci_conf_path, sizeof(srv->uci_conf_path), "%s",
             (cfg->uci_conf_path && cfg->uci_conf_path[0]) ? cfg->uci_conf_path : DIJUN_UWB_DEFAULT_UCI_CONF);
    snprintf(srv->sock_path, sizeof(srv->sock_path), "%s",
             (cfg->sock_path && cfg->sock_path[0]) ? cfg->sock_path : DIJUN_UWB_DEFAULT_SOCK);

    srv->mock_mode = cfg->mock_mode;
    srv->allow_self_uid = cfg->allow_self_uid;
    srv->failsafe_timeout_ms = (cfg->failsafe_timeout_ms > 0) ? cfg->failsafe_timeout_ms : DIJUN_UWB_FAILSAFE_MS;
    srv->lfd = -1;
    srv->wake_rfd = -1;
    srv->wake_wfd = -1;
    atomic_init(&srv->stop_flag, 0);
    pthread_mutex_init(&srv->stats_mu, NULL);

    for (size_t i = 0; i < DIJUN_UWB_MAX_CLIENTS; ++i) {
        srv->clients[i].fd = -1;
    }

    if (cfg->external_transport) {
        srv->tr = *cfg->external_transport;
        srv->owns_transport = false;
    } else {
        if (srv->mock_mode) {
            uwb_init_mock_transport(&srv->tr, true);
        } else {
            uwb_init_sr200_transport(&srv->tr, srv->dev_path);
        }
        srv->owns_transport = true;
    }

    int wp[2] = { -1, -1 };
    if (pipe2(wp, O_CLOEXEC | O_NONBLOCK) == 0) {
        srv->wake_rfd = wp[0];
        srv->wake_wfd = wp[1];
    }

    srv_mkdir_parents(srv->sock_path);
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        dijun_uwb_server_destroy(srv);
        return NULL;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(srv->sock_path) >= sizeof(addr.sun_path)) {
        close(lfd);
        dijun_uwb_server_destroy(srv);
        return NULL;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", srv->sock_path);
    unlink(srv->sock_path);
    /* MOD11-W3: Strictly bind uwb.v1 with mode 0660 (zero fchmod) and system group when root. */
    mode_t prev_mask = umask(0117);
    int brc = bind(lfd, (const struct sockaddr *)&addr, sizeof(addr));
    umask(prev_mask);
    if (brc == 0 && geteuid() == 0u) {
        (void)chown(srv->sock_path, (uid_t)-1, (gid_t)DIJUN_UWB_UID_SYSTEM);
    }
    if (brc != 0 || listen(lfd, (int)DIJUN_UWB_MAX_CLIENTS) != 0) {
        close(lfd);
        dijun_uwb_server_destroy(srv);
        return NULL;
    }
    srv->lfd = lfd;
    return srv;
}

int dijun_uwb_server_run(struct dijun_uwb_server *srv)
{
    if (!srv || srv->lfd < 0) return -EINVAL;

    while (!atomic_load(&srv->stop_flag)) {
        struct pollfd pfds[3 + DIJUN_UWB_MAX_CLIENTS];
        int slot_map[3 + DIJUN_UWB_MAX_CLIENTS];
        nfds_t nfds = 0u;

        pfds[nfds] = (struct pollfd){ .fd = srv->lfd, .events = POLLIN, .revents = 0 };
        slot_map[nfds++] = -1;

        if (srv->wake_rfd >= 0) {
            pfds[nfds] = (struct pollfd){ .fd = srv->wake_rfd, .events = POLLIN, .revents = 0 };
            slot_map[nfds++] = -2;
        }

        /* BUG-UWB-3F: Poll exclusive srv->tr dev_fd for real-time async UCI_MT_NTF */
        int dev_pfd = (srv->hw_open && srv->tr.get_poll_fd) ? srv->tr.get_poll_fd(srv->tr.ctx) : -1;
        if (dev_pfd >= 0 && !srv->dev_poll_unsupported) {
            pfds[nfds] = (struct pollfd){ .fd = dev_pfd, .events = POLLIN, .revents = 0 };
            slot_map[nfds++] = -3;
        }

        for (size_t i = 0; i < DIJUN_UWB_MAX_CLIENTS; ++i) {
            if (srv->clients[i].fd >= 0) {
                pfds[nfds] = (struct pollfd){
                    .fd = srv->clients[i].fd,
                    .events = POLLIN | POLLHUP | POLLERR,
                    .revents = 0
                };
                slot_map[nfds++] = (int)i;
            }
        }

        /* BH13 zero-idle power invariant: pure blocking poll(-1) whenever idle or poll-supported */
        int timeout_ms = -1;
        if (srv->hw_open && srv->dev_poll_unsupported && srv_has_started_sessions(srv)) {
            timeout_ms = 50;
        }

        int pr = poll(pfds, nfds, timeout_ms);
        if (pr == 0) {
            if (srv->hw_open && srv->dev_poll_unsupported) {
                (void)srv_drain_async_hw_ntf(srv);
            }
            continue;
        }
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        for (nfds_t k = 0; k < nfds; ++k) {
            if (pfds[k].revents == 0) continue;
            if (slot_map[k] == -2) {
                uint8_t drain[32];
                while (read(srv->wake_rfd, drain, sizeof(drain)) > 0) {}
                continue;
            }
            if (slot_map[k] == -3) {
                if ((pfds[k].revents & POLLIN) != 0) {
                    int got_segs = srv_drain_async_hw_ntf(srv);
                    if (got_segs == 0) {
                        srv->empty_poll_streak++;
                        if (srv->empty_poll_streak >= 3u) {
                            /* Kernel driver returned DEFAULT_POLLMASK without .poll fop */
                            srv->dev_poll_unsupported = true;
                        }
                    } else {
                        srv->empty_poll_streak = 0u;
                    }
                }
                continue;
            }
            if (slot_map[k] == -1) {
                for (;;) {
                    int cfd = accept4(srv->lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (cfd < 0) break;

                    struct ucred cred;
                    socklen_t clen = sizeof(cred);
                    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
                        !srv_uid_allowed(srv, cred.uid)) {
                        close(cfd);
                        continue;
                    }
                    int free_idx = -1;
                    for (size_t i = 0; i < DIJUN_UWB_MAX_CLIENTS; ++i) {
                        if (srv->clients[i].fd < 0) {
                            free_idx = (int)i;
                            break;
                        }
                    }
                    if (free_idx < 0) {
                        close(cfd);
                        continue;
                    }
                    memset(&srv->clients[free_idx], 0, sizeof(srv->clients[free_idx]));
                    srv->clients[free_idx].fd = cfd;
                    srv->clients[free_idx].uid = cred.uid;
                    srv_sync_stats_counts(srv);
                }
                continue;
            }

            size_t cidx = (size_t)slot_map[k];
            if ((pfds[k].revents & POLLIN) != 0) {
                if (!srv_handle_client_msg(srv, cidx)) {
                    srv_close_client(srv, cidx, true);
                    continue;
                }
            }
            if ((pfds[k].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
                srv_close_client(srv, cidx, true);
            }
        }
    }

    for (size_t i = 0; i < DIJUN_UWB_MAX_CLIENTS; ++i) {
        if (srv->clients[i].fd >= 0) {
            srv_close_client(srv, i, true);
        }
    }
    srv_hw_power_down(srv);
    return 0;
}

void dijun_uwb_server_request_stop(struct dijun_uwb_server *srv)
{
    if (!srv) return;
    atomic_store(&srv->stop_flag, 1);
    if (srv->wake_wfd >= 0) {
        uint8_t b = 1u;
        ssize_t wr = write(srv->wake_wfd, &b, 1u);
        (void)wr;
    }
}

void dijun_uwb_server_get_stats(const struct dijun_uwb_server *srv,
                                struct dijun_uwb_bridge_stats *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!srv) return;
    struct dijun_uwb_server *mut = (struct dijun_uwb_server *)(uintptr_t)srv;
    pthread_mutex_lock(&mut->stats_mu);
    *out = mut->stats;
    pthread_mutex_unlock(&mut->stats_mu);
}

void dijun_uwb_server_destroy(struct dijun_uwb_server *srv)
{
    if (!srv) return;
    for (size_t i = 0; i < DIJUN_UWB_MAX_CLIENTS; ++i) {
        if (srv->clients[i].fd >= 0) {
            srv_close_client(srv, i, true);
        }
    }
    srv_hw_power_down(srv);
    if (srv->lfd >= 0) {
        close(srv->lfd);
        srv->lfd = -1;
        if (srv->sock_path[0]) {
            unlink(srv->sock_path);
        }
    }
    if (srv->wake_rfd >= 0) {
        close(srv->wake_rfd);
        srv->wake_rfd = -1;
    }
    if (srv->wake_wfd >= 0) {
        close(srv->wake_wfd);
        srv->wake_wfd = -1;
    }
    if (srv->owns_transport) {
        if (srv->mock_mode) uwb_free_mock_transport(&srv->tr);
        else uwb_free_sr200_transport(&srv->tr);
    }
    pthread_mutex_destroy(&srv->stats_mu);
    free(srv);
}
