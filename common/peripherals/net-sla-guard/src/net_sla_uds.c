/* SPDX-License-Identifier: Apache-2.0 */
/*
 * net_sla_uds.c - Multi-slot non-blocking AF_UNIX control plane with:
 *   - pipe2(O_NONBLOCK|O_CLOEXEC) stop_pipe wired into poll()
 *   - Slowloris immunity (non-blocking slots + per-slot idle timeout)
 *   - Zero frames emitted after stop_requested
 *   - Mandatory SO_PEERCRED caller authorization (never trusting payload UID)
 *   - openat(O_DIRECTORY|O_NOFOLLOW) anchored bind & client S_ISSOCK checks
 *   - Pre-bind fchmod(sock_fd, 0600) + verified fchmodat2 without umask()
 *   - Non-blocking connect() EAGAIN monotonic backoff + EINPROGRESS getpeername()
 */
#define _GNU_SOURCE

#include "net_sla_guard.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif

#define UDS_HDR_LEN              24U
#define UDS_FRAME_MAX            (UDS_HDR_LEN + DIJUN_NET_SLA_UDS_MAX_PAYLOAD)
#define UDS_ACCEPT_BURST         16U
#define UDS_ADMIN_RESERVED_SLOTS 4U
#define UDS_MAX_NL_LISTENERS     3U
#define UDS_CLIENT_MAX_TIMEOUT_MS 60000U

typedef struct uds_nl_listener {
    int fd;
    int kind;
} uds_nl_listener_t;

typedef struct uds_client_slot {
    int fd;
    uint64_t gen;
    uid_t peer_uid;
    gid_t peer_gid;
    pid_t peer_pid;
    uint64_t connected_ms;
    uint64_t last_io_ms;
    size_t rx_len;
    uint8_t rx_buf[UDS_FRAME_MAX];
    size_t tx_len;
    size_t tx_off;
    uint8_t tx_buf[UDS_FRAME_MAX];
} uds_client_slot_t;

struct dijun_sla_uds_server {
    dijun_sla_uds_cfg_t cfg;
    dijun_sla_fsm_t *fsm;
    int listen_fd;
    int parent_dirfd;
    int lock_fd;
    bool bound;
    dev_t bound_dev;
    ino_t bound_ino;
    int stop_pipe[2];
    char leaf[DIJUN_NET_SLA_MAX_PATH];
    uint64_t next_gen;
    _Atomic int stop_requested;
    uds_nl_listener_t nl_listeners[UDS_MAX_NL_LISTENERS];
    uds_client_slot_t clients[DIJUN_NET_SLA_MAX_CLIENTS];
};

uint32_t dijun_sla_clamp_timeout_ms(uint32_t timeout_ms)
{
    if (timeout_ms == 0U) {
        return 1000U;
    }
    if (timeout_ms > UDS_CLIENT_MAX_TIMEOUT_MS) {
        return UDS_CLIENT_MAX_TIMEOUT_MS;
    }
    return timeout_ms;
}

static int clamp_poll_ms(uint64_t rem_ms)
{
    if (rem_ms > (uint64_t)INT_MAX) {
        return INT_MAX;
    }
    return (int)rem_ms;
}

static inline uint64_t now_mono_ms(void)
{
    return dijun_sla_now_monotonic_ns() / 1000000ULL;
}

static inline void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline uint16_t get_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int dijun_sla_uds_encode_frame(uint16_t cmd, int32_t status, uint32_t seq,
                               const uint8_t *payload, uint32_t payload_len,
                               uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    if (!out_buf || !out_len || (payload_len > 0 && !payload)) {
        return -EINVAL;
    }
    if (payload_len > DIJUN_NET_SLA_UDS_MAX_PAYLOAD) {
        return -EMSGSIZE;
    }
    size_t need = UDS_HDR_LEN + (size_t)payload_len;
    if (out_cap < need) {
        return -ENOSPC;
    }
    put_le32(out_buf + 0, DIJUN_NET_SLA_UDS_MAGIC);
    put_le16(out_buf + 4, (uint16_t)DIJUN_NET_SLA_UDS_VERSION);
    put_le16(out_buf + 6, cmd);
    put_le32(out_buf + 8, (uint32_t)status);
    put_le32(out_buf + 12, seq);
    put_le32(out_buf + 16, payload_len);
    put_le32(out_buf + 20, 0U);
    if (payload_len > 0) {
        memcpy(out_buf + UDS_HDR_LEN, payload, payload_len);
    }
    *out_len = need;
    return 0;
}

int dijun_sla_uds_decode_hdr(const uint8_t *buf, size_t len,
                             dijun_sla_uds_hdr_t *hdr_out)
{
    if (!buf || !hdr_out || len < UDS_HDR_LEN) {
        return -EINVAL;
    }
    dijun_sla_uds_hdr_t h;
    h.magic = get_le32(buf + 0);
    h.version = get_le16(buf + 4);
    h.cmd = get_le16(buf + 6);
    h.status = (int32_t)get_le32(buf + 8);
    h.seq = get_le32(buf + 12);
    h.payload_len = get_le32(buf + 16);
    h.reserved = get_le32(buf + 20);
    if (h.magic != DIJUN_NET_SLA_UDS_MAGIC ||
        h.version != DIJUN_NET_SLA_UDS_VERSION ||
        h.reserved != 0U ||
        h.payload_len > DIJUN_NET_SLA_UDS_MAX_PAYLOAD) {
        return -EPROTO;
    }
    *hdr_out = h;
    return 0;
}

static bool is_stop_set(dijun_sla_uds_server_t *srv)
{
    if (atomic_load_explicit(&srv->stop_requested, memory_order_acquire) != 0) {
        return true;
    }
    if (srv->stop_pipe[0] >= 0) {
        uint8_t byte = 0;
        ssize_t n = read(srv->stop_pipe[0], &byte, 1);
        if (n > 0) {
            atomic_store_explicit(&srv->stop_requested, 1, memory_order_release);
            return true;
        }
    }
    return false;
}

static void reset_slot(uds_client_slot_t *s)
{
    dijun_sla_close_fd(&s->fd);
    s->peer_uid = (uid_t)-1;
    s->peer_gid = (gid_t)-1;
    s->peer_pid = -1;
    s->connected_ms = 0;
    s->last_io_ms = 0;
    s->rx_len = 0;
    s->tx_len = 0;
    s->tx_off = 0;
}

static void close_all_clients(dijun_sla_uds_server_t *srv)
{
    for (size_t i = 0; i < DIJUN_NET_SLA_MAX_CLIENTS; i++) {
        reset_slot(&srv->clients[i]);
    }
}

static int probe_socket_active(const char *path, int parent_dirfd)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strnlen(path, sizeof(addr.sun_path));
    if (plen == 0 || plen >= sizeof(addr.sun_path)) {
        dijun_sla_close_fd(&fd);
        return -ENAMETOOLONG;
    }
    memcpy(addr.sun_path, path, plen);

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    int err = (rc == 0) ? 0 : errno;
    dijun_sla_close_fd(&fd);
    if (dijun_sla_verify_parent_unchanged(path, false, parent_dirfd) < 0) {
        return -ELOOP;
    }
    if (rc == 0 || err == EINPROGRESS || err == EAGAIN) {
        return 1;
    }
    if (err == ECONNREFUSED || err == ENOENT) {
        return 0;
    }
    return -err;
}

dijun_sla_uds_server_t *dijun_sla_uds_create(const dijun_sla_uds_cfg_t *cfg,
                                             dijun_sla_fsm_t *fsm)
{
    if (!cfg || !fsm) {
        return NULL;
    }
    if (cfg->sock_mode != 0600 && cfg->sock_mode != 0660 && cfg->sock_mode != 0666) {
        return NULL;
    }
    size_t plen = strnlen(cfg->sock_path, sizeof(((struct sockaddr_un *)0)->sun_path));
    if (plen == 0 || plen >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return NULL;
    }
    if (dijun_sla_validate_path(cfg->sock_path, false) < 0) {
        return NULL;
    }

    dijun_sla_uds_server_t *srv = calloc(1, sizeof(*srv));
    if (!srv) {
        return NULL;
    }
    srv->cfg = *cfg;
    if (srv->cfg.client_idle_timeout_ms == 0) {
        srv->cfg.client_idle_timeout_ms = 1000U;
    }
    if (srv->cfg.max_request_lifetime_ms == 0) {
        srv->cfg.max_request_lifetime_ms = 2000U;
    }
    if (srv->cfg.max_clients_per_unpriv_uid == 0 ||
        srv->cfg.max_clients_per_unpriv_uid > DIJUN_NET_SLA_MAX_CLIENTS - UDS_ADMIN_RESERVED_SLOTS) {
        srv->cfg.max_clients_per_unpriv_uid = 4U;
    }
    if (srv->cfg.max_poll_wait_ms == 0 || srv->cfg.max_poll_wait_ms > 100U) {
        srv->cfg.max_poll_wait_ms = 50U;
    }
    srv->fsm = fsm;
    srv->listen_fd = -1;
    srv->parent_dirfd = -1;
    srv->lock_fd = -1;
    srv->bound = false;
    srv->stop_pipe[0] = -1;
    srv->stop_pipe[1] = -1;
    srv->next_gen = 1ULL;
    atomic_init(&srv->stop_requested, 0);
    for (size_t i = 0; i < UDS_MAX_NL_LISTENERS; i++) {
        srv->nl_listeners[i].fd = -1;
        srv->nl_listeners[i].kind = 0;
    }
    for (size_t i = 0; i < DIJUN_NET_SLA_MAX_CLIENTS; i++) {
        srv->clients[i].fd = -1;
    }

    if (pipe2(srv->stop_pipe, O_NONBLOCK | O_CLOEXEC) < 0) {
        free(srv);
        return NULL;
    }

    srv->parent_dirfd = dijun_sla_open_parent_dirfd(srv->cfg.sock_path, false,
                                                    srv->leaf, sizeof(srv->leaf));
    if (srv->parent_dirfd < 0) {
        dijun_sla_uds_destroy(srv);
        return NULL;
    }

    /* P0-2: Serialize socket ownership via persistent flock inside anchored parent_dirfd */
    char lock_leaf[DIJUN_NET_SLA_MAX_PATH];
    int ln = snprintf(lock_leaf, sizeof(lock_leaf), "%s.lock", srv->leaf);
    if (ln < 0 || (size_t)ln >= sizeof(lock_leaf) || (size_t)ln >= NAME_MAX) {
        dijun_sla_uds_destroy(srv);
        return NULL;
    }
    int lfd = openat(srv->parent_dirfd, lock_leaf,
                     O_CREAT | O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (lfd < 0) {
        dijun_sla_uds_destroy(srv);
        return NULL;
    }
    struct stat lst;
    if (fstat(lfd, &lst) < 0 || !S_ISREG(lst.st_mode)) {
        dijun_sla_close_fd(&lfd);
        dijun_sla_uds_destroy(srv);
        return NULL;
    }
    if (flock(lfd, LOCK_EX | LOCK_NB) < 0) {
        dijun_sla_close_fd(&lfd);
        dijun_sla_uds_destroy(srv);
        return NULL;
    }
    srv->lock_fd = lfd;

    struct stat st;
    if (fstatat(srv->parent_dirfd, srv->leaf, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            dijun_sla_uds_destroy(srv);
            return NULL;
        }
        if (st.st_uid != geteuid() && geteuid() != 0) {
            dijun_sla_uds_destroy(srv);
            return NULL;
        }
        int active = probe_socket_active(srv->cfg.sock_path, srv->parent_dirfd);
        if (active != 0) {
            dijun_sla_uds_destroy(srv);
            return NULL;
        }
        if (unlinkat(srv->parent_dirfd, srv->leaf, 0) < 0) {
            dijun_sla_uds_destroy(srv);
            return NULL;
        }
    } else if (errno != ENOENT) {
        dijun_sla_uds_destroy(srv);
        return NULL;
    }

    srv->listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (srv->listen_fd < 0) {
        dijun_sla_uds_destroy(srv);
        return NULL;
    }

    /* Pre-restrict socket inode to 0600 before bind(); never call global umask(). */
    if (fchmod(srv->listen_fd, 0600) < 0) {
        dijun_sla_uds_destroy(srv);
        return NULL;
    }

    if (dijun_sla_verify_parent_unchanged(srv->cfg.sock_path, false, srv->parent_dirfd) < 0) {
        dijun_sla_uds_destroy(srv);
        return NULL;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, srv->cfg.sock_path, plen);

    if (bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        /* P0-2: bound stays false so destroy() never unlinks an existing live socket */
        dijun_sla_uds_destroy(srv);
        return NULL;
    }

    if (dijun_sla_verify_parent_unchanged(srv->cfg.sock_path, false, srv->parent_dirfd) < 0) {
        /* Parent directory swapped during bind(); do NOT unlink unrelated old parent entry */
        dijun_sla_uds_destroy(srv);
        return NULL;
    }

    struct stat bst;
    if (fstatat(srv->parent_dirfd, srv->leaf, &bst, AT_SYMLINK_NOFOLLOW) < 0 ||
        !S_ISSOCK(bst.st_mode) ||
        (bst.st_uid != geteuid() && geteuid() != 0)) {
        dijun_sla_uds_destroy(srv);
        return NULL;
    }
    srv->bound = true;
    srv->bound_dev = bst.st_dev;
    srv->bound_ino = bst.st_ino;

    if (dijun_sla_chmod_socket_safe(srv->parent_dirfd, srv->leaf,
                                    srv->cfg.sock_path, srv->cfg.sock_mode) < 0) {
        dijun_sla_uds_destroy(srv);
        return NULL;
    }

    if (listen(srv->listen_fd, (int)DIJUN_NET_SLA_MAX_CLIENTS) < 0) {
        dijun_sla_uds_destroy(srv);
        return NULL;
    }

    return srv;
}

int dijun_sla_uds_attach_nl_fd(dijun_sla_uds_server_t *srv, int fd, int kind)
{
    if (!srv || fd < 0 ||
        (kind != DIJUN_SLA_NL_LISTEN_MIICMP &&
         kind != DIJUN_SLA_NL_LISTEN_MINET &&
         kind != DIJUN_SLA_NL_LISTEN_MIWILL)) {
        return -EINVAL;
    }
    for (size_t i = 0; i < UDS_MAX_NL_LISTENERS; i++) {
        if (srv->nl_listeners[i].fd < 0) {
            srv->nl_listeners[i].fd = fd;
            srv->nl_listeners[i].kind = kind;
            return 0;
        }
    }
    return -ENOSPC;
}

int dijun_sla_uds_get_stop_fd(const dijun_sla_uds_server_t *srv)
{
    if (!srv) {
        return -EINVAL;
    }
    return srv->stop_pipe[1];
}

int dijun_sla_uds_request_stop(dijun_sla_uds_server_t *srv)
{
    if (!srv) {
        return -EINVAL;
    }
    atomic_store_explicit(&srv->stop_requested, 1, memory_order_release);
    if (srv->stop_pipe[1] >= 0) {
        uint8_t b = 1U;
        for (;;) {
            ssize_t n = write(srv->stop_pipe[1], &b, 1);
            if (n == 1) {
                break;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            break; /* EAGAIN means pipe already has pending wakeup byte */
        }
    }
    return 0;
}

static bool is_privileged_peer(const dijun_sla_uds_server_t *srv, uid_t peer_uid)
{
    return (peer_uid == 0 || peer_uid == srv->cfg.admin_uid);
}

static void dispatch_frame(dijun_sla_uds_server_t *srv, uds_client_slot_t *slot,
                           const dijun_sla_uds_hdr_t *hdr, const uint8_t *payload)
{
    if (is_stop_set(srv)) {
        return;
    }
    int32_t status = 0;
    const uint8_t *resp_ptr = NULL;
    uint32_t resp_len = 0;
    dijun_sla_status_snapshot_t snap;
    uint64_t now_ns = dijun_sla_now_monotonic_ns();
    bool req_stop_after = false;

    switch (hdr->cmd) {
    case DIJUN_SLA_CMD_PING:
        if (hdr->payload_len != 0) {
            status = -EINVAL;
        } else {
            static const uint8_t pong[4] = { 'P', 'O', 'N', 'G' };
            resp_ptr = pong;
            resp_len = 4U;
        }
        break;
    case DIJUN_SLA_CMD_STATUS:
        if (hdr->payload_len != 0) {
            status = -EINVAL;
        } else {
            status = dijun_sla_fsm_get_status(srv->fsm, now_ns, &snap);
            if (status == 0) {
                resp_ptr = (const uint8_t *)&snap;
                resp_len = (uint32_t)sizeof(snap);
            }
        }
        break;
    case DIJUN_SLA_CMD_SET_SCREEN:
        if (!is_privileged_peer(srv, slot->peer_uid)) {
            status = -EACCES;
        } else if (hdr->payload_len != 1U || payload[0] > 1U) {
            status = -EINVAL;
        } else {
            status = dijun_sla_fsm_set_screen(srv->fsm, payload[0] != 0U, now_ns);
        }
        break;
    case DIJUN_SLA_CMD_GAME_ADD:
        if (!is_privileged_peer(srv, slot->peer_uid)) {
            status = -EACCES;
        } else if (hdr->payload_len != 4U) {
            status = -EINVAL;
        } else {
            uint32_t target_uid = get_le32(payload);
            status = dijun_sla_fsm_game_add(srv->fsm, target_uid, now_ns);
        }
        break;
    case DIJUN_SLA_CMD_GAME_DEL:
        if (!is_privileged_peer(srv, slot->peer_uid)) {
            status = -EACCES;
        } else if (hdr->payload_len != 4U) {
            status = -EINVAL;
        } else {
            uint32_t target_uid = get_le32(payload);
            status = dijun_sla_fsm_game_del(srv->fsm, target_uid, now_ns);
        }
        break;
    case DIJUN_SLA_CMD_GAME_CLEAR:
        if (!is_privileged_peer(srv, slot->peer_uid)) {
            status = -EACCES;
        } else if (hdr->payload_len != 0) {
            status = -EINVAL;
        } else {
            status = dijun_sla_fsm_game_clear(srv->fsm, now_ns);
        }
        break;
    case DIJUN_SLA_CMD_SET_DUAL_LINK:
        if (!is_privileged_peer(srv, slot->peer_uid)) {
            status = -EACCES;
        } else if (hdr->payload_len != 1U || payload[0] > 1U) {
            status = -EINVAL;
        } else {
            status = dijun_sla_fsm_set_dual_link(srv->fsm, payload[0] != 0U, now_ns);
        }
        break;
    case DIJUN_SLA_CMD_RESET:
        if (!is_privileged_peer(srv, slot->peer_uid)) {
            status = -EACCES;
        } else if (hdr->payload_len != 0) {
            status = -EINVAL;
        } else {
            status = dijun_sla_fsm_reset(srv->fsm, now_ns);
        }
        break;
    case DIJUN_SLA_CMD_SHUTDOWN:
        if (!is_privileged_peer(srv, slot->peer_uid)) {
            status = -EACCES;
        } else if (hdr->payload_len != 0) {
            status = -EINVAL;
        } else {
            status = 0;
            req_stop_after = true;
        }
        break;
    default:
        status = -ENOSYS;
        break;
    }

    if (is_stop_set(srv)) {
        return;
    }

    size_t out_len = 0;
    if (dijun_sla_uds_encode_frame(hdr->cmd, status, hdr->seq,
                                   resp_ptr, resp_len,
                                   slot->tx_buf, sizeof(slot->tx_buf), &out_len) == 0) {
        slot->tx_len = out_len;
        slot->tx_off = 0;
        slot->last_io_ms = now_mono_ms();
    } else {
        reset_slot(slot);
        return;
    }

    if (req_stop_after) {
        /* Flush the SHUTDOWN ACK synchronously before flagging stop so CLI observes 0 */
        while (slot->tx_off < slot->tx_len) {
            ssize_t w = send(slot->fd, slot->tx_buf + slot->tx_off,
                             slot->tx_len - slot->tx_off, MSG_NOSIGNAL);
            if (w > 0) {
                slot->tx_off += (size_t)w;
            } else if (w < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        (void)dijun_sla_uds_request_stop(srv);
    }
}

static void drain_nl_listener(dijun_sla_uds_server_t *srv, uds_nl_listener_t *nl)
{
    uint8_t buf[UDS_FRAME_MAX];
    for (int i = 0; i < 16; i++) {
        if (is_stop_set(srv)) {
            return;
        }
        ssize_t n = recv(nl->fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0) {
            break;
        }
        uint64_t now_ns = dijun_sla_now_monotonic_ns();
        if (nl->kind == DIJUN_SLA_NL_LISTEN_MIICMP) {
            dijun_sla_miicmp_event_t evt;
            if (dijun_sla_decode_miicmp_event(buf, (size_t)n, &evt) == 0) {
                (void)dijun_sla_fsm_record_miicmp_event(srv->fsm, &evt, now_ns);
            }
        } else if (nl->kind == DIJUN_SLA_NL_LISTEN_MINET) {
            dijun_sla_minet_event_t evt;
            if (dijun_sla_decode_minet_notify(buf, (size_t)n, &evt) == 0) {
                (void)dijun_sla_fsm_record_minet_event(srv->fsm, &evt, now_ns);
            }
        } else if (nl->kind == DIJUN_SLA_NL_LISTEN_MIWILL) {
            dijun_sla_miwill_event_t evt;
            if (dijun_sla_decode_miwill_event(buf, (size_t)n, &evt) == 0) {
                (void)dijun_sla_fsm_record_miwill_event(srv->fsm, &evt, now_ns);
            }
        }
    }
}

static bool slot_expired(const dijun_sla_uds_server_t *srv, const uds_client_slot_t *s, uint64_t now_ms)
{
    if (dijun_sla_sat_sub_u64(now_ms, s->last_io_ms) >= (uint64_t)srv->cfg.client_idle_timeout_ms) {
        return true;
    }
    if (dijun_sla_sat_sub_u64(now_ms, s->connected_ms) >= (uint64_t)srv->cfg.max_request_lifetime_ms) {
        return true;
    }
    return false;
}

static void accept_burst(dijun_sla_uds_server_t *srv)
{
    uint64_t now_ms = now_mono_ms();
    for (unsigned int i = 0; i < UDS_ACCEPT_BURST; i++) {
        if (is_stop_set(srv)) {
            return;
        }
        int cfd = accept4(srv->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        struct ucred cred;
        memset(&cred, 0, sizeof(cred));
        socklen_t clen = (socklen_t)sizeof(cred);
        if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) < 0 ||
            clen != (socklen_t)sizeof(cred)) {
            dijun_sla_close_fd(&cfd);
            continue;
        }

        /* Reap expired slots before counting capacity */
        size_t free_idx = DIJUN_NET_SLA_MAX_CLIENTS;
        size_t unpriv_total = 0;
        size_t same_uid_cnt = 0;
        for (size_t k = 0; k < DIJUN_NET_SLA_MAX_CLIENTS; k++) {
            if (srv->clients[k].fd >= 0 && slot_expired(srv, &srv->clients[k], now_ms)) {
                reset_slot(&srv->clients[k]);
            }
            if (srv->clients[k].fd < 0) {
                if (free_idx == DIJUN_NET_SLA_MAX_CLIENTS) {
                    free_idx = k;
                }
            } else {
                if (!is_privileged_peer(srv, srv->clients[k].peer_uid)) {
                    unpriv_total++;
                }
                if (srv->clients[k].peer_uid == cred.uid) {
                    same_uid_cnt++;
                }
            }
        }

        bool priv = is_privileged_peer(srv, cred.uid);
        if (!priv) {
            /* Reserve UDS_ADMIN_RESERVED_SLOTS for root/admin and cap per-unpriv-UID */
            if (unpriv_total >= (DIJUN_NET_SLA_MAX_CLIENTS - UDS_ADMIN_RESERVED_SLOTS) ||
                same_uid_cnt >= (size_t)srv->cfg.max_clients_per_unpriv_uid ||
                free_idx == DIJUN_NET_SLA_MAX_CLIENTS) {
                dijun_sla_close_fd(&cfd);
                continue;
            }
        } else if (free_idx == DIJUN_NET_SLA_MAX_CLIENTS) {
            /* P0-3: Evict oldest incomplete-RX slot (preferring non-privileged first) */
            size_t victim_unpriv = DIJUN_NET_SLA_MAX_CLIENTS;
            uint64_t oldest_unpriv = UINT64_MAX;
            size_t victim_any = DIJUN_NET_SLA_MAX_CLIENTS;
            uint64_t oldest_any = UINT64_MAX;
            for (size_t k = 0; k < DIJUN_NET_SLA_MAX_CLIENTS; k++) {
                const uds_client_slot_t *s = &srv->clients[k];
                if (s->fd >= 0 && s->tx_len == 0) {
                    if (!is_privileged_peer(srv, s->peer_uid) && s->connected_ms < oldest_unpriv) {
                        oldest_unpriv = s->connected_ms;
                        victim_unpriv = k;
                    }
                    if (s->connected_ms < oldest_any) {
                        oldest_any = s->connected_ms;
                        victim_any = k;
                    }
                }
            }
            size_t victim = (victim_unpriv < DIJUN_NET_SLA_MAX_CLIENTS) ? victim_unpriv : victim_any;
            if (victim == DIJUN_NET_SLA_MAX_CLIENTS) {
                dijun_sla_close_fd(&cfd);
                continue;
            }
            reset_slot(&srv->clients[victim]);
            free_idx = victim;
        }

        uds_client_slot_t *s = &srv->clients[free_idx];
        s->fd = cfd;
        s->gen = srv->next_gen++;
        s->peer_uid = cred.uid;
        s->peer_gid = cred.gid;
        s->peer_pid = cred.pid;
        s->connected_ms = now_ms;
        s->last_io_ms = now_ms;
        s->rx_len = 0;
        s->tx_len = 0;
        s->tx_off = 0;
    }
}

int dijun_sla_uds_run(dijun_sla_uds_server_t *srv)
{
    if (!srv || srv->listen_fd < 0 || srv->stop_pipe[0] < 0) {
        return -EINVAL;
    }

    while (!is_stop_set(srv)) {
        struct pollfd pfds[2 + UDS_MAX_NL_LISTENERS + DIJUN_NET_SLA_MAX_CLIENTS];
        int slot_map[2 + UDS_MAX_NL_LISTENERS + DIJUN_NET_SLA_MAX_CLIENTS];
        uint64_t snap_gen[2 + UDS_MAX_NL_LISTENERS + DIJUN_NET_SLA_MAX_CLIENTS];
        nfds_t nfds = 0;

        pfds[nfds].fd = srv->stop_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        slot_map[nfds] = -1;
        snap_gen[nfds] = 0;
        nfds++;

        pfds[nfds].fd = srv->listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        slot_map[nfds] = -2;
        snap_gen[nfds] = 0;
        nfds++;

        for (size_t i = 0; i < UDS_MAX_NL_LISTENERS; i++) {
            if (srv->nl_listeners[i].fd >= 0) {
                pfds[nfds].fd = srv->nl_listeners[i].fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                slot_map[nfds] = -100 - (int)i;
                snap_gen[nfds] = 0;
                nfds++;
            }
        }

        uint64_t now_ms = now_mono_ms();
        for (size_t i = 0; i < DIJUN_NET_SLA_MAX_CLIENTS; i++) {
            uds_client_slot_t *s = &srv->clients[i];
            if (s->fd < 0) {
                continue;
            }
            if (slot_expired(srv, s, now_ms)) {
                reset_slot(s);
                continue;
            }
            pfds[nfds].fd = s->fd;
            pfds[nfds].events = (s->tx_off < s->tx_len) ? POLLOUT : POLLIN;
            pfds[nfds].revents = 0;
            slot_map[nfds] = (int)i;
            snap_gen[nfds] = s->gen;
            nfds++;
        }

        int pr = poll(pfds, nfds, (int)srv->cfg.max_poll_wait_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            close_all_clients(srv);
            return -errno;
        }
        if (is_stop_set(srv)) {
            break;
        }
        if (pr == 0) {
            continue;
        }

        for (nfds_t i = 0; i < nfds; i++) {
            if (is_stop_set(srv)) {
                break;
            }
            short rev = pfds[i].revents;
            if (rev == 0) {
                continue;
            }
            int tag = slot_map[i];
            if (tag == -1) {
                (void)is_stop_set(srv);
                break;
            }
            if (tag == -2) {
                if (rev & POLLIN) {
                    accept_burst(srv);
                }
                continue;
            }
            if (tag <= -100) {
                size_t nl_idx = (size_t)(-100 - tag);
                if (nl_idx < UDS_MAX_NL_LISTENERS && (rev & POLLIN)) {
                    drain_nl_listener(srv, &srv->nl_listeners[nl_idx]);
                }
                continue;
            }

            uds_client_slot_t *s = &srv->clients[tag];
            /* ABA-proof check in case accept_burst evicted & reused this slot */
            if (s->fd < 0 || s->fd != pfds[i].fd || s->gen != snap_gen[i]) {
                continue;
            }
            if (rev & (POLLERR | POLLNVAL)) {
                reset_slot(s);
                continue;
            }

            if (s->tx_off < s->tx_len && (rev & POLLOUT)) {
                ssize_t w = send(s->fd, s->tx_buf + s->tx_off,
                                 s->tx_len - s->tx_off, MSG_NOSIGNAL);
                if (w > 0) {
                    s->tx_off += (size_t)w;
                    s->last_io_ms = now_mono_ms();
                    if (s->tx_off == s->tx_len) {
                        reset_slot(s);
                    }
                } else if (w < 0 && (errno == EAGAIN || errno == EINTR)) {
                    continue;
                } else {
                    reset_slot(s);
                }
                continue;
            }

            if (rev & (POLLIN | POLLHUP)) {
                if (s->rx_len >= sizeof(s->rx_buf)) {
                    reset_slot(s);
                    continue;
                }
                ssize_t r = recv(s->fd, s->rx_buf + s->rx_len,
                                 sizeof(s->rx_buf) - s->rx_len, 0);
                if (r > 0) {
                    s->rx_len += (size_t)r;
                    s->last_io_ms = now_mono_ms();
                } else if (r == 0) {
                    reset_slot(s);
                    continue;
                } else if (errno == EINTR || errno == EAGAIN) {
                    continue;
                } else {
                    reset_slot(s);
                    continue;
                }

                /* Early incremental header validation rejects bogus Slowloris scanners */
                if ((s->rx_len >= 4U && get_le32(s->rx_buf) != DIJUN_NET_SLA_UDS_MAGIC) ||
                    (s->rx_len >= 6U && get_le16(s->rx_buf + 4U) != DIJUN_NET_SLA_UDS_VERSION) ||
                    (s->rx_len >= 20U && get_le32(s->rx_buf + 16U) > DIJUN_NET_SLA_UDS_MAX_PAYLOAD)) {
                    reset_slot(s);
                    continue;
                }

                if (s->rx_len >= UDS_HDR_LEN) {
                    dijun_sla_uds_hdr_t hdr;
                    if (dijun_sla_uds_decode_hdr(s->rx_buf, s->rx_len, &hdr) < 0) {
                        reset_slot(s);
                        continue;
                    }
                    size_t need = UDS_HDR_LEN + (size_t)hdr.payload_len;
                    if (s->rx_len > need) {
                        reset_slot(s);
                        continue;
                    }
                    if (s->rx_len == need) {
                        if (is_stop_set(srv)) {
                            break;
                        }
                        dispatch_frame(srv, s, &hdr, s->rx_buf + UDS_HDR_LEN);
                    }
                }
            }
        }
    }

    close_all_clients(srv);
    return 0;
}

void dijun_sla_uds_destroy(dijun_sla_uds_server_t *srv)
{
    if (!srv) {
        return;
    }
    close_all_clients(srv);
    for (size_t i = 0; i < UDS_MAX_NL_LISTENERS; i++) {
        dijun_sla_close_fd(&srv->nl_listeners[i].fd);
    }
    /* P0-2: Only unlink when we actually bound AND (st_dev, st_ino) still matches ours */
    if (srv->bound && srv->parent_dirfd >= 0 && srv->leaf[0] != '\0') {
        struct stat st;
        if (fstatat(srv->parent_dirfd, srv->leaf, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISSOCK(st.st_mode) &&
            st.st_dev == srv->bound_dev &&
            st.st_ino == srv->bound_ino) {
            (void)unlinkat(srv->parent_dirfd, srv->leaf, 0);
        }
        srv->bound = false;
    }
    dijun_sla_close_fd(&srv->listen_fd);
    dijun_sla_close_fd(&srv->parent_dirfd);
    dijun_sla_close_fd(&srv->stop_pipe[0]);
    dijun_sla_close_fd(&srv->stop_pipe[1]);
    /* Keep lockfile inode intact; closing lock_fd atomically releases flock */
    dijun_sla_close_fd(&srv->lock_fd);
    free(srv);
}

static int connect_uds_nonblock(const char *sock_path, uint64_t deadline_ms)
{
    int rc_val = dijun_sla_validate_path(sock_path, false);
    if (rc_val < 0) {
        return rc_val;
    }
    size_t plen = strnlen(sock_path, sizeof(((struct sockaddr_un *)0)->sun_path));
    if (plen == 0 || plen >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -ENAMETOOLONG;
    }

    char leaf[DIJUN_NET_SLA_MAX_PATH];
    int dirfd = dijun_sla_open_parent_dirfd(sock_path, false, leaf, sizeof(leaf));
    if (dirfd < 0) {
        return dirfd;
    }
    struct stat st;
    if (fstatat(dirfd, leaf, &st, AT_SYMLINK_NOFOLLOW) < 0) {
        int err = -errno;
        dijun_sla_close_fd(&dirfd);
        return err;
    }
    if (!S_ISSOCK(st.st_mode)) {
        dijun_sla_close_fd(&dirfd);
        return S_ISLNK(st.st_mode) ? -ELOOP : -EINVAL;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        int err = -errno;
        dijun_sla_close_fd(&dirfd);
        return err;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, plen);

    uint32_t backoff_ms = 1U;
    for (;;) {
        int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
        if (rc == 0) {
            break;
        }
        int err = errno;
        if (err == EINTR) {
            continue;
        }
        if (err == EAGAIN) {
            uint64_t now = now_mono_ms();
            if (now >= deadline_ms) {
                dijun_sla_close_fd(&fd);
                dijun_sla_close_fd(&dirfd);
                return -ETIMEDOUT;
            }
            uint64_t rem = deadline_ms - now;
            uint64_t sleep_ms = (backoff_ms < rem) ? backoff_ms : rem;
            struct timespec req;
            req.tv_sec = (time_t)(sleep_ms / 1000ULL);
            req.tv_nsec = (long)((sleep_ms % 1000ULL) * 1000000ULL);
            (void)nanosleep(&req, NULL);
            if (backoff_ms < 16U) {
                backoff_ms *= 2U;
            }
            continue;
        }
        if (err == EINPROGRESS) {
            uint64_t now = now_mono_ms();
            if (now >= deadline_ms) {
                dijun_sla_close_fd(&fd);
                dijun_sla_close_fd(&dirfd);
                return -ETIMEDOUT;
            }
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, clamp_poll_ms(deadline_ms - now));
            if (pr <= 0) {
                int perr = (pr == 0) ? -ETIMEDOUT : -errno;
                dijun_sla_close_fd(&fd);
                dijun_sla_close_fd(&dirfd);
                return perr;
            }
            int so_err = 0;
            socklen_t slen = (socklen_t)sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) < 0) {
                int gerr = -errno;
                dijun_sla_close_fd(&fd);
                dijun_sla_close_fd(&dirfd);
                return gerr;
            }
            if (so_err != 0) {
                dijun_sla_close_fd(&fd);
                dijun_sla_close_fd(&dirfd);
                return -so_err;
            }
            break;
        }
        dijun_sla_close_fd(&fd);
        dijun_sla_close_fd(&dirfd);
        return -err;
    }

    /* P1-6: Re-verify parent chain and target socket inode unchanged post-connect */
    struct stat st_post;
    int vrc = dijun_sla_verify_parent_unchanged(sock_path, false, dirfd);
    if (vrc < 0 ||
        fstatat(dirfd, leaf, &st_post, AT_SYMLINK_NOFOLLOW) < 0 ||
        !S_ISSOCK(st_post.st_mode) ||
        st_post.st_dev != st.st_dev ||
        st_post.st_ino != st.st_ino) {
        dijun_sla_close_fd(&fd);
        dijun_sla_close_fd(&dirfd);
        return -ELOOP;
    }
    dijun_sla_close_fd(&dirfd);

    /* Confirm peer connected after 0 / EINPROGRESS */
    struct sockaddr_un peer;
    socklen_t peer_len = (socklen_t)sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    if (getpeername(fd, (struct sockaddr *)&peer, &peer_len) < 0) {
        int err = -errno;
        dijun_sla_close_fd(&fd);
        return err;
    }
    return fd;
}

int dijun_sla_uds_client_call(const char *sock_path, uint16_t cmd,
                              const uint8_t *req_payload, uint32_t req_len,
                              uint32_t timeout_ms, int32_t *status_out,
                              uint8_t *resp_payload, size_t resp_cap,
                              size_t *resp_len_out)
{
    if (!sock_path || !status_out ||
        (req_len > 0 && !req_payload) ||
        (resp_cap > 0 && !resp_payload)) {
        return -EINVAL;
    }
    if (req_len > DIJUN_NET_SLA_UDS_MAX_PAYLOAD) {
        return -EMSGSIZE;
    }
    *status_out = -EIO;
    if (resp_len_out) {
        *resp_len_out = 0;
    }

    uint8_t tx[UDS_FRAME_MAX];
    size_t tx_len = 0;
    int rc = dijun_sla_uds_encode_frame(cmd, 0, 1U, req_payload, req_len,
                                        tx, sizeof(tx), &tx_len);
    if (rc < 0) {
        return rc;
    }

    uint32_t wait_ms = dijun_sla_clamp_timeout_ms(timeout_ms);
    uint64_t deadline_ms = dijun_sla_sat_add_u64(now_mono_ms(), (uint64_t)wait_ms);
    int fd = connect_uds_nonblock(sock_path, deadline_ms);
    if (fd < 0) {
        return fd;
    }

    size_t sent = 0;
    while (sent < tx_len) {
        uint64_t now = now_mono_ms();
        if (now >= deadline_ms) {
            dijun_sla_close_fd(&fd);
            return -ETIMEDOUT;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, clamp_poll_ms(deadline_ms - now));
        if (pr <= 0) {
            int err = (pr == 0) ? -ETIMEDOUT : -errno;
            dijun_sla_close_fd(&fd);
            return err;
        }
        ssize_t w = send(fd, tx + sent, tx_len - sent, MSG_NOSIGNAL);
        if (w > 0) {
            sent += (size_t)w;
        } else if (w < 0 && (errno == EINTR || errno == EAGAIN)) {
            continue;
        } else {
            int err = (w < 0) ? -errno : -EIO;
            dijun_sla_close_fd(&fd);
            return err;
        }
    }

    uint8_t rx[UDS_FRAME_MAX];
    size_t rx_len = 0;
    size_t expect_len = 0;
    for (;;) {
        uint64_t now = now_mono_ms();
        if (now >= deadline_ms) {
            dijun_sla_close_fd(&fd);
            return -ETIMEDOUT;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, clamp_poll_ms(deadline_ms - now));
        if (pr <= 0) {
            int err = (pr == 0) ? -ETIMEDOUT : -errno;
            dijun_sla_close_fd(&fd);
            return err;
        }
        ssize_t r = recv(fd, rx + rx_len, sizeof(rx) - rx_len, 0);
        if (r > 0) {
            rx_len += (size_t)r;
        } else if (r == 0) {
            dijun_sla_close_fd(&fd);
            return -ECONNRESET;
        } else if (errno == EINTR || errno == EAGAIN) {
            continue;
        } else {
            int err = -errno;
            dijun_sla_close_fd(&fd);
            return err;
        }

        if (expect_len == 0 && rx_len >= UDS_HDR_LEN) {
            dijun_sla_uds_hdr_t hdr;
            rc = dijun_sla_uds_decode_hdr(rx, rx_len, &hdr);
            if (rc < 0) {
                dijun_sla_close_fd(&fd);
                return rc;
            }
            expect_len = UDS_HDR_LEN + (size_t)hdr.payload_len;
        }
        if (expect_len > 0 && rx_len >= expect_len) {
            break;
        }
    }
    dijun_sla_close_fd(&fd);

    dijun_sla_uds_hdr_t rhdr;
    rc = dijun_sla_uds_decode_hdr(rx, expect_len, &rhdr);
    if (rc < 0) {
        return rc;
    }
    if (rhdr.payload_len > resp_cap) {
        return -ENOSPC;
    }
    *status_out = rhdr.status;
    if (resp_payload && rhdr.payload_len > 0) {
        memcpy(resp_payload, rx + UDS_HDR_LEN, rhdr.payload_len);
    }
    if (resp_len_out) {
        *resp_len_out = rhdr.payload_len;
    }
    return 0;
}
