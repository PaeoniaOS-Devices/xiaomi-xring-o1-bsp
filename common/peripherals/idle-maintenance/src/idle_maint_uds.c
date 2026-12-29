/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "idle_maint_util.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static pthread_mutex_t g_umask_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct UdsClientSlot {
    int      fd;
    uid_t    uid;
    uint64_t deadline_ms;
    bool     writing;
    size_t   req_len;
    char     req_buf[DIJUN_IM_UDS_MAX_REQ + 2u];
    size_t   resp_len;
    size_t   resp_off;
    char     resp_buf[DIJUN_IM_UDS_MAX_RESP];
} UdsClientSlot;

struct DijunImUdsServer {
    int           listen_fd;
    int           stop_pipe[2];
    DijunImCtx   *ctx;
    char          sock_path[DIJUN_IM_SOCK_PATH_MAX];
    UdsClientSlot clients[DIJUN_IM_UDS_MAX_CLIENTS];
};

static void slot_reset(UdsClientSlot *sl)
{
    im_close_fd(&sl->fd);
    sl->uid = 0u;
    sl->deadline_ms = 0u;
    sl->writing = false;
    sl->req_len = 0u;
    sl->resp_len = 0u;
    sl->resp_off = 0u;
}

static int fill_sun(const char *path, struct sockaddr_un *addr, socklen_t *out_len)
{
    int rc = im_validate_socket_path(path);
    if (rc != 0) {
        return rc;
    }
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    size_t plen = im_strnlen_s(path, sizeof(addr->sun_path));
    if (plen == 0u || plen >= sizeof(addr->sun_path)) {
        return -ENAMETOOLONG;
    }
    memcpy(addr->sun_path, path, plen);
    addr->sun_path[plen] = '\0';
    *out_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + plen + 1u);
    return 0;
}

static bool stop_pipe_signaled(int rfd)
{
    if (rfd < 0) {
        return false;
    }
    struct pollfd pfd;
    pfd.fd = rfd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    return poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN) != 0;
}

static int send_all_deadline(int fd, const char *buf, size_t len, uint64_t deadline_ms)
{
    size_t off = 0u;
    while (off < len) {
        uint64_t now = im_mono_now_ms();
        if (now >= deadline_ms) {
            return -ETIMEDOUT;
        }
        int rem_ms = (int)((deadline_ms - now > 60000u) ? 60000u : (deadline_ms - now));
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, rem_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (prc == 0) {
            return -ETIMEDOUT;
        }
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EPIPE;
        }
        off += (size_t)n;
    }
    return 0;
}

static int recv_line_deadline(int fd, char *buf, size_t cap, uint64_t deadline_ms,
                              size_t *out_len)
{
    if (!buf || cap < 2u) {
        return -EINVAL;
    }
    size_t used = 0u;
    while (used < cap - 1u) {
        uint64_t now = im_mono_now_ms();
        if (now >= deadline_ms) {
            return -ETIMEDOUT;
        }
        int rem_ms = (int)((deadline_ms - now > 60000u) ? 60000u : (deadline_ms - now));
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, rem_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (prc == 0) {
            return -ETIMEDOUT;
        }
        ssize_t n = recv(fd, buf + used, (cap - 1u) - used, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            if (used == 0u) {
                return -ECONNRESET;
            }
            break;
        }
        if (memchr(buf + used, '\0', (size_t)n) != NULL) {
            return -EINVAL;
        }
        char *nl = memchr(buf + used, '\n', (size_t)n);
        used += (size_t)n;
        if (nl) {
            size_t line_end = (size_t)(nl - buf);
            if (line_end + 1u != used) {
                return -EINVAL;
            }
            buf[line_end] = '\0';
            if (im_has_ctrl_chars(buf, line_end)) {
                return -EINVAL;
            }
            *out_len = line_end;
            return 0;
        }
    }
    return -EMSGSIZE;
}

DijunImUdsServer *dijun_im_uds_server_open(const char *sock_path,
                                           DijunImCtx *ctx,
                                           int *out_err)
{
    int err = 0;
    int fd = -1;
    int dirfd = -1;
    int sp[2] = { -1, -1 };
    struct sockaddr_un addr;
    socklen_t alen = 0;
    char parent[DIJUN_IM_PATH_MAX * 2u];
    char leaf[NAME_MAX + 1u];

    if (!sock_path || !ctx) {
        err = -EINVAL;
        goto fail;
    }
    err = fill_sun(sock_path, &addr, &alen);
    if (err != 0) {
        goto fail;
    }
    err = im_split_parent_leaf(sock_path, parent, sizeof(parent), leaf, sizeof(leaf));
    if (err != 0) {
        goto fail;
    }
    /* P0-3: verify entire parent dir chain has zero symlinks */
    err = im_open_abs_dir_no_symlink_chain(parent, &dirfd);
    if (err != 0) {
        goto fail;
    }
    struct stat st_before;
    if (fstat(dirfd, &st_before) != 0) {
        err = -errno;
        goto fail;
    }
    struct stat lst;
    if (fstatat(dirfd, leaf, &lst, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISSOCK(lst.st_mode)) {
            err = -EEXIST;
            goto fail;
        }
        if (unlinkat(dirfd, leaf, 0) != 0) {
            err = -errno;
            goto fail;
        }
    } else if (errno != ENOENT) {
        err = -errno;
        goto fail;
    }

    if (pipe2(sp, O_NONBLOCK | O_CLOEXEC) != 0) {
        err = -errno;
        goto fail;
    }

    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        err = -errno;
        goto fail;
    }

    /* P1-3: guard process-global umask with mutex and restrict to 0600 when
     * allow_unprivileged_status=false; zero chmod/fchmod imports. */
    bool allow_unpriv = im_ctx_allow_unpriv_status(ctx);
    mode_t mask_val = allow_unpriv ? 0111 : 0177;
    pthread_mutex_lock(&g_umask_mu);
    mode_t old_um = umask(mask_val);
    int brc = bind(fd, (const struct sockaddr *)&addr, alen);
    int berr = errno;
    (void)umask(old_um);
    pthread_mutex_unlock(&g_umask_mu);
    if (brc != 0) {
        err = -berr;
        goto fail;
    }

    /* Re-verify parent dir identity after bind to defeat swap races */
    int dirfd_after = -1;
    err = im_open_abs_dir_no_symlink_chain(parent, &dirfd_after);
    struct stat st_after;
    bool same_dir = (err == 0 && fstat(dirfd_after, &st_after) == 0 &&
                     st_after.st_dev == st_before.st_dev &&
                     st_after.st_ino == st_before.st_ino);
    im_close_fd(&dirfd_after);
    if (!same_dir) {
        (void)unlinkat(dirfd, leaf, 0);
        err = (err != 0) ? err : -ELOOP;
        goto fail;
    }
    im_close_fd(&dirfd);

    if (listen(fd, 16) != 0) {
        err = -errno;
        (void)unlink(sock_path);
        goto fail;
    }

    DijunImUdsServer *srv = (DijunImUdsServer *)calloc(1u, sizeof(*srv));
    if (!srv) {
        err = -ENOMEM;
        (void)unlink(sock_path);
        goto fail;
    }
    srv->listen_fd = fd;
    srv->stop_pipe[0] = sp[0];
    srv->stop_pipe[1] = sp[1];
    srv->ctx = ctx;
    for (size_t i = 0u; i < DIJUN_IM_UDS_MAX_CLIENTS; ++i) {
        srv->clients[i].fd = -1;
    }
    (void)im_copy_bounded(srv->sock_path, sizeof(srv->sock_path),
                          sock_path, sizeof(srv->sock_path) - 1u);
    if (out_err) {
        *out_err = 0;
    }
    return srv;

fail:
    im_close_fd(&fd);
    im_close_fd(&sp[0]);
    im_close_fd(&sp[1]);
    im_close_fd(&dirfd);
    if (out_err) {
        *out_err = err;
    }
    return NULL;
}

void dijun_im_uds_server_close(DijunImUdsServer *srv)
{
    if (!srv) {
        return;
    }
    for (size_t i = 0u; i < DIJUN_IM_UDS_MAX_CLIENTS; ++i) {
        slot_reset(&srv->clients[i]);
    }
    im_close_fd(&srv->listen_fd);
    if (srv->sock_path[0] != '\0') {
        char parent[DIJUN_IM_PATH_MAX * 2u];
        char leaf[NAME_MAX + 1u];
        int dirfd = -1;
        if (im_split_parent_leaf(srv->sock_path, parent, sizeof(parent), leaf, sizeof(leaf)) == 0 &&
            im_open_abs_dir_no_symlink_chain(parent, &dirfd) == 0) {
            struct stat st;
            if (fstatat(dirfd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISSOCK(st.st_mode)) {
                (void)unlinkat(dirfd, leaf, 0);
            }
            im_close_fd(&dirfd);
        }
    }
    im_close_fd(&srv->stop_pipe[0]);
    im_close_fd(&srv->stop_pipe[1]);
    free(srv);
}

int dijun_im_uds_server_fd(const DijunImUdsServer *srv)
{
    return srv ? srv->listen_fd : -1;
}

int dijun_im_uds_server_stop_fd(const DijunImUdsServer *srv)
{
    return srv ? srv->stop_pipe[1] : -1;
}

void dijun_im_uds_server_stop(DijunImUdsServer *srv)
{
    if (!srv || srv->stop_pipe[1] < 0) {
        return;
    }
    const char b = 'S';
    (void)write(srv->stop_pipe[1], &b, 1u);
}

static int handle_command(DijunImCtx *ctx, uid_t peer_uid, const char *line,
                          size_t line_len, char *resp, size_t resp_cap)
{
    bool is_priv = false;
    enum {
        CMD_INVALID = 0,
        CMD_PING,
        CMD_VERSION,
        CMD_STATUS,
        CMD_TRIGGER,
        CMD_CANCEL,
        CMD_RESET_COOLDOWN,
        CMD_SET_SCREEN_OFF,
    } cmd = CMD_INVALID;
    uint32_t arg_u32 = 0u;

    if (line_len == 4u && memcmp(line, "PING", 4u) == 0) {
        cmd = CMD_PING;
    } else if (line_len == 7u && memcmp(line, "VERSION", 7u) == 0) {
        cmd = CMD_VERSION;
    } else if (line_len == 6u && memcmp(line, "STATUS", 6u) == 0) {
        cmd = CMD_STATUS;
    } else if (line_len == 7u && memcmp(line, "TRIGGER", 7u) == 0) {
        cmd = CMD_TRIGGER;
        is_priv = true;
    } else if (line_len == 6u && memcmp(line, "CANCEL", 6u) == 0) {
        cmd = CMD_CANCEL;
        is_priv = true;
    } else if (line_len == 14u && memcmp(line, "RESET_COOLDOWN", 14u) == 0) {
        cmd = CMD_RESET_COOLDOWN;
        is_priv = true;
    } else if (line_len > 19u && memcmp(line, "SET_SCREEN_OFF_SEC ", 19u) == 0) {
        uint64_t uv = 0u;
        if (im_parse_u64_strict(line + 19u, line_len - 19u, &uv) == 0 &&
            uv >= 1u && uv <= 86400u) {
            cmd = CMD_SET_SCREEN_OFF;
            arg_u32 = (uint32_t)uv;
            is_priv = true;
        }
    }

    if (cmd == CMD_INVALID) {
        return snprintf(resp, resp_cap, "ERR %d EINVAL bad_command\n", -EINVAL);
    }
    int arc = im_ctx_check_peer_priv(ctx, peer_uid, is_priv);
    if (arc != 0) {
        return snprintf(resp, resp_cap, "ERR %d EACCES unauthorized_uid=%u\n",
                        arc, (unsigned)peer_uid);
    }

    switch (cmd) {
    case CMD_PING:
        return snprintf(resp, resp_cap, "OK PONG\n");
    case CMD_VERSION:
        return snprintf(resp, resp_cap, "OK ABI=%u\n", (unsigned)DIJUN_IM_ABI_VERSION);
    case CMD_STATUS: {
        DijunImStatus st;
        dijun_im_get_status(ctx, &st);
        return snprintf(
            resp, resp_cap,
            "OK state=%s gates=0x%x reasons=0x%x min_off_s=%u hwm_ms=%llu "
            "off_ms=%llu cd_until=%llu done=%llu abort=%llu rb=%llu "
            "soh=%d cyc=%d rec_cap=%d fbo_rc=%d cld_rc=%d aa_rc=%d pf_rc=%d "
            "pf_bytes=%llu diag=%s\n",
            dijun_im_state_name(st.state),
            (unsigned)st.gate_mask,
            (unsigned)st.last_reason_mask,
            (unsigned)st.min_screen_off_sec,
            (unsigned long long)st.mono_hwm_ms,
            (unsigned long long)st.screen_off_elapsed_ms,
            (unsigned long long)st.cooldown_until_ms,
            (unsigned long long)st.completed_cycles,
            (unsigned long long)st.aborted_cycles,
            (unsigned long long)st.clock_rollback_count,
            (int)st.soh_pct,
            (int)st.cycle_count,
            (int)st.recommended_charge_cap_pct,
            (int)st.last_fbo_rc,
            (int)st.last_cld_rc,
            (int)st.last_antiaging_rc,
            (int)st.last_prefetch_rc,
            (unsigned long long)st.last_prefetch_bytes,
            st.last_diag);
    }
    case CMD_TRIGGER: {
        int trc = dijun_im_request_trigger(ctx);
        if (trc != 0) {
            return snprintf(resp, resp_cap, "ERR %d TRIGGER_BUSY\n", trc);
        }
        return snprintf(resp, resp_cap, "OK TRIGGER_ARMED\n");
    }
    case CMD_CANCEL:
        dijun_im_request_cancel(ctx);
        return snprintf(resp, resp_cap, "OK CANCEL_SET\n");
    case CMD_RESET_COOLDOWN:
        dijun_im_reset_cooldown(ctx);
        return snprintf(resp, resp_cap, "OK COOLDOWN_RESET\n");
    case CMD_SET_SCREEN_OFF: {
        int src = dijun_im_set_min_screen_off_sec(ctx, arg_u32);
        if (src != 0) {
            return snprintf(resp, resp_cap, "ERR %d EINVAL bad_value\n", src);
        }
        return snprintf(resp, resp_cap, "OK SET_SCREEN_OFF_SEC=%u\n", (unsigned)arg_u32);
    }
    default:
        return snprintf(resp, resp_cap, "ERR %d EINVAL\n", -EINVAL);
    }
}

static void queue_resp(UdsClientSlot *sl, const char *msg, size_t len)
{
    if (len >= sizeof(sl->resp_buf)) {
        static const char ovf[] = "ERR -90 EMSGSIZE resp_overflow\n";
        memcpy(sl->resp_buf, ovf, sizeof(ovf) - 1u);
        sl->resp_len = sizeof(ovf) - 1u;
    } else {
        memcpy(sl->resp_buf, msg, len);
        sl->resp_len = len;
    }
    sl->resp_off = 0u;
    sl->writing = true;
}

static int flush_slot_write(UdsClientSlot *sl)
{
    while (sl->resp_off < sl->resp_len) {
        ssize_t n = send(sl->fd, sl->resp_buf + sl->resp_off,
                         sl->resp_len - sl->resp_off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 0; /* wait for POLLOUT */
            }
            slot_reset(sl);
            return -1;
        }
        if (n == 0) {
            slot_reset(sl);
            return -1;
        }
        sl->resp_off += (size_t)n;
    }
    slot_reset(sl);
    return 1; /* completed one full request/response */
}

static int process_slot_read(DijunImUdsServer *srv, UdsClientSlot *sl)
{
    while (sl->req_len < sizeof(sl->req_buf) - 1u) {
        ssize_t n = recv(sl->fd, sl->req_buf + sl->req_len,
                         (sizeof(sl->req_buf) - 1u) - sl->req_len, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 0;
            }
            slot_reset(sl);
            return -1;
        }
        if (n == 0) {
            slot_reset(sl);
            return -1;
        }
        if (memchr(sl->req_buf + sl->req_len, '\0', (size_t)n) != NULL) {
            static const char e[] = "ERR -22 EINVAL bad_request\n";
            queue_resp(sl, e, sizeof(e) - 1u);
            return flush_slot_write(sl);
        }
        char *nl = memchr(sl->req_buf + sl->req_len, '\n', (size_t)n);
        sl->req_len += (size_t)n;
        if (nl) {
            size_t line_end = (size_t)(nl - sl->req_buf);
            if (line_end + 1u != sl->req_len || im_has_ctrl_chars(sl->req_buf, line_end)) {
                static const char e[] = "ERR -22 EINVAL bad_request\n";
                queue_resp(sl, e, sizeof(e) - 1u);
                return flush_slot_write(sl);
            }
            sl->req_buf[line_end] = '\0';
            char resp[DIJUN_IM_UDS_MAX_RESP];
            int rlen = handle_command(srv->ctx, sl->uid, sl->req_buf, line_end,
                                      resp, sizeof(resp));
            if (rlen <= 0 || rlen >= (int)sizeof(resp)) {
                static const char ovf[] = "ERR -90 EMSGSIZE resp_overflow\n";
                queue_resp(sl, ovf, sizeof(ovf) - 1u);
            } else {
                queue_resp(sl, resp, (size_t)rlen);
            }
            return flush_slot_write(sl);
        }
    }
    static const char emsg[] = "ERR -90 EMSGSIZE bad_request\n";
    queue_resp(sl, emsg, sizeof(emsg) - 1u);
    return flush_slot_write(sl);
}

static int find_or_evict_slot(DijunImUdsServer *srv)
{
    int oldest = -1;
    uint64_t oldest_dl = UINT64_MAX;
    for (int i = 0; i < (int)DIJUN_IM_UDS_MAX_CLIENTS; ++i) {
        if (srv->clients[i].fd < 0) {
            return i;
        }
        if (!srv->clients[i].writing && srv->clients[i].deadline_ms < oldest_dl) {
            oldest_dl = srv->clients[i].deadline_ms;
            oldest = i;
        }
    }
    if (oldest >= 0) {
        slot_reset(&srv->clients[oldest]);
        return oldest;
    }
    return -1;
}

static void accept_pending_clients(DijunImUdsServer *srv, uint64_t now_ms)
{
    for (;;) {
        int cfd = accept4(srv->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            return;
        }
        int idx = find_or_evict_slot(srv);
        if (idx < 0) {
            im_close_fd(&cfd);
            return;
        }
        struct ucred cred;
        socklen_t clen = sizeof(cred);
        memset(&cred, 0, sizeof(cred));
        if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
            clen != sizeof(cred) || cred.pid <= 0) {
            static const char e[] = "ERR -13 EACCES peercred_failed\n";
            (void)send(cfd, e, sizeof(e) - 1u, MSG_NOSIGNAL);
            im_close_fd(&cfd);
            continue;
        }
        UdsClientSlot *sl = &srv->clients[idx];
        sl->fd = cfd;
        sl->uid = cred.uid;
        sl->deadline_ms = im_sat_add_u64(now_ms, DIJUN_IM_DEF_UDS_TIMEOUT_MS);
        sl->writing = false;
        sl->req_len = 0u;
        sl->resp_len = 0u;
        sl->resp_off = 0u;
    }
}

int dijun_im_uds_server_serve_one(DijunImUdsServer *srv, int timeout_ms)
{
    if (!srv || srv->listen_fd < 0 || !srv->ctx) {
        return -EINVAL;
    }
    if (stop_pipe_signaled(srv->stop_pipe[0])) {
        return -ECANCELED;
    }

    uint64_t now_ms = im_mono_now_ms();
    int eff_wait = timeout_ms;
    struct pollfd pfds[2u + DIJUN_IM_UDS_MAX_CLIENTS];
    int slot_map[2u + DIJUN_IM_UDS_MAX_CLIENTS];
    nfds_t nfds = 0u;

    pfds[nfds].fd = srv->stop_pipe[0];
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    slot_map[nfds++] = -2;

    pfds[nfds].fd = srv->listen_fd;
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    slot_map[nfds++] = -1;

    for (int i = 0; i < (int)DIJUN_IM_UDS_MAX_CLIENTS; ++i) {
        UdsClientSlot *sl = &srv->clients[i];
        if (sl->fd < 0) {
            continue;
        }
        if (now_ms >= sl->deadline_ms) {
            slot_reset(sl);
            continue;
        }
        uint64_t rem = sl->deadline_ms - now_ms;
        if (eff_wait < 0 || rem < (uint64_t)eff_wait) {
            eff_wait = (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
        }
        pfds[nfds].fd = sl->fd;
        pfds[nfds].events = sl->writing ? POLLOUT : POLLIN;
        pfds[nfds].revents = 0;
        slot_map[nfds++] = i;
    }

    int prc = poll(pfds, nfds, eff_wait);
    if (stop_pipe_signaled(srv->stop_pipe[0])) {
        return -ECANCELED;
    }
    if (prc < 0) {
        return (errno == EINTR) ? 0 : -errno;
    }

    now_ms = im_mono_now_ms();
    int completed = 0;

    if (prc > 0) {
        if ((pfds[0].revents & POLLIN) != 0) {
            return -ECANCELED;
        }
        if ((pfds[1].revents & POLLIN) != 0) {
            accept_pending_clients(srv, now_ms);
            /* Immediately service newly accepted fast clients in same turn */
            for (int i = 0; i < (int)DIJUN_IM_UDS_MAX_CLIENTS; ++i) {
                if (srv->clients[i].fd >= 0 && !srv->clients[i].writing &&
                    srv->clients[i].req_len == 0u) {
                    int src = process_slot_read(srv, &srv->clients[i]);
                    if (src > 0) {
                        completed += src;
                    }
                }
            }
        }
        for (nfds_t k = 2u; k < nfds; ++k) {
            int idx = slot_map[k];
            if (idx < 0) {
                continue;
            }
            UdsClientSlot *sl = &srv->clients[idx];
            if (sl->fd < 0) {
                continue;
            }
            if ((pfds[k].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
                (pfds[k].revents & (POLLIN | POLLOUT)) == 0) {
                slot_reset(sl);
                continue;
            }
            if ((pfds[k].revents & (POLLIN | POLLOUT)) != 0) {
                int src = sl->writing ? flush_slot_write(sl) : process_slot_read(srv, sl);
                if (src > 0) {
                    completed += src;
                }
            }
        }
    }

    for (int i = 0; i < (int)DIJUN_IM_UDS_MAX_CLIENTS; ++i) {
        if (srv->clients[i].fd >= 0 && now_ms >= srv->clients[i].deadline_ms) {
            slot_reset(&srv->clients[i]);
        }
    }
    return completed;
}

int dijun_im_uds_client_request(const char *sock_path,
                                const char *cmd,
                                uint32_t timeout_ms,
                                char *resp_buf,
                                size_t resp_cap)
{
    if (!sock_path || !cmd || !resp_buf || resp_cap < 4u) {
        return -EINVAL;
    }
    resp_buf[0] = '\0';
    size_t cmd_len = im_strnlen_s(cmd, DIJUN_IM_UDS_MAX_REQ);
    if (cmd_len == 0u || cmd_len >= DIJUN_IM_UDS_MAX_REQ - 1u) {
        return -EINVAL;
    }
    if (im_has_ctrl_chars(cmd, cmd_len)) {
        return -EINVAL;
    }

    struct sockaddr_un addr;
    socklen_t alen = 0;
    int rc = fill_sun(sock_path, &addr, &alen);
    if (rc != 0) {
        return rc;
    }

    /* P0-3: verify parent directory chain has zero symlinks and target is S_ISSOCK */
    char parent[DIJUN_IM_PATH_MAX * 2u];
    char leaf[NAME_MAX + 1u];
    rc = im_split_parent_leaf(sock_path, parent, sizeof(parent), leaf, sizeof(leaf));
    if (rc != 0) {
        return rc;
    }
    int dirfd = -1;
    rc = im_open_abs_dir_no_symlink_chain(parent, &dirfd);
    if (rc != 0) {
        return rc;
    }
    struct stat lst;
    if (fstatat(dirfd, leaf, &lst, AT_SYMLINK_NOFOLLOW) != 0) {
        rc = -errno;
        im_close_fd(&dirfd);
        return rc;
    }
    im_close_fd(&dirfd);
    if (S_ISLNK(lst.st_mode)) {
        return -ELOOP;
    }
    if (!S_ISSOCK(lst.st_mode)) {
        return -ENOTSOCK;
    }

    uint32_t eff_to = (timeout_ms == 0u) ? DIJUN_IM_DEF_UDS_TIMEOUT_MS : timeout_ms;
    uint64_t deadline = im_sat_add_u64(im_mono_now_ms(), eff_to);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }

    uint32_t backoff_ms = 1u;
    bool connected = false;
    while (!connected) {
        if (connect(fd, (const struct sockaddr *)&addr, alen) == 0) {
            connected = true;
            break;
        }
        int err = errno;
        if (err == EINTR) {
            continue;
        }
        if (err == EAGAIN) {
            uint64_t now = im_mono_now_ms();
            if (now >= deadline) {
                rc = -ETIMEDOUT;
                goto cleanup;
            }
            uint64_t rem = deadline - now;
            uint32_t wait_ms = (rem < backoff_ms) ? (uint32_t)rem : backoff_ms;
            if (wait_ms == 0u) {
                wait_ms = 1u;
            }
            im_sleep_ms(wait_ms);
            backoff_ms = (backoff_ms < 25u) ? (backoff_ms * 2u) : 25u;
            continue;
        }
        if (err == EINPROGRESS) {
            uint64_t now = im_mono_now_ms();
            if (now >= deadline) {
                rc = -ETIMEDOUT;
                goto cleanup;
            }
            int rem_ms = (int)((deadline - now > 60000u) ? 60000u : (deadline - now));
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, rem_ms);
            if (prc <= 0) {
                rc = (prc == 0) ? -ETIMEDOUT : -errno;
                goto cleanup;
            }
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0) {
                rc = -errno;
                goto cleanup;
            }
            if (so_err != 0) {
                rc = -so_err;
                goto cleanup;
            }
            connected = true;
            break;
        }
        rc = -err;
        goto cleanup;
    }

    struct sockaddr_un peer;
    socklen_t plen = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    if (getpeername(fd, (struct sockaddr *)&peer, &plen) != 0 ||
        peer.sun_family != AF_UNIX) {
        rc = -ENOTCONN;
        goto cleanup;
    }

    char wire[DIJUN_IM_UDS_MAX_REQ + 2u];
    memcpy(wire, cmd, cmd_len);
    wire[cmd_len] = '\n';
    rc = send_all_deadline(fd, wire, cmd_len + 1u, deadline);
    if (rc != 0) {
        goto cleanup;
    }

    size_t rlen = 0u;
    rc = recv_line_deadline(fd, resp_buf, resp_cap, deadline, &rlen);

cleanup:
    im_close_fd(&fd);
    return rc;
}
