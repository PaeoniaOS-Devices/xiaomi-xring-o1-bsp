/* SPDX-License-Identifier: Apache-2.0
 * dijun_bt_finder_ipc.c - Framed non-blocking AF_UNIX IPC server/client & JSON RPC dispatcher
 *
 * Security & Robustness:
 *   - SO_PEERCRED mandatory peer authentication (root=0, system=1000 by default)
 *   - Anti-spoof: optional claimed_uid MUST match kernel SO_PEERCRED uid (-EPERM on mismatch)
 *   - Non-blocking connect() with monotonic backoff + SO_ERROR + getpeername() verification
 *   - Zero double close() (single-owner btf_close_fd), zero silent truncation, zero secret echo
 *   - poll(-1) zero-wakeup idle loop
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_bt_finder_internal.h"

#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static inline void btf_ipc_close_fd(int *fdp)
{
    if (fdp && *fdp >= 0) {
        (void)close(*fdp);
        *fdp = -1;
    }
}

static uint64_t btf_ipc_mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return UINT64_MAX;
    }
    return dijun_btf_sat_add_u64(
        dijun_btf_sat_mul_u64((uint64_t)ts.tv_sec, 1000ULL),
        (uint64_t)(ts.tv_nsec / 1000000L));
}

static int btf_set_nonblock_cloexec(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
        return -errno;
    }
    int fdfl = fcntl(fd, F_GETFD, 0);
    if (fdfl < 0 || fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC) != 0) {
        return -errno;
    }
    return 0;
}

static int btf_fill_sockaddr_un(const char *path, struct sockaddr_un *sun)
{
    int prc = dijun_btf_validate_safe_path(path, 1);
    if (prc != DIJUN_BTF_OK) {
        return prc;
    }
    size_t len = 0U;
    if (dijun_btf_strnlen_checked(path, sizeof(sun->sun_path), &len) != DIJUN_BTF_OK) {
        return DIJUN_BTF_ERR_NAMETOOLONG;
    }
    memset(sun, 0, sizeof(*sun));
    sun->sun_family = AF_UNIX;
    memcpy(sun->sun_path, path, len);
    sun->sun_path[len] = '\0';
    return DIJUN_BTF_OK;
}

static int btf_sleep_ms(uint32_t ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while (nanosleep(&ts, &ts) != 0) {
        if (errno != EINTR) {
            return -errno;
        }
    }
    return 0;
}

static int btf_remaining_ms(uint64_t deadline_ms)
{
    uint64_t now = btf_ipc_mono_ms();
    if (now >= deadline_ms) {
        return 0;
    }
    uint64_t rem = deadline_ms - now;
    return (rem > (uint64_t)60000U) ? 60000 : (int)rem;
}

static int btf_io_all(int fd,
                      uint8_t *buf,
                      size_t len,
                      int is_write,
                      uint64_t deadline_ms,
                      int stop_fd,
                      const int *stop_flag)
{
    size_t off = 0U;
    while (off < len) {
        if (stop_flag && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) {
            return DIJUN_BTF_ERR_AGAIN;
        }
        ssize_t n = is_write ? send(fd, buf + off, len - off, MSG_NOSIGNAL)
                             : recv(fd, buf + off, len - off, 0);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n == 0) {
            return DIJUN_BTF_ERR_IO;
        }
        if (errno == EINTR) {
            if (stop_flag && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) {
                return DIJUN_BTF_ERR_AGAIN;
            }
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int wait_ms = btf_remaining_ms(deadline_ms);
            if (wait_ms <= 0) {
                return DIJUN_BTF_ERR_TIMEDOUT;
            }
            struct pollfd pfds[2];
            pfds[0].fd = fd;
            pfds[0].events = is_write ? POLLOUT : POLLIN;
            pfds[0].revents = 0;
            nfds_t nfds = 1U;
            if (stop_fd >= 0) {
                pfds[1].fd = stop_fd;
                pfds[1].events = POLLIN;
                pfds[1].revents = 0;
                nfds = 2U;
            }
            int pr = poll(pfds, nfds, wait_ms);
            if (pr < 0) {
                if (errno == EINTR) {
                    if (stop_flag && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) {
                        return DIJUN_BTF_ERR_AGAIN;
                    }
                    continue;
                }
                return -errno;
            }
            if (pr == 0) {
                return DIJUN_BTF_ERR_TIMEDOUT;
            }
            if (nfds == 2U && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
                return DIJUN_BTF_ERR_AGAIN;
            }
            if (is_write && (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL))) {
                return DIJUN_BTF_ERR_IO;
            }
            if (pfds[0].revents & POLLNVAL) {
                return DIJUN_BTF_ERR_IO;
            }
            continue;
        }
        return -errno;
    }
    return DIJUN_BTF_OK;
}

static void btf_write_le32_u(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v & 0xffU);
    out[1] = (uint8_t)((v >> 8) & 0xffU);
    out[2] = (uint8_t)((v >> 16) & 0xffU);
    out[3] = (uint8_t)((v >> 24) & 0xffU);
}

static uint32_t btf_read_le32_u(const uint8_t in[4])
{
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

static int btf_send_frame(int fd,
                          const char *payload,
                          size_t len,
                          uint64_t deadline_ms,
                          int stop_fd,
                          const int *stop_flag)
{
    if (len == 0U || len > DIJUN_BTF_IPC_MAX_MSG_BYTES) {
        return DIJUN_BTF_ERR_RANGE;
    }
    uint8_t hdr[4];
    btf_write_le32_u(hdr, (uint32_t)len);
    int rc = btf_io_all(fd, hdr, sizeof(hdr), 1, deadline_ms, stop_fd, stop_flag);
    if (rc != 0) {
        return rc;
    }
    return btf_io_all(fd, (uint8_t *)payload, len, 1, deadline_ms, stop_fd, stop_flag);
}

static int btf_recv_frame(int fd,
                          char *buf,
                          size_t cap,
                          size_t *len_out,
                          uint64_t deadline_ms,
                          int stop_fd,
                          const int *stop_flag)
{
    uint8_t hdr[4];
    int rc = btf_io_all(fd, hdr, sizeof(hdr), 0, deadline_ms, stop_fd, stop_flag);
    if (rc != 0) {
        return rc;
    }
    uint32_t msg_len = btf_read_le32_u(hdr);
    if (msg_len == 0U || msg_len > DIJUN_BTF_IPC_MAX_MSG_BYTES || (size_t)msg_len >= cap) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    rc = btf_io_all(fd, (uint8_t *)buf, (size_t)msg_len, 0, deadline_ms, stop_fd, stop_flag);
    if (rc != 0) {
        dijun_btf_secure_zero(buf, (size_t)msg_len);
        return rc;
    }
    buf[msg_len] = '\0';
    if (memchr(buf, '\0', (size_t)msg_len) != NULL) {
        dijun_btf_secure_zero(buf, (size_t)msg_len);
        return DIJUN_BTF_ERR_BADMSG;
    }
    if (len_out) {
        *len_out = (size_t)msg_len;
    }
    return DIJUN_BTF_OK;
}

static int btf_fmt_err(char *rsp, size_t cap, size_t *len_out, int rc)
{
    int n = snprintf(rsp, cap, "{\"ok\":false,\"rc\":%d,\"err\":\"%s\"}",
                     rc, dijun_btf_strerror(rc));
    if (n < 0 || (size_t)n >= cap) {
        return DIJUN_BTF_ERR_NAMETOOLONG;
    }
    if (len_out) {
        *len_out = (size_t)n;
    }
    return DIJUN_BTF_OK;
}

/* ============================================================================
 * JSON RPC dispatcher (strictly non-secret output)
 * ============================================================================ */

int dijun_btf_handle_json(dijun_btf_ctx_t *ctx,
                          const char *req_json,
                          size_t req_len,
                          uid_t peer_uid,
                          pid_t peer_pid,
                          char *rsp_buf,
                          size_t rsp_cap,
                          size_t *rsp_len_out,
                          int *stop_requested_out)
{
    if (stop_requested_out) {
        *stop_requested_out = 0;
    }
    if (!ctx || !req_json || !rsp_buf || rsp_cap < 64U) {
        return DIJUN_BTF_ERR_INVAL;
    }
    if (req_len == 0U || req_len > DIJUN_BTF_IPC_MAX_MSG_BYTES ||
        memchr(req_json, '\0', req_len) != NULL) {
        (void)btf_fmt_err(rsp_buf, rsp_cap, rsp_len_out, DIJUN_BTF_ERR_BADMSG);
        return DIJUN_BTF_ERR_BADMSG;
    }
    if (peer_pid <= 0) {
        (void)btf_fmt_err(rsp_buf, rsp_cap, rsp_len_out, DIJUN_BTF_ERR_ACCES);
        return DIJUN_BTF_ERR_ACCES;
    }
    if (!dijun_btf_is_uid_allowed(ctx, peer_uid)) {
        pthread_mutex_lock(&ctx->lock);
        ctx->last_error = DIJUN_BTF_ERR_ACCES;
        btf_log_locked(ctx, "uid_denied", (uint32_t)peer_uid, DIJUN_BTF_ERR_ACCES);
        pthread_mutex_unlock(&ctx->lock);
        (void)btf_fmt_err(rsp_buf, rsp_cap, rsp_len_out, DIJUN_BTF_ERR_ACCES);
        return DIJUN_BTF_ERR_ACCES;
    }

    char op[32];
    memset(op, 0, sizeof(op));
    int has_claimed_uid = 0;
    uint32_t claimed_uid = 0U;
    int has_enabled = 0;
    uint8_t enabled = 0U;
    int has_rot = 0;
    uint32_t rot = 0U;
    int has_tx = 0;
    int32_t tx_dbm = 0;
    int has_adv = 0;
    uint32_t adv_ms = 0U;
    int has_max_armed = 0;
    uint32_t max_armed = 0U;
    int has_batt = 0;
    uint32_t batt_pct = 0U;
    int has_path = 0;
    char path_arg[DIJUN_BTF_MAX_PATH_BYTES];
    memset(path_arg, 0, sizeof(path_arg));

    dijun_btf_slot_t *slots = NULL;
    size_t slot_count = 0U;
    int parse_rc = DIJUN_BTF_OK;

    btf_json_r_t r;
    btf_j_init(&r, req_json, req_len);
    if (btf_j_consume(&r, '{') != 0) {
        parse_rc = DIJUN_BTF_ERR_BADMSG;
        goto parse_done;
    }
    uint32_t seen = 0U;
    int first = 1;
    for (;;) {
        btf_j_skip_ws(&r);
        if (r.pos < r.len && r.buf[r.pos] == '}') {
            r.pos++;
            break;
        }
        if (!first && btf_j_consume(&r, ',') != 0) {
            parse_rc = DIJUN_BTF_ERR_BADMSG;
            goto parse_done;
        }
        first = 0;
        char key[32];
        size_t klen = 0U;
        if (btf_j_read_str(&r, key, sizeof(key), &klen) != 0 || btf_j_consume(&r, ':') != 0) {
            parse_rc = DIJUN_BTF_ERR_BADMSG;
            goto parse_done;
        }
        if (strcmp(key, "op") == 0) {
            if (seen & (1U << 0)) { parse_rc = DIJUN_BTF_ERR_BADMSG; goto parse_done; }
            seen |= (1U << 0);
            size_t olen = 0U;
            parse_rc = btf_j_read_str(&r, op, sizeof(op), &olen);
        } else if (strcmp(key, "claimed_uid") == 0) {
            if (seen & (1U << 1)) { parse_rc = DIJUN_BTF_ERR_BADMSG; goto parse_done; }
            seen |= (1U << 1);
            uint64_t v = 0U;
            parse_rc = btf_j_read_u64(&r, &v);
            if (parse_rc == 0 && v > UINT32_MAX) parse_rc = DIJUN_BTF_ERR_RANGE;
            if (parse_rc == 0) { has_claimed_uid = 1; claimed_uid = (uint32_t)v; }
        } else if (strcmp(key, "enabled") == 0) {
            if (seen & (1U << 2)) { parse_rc = DIJUN_BTF_ERR_BADMSG; goto parse_done; }
            seen |= (1U << 2);
            parse_rc = btf_j_read_bool(&r, &enabled);
            if (parse_rc == 0) has_enabled = 1;
        } else if (strcmp(key, "rotation_period_sec") == 0) {
            if (seen & (1U << 3)) { parse_rc = DIJUN_BTF_ERR_BADMSG; goto parse_done; }
            seen |= (1U << 3);
            uint64_t v = 0U;
            parse_rc = btf_j_read_u64(&r, &v);
            if (parse_rc == 0 && v > UINT32_MAX) parse_rc = DIJUN_BTF_ERR_RANGE;
            if (parse_rc == 0) { has_rot = 1; rot = (uint32_t)v; }
        } else if (strcmp(key, "tx_power_dbm") == 0) {
            if (seen & (1U << 4)) { parse_rc = DIJUN_BTF_ERR_BADMSG; goto parse_done; }
            seen |= (1U << 4);
            parse_rc = btf_j_read_i32(&r, &tx_dbm);
            if (parse_rc == 0) has_tx = 1;
        } else if (strcmp(key, "adv_interval_ms") == 0) {
            if (seen & (1U << 5)) { parse_rc = DIJUN_BTF_ERR_BADMSG; goto parse_done; }
            seen |= (1U << 5);
            uint64_t v = 0U;
            parse_rc = btf_j_read_u64(&r, &v);
            if (parse_rc == 0 && v > UINT32_MAX) parse_rc = DIJUN_BTF_ERR_RANGE;
            if (parse_rc == 0) { has_adv = 1; adv_ms = (uint32_t)v; }
        } else if (strcmp(key, "max_armed_duration_sec") == 0) {
            if (seen & (1U << 6)) { parse_rc = DIJUN_BTF_ERR_BADMSG; goto parse_done; }
            seen |= (1U << 6);
            uint64_t v = 0U;
            parse_rc = btf_j_read_u64(&r, &v);
            if (parse_rc == 0 && v > UINT32_MAX) parse_rc = DIJUN_BTF_ERR_RANGE;
            if (parse_rc == 0) { has_max_armed = 1; max_armed = (uint32_t)v; }
        } else if (strcmp(key, "battery_pct") == 0) {
            if (seen & (1U << 7)) { parse_rc = DIJUN_BTF_ERR_BADMSG; goto parse_done; }
            seen |= (1U << 7);
            uint64_t v = 0U;
            parse_rc = btf_j_read_u64(&r, &v);
            if (parse_rc == 0 && v > UINT32_MAX) parse_rc = DIJUN_BTF_ERR_RANGE;
            if (parse_rc == 0) { has_batt = 1; batt_pct = (uint32_t)v; }
        } else if (strcmp(key, "path") == 0) {
            if (seen & (1U << 8)) { parse_rc = DIJUN_BTF_ERR_BADMSG; goto parse_done; }
            seen |= (1U << 8);
            size_t plen = 0U;
            parse_rc = btf_j_read_str(&r, path_arg, sizeof(path_arg), &plen);
            if (parse_rc == 0) has_path = 1;
        } else if (strcmp(key, "slots") == 0) {
            if (seen & (1U << 9)) { parse_rc = DIJUN_BTF_ERR_BADMSG; goto parse_done; }
            seen |= (1U << 9);
            slots = (dijun_btf_slot_t *)calloc(DIJUN_BTF_MAX_SLOTS, sizeof(*slots));
            if (!slots) {
                parse_rc = DIJUN_BTF_ERR_NOMEM;
                goto parse_done;
            }
            parse_rc = btf_parse_slots_array(&r, slots, DIJUN_BTF_MAX_SLOTS, &slot_count);
        } else {
            parse_rc = DIJUN_BTF_ERR_BADMSG;
        }
        if (parse_rc != 0) {
            goto parse_done;
        }
    }
    btf_j_skip_ws(&r);
    if (r.pos != r.len || op[0] == '\0') {
        parse_rc = DIJUN_BTF_ERR_BADMSG;
    }

parse_done:
    if (parse_rc != 0) {
        if (slots) {
            dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
            free(slots);
        }
        pthread_mutex_lock(&ctx->lock);
        btf_log_locked(ctx, "bad_msg", (uint32_t)peer_uid, parse_rc);
        pthread_mutex_unlock(&ctx->lock);
        (void)btf_fmt_err(rsp_buf, rsp_cap, rsp_len_out, parse_rc);
        return parse_rc;
    }

    if (has_claimed_uid && claimed_uid != (uint32_t)peer_uid) {
        if (slots) {
            dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
            free(slots);
        }
        pthread_mutex_lock(&ctx->lock);
        ctx->last_error = DIJUN_BTF_ERR_PERM;
        btf_log_locked(ctx, "uid_spoof", (uint32_t)peer_uid, DIJUN_BTF_ERR_PERM);
        pthread_mutex_unlock(&ctx->lock);
        (void)btf_fmt_err(rsp_buf, rsp_cap, rsp_len_out, DIJUN_BTF_ERR_PERM);
        return DIJUN_BTF_ERR_PERM;
    }

    /* Strict per-op field allowlist (rejects unrelated extraneous fields) */
    uint32_t extra_mask = seen & ~((1U << 0) | (1U << 1));
    uint32_t allowed_mask = 0U;
    if (strcmp(op, "status") == 0 || strcmp(op, "audit") == 0 ||
        strcmp(op, "boot_clear") == 0 || strcmp(op, "revoke") == 0 ||
        strcmp(op, "stop_daemon") == 0) {
        allowed_mask = 0U;
    } else if (strcmp(op, "configure") == 0) {
        allowed_mask = (1U << 2) | (1U << 3) | (1U << 4) | (1U << 5) | (1U << 6);
    } else if (strcmp(op, "load_slots") == 0) {
        allowed_mask = (1U << 9);
    } else if (strcmp(op, "commit_shutdown") == 0) {
        allowed_mask = (1U << 7);
    } else if (strcmp(op, "check_path") == 0) {
        allowed_mask = (1U << 8);
    } else {
        if (slots) {
            dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
            free(slots);
        }
        (void)btf_fmt_err(rsp_buf, rsp_cap, rsp_len_out, DIJUN_BTF_ERR_INVAL);
        return DIJUN_BTF_ERR_INVAL;
    }
    if ((extra_mask & ~allowed_mask) != 0U) {
        if (slots) {
            dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
            free(slots);
        }
        pthread_mutex_lock(&ctx->lock);
        btf_log_locked(ctx, "bad_msg", (uint32_t)peer_uid, DIJUN_BTF_ERR_BADMSG);
        pthread_mutex_unlock(&ctx->lock);
        (void)btf_fmt_err(rsp_buf, rsp_cap, rsp_len_out, DIJUN_BTF_ERR_BADMSG);
        return DIJUN_BTF_ERR_BADMSG;
    }

    int op_rc = DIJUN_BTF_OK;
    if (strcmp(op, "status") == 0) {
        dijun_btf_status_t st;
        op_rc = dijun_btf_get_status(ctx, &st);
        if (op_rc == 0) {
            int n = snprintf(rsp_buf, rsp_cap,
                             "{\"ok\":true,\"rc\":0,\"state\":\"%s\",\"enabled\":%s,"
                             "\"hci_profile_verified\":%s,\"clock_rollback\":%s,"
                             "\"persist_frp_blocked\":%u,\"staged_slots\":%u,"
                             "\"committed_slots\":%u,\"rotation_period_sec\":%u,"
                             "\"tx_power_dbm\":%d,\"adv_interval_ms\":%u,"
                             "\"battery_reserve_pct\":%u,\"max_armed_duration_sec\":%u,"
                             "\"commit_seq\":%llu,\"revoke_seq\":%llu,"
                             "\"hwm_mono_ms\":%llu,\"last_error\":%d,\"audit_count\":%u}",
                             dijun_btf_state_name(st.state),
                             st.enabled ? "true" : "false",
                             st.hci_profile_verified ? "true" : "false",
                             st.clock_rollback_detected ? "true" : "false",
                             (unsigned int)st.persist_frp_blocked_cnt,
                             st.staged_slot_count,
                             st.committed_slot_count,
                             st.rotation_period_sec,
                             st.tx_power_dbm,
                             st.adv_interval_ms,
                             st.battery_reserve_pct,
                             st.max_armed_duration_sec,
                             (unsigned long long)st.commit_seq,
                             (unsigned long long)st.revoke_seq,
                             (unsigned long long)st.hwm_mono_ms,
                             st.last_error,
                             st.audit_count);
            if (n < 0 || (size_t)n >= rsp_cap) op_rc = DIJUN_BTF_ERR_NAMETOOLONG;
            else if (rsp_len_out) *rsp_len_out = (size_t)n;
        }
    } else if (strcmp(op, "configure") == 0) {
        btf_cfg_patch_t patch;
        memset(&patch, 0, sizeof(patch));
        patch.has_enabled   = (uint8_t)(has_enabled ? 1U : 0U);
        patch.enabled       = enabled;
        patch.has_rot       = (uint8_t)(has_rot ? 1U : 0U);
        patch.rot           = rot;
        patch.has_tx        = (uint8_t)(has_tx ? 1U : 0U);
        patch.tx_dbm        = tx_dbm;
        patch.has_adv       = (uint8_t)(has_adv ? 1U : 0U);
        patch.adv_ms        = adv_ms;
        patch.has_max_armed = (uint8_t)(has_max_armed ? 1U : 0U);
        patch.max_armed     = max_armed;
        uint8_t out_en = 0U;
        uint32_t out_rot = 0U;
        op_rc = btf_configure_patch(ctx, &patch, (uint32_t)peer_uid, &out_en, &out_rot);
        if (op_rc == 0) {
            int n = snprintf(rsp_buf, rsp_cap,
                             "{\"ok\":true,\"rc\":0,\"enabled\":%s,\"rotation_period_sec\":%u}",
                             out_en ? "true" : "false", out_rot);
            if (n < 0 || (size_t)n >= rsp_cap) op_rc = DIJUN_BTF_ERR_NAMETOOLONG;
            else if (rsp_len_out) *rsp_len_out = (size_t)n;
        }
    } else if (strcmp(op, "load_slots") == 0) {
        if (!slots || slot_count == 0U) {
            op_rc = DIJUN_BTF_ERR_INVAL;
        } else {
            op_rc = dijun_btf_load_slots(ctx, slots, slot_count, (uint32_t)peer_uid);
        }
        if (op_rc == 0) {
            int n = snprintf(rsp_buf, rsp_cap,
                             "{\"ok\":true,\"rc\":0,\"staged_slots\":%zu}", slot_count);
            if (n < 0 || (size_t)n >= rsp_cap) op_rc = DIJUN_BTF_ERR_NAMETOOLONG;
            else if (rsp_len_out) *rsp_len_out = (size_t)n;
        }
    } else if (strcmp(op, "commit_shutdown") == 0) {
        uint32_t b = has_batt ? batt_pct : 100U;
        op_rc = dijun_btf_commit_pre_shutdown(ctx, b, (uint32_t)peer_uid);
        if (op_rc == 0) {
            dijun_btf_status_t st;
            (void)dijun_btf_get_status(ctx, &st);
            int n = snprintf(rsp_buf, rsp_cap,
                             "{\"ok\":true,\"rc\":0,\"state\":\"%s\",\"committed_slots\":%u,\"commit_seq\":%llu}",
                             dijun_btf_state_name(st.state),
                             st.committed_slot_count,
                             (unsigned long long)st.commit_seq);
            if (n < 0 || (size_t)n >= rsp_cap) op_rc = DIJUN_BTF_ERR_NAMETOOLONG;
            else if (rsp_len_out) *rsp_len_out = (size_t)n;
        }
    } else if (strcmp(op, "boot_clear") == 0) {
        op_rc = dijun_btf_boot_clear(ctx, (uint32_t)peer_uid);
        if (op_rc == 0) {
            int n = snprintf(rsp_buf, rsp_cap, "{\"ok\":true,\"rc\":0,\"action\":\"boot_clear\"}");
            if (n < 0 || (size_t)n >= rsp_cap) op_rc = DIJUN_BTF_ERR_NAMETOOLONG;
            else if (rsp_len_out) *rsp_len_out = (size_t)n;
        }
    } else if (strcmp(op, "revoke") == 0) {
        op_rc = dijun_btf_revoke(ctx, (uint32_t)peer_uid);
        if (op_rc == 0) {
            int n = snprintf(rsp_buf, rsp_cap, "{\"ok\":true,\"rc\":0,\"action\":\"revoke\"}");
            if (n < 0 || (size_t)n >= rsp_cap) op_rc = DIJUN_BTF_ERR_NAMETOOLONG;
            else if (rsp_len_out) *rsp_len_out = (size_t)n;
        }
    } else if (strcmp(op, "check_path") == 0) {
        if (!has_path) {
            op_rc = DIJUN_BTF_ERR_INVAL;
        } else {
            op_rc = dijun_btf_validate_safe_path(path_arg, 1);
            if (op_rc != 0) {
                pthread_mutex_lock(&ctx->lock);
                if (ctx->persist_frp_blocked_cnt < UINT8_MAX) {
                    ctx->persist_frp_blocked_cnt++;
                }
                ctx->last_error = op_rc;
                btf_log_locked(ctx, "path_blocked", (uint32_t)peer_uid, op_rc);
                pthread_mutex_unlock(&ctx->lock);
            } else {
                int n = snprintf(rsp_buf, rsp_cap, "{\"ok\":true,\"rc\":0,\"safe\":true}");
                if (n < 0 || (size_t)n >= rsp_cap) op_rc = DIJUN_BTF_ERR_NAMETOOLONG;
                else if (rsp_len_out) *rsp_len_out = (size_t)n;
            }
        }
    } else if (strcmp(op, "audit") == 0) {
        dijun_btf_audit_entry_t entries[DIJUN_BTF_AUDIT_CAP];
        size_t cnt = 0U;
        op_rc = dijun_btf_get_audit(ctx, entries, DIJUN_BTF_AUDIT_CAP, &cnt);
        if (op_rc == 0) {
            size_t pos = 0U;
            int n = snprintf(rsp_buf, rsp_cap, "{\"ok\":true,\"rc\":0,\"entries\":[");
            if (n < 0 || (size_t)n >= rsp_cap) { op_rc = DIJUN_BTF_ERR_NAMETOOLONG; }
            else {
                pos = (size_t)n;
                for (size_t i = 0U; i < cnt; ++i) {
                    n = snprintf(rsp_buf + pos, rsp_cap - pos,
                                 "%s{\"evt\":\"%s\",\"uid\":%u,\"rc\":%d,\"state\":\"%s\",\"ms\":%llu}",
                                 (i == 0U) ? "" : ",",
                                 entries[i].event,
                                 entries[i].uid,
                                 entries[i].rc,
                                 dijun_btf_state_name((dijun_btf_state_t)entries[i].state),
                                 (unsigned long long)entries[i].mono_ms);
                    if (n < 0 || (size_t)n >= rsp_cap - pos) {
                        op_rc = DIJUN_BTF_ERR_NAMETOOLONG;
                        break;
                    }
                    pos += (size_t)n;
                }
                if (op_rc == 0) {
                    if (pos + 3U >= rsp_cap) {
                        op_rc = DIJUN_BTF_ERR_NAMETOOLONG;
                    } else {
                        rsp_buf[pos++] = ']';
                        rsp_buf[pos++] = '}';
                        rsp_buf[pos] = '\0';
                        if (rsp_len_out) *rsp_len_out = pos;
                    }
                }
            }
        }
    } else if (strcmp(op, "stop_daemon") == 0) {
        if (stop_requested_out) {
            *stop_requested_out = 1;
        }
        dijun_btf_server_request_stop(ctx);
        int n = snprintf(rsp_buf, rsp_cap, "{\"ok\":true,\"rc\":0,\"stopping\":true}");
        if (n < 0 || (size_t)n >= rsp_cap) op_rc = DIJUN_BTF_ERR_NAMETOOLONG;
        else if (rsp_len_out) *rsp_len_out = (size_t)n;
    } else {
        op_rc = DIJUN_BTF_ERR_INVAL;
    }

    if (slots) {
        dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
        free(slots);
    }
    if (op_rc != 0) {
        (void)btf_fmt_err(rsp_buf, rsp_cap, rsp_len_out, op_rc);
    }
    return op_rc;
}

/* ============================================================================
 * Framed AF_UNIX server & non-blocking client
 * ============================================================================ */

static int btf_fetch_peer_cred(dijun_btf_ctx_t *ctx, int cfd, dijun_btf_peer_cred_t *out)
{
#if defined(DIJUN_BTF_TEST_HOOKS) && !defined(__OHOS__)
    if (ctx && ctx->peer_auth_ops && ctx->peer_auth_ops->get_peercred) {
        return ctx->peer_auth_ops->get_peercred(ctx->peer_auth_ops->user_ctx, cfd, out);
    }
#endif
    (void)ctx;
    struct ucred cred;
    socklen_t clen = (socklen_t)sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
        return -errno;
    }
    if (clen != (socklen_t)sizeof(cred) || cred.pid <= 0 || cred.uid == (uid_t)-1) {
        return DIJUN_BTF_ERR_ACCES;
    }
    out->pid = cred.pid;
    out->uid = cred.uid;
    out->gid = cred.gid;
    return DIJUN_BTF_OK;
}

int dijun_btf_server_open(dijun_btf_ctx_t *ctx)
{
    if (!ctx) {
        return DIJUN_BTF_ERR_INVAL;
    }
    struct sockaddr_un sun;
    int rc = btf_fill_sockaddr_un(ctx->sock_path, &sun);
    if (rc != 0) {
        return rc;
    }
    pthread_mutex_lock(&ctx->lock);
    if (ctx->listen_fd >= 0) {
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_BTF_OK;
    }
    pthread_mutex_unlock(&ctx->lock);

    /* Use AF_UNIX socketpair instead of pipe() so zero fifo_file SELinux rule is required */
    int sp[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) {
        return -errno;
    }
    if (btf_set_nonblock_cloexec(sp[0]) != 0 || btf_set_nonblock_cloexec(sp[1]) != 0) {
        int e = -errno;
        btf_ipc_close_fd(&sp[0]);
        btf_ipc_close_fd(&sp[1]);
        return e;
    }

    /* Check OHOS init ondemand socket activation env */
    const char *env_fd = getenv("OHOS_SOCKET_dijun_bt_finder_beacon.v1");
    if (env_fd && env_fd[0] != '\0') {
        char *endp = NULL;
        long afd = strtol(env_fd, &endp, 10);
        if (endp && *endp == '\0' && afd >= 3L && afd <= 65535L) {
            struct stat sst;
            int sopt = 0;
            socklen_t slen = (socklen_t)sizeof(sopt);
            if (fstat((int)afd, &sst) == 0 && S_ISSOCK(sst.st_mode) &&
                getsockopt((int)afd, SOL_SOCKET, SO_TYPE, &sopt, &slen) == 0 &&
                sopt == SOCK_STREAM) {
                struct sockaddr_un gsun;
                socklen_t glen = (socklen_t)sizeof(gsun);
                memset(&gsun, 0, sizeof(gsun));
                int path_ok = 0;
                if (getsockname((int)afd, (struct sockaddr *)&gsun, &glen) == 0 &&
                    gsun.sun_family == AF_UNIX &&
                    (gsun.sun_path[0] == '\0' || strcmp(gsun.sun_path, ctx->sock_path) == 0)) {
                    path_ok = 1;
                }
                if (path_ok && btf_set_nonblock_cloexec((int)afd) == 0) {
                    int is_listening = 0;
                    socklen_t llen = (socklen_t)sizeof(is_listening);
                    if (getsockopt((int)afd, SOL_SOCKET, SO_ACCEPTCONN, &is_listening, &llen) == 0) {
                        if (!is_listening && listen((int)afd, 8) != 0) {
                            int e = -errno;
                            btf_ipc_close_fd(&sp[0]);
                            btf_ipc_close_fd(&sp[1]);
                            return e;
                        }
                        pthread_mutex_lock(&ctx->lock);
                        ctx->listen_fd = (int)afd;
                        ctx->stop_pipe[0] = sp[0];
                        ctx->stop_pipe[1] = sp[1];
                        ctx->sock_bound_by_us = 0;
                        ctx->idle_timeout_ms = ctx->policy.enabled ? -1 : 5000;
                        __atomic_store_n(&ctx->stop_requested, 0, __ATOMIC_RELEASE);
                        __atomic_store_n(&ctx->stop_pipe_wr, sp[1], __ATOMIC_RELEASE);
                        pthread_mutex_unlock(&ctx->lock);
                        return DIJUN_BTF_OK;
                    }
                }
            }
        }
    }

    char parent[DIJUN_BTF_MAX_PATH_BYTES];
    char base[DIJUN_BTF_MAX_PATH_BYTES];
    rc = btf_split_parent_base(ctx->sock_path, parent, sizeof(parent), base, sizeof(base));
    if (rc != 0) {
        btf_ipc_close_fd(&sp[0]);
        btf_ipc_close_fd(&sp[1]);
        return rc;
    }
    int dirfd = -1;
    rc = btf_open_dir_nofollow(parent, &dirfd);
    if (rc != 0) {
        btf_ipc_close_fd(&sp[0]);
        btf_ipc_close_fd(&sp[1]);
        return rc;
    }
    struct stat d1, d2, d3;
    if (fstat(dirfd, &d1) != 0) {
        int e = errno;
        btf_ipc_close_fd(&sp[0]);
        btf_ipc_close_fd(&sp[1]);
        btf_ipc_close_fd(&dirfd);
        return -e;
    }

    struct stat lst;
    if (fstatat(dirfd, base, &lst, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISSOCK(lst.st_mode)) {
            btf_ipc_close_fd(&sp[0]);
            btf_ipc_close_fd(&sp[1]);
            btf_ipc_close_fd(&dirfd);
            return DIJUN_BTF_ERR_PERM;
        }
        if (unlinkat(dirfd, base, 0) != 0) {
            int e = -errno;
            btf_ipc_close_fd(&sp[0]);
            btf_ipc_close_fd(&sp[1]);
            btf_ipc_close_fd(&dirfd);
            return e;
        }
    }

    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) {
        int e = -errno;
        btf_ipc_close_fd(&sp[0]);
        btf_ipc_close_fd(&sp[1]);
        btf_ipc_close_fd(&dirfd);
        return e;
    }
    if (btf_set_nonblock_cloexec(lfd) != 0) {
        int e = -errno;
        btf_ipc_close_fd(&lfd);
        btf_ipc_close_fd(&sp[0]);
        btf_ipc_close_fd(&sp[1]);
        btf_ipc_close_fd(&dirfd);
        return e;
    }

    if (stat(parent, &d2) != 0 || d1.st_dev != d2.st_dev || d1.st_ino != d2.st_ino) {
        btf_ipc_close_fd(&lfd);
        btf_ipc_close_fd(&sp[0]);
        btf_ipc_close_fd(&sp[1]);
        btf_ipc_close_fd(&dirfd);
        return DIJUN_BTF_ERR_PERM;
    }

    mode_t old_mask = umask(0077);
    int brc = bind(lfd, (const struct sockaddr *)&sun, (socklen_t)sizeof(sun));
    int berr = errno;
    (void)umask(old_mask);
    if (brc != 0) {
        btf_ipc_close_fd(&lfd);
        btf_ipc_close_fd(&sp[0]);
        btf_ipc_close_fd(&sp[1]);
        btf_ipc_close_fd(&dirfd);
        return -berr;
    }
    if (stat(parent, &d3) != 0 || d1.st_dev != d3.st_dev || d1.st_ino != d3.st_ino) {
        btf_ipc_close_fd(&lfd);
        btf_ipc_close_fd(&sp[0]);
        btf_ipc_close_fd(&sp[1]);
        (void)unlinkat(dirfd, base, 0);
        btf_ipc_close_fd(&dirfd);
        return DIJUN_BTF_ERR_PERM;
    }
    btf_ipc_close_fd(&dirfd);
    if (listen(lfd, 8) != 0) {
        int e = -errno;
        btf_ipc_close_fd(&lfd);
        btf_ipc_close_fd(&sp[0]);
        btf_ipc_close_fd(&sp[1]);
        (void)unlink(ctx->sock_path);
        return e;
    }

    pthread_mutex_lock(&ctx->lock);
    ctx->listen_fd = lfd;
    ctx->stop_pipe[0] = sp[0];
    ctx->stop_pipe[1] = sp[1];
    ctx->sock_bound_by_us = 1;
    __atomic_store_n(&ctx->stop_requested, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->stop_pipe_wr, sp[1], __ATOMIC_RELEASE);
    pthread_mutex_unlock(&ctx->lock);
    return DIJUN_BTF_OK;
}

void dijun_btf_server_request_stop(dijun_btf_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    __atomic_store_n(&ctx->stop_requested, 1, __ATOMIC_RELEASE);
    __atomic_fetch_add(&ctx->stop_inflight, 1, __ATOMIC_ACQ_REL);
    int wfd = __atomic_load_n(&ctx->stop_pipe_wr, __ATOMIC_ACQUIRE);
    if (wfd >= 0) {
        uint8_t b = 1U;
        ssize_t wr = send(wfd, &b, 1U, MSG_NOSIGNAL);
        (void)wr;
    }
    __atomic_fetch_sub(&ctx->stop_inflight, 1, __ATOMIC_ACQ_REL);
}

void dijun_btf_server_close(dijun_btf_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    __atomic_store_n(&ctx->stop_requested, 1, __ATOMIC_RELEASE);
    int wfd = __atomic_exchange_n(&ctx->stop_pipe_wr, -1, __ATOMIC_ACQ_REL);
    while (__atomic_load_n(&ctx->stop_inflight, __ATOMIC_ACQUIRE) != 0) {
        struct timespec ts = { 0, 100000L };
        (void)nanosleep(&ts, NULL);
    }
    pthread_mutex_lock(&ctx->lock);
    int lfd = ctx->listen_fd;
    int rfd = ctx->stop_pipe[0];
    int sp1 = ctx->stop_pipe[1];
    int bound = ctx->sock_bound_by_us;
    ctx->listen_fd = -1;
    ctx->stop_pipe[0] = -1;
    ctx->stop_pipe[1] = -1;
    ctx->sock_bound_by_us = 0;
    pthread_mutex_unlock(&ctx->lock);

    if (wfd < 0) {
        wfd = sp1;
    }
    /* Close write end strictly before read end so request_stop never triggers SIGPIPE */
    btf_ipc_close_fd(&wfd);
    btf_ipc_close_fd(&rfd);
    btf_ipc_close_fd(&lfd);
    if (bound && ctx->sock_path[0] != '\0') {
        (void)unlink(ctx->sock_path);
    }
}

static void btf_handle_client(dijun_btf_ctx_t *ctx, int cfd, int stop_fd)
{
    if (btf_set_nonblock_cloexec(cfd) != 0) {
        return;
    }
    uint64_t deadline = dijun_btf_sat_add_u64(btf_ipc_mono_ms(), DIJUN_BTF_IPC_TIMEOUT_DEF_MS);
    dijun_btf_peer_cred_t cred;
    memset(&cred, 0, sizeof(cred));
    int crc = btf_fetch_peer_cred(ctx, cfd, &cred);
    if (crc != 0 || !dijun_btf_is_uid_allowed(ctx, cred.uid)) {
        char rsp[128];
        size_t rlen = 0U;
        int err_rc = (crc != 0) ? crc : DIJUN_BTF_ERR_ACCES;
        pthread_mutex_lock(&ctx->lock);
        btf_log_locked(ctx, "uid_denied", (uint32_t)cred.uid, err_rc);
        pthread_mutex_unlock(&ctx->lock);
        if (btf_fmt_err(rsp, sizeof(rsp), &rlen, err_rc) == 0) {
            (void)btf_send_frame(cfd, rsp, rlen, deadline, stop_fd, &ctx->stop_requested);
        }
        return;
    }

    char *req = (char *)calloc(1U, DIJUN_BTF_IPC_MAX_MSG_BYTES + 1U);
    char *rsp = (char *)calloc(1U, DIJUN_BTF_IPC_MAX_MSG_BYTES + 1U);
    if (!req || !rsp) {
        if (req) free(req);
        if (rsp) free(rsp);
        return;
    }
    size_t req_len = 0U, rsp_len = 0U;
    int rc = btf_recv_frame(cfd, req, DIJUN_BTF_IPC_MAX_MSG_BYTES + 1U, &req_len,
                            deadline, stop_fd, &ctx->stop_requested);
    if (rc == 0) {
        int stop_now = 0;
        (void)dijun_btf_handle_json(ctx, req, req_len, cred.uid, cred.pid,
                                    rsp, DIJUN_BTF_IPC_MAX_MSG_BYTES + 1U, &rsp_len, &stop_now);
        (void)btf_send_frame(cfd, rsp, rsp_len, deadline,
                             stop_now ? -1 : stop_fd,
                             stop_now ? NULL : &ctx->stop_requested);
    } else if (!__atomic_load_n(&ctx->stop_requested, __ATOMIC_ACQUIRE) &&
               btf_fmt_err(rsp, DIJUN_BTF_IPC_MAX_MSG_BYTES + 1U, &rsp_len, rc) == 0) {
        (void)btf_send_frame(cfd, rsp, rsp_len, deadline, stop_fd, &ctx->stop_requested);
    }
    dijun_btf_secure_zero(req, DIJUN_BTF_IPC_MAX_MSG_BYTES + 1U);
    dijun_btf_secure_zero(rsp, DIJUN_BTF_IPC_MAX_MSG_BYTES + 1U);
    free(req);
    free(rsp);
}

int dijun_btf_server_run(dijun_btf_ctx_t *ctx)
{
    if (!ctx) {
        return DIJUN_BTF_ERR_INVAL;
    }
    int lfd = -1;
    int sfd = -1;
    pthread_mutex_lock(&ctx->lock);
    lfd = ctx->listen_fd;
    sfd = ctx->stop_pipe[0];
    pthread_mutex_unlock(&ctx->lock);
    if (lfd < 0 || sfd < 0) {
        return DIJUN_BTF_ERR_STATE;
    }

    while (!__atomic_load_n(&ctx->stop_requested, __ATOMIC_ACQUIRE)) {
        int eff_idle_ms = -1;
        pthread_mutex_lock(&ctx->lock);
        if (ctx->idle_timeout_ms > 0 &&
            !ctx->policy.enabled &&
            ctx->state == DIJUN_BTF_STATE_DISABLED) {
            eff_idle_ms = ctx->idle_timeout_ms;
        }
        pthread_mutex_unlock(&ctx->lock);

        struct pollfd pfds[2];
        pfds[0].fd = lfd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = sfd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int pr = poll(pfds, 2, eff_idle_ms); /* Zero-wakeup idle when enabled/loaded/armed */
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (pr == 0) {
            int should_exit = 0;
            pthread_mutex_lock(&ctx->lock);
            should_exit = (ctx->idle_timeout_ms > 0 &&
                           !ctx->policy.enabled &&
                           ctx->state == DIJUN_BTF_STATE_DISABLED);
            pthread_mutex_unlock(&ctx->lock);
            if (should_exit) {
                break;
            }
            continue;
        }
        if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
            uint8_t drain[32];
            while (read(sfd, drain, sizeof(drain)) > 0) {}
            break;
        }
        if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            return DIJUN_BTF_ERR_IO;
        }
        if (pfds[0].revents & POLLIN) {
            for (;;) {
                if (__atomic_load_n(&ctx->stop_requested, __ATOMIC_ACQUIRE)) {
                    break;
                }
                int cfd = accept(lfd, NULL, NULL);
                if (cfd < 0) {
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    return -errno;
                }
                btf_handle_client(ctx, cfd, sfd);
                btf_ipc_close_fd(&cfd);
            }
        }
    }
    return DIJUN_BTF_OK;
}

#if defined(DIJUN_BTF_TEST_HOOKS) && !defined(__OHOS__)
void dijun_btf_test_set_idle_timeout_ms(dijun_btf_ctx_t *ctx, int idle_ms)
{
    if (!ctx) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    ctx->idle_timeout_ms = (idle_ms > 0) ? idle_ms : -1;
    pthread_mutex_unlock(&ctx->lock);
}
#endif

int dijun_btf_ipc_call(const char *sock_path,
                       const char *req_json,
                       size_t req_len,
                       char *rsp_buf,
                       size_t rsp_cap,
                       size_t *rsp_len_out,
                       uint32_t timeout_ms)
{
    if (!sock_path || !req_json || !rsp_buf || rsp_cap < 32U ||
        req_len == 0U || req_len > DIJUN_BTF_IPC_MAX_MSG_BYTES) {
        return DIJUN_BTF_ERR_INVAL;
    }
    if (timeout_ms < DIJUN_BTF_IPC_TIMEOUT_MIN_MS) timeout_ms = DIJUN_BTF_IPC_TIMEOUT_MIN_MS;
    if (timeout_ms > DIJUN_BTF_IPC_TIMEOUT_MAX_MS) timeout_ms = DIJUN_BTF_IPC_TIMEOUT_MAX_MS;

    struct sockaddr_un sun;
    int rc = btf_fill_sockaddr_un(sock_path, &sun);
    if (rc != 0) {
        return rc;
    }

    uint64_t deadline = dijun_btf_sat_add_u64(btf_ipc_mono_ms(), timeout_ms);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -errno;
    }
    rc = btf_set_nonblock_cloexec(fd);
    if (rc != 0) {
        goto out;
    }

    uint32_t backoff_ms = 10U;
    for (;;) {
        int crc = connect(fd, (const struct sockaddr *)&sun, (socklen_t)sizeof(sun));
        if (crc == 0) {
            break;
        }
        int e = errno;
        if (e == EINTR) {
            continue;
        }
        if (e == EINPROGRESS) {
            int pr = 0;
            for (;;) {
                int rem = btf_remaining_ms(deadline);
                if (rem <= 0) {
                    rc = DIJUN_BTF_ERR_TIMEDOUT;
                    goto out;
                }
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = POLLOUT;
                pfd.revents = 0;
                pr = poll(&pfd, 1, rem);
                if (pr < 0 && errno == EINTR) {
                    continue;
                }
                break;
            }
            if (pr <= 0) {
                rc = (pr == 0) ? DIJUN_BTF_ERR_TIMEDOUT : -errno;
                goto out;
            }
            int so_err = 0;
            socklen_t slen = (socklen_t)sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0) {
                rc = -errno;
                goto out;
            }
            if (so_err != 0) {
                rc = -so_err;
                goto out;
            }
            break;
        }
        if (e == EAGAIN || e == EWOULDBLOCK) {
            int rem = btf_remaining_ms(deadline);
            if (rem <= 0) {
                rc = DIJUN_BTF_ERR_TIMEDOUT;
                goto out;
            }
            uint32_t wait = (backoff_ms < (uint32_t)rem) ? backoff_ms : (uint32_t)rem;
            (void)btf_sleep_ms(wait);
            if (backoff_ms < 80U) {
                backoff_ms *= 2U;
            }
            continue;
        }
        rc = -e;
        goto out;
    }

    /* Confirm kernel peer association via getpeername() without stale errno */
    struct sockaddr_un peer;
    socklen_t peer_len = (socklen_t)sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    if (getpeername(fd, (struct sockaddr *)&peer, &peer_len) != 0) {
        int gerr = errno;
        rc = (gerr != 0) ? -gerr : DIJUN_BTF_ERR_CONNREFUSED;
        goto out;
    }
    if (peer.sun_family != AF_UNIX) {
        rc = DIJUN_BTF_ERR_CONNREFUSED;
        goto out;
    }

    rc = btf_send_frame(fd, req_json, req_len, deadline, -1, NULL);
    if (rc != 0) {
        goto out;
    }
    rc = btf_recv_frame(fd, rsp_buf, rsp_cap, rsp_len_out, deadline, -1, NULL);

out:
    btf_ipc_close_fd(&fd);
    return rc;
}
