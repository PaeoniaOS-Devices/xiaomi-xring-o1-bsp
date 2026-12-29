/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cam_ext_ctrl_uds.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

namespace {

uint64_t ext_mono_us() noexcept
{
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000L);
}

void ext_copy_str(char *dst, size_t cap, const char *src) noexcept
{
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
}

bool ext_is_valid_hald8_color_style(uint32_t v) noexcept
{
    return (v <= 3u) || (v == 0xFFu);
}

bool ext_is_valid_master_lens_mm(uint32_t v) noexcept
{
    return (v == 0u) || (v == 35u) || (v == 50u) || (v == 75u) || (v == 90u);
}

void ext_refresh_derived_fps_fields(struct dijun_cam_ext_state *st) noexcept
{
    if (!st) return;
    switch (st->hfr_slmt_mode) {
    case 1u: /* Native 120fps */
        st->ai_interpolated_flag = 0u;
        st->native_fps_hint = 120u;
        st->output_fps_hint = 120u;
        break;
    case 2u: /* Native 240fps */
        st->ai_interpolated_flag = 0u;
        st->native_fps_hint = 240u;
        st->output_fps_hint = 240u;
        break;
    case 3u: /* 240fps sensor readout + SLMT AI 4x -> 960fps (NEVER claim native 960fps!) */
        st->ai_interpolated_flag = 1u;
        st->native_fps_hint = 240u;
        st->output_fps_hint = 960u;
        break;
    default: /* Off */
        st->ai_interpolated_flag = 0u;
        st->native_fps_hint = 0u;
        st->output_fps_hint = 0u;
        break;
    }
}

int ext_open_parent_nofollow(const char *abs_path, int *parent_fd_out, char *leaf_out, size_t leaf_cap) noexcept
{
    if (!abs_path || !parent_fd_out || !leaf_out || leaf_cap < 2u) return -EINVAL;
    *parent_fd_out = -1;
    leaf_out[0] = '\0';
    if (!dijun_cam_ext_validate_abs_path(abs_path, PATH_MAX)) return -EINVAL;

    int cur_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cur_fd < 0) return -errno;

    const char *p = abs_path + 1;
    for (;;) {
        const char *slash = strchr(p, '/');
        if (!slash) {
            size_t llen = strlen(p);
            if (llen == 0u || llen >= leaf_cap) {
                close(cur_fd);
                return -ENAMETOOLONG;
            }
            memcpy(leaf_out, p, llen + 1u);
            *parent_fd_out = cur_fd;
            return 0;
        }
        const size_t seg_len = static_cast<size_t>(slash - p);
        char seg[256];
        if (seg_len == 0u || seg_len >= sizeof(seg)) {
            close(cur_fd);
            return -EINVAL;
        }
        memcpy(seg, p, seg_len);
        seg[seg_len] = '\0';
        int next_fd = openat(cur_fd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            int err = -errno;
            if (err == -ENOTDIR) {
                struct stat st{};
                if (fstatat(cur_fd, seg, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode)) {
                    err = -ELOOP;
                }
            }
            close(cur_fd);
            return err;
        }
        close(cur_fd);
        cur_fd = next_fd;
        p = slash + 1;
    }
}

int ext_send_seqpacket(
    int fd,
    const struct dijun_cam_ext_hdr &hdr,
    const void *payload,
    uint32_t payload_len) noexcept
{
    if (fd < 0 || payload_len > DIJUN_CAM_EXT_MAX_PAYLOAD || (payload_len > 0u && !payload)) {
        return -EINVAL;
    }
    struct iovec iov[2];
    iov[0].iov_base = const_cast<struct dijun_cam_ext_hdr *>(&hdr);
    iov[0].iov_len = sizeof(hdr);
    iov[1].iov_base = const_cast<void *>(payload);
    iov[1].iov_len = payload_len;

    struct msghdr msg{};
    msg.msg_iov = iov;
    msg.msg_iovlen = (payload_len > 0u) ? 2u : 1u;

    ssize_t sent = -1;
    do {
        sent = sendmsg(fd, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) return -errno;
    if (static_cast<size_t>(sent) != sizeof(hdr) + static_cast<size_t>(payload_len)) return -EIO;
    return 0;
}

int ext_recv_seqpacket(
    int fd,
    struct dijun_cam_ext_hdr *hdr_out,
    uint8_t *payload_out,
    size_t payload_cap,
    bool nonblock,
    uint32_t *unexpected_fds_closed_out) noexcept
{
    if (unexpected_fds_closed_out) *unexpected_fds_closed_out = 0u;
    if (fd < 0 || !hdr_out) return -EINVAL;

    uint8_t frame[sizeof(struct dijun_cam_ext_hdr) + DIJUN_CAM_EXT_MAX_PAYLOAD];
    struct iovec iov{};
    iov.iov_base = frame;
    iov.iov_len = sizeof(frame);

    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * 8u)];
    } cmsg_u{};

    struct msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1u;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    const int rflags = MSG_CMSG_CLOEXEC | MSG_TRUNC | (nonblock ? MSG_DONTWAIT : 0);
    ssize_t n = -1;
    do {
        n = recvmsg(fd, &msg, rflags);
    } while (n < 0 && errno == EINTR);

    /* Close any unexpected SCM_RIGHTS FDs immediately to enforce fd_delta == 0 and prevent FD flooding */
    if (n > 0) {
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#endif
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(&msg, cm)) {
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                const size_t data_len = static_cast<size_t>(cm->cmsg_len - CMSG_LEN(0));
                const size_t cnt = data_len / sizeof(int);
                const int *fds = reinterpret_cast<const int *>(CMSG_DATA(cm));
                for (size_t i = 0u; i < cnt; ++i) {
                    if (fds[i] >= 0) {
                        close(fds[i]);
                        if (unexpected_fds_closed_out) ++(*unexpected_fds_closed_out);
                    }
                }
            }
        }
    }

    if (n < 0) return -errno;
    if (n == 0) return -ECONNRESET;
    if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 ||
        static_cast<size_t>(n) < sizeof(struct dijun_cam_ext_hdr)) {
        return -EMSGSIZE;
    }

    struct dijun_cam_ext_hdr h{};
    memcpy(&h, frame, sizeof(h));
    if (h.magic != DIJUN_CAM_EXT_MAGIC ||
        h.version != DIJUN_CAM_EXT_VERSION ||
        h.payload_len > DIJUN_CAM_EXT_MAX_PAYLOAD ||
        static_cast<size_t>(n) != sizeof(h) + static_cast<size_t>(h.payload_len)) {
        return -EBADMSG;
    }
    if (h.payload_len > 0u) {
        if (!payload_out || h.payload_len > payload_cap) return -ENOBUFS;
        memcpy(payload_out, frame + sizeof(h), h.payload_len);
    }
    *hdr_out = h;
    return 0;
}

bool ext_selinux_ctx_matches(const char *actual, const char *expected) noexcept
{
    if (!actual || !expected || expected[0] == '\0') return false;
    const size_t elen = strlen(expected);
    if (strncmp(actual, expected, elen) != 0) return false;
    /* Allow exact match ("u:r:com_huawei_hmos_camera_hap:s0") or MLS categories (":c0,c1...") */
    return (actual[elen] == '\0' || actual[elen] == ':');
}

int ext_default_resolve_peer_identity(
    int client_fd,
    uid_t uid,
    gid_t gid,
    pid_t pid,
    char *selinux_ctx_out,
    size_t selinux_ctx_cap,
    char *cmdline_out,
    size_t cmdline_cap,
    void *ctx) noexcept
{
    (void)uid;
    (void)gid;
    (void)ctx;
    if (client_fd < 0 || pid <= 0 || !selinux_ctx_out || selinux_ctx_cap < 2u ||
        !cmdline_out || cmdline_cap < 2u) {
        return -EINVAL;
    }
    selinux_ctx_out[0] = '\0';
    cmdline_out[0] = '\0';

#ifdef SO_PEERSEC
    socklen_t slen = static_cast<socklen_t>(selinux_ctx_cap - 1u);
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERSEC, selinux_ctx_out, &slen) != 0) {
        return -EACCES;
    }
    if (slen >= selinux_ctx_cap) slen = static_cast<socklen_t>(selinux_ctx_cap - 1u);
    selinux_ctx_out[slen] = '\0';
    while (slen > 0 && (selinux_ctx_out[slen - 1] == '\0' ||
                        selinux_ctx_out[slen - 1] == '\n' ||
                        selinux_ctx_out[slen - 1] == '\r')) {
        selinux_ctx_out[--slen] = '\0';
    }
#else
    return -ENOSYS;
#endif

    char proc_path[64];
    int pn = snprintf(proc_path, sizeof(proc_path), "/proc/%ld/cmdline", static_cast<long>(pid));
    if (pn <= 0 || static_cast<size_t>(pn) >= sizeof(proc_path)) {
        return -EINVAL;
    }
    int pfd = open(proc_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (pfd < 0) return -EACCES;
    ssize_t rn = -1;
    do {
        rn = read(pfd, cmdline_out, cmdline_cap - 1u);
    } while (rn < 0 && errno == EINTR);
    close(pfd);
    if (rn <= 0) return -EACCES;
    cmdline_out[static_cast<size_t>(rn)] = '\0';
    return 0;
}

bool ext_cred_matches_cfg(const struct dijun_cam_ext_server_cfg &cfg, uid_t uid, gid_t gid, pid_t pid) noexcept
{
    if (pid <= 0) return false;
    bool uid_ok = (cfg.allow_self_cred && uid == geteuid());
    if (!uid_ok) {
        const size_t uc = (cfg.allowed_uid_count <= DIJUN_CAM_EXT_MAX_ALLOWLIST)
                              ? cfg.allowed_uid_count
                              : DIJUN_CAM_EXT_MAX_ALLOWLIST;
        for (size_t i = 0u; i < uc; ++i) {
            if (cfg.allowed_uids[i] == uid) {
                uid_ok = true;
                break;
            }
        }
    }
    if (!uid_ok) return false;

    bool gid_ok = (cfg.allow_self_cred && gid == getegid());
    if (!gid_ok) {
        const size_t gc = (cfg.allowed_gid_count <= DIJUN_CAM_EXT_MAX_ALLOWLIST)
                              ? cfg.allowed_gid_count
                              : DIJUN_CAM_EXT_MAX_ALLOWLIST;
        for (size_t i = 0u; i < gc; ++i) {
            if (cfg.allowed_gids[i] == gid) {
                gid_ok = true;
                break;
            }
        }
    }
    return gid_ok;
}

bool ext_fill_abstract_sockaddr(
    const char *abs_name,
    struct sockaddr_un *sa_out,
    socklen_t *len_out) noexcept
{
    if (!abs_name || !sa_out || !len_out) return false;
    if (!dijun_cam_ext_validate_abstract_name(abs_name, sizeof(sa_out->sun_path))) return false;
    const size_t nlen = strlen(abs_name + 1);
    memset(sa_out, 0, sizeof(*sa_out));
    sa_out->sun_family = AF_UNIX;
    sa_out->sun_path[0] = '\0';
    memcpy(sa_out->sun_path + 1, abs_name + 1, nlen);
    *len_out = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + 1u + nlen);
    return true;
}

int ext_bind_abstract_seqpacket(const char *abs_name) noexcept
{
    struct sockaddr_un addr{};
    socklen_t alen = 0;
    if (!ext_fill_abstract_sockaddr(abs_name, &addr, &alen)) return -EINVAL;
    int sfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (sfd < 0) return -errno;
    if (bind(sfd, reinterpret_cast<const struct sockaddr *>(&addr), alen) != 0) {
        int err = -errno;
        close(sfd);
        return err;
    }
    if (listen(sfd, 16) != 0) {
        int err = -errno;
        close(sfd);
        return err;
    }
    return sfd;
}

} // namespace

extern "C" {

void dijun_cam_ext_server_cfg_init(struct dijun_cam_ext_server_cfg *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->socket_path = DIJUN_CAM_EXT_CTRL_SOCKET_PATH;
    cfg->abstract_socket_name = nullptr;
    /* Least-privilege camera domains only: root(0), system(1000), camera_service(1013),
     * camhost(1047), camera_host(3028) */
    cfg->allowed_uids[0] = 0u;
    cfg->allowed_uids[1] = 1000u;
    cfg->allowed_uids[2] = 1013u;
    cfg->allowed_uids[3] = 1047u;
    cfg->allowed_uids[4] = 3028u;
    cfg->allowed_uid_count = 5u;

    cfg->allowed_gids[0] = 0u;
    cfg->allowed_gids[1] = 1000u;
    cfg->allowed_gids[2] = 1013u;
    cfg->allowed_gids[3] = 1047u;
    cfg->allowed_gids[4] = 3028u;
    cfg->allowed_gid_count = 5u;

    cfg->allow_self_cred = false;
    cfg->require_0660_mode = true;
    cfg->allow_camera_hap_peersec = true;
    cfg->camera_hap_uid_min = DIJUN_CAM_EXT_DEFAULT_APP_UID_MIN;
    cfg->camera_hap_selinux_ctx = DIJUN_CAM_EXT_CAMERA_HAP_SELINUX;
    cfg->camera_hap_cmdline = DIJUN_CAM_EXT_CAMERA_HAP_CMDLINE;
    cfg->peer_identity_fn = nullptr;
    cfg->peer_identity_ctx = nullptr;
    cfg->max_clients = DIJUN_CAM_EXT_MAX_CLIENTS;
    cfg->max_reqs_per_tick = 16u;
    cfg->client_idle_timeout_ms = DIJUN_CAM_EXT_DEFAULT_IDLE_MS;
}

void dijun_cam_ext_state_init_default(struct dijun_cam_ext_state *st)
{
    if (!st) return;
    memset(st, 0, sizeof(*st));
    st->hald8_color_style = 0xFFu; /* Bypass / unchanged until explicitly set */
    st->master_lens_mm = 0u;
    st->spatial_dap_vision_mode = 0u;
    st->hfr_slmt_mode = 0u;
    st->ultraraw_mode = 0u;
    st->sdsr_mode = 0u;
    st->dps_stage_mode = 0u;
    st->watermark_mode = 0u;
    ext_refresh_derived_fps_fields(st);
}

bool dijun_cam_ext_validate_state(const struct dijun_cam_ext_state *st)
{
    if (!st) return false;
    if (!ext_is_valid_hald8_color_style(st->hald8_color_style)) return false;
    if (!ext_is_valid_master_lens_mm(st->master_lens_mm)) return false;
    if (st->spatial_dap_vision_mode > 2u) return false;
    if (st->hfr_slmt_mode > 3u) return false;
    if (st->ultraraw_mode > 2u) return false;
    if (st->sdsr_mode > 2u) return false;
    if (st->dps_stage_mode > 2u) return false;
    if (st->watermark_mode > 2u) return false;
    /* Reject contradictory / spoofed native 960fps claims */
    if (st->native_fps_hint > 240u) return false;
    if (st->output_fps_hint > 240u && st->hfr_slmt_mode != 3u) return false;
    return true;
}

bool dijun_cam_ext_validate_abs_path(const char *path, size_t max_len)
{
    if (!path || path[0] != '/') return false;
    const size_t len = strlen(path);
    if (len < 2u || len >= max_len || path[len - 1u] == '/') return false;
    for (size_t i = 0u; i < len; ++i) {
        const unsigned char c = static_cast<unsigned char>(path[i]);
        if (c < 0x20u || c == 0x7fu) return false;
        if (c == '/' && i + 1u < len && path[i + 1u] == '/') return false;
    }
    const char *p = path + 1;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        const size_t seg_len = slash ? static_cast<size_t>(slash - p) : strlen(p);
        if (seg_len == 0u || seg_len >= 256u) return false;
        if ((seg_len == 1u && p[0] == '.') || (seg_len == 2u && p[0] == '.' && p[1] == '.')) {
            return false;
        }
        if (!slash) break;
        p = slash + 1;
    }
    return true;
}

bool dijun_cam_ext_validate_abstract_name(const char *name, size_t max_len)
{
    if (!name || name[0] != '@') return false;
    const size_t len = strlen(name);
    if (len < 2u || len >= max_len) return false;
    for (size_t i = 1u; i < len; ++i) {
        const unsigned char c = static_cast<unsigned char>(name[i]);
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return false;
    }
    if (strstr(name + 1, "..") != nullptr) return false;
    return true;
}

bool dijun_cam_ext_eval_peer_auth(
    const struct dijun_cam_ext_server_cfg *cfg,
    int client_fd,
    uid_t uid,
    gid_t gid,
    pid_t pid)
{
    if (!cfg || pid <= 0) return false;
    if (ext_cred_matches_cfg(*cfg, uid, gid, pid)) {
        return true;
    }
    /* P0-1/P0-2 dual-factor least-privilege sandbox auth for com.huawei.hmos.camera:
     * Requires BOTH kernel SO_PEERSEC matching com_huawei_hmos_camera_hap AND
     * /proc/<pid>/cmdline argv[0] == "com.huawei.hmos.camera" (plus uid >= uid_min).
     * Strictly rejects normal_hap, system_basic_hap, sh, and spoofed cmdline peers. */
    if (!cfg->allow_camera_hap_peersec || uid < cfg->camera_hap_uid_min ||
        !cfg->camera_hap_selinux_ctx || cfg->camera_hap_selinux_ctx[0] == '\0' ||
        !cfg->camera_hap_cmdline || cfg->camera_hap_cmdline[0] == '\0') {
        return false;
    }
    char peer_ctx[128];
    char peer_cmd[128];
    memset(peer_ctx, 0, sizeof(peer_ctx));
    memset(peer_cmd, 0, sizeof(peer_cmd));
    dijun_cam_ext_peer_identity_fn resolver =
        cfg->peer_identity_fn ? cfg->peer_identity_fn : &ext_default_resolve_peer_identity;
    if (resolver(client_fd, uid, gid, pid, peer_ctx, sizeof(peer_ctx),
                 peer_cmd, sizeof(peer_cmd), cfg->peer_identity_ctx) != 0) {
        return false;
    }
    return ext_selinux_ctx_matches(peer_ctx, cfg->camera_hap_selinux_ctx) &&
           (strcmp(peer_cmd, cfg->camera_hap_cmdline) == 0);
}

void dijun_cam_ext_apply_to_settings(
    const struct dijun_cam_ext_state *st,
    struct dijun_cam_settings *io_settings)
{
    if (!st || !io_settings || !dijun_cam_ext_validate_state(st)) return;
    if ((st->ext_mask & DIJUN_C1_EXT_FLAG_HALD8_COLOR_STYLE) != 0u) {
        io_settings->hald8_color_color_style = st->hald8_color_style;
        io_settings->hald8_color_style_set = 1u;
    }
    if ((st->ext_mask & DIJUN_C1_EXT_FLAG_MASTER_LENS) != 0u) {
        io_settings->master_lens_mm = st->master_lens_mm;
    }
    if ((st->ext_mask & DIJUN_C1_EXT_FLAG_SPATIAL_DAP_VISION) != 0u) {
        io_settings->spatial_dap_vision_mode = st->spatial_dap_vision_mode;
        if (st->spatial_dap_vision_mode != 0u) {
            io_settings->hdr_vivid_enable = 1u;
        }
    }
    if ((st->ext_mask & DIJUN_C1_EXT_FLAG_HFR_SLMT) != 0u) {
        io_settings->hfr_slmt_mode = st->hfr_slmt_mode;
    }
    if ((st->ext_mask & DIJUN_C1_EXT_FLAG_ULTRARAW) != 0u) {
        io_settings->ultraraw_mode = st->ultraraw_mode;
        io_settings->raw_dng_requested = (st->ultraraw_mode != 0u) ? 1u : 0u;
    }
    if ((st->ext_mask & DIJUN_C1_EXT_FLAG_SDSR) != 0u) {
        io_settings->sdsr_mode = st->sdsr_mode;
    }
    if ((st->ext_mask & DIJUN_C1_EXT_FLAG_DPS_STAGE) != 0u) {
        io_settings->dps_stage_mode = st->dps_stage_mode;
    }
    if ((st->ext_mask & DIJUN_C1_EXT_FLAG_WATERMARK) != 0u) {
        io_settings->watermark_mode = st->watermark_mode;
    }
    io_settings->wave_c1_ext_flags |= st->ext_mask;
}

} /* extern "C" */

/* ============================================================================
 * DijunCamExtCtrlServer Implementation
 * ============================================================================ */

DijunCamExtCtrlServer::DijunCamExtCtrlServer()
    : thread_(0),
      thread_started_(false),
      stop_flag_(0),
      listen_fd_(-1),
      abstract_listen_fd_(-1),
      wake_efd_(-1),
      allowed_uid_count_(0u),
      allowed_gid_count_(0u),
      allow_self_cred_(false),
      require_0660_mode_(true),
      allow_camera_hap_peersec_(true),
      camera_hap_uid_min_(DIJUN_CAM_EXT_DEFAULT_APP_UID_MIN),
      peer_identity_fn_(nullptr),
      peer_identity_ctx_(nullptr),
      max_clients_(DIJUN_CAM_EXT_MAX_CLIENTS),
      max_reqs_per_tick_(16u),
      client_idle_timeout_ms_(DIJUN_CAM_EXT_DEFAULT_IDLE_MS),
      on_state_changed_(nullptr),
      on_state_changed_ctx_(nullptr)
{
    pthread_mutex_init(&mu_, nullptr);
    memset(sock_path_, 0, sizeof(sock_path_));
    memset(allowed_uids_, 0, sizeof(allowed_uids_));
    memset(allowed_gids_, 0, sizeof(allowed_gids_));
    memset(camera_hap_selinux_ctx_, 0, sizeof(camera_hap_selinux_ctx_));
    memset(camera_hap_cmdline_, 0, sizeof(camera_hap_cmdline_));
    ext_copy_str(camera_hap_selinux_ctx_, sizeof(camera_hap_selinux_ctx_), DIJUN_CAM_EXT_CAMERA_HAP_SELINUX);
    ext_copy_str(camera_hap_cmdline_, sizeof(camera_hap_cmdline_), DIJUN_CAM_EXT_CAMERA_HAP_CMDLINE);
    for (size_t i = 0u; i < DIJUN_CAM_EXT_MAX_CLIENTS; ++i) {
        clients_[i].fd = -1;
        clients_[i].uid = static_cast<uid_t>(-1);
        clients_[i].gid = static_cast<gid_t>(-1);
        clients_[i].pid = -1;
        clients_[i].reqs_in_tick = 0u;
        clients_[i].last_active_us = 0ULL;
    }
    dijun_cam_ext_state_init_default(&state_);
    memset(&stats_, 0, sizeof(stats_));
}

DijunCamExtCtrlServer::~DijunCamExtCtrlServer()
{
    Stop();
    pthread_mutex_destroy(&mu_);
}

int DijunCamExtCtrlServer::Start(const struct dijun_cam_ext_server_cfg *cfg_in)
{
    struct dijun_cam_ext_server_cfg cfg{};
    if (cfg_in) {
        cfg = *cfg_in;
    } else {
        dijun_cam_ext_server_cfg_init(&cfg);
    }

    const char *spath = (cfg.socket_path && cfg.socket_path[0])
                            ? cfg.socket_path
                            : DIJUN_CAM_EXT_CTRL_SOCKET_PATH;
    const bool primary_is_abstract = (spath[0] == '@');
    const char *secondary_abs = nullptr;
    if (!primary_is_abstract) {
        if (cfg.abstract_socket_name && cfg.abstract_socket_name[0] != '\0') {
            secondary_abs = cfg.abstract_socket_name;
        } else if (strcmp(spath, DIJUN_CAM_EXT_CTRL_SOCKET_PATH) == 0) {
            secondary_abs = DIJUN_CAM_EXT_CTRL_ABSTRACT_NAME;
        }
    }

    int sfd = -1;
    int afd = -1;
    int efd = eventfd(0u, EFD_CLOEXEC | EFD_NONBLOCK);
    if (efd < 0) {
        return -errno;
    }

    if (primary_is_abstract) {
        sfd = ext_bind_abstract_seqpacket(spath);
        if (sfd < 0) {
            close(efd);
            return sfd;
        }
    } else {
        struct sockaddr_un addr{};
        if (!dijun_cam_ext_validate_abs_path(spath, sizeof(addr.sun_path))) {
            close(efd);
            return -EINVAL;
        }

        int parent_fd = -1;
        char leaf[256];
        int prc = ext_open_parent_nofollow(spath, &parent_fd, leaf, sizeof(leaf));
        if (prc != 0) {
            close(efd);
            return prc;
        }

        /* Fail-closed if an existing non-socket or symlink sits at the bind leaf */
        struct stat pre_st{};
        if (fstatat(parent_fd, leaf, &pre_st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISSOCK(pre_st.st_mode)) {
                close(parent_fd);
                close(efd);
                return S_ISLNK(pre_st.st_mode) ? -ELOOP : -EEXIST;
            }
            (void)unlinkat(parent_fd, leaf, 0);
        }

        sfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (sfd < 0) {
            int err = -errno;
            close(parent_fd);
            close(efd);
            return err;
        }

        addr.sun_family = AF_UNIX;
        ext_copy_str(addr.sun_path, sizeof(addr.sun_path), spath);

        /* P1-1 thread-safety fix: NEVER mutate process-global umask() (races concurrent file
         * creations in multi-threaded daemon). Bind prior to listen(), verify S_ISSOCK via
         * parent_fd O_NOFOLLOW fstatat, enforce 0660 via parent-anchored fchmodat, and re-verify
         * before listen() exposes the socket to clients. */
        const int brc = bind(sfd, reinterpret_cast<const struct sockaddr *>(&addr), static_cast<socklen_t>(sizeof(addr)));
        const int bind_errno = errno;
        if (brc != 0) {
            close(efd);
            close(sfd);
            close(parent_fd);
            return -bind_errno;
        }

        struct stat post_st{};
        if (fstatat(parent_fd, leaf, &post_st, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISSOCK(post_st.st_mode)) {
            (void)unlinkat(parent_fd, leaf, 0);
            close(efd);
            close(sfd);
            close(parent_fd);
            return -EPERM;
        }
        if (cfg.require_0660_mode) {
            if (fchmodat(parent_fd, leaf, DIJUN_CAM_EXT_REQUIRED_SOCK_MODE, 0) != 0 ||
                fstatat(parent_fd, leaf, &post_st, AT_SYMLINK_NOFOLLOW) != 0 ||
                !S_ISSOCK(post_st.st_mode) ||
                ((post_st.st_mode & 07777u) != DIJUN_CAM_EXT_REQUIRED_SOCK_MODE)) {
                (void)unlinkat(parent_fd, leaf, 0);
                close(efd);
                close(sfd);
                close(parent_fd);
                return -EPERM;
            }
        }
        close(parent_fd);

        if (listen(sfd, 16) != 0) {
            int err = -errno;
            (void)unlink(spath);
            close(efd);
            close(sfd);
            return err;
        }

        if (secondary_abs) {
            afd = ext_bind_abstract_seqpacket(secondary_abs);
            if (afd < 0) {
                (void)unlink(spath);
                close(efd);
                close(sfd);
                return afd;
            }
        }
    }

    pthread_mutex_lock(&mu_);
    if (thread_started_) {
        pthread_mutex_unlock(&mu_);
        if (!primary_is_abstract) (void)unlink(spath);
        if (afd >= 0) close(afd);
        close(efd);
        close(sfd);
        return -EALREADY;
    }
    if (!primary_is_abstract) {
        ext_copy_str(sock_path_, sizeof(sock_path_), spath);
    } else {
        sock_path_[0] = '\0';
    }
    allowed_uid_count_ = (cfg.allowed_uid_count <= DIJUN_CAM_EXT_MAX_ALLOWLIST)
                             ? cfg.allowed_uid_count
                             : DIJUN_CAM_EXT_MAX_ALLOWLIST;
    if (allowed_uid_count_ > 0u) {
        memcpy(allowed_uids_, cfg.allowed_uids, allowed_uid_count_ * sizeof(uid_t));
    }
    allowed_gid_count_ = (cfg.allowed_gid_count <= DIJUN_CAM_EXT_MAX_ALLOWLIST)
                             ? cfg.allowed_gid_count
                             : DIJUN_CAM_EXT_MAX_ALLOWLIST;
    if (allowed_gid_count_ > 0u) {
        memcpy(allowed_gids_, cfg.allowed_gids, allowed_gid_count_ * sizeof(gid_t));
    }
    allow_self_cred_ = cfg.allow_self_cred;
    require_0660_mode_ = cfg.require_0660_mode;
    allow_camera_hap_peersec_ = cfg.allow_camera_hap_peersec;
    camera_hap_uid_min_ = cfg.camera_hap_uid_min;
    ext_copy_str(
        camera_hap_selinux_ctx_,
        sizeof(camera_hap_selinux_ctx_),
        (cfg.camera_hap_selinux_ctx && cfg.camera_hap_selinux_ctx[0])
            ? cfg.camera_hap_selinux_ctx
            : DIJUN_CAM_EXT_CAMERA_HAP_SELINUX);
    ext_copy_str(
        camera_hap_cmdline_,
        sizeof(camera_hap_cmdline_),
        (cfg.camera_hap_cmdline && cfg.camera_hap_cmdline[0])
            ? cfg.camera_hap_cmdline
            : DIJUN_CAM_EXT_CAMERA_HAP_CMDLINE);
    peer_identity_fn_ = cfg.peer_identity_fn;
    peer_identity_ctx_ = cfg.peer_identity_ctx;
    max_clients_ = (cfg.max_clients >= 1u && cfg.max_clients <= DIJUN_CAM_EXT_MAX_CLIENTS)
                       ? cfg.max_clients
                       : DIJUN_CAM_EXT_MAX_CLIENTS;
    max_reqs_per_tick_ = (cfg.max_reqs_per_tick >= 1u && cfg.max_reqs_per_tick <= 64u)
                             ? cfg.max_reqs_per_tick
                             : 16u;
    client_idle_timeout_ms_ = (cfg.client_idle_timeout_ms > 0u)
                                  ? cfg.client_idle_timeout_ms
                                  : DIJUN_CAM_EXT_DEFAULT_IDLE_MS;
    on_state_changed_ = cfg.on_state_changed;
    on_state_changed_ctx_ = cfg.on_state_changed_ctx;
    listen_fd_ = sfd;
    abstract_listen_fd_ = afd;
    wake_efd_ = efd;
    memset(&stats_, 0, sizeof(stats_));
    stats_.running = true;
    stats_.state_generation = state_.generation;
    __atomic_store_n(&stop_flag_, 0, __ATOMIC_RELEASE);

    int trc = pthread_create(&thread_, nullptr, &DijunCamExtCtrlServer::ThreadEntry, this);
    if (trc != 0) {
        stats_.running = false;
        listen_fd_ = -1;
        abstract_listen_fd_ = -1;
        wake_efd_ = -1;
        sock_path_[0] = '\0';
        pthread_mutex_unlock(&mu_);
        if (!primary_is_abstract) (void)unlink(spath);
        if (afd >= 0) close(afd);
        close(efd);
        close(sfd);
        return -trc;
    }
    thread_started_ = true;
    pthread_mutex_unlock(&mu_);
    return 0;
}

void DijunCamExtCtrlServer::Stop()
{
    pthread_t th = 0;
    bool need_join = false;
    int efd_wake = -1;

    pthread_mutex_lock(&mu_);
    __atomic_store_n(&stop_flag_, 1, __ATOMIC_RELEASE);
    if (thread_started_) {
        th = thread_;
        need_join = true;
        efd_wake = wake_efd_;
    }
    pthread_mutex_unlock(&mu_);

    if (efd_wake >= 0) {
        uint64_t one = 1ULL;
        ssize_t wr = write(efd_wake, &one, sizeof(one));
        (void)wr;
    }
    if (need_join) {
        (void)pthread_join(th, nullptr);
    }

    pthread_mutex_lock(&mu_);
    thread_started_ = false;
    for (size_t i = 0u; i < DIJUN_CAM_EXT_MAX_CLIENTS; ++i) {
        CloseClientSlotLocked(i);
    }
    if (listen_fd_ >= 0) {
        close(listen_fd_);
        listen_fd_ = -1;
    }
    if (abstract_listen_fd_ >= 0) {
        close(abstract_listen_fd_);
        abstract_listen_fd_ = -1;
    }
    if (wake_efd_ >= 0) {
        close(wake_efd_);
        wake_efd_ = -1;
    }
    if (sock_path_[0] != '\0') {
        (void)unlink(sock_path_);
        sock_path_[0] = '\0';
    }
    stats_.running = false;
    stats_.active_clients = 0u;
    pthread_mutex_unlock(&mu_);
}

void DijunCamExtCtrlServer::GetState(struct dijun_cam_ext_state *out) const
{
    if (!out) return;
    pthread_mutex_lock(&mu_);
    *out = state_;
    pthread_mutex_unlock(&mu_);
}

int DijunCamExtCtrlServer::SetStateLocal(const struct dijun_cam_ext_state *st)
{
    if (!st || !dijun_cam_ext_validate_state(st)) return -EINVAL;
    pthread_mutex_lock(&mu_);
    const uint32_t next_gen = state_.generation + 1u;
    state_ = *st;
    ext_refresh_derived_fps_fields(&state_);
    state_.generation = next_gen;
    state_.last_update_us = ext_mono_us();
    stats_.state_generation = next_gen;
    pthread_mutex_unlock(&mu_);
    return 0;
}

void DijunCamExtCtrlServer::GetStats(struct dijun_cam_ext_server_stats *out) const
{
    if (!out) return;
    pthread_mutex_lock(&mu_);
    *out = stats_;
    pthread_mutex_unlock(&mu_);
}

bool DijunCamExtCtrlServer::IsCredAllowedLocked(int cfd, uid_t uid, gid_t gid, pid_t pid) const
{
    struct dijun_cam_ext_server_cfg tmp{};
    tmp.allowed_uid_count = allowed_uid_count_;
    if (allowed_uid_count_ > 0u) {
        memcpy(tmp.allowed_uids, allowed_uids_, allowed_uid_count_ * sizeof(uid_t));
    }
    tmp.allowed_gid_count = allowed_gid_count_;
    if (allowed_gid_count_ > 0u) {
        memcpy(tmp.allowed_gids, allowed_gids_, allowed_gid_count_ * sizeof(gid_t));
    }
    tmp.allow_self_cred = allow_self_cred_;
    tmp.allow_camera_hap_peersec = allow_camera_hap_peersec_;
    tmp.camera_hap_uid_min = camera_hap_uid_min_;
    tmp.camera_hap_selinux_ctx = camera_hap_selinux_ctx_;
    tmp.camera_hap_cmdline = camera_hap_cmdline_;
    tmp.peer_identity_fn = peer_identity_fn_;
    tmp.peer_identity_ctx = peer_identity_ctx_;
    return dijun_cam_ext_eval_peer_auth(&tmp, cfd, uid, gid, pid);
}

void DijunCamExtCtrlServer::CloseClientSlotLocked(size_t idx)
{
    if (idx >= DIJUN_CAM_EXT_MAX_CLIENTS) return;
    if (clients_[idx].fd >= 0) {
        close(clients_[idx].fd);
        clients_[idx].fd = -1;
        clients_[idx].uid = static_cast<uid_t>(-1);
        clients_[idx].gid = static_cast<gid_t>(-1);
        clients_[idx].pid = -1;
        clients_[idx].reqs_in_tick = 0u;
        clients_[idx].last_active_us = 0ULL;
        if (stats_.active_clients > 0u) --stats_.active_clients;
    }
}

uint32_t DijunCamExtCtrlServer::EvictIdleClientsLocked(uint64_t now_us)
{
    if (client_idle_timeout_ms_ == 0u) return 0u;
    const uint64_t timeout_us = static_cast<uint64_t>(client_idle_timeout_ms_) * 1000ULL;
    uint32_t evicted = 0u;
    for (size_t i = 0u; i < DIJUN_CAM_EXT_MAX_CLIENTS; ++i) {
        if (clients_[i].fd >= 0 &&
            clients_[i].last_active_us > 0ULL &&
            now_us >= clients_[i].last_active_us &&
            (now_us - clients_[i].last_active_us) >= timeout_us) {
            CloseClientSlotLocked(i);
            ++stats_.idle_clients_evicted;
            ++evicted;
        }
    }
    return evicted;
}

void DijunCamExtCtrlServer::AcceptPendingClients(int lfd)
{
    if (lfd < 0) return;
    for (;;) {
        int cfd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        struct ucred cred{};
        socklen_t clen = static_cast<socklen_t>(sizeof(cred));
        const bool got_cred = (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0);
        const uint64_t now_us = ext_mono_us();

        pthread_mutex_lock(&mu_);
        if (!got_cred || !IsCredAllowedLocked(cfd, cred.uid, cred.gid, cred.pid)) {
            ++stats_.peercred_rejects;
            pthread_mutex_unlock(&mu_);
            close(cfd);
            continue;
        }
        /* Reclaim any slow/idle clients past timeout before judging pool saturation */
        (void)EvictIdleClientsLocked(now_us);

        size_t free_idx = DIJUN_CAM_EXT_MAX_CLIENTS;
        for (size_t i = 0u; i < max_clients_; ++i) {
            if (clients_[i].fd < 0) {
                free_idx = i;
                break;
            }
        }
        if (free_idx >= max_clients_) {
            ++stats_.clients_full_rejects;
            pthread_mutex_unlock(&mu_);
            close(cfd);
            continue;
        }
        clients_[free_idx].fd = cfd;
        clients_[free_idx].uid = cred.uid;
        clients_[free_idx].gid = cred.gid;
        clients_[free_idx].pid = cred.pid;
        clients_[free_idx].reqs_in_tick = 0u;
        clients_[free_idx].last_active_us = now_us;
        ++stats_.active_clients;
        ++stats_.total_accepts;
        pthread_mutex_unlock(&mu_);
    }
}

int DijunCamExtCtrlServer::ProcessRequest(
    const struct dijun_cam_ext_hdr &req_hdr,
    const uint8_t *payload,
    struct dijun_cam_ext_state *resp_state_out,
    bool *state_changed_out,
    struct dijun_cam_ext_state *cb_snapshot_out)
{
    *state_changed_out = false;
    pthread_mutex_lock(&mu_);

    auto finish_ok = [&](bool mutated) -> int {
        if (mutated) {
            ext_refresh_derived_fps_fields(&state_);
            ++state_.generation;
            state_.last_update_us = ext_mono_us();
            stats_.state_generation = state_.generation;
            *state_changed_out = true;
            *cb_snapshot_out = state_;
        }
        *resp_state_out = state_;
        ++stats_.requests_ok;
        pthread_mutex_unlock(&mu_);
        return 0;
    };

    auto fail_param = [&](int err) -> int {
        ++stats_.invalid_param_rejects;
        *resp_state_out = state_;
        pthread_mutex_unlock(&mu_);
        return err;
    };

    if (req_hdr.opcode == DIJUN_CAM_EXT_OP_PING || req_hdr.opcode == DIJUN_CAM_EXT_OP_GET_STATE) {
        if (req_hdr.payload_len != 0u) return fail_param(-EINVAL);
        return finish_ok(false);
    }

    if (req_hdr.opcode == DIJUN_CAM_EXT_OP_APPLY_BATCH) {
        if (req_hdr.payload_len != sizeof(struct dijun_cam_ext_state) || !payload) {
            return fail_param(-EINVAL);
        }
        struct dijun_cam_ext_state batch{};
        memcpy(&batch, payload, sizeof(batch));
        if (!dijun_cam_ext_validate_state(&batch)) {
            return fail_param(-EINVAL);
        }
        const uint32_t cur_gen = state_.generation;
        if ((batch.ext_mask & DIJUN_C1_EXT_FLAG_HALD8_COLOR_STYLE) != 0u) {
            state_.hald8_color_style = batch.hald8_color_style;
        }
        if ((batch.ext_mask & DIJUN_C1_EXT_FLAG_MASTER_LENS) != 0u) {
            state_.master_lens_mm = batch.master_lens_mm;
        }
        if ((batch.ext_mask & DIJUN_C1_EXT_FLAG_SPATIAL_DAP_VISION) != 0u) {
            state_.spatial_dap_vision_mode = batch.spatial_dap_vision_mode;
        }
        if ((batch.ext_mask & DIJUN_C1_EXT_FLAG_HFR_SLMT) != 0u) {
            state_.hfr_slmt_mode = batch.hfr_slmt_mode;
        }
        if ((batch.ext_mask & DIJUN_C1_EXT_FLAG_ULTRARAW) != 0u) {
            state_.ultraraw_mode = batch.ultraraw_mode;
        }
        if ((batch.ext_mask & DIJUN_C1_EXT_FLAG_SDSR) != 0u) {
            state_.sdsr_mode = batch.sdsr_mode;
        }
        if ((batch.ext_mask & DIJUN_C1_EXT_FLAG_DPS_STAGE) != 0u) {
            state_.dps_stage_mode = batch.dps_stage_mode;
        }
        if ((batch.ext_mask & DIJUN_C1_EXT_FLAG_WATERMARK) != 0u) {
            state_.watermark_mode = batch.watermark_mode;
        }
        state_.ext_mask |= batch.ext_mask;
        state_.generation = cur_gen;
        return finish_ok(batch.ext_mask != 0u);
    }

    if (req_hdr.payload_len != sizeof(struct dijun_cam_ext_set_u32) || !payload) {
        return fail_param(-EINVAL);
    }
    struct dijun_cam_ext_set_u32 sv{};
    memcpy(&sv, payload, sizeof(sv));

    switch (req_hdr.opcode) {
    case DIJUN_CAM_EXT_OP_SET_HALD8_COLOR_STYLE:
        if (!ext_is_valid_hald8_color_style(sv.value)) return fail_param(-EINVAL);
        state_.hald8_color_style = static_cast<uint8_t>(sv.value);
        state_.ext_mask |= DIJUN_C1_EXT_FLAG_HALD8_COLOR_STYLE;
        return finish_ok(true);
    case DIJUN_CAM_EXT_OP_SET_MASTER_LENS:
        if (!ext_is_valid_master_lens_mm(sv.value)) return fail_param(-EINVAL);
        state_.master_lens_mm = static_cast<uint8_t>(sv.value);
        state_.ext_mask |= DIJUN_C1_EXT_FLAG_MASTER_LENS;
        return finish_ok(true);
    case DIJUN_CAM_EXT_OP_SET_SPATIAL_DAP:
        if (sv.value > 2u) return fail_param(-EINVAL);
        state_.spatial_dap_vision_mode = static_cast<uint8_t>(sv.value);
        state_.ext_mask |= DIJUN_C1_EXT_FLAG_SPATIAL_DAP_VISION;
        return finish_ok(true);
    case DIJUN_CAM_EXT_OP_SET_HFR_SLMT:
        if (sv.value > 3u) return fail_param(-EINVAL);
        state_.hfr_slmt_mode = static_cast<uint8_t>(sv.value);
        state_.ext_mask |= DIJUN_C1_EXT_FLAG_HFR_SLMT;
        return finish_ok(true);
    case DIJUN_CAM_EXT_OP_SET_ULTRARAW:
        if (sv.value > 2u) return fail_param(-EINVAL);
        state_.ultraraw_mode = static_cast<uint8_t>(sv.value);
        state_.ext_mask |= DIJUN_C1_EXT_FLAG_ULTRARAW;
        return finish_ok(true);
    case DIJUN_CAM_EXT_OP_SET_SDSR:
        if (sv.value > 2u) return fail_param(-EINVAL);
        state_.sdsr_mode = static_cast<uint8_t>(sv.value);
        state_.ext_mask |= DIJUN_C1_EXT_FLAG_SDSR;
        return finish_ok(true);
    case DIJUN_CAM_EXT_OP_SET_DPS_MODE:
        if (sv.value > 2u) return fail_param(-EINVAL);
        state_.dps_stage_mode = static_cast<uint8_t>(sv.value);
        state_.ext_mask |= DIJUN_C1_EXT_FLAG_DPS_STAGE;
        return finish_ok(true);
    case DIJUN_CAM_EXT_OP_SET_WATERMARK:
        if (sv.value > 2u) return fail_param(-EINVAL);
        state_.watermark_mode = static_cast<uint8_t>(sv.value);
        state_.ext_mask |= DIJUN_C1_EXT_FLAG_WATERMARK;
        return finish_ok(true);
    default:
        return fail_param(-ENOTSUP);
    }
}

void DijunCamExtCtrlServer::HandleClientFrame(size_t idx)
{
    int cfd = -1;
    pthread_mutex_lock(&mu_);
    if (idx < DIJUN_CAM_EXT_MAX_CLIENTS) {
        cfd = clients_[idx].fd;
    }
    const uint32_t max_burst = max_reqs_per_tick_;
    pthread_mutex_unlock(&mu_);
    if (cfd < 0) return;

    for (uint32_t processed = 0u; processed < max_burst; ++processed) {
        struct dijun_cam_ext_hdr req_hdr{};
        uint8_t payload[DIJUN_CAM_EXT_MAX_PAYLOAD];
        uint32_t closed_fds = 0u;
        int rc = ext_recv_seqpacket(cfd, &req_hdr, payload, sizeof(payload), true, &closed_fds);
        if (closed_fds > 0u) {
            pthread_mutex_lock(&mu_);
            stats_.unexpected_fds_closed += closed_fds;
            pthread_mutex_unlock(&mu_);
        }
        if (rc == -EAGAIN || rc == -EWOULDBLOCK) {
            return;
        }
        if (rc == -ECONNRESET || rc == -EPIPE || rc == -EBADF) {
            pthread_mutex_lock(&mu_);
            CloseClientSlotLocked(idx);
            pthread_mutex_unlock(&mu_);
            return;
        }
        if (rc != 0 || (req_hdr.flags & DIJUN_CAM_EXT_FLAG_REQ) == 0u) {
            pthread_mutex_lock(&mu_);
            ++stats_.malformed_frame_rejects;
            pthread_mutex_unlock(&mu_);
            struct dijun_cam_ext_hdr err_hdr{};
            err_hdr.magic = DIJUN_CAM_EXT_MAGIC;
            err_hdr.version = DIJUN_CAM_EXT_VERSION;
            err_hdr.opcode = req_hdr.opcode;
            err_hdr.flags = DIJUN_CAM_EXT_FLAG_RESP;
            err_hdr.seq_id = req_hdr.seq_id;
            err_hdr.status = (rc != 0) ? rc : -EBADMSG;
            err_hdr.payload_len = 0u;
            if (ext_send_seqpacket(cfd, err_hdr, nullptr, 0u) != 0) {
                pthread_mutex_lock(&mu_);
                CloseClientSlotLocked(idx);
                pthread_mutex_unlock(&mu_);
                return;
            }
            continue;
        }

        struct dijun_cam_ext_state resp_state{};
        struct dijun_cam_ext_state cb_snap{};
        bool changed = false;
        const int prc = ProcessRequest(req_hdr, payload, &resp_state, &changed, &cb_snap);
        pthread_mutex_lock(&mu_);
        if (idx < DIJUN_CAM_EXT_MAX_CLIENTS && clients_[idx].fd == cfd) {
            clients_[idx].last_active_us = ext_mono_us();
        }
        pthread_mutex_unlock(&mu_);

        struct dijun_cam_ext_hdr resp_hdr{};
        resp_hdr.magic = DIJUN_CAM_EXT_MAGIC;
        resp_hdr.version = DIJUN_CAM_EXT_VERSION;
        resp_hdr.opcode = req_hdr.opcode;
        resp_hdr.flags = DIJUN_CAM_EXT_FLAG_RESP;
        resp_hdr.seq_id = req_hdr.seq_id;
        resp_hdr.status = prc;
        const bool include_state = (prc == 0 && req_hdr.opcode != DIJUN_CAM_EXT_OP_PING);
        resp_hdr.payload_len = include_state ? static_cast<uint32_t>(sizeof(resp_state)) : 0u;

        if (ext_send_seqpacket(cfd, resp_hdr, include_state ? &resp_state : nullptr, resp_hdr.payload_len) != 0) {
            pthread_mutex_lock(&mu_);
            CloseClientSlotLocked(idx);
            pthread_mutex_unlock(&mu_);
            return;
        }
        /* Invoke observer callback strictly OUTSIDE mu_ to guarantee zero lock-order inversion */
        if (changed) {
            void (*cb)(const struct dijun_cam_ext_state *, void *) = nullptr;
            void *cb_ctx = nullptr;
            pthread_mutex_lock(&mu_);
            cb = on_state_changed_;
            cb_ctx = on_state_changed_ctx_;
            pthread_mutex_unlock(&mu_);
            if (cb) {
                cb(&cb_snap, cb_ctx);
            }
        }
    }
}

void *DijunCamExtCtrlServer::ThreadEntry(void *arg)
{
    auto *self = static_cast<DijunCamExtCtrlServer *>(arg);
    if (self) self->RunLoop();
    return nullptr;
}

void DijunCamExtCtrlServer::RunLoop()
{
    while (__atomic_load_n(&stop_flag_, __ATOMIC_ACQUIRE) == 0) {
        struct pollfd pfds[3 + DIJUN_CAM_EXT_MAX_CLIENTS];
        size_t slot_map[DIJUN_CAM_EXT_MAX_CLIENTS];
        nfds_t nfds = 0u;

        pthread_mutex_lock(&mu_);
        const int efd = wake_efd_;
        const int lfd = listen_fd_;
        const int afd = abstract_listen_fd_;
        pfds[nfds].fd = efd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        ++nfds;

        pfds[nfds].fd = lfd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        ++nfds;

        nfds_t abs_pfd_idx = 0u;
        if (afd >= 0) {
            abs_pfd_idx = nfds;
            pfds[nfds].fd = afd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            ++nfds;
        }
        const nfds_t client_pfd_base = nfds;

        size_t ccnt = 0u;
        const uint32_t idle_ms_snap = client_idle_timeout_ms_;
        for (size_t i = 0u; i < DIJUN_CAM_EXT_MAX_CLIENTS; ++i) {
            if (clients_[i].fd >= 0) {
                pfds[nfds].fd = clients_[i].fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                slot_map[ccnt++] = i;
                ++nfds;
            }
        }
        pthread_mutex_unlock(&mu_);

        int poll_ms = 100;
        if (idle_ms_snap > 0u && idle_ms_snap < 200u) {
            poll_ms = static_cast<int>(idle_ms_snap / 2u);
            if (poll_ms < 10) poll_ms = 10;
        }
        int pr = poll(pfds, nfds, poll_ms);
        if (pr <= 0) {
            pthread_mutex_lock(&mu_);
            (void)EvictIdleClientsLocked(ext_mono_us());
            pthread_mutex_unlock(&mu_);
            continue;
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            uint64_t val = 0ULL;
            ssize_t rd = read(efd, &val, sizeof(val));
            (void)rd;
            if (__atomic_load_n(&stop_flag_, __ATOMIC_ACQUIRE) != 0) break;
        }
        if ((pfds[1].revents & POLLIN) != 0) {
            AcceptPendingClients(lfd);
        }
        if (abs_pfd_idx > 0u && (pfds[abs_pfd_idx].revents & POLLIN) != 0) {
            AcceptPendingClients(afd);
        }
        for (size_t ci = 0u; ci < ccnt; ++ci) {
            const short rev = pfds[client_pfd_base + ci].revents;
            if ((rev & POLLIN) != 0) {
                HandleClientFrame(slot_map[ci]);
            } else if ((rev & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
                pthread_mutex_lock(&mu_);
                CloseClientSlotLocked(slot_map[ci]);
                pthread_mutex_unlock(&mu_);
            }
        }
        pthread_mutex_lock(&mu_);
        (void)EvictIdleClientsLocked(ext_mono_us());
        pthread_mutex_unlock(&mu_);
    }
}

/* ============================================================================
 * DijunCamExtCtrlClient Implementation
 * ============================================================================ */

DijunCamExtCtrlClient::DijunCamExtCtrlClient() : fd_(-1), seq_(1u) {}

DijunCamExtCtrlClient::~DijunCamExtCtrlClient()
{
    Disconnect();
}

void DijunCamExtCtrlClient::Disconnect()
{
    if (fd_ >= 0) {
        close(fd_);
        fd_ = -1;
    }
}

int DijunCamExtCtrlClient::Connect(
    const char *socket_path,
    const struct dijun_cam_ext_server_cfg *cred_cfg_in,
    uint32_t timeout_ms)
{
    Disconnect();
    struct dijun_cam_ext_server_cfg cfg{};
    if (cred_cfg_in) {
        cfg = *cred_cfg_in;
    } else {
        dijun_cam_ext_server_cfg_init(&cfg);
    }

    const char *spath = (socket_path && socket_path[0]) ? socket_path : DIJUN_CAM_EXT_CTRL_SOCKET_PATH;
    if (spath[0] == '@') {
        struct sockaddr_un addr{};
        socklen_t alen = 0;
        if (!ext_fill_abstract_sockaddr(spath, &addr, &alen)) return -EINVAL;
        int sfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (sfd < 0) return -errno;
        int crc = connect(sfd, reinterpret_cast<const struct sockaddr *>(&addr), alen);
        if (crc != 0) {
            if (errno == EINPROGRESS || errno == EAGAIN) {
                struct pollfd pfd{};
                pfd.fd = sfd;
                pfd.events = POLLOUT;
                int pr = poll(&pfd, 1u, static_cast<int>(timeout_ms ? timeout_ms : 500u));
                if (pr <= 0) {
                    int err = (pr == 0) ? -ETIMEDOUT : -errno;
                    close(sfd);
                    return err;
                }
                int so_err = 0;
                socklen_t slen = static_cast<socklen_t>(sizeof(so_err));
                if (getsockopt(sfd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                    close(sfd);
                    return so_err ? -so_err : -ECONNREFUSED;
                }
            } else {
                int err = -errno;
                close(sfd);
                return err;
            }
        }
        struct ucred cred{};
        socklen_t clen = static_cast<socklen_t>(sizeof(cred));
        if (getsockopt(sfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
            !ext_cred_matches_cfg(cfg, cred.uid, cred.gid, cred.pid)) {
            close(sfd);
            return -EACCES;
        }
        fd_ = sfd;
        return 0;
    }

    struct sockaddr_un addr{};
    if (!dijun_cam_ext_validate_abs_path(spath, sizeof(addr.sun_path))) return -EINVAL;

    int parent_fd = -1;
    char leaf[256];
    int prc = ext_open_parent_nofollow(spath, &parent_fd, leaf, sizeof(leaf));
    if (prc != 0) return prc;

    struct stat st_before{};
    if (fstatat(parent_fd, leaf, &st_before, AT_SYMLINK_NOFOLLOW) != 0) {
        int err = -errno;
        close(parent_fd);
        return err;
    }
    if (S_ISLNK(st_before.st_mode)) {
        close(parent_fd);
        return -ELOOP;
    }
    if (!S_ISSOCK(st_before.st_mode)) {
        close(parent_fd);
        return -ENOTSOCK;
    }
    if (cfg.require_0660_mode && ((st_before.st_mode & 07777u) != DIJUN_CAM_EXT_REQUIRED_SOCK_MODE)) {
        close(parent_fd);
        return -EPERM;
    }

    int sfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (sfd < 0) {
        int err = -errno;
        close(parent_fd);
        return err;
    }
    addr.sun_family = AF_UNIX;
    ext_copy_str(addr.sun_path, sizeof(addr.sun_path), spath);

    int crc = connect(sfd, reinterpret_cast<const struct sockaddr *>(&addr), static_cast<socklen_t>(sizeof(addr)));
    if (crc != 0) {
        if (errno == EINPROGRESS || errno == EAGAIN) {
            struct pollfd pfd{};
            pfd.fd = sfd;
            pfd.events = POLLOUT;
            int pr = poll(&pfd, 1u, static_cast<int>(timeout_ms ? timeout_ms : 500u));
            if (pr <= 0) {
                int err = (pr == 0) ? -ETIMEDOUT : -errno;
                close(sfd);
                close(parent_fd);
                return err;
            }
            int so_err = 0;
            socklen_t slen = static_cast<socklen_t>(sizeof(so_err));
            if (getsockopt(sfd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                close(sfd);
                close(parent_fd);
                return so_err ? -so_err : -ECONNREFUSED;
            }
        } else {
            int err = -errno;
            close(sfd);
            close(parent_fd);
            return err;
        }
    }

    /* Post-connect inode re-verification (eliminates TOCTOU symlink/socket swap) */
    struct stat st_after{};
    if (fstatat(parent_fd, leaf, &st_after, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISSOCK(st_after.st_mode) ||
        st_after.st_dev != st_before.st_dev ||
        st_after.st_ino != st_before.st_ino) {
        close(sfd);
        close(parent_fd);
        return -EPERM;
    }
    close(parent_fd);

    /* Mandatory server SO_PEERCRED verification */
    struct ucred cred{};
    socklen_t clen = static_cast<socklen_t>(sizeof(cred));
    if (getsockopt(sfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
        !ext_cred_matches_cfg(cfg, cred.uid, cred.gid, cred.pid)) {
        close(sfd);
        return -EACCES;
    }

    fd_ = sfd;
    return 0;
}

int DijunCamExtCtrlClient::Transact(
    uint16_t opcode,
    const void *req_payload,
    uint32_t req_len,
    struct dijun_cam_ext_state *out_state,
    uint32_t timeout_ms)
{
    if (fd_ < 0) return -ENOTCONN;
    const uint32_t cur_seq = seq_++;
    struct dijun_cam_ext_hdr hdr{};
    hdr.magic = DIJUN_CAM_EXT_MAGIC;
    hdr.version = DIJUN_CAM_EXT_VERSION;
    hdr.opcode = opcode;
    hdr.flags = DIJUN_CAM_EXT_FLAG_REQ;
    hdr.seq_id = cur_seq;
    hdr.status = 0;
    hdr.payload_len = req_len;

    int src = ext_send_seqpacket(fd_, hdr, req_payload, req_len);
    if (src != 0) return src;

    const uint64_t deadline_us = ext_mono_us() + static_cast<uint64_t>(timeout_ms ? timeout_ms : 500u) * 1000ULL;
    for (;;) {
        const uint64_t now_us = ext_mono_us();
        if (now_us >= deadline_us) return -ETIMEDOUT;
        int wait_ms = static_cast<int>(((deadline_us - now_us) + 999ULL) / 1000ULL);
        if (wait_ms < 1) wait_ms = 1;
        struct pollfd pfd{};
        pfd.fd = fd_;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1u, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (pr == 0) return -ETIMEDOUT;

        struct dijun_cam_ext_hdr rhdr{};
        uint8_t rbuf[DIJUN_CAM_EXT_MAX_PAYLOAD];
        int rrc = ext_recv_seqpacket(fd_, &rhdr, rbuf, sizeof(rbuf), true, nullptr);
        if (rrc == -EAGAIN || rrc == -EWOULDBLOCK) continue;
        if (rrc != 0) return rrc;
        if (rhdr.seq_id != cur_seq || rhdr.opcode != opcode || (rhdr.flags & DIJUN_CAM_EXT_FLAG_RESP) == 0u) {
            return -EBADMSG;
        }
        if (rhdr.status != 0) return rhdr.status;
        if (out_state) {
            if (rhdr.payload_len != sizeof(struct dijun_cam_ext_state)) return -EBADMSG;
            memcpy(out_state, rbuf, sizeof(struct dijun_cam_ext_state));
        }
        return 0;
    }
}

int DijunCamExtCtrlClient::Ping(uint32_t timeout_ms)
{
    return Transact(DIJUN_CAM_EXT_OP_PING, nullptr, 0u, nullptr, timeout_ms);
}

int DijunCamExtCtrlClient::GetState(struct dijun_cam_ext_state *out, uint32_t timeout_ms)
{
    if (!out) return -EINVAL;
    return Transact(DIJUN_CAM_EXT_OP_GET_STATE, nullptr, 0u, out, timeout_ms);
}

int DijunCamExtCtrlClient::SetParam(
    uint16_t opcode,
    uint32_t value,
    struct dijun_cam_ext_state *out_state,
    uint32_t timeout_ms)
{
    struct dijun_cam_ext_set_u32 sv{};
    sv.value = value;
    sv.reserved = 0u;
    return Transact(opcode, &sv, static_cast<uint32_t>(sizeof(sv)), out_state, timeout_ms);
}

int DijunCamExtCtrlClient::ApplyBatch(
    const struct dijun_cam_ext_state *in_state,
    struct dijun_cam_ext_state *out_state,
    uint32_t timeout_ms)
{
    if (!in_state) return -EINVAL;
    return Transact(DIJUN_CAM_EXT_OP_APPLY_BATCH, in_state, static_cast<uint32_t>(sizeof(*in_state)), out_state, timeout_ms);
}
