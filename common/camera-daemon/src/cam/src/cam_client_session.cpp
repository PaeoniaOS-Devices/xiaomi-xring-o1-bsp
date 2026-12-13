/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun Camera `cam.v1` Client Session Engine (`DijunCamClientSession`)
 *
 * Shared between target OHOS musl `/vendor/bin/dijun_camera_daemon` and host
 * ASan/UBSan E2E verification suite. Strictly zero fd leaks on all normal and
 * error paths; zero `abort`, `assert`, or `exit`.
 * ============================================================================ */

#include "cam_client_session.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

namespace {

uint64_t client_monotonic_ms()
{
    struct timespec ts{};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

void copy_cstr(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

} // namespace

DijunCamClientSession::DijunCamClientSession()
    : sock_fd_(-1),
      abort_efd_(eventfd(0u, EFD_CLOEXEC | EFD_NONBLOCK)),
      session_id_(0),
      last_aborted_sid_(0),
      route_(DIJUN_CAM_ROUTE_NONE),
      seq_gen_(1),
      preempted_flag_(0),
      abort_frame_wait_(0),
      soft_aborted_inflight_(0),
      preempt_cb_(nullptr),
      preempt_ctx_(nullptr),
      avail_cb_(nullptr),
      avail_ctx_(nullptr),
      last_synced_hald8_color_hash_(0u),
      last_sock_path_{}
{
    pthread_mutex_init(&io_lock_, nullptr);
}

DijunCamClientSession::~DijunCamClientSession()
{
    Disconnect();
    if (abort_efd_ >= 0) {
        close(abort_efd_);
        abort_efd_ = -1;
    }
    pthread_mutex_destroy(&io_lock_);
}

void DijunCamClientSession::SetAbortFrameWait(bool abort, bool drop_socket)
{
    const int mode = abort ? (drop_socket ? 2 : 1) : 0;
    __atomic_store_n(&abort_frame_wait_, mode, __ATOMIC_RELEASE);
    if (abort_efd_ >= 0) {
        if (abort) {
            const uint64_t one = 1ULL;
            (void)write(abort_efd_, &one, sizeof(one));
        } else {
            uint64_t tmp = 0ULL;
            while (read(abort_efd_, &tmp, sizeof(tmp)) > 0) {
            }
        }
    }
}

void DijunCamClientSession::SetPreemptCallback(DijunCamPreemptCallback cb, void *user_ctx)
{
    pthread_mutex_lock(&io_lock_);
    preempt_cb_ = cb;
    preempt_ctx_ = user_ctx;
    pthread_mutex_unlock(&io_lock_);
}

void DijunCamClientSession::SetAvailableCallback(DijunCamAvailableCallback cb, void *user_ctx)
{
    pthread_mutex_lock(&io_lock_);
    avail_cb_ = cb;
    avail_ctx_ = user_ctx;
    pthread_mutex_unlock(&io_lock_);
}

int DijunCamClientSession::ConnectLocked(const char *socket_path)
{
    if (sock_fd_ >= 0) {
        return 0;
    }
    const char *path = socket_path;
    if (path && path[0]) {
        copy_cstr(last_sock_path_, sizeof(last_sock_path_), path);
    } else if (last_sock_path_[0]) {
        path = last_sock_path_;
    }
    if (!path || !path[0]) {
        path = getenv("DIJUN_CAM_SOCKET");
    }
    if (!path || !path[0]) {
        path = DIJUN_CAM_SOCKET_PATH;
    }
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    copy_cstr(addr.sun_path, sizeof(addr.sun_path), path);
    if (connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    __atomic_store_n(&sock_fd_, fd, __ATOMIC_RELEASE);
    return 0;
}

int DijunCamClientSession::Connect(const char *socket_path)
{
    pthread_mutex_lock(&io_lock_);
    int rc = ConnectLocked(socket_path);
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

void DijunCamClientSession::Disconnect()
{
    pthread_mutex_lock(&io_lock_);
    if (sock_fd_ >= 0) {
        close(sock_fd_);
        __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&last_aborted_sid_, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&last_synced_hald8_color_hash_, 0u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&io_lock_);
}

void DijunCamClientSession::HandlePreemptEventLocked(const struct dijun_cam_preempt_evt &evt)
{
    __atomic_store_n(&preempted_flag_, 1, __ATOMIC_RELEASE);
    uint64_t sid = session_id_;
    if (sid != 0 && sock_fd_ >= 0) {
        /* Immediately send graceful stream drain & session release ACK */
        struct dijun_cam_release_req rel{};
        rel.session_id = sid;
        rel.reason = 1; /* preempt_ack */
        struct dijun_sc_hdr40 rh{};
        rh.subsys = DIJUN_SC_SUBSYS_CAM;
        rh.opcode = DIJUN_CAM_OP_RELEASE_SESSION;
        rh.flags = DIJUN_SC_FLAG_REQ;
        rh.seq_id = seq_gen_++;
        rh.payload_len = sizeof(rel);
        (void)dijun_sc_send(sock_fd_, &rh, &rel, nullptr, 0);
        __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
    }
    DijunCamPreemptCallback cb = preempt_cb_;
    void *ctx = preempt_ctx_;
    pthread_mutex_unlock(&io_lock_);
    if (cb) {
        cb(evt.victim_session_id, evt.new_owner_route, ctx);
    }
    pthread_mutex_lock(&io_lock_);
}

int DijunCamClientSession::WaitMatchingReply(
    uint16_t expected_op1,
    uint16_t expected_op2,
    struct dijun_sc_hdr40 *hdr_out,
    void *payload_out,
    size_t payload_cap,
    int *fds_out,
    int timeout_ms,
    uint32_t expected_seq)
{
    uint8_t scratch[4096];
    const uint64_t start_ms = client_monotonic_ms();
    const uint64_t budget_ms = (timeout_ms > 0) ? static_cast<uint64_t>(timeout_ms) : 0ULL;
    const bool is_frame_wait =
        (expected_op1 == DIJUN_CAM_EVT_FRAME_READY ||
         expected_op2 == DIJUN_CAM_OP_QUEUE_FRAME ||
         expected_op1 == DIJUN_CAM_OP_CAPTURE_STILL ||
         expected_op2 == DIJUN_CAM_OP_CAPTURE_STILL ||
         expected_op1 == DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW ||
         expected_op2 == DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW);
    for (;;) {
        if (sock_fd_ < 0) {
            return -ENOTCONN;
        }
        const int abt_mode = is_frame_wait ? __atomic_load_n(&abort_frame_wait_, __ATOMIC_ACQUIRE) : 0;
        if (abt_mode != 0) {
            if (abt_mode == 2) {
                if (session_id_ != 0ULL) {
                    __atomic_store_n(&last_aborted_sid_, session_id_, __ATOMIC_RELEASE);
                }
                close(sock_fd_);
                __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
                __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&soft_aborted_inflight_, 0, __ATOMIC_RELEASE);
            } else {
                /* Soft abort (same-camera CancelCapture / ReleaseStreams):
                 * Preserve sock_fd_ & session_id_ so warm ISP session is NEVER torn down;
                 * late frame reply is drained via strict seq_id correlation below. */
                __atomic_store_n(&soft_aborted_inflight_, 1, __ATOMIC_RELEASE);
            }
            return -ECANCELED;
        }
        const uint64_t now_ms = client_monotonic_ms();
        const uint64_t elapsed_ms = (now_ms >= start_ms) ? (now_ms - start_ms) : 0ULL;
        const int rem_ms = (elapsed_ms < budget_ms) ? static_cast<int>(budget_ms - elapsed_ms) : 0;
        struct pollfd pfds[2];
        pfds[0].fd = sock_fd_;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        nfds_t nfds = 1;
        if (is_frame_wait && abort_efd_ >= 0) {
            pfds[1].fd = abort_efd_;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2;
        }
        const int step_cap = is_frame_wait ? 10 : 20;
        int wait_step = (rem_ms > step_cap) ? step_cap : rem_ms;
        int pr = poll(pfds, nfds, wait_step);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (pr > 0 && nfds == 2 && (pfds[1].revents & POLLIN) != 0 && (pfds[0].revents & POLLIN) == 0) {
            continue;
        }
        if (pr == 0) {
            if (rem_ms <= 0) {
                break;
            }
            continue;
        }
        /* W42-CAM: Always drain POLLIN before checking POLLHUP so unread packets
         * queued prior to peer close are never prematurely discarded on AF_UNIX. */
        if (pfds[0].revents & POLLIN) {
            struct dijun_sc_hdr40 hdr;
            int rx_fds[DIJUN_SC_MAX_FDS];
            int rc = dijun_sc_recv(sock_fd_, &hdr, scratch, sizeof(scratch), rx_fds, nullptr);
            if (rc != 0) {
                if (sock_fd_ >= 0) {
                    close(sock_fd_);
                    __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
                }
                __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
                return rc;
            }
            if (hdr.opcode == DIJUN_CAM_EVT_PREEMPTED &&
                hdr.payload_len >= sizeof(struct dijun_cam_preempt_evt)) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                struct dijun_cam_preempt_evt pe;
                memcpy(&pe, scratch, sizeof(pe));
                HandlePreemptEventLocked(pe);
                if (expected_op1 == DIJUN_CAM_EVT_PREEMPTED) {
                    if (hdr_out) {
                        *hdr_out = hdr;
                    }
                    return 0;
                }
                continue;
            }
            if (hdr.opcode == DIJUN_CAM_EVT_DEVICE_AVAILABLE) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                __atomic_store_n(&preempted_flag_, 0, __ATOMIC_RELEASE);
                DijunCamAvailableCallback acb = avail_cb_;
                void *actx = avail_ctx_;
                pthread_mutex_unlock(&io_lock_);
                if (acb) {
                    acb(actx);
                }
                pthread_mutex_lock(&io_lock_);
                if (expected_op1 == DIJUN_CAM_EVT_DEVICE_AVAILABLE ||
                    expected_op2 == DIJUN_CAM_EVT_DEVICE_AVAILABLE) {
                    if (hdr_out) {
                        *hdr_out = hdr;
                    }
                    return 0;
                }
                continue;
            }
            /* W42-CAM: Strict seq_id correlation on SOCK_SEQPACKET RPC replies!
             * Drain and discard any late/stale reply from a previously timed-out call
             * so client & server sequence state can NEVER drift out-of-sync. */
            if (expected_seq != 0u && hdr.seq_id != 0u && hdr.seq_id != expected_seq) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                __atomic_store_n(&soft_aborted_inflight_, 0, __ATOMIC_RELEASE);
                continue;
            }
            if (hdr.opcode == expected_op1 || (expected_op2 != 0 && hdr.opcode == expected_op2)) {
                if (payload_cap == 0u && hdr.payload_len > 0u && payload_out != nullptr) {
                    dijun_close_fds(rx_fds, hdr.fd_count);
                    return -ENOBUFS;
                }
                if (hdr_out) {
                    *hdr_out = hdr;
                }
                if (hdr.payload_len > 0 && payload_out && payload_cap > 0u) {
                    const size_t cp = (hdr.payload_len <= payload_cap) ? hdr.payload_len : payload_cap;
                    memcpy(payload_out, scratch, cp);
                }
                if (fds_out) {
                    for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) {
                        fds_out[i] = rx_fds[i];
                    }
                } else {
                    dijun_close_fds(rx_fds, hdr.fd_count);
                }
                return hdr.status;
            }
            /* Unrelated async event -> close any attached fds cleanly */
            dijun_close_fds(rx_fds, hdr.fd_count);
            continue;
        }
        if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            if (sock_fd_ >= 0) {
                close(sock_fd_);
                __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
            }
            __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
            return -ECONNRESET;
        }
    }
    return -ETIMEDOUT;
}

int DijunCamClientSession::PumpAsyncEvents(int timeout_ms)
{
    pthread_mutex_lock(&io_lock_);
    struct dijun_sc_hdr40 hdr{};
    int rc = WaitMatchingReply(DIJUN_CAM_EVT_PREEMPTED, DIJUN_CAM_EVT_DEVICE_AVAILABLE, &hdr, nullptr, 0, nullptr, timeout_ms);
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::AcquireSession(
    uint32_t route,
    const char *camera_id,
    uint32_t sensor_id,
    struct dijun_cam_acquire_resp *resp_out,
    uint32_t explicit_priority)
{
    int rc = Connect();
    if (rc != 0) {
        return rc;
    }
    pthread_mutex_lock(&io_lock_);
    __atomic_store_n(&preempted_flag_, 0, __ATOMIC_RELEASE);

    struct dijun_cam_acquire_req req{};
    req.route = route;
    if (explicit_priority != 0u) {
        req.priority = explicit_priority;
    } else if (route == DIJUN_CAM_ROUTE_ANCO_B) {
        req.priority = DIJUN_CAM_PRIO_ANCO_HALD8_COLOR_B;
    } else if (route == DIJUN_CAM_ROUTE_A_SHARE) {
        req.priority = DIJUN_CAM_PRIO_A_SHARE;
    } else {
        req.priority = DIJUN_CAM_PRIO_HMOS_A;
    }
    req.client_pid = (int32_t)getpid();
    req.sensor_id = sensor_id;
    copy_cstr(req.camera_id, sizeof(req.camera_id), camera_id ? camera_id : "device/0");

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_ACQUIRE_SESSION;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    rc = dijun_sc_send(sock_fd_, &hdr, &req, nullptr, 0);
    if (rc != 0) {
        if (rc != -EINVAL && sock_fd_ >= 0) {
            close(sock_fd_);
            __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
            __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&io_lock_);
        return rc;
    }

    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_acquire_resp resp{};
    rc = WaitMatchingReply(DIJUN_CAM_OP_ACQUIRE_SESSION, 0, &rhdr, &resp, sizeof(resp), nullptr, 3000, hdr.seq_id);
    if (rc == 0) {
        __atomic_store_n(&session_id_, resp.session_id, __ATOMIC_RELEASE);
        route_ = route;
        if (resp_out) {
            *resp_out = resp;
        }
    }
    pthread_mutex_unlock(&io_lock_);
    if (rc == 0 && route == DIJUN_CAM_ROUTE_HMOS_A) {
        (void)SyncHostHald8ColorConfIfChanged(nullptr);
    }
    return rc;
}

int DijunCamClientSession::ConfigureStreams(
    uint32_t preview_w,
    uint32_t preview_h,
    uint32_t capture_w,
    uint32_t capture_h,
    bool dps_enabled,
    uint32_t preview_format)
{
    pthread_mutex_lock(&io_lock_);
    if (sock_fd_ < 0 || session_id_ == 0) {
        pthread_mutex_unlock(&io_lock_);
        return -ENOTCONN;
    }
    struct dijun_cam_stream_cfg_req req{};
    req.session_id = session_id_;
    req.preview_width = preview_w;
    req.preview_height = preview_h;
    req.preview_format = (preview_format != 0u) ? preview_format : DIJUN_CAM_WIRE_FMT_NV12;
    req.capture_width = capture_w;
    req.capture_height = capture_h;
    req.dps_enabled = dps_enabled ? 1u : 0u;

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_CONFIGURE_STREAMS;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    int cfg_timeout_ms = 6000;
    const char *env_cto = getenv("DIJUN_CAM_CLIENT_CFG_TIMEOUT_MS");
    if (env_cto && env_cto[0]) {
        int v = atoi(env_cto);
        if (v >= 50 && v <= 20000) cfg_timeout_ms = v;
    }

    int rc = dijun_sc_send(sock_fd_, &hdr, &req, nullptr, 0);
    if (rc == 0) {
        struct dijun_sc_hdr40 rhdr{};
        rc = WaitMatchingReply(DIJUN_CAM_OP_CONFIGURE_STREAMS, 0, &rhdr, nullptr, 0, nullptr, cfg_timeout_ms, hdr.seq_id);
    } else if (rc != -EINVAL && sock_fd_ >= 0) {
        close(sock_fd_);
        __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
        __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::StopStream(uint32_t reason)
{
    pthread_mutex_lock(&io_lock_);
    if (sock_fd_ < 0 || session_id_ == 0) {
        pthread_mutex_unlock(&io_lock_);
        return 0;
    }
    struct dijun_cam_stop_stream_req req{};
    req.session_id = session_id_;
    req.reason = reason;

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_STOP_STREAM;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    int stop_timeout_ms = 500;
    const char *env_sto = getenv("DIJUN_CAM_STOP_TIMEOUT_MS");
    if (env_sto && env_sto[0]) {
        int v = atoi(env_sto);
        if (v >= 20 && v <= 5000) stop_timeout_ms = v;
    }

    int rc = dijun_sc_send(sock_fd_, &hdr, &req, nullptr, 0);
    if (rc == 0) {
        struct dijun_sc_hdr40 rhdr{};
        rc = WaitMatchingReply(DIJUN_CAM_OP_STOP_STREAM, 0, &rhdr, nullptr, 0, nullptr, stop_timeout_ms, hdr.seq_id);
        if (rc == -ETIMEDOUT && sock_fd_ >= 0) {
            close(sock_fd_);
            __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
            __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
        }
    } else if (rc != -EINVAL && sock_fd_ >= 0) {
        close(sock_fd_);
        __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
        __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::QueueFrameZeroCopy(
    uint32_t frame_number,
    uint32_t width,
    uint32_t height,
    uint32_t byte_size,
    int dmabuf_fd,
    int acq_fence_fd,
    int *out_dmabuf_fd,
    int *out_rel_fence_fd,
    struct dijun_cam_frame_meta *meta_out,
    uint32_t explicit_stride)
{
    if (out_dmabuf_fd) {
        *out_dmabuf_fd = -1;
    }
    if (out_rel_fence_fd) {
        *out_rel_fence_fd = -1;
    }
    if (dmabuf_fd < 0 || acq_fence_fd < 0 || !out_dmabuf_fd || !out_rel_fence_fd) {
        return -EINVAL;
    }

    if ((frame_number & 7u) == 1u ||
        __atomic_load_n(&last_synced_hald8_color_hash_, __ATOMIC_ACQUIRE) == 0u) {
        (void)SyncHostHald8ColorConfIfChanged(nullptr);
    }

    pthread_mutex_lock(&io_lock_);
    if (sock_fd_ < 0 || session_id_ == 0) {
        pthread_mutex_unlock(&io_lock_);
        return -ENOTCONN;
    }

    struct dijun_cam_frame_req req{};
    req.session_id = session_id_;
    req.stream_id = 1;
    req.frame_number = frame_number;
    req.width = width;
    req.height = height;
    const uint32_t aligned_stride = dijun_cam_align256(width);
    const uint64_t aligned_min_bytes =
        (static_cast<uint64_t>(aligned_stride) * static_cast<uint64_t>(height) * 3ULL) / 2ULL;
    if (explicit_stride >= width) {
        req.stride = explicit_stride;
    } else if (width > 0u && byte_size >= aligned_min_bytes) {
        req.stride = aligned_stride;
    } else {
        req.stride = width;
    }
    req.byte_size = byte_size;

    int tx_fds[2] = {dmabuf_fd, acq_fence_fd};
    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.fd_count = 2;
    hdr.opcode = DIJUN_CAM_OP_QUEUE_FRAME;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    int rc = dijun_sc_send(sock_fd_, &hdr, &req, tx_fds, 0);
    if (rc != 0) {
        if (rc != -EINVAL && sock_fd_ >= 0) {
            close(sock_fd_);
            __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
            __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&io_lock_);
        return rc;
    }

    int q_timeout_ms = 5000;
    const char *env_qto = getenv("DIJUN_CAM_CLIENT_FRAME_TIMEOUT_MS");
    if (env_qto && env_qto[0]) {
        int v = atoi(env_qto);
        if (v >= 50 && v <= 20000) q_timeout_ms = v;
    }

    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_frame_meta meta{};
    int rx_fds[DIJUN_SC_MAX_FDS];
    rc = WaitMatchingReply(DIJUN_CAM_EVT_FRAME_READY, DIJUN_CAM_OP_QUEUE_FRAME, &rhdr, &meta, sizeof(meta), rx_fds, q_timeout_ms, hdr.seq_id);
    if (rc == 0) {
        if (rhdr.fd_count == 2) {
            *out_dmabuf_fd = rx_fds[0];
            *out_rel_fence_fd = rx_fds[1];
            if (meta_out) {
                *meta_out = meta;
            }
        } else {
            dijun_close_fds(rx_fds, rhdr.fd_count);
            rc = -EBADMSG;
        }
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::CaptureStage1QuickView(
    uint32_t capture_seq,
    uint32_t qv_width,
    uint32_t qv_height,
    uint32_t qv_byte_size,
    uint32_t full_width,
    uint32_t full_height,
    int qv_dmabuf_fd,
    int acq_fence_fd,
    int *out_qv_dmabuf_fd,
    int *out_rel_fence_fd,
    struct dijun_cam_quickview_resp *resp_out)
{
    if (out_qv_dmabuf_fd) {
        *out_qv_dmabuf_fd = -1;
    }
    if (out_rel_fence_fd) {
        *out_rel_fence_fd = -1;
    }
    if (qv_dmabuf_fd < 0 || acq_fence_fd < 0 || !out_qv_dmabuf_fd || !out_rel_fence_fd) {
        return -EINVAL;
    }

    (void)SyncHostHald8ColorConfIfChanged(nullptr);
    pthread_mutex_lock(&io_lock_);
    if (sock_fd_ < 0 || session_id_ == 0) {
        pthread_mutex_unlock(&io_lock_);
        return -ENOTCONN;
    }

    struct dijun_cam_quickview_req req{};
    req.session_id = session_id_;
    req.capture_seq = capture_seq;
    req.qv_width = qv_width;
    req.qv_height = qv_height;
    req.qv_byte_size = qv_byte_size;
    req.full_width = full_width;
    req.full_height = full_height;

    int tx_fds[2] = {qv_dmabuf_fd, acq_fence_fd};
    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.fd_count = 2;
    hdr.opcode = DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    int rc = dijun_sc_send(sock_fd_, &hdr, &req, tx_fds, 0);
    if (rc != 0) {
        if (rc != -EINVAL && sock_fd_ >= 0) {
            close(sock_fd_);
            __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
            __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&io_lock_);
        return rc;
    }

    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_quickview_resp resp{};
    int rx_fds[DIJUN_SC_MAX_FDS];
    rc = WaitMatchingReply(DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW, 0, &rhdr, &resp, sizeof(resp), rx_fds, 4000, hdr.seq_id);
    if (rc == 0) {
        if (rhdr.fd_count == 2) {
            *out_qv_dmabuf_fd = rx_fds[0];
            *out_rel_fence_fd = rx_fds[1];
            if (resp_out) {
                *resp_out = resp;
            }
        } else {
            dijun_close_fds(rx_fds, rhdr.fd_count);
            rc = -EBADMSG;
        }
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::ProcessImageStage2(
    const char *image_id,
    int *out_hq_dmabuf_fd,
    int *out_rel_fence_fd,
    struct dijun_cam_dps_done_msg *done_out)
{
    if (out_hq_dmabuf_fd) {
        *out_hq_dmabuf_fd = -1;
    }
    if (out_rel_fence_fd) {
        *out_rel_fence_fd = -1;
    }
    if (!image_id || !image_id[0] || !out_hq_dmabuf_fd || !out_rel_fence_fd) {
        return -EINVAL;
    }

    pthread_mutex_lock(&io_lock_);
    if (sock_fd_ < 0 || session_id_ == 0) {
        pthread_mutex_unlock(&io_lock_);
        return -ENOTCONN;
    }

    struct dijun_cam_dps_req req{};
    req.session_id = session_id_;
    copy_cstr(req.image_id, sizeof(req.image_id), image_id);

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_DPS_PROCESS_IMAGE;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    int rc = dijun_sc_send(sock_fd_, &hdr, &req, nullptr, 0);
    if (rc != 0) {
        if (rc != -EINVAL && sock_fd_ >= 0) {
            close(sock_fd_);
            __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
            __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&io_lock_);
        return rc;
    }

    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_dps_done_msg done{};
    int rx_fds[DIJUN_SC_MAX_FDS];
    rc = WaitMatchingReply(DIJUN_CAM_EVT_DPS_PROCESS_DONE_EXT, 0, &rhdr, &done, sizeof(done), rx_fds, 4000, hdr.seq_id);
    if (rc == 0) {
        if (rhdr.fd_count == 2) {
            *out_hq_dmabuf_fd = rx_fds[0];
            *out_rel_fence_fd = rx_fds[1];
            if (done_out) {
                *done_out = done;
            }
        } else {
            dijun_close_fds(rx_fds, rhdr.fd_count);
            rc = -EBADMSG;
        }
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::ReleaseSession(uint32_t reason)
{
    pthread_mutex_lock(&io_lock_);
    uint64_t target_sid = session_id_;
    if (target_sid == 0ULL) {
        target_sid = __atomic_load_n(&last_aborted_sid_, __ATOMIC_ACQUIRE);
    }
    if (target_sid == 0ULL) {
        pthread_mutex_unlock(&io_lock_);
        return 0;
    }
    if (sock_fd_ < 0) {
        if (ConnectLocked(nullptr) != 0) {
            __atomic_store_n(&last_aborted_sid_, 0ULL, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&io_lock_);
            return 0;
        }
    }
    struct dijun_cam_release_req req{};
    req.session_id = target_sid;
    req.reason = reason;

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_RELEASE_SESSION;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    int rel_timeout_ms = 500;
    const char *env_rto = getenv("DIJUN_CAM_RELEASE_TIMEOUT_MS");
    if (env_rto && env_rto[0]) {
        int v = atoi(env_rto);
        if (v >= 20 && v <= 5000) rel_timeout_ms = v;
    }
    (void)__atomic_exchange_n(&soft_aborted_inflight_, 0, __ATOMIC_ACQ_REL);

    int rc = dijun_sc_send(sock_fd_, &hdr, &req, nullptr, 0);
    if (rc == 0) {
        struct dijun_sc_hdr40 rhdr{};
        int wrc = WaitMatchingReply(DIJUN_CAM_OP_RELEASE_SESSION, 0, &rhdr, nullptr, 0, nullptr, rel_timeout_ms, hdr.seq_id);
        if (wrc == -ETIMEDOUT && sock_fd_ >= 0) {
            close(sock_fd_);
            __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
        }
    } else if (rc != -EINVAL && sock_fd_ >= 0) {
        close(sock_fd_);
        __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&last_aborted_sid_, 0ULL, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::ReleaseSessionIfMatches(uint64_t expected_sid, uint32_t reason)
{
    if (expected_sid == 0ULL) {
        return ReleaseSession(reason);
    }
    pthread_mutex_lock(&io_lock_);
    const uint64_t cur_sid = session_id_;
    const uint64_t abt_sid = __atomic_load_n(&last_aborted_sid_, __ATOMIC_ACQUIRE);
    if (cur_sid != expected_sid && abt_sid != expected_sid) {
        pthread_mutex_unlock(&io_lock_);
        return 0;
    }
    if (sock_fd_ < 0) {
        if (ConnectLocked(nullptr) != 0) {
            if (abt_sid == expected_sid) {
                __atomic_store_n(&last_aborted_sid_, 0ULL, __ATOMIC_RELEASE);
            }
            pthread_mutex_unlock(&io_lock_);
            return 0;
        }
    }
    struct dijun_cam_release_req req{};
    req.session_id = expected_sid;
    req.reason = reason;

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_RELEASE_SESSION;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    int rel_timeout_ms = 500;
    const char *env_rto = getenv("DIJUN_CAM_RELEASE_TIMEOUT_MS");
    if (env_rto && env_rto[0]) {
        int v = atoi(env_rto);
        if (v >= 20 && v <= 5000) rel_timeout_ms = v;
    }
    (void)__atomic_exchange_n(&soft_aborted_inflight_, 0, __ATOMIC_ACQ_REL);

    int rc = dijun_sc_send(sock_fd_, &hdr, &req, nullptr, 0);
    if (rc == 0) {
        struct dijun_sc_hdr40 rhdr{};
        int wrc = WaitMatchingReply(DIJUN_CAM_OP_RELEASE_SESSION, 0, &rhdr, nullptr, 0, nullptr, rel_timeout_ms, hdr.seq_id);
        if (wrc == -ETIMEDOUT && sock_fd_ >= 0) {
            close(sock_fd_);
            __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
        }
    } else if (rc != -EINVAL && sock_fd_ >= 0) {
        close(sock_fd_);
        __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
    }
    if (session_id_ == expected_sid) {
        __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
    }
    if (abt_sid == expected_sid) {
        __atomic_store_n(&last_aborted_sid_, 0ULL, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::EnumCameras(struct dijun_cam_enum_resp *resp_out)
{
    int rc = Connect();
    if (rc != 0) {
        return rc;
    }
    pthread_mutex_lock(&io_lock_);
    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_ENUM_CAMERAS;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    rc = dijun_sc_send(sock_fd_, &hdr, nullptr, nullptr, 0);
    if (rc == 0) {
        struct dijun_sc_hdr40 rhdr{};
        struct dijun_cam_enum_resp resp{};
        rc = WaitMatchingReply(DIJUN_CAM_OP_ENUM_CAMERAS, 0, &rhdr, &resp, sizeof(resp), nullptr, 2500, hdr.seq_id);
        if (rc == 0 && resp_out) {
            *resp_out = resp;
        }
    } else if (rc != -EINVAL && sock_fd_ >= 0) {
        close(sock_fd_);
        __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
        __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::GetCameraAbility(
    uint32_t sensor_id,
    const char *camera_id,
    struct dijun_cam_sensor_desc *desc_out)
{
    int rc = Connect();
    if (rc != 0) {
        return rc;
    }
    pthread_mutex_lock(&io_lock_);
    struct dijun_cam_ability_req req{};
    req.sensor_id = sensor_id;
    copy_cstr(req.camera_id, sizeof(req.camera_id), camera_id ? camera_id : "");

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_GET_ABILITY;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    rc = dijun_sc_send(sock_fd_, &hdr, &req, nullptr, 0);
    if (rc == 0) {
        struct dijun_sc_hdr40 rhdr{};
        struct dijun_cam_sensor_desc resp{};
        rc = WaitMatchingReply(DIJUN_CAM_OP_GET_ABILITY, 0, &rhdr, &resp, sizeof(resp), nullptr, 2500, hdr.seq_id);
        if (rc == 0 && desc_out) {
            *desc_out = resp;
        }
    } else if (rc != -EINVAL && sock_fd_ >= 0) {
        close(sock_fd_);
        __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
        __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::UpdateSettings(const struct dijun_cam_settings &settings)
{
    (void)SyncHostHald8ColorConfIfChanged(nullptr);
    pthread_mutex_lock(&io_lock_);
    if (sock_fd_ < 0 || session_id_ == 0) {
        pthread_mutex_unlock(&io_lock_);
        return -ENOTCONN;
    }
    struct dijun_cam_settings req = settings;
    req.session_id = session_id_;

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_UPDATE_SETTINGS;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    int rc = dijun_sc_send(sock_fd_, &hdr, &req, nullptr, 0);
    if (rc == 0) {
        struct dijun_sc_hdr40 rhdr{};
        rc = WaitMatchingReply(DIJUN_CAM_OP_UPDATE_SETTINGS, 0, &rhdr, nullptr, 0, nullptr, 3000, hdr.seq_id);
    } else if (rc != -EINVAL && sock_fd_ >= 0) {
        close(sock_fd_);
        __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
        __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::CaptureStill(
    uint32_t capture_seq,
    uint32_t width,
    uint32_t height,
    uint32_t jpeg_quality,
    bool dump_to_disk,
    const char *out_path,
    int *out_jpeg_fd,
    struct dijun_cam_still_resp *resp_out,
    uint32_t still_flags)
{
    if (out_jpeg_fd) {
        *out_jpeg_fd = -1;
    }
    if (!out_jpeg_fd) {
        return -EINVAL;
    }
    (void)SyncHostHald8ColorConfIfChanged(nullptr);
    pthread_mutex_lock(&io_lock_);
    if (sock_fd_ < 0 || session_id_ == 0) {
        pthread_mutex_unlock(&io_lock_);
        return -ENOTCONN;
    }

    struct dijun_cam_still_req req{};
    req.session_id = session_id_;
    req.capture_seq = capture_seq;
    req.width = width;
    req.height = height;
    req.jpeg_quality = jpeg_quality ? jpeg_quality : 90u;
    req.dump_to_disk = (dump_to_disk ? DIJUN_STILL_FLAG_SAVE_DISK : 0u) | (still_flags & ~DIJUN_STILL_FLAG_SAVE_DISK);
    copy_cstr(req.out_path, sizeof(req.out_path), out_path ? out_path : "");

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_CAPTURE_STILL;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    int rc = dijun_sc_send(sock_fd_, &hdr, &req, nullptr, 0);
    if (rc != 0) {
        if (rc != -EINVAL && sock_fd_ >= 0) {
            close(sock_fd_);
            __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
            __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&io_lock_);
        return rc;
    }

    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_still_resp resp{};
    int rx_fds[DIJUN_SC_MAX_FDS];
    rc = WaitMatchingReply(DIJUN_CAM_OP_CAPTURE_STILL, 0, &rhdr, &resp, sizeof(resp), rx_fds, 6000, hdr.seq_id);
    if (rc == 0) {
        if (rhdr.fd_count == 1) {
            *out_jpeg_fd = rx_fds[0];
            if (resp_out) {
                *resp_out = resp;
            }
        } else {
            dijun_close_fds(rx_fds, rhdr.fd_count);
            rc = -EBADMSG;
        }
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::SetColorCube(int cube_fd, uint32_t byte_size, bool enable)
{
    int rc = Connect();
    if (rc != 0) {
        return rc;
    }
    pthread_mutex_lock(&io_lock_);
    if (sock_fd_ < 0) {
        pthread_mutex_unlock(&io_lock_);
        return -ENOTCONN;
    }
    struct dijun_cam_color_cube_req req{};
    req.session_id = session_id_;
    req.byte_size = byte_size;
    req.enable = enable ? 1u : 0u;

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_SET_COLOR_CUBE;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);
    int tx_fds[1] = {cube_fd};
    if (cube_fd >= 0) {
        hdr.fd_count = 1;
        hdr.fd_roles[0] = DIJUN_SC_FD_DMABUF;
    }

    rc = dijun_sc_send(sock_fd_, &hdr, &req, (cube_fd >= 0) ? tx_fds : nullptr, 0);
    if (rc == 0) {
        struct dijun_sc_hdr40 rhdr{};
        rc = WaitMatchingReply(DIJUN_CAM_OP_SET_COLOR_CUBE, 0, &rhdr, nullptr, 0, nullptr, 3000, hdr.seq_id);
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::SyncHald8ColorConfig(
    uint8_t global_enabled,
    uint8_t default_style,
    bool persist_shared)
{
    int rc = Connect();
    if (rc != 0) {
        return rc;
    }
    pthread_mutex_lock(&io_lock_);
    if (sock_fd_ < 0) {
        pthread_mutex_unlock(&io_lock_);
        return -ENOTCONN;
    }
    struct dijun_cam_hald8_color_cfg_sync_req req{};
    req.global_enabled = global_enabled ? 1u : 0u;
    req.default_style = default_style;
    req.persist_shared = persist_shared ? 1u : 0u;

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_SYNC_HALD8_COLOR_CONFIG;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    rc = dijun_sc_send(sock_fd_, &hdr, &req, nullptr, 0);
    if (rc == 0) {
        struct dijun_sc_hdr40 rhdr{};
        rc = WaitMatchingReply(DIJUN_CAM_OP_SYNC_HALD8_COLOR_CONFIG, 0, &rhdr, nullptr, 0, nullptr, 1500, hdr.seq_id);
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::SyncHostHald8ColorConfIfChanged(const char *host_conf_path)
{
    const char *path = host_conf_path;
    if (!path || !path[0]) {
        path = getenv("DIJUN_HOST_HALD8_COLOR_CONF_PATH");
    }
    if (!path || !path[0]) {
        path = getenv("DIJUN_HALD8_COLOR_CONF_PATH");
    }
    if (!path || !path[0]) {
        path = DIJUN_HALD8_COLOR_HOST_CONF_PATH;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    char buf[256]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) {
        return 0;
    }
    buf[n] = '\0';

    uint32_t h = dijun_fnv1a32(reinterpret_cast<const uint8_t *>(buf), static_cast<size_t>(n));
    if (h == 0u) {
        h = 1u;
    }
    if (__atomic_load_n(&last_synced_hald8_color_hash_, __ATOMIC_ACQUIRE) == h) {
        return 0;
    }

    uint8_t en = 1u;
    uint8_t st = 0u;
    const char *p = buf;
    while (*p && isspace(static_cast<unsigned char>(*p))) ++p;
    if (*p >= '0' && *p <= '4' && (p[1] == '\0' || isspace(static_cast<unsigned char>(p[1])))) {
        const uint8_t code = static_cast<uint8_t>(*p - '0');
        if (code == 0u) {
            en = 0u;
        } else {
            en = 1u;
            st = static_cast<uint8_t>(code - 1u);
        }
    } else {
        if (strstr(buf, "bypass") != nullptr || strstr(buf, "standard") != nullptr) {
            en = 0u;
        } else if (strstr(buf, "monohc") != nullptr) {
            en = 1u;
            st = 3u;
        } else if (strstr(buf, "mono") != nullptr) {
            en = 1u;
            st = 2u;
        } else if (strstr(buf, "vivid") != nullptr) {
            en = 1u;
            st = 1u;
        } else if (strstr(buf, "natural") != nullptr) {
            en = 1u;
            st = 0u;
        }
        if (const char *en_kv = strstr(buf, "enable=")) {
            en = (en_kv[7] == '0') ? 0u : 1u;
        }
        if (const char *st_kv = strstr(buf, "default_style=")) {
            long v = strtol(st_kv + 14, nullptr, 10);
            if (v >= 0L && v <= 3L) {
                st = static_cast<uint8_t>(v);
            } else if (v == 255L || v < 0L) {
                en = 0u;
            }
        }
    }

    int rc = SyncHald8ColorConfig(en, st, true);
    if (rc == 0) {
        __atomic_store_n(&last_synced_hald8_color_hash_, h, __ATOMIC_RELEASE);
    }
    return rc;
}

int DijunCamClientSession::BorrowSharedFrame(
    uint32_t sensor_id,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride,
    int *out_dmabuf_fd,
    struct dijun_cam_borrow_resp *resp_out)
{
    if (out_dmabuf_fd) {
        *out_dmabuf_fd = -1;
    }
    if (!out_dmabuf_fd) {
        return -EINVAL;
    }
    int rc = Connect();
    if (rc != 0) {
        return rc;
    }
    pthread_mutex_lock(&io_lock_);
    if (sock_fd_ < 0) {
        pthread_mutex_unlock(&io_lock_);
        return -ENOTCONN;
    }
    struct dijun_cam_borrow_req req{};
    req.sensor_id = sensor_id;
    req.width = width;
    req.height = height;
    req.row_stride = row_stride;

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_BORROW_FRAME;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    hdr.payload_len = sizeof(req);

    rc = dijun_sc_send(sock_fd_, &hdr, &req, nullptr, 0);
    if (rc == 0) {
        struct dijun_sc_hdr40 rhdr{};
        struct dijun_cam_borrow_resp resp{};
        int rx_fds[DIJUN_SC_MAX_FDS];
        rc = WaitMatchingReply(DIJUN_CAM_OP_BORROW_FRAME, 0, &rhdr, &resp, sizeof(resp), rx_fds, 3000, hdr.seq_id);
        if (rc == 0) {
            if (rhdr.fd_count == 1) {
                *out_dmabuf_fd = rx_fds[0];
                if (resp_out) {
                    *resp_out = resp;
                }
            } else {
                dijun_close_fds(rx_fds, rhdr.fd_count);
                rc = -EBADMSG;
            }
        }
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::GetArbiterDiag(struct dijun_cam_arbiter_diag_resp *diag_out)
{
    int rc = Connect();
    if (rc != 0) {
        return rc;
    }
    pthread_mutex_lock(&io_lock_);
    if (sock_fd_ < 0) {
        pthread_mutex_unlock(&io_lock_);
        return -ENOTCONN;
    }
    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_GET_ARBITER_DIAG;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;

    rc = dijun_sc_send(sock_fd_, &hdr, nullptr, nullptr, 0);
    if (rc == 0) {
        struct dijun_sc_hdr40 rhdr{};
        struct dijun_cam_arbiter_diag_resp resp{};
        rc = WaitMatchingReply(DIJUN_CAM_OP_GET_ARBITER_DIAG, 0, &rhdr, &resp, sizeof(resp), nullptr, 2500, hdr.seq_id);
        if (rc == 0 && diag_out) {
            *diag_out = resp;
        }
    }
    pthread_mutex_unlock(&io_lock_);
    return rc;
}
