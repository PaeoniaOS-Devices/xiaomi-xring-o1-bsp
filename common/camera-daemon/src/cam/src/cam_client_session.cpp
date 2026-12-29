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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

namespace {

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

namespace {

void add_mono_deadline_ms(uint64_t ms, struct timespec *ts_out)
{
    (void)clock_gettime(CLOCK_MONOTONIC, ts_out);
    const uint64_t add_ns = ms * 1000000ULL;
    ts_out->tv_sec += static_cast<time_t>(add_ns / 1000000000ULL);
    ts_out->tv_nsec += static_cast<long>(add_ns % 1000000000ULL);
    if (ts_out->tv_nsec >= 1000000000L) {
        ts_out->tv_sec += 1;
        ts_out->tv_nsec -= 1000000000L;
    }
}

uint64_t ts_to_ns(const struct timespec &ts)
{
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
}

uint64_t client_mono_ms()
{
    struct timespec ts{};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

uint64_t client_dps_timeout_ms()
{
    uint64_t v = 10000ULL;
    const char *env = getenv("DIJUN_CAM_DPS_JOB_TIMEOUT_MS");
    if (env && env[0]) {
        char *end = nullptr;
        unsigned long long parsed = strtoull(env, &end, 10);
        if (end && end != env && parsed >= 30ULL && parsed <= 60000ULL) {
            v = static_cast<uint64_t>(parsed);
        }
    }
    return v;
}

void wake_eventfd(int efd)
{
    if (efd >= 0) {
        const uint64_t one = 1ULL;
        (void)write(efd, &one, sizeof(one));
    }
}

void drain_eventfd(int efd)
{
    if (efd >= 0) {
        uint64_t tmp = 0ULL;
        while (read(efd, &tmp, sizeof(tmp)) > 0) {
        }
    }
}

} // namespace

struct DijunCamClientSession::PendingWaiter {
    uint16_t expected_op1 = 0u;
    uint16_t expected_op2 = 0u;
    uint32_t expected_seq = 0u;
    bool is_still_wait = false;
    bool is_frame_wait = false;
    bool linked = false;
    bool done = false;
    int rc = -EIO;
    struct dijun_sc_hdr40 *hdr_out = nullptr;
    void *payload_out = nullptr;
    size_t payload_cap = 0u;
    int *fds_out = nullptr;
    PendingWaiter *prev = nullptr;
    PendingWaiter *next = nullptr;
};

DijunCamClientSession::DijunCamClientSession()
    : sock_fd_(-1),
      abort_efd_(eventfd(0u, EFD_CLOEXEC | EFD_NONBLOCK)),
      session_id_(0),
      last_aborted_sid_(0),
      route_(DIJUN_CAM_ROUTE_NONE),
      seq_gen_(1),
      preempted_flag_(0),
      abort_frame_wait_(0),
      abort_still_wait_(0),
      soft_aborted_inflight_(0),
      reader_active_(false),
      closing_(false),
      inflight_rpcs_(0),
      active_io_users_(0),
      pending_dps_{},
      waiters_head_(nullptr),
      waiters_tail_(nullptr),
      preempt_cb_(nullptr),
      preempt_ctx_(nullptr),
      avail_cb_(nullptr),
      avail_ctx_(nullptr),
      last_synced_hald8_color_hash_(0u),
      last_sock_path_{}
{
    pthread_mutex_init(&tx_lock_, nullptr);
    pthread_mutex_init(&io_lock_, nullptr);
    pthread_condattr_t cattr;
    pthread_condattr_init(&cattr);
    pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    pthread_cond_init(&demux_cv_, &cattr);
    pthread_cond_init(&io_done_cv_, &cattr);
    pthread_condattr_destroy(&cattr);
}

DijunCamClientSession::~DijunCamClientSession()
{
    Disconnect();
    if (abort_efd_ >= 0) {
        close(abort_efd_);
        abort_efd_ = -1;
    }
    pthread_cond_destroy(&io_done_cv_);
    pthread_cond_destroy(&demux_cv_);
    pthread_mutex_destroy(&io_lock_);
    pthread_mutex_destroy(&tx_lock_);
}

void DijunCamClientSession::SetAbortFrameWait(bool abort, bool drop_socket)
{
    const int mode = abort ? (drop_socket ? 2 : 1) : 0;
    pthread_mutex_lock(&io_lock_);
    __atomic_store_n(&abort_frame_wait_, mode, __ATOMIC_RELEASE);
    if (abort) {
        wake_eventfd(abort_efd_);
        pthread_cond_broadcast(&demux_cv_);
    } else if (!closing_ && __atomic_load_n(&abort_still_wait_, __ATOMIC_ACQUIRE) == 0) {
        drain_eventfd(abort_efd_);
    }
    pthread_mutex_unlock(&io_lock_);
}

void DijunCamClientSession::SetAbortStillWait(bool abort)
{
    pthread_mutex_lock(&io_lock_);
    __atomic_store_n(&abort_still_wait_, abort ? 1 : 0, __ATOMIC_RELEASE);
    if (abort) {
        wake_eventfd(abort_efd_);
        pthread_cond_broadcast(&demux_cv_);
    } else if (!closing_ && __atomic_load_n(&abort_frame_wait_, __ATOMIC_ACQUIRE) == 0) {
        drain_eventfd(abort_efd_);
    }
    pthread_mutex_unlock(&io_lock_);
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
    while (closing_) {
        pthread_cond_wait(&io_done_cv_, &io_lock_);
    }
    if (__atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE) >= 0) {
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

void DijunCamClientSession::SetSocketPath(const char *socket_path)
{
    pthread_mutex_lock(&io_lock_);
    if (socket_path && socket_path[0]) {
        copy_cstr(last_sock_path_, sizeof(last_sock_path_), socket_path);
    } else {
        last_sock_path_[0] = '\0';
    }
    pthread_mutex_unlock(&io_lock_);
}

uint32_t DijunCamClientSession::ReapAndCountPendingDpsLocked()
{
    const uint64_t now = client_mono_ms();
    uint32_t cnt = 0u;
    for (size_t i = 0; i < kMaxClientPendingDps; ++i) {
        if (!pending_dps_[i].active) continue;
        if (pending_dps_[i].deadline_ms > 0ULL && now >= pending_dps_[i].deadline_ms) {
            pending_dps_[i].active = false;
            pending_dps_[i].image_id[0] = '\0';
            pending_dps_[i].deadline_ms = 0ULL;
            continue;
        }
        ++cnt;
    }
    return cnt;
}

void DijunCamClientSession::RegisterPendingDpsLocked(const char *image_id)
{
    if (!image_id || !image_id[0]) return;
    (void)ReapAndCountPendingDpsLocked();
    const uint64_t deadline = client_mono_ms() + client_dps_timeout_ms();
    size_t slot = kMaxClientPendingDps;
    for (size_t i = 0; i < kMaxClientPendingDps; ++i) {
        if (pending_dps_[i].active && strcmp(pending_dps_[i].image_id, image_id) == 0) {
            pending_dps_[i].deadline_ms = deadline;
            return;
        }
        if (!pending_dps_[i].active && slot == kMaxClientPendingDps) {
            slot = i;
        }
    }
    if (slot == kMaxClientPendingDps) {
        slot = 0u;
        for (size_t i = 1; i < kMaxClientPendingDps; ++i) {
            if (pending_dps_[i].deadline_ms < pending_dps_[slot].deadline_ms) {
                slot = i;
            }
        }
    }
    pending_dps_[slot].active = true;
    copy_cstr(pending_dps_[slot].image_id, sizeof(pending_dps_[slot].image_id), image_id);
    pending_dps_[slot].deadline_ms = deadline;
}

void DijunCamClientSession::CompletePendingDpsLocked(const char *image_id)
{
    if (image_id && image_id[0]) {
        for (size_t i = 0; i < kMaxClientPendingDps; ++i) {
            if (pending_dps_[i].active && strcmp(pending_dps_[i].image_id, image_id) == 0) {
                pending_dps_[i].active = false;
                pending_dps_[i].image_id[0] = '\0';
                pending_dps_[i].deadline_ms = 0ULL;
                break;
            }
        }
    }
    (void)ReapAndCountPendingDpsLocked();
}

void DijunCamClientSession::ClearAllPendingDpsLocked()
{
    for (size_t i = 0; i < kMaxClientPendingDps; ++i) {
        pending_dps_[i].active = false;
        pending_dps_[i].image_id[0] = '\0';
        pending_dps_[i].deadline_ms = 0ULL;
    }
}

uint32_t DijunCamClientSession::ActivePendingDpsCount()
{
    pthread_mutex_lock(&io_lock_);
    const uint32_t cnt = ReapAndCountPendingDpsLocked();
    pthread_mutex_unlock(&io_lock_);
    return cnt;
}

uint64_t DijunCamClientSession::NextPendingDpsDeadlineMs()
{
    pthread_mutex_lock(&io_lock_);
    (void)ReapAndCountPendingDpsLocked();
    uint64_t best = 0ULL;
    for (size_t i = 0; i < kMaxClientPendingDps; ++i) {
        if (!pending_dps_[i].active) continue;
        if (best == 0ULL || pending_dps_[i].deadline_ms < best) {
            best = pending_dps_[i].deadline_ms;
        }
    }
    pthread_mutex_unlock(&io_lock_);
    return best;
}

bool DijunCamClientSession::DisconnectIfIdle()
{
    pthread_mutex_lock(&io_lock_);
    const uint32_t pending_dps = ReapAndCountPendingDpsLocked();
    if (closing_ ||
        __atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE) < 0 ||
        __atomic_load_n(&session_id_, __ATOMIC_ACQUIRE) != 0ULL ||
        __atomic_load_n(&last_aborted_sid_, __ATOMIC_ACQUIRE) != 0ULL ||
        inflight_rpcs_ > 0 ||
        active_io_users_ > 0 ||
        waiters_head_ != nullptr ||
        reader_active_ ||
        pending_dps > 0u) {
        pthread_mutex_unlock(&io_lock_);
        return false;
    }
    const int close_fd = __atomic_exchange_n(&sock_fd_, -1, __ATOMIC_ACQ_REL);
    if (close_fd >= 0) {
        close(close_fd);
    }
    __atomic_store_n(&soft_aborted_inflight_, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&last_synced_hald8_color_hash_, 0u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&io_lock_);
    return (close_fd >= 0);
}

void DijunCamClientSession::CloseSocketLocked(bool keep_last_aborted_sid, int wake_err)
{
    if (closing_) {
        while (closing_) {
            pthread_cond_wait(&io_done_cv_, &io_lock_);
        }
        return;
    }
    const int cur_fd = __atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE);
    if (cur_fd < 0) {
        if (!keep_last_aborted_sid) {
            __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
        }
        return;
    }
    closing_ = true;
    const uint64_t cur_sid = __atomic_load_n(&session_id_, __ATOMIC_ACQUIRE);
    if (keep_last_aborted_sid && cur_sid != 0ULL) {
        __atomic_store_n(&last_aborted_sid_, cur_sid, __ATOMIC_RELEASE);
    }
    (void)shutdown(cur_fd, SHUT_RDWR);
    wake_eventfd(abort_efd_);
    pthread_cond_broadcast(&demux_cv_);
    while (active_io_users_ > 0) {
        pthread_cond_wait(&io_done_cv_, &io_lock_);
    }
    const int close_fd = __atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE);
    if (close_fd >= 0) {
        __atomic_store_n(&sock_fd_, -1, __ATOMIC_RELEASE);
        close(close_fd);
    }
    __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&soft_aborted_inflight_, 0, __ATOMIC_RELEASE);
    while (waiters_head_ != nullptr) {
        PendingWaiter *w = waiters_head_;
        UnlinkWaiterLocked(w);
        w->rc = wake_err;
        w->done = true;
    }
    closing_ = false;
    pthread_cond_broadcast(&demux_cv_);
    pthread_cond_broadcast(&io_done_cv_);
}

void DijunCamClientSession::Disconnect()
{
    pthread_mutex_lock(&io_lock_);
    ClearAllPendingDpsLocked();
    CloseSocketLocked(false, -ENOTCONN);
    __atomic_store_n(&last_aborted_sid_, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&last_synced_hald8_color_hash_, 0u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&io_lock_);
}

void DijunCamClientSession::UnlinkWaiterLocked(PendingWaiter *w)
{
    if (!w || !w->linked) {
        return;
    }
    if (w->prev) {
        w->prev->next = w->next;
    } else {
        waiters_head_ = w->next;
    }
    if (w->next) {
        w->next->prev = w->prev;
    } else {
        waiters_tail_ = w->prev;
    }
    w->prev = nullptr;
    w->next = nullptr;
    w->linked = false;
}

int DijunCamClientSession::WaitRegisteredLocked(PendingWaiter *w, int timeout_ms)
{
    uint8_t scratch[4096];
    const bool zero_budget = (timeout_ms <= 0);
    const uint64_t budget_ms = (timeout_ms > 0) ? static_cast<uint64_t>(timeout_ms) : 0ULL;
    struct timespec deadline_ts{};
    add_mono_deadline_ms(budget_ms, &deadline_ts);
    const uint64_t deadline_ns = ts_to_ns(deadline_ts);
    bool tried_zero_poll = false;

    for (;;) {
        if (w->done) {
            UnlinkWaiterLocked(w);
            return w->rc;
        }
        const int abt_mode = w->is_frame_wait ? __atomic_load_n(&abort_frame_wait_, __ATOMIC_ACQUIRE) : 0;
        const int abt_still = w->is_still_wait ? __atomic_load_n(&abort_still_wait_, __ATOMIC_ACQUIRE) : 0;
        if (abt_mode != 0 || abt_still != 0) {
            UnlinkWaiterLocked(w);
            if (abt_mode == 2) {
                CloseSocketLocked(true, -ECANCELED);
            } else {
                __atomic_store_n(&soft_aborted_inflight_, 1, __ATOMIC_RELEASE);
                if (abt_still != 0) {
                    __atomic_store_n(&abort_still_wait_, 0, __ATOMIC_RELEASE);
                    if (__atomic_load_n(&abort_frame_wait_, __ATOMIC_ACQUIRE) == 0) {
                        drain_eventfd(abort_efd_);
                    }
                }
            }
            return -ECANCELED;
        }
        if (__atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE) < 0 || closing_) {
            UnlinkWaiterLocked(w);
            return -ENOTCONN;
        }
        struct timespec now_ts{};
        (void)clock_gettime(CLOCK_MONOTONIC, &now_ts);
        const uint64_t now_ns = ts_to_ns(now_ts);
        if (!zero_budget && now_ns >= deadline_ns) {
            UnlinkWaiterLocked(w);
            return -ETIMEDOUT;
        }
        if (zero_budget && tried_zero_poll) {
            UnlinkWaiterLocked(w);
            return -ETIMEDOUT;
        }

        if (reader_active_) {
            if (zero_budget) {
                UnlinkWaiterLocked(w);
                return -ETIMEDOUT;
            }
            (void)pthread_cond_timedwait(&demux_cv_, &io_lock_, &deadline_ts);
            continue;
        }

        /* Elect this thread as Reader Leader for sock_fd_ */
        const int rfd = __atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE);
        if (rfd < 0 || closing_) {
            UnlinkWaiterLocked(w);
            return -ENOTCONN;
        }
        reader_active_ = true;
        ++active_io_users_;
        tried_zero_poll = true;

        int rem_ms = 0;
        if (!zero_budget && deadline_ns > now_ns) {
            const uint64_t rem_ns = deadline_ns - now_ns;
            rem_ms = static_cast<int>((rem_ns + 999999ULL) / 1000000ULL);
        }
        const int step_cap = w->is_frame_wait ? 10 : 20;
        const int wait_step = (rem_ms > step_cap) ? step_cap : rem_ms;
        pthread_mutex_unlock(&io_lock_);

        struct pollfd pfds[2];
        pfds[0].fd = rfd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        nfds_t nfds = 1;
        if (abort_efd_ >= 0) {
            pfds[1].fd = abort_efd_;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2;
        }
        int pr = poll(pfds, nfds, wait_step);
        int poll_err = (pr < 0) ? errno : 0;

        if (pr > 0 && nfds == 2 && (pfds[1].revents & POLLIN) != 0) {
            drain_eventfd(abort_efd_);
        }

        bool have_pkt = false;
        int recv_rc = 0;
        struct dijun_sc_hdr40 hdr{};
        int rx_fds[DIJUN_SC_MAX_FDS];
        for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) {
            rx_fds[i] = -1;
        }
        bool peer_hup = false;

        if (pr > 0 && (pfds[0].revents & POLLIN) != 0) {
            recv_rc = dijun_sc_recv(rfd, &hdr, scratch, sizeof(scratch), rx_fds, nullptr);
            have_pkt = true;
        } else if (pr > 0 && (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            peer_hup = true;
        }

        pthread_mutex_lock(&io_lock_);
        --active_io_users_;
        reader_active_ = false;
        if (active_io_users_ == 0) {
            pthread_cond_broadcast(&io_done_cv_);
        }
        pthread_cond_broadcast(&demux_cv_);

        if (pr < 0) {
            if (poll_err == EINTR) {
                continue;
            }
            UnlinkWaiterLocked(w);
            return -poll_err;
        }

        if (have_pkt) {
            if (recv_rc != 0) {
                dijun_close_fds(rx_fds, DIJUN_SC_MAX_FDS);
                const bool already_closing = closing_;
                UnlinkWaiterLocked(w);
                if (!already_closing) {
                    CloseSocketLocked(false, recv_rc);
                }
                return already_closing ? -ENOTCONN : recv_rc;
            }

            if (hdr.opcode == DIJUN_CAM_EVT_PREEMPTED &&
                hdr.payload_len >= sizeof(struct dijun_cam_preempt_evt)) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                struct dijun_cam_preempt_evt pe{};
                memcpy(&pe, scratch, sizeof(pe));
                __atomic_store_n(&preempted_flag_, 1, __ATOMIC_RELEASE);
                const uint64_t sid = __atomic_exchange_n(&session_id_, 0ULL, __ATOMIC_ACQ_REL);
                uint32_t rel_seq = seq_gen_++;
                if (rel_seq == 0u) {
                    rel_seq = seq_gen_++;
                }
                for (PendingWaiter *pw = waiters_head_; pw != nullptr;) {
                    PendingWaiter *nxt = pw->next;
                    if (pw->expected_seq == 0u &&
                        (pw->expected_op1 == DIJUN_CAM_EVT_PREEMPTED ||
                         pw->expected_op2 == DIJUN_CAM_EVT_PREEMPTED)) {
                        UnlinkWaiterLocked(pw);
                        if (pw->hdr_out) {
                            *pw->hdr_out = hdr;
                        }
                        pw->rc = 0;
                        pw->done = true;
                    }
                    pw = nxt;
                }
                pthread_cond_broadcast(&demux_cv_);
                DijunCamPreemptCallback cb = preempt_cb_;
                void *ctx = preempt_ctx_;
                pthread_mutex_unlock(&io_lock_);

                if (sid != 0ULL) {
                    struct dijun_cam_release_req rel{};
                    rel.session_id = sid;
                    rel.reason = 1u;
                    struct dijun_sc_hdr40 rh{};
                    rh.subsys = DIJUN_SC_SUBSYS_CAM;
                    rh.opcode = DIJUN_CAM_OP_RELEASE_SESSION;
                    rh.flags = DIJUN_SC_FLAG_REQ;
                    rh.seq_id = rel_seq;
                    rh.payload_len = sizeof(rel);
                    pthread_mutex_lock(&tx_lock_);
                    pthread_mutex_lock(&io_lock_);
                    const int sfd = (!closing_) ? __atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE) : -1;
                    if (sfd >= 0) {
                        ++active_io_users_;
                    }
                    pthread_mutex_unlock(&io_lock_);
                    if (sfd >= 0) {
                        (void)dijun_sc_send(sfd, &rh, &rel, nullptr, 0);
                        pthread_mutex_lock(&io_lock_);
                        if (--active_io_users_ == 0) {
                            pthread_cond_broadcast(&io_done_cv_);
                        }
                        pthread_mutex_unlock(&io_lock_);
                    }
                    pthread_mutex_unlock(&tx_lock_);
                }
                if (cb) {
                    cb(pe.victim_session_id, pe.new_owner_route, ctx);
                }
                pthread_mutex_lock(&io_lock_);
                continue;
            }

            if (hdr.opcode == DIJUN_CAM_EVT_DEVICE_AVAILABLE) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                __atomic_store_n(&preempted_flag_, 0, __ATOMIC_RELEASE);
                for (PendingWaiter *pw = waiters_head_; pw != nullptr;) {
                    PendingWaiter *nxt = pw->next;
                    if (pw->expected_seq == 0u &&
                        (pw->expected_op1 == DIJUN_CAM_EVT_DEVICE_AVAILABLE ||
                         pw->expected_op2 == DIJUN_CAM_EVT_DEVICE_AVAILABLE)) {
                        UnlinkWaiterLocked(pw);
                        if (pw->hdr_out) {
                            *pw->hdr_out = hdr;
                        }
                        pw->rc = 0;
                        pw->done = true;
                    }
                    pw = nxt;
                }
                pthread_cond_broadcast(&demux_cv_);
                DijunCamAvailableCallback acb = avail_cb_;
                void *actx = avail_ctx_;
                pthread_mutex_unlock(&io_lock_);
                if (acb) {
                    acb(actx);
                }
                pthread_mutex_lock(&io_lock_);
                continue;
            }

            PendingWaiter *match = nullptr;
            for (PendingWaiter *pw = waiters_head_; pw != nullptr; pw = pw->next) {
                const bool seq_ok = (pw->expected_seq == 0u || hdr.seq_id == 0u || pw->expected_seq == hdr.seq_id);
                const bool op_ok = (hdr.opcode == pw->expected_op1 ||
                                    (pw->expected_op2 != 0u && hdr.opcode == pw->expected_op2));
                if (seq_ok && op_ok) {
                    match = pw;
                    break;
                }
            }
            if (match != nullptr) {
                UnlinkWaiterLocked(match);
                if (match->payload_cap == 0u && hdr.payload_len > 0u && match->payload_out != nullptr) {
                    dijun_close_fds(rx_fds, hdr.fd_count);
                    match->rc = -ENOBUFS;
                } else {
                    if (match->hdr_out) {
                        *match->hdr_out = hdr;
                    }
                    if (hdr.payload_len > 0u && match->payload_out && match->payload_cap > 0u) {
                        const size_t cp = (hdr.payload_len <= match->payload_cap) ? hdr.payload_len : match->payload_cap;
                        memcpy(match->payload_out, scratch, cp);
                    }
                    if (match->fds_out && hdr.status == 0) {
                        for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) {
                            match->fds_out[i] = rx_fds[i];
                        }
                    } else {
                        dijun_close_fds(rx_fds, hdr.fd_count);
                    }
                    match->rc = hdr.status;
                }
                match->done = true;
                pthread_cond_broadcast(&demux_cv_);
                continue;
            }

            /* Unmatched late/stale reply or unrelated async event -> drop cleanly */
            dijun_close_fds(rx_fds, hdr.fd_count);
            __atomic_store_n(&soft_aborted_inflight_, 0, __ATOMIC_RELEASE);
            continue;
        }

        if (peer_hup) {
            const bool already_closing = closing_;
            UnlinkWaiterLocked(w);
            if (!already_closing) {
                CloseSocketLocked(false, -ECONNRESET);
            }
            return already_closing ? -ENOTCONN : -ECONNRESET;
        }
    }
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
    PendingWaiter w;
    w.expected_op1 = expected_op1;
    w.expected_op2 = expected_op2;
    w.expected_seq = expected_seq;
    w.is_still_wait =
        (expected_op1 == DIJUN_CAM_OP_CAPTURE_STILL ||
         expected_op2 == DIJUN_CAM_OP_CAPTURE_STILL);
    w.is_frame_wait =
        (expected_op1 == DIJUN_CAM_EVT_FRAME_READY ||
         expected_op2 == DIJUN_CAM_OP_QUEUE_FRAME ||
         w.is_still_wait ||
         expected_op1 == DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW ||
         expected_op2 == DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW);
    w.hdr_out = hdr_out;
    w.payload_out = payload_out;
    w.payload_cap = payload_cap;
    w.fds_out = fds_out;
    w.prev = waiters_tail_;
    w.next = nullptr;
    w.linked = true;
    if (waiters_tail_) {
        waiters_tail_->next = &w;
    } else {
        waiters_head_ = &w;
    }
    waiters_tail_ = &w;
    return WaitRegisteredLocked(&w, timeout_ms);
}

int DijunCamClientSession::SendAndWaitRpc(
    bool require_session,
    uint16_t opcode,
    const void *req_payload,
    uint32_t req_len,
    const int *tx_fds,
    uint8_t tx_fd_count,
    const uint8_t *tx_fd_roles,
    uint16_t expected_op1,
    uint16_t expected_op2,
    struct dijun_sc_hdr40 *rhdr_out,
    void *resp_payload,
    size_t resp_cap,
    int *rx_fds_out,
    int timeout_ms,
    uint64_t *sid_field_patch,
    bool auto_connect)
{
    uint8_t req_copy[2048];
    if (req_len > sizeof(req_copy)) {
        return -EMSGSIZE;
    }
    if (req_payload && req_len > 0u) {
        memcpy(req_copy, req_payload, req_len);
    }

    PendingWaiter w;
    w.expected_op1 = expected_op1;
    w.expected_op2 = expected_op2;
    w.is_still_wait =
        (expected_op1 == DIJUN_CAM_OP_CAPTURE_STILL ||
         expected_op2 == DIJUN_CAM_OP_CAPTURE_STILL);
    w.is_frame_wait =
        (expected_op1 == DIJUN_CAM_EVT_FRAME_READY ||
         expected_op2 == DIJUN_CAM_OP_QUEUE_FRAME ||
         w.is_still_wait ||
         expected_op1 == DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW ||
         expected_op2 == DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW);
    w.hdr_out = rhdr_out;
    w.payload_out = resp_payload;
    w.payload_cap = resp_cap;
    w.fds_out = rx_fds_out;

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = opcode;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.fd_count = tx_fd_count;
    if (tx_fd_roles && tx_fd_count > 0u) {
        for (uint8_t i = 0u; i < tx_fd_count && i < DIJUN_SC_MAX_FDS; ++i) {
            hdr.fd_roles[i] = tx_fd_roles[i];
        }
    }
    hdr.payload_len = req_len;

    pthread_mutex_lock(&tx_lock_);
    pthread_mutex_lock(&io_lock_);
    if (auto_connect) {
        while (closing_) {
            pthread_cond_wait(&io_done_cv_, &io_lock_);
        }
        if (__atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE) < 0) {
            int crc = ConnectLocked(nullptr);
            if (crc != 0) {
                pthread_mutex_unlock(&io_lock_);
                pthread_mutex_unlock(&tx_lock_);
                return crc;
            }
        }
    } else if (closing_ || __atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE) < 0) {
        pthread_mutex_unlock(&io_lock_);
        pthread_mutex_unlock(&tx_lock_);
        return -ENOTCONN;
    }
    const uint64_t sid = __atomic_load_n(&session_id_, __ATOMIC_ACQUIRE);
    if (require_session && sid == 0ULL) {
        pthread_mutex_unlock(&io_lock_);
        pthread_mutex_unlock(&tx_lock_);
        return -ENOTCONN;
    }
    if (sid_field_patch != nullptr && req_len >= sizeof(uint64_t)) {
        const ptrdiff_t off = reinterpret_cast<const uint8_t *>(sid_field_patch) -
                              reinterpret_cast<const uint8_t *>(req_payload);
        if (off >= 0 && static_cast<size_t>(off) + sizeof(uint64_t) <= req_len) {
            memcpy(req_copy + off, &sid, sizeof(sid));
        }
    }
    hdr.seq_id = seq_gen_++;
    if (hdr.seq_id == 0u) {
        hdr.seq_id = seq_gen_++;
    }
    w.expected_seq = hdr.seq_id;
    w.prev = waiters_tail_;
    w.next = nullptr;
    w.linked = true;
    if (waiters_tail_) {
        waiters_tail_->next = &w;
    } else {
        waiters_head_ = &w;
    }
    waiters_tail_ = &w;

    const int sfd = __atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE);
    ++inflight_rpcs_;
    ++active_io_users_;
    pthread_mutex_unlock(&io_lock_);

    const int send_rc = dijun_sc_send(sfd, &hdr, (req_len > 0u) ? req_copy : nullptr, tx_fds, 0);

    pthread_mutex_lock(&io_lock_);
    if (--active_io_users_ == 0) {
        pthread_cond_broadcast(&io_done_cv_);
    }
    if (send_rc != 0) {
        UnlinkWaiterLocked(&w);
        --inflight_rpcs_;
        const bool need_close = (send_rc != -EINVAL && !closing_);
        pthread_mutex_unlock(&io_lock_);
        pthread_mutex_unlock(&tx_lock_);
        if (need_close) {
            pthread_mutex_lock(&io_lock_);
            CloseSocketLocked(false, send_rc);
            pthread_mutex_unlock(&io_lock_);
        }
        return send_rc;
    }
    pthread_mutex_unlock(&io_lock_);
    pthread_mutex_unlock(&tx_lock_);

    pthread_mutex_lock(&io_lock_);
    const int wait_rc = WaitRegisteredLocked(&w, timeout_ms);
    if (wait_rc == 0 && opcode == DIJUN_CAM_OP_ACQUIRE_SESSION &&
        resp_payload && resp_cap >= sizeof(struct dijun_cam_acquire_resp)) {
        /* Latch session_id_ atomically under io_lock_ BEFORE releasing inflight_rpcs_
         * so concurrent DisconnectIfIdle() can NEVER tear down a freshly acquired session. */
        struct dijun_cam_acquire_resp aresp{};
        memcpy(&aresp, resp_payload, sizeof(aresp));
        __atomic_store_n(&session_id_, aresp.session_id, __ATOMIC_RELEASE);
    }
    if (wait_rc == -ETIMEDOUT && opcode == DIJUN_CAM_OP_STOP_STREAM && !closing_) {
        CloseSocketLocked(false, -ETIMEDOUT);
    }
    --inflight_rpcs_;
    pthread_mutex_unlock(&io_lock_);
    return wait_rc;
}

int DijunCamClientSession::PumpAsyncEvents(int timeout_ms)
{
    pthread_mutex_lock(&io_lock_);
    if (closing_ || __atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE) < 0) {
        pthread_mutex_unlock(&io_lock_);
        return -ENOTCONN;
    }
    ++inflight_rpcs_;
    struct dijun_sc_hdr40 hdr{};
    int rc = WaitMatchingReply(DIJUN_CAM_EVT_PREEMPTED, DIJUN_CAM_EVT_DEVICE_AVAILABLE, &hdr, nullptr, 0, nullptr, timeout_ms);
    --inflight_rpcs_;
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::ResolveAcquireTimeoutMs(uint32_t route) noexcept
{
    /* Cold-start HMOS Route-A AcquireSession triggers EnsureAidlReadyLocked() inside
     * xring_cam_host (cam_s1 start_timeout_ms=12000 / lease_timeout_ms=13000 + ISP boot
     * + 11-cam discovery); a 3000ms timeout deterministically fails with -ETIMEDOUT (-110)
     * from 0-resident STANDBY_IDLE. Keep Route-B / A_SHARE bounded at 3000ms. */
    int acq_timeout_ms = (route == DIJUN_CAM_ROUTE_HMOS_A) ? 15000 : 3000;
    const char *env_ato = getenv("DIJUN_CAM_CLIENT_ACQ_TIMEOUT_MS");
    if (env_ato && env_ato[0]) {
        int v = atoi(env_ato);
        if (v >= 50 && v <= 30000) acq_timeout_ms = v;
    }
    return acq_timeout_ms;
}

int DijunCamClientSession::AcquireSession(
    uint32_t route,
    const char *camera_id,
    uint32_t sensor_id,
    struct dijun_cam_acquire_resp *resp_out,
    uint32_t explicit_priority)
{
    pthread_mutex_lock(&io_lock_);
    __atomic_store_n(&preempted_flag_, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&io_lock_);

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

    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_acquire_resp resp{};
    const int acq_timeout_ms = ResolveAcquireTimeoutMs(route);
    int rc = SendAndWaitRpc(
        false,
        DIJUN_CAM_OP_ACQUIRE_SESSION,
        &req,
        sizeof(req),
        nullptr,
        0u,
        nullptr,
        DIJUN_CAM_OP_ACQUIRE_SESSION,
        0u,
        &rhdr,
        &resp,
        sizeof(resp),
        nullptr,
        acq_timeout_ms,
        nullptr,
        /*auto_connect=*/true);
    if (rc == 0) {
        pthread_mutex_lock(&io_lock_);
        __atomic_store_n(&session_id_, resp.session_id, __ATOMIC_RELEASE);
        route_ = route;
        pthread_mutex_unlock(&io_lock_);
        if (resp_out) {
            *resp_out = resp;
        }
        if (route == DIJUN_CAM_ROUTE_HMOS_A) {
            (void)SyncHostHald8ColorConfIfChanged(nullptr);
        }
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
    struct dijun_cam_stream_cfg_req req{};
    req.preview_width = preview_w;
    req.preview_height = preview_h;
    req.preview_format = (preview_format != 0u) ? preview_format : DIJUN_CAM_WIRE_FMT_NV12;
    req.capture_width = capture_w;
    req.capture_height = capture_h;
    req.dps_enabled = dps_enabled ? 1u : 0u;

    /* Cold-start budget must exceed cam_s1 start_timeout_ms (12000ms) / lease_timeout_ms
     * (13000ms) + xrisp-rproc firmware boot + configureStreams so CameraDaemon never fires
     * premature -110 transient timeouts and overlapping reconnect retries on first open. */
    int cfg_timeout_ms = 15000;
    const char *env_cto = getenv("DIJUN_CAM_CLIENT_CFG_TIMEOUT_MS");
    if (env_cto && env_cto[0]) {
        int v = atoi(env_cto);
        if (v >= 50 && v <= 30000) cfg_timeout_ms = v;
    }

    struct dijun_sc_hdr40 rhdr{};
    return SendAndWaitRpc(
        true,
        DIJUN_CAM_OP_CONFIGURE_STREAMS,
        &req,
        sizeof(req),
        nullptr,
        0u,
        nullptr,
        DIJUN_CAM_OP_CONFIGURE_STREAMS,
        0u,
        &rhdr,
        nullptr,
        0u,
        nullptr,
        cfg_timeout_ms,
        &req.session_id);
}

int DijunCamClientSession::StopStream(uint32_t reason)
{
    if (__atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE) < 0 ||
        __atomic_load_n(&session_id_, __ATOMIC_ACQUIRE) == 0ULL) {
        return 0;
    }
    struct dijun_cam_stop_stream_req req{};
    req.reason = reason;

    int stop_timeout_ms = 500;
    const char *env_sto = getenv("DIJUN_CAM_STOP_TIMEOUT_MS");
    if (env_sto && env_sto[0]) {
        int v = atoi(env_sto);
        if (v >= 20 && v <= 5000) stop_timeout_ms = v;
    }

    struct dijun_sc_hdr40 rhdr{};
    int rc = SendAndWaitRpc(
        true,
        DIJUN_CAM_OP_STOP_STREAM,
        &req,
        sizeof(req),
        nullptr,
        0u,
        nullptr,
        DIJUN_CAM_OP_STOP_STREAM,
        0u,
        &rhdr,
        nullptr,
        0u,
        nullptr,
        stop_timeout_ms,
        &req.session_id);
    if (rc == -ENOTCONN) {
        return 0;
    }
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

    struct dijun_cam_frame_req req{};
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

    int q_timeout_ms = 5000;
    const char *env_qto = getenv("DIJUN_CAM_CLIENT_FRAME_TIMEOUT_MS");
    if (env_qto && env_qto[0]) {
        int v = atoi(env_qto);
        if (v >= 50 && v <= 20000) q_timeout_ms = v;
    }

    int tx_fds[2] = {dmabuf_fd, acq_fence_fd};
    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_frame_meta meta{};
    int rx_fds[DIJUN_SC_MAX_FDS];
    for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) {
        rx_fds[i] = -1;
    }
    int rc = SendAndWaitRpc(
        true,
        DIJUN_CAM_OP_QUEUE_FRAME,
        &req,
        sizeof(req),
        tx_fds,
        2u,
        nullptr,
        DIJUN_CAM_EVT_FRAME_READY,
        DIJUN_CAM_OP_QUEUE_FRAME,
        &rhdr,
        &meta,
        sizeof(meta),
        rx_fds,
        q_timeout_ms,
        &req.session_id);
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

    struct dijun_cam_quickview_req req{};
    req.capture_seq = capture_seq;
    req.qv_width = qv_width;
    req.qv_height = qv_height;
    req.qv_byte_size = qv_byte_size;
    req.full_width = full_width;
    req.full_height = full_height;

    int tx_fds[2] = {qv_dmabuf_fd, acq_fence_fd};
    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_quickview_resp resp{};
    int rx_fds[DIJUN_SC_MAX_FDS];
    for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) {
        rx_fds[i] = -1;
    }
    int rc = SendAndWaitRpc(
        true,
        DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW,
        &req,
        sizeof(req),
        tx_fds,
        2u,
        nullptr,
        DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW,
        0u,
        &rhdr,
        &resp,
        sizeof(resp),
        rx_fds,
        4000,
        &req.session_id);
    if (rc == 0) {
        if (rhdr.fd_count == 2) {
            *out_qv_dmabuf_fd = rx_fds[0];
            *out_rel_fence_fd = rx_fds[1];
            if (resp.image_id[0]) {
                pthread_mutex_lock(&io_lock_);
                RegisterPendingDpsLocked(resp.image_id);
                pthread_mutex_unlock(&io_lock_);
            }
            if (resp_out) {
                *resp_out = resp;
            }
        } else {
            dijun_close_fds(rx_fds, rhdr.fd_count);
            rc = -EBADMSG;
        }
    }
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

    struct dijun_cam_dps_req req{};
    copy_cstr(req.image_id, sizeof(req.image_id), image_id);

    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_dps_done_msg done{};
    int rx_fds[DIJUN_SC_MAX_FDS];
    for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) {
        rx_fds[i] = -1;
    }
    /* Wave C4 R1 P0-1: Stage-2 DPS MUST execute even after foreground CameraDevice::Close()
     * cleared session_id_ to 0 (server matches by image_id and defers Layer-4 lease release). */
    int rc = SendAndWaitRpc(
        /*require_session=*/false,
        DIJUN_CAM_OP_DPS_PROCESS_IMAGE,
        &req,
        sizeof(req),
        nullptr,
        0u,
        nullptr,
        DIJUN_CAM_EVT_DPS_PROCESS_DONE_EXT,
        0u,
        &rhdr,
        &done,
        sizeof(done),
        rx_fds,
        4000,
        &req.session_id,
        /*auto_connect=*/true);
    pthread_mutex_lock(&io_lock_);
    CompletePendingDpsLocked(image_id);
    pthread_mutex_unlock(&io_lock_);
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
    return rc;
}

int DijunCamClientSession::ReleaseSession(uint32_t reason)
{
    return ReleaseSessionIfMatches(0ULL, reason);
}

int DijunCamClientSession::ReleaseSessionIfMatches(uint64_t expected_sid, uint32_t reason)
{
    pthread_mutex_lock(&tx_lock_);
    pthread_mutex_lock(&io_lock_);
    const uint64_t cur_sid = __atomic_load_n(&session_id_, __ATOMIC_ACQUIRE);
    const uint64_t abt_sid = __atomic_load_n(&last_aborted_sid_, __ATOMIC_ACQUIRE);
    uint64_t target_sid = expected_sid;
    if (expected_sid == 0ULL) {
        target_sid = (cur_sid != 0ULL) ? cur_sid : abt_sid;
    } else if (cur_sid != expected_sid && abt_sid != expected_sid) {
        if (cur_sid != 0ULL) {
            fprintf(stderr,
                    "dijun_cam_client: ReleaseSessionIfMatches mismatch expected=0x%llx active=0x%llx aborted=0x%llx\n",
                    (unsigned long long)expected_sid, (unsigned long long)cur_sid,
                    (unsigned long long)abt_sid);
        }
        pthread_mutex_unlock(&io_lock_);
        pthread_mutex_unlock(&tx_lock_);
        return 0;
    }
    if (target_sid == 0ULL) {
        pthread_mutex_unlock(&io_lock_);
        pthread_mutex_unlock(&tx_lock_);
        return 0;
    }
    if (closing_ || __atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE) < 0) {
        int crc = ConnectLocked(nullptr);
        if (crc != 0) {
            if (expected_sid == 0ULL || __atomic_load_n(&last_aborted_sid_, __ATOMIC_ACQUIRE) == expected_sid) {
                __atomic_store_n(&last_aborted_sid_, 0ULL, __ATOMIC_RELEASE);
            }
            if (expected_sid == 0ULL || __atomic_load_n(&session_id_, __ATOMIC_ACQUIRE) == expected_sid) {
                __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
            }
            pthread_mutex_unlock(&io_lock_);
            pthread_mutex_unlock(&tx_lock_);
            return 0;
        }
        const uint64_t cur_sid2 = __atomic_load_n(&session_id_, __ATOMIC_ACQUIRE);
        const uint64_t abt_sid2 = __atomic_load_n(&last_aborted_sid_, __ATOMIC_ACQUIRE);
        if (expected_sid == 0ULL) {
            target_sid = (cur_sid2 != 0ULL) ? cur_sid2 : abt_sid2;
        } else if (cur_sid2 != expected_sid && abt_sid2 != expected_sid) {
            pthread_mutex_unlock(&io_lock_);
            pthread_mutex_unlock(&tx_lock_);
            return 0;
        }
        if (target_sid == 0ULL) {
            pthread_mutex_unlock(&io_lock_);
            pthread_mutex_unlock(&tx_lock_);
            return 0;
        }
    }

    int rel_timeout_ms = 500;
    const char *env_rto = getenv("DIJUN_CAM_RELEASE_TIMEOUT_MS");
    if (env_rto && env_rto[0]) {
        int v = atoi(env_rto);
        if (v >= 20 && v <= 5000) rel_timeout_ms = v;
    }
    (void)__atomic_exchange_n(&soft_aborted_inflight_, 0, __ATOMIC_ACQ_REL);

    struct dijun_cam_release_req req{};
    req.session_id = target_sid;
    req.reason = reason;

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_CAM_OP_RELEASE_SESSION;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq_gen_++;
    if (hdr.seq_id == 0u) {
        hdr.seq_id = seq_gen_++;
    }
    hdr.payload_len = sizeof(req);

    struct dijun_sc_hdr40 rhdr{};
    PendingWaiter w;
    w.expected_op1 = DIJUN_CAM_OP_RELEASE_SESSION;
    w.expected_seq = hdr.seq_id;
    w.hdr_out = &rhdr;
    w.prev = waiters_tail_;
    w.next = nullptr;
    w.linked = true;
    if (waiters_tail_) {
        waiters_tail_->next = &w;
    } else {
        waiters_head_ = &w;
    }
    waiters_tail_ = &w;

    const int sfd = __atomic_load_n(&sock_fd_, __ATOMIC_ACQUIRE);
    ++inflight_rpcs_;
    ++active_io_users_;
    pthread_mutex_unlock(&io_lock_);

    int rc = dijun_sc_send(sfd, &hdr, &req, nullptr, 0);

    pthread_mutex_lock(&io_lock_);
    if (--active_io_users_ == 0) {
        pthread_cond_broadcast(&io_done_cv_);
    }
    pthread_mutex_unlock(&tx_lock_);

    if (rc == 0) {
        int wrc = WaitRegisteredLocked(&w, rel_timeout_ms);
        if (wrc == -ETIMEDOUT && !closing_) {
            CloseSocketLocked(false, -ETIMEDOUT);
        }
    } else {
        UnlinkWaiterLocked(&w);
        if (rc != -EINVAL && !closing_) {
            CloseSocketLocked(false, rc);
        }
    }
    if (expected_sid == 0ULL || __atomic_load_n(&session_id_, __ATOMIC_ACQUIRE) == expected_sid) {
        __atomic_store_n(&session_id_, 0ULL, __ATOMIC_RELEASE);
    }
    if (expected_sid == 0ULL || __atomic_load_n(&last_aborted_sid_, __ATOMIC_ACQUIRE) == expected_sid) {
        __atomic_store_n(&last_aborted_sid_, 0ULL, __ATOMIC_RELEASE);
    }
    --inflight_rpcs_;
    pthread_mutex_unlock(&io_lock_);
    return rc;
}

int DijunCamClientSession::EnumCameras(struct dijun_cam_enum_resp *resp_out)
{
    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_enum_resp resp{};
    int rc = SendAndWaitRpc(
        false,
        DIJUN_CAM_OP_ENUM_CAMERAS,
        nullptr,
        0u,
        nullptr,
        0u,
        nullptr,
        DIJUN_CAM_OP_ENUM_CAMERAS,
        0u,
        &rhdr,
        &resp,
        sizeof(resp),
        nullptr,
        2500,
        nullptr,
        /*auto_connect=*/true);
    if (rc == 0 && resp_out) {
        *resp_out = resp;
    }
    return rc;
}

int DijunCamClientSession::GetCameraAbility(
    uint32_t sensor_id,
    const char *camera_id,
    struct dijun_cam_sensor_desc *desc_out)
{
    struct dijun_cam_ability_req req{};
    req.sensor_id = sensor_id;
    copy_cstr(req.camera_id, sizeof(req.camera_id), camera_id ? camera_id : "");

    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_sensor_desc resp{};
    int rc = SendAndWaitRpc(
        false,
        DIJUN_CAM_OP_GET_ABILITY,
        &req,
        sizeof(req),
        nullptr,
        0u,
        nullptr,
        DIJUN_CAM_OP_GET_ABILITY,
        0u,
        &rhdr,
        &resp,
        sizeof(resp),
        nullptr,
        2500,
        nullptr,
        /*auto_connect=*/true);
    if (rc == 0 && desc_out) {
        *desc_out = resp;
    }
    return rc;
}

int DijunCamClientSession::UpdateSettings(const struct dijun_cam_settings &settings)
{
    (void)SyncHostHald8ColorConfIfChanged(nullptr);
    pthread_mutex_lock(&io_lock_);
    /* Clear any pending one-shot still abort before dispatching settings so subsequent still
     * captures after lens switch are never spuriously aborted. */
    __atomic_store_n(&abort_still_wait_, 0, __ATOMIC_RELEASE);
    if (!closing_ && __atomic_load_n(&abort_frame_wait_, __ATOMIC_ACQUIRE) == 0) {
        drain_eventfd(abort_efd_);
    }
    pthread_mutex_unlock(&io_lock_);

    struct dijun_cam_settings req = settings;
    struct dijun_sc_hdr40 rhdr{};
    return SendAndWaitRpc(
        true,
        DIJUN_CAM_OP_UPDATE_SETTINGS,
        &req,
        sizeof(req),
        nullptr,
        0u,
        nullptr,
        DIJUN_CAM_OP_UPDATE_SETTINGS,
        0u,
        &rhdr,
        nullptr,
        0u,
        nullptr,
        3000,
        &req.session_id);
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

    struct dijun_cam_still_req req{};
    req.capture_seq = capture_seq;
    req.width = width;
    req.height = height;
    req.jpeg_quality = jpeg_quality ? jpeg_quality : 90u;
    req.dump_to_disk = (dump_to_disk ? static_cast<uint32_t>(DIJUN_STILL_FLAG_SAVE_DISK) : 0u) |
                       (still_flags & ~static_cast<uint32_t>(DIJUN_STILL_FLAG_SAVE_DISK));
    copy_cstr(req.out_path, sizeof(req.out_path), out_path ? out_path : "");

    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_still_resp resp{};
    int rx_fds[DIJUN_SC_MAX_FDS];
    for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) {
        rx_fds[i] = -1;
    }
    /* b000046-r3 P0-C / P0-A: Keep client RPC deadline strictly above backend recovery budget:
     *   - NIGHT: 5000ms Stage-1 + 1500ms Flush + 250ms Reclaim + 2000ms Reconnect + 3250ms clean 0x9002 = 12000ms (< 14500ms)
     *   - Still / 50MP reconnect+retry: 8000ms base + bounded reclaim/reconnect headroom (< 11000ms) */
    const int still_wait_ms = ((still_flags & DIJUN_STILL_FLAG_NIGHT_MULTIFRAME) != 0u) ? 14500 : 11000;
    int rc = SendAndWaitRpc(
        true,
        DIJUN_CAM_OP_CAPTURE_STILL,
        &req,
        sizeof(req),
        nullptr,
        0u,
        nullptr,
        DIJUN_CAM_OP_CAPTURE_STILL,
        0u,
        &rhdr,
        &resp,
        sizeof(resp),
        rx_fds,
        still_wait_ms,
        &req.session_id);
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
    return rc;
}

int DijunCamClientSession::PrelaunchWarmup(
    uint32_t sensor_id,
    uint32_t operation_mode,
    uint32_t ttl_ms)
{
    struct dijun_cam_prelaunch_req req{};
    req.sensor_id = sensor_id;
    req.operation_mode = operation_mode;
    req.ttl_ms = ttl_ms;

    struct dijun_sc_hdr40 rhdr{};
    return SendAndWaitRpc(
        /*require_session=*/false,
        DIJUN_CAM_OP_PRELAUNCH_WARMUP,
        &req,
        sizeof(req),
        nullptr,
        0u,
        nullptr,
        DIJUN_CAM_OP_PRELAUNCH_WARMUP,
        0u,
        &rhdr,
        nullptr,
        0u,
        nullptr,
        500,
        nullptr,
        /*auto_connect=*/true);
}

int DijunCamClientSession::SetColorCube(int cube_fd, uint32_t byte_size, bool enable)
{
    struct dijun_cam_color_cube_req req{};
    req.byte_size = byte_size;
    req.enable = enable ? 1u : 0u;
    int tx_fds[1] = {cube_fd};
    uint8_t roles[DIJUN_SC_MAX_FDS]{};
    roles[0] = DIJUN_SC_FD_DMABUF;

    struct dijun_sc_hdr40 rhdr{};
    return SendAndWaitRpc(
        false,
        DIJUN_CAM_OP_SET_COLOR_CUBE,
        &req,
        sizeof(req),
        (cube_fd >= 0) ? tx_fds : nullptr,
        (cube_fd >= 0) ? 1u : 0u,
        (cube_fd >= 0) ? roles : nullptr,
        DIJUN_CAM_OP_SET_COLOR_CUBE,
        0u,
        &rhdr,
        nullptr,
        0u,
        nullptr,
        3000,
        &req.session_id,
        /*auto_connect=*/true);
}

int DijunCamClientSession::SyncHald8ColorConfig(
    uint8_t global_enabled,
    uint8_t default_style,
    bool persist_shared)
{
    struct dijun_cam_hald8_color_cfg_sync_req req{};
    req.global_enabled = global_enabled ? 1u : 0u;
    req.default_style = default_style;
    req.persist_shared = persist_shared ? 1u : 0u;

    struct dijun_sc_hdr40 rhdr{};
    return SendAndWaitRpc(
        false,
        DIJUN_CAM_OP_SYNC_HALD8_COLOR_CONFIG,
        &req,
        sizeof(req),
        nullptr,
        0u,
        nullptr,
        DIJUN_CAM_OP_SYNC_HALD8_COLOR_CONFIG,
        0u,
        &rhdr,
        nullptr,
        0u,
        nullptr,
        1500,
        nullptr,
        /*auto_connect=*/true);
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
    struct dijun_cam_borrow_req req{};
    req.sensor_id = sensor_id;
    req.width = width;
    req.height = height;
    req.row_stride = row_stride;

    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_borrow_resp resp{};
    int rx_fds[DIJUN_SC_MAX_FDS];
    for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) {
        rx_fds[i] = -1;
    }
    int rc = SendAndWaitRpc(
        false,
        DIJUN_CAM_OP_BORROW_FRAME,
        &req,
        sizeof(req),
        nullptr,
        0u,
        nullptr,
        DIJUN_CAM_OP_BORROW_FRAME,
        0u,
        &rhdr,
        &resp,
        sizeof(resp),
        rx_fds,
        3000,
        nullptr,
        /*auto_connect=*/true);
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
    return rc;
}

int DijunCamClientSession::GetArbiterDiag(struct dijun_cam_arbiter_diag_resp *diag_out)
{
    struct dijun_sc_hdr40 rhdr{};
    struct dijun_cam_arbiter_diag_resp resp{};
    int rc = SendAndWaitRpc(
        false,
        DIJUN_CAM_OP_GET_ARBITER_DIAG,
        nullptr,
        0u,
        nullptr,
        0u,
        nullptr,
        DIJUN_CAM_OP_GET_ARBITER_DIAG,
        0u,
        &rhdr,
        &resp,
        sizeof(resp),
        nullptr,
        2500,
        nullptr,
        /*auto_connect=*/true);
    if (rc == 0 && diag_out) {
        *diag_out = resp;
    }
    return rc;
}
