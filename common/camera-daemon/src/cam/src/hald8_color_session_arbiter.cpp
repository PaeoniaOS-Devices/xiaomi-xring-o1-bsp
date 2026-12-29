/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun Dual-Stack Hald8Color Camera Session Arbiter & Zero-Copy
 * Shared DCIM Gallery Indexer (`hald8_color_session_arbiter.cpp`)
 * ============================================================================ */

#include "hald8_color_session_arbiter.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace {

uint64_t arb_mono_us()
{
    struct timespec ts{};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000L);
}

uint64_t arb_mono_ms()
{
    return arb_mono_us() / 1000ULL;
}

void copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1u;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

bool has_media_ext(const char *name)
{
    if (!name || name[0] == '.' || name[0] == '\0') {
        return false;
    }
    /* Skip transient Android MediaProvider / MiuiCamera staging prefixes */
    if (strncmp(name, ".pending-", 9) == 0 ||
        strncmp(name, ".trashed-", 9) == 0 ||
        strstr(name, ".tmp") != nullptr) {
        return false;
    }
    const char *dot = strrchr(name, '.');
    if (!dot) {
        return false;
    }
    return (strcasecmp(dot, ".jpg") == 0 ||
            strcasecmp(dot, ".jpeg") == 0 ||
            strcasecmp(dot, ".dng") == 0 ||
            strcasecmp(dot, ".mp4") == 0 ||
            strcasecmp(dot, ".heic") == 0);
}

int mkdir_p_one(const char *dir)
{
    if (!dir || !dir[0]) {
        return -EINVAL;
    }
    struct stat st{};
    if (stat(dir, &st) == 0 && S_ISDIR(st.st_mode)) {
        return 0;
    }
    char tmp[256];
    copy_str(tmp, sizeof(tmp), dir);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0775);
            *p = '/';
        }
    }
    if (mkdir(tmp, 0775) != 0 && errno != EEXIST) {
        return -errno;
    }
    return 0;
}

int copy_file_fallback(const char *src_path, const char *dst_path)
{
    char tmp_path[320];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", dst_path, static_cast<int>(getpid()));
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(tmp_path)) {
        return -ENAMETOOLONG;
    }
    int sfd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) {
        return -errno;
    }
    int dfd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0664);
    if (dfd < 0) {
        int err = -errno;
        close(sfd);
        return err;
    }
    uint8_t buf[16384];
    int rc = 0;
    for (;;) {
        ssize_t r = read(sfd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (r == 0) {
            break;
        }
        size_t off = 0u;
        while (off < static_cast<size_t>(r)) {
            ssize_t w = write(dfd, buf + off, static_cast<size_t>(r) - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                rc = -errno;
                break;
            }
            off += static_cast<size_t>(w);
        }
        if (rc != 0) break;
    }
    close(sfd);
    close(dfd);
    if (rc == 0) {
        if (rename(tmp_path, dst_path) != 0) {
            rc = -errno;
            (void)unlink(tmp_path);
        }
    } else {
        (void)unlink(tmp_path);
    }
    return rc;
}

} // namespace

DijunHald8ColorSessionArbiter::DijunHald8ColorSessionArbiter()
    : initialized_(false),
      inotify_fd_(-1),
      inotify_wd_(-1),
      screen_on_(true),
      screen_off_since_ms_(0ULL),
      screen_lock_yield_ms_(3000u),
      async_preempted_(0),
      synced_pos_(0u)
{
    pthread_mutex_init(&mu_, nullptr);
    memset(cam_sock_path_, 0, sizeof(cam_sock_path_));
    memset(shared_dcim_dir_, 0, sizeof(shared_dcim_dir_));
    memset(hmos_gallery_dir_, 0, sizeof(hmos_gallery_dir_));
    memset(gallery_index_path_, 0, sizeof(gallery_index_path_));
    memset(scanner_notify_path_, 0, sizeof(scanner_notify_path_));
    memset(provider_ctl_path_, 0, sizeof(provider_ctl_path_));
    memset(&stats_, 0, sizeof(stats_));
    stats_.handover_budget_ms = 120u;
    memset(synced_ring_, 0, sizeof(synced_ring_));
    cam_cli_.SetPreemptCallback(&DijunHald8ColorSessionArbiter::OnPreemptedStatic, this);
}

DijunHald8ColorSessionArbiter::~DijunHald8ColorSessionArbiter()
{
    Shutdown();
    pthread_mutex_destroy(&mu_);
}

void DijunHald8ColorSessionArbiter::OnPreemptedStatic(uint64_t, uint32_t, void *ctx)
{
    auto *self = static_cast<DijunHald8ColorSessionArbiter *>(ctx);
    if (self) {
        __atomic_store_n(&self->async_preempted_, 1, __ATOMIC_RELEASE);
    }
}

uint32_t DijunHald8ColorSessionArbiter::ClassifyContainerPackage(const char *package_name)
{
    if (!package_name || !package_name[0]) {
        return DIJUN_CAM_ROUTE_A_SHARE;
    }
    if (strcmp(package_name, "com.android.camera") == 0 ||
        strcmp(package_name, "com.xiaomi.camera") == 0) {
        return DIJUN_CAM_ROUTE_ANCO_B;
    }
    return DIJUN_CAM_ROUTE_A_SHARE;
}

int DijunHald8ColorSessionArbiter::Init(const struct dijun_hald8_color_arb_cfg *cfg)
{
    pthread_mutex_lock(&mu_);
    if (initialized_) {
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    const char *sock = (cfg && cfg->cam_sock_path && cfg->cam_sock_path[0])
                           ? cfg->cam_sock_path
                           : getenv("DIJUN_CAM_SOCKET");
    copy_str(cam_sock_path_, sizeof(cam_sock_path_),
             (sock && sock[0]) ? sock : DIJUN_CAM_SOCKET_PATH);

    const char *dcim = (cfg && cfg->shared_dcim_dir && cfg->shared_dcim_dir[0])
                           ? cfg->shared_dcim_dir
                           : "/data/dijun-shared/DCIM/Camera";
    copy_str(shared_dcim_dir_, sizeof(shared_dcim_dir_), dcim);

    const char *gal = (cfg && cfg->hmos_gallery_dir && cfg->hmos_gallery_dir[0])
                          ? cfg->hmos_gallery_dir
                          : "/data/hmos_cam/hald8_color_dcim";
    copy_str(hmos_gallery_dir_, sizeof(hmos_gallery_dir_), gal);

    const char *idx = (cfg && cfg->gallery_index_path && cfg->gallery_index_path[0])
                          ? cfg->gallery_index_path
                          : "/data/vendor/dijun/hald8_color_gallery_index.tsv";
    copy_str(gallery_index_path_, sizeof(gallery_index_path_), idx);

    const char *scn = (cfg && cfg->scanner_notify_path && cfg->scanner_notify_path[0])
                          ? cfg->scanner_notify_path
                          : "/data/vendor/dijun/medialib_scan.trigger";
    copy_str(scanner_notify_path_, sizeof(scanner_notify_path_), scn);

    const char *pctl = (cfg && cfg->provider_ctl_path && cfg->provider_ctl_path[0])
                           ? cfg->provider_ctl_path
                           : "/data/vendor/dijun/anco_hald8_color_provider.state";
    copy_str(provider_ctl_path_, sizeof(provider_ctl_path_), pctl);

    screen_lock_yield_ms_ = (cfg && cfg->screen_lock_yield_ms > 0u) ? cfg->screen_lock_yield_ms : 3000u;
    screen_on_ = true;
    screen_off_since_ms_ = 0ULL;
    __atomic_store_n(&async_preempted_, 0, __ATOMIC_RELEASE);

    (void)mkdir_p_one(shared_dcim_dir_);
    (void)mkdir_p_one(hmos_gallery_dir_);

    inotify_fd_ = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotify_fd_ >= 0) {
        inotify_wd_ = inotify_add_watch(
            inotify_fd_,
            shared_dcim_dir_,
            IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE);
    }

    initialized_ = true;
    pthread_mutex_unlock(&mu_);
    return 0;
}

void DijunHald8ColorSessionArbiter::Shutdown()
{
    pthread_mutex_lock(&mu_);
    if (stats_.state == DIJUN_HALD8_COLOR_ARB_ACTIVE_HALD8_COLOR) {
        (void)YieldRouteBLocked("arbiter_shutdown", false, false);
    }
    cam_cli_.Disconnect();
    if (inotify_fd_ >= 0) {
        if (inotify_wd_ >= 0) {
            (void)inotify_rm_watch(inotify_fd_, inotify_wd_);
            inotify_wd_ = -1;
        }
        close(inotify_fd_);
        inotify_fd_ = -1;
    }
    initialized_ = false;
    pthread_mutex_unlock(&mu_);
}

void DijunHald8ColorSessionArbiter::WriteProviderStateLocked(const char *state_str)
{
    if (!provider_ctl_path_[0] || !state_str) {
        return;
    }
    int fd = open(provider_ctl_path_, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0664);
    if (fd >= 0) {
        (void)write(fd, state_str, strlen(state_str));
        close(fd);
    }
}

int DijunHald8ColorSessionArbiter::YieldRouteBLocked(
    const char *reason,
    bool is_screen_lock,
    bool is_call_preempt)
{
    (void)reason;
    const uint64_t t0_us = arb_mono_us();
    WriteProviderStateLocked("STOPPED\n");
    if (stats_.active_route_b_sid != 0ULL) {
        (void)cam_cli_.ReleaseSessionIfMatches(stats_.active_route_b_sid, 0u);
    } else {
        (void)cam_cli_.ReleaseSession(0u);
    }
    /* Wave C4: Drop idle UDS transport immediately on Route B yield (0 lingering FDs/sockets) */
    cam_cli_.Disconnect();
    const uint64_t dt_us = arb_mono_us() - t0_us;
    stats_.last_yield_handover_us = dt_us;
    if (dt_us > stats_.max_yield_handover_us) {
        stats_.max_yield_handover_us = dt_us;
    }
    const uint32_t bms = stats_.handover_budget_ms ? stats_.handover_budget_ms : 120u;
    if (dt_us > static_cast<uint64_t>(bms) * 1000ULL) {
        ++stats_.handover_budget_exceeded_count;
    }
    stats_.active_route_b_sid = 0ULL;
    stats_.state = DIJUN_HALD8_COLOR_ARB_IDLE_HMOS_A;
    stats_.active_package[0] = '\0';
    ++stats_.route_b_releases;
    if (is_screen_lock) {
        ++stats_.screen_lock_yields;
    }
    if (is_call_preempt) {
        ++stats_.cellular_call_yields;
    }
    __atomic_store_n(&async_preempted_, 0, __ATOMIC_RELEASE);
    return 0;
}

void DijunHald8ColorSessionArbiter::SetHandoverBudgetMs(uint32_t budget_ms)
{
    pthread_mutex_lock(&mu_);
    stats_.handover_budget_ms = (budget_ms > 0u) ? budget_ms : 120u;
    pthread_mutex_unlock(&mu_);
}

int DijunHald8ColorSessionArbiter::NotifyContainerAppState(
    const char *package_name,
    bool is_foreground,
    uint32_t sensor_id)
{
    if (!package_name || !package_name[0]) {
        return -EINVAL;
    }
    const uint32_t target_route = ClassifyContainerPackage(package_name);

    pthread_mutex_lock(&mu_);
    if (target_route == DIJUN_CAM_ROUTE_ANCO_B) {
        if (is_foreground) {
            if (stats_.state == DIJUN_HALD8_COLOR_ARB_ACTIVE_HALD8_COLOR && stats_.active_route_b_sid != 0ULL) {
                pthread_mutex_unlock(&mu_);
                return 0;
            }
            const uint64_t t0_us = arb_mono_us();
            int rc = cam_cli_.Connect(cam_sock_path_);
            if (rc == 0) {
                char cam_id[16];
                snprintf(cam_id, sizeof(cam_id), "device/%u", sensor_id <= 4u ? sensor_id : 0u);
                struct dijun_cam_acquire_resp resp{};
                rc = cam_cli_.AcquireSession(
                    DIJUN_CAM_ROUTE_ANCO_B,
                    cam_id,
                    sensor_id <= 4u ? sensor_id : 0u,
                    &resp,
                    DIJUN_CAM_PRIO_ANCO_HALD8_COLOR_B);
                if (rc == 0) {
                    const uint64_t dt_us = arb_mono_us() - t0_us;
                    stats_.state = DIJUN_HALD8_COLOR_ARB_ACTIVE_HALD8_COLOR;
                    stats_.active_route_b_sid = resp.session_id;
                    stats_.last_handover_us = dt_us;
                    if (dt_us > stats_.max_handover_us) {
                        stats_.max_handover_us = dt_us;
                    }
                    const uint32_t bms = stats_.handover_budget_ms ? stats_.handover_budget_ms : 120u;
                    if (dt_us > static_cast<uint64_t>(bms) * 1000ULL) {
                        ++stats_.handover_budget_exceeded_count;
                    }
                    ++stats_.route_b_acquires;
                    copy_str(stats_.active_package, sizeof(stats_.active_package), package_name);
                    WriteProviderStateLocked("RUNNING_ROUTE_B\n");
                }
            }
            pthread_mutex_unlock(&mu_);
            return rc;
        } else {
            int rc = 0;
            if (stats_.state == DIJUN_HALD8_COLOR_ARB_ACTIVE_HALD8_COLOR) {
                rc = YieldRouteBLocked("hald8_color_background", false, false);
            }
            pthread_mutex_unlock(&mu_);
            return rc;
        }
    }

    /* Non-Hald8Color container app (`DIJUN_CAM_ROUTE_A_SHARE`): never preempts Route A or Route B */
    if (is_foreground) {
        if (stats_.state == DIJUN_HALD8_COLOR_ARB_IDLE_HMOS_A) {
            stats_.state = DIJUN_HALD8_COLOR_ARB_BORROW_SHARE;
            copy_str(stats_.active_package, sizeof(stats_.active_package), package_name);
        }
    } else if (stats_.state == DIJUN_HALD8_COLOR_ARB_BORROW_SHARE &&
               strcmp(stats_.active_package, package_name) == 0) {
        stats_.state = DIJUN_HALD8_COLOR_ARB_IDLE_HMOS_A;
        stats_.active_package[0] = '\0';
    }
    pthread_mutex_unlock(&mu_);
    return 0;
}

int DijunHald8ColorSessionArbiter::BorrowFrameForContainerApp(
    const char *package_name,
    uint32_t sensor_id,
    uint32_t width,
    uint32_t height,
    int *out_dmabuf_fd,
    struct dijun_cam_borrow_resp *resp_out)
{
    if (!out_dmabuf_fd) {
        return -EINVAL;
    }
    *out_dmabuf_fd = -1;
    if (ClassifyContainerPackage(package_name) == DIJUN_CAM_ROUTE_ANCO_B) {
        return -EPERM; /* Hald8Color camera uses native Route B ISP directly */
    }

    pthread_mutex_lock(&mu_);
    int rc = cam_cli_.Connect(cam_sock_path_);
    if (rc == 0) {
        const uint32_t stride = dijun_cam_align256(width ? width : 1280u);
        rc = cam_cli_.BorrowSharedFrame(sensor_id, width, height, stride, out_dmabuf_fd, resp_out);
        if (rc == 0) {
            ++stats_.route_a_share_borrows;
        }
    }
    pthread_mutex_unlock(&mu_);
    return rc;
}

void DijunHald8ColorSessionArbiter::NotifyScreenState(bool screen_on, uint64_t now_mono_ms)
{
    const uint64_t now = now_mono_ms ? now_mono_ms : arb_mono_ms();
    pthread_mutex_lock(&mu_);
    if (screen_on) {
        screen_on_ = true;
        screen_off_since_ms_ = 0ULL;
    } else if (screen_on_) {
        screen_on_ = false;
        screen_off_since_ms_ = now;
    }
    pthread_mutex_unlock(&mu_);
}

int DijunHald8ColorSessionArbiter::Tick(uint64_t now_mono_ms)
{
    const uint64_t now = now_mono_ms ? now_mono_ms : arb_mono_ms();
    pthread_mutex_lock(&mu_);
    if (stats_.state == DIJUN_HALD8_COLOR_ARB_ACTIVE_HALD8_COLOR) {
        /* Poll non-blockingly for server-pushed preemption (e.g. cellular video call prio 200 > 100) */
        (void)cam_cli_.PumpAsyncEvents(0);
        if (__atomic_load_n(&async_preempted_, __ATOMIC_ACQUIRE) != 0 || cam_cli_.was_preempted()) {
            (void)YieldRouteBLocked("cellular_call_preempt", false, true);
        } else if (!screen_on_ && screen_off_since_ms_ > 0ULL &&
                   now >= screen_off_since_ms_ + static_cast<uint64_t>(screen_lock_yield_ms_)) {
            (void)YieldRouteBLocked("screen_locked_3s", true, false);
        }
    } else if (cam_cli_.is_connected()) {
        (void)cam_cli_.SyncHostHald8ColorConfIfChanged(nullptr);
    }
    pthread_mutex_unlock(&mu_);
    return SyncGalleryOnce();
}

bool DijunHald8ColorSessionArbiter::IsAlreadySyncedLocked(
    const char *filename,
    uint64_t ino,
    uint64_t size_b) const
{
    for (size_t i = 0; i < 64u; ++i) {
        if (synced_ring_[i].name[0] != '\0' &&
            synced_ring_[i].ino == ino &&
            synced_ring_[i].size_b == size_b &&
            strcmp(synced_ring_[i].name, filename) == 0) {
            return true;
        }
    }
    return false;
}

void DijunHald8ColorSessionArbiter::RecordSyncedFileLocked(
    const char *filename,
    uint64_t ino,
    uint64_t size_b)
{
    SyncedEntry &e = synced_ring_[synced_pos_ % 64u];
    copy_str(e.name, sizeof(e.name), filename);
    e.ino = ino;
    e.size_b = size_b;
    ++synced_pos_;
}

int DijunHald8ColorSessionArbiter::SyncSingleMediaFileLocked(const char *filename)
{
    if (!has_media_ext(filename)) {
        return 0;
    }
    char src_path[320];
    char dst_path[320];
    int n1 = snprintf(src_path, sizeof(src_path), "%s/%s", shared_dcim_dir_, filename);
    int n2 = snprintf(dst_path, sizeof(dst_path), "%s/%s", hmos_gallery_dir_, filename);
    if (n1 <= 0 || static_cast<size_t>(n1) >= sizeof(src_path) ||
        n2 <= 0 || static_cast<size_t>(n2) >= sizeof(dst_path)) {
        return -ENAMETOOLONG;
    }

    struct stat sst{};
    if (stat(src_path, &sst) != 0 || !S_ISREG(sst.st_mode) || sst.st_size <= 0) {
        return 0;
    }
    if (IsAlreadySyncedLocked(filename, static_cast<uint64_t>(sst.st_ino), static_cast<uint64_t>(sst.st_size))) {
        return 0;
    }

    const uint64_t t0_us = arb_mono_us();
    struct stat dst_st{};
    if (lstat(dst_path, &dst_st) == 0) {
        if (dst_st.st_ino == sst.st_ino && dst_st.st_size == sst.st_size) {
            RecordSyncedFileLocked(filename, static_cast<uint64_t>(sst.st_ino), static_cast<uint64_t>(sst.st_size));
            return 0;
        }
        (void)unlink(dst_path);
    }

    bool used_hardlink = false;
    int lrc = link(src_path, dst_path);
    if (lrc == 0) {
        used_hardlink = true;
    } else if (errno == EXDEV || errno == EPERM) {
        lrc = copy_file_fallback(src_path, dst_path);
    } else {
        return -errno;
    }
    if (lrc != 0) {
        return lrc;
    }

    const uint64_t sync_us = arb_mono_us() - t0_us;
    if (used_hardlink) {
        ++stats_.gallery_hardlinks;
    } else {
        ++stats_.gallery_copy_fallbacks;
    }
    ++stats_.gallery_files_synced;
    stats_.last_gallery_sync_us = sync_us;
    if (sync_us > stats_.max_gallery_sync_us) {
        stats_.max_gallery_sync_us = sync_us;
    }
    copy_str(stats_.last_synced_file, sizeof(stats_.last_synced_file), dst_path);
    RecordSyncedFileLocked(filename, static_cast<uint64_t>(sst.st_ino), static_cast<uint64_t>(sst.st_size));

    if (gallery_index_path_[0]) {
        int ifd = open(gallery_index_path_, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0664);
        if (ifd >= 0) {
            char line[384];
            int ln = snprintf(
                line, sizeof(line), "%s\t%llu\t%llu\t%s\t%llu\n",
                filename,
                static_cast<unsigned long long>(sst.st_ino),
                static_cast<unsigned long long>(sst.st_size),
                used_hardlink ? "hardlink" : "copy",
                static_cast<unsigned long long>(sync_us));
            if (ln > 0) {
                (void)write(ifd, line, static_cast<size_t>(ln));
            }
            close(ifd);
        }
    }
    if (scanner_notify_path_[0]) {
        int nfd = open(scanner_notify_path_, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0664);
        if (nfd >= 0) {
            char msg[340];
            int mn = snprintf(msg, sizeof(msg), "SCAN %s\n", dst_path);
            if (mn > 0) {
                (void)write(nfd, msg, static_cast<size_t>(mn));
            }
            close(nfd);
        }
    }
    return 1;
}

int DijunHald8ColorSessionArbiter::SyncGalleryOnce()
{
    pthread_mutex_lock(&mu_);
    if (!initialized_) {
        pthread_mutex_unlock(&mu_);
        return -EINVAL;
    }

    int synced_now = 0;
    if (inotify_fd_ >= 0) {
        alignas(struct inotify_event) uint8_t ev_buf[4096];
        for (;;) {
            ssize_t rd = read(inotify_fd_, ev_buf, sizeof(ev_buf));
            if (rd <= 0) {
                break;
            }
            size_t off = 0u;
            while (off + sizeof(struct inotify_event) <= static_cast<size_t>(rd)) {
                const auto *ev = reinterpret_cast<const struct inotify_event *>(ev_buf + off);
                if (ev->len > 0u && (ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO)) != 0u) {
                    int src = SyncSingleMediaFileLocked(ev->name);
                    if (src > 0) {
                        synced_now += src;
                    }
                }
                off += sizeof(struct inotify_event) + ev->len;
            }
        }
    }

    DIR *dp = opendir(shared_dcim_dir_);
    if (dp) {
        struct dirent *de = nullptr;
        while ((de = readdir(dp)) != nullptr) {
            if (has_media_ext(de->d_name)) {
                int src = SyncSingleMediaFileLocked(de->d_name);
                if (src > 0) {
                    synced_now += src;
                }
            }
        }
        closedir(dp);
    }

    pthread_mutex_unlock(&mu_);
    return synced_now;
}

struct dijun_hald8_color_arb_stats DijunHald8ColorSessionArbiter::stats() const
{
    pthread_mutex_lock(&mu_);
    struct dijun_hald8_color_arb_stats s = stats_;
    pthread_mutex_unlock(&mu_);
    return s;
}
