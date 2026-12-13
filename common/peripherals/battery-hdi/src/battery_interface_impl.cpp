/* SPDX-License-Identifier: MIT */
/*
 * Strictly Read-Only BatteryInterface 2.0 implementation for Xiaomi 15S Pro (dijun).
 * Zero direct /sys writes; SetBatteryConfig("wireless_tx", "0"|"1") delegates via
 * /dev/unix/socket/dijun/pd_jeita.v1 (SO_PEERCRED + 0x20 interlock); all other configs
 * and SetChargingLimit remain memory-only safe no-ops.
 */

#include "battery_interface_impl.h"

#include <errno.h>
#ifndef DIJUN_HOST_TEST
#include <linux/netlink.h>
#endif
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#ifdef DIJUN_HOST_TEST
#include <stdlib.h>
#endif
#include <string.h>
#include <strings.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "hilog_compat.h"

namespace OHOS {
namespace HDI {
namespace Battery {
namespace V2_0 {

namespace {
constexpr const char* kLogTag = "DijunBatteryRo";
constexpr const char* kBuildId = DIJUN_BATT_BUILD_TAG;
#ifdef DIJUN_HOST_TEST
constexpr int kRapidTimeoutMs = 20;
constexpr int kPollTimeoutMs = 40;
#else
constexpr int kRapidTimeoutMs = 200;
constexpr int kPollTimeoutMs = 1000;
#endif
constexpr int64_t kCacheFreshMs = 500;
constexpr int64_t kMonitorStaleGraceMs = 1500;
constexpr int64_t kAsyncWakeThrottleMs = 100;
constexpr int64_t kLowFreqTelemetryIntervalMs = 30000;
constexpr int32_t kLowFreqVoltDeltaUv = 100000;
#ifndef DIJUN_HOST_TEST
constexpr int64_t kUeventMinSampleIntervalMs = 150;
#endif

int64_t MonotonicNowMs()
{
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return static_cast<int64_t>(ts.tv_sec) * 1000LL +
           static_cast<int64_t>(ts.tv_nsec / 1000000L);
}

int OpenOptionalUeventSocket()
{
#ifdef DIJUN_HOST_TEST
    return -1;
#else
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (fd < 0)
        return -1;
    int rcvbuf = 256 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct sockaddr_nl addr{};
    addr.nl_family = AF_NETLINK;
    addr.nl_groups = 1U;
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
#endif
}

#ifndef DIJUN_HOST_TEST
bool IsPowerSupplyUevent(const char* buf, ssize_t len)
{
    if (buf == nullptr || len <= 0)
        return false;
    ssize_t off = 0;
    while (off < len) {
        const char* line = buf + off;
        size_t slen = strnlen(line, static_cast<size_t>(len - off));
        if (slen > 0) {
            if (strstr(line, "SUBSYSTEM=power_supply") != nullptr ||
                strstr(line, "SUBSYSTEM=subpmic-battery") != nullptr ||
                strstr(line, "SUBSYSTEM=typec") != nullptr ||
                strstr(line, "POWER_SUPPLY_") != nullptr) {
                return true;
            }
        }
        off += static_cast<ssize_t>(slen) + 1;
    }
    return false;
}
#endif

int32_t AbsDiffI32(int32_t a, int32_t b)
{
    int64_t d = static_cast<int64_t>(a) - static_cast<int64_t>(b);
    return static_cast<int32_t>(d < 0 ? -d : d);
}

constexpr const char* kPdJeitaSockRel = "/dev/unix/socket/dijun/pd_jeita.v1";
constexpr int kPdJeitaConnectTimeoutMs = 300;
constexpr int kPdJeitaIoTimeoutMs = 500;

bool IsCanonicalSafeSockPath(const char* path)
{
    if (path == nullptr || path[0] != '/') {
        return false;
    }
    for (const char* p = path; *p != '\0'; ++p) {
        if (p[0] == '/' && p[1] == '/') {
            return false;
        }
        if (p[0] == '/') {
            const char* seg = p + 1;
            if (seg[0] == '\0') {
                return false;
            }
            if (seg[0] == '.' && (seg[1] == '\0' || seg[1] == '/')) {
                return false;
            }
            if (seg[0] == '.' && seg[1] == '.' && (seg[2] == '\0' || seg[2] == '/')) {
                return false;
            }
        }
    }
    return true;
}

bool ReplyMatchesPrefixToken(const char* resp, const char* prefix)
{
    size_t plen = strlen(prefix);
    if (strncmp(resp, prefix, plen) != 0) {
        return false;
    }
    char tail = resp[plen];
    return (tail == '\0' || tail == ' ' || tail == '\n' || tail == '\r');
}

/* Strictly zero direct /sys writes: delegate wireless_tx toggles over AF_UNIX SOCK_STREAM
 * to single-writer dijun_pd_jeita_guard (SO_PEERCRED + 0x20 interlock enforced). */
int32_t DelegateWirelessTxToGuard(const char* sock_path, bool enable)
{
    if (!IsCanonicalSafeSockPath(sock_path)) {
        return HDF_ERR_INVALID_PARAM;
    }
    struct sockaddr_un addr{};
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return HDF_FAILURE;
    }
    /* Reject symlinks, FIFOs, and non-socket paths before connect() */
    struct stat st{};
    if (lstat(sock_path, &st) != 0 || !S_ISSOCK(st.st_mode)) {
        return HDF_FAILURE;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return HDF_FAILURE;
    }
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    int crc = connect(fd, reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr));
    if (crc != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            close(fd);
            return HDF_FAILURE;
        }
        struct pollfd cpfd{};
        cpfd.fd = fd;
        cpfd.events = POLLOUT;
        int64_t cdeadline = MonotonicNowMs() + kPdJeitaConnectTimeoutMs;
        bool connected = false;
        for (;;) {
            int64_t rem = cdeadline - MonotonicNowMs();
            if (rem <= 0) {
                break;
            }
            int pr = poll(&cpfd, 1, static_cast<int>(rem));
            if (pr < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (pr == 0) {
                break;
            }
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                connected = true;
            }
            break;
        }
        if (!connected) {
            close(fd);
            return HDF_FAILURE;
        }
    }

    const char* req = enable ? "SET wireless_tx 1\n" : "SET wireless_tx 0\n";
    const size_t req_len = strlen(req);
    size_t sent = 0;
    const int64_t io_deadline = MonotonicNowMs() + kPdJeitaIoTimeoutMs;
    while (sent < req_len) {
        ssize_t w = send(fd, req + sent, req_len - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) {
            sent += static_cast<size_t>(w);
            continue;
        }
        if (w < 0 && errno == EINTR) {
            continue;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int64_t rem = io_deadline - MonotonicNowMs();
            if (rem <= 0) {
                close(fd);
                return HDF_FAILURE;
            }
            struct pollfd wpfd{};
            wpfd.fd = fd;
            wpfd.events = POLLOUT;
            int pr = poll(&wpfd, 1, static_cast<int>(rem));
            if (pr <= 0) {
                if (pr < 0 && errno == EINTR) {
                    continue;
                }
                close(fd);
                return HDF_FAILURE;
            }
            if ((wpfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                close(fd);
                return HDF_FAILURE;
            }
            continue;
        }
        close(fd);
        return HDF_FAILURE;
    }

    char resp[128]{};
    size_t got = 0;
    bool got_eol = false;
    while (got + 1 < sizeof(resp)) {
        ssize_t r = recv(fd, resp + got, sizeof(resp) - 1 - got, MSG_DONTWAIT);
        if (r > 0) {
            for (ssize_t i = 0; i < r; ++i) {
                if (resp[got + static_cast<size_t>(i)] == '\0') {
                    close(fd);
                    return HDF_FAILURE;
                }
                if (resp[got + static_cast<size_t>(i)] == '\n') {
                    resp[got + static_cast<size_t>(i)] = '\0';
                    got_eol = true;
                    break;
                }
            }
            got += static_cast<size_t>(r);
            if (got_eol) {
                break;
            }
            continue;
        }
        if (r == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int64_t rem = io_deadline - MonotonicNowMs();
            if (rem <= 0) {
                close(fd);
                return HDF_FAILURE;
            }
            struct pollfd rpfd{};
            rpfd.fd = fd;
            rpfd.events = POLLIN;
            int pr = poll(&rpfd, 1, static_cast<int>(rem));
            if (pr <= 0) {
                if (pr < 0 && errno == EINTR) {
                    continue;
                }
                close(fd);
                return HDF_FAILURE;
            }
            if ((rpfd.revents & (POLLERR | POLLNVAL)) != 0) {
                close(fd);
                return HDF_FAILURE;
            }
            if ((rpfd.revents & POLLHUP) != 0 && (rpfd.revents & POLLIN) == 0) {
                break;
            }
            continue;
        }
        close(fd);
        return HDF_FAILURE;
    }
    close(fd);

    if (!got_eol) {
        return HDF_FAILURE;
    }
    if (ReplyMatchesPrefixToken(resp, enable ? "OK 1" : "OK 0")) {
        return HDF_SUCCESS;
    }
    if (ReplyMatchesPrefixToken(resp, "ERR BUSY")) {
        return HDF_ERR_DEVICE_BUSY;
    }
    if (ReplyMatchesPrefixToken(resp, "ERR INVAL")) {
        return HDF_ERR_INVALID_PARAM;
    }
    return HDF_FAILURE;
}
} // namespace

BatteryInterfaceImpl::BatteryInterfaceImpl()
    : worker_thread_{},
      wake_efd_(-1),
      uevent_fd_(-1),
      worker_running_(false),
      stop_requested_(false),
      force_initial_push_(false),
      has_last_snap_(false),
      last_push_mono_ms_(0),
      cached_snap_valid_(false),
      cached_snap_mono_ms_(0),
      last_async_wake_mono_ms_(0),
      snap_epoch_(0),
      monitor_active_(false),
      monitor_sampling_(false)
#ifdef DIJUN_HOST_TEST
      ,
      test_sample_count_(0),
      test_cache_hits_(0),
      test_sample_delay_ms_(0)
#endif
{
    pthread_mutex_init(&mtx_, nullptr);
    pthread_mutex_init(&snap_mtx_, nullptr);
    pthread_mutex_init(&refresh_mtx_, nullptr);
    memset(&last_snap_, 0, sizeof(last_snap_));
    memset(&cached_snap_, 0, sizeof(cached_snap_));
}

BatteryInterfaceImpl::~BatteryInterfaceImpl()
{
    StopMonitor();
    pthread_mutex_destroy(&refresh_mtx_);
    pthread_mutex_destroy(&snap_mtx_);
    pthread_mutex_destroy(&mtx_);
}

int32_t BatteryInterfaceImpl::Init()
{
    DIJUN_LOGI(kLogTag, "%{public}s initialized (100%% read-only)", kBuildId);
    return HDF_SUCCESS;
}

void BatteryInterfaceImpl::WakeMonitorLocked()
{
    if (wake_efd_ >= 0) {
        uint64_t one = 1;
        ssize_t unused = write(wake_efd_, &one, sizeof(one));
        (void)unused;
    }
}

int32_t BatteryInterfaceImpl::StartMonitorLocked()
{
    if (worker_running_)
        return HDF_SUCCESS;

    if (wake_efd_ < 0) {
        wake_efd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (wake_efd_ < 0)
            return HDF_FAILURE;
    }
    if (uevent_fd_ < 0) {
        uevent_fd_ = OpenOptionalUeventSocket();
    }

    stop_requested_ = false;
    int rc = pthread_create(&worker_thread_, nullptr, &BatteryInterfaceImpl::MonitorThreadEntry, this);
    if (rc != 0) {
        if (uevent_fd_ >= 0) {
            close(uevent_fd_);
            uevent_fd_ = -1;
        }
        close(wake_efd_);
        wake_efd_ = -1;
        return HDF_FAILURE;
    }
    worker_running_ = true;
    pthread_mutex_lock(&snap_mtx_);
    monitor_active_ = true;
    pthread_mutex_unlock(&snap_mtx_);
    return HDF_SUCCESS;
}

void BatteryInterfaceImpl::StopMonitor()
{
    bool need_join = false;
    pthread_t tid{};

    pthread_mutex_lock(&mtx_);
    if (worker_running_) {
        stop_requested_ = true;
        WakeMonitorLocked();
        tid = worker_thread_;
        need_join = true;
    }
    callback_ = nullptr;
    pthread_mutex_unlock(&mtx_);

    if (need_join) {
        pthread_join(tid, nullptr);
    }

    pthread_mutex_lock(&mtx_);
    worker_running_ = false;
    pthread_mutex_lock(&snap_mtx_);
    monitor_active_ = false;
    monitor_sampling_ = false;
    pthread_mutex_unlock(&snap_mtx_);
    if (uevent_fd_ >= 0) {
        close(uevent_fd_);
        uevent_fd_ = -1;
    }
    if (wake_efd_ >= 0) {
        close(wake_efd_);
        wake_efd_ = -1;
    }
    pthread_mutex_unlock(&mtx_);
}

void BatteryInterfaceImpl::PublishCachedSnapshot(const DijunBatteryRoSnapshot& snap,
                                                 uint64_t expectedEpoch)
{
    const int64_t now_ms = MonotonicNowMs();
    pthread_mutex_lock(&snap_mtx_);
    if (expectedEpoch == snap_epoch_) {
        cached_snap_ = snap;
        cached_snap_valid_ = true;
        cached_snap_mono_ms_ = now_ms;
    }
    pthread_mutex_unlock(&snap_mtx_);
}

void BatteryInterfaceImpl::InvalidateCachedSnapshot()
{
    pthread_mutex_lock(&snap_mtx_);
    cached_snap_valid_ = false;
    cached_snap_mono_ms_ = 0;
    last_async_wake_mono_ms_ = 0;
    snap_epoch_++;
    pthread_mutex_unlock(&snap_mtx_);
}

void BatteryInterfaceImpl::GetCachedSnapshot(DijunBatteryRoSnapshot& out)
{
    const int64_t now_ms = MonotonicNowMs();
    bool hit = false;
    bool need_async_wake = false;

    /* Fast path: lock snap_mtx_ briefly for memory-only copy (<0.05ms, zero I/O). */
    pthread_mutex_lock(&snap_mtx_);
    if (cached_snap_valid_) {
        int64_t age_ms = now_ms - cached_snap_mono_ms_;
        if (age_ms < 0)
            age_ms = 0;
        if (age_ms < kCacheFreshMs) {
            out = cached_snap_;
            hit = true;
#ifdef DIJUN_HOST_TEST
            test_cache_hits_++;
#endif
        } else if (monitor_active_ && (age_ms < kMonitorStaleGraceMs || monitor_sampling_)) {
            out = cached_snap_;
            hit = true;
#ifdef DIJUN_HOST_TEST
            test_cache_hits_++;
#endif
            if (!monitor_sampling_ &&
                (last_async_wake_mono_ms_ == 0 ||
                 now_ms < last_async_wake_mono_ms_ ||
                 (now_ms - last_async_wake_mono_ms_) >= kAsyncWakeThrottleMs)) {
                last_async_wake_mono_ms_ = now_ms;
                need_async_wake = true;
            }
        }
    }
    pthread_mutex_unlock(&snap_mtx_);

    if (hit) {
        if (need_async_wake) {
            pthread_mutex_lock(&mtx_);
            if (worker_running_) {
                WakeMonitorLocked();
            }
            pthread_mutex_unlock(&mtx_);
        }
        return;
    }

    /* Slow path: single-flight synchronous refresh with double-check (never hold snap_mtx_ across I/O). */
    pthread_mutex_lock(&refresh_mtx_);

    const int64_t recheck_ms = MonotonicNowMs();
    uint64_t sample_epoch = 0;
#ifdef DIJUN_HOST_TEST
    int32_t delay_ms = 0;
#endif
    pthread_mutex_lock(&snap_mtx_);
    if (cached_snap_valid_) {
        int64_t age_ms = recheck_ms - cached_snap_mono_ms_;
        if (age_ms < 0)
            age_ms = 0;
        if (age_ms < kCacheFreshMs ||
            (monitor_active_ && (age_ms < kMonitorStaleGraceMs || monitor_sampling_))) {
            out = cached_snap_;
#ifdef DIJUN_HOST_TEST
            test_cache_hits_++;
#endif
            pthread_mutex_unlock(&snap_mtx_);
            pthread_mutex_unlock(&refresh_mtx_);
            return;
        }
    }
    sample_epoch = snap_epoch_;
#ifdef DIJUN_HOST_TEST
    delay_ms = test_sample_delay_ms_;
#endif
    pthread_mutex_unlock(&snap_mtx_);

#ifdef DIJUN_HOST_TEST
    if (delay_ms > 0) {
        usleep(static_cast<useconds_t>(delay_ms) * 1000u);
    }
#endif
    DijunBatteryRoSnapshot fresh{};
    dijun_battery_ro_sample(&fresh);
#ifdef DIJUN_HOST_TEST
    pthread_mutex_lock(&snap_mtx_);
    test_sample_count_++;
    pthread_mutex_unlock(&snap_mtx_);
#endif
    PublishCachedSnapshot(fresh, sample_epoch);

    pthread_mutex_unlock(&refresh_mtx_);
    out = fresh;
}

void* BatteryInterfaceImpl::MonitorThreadEntry(void* arg)
{
    auto* self = static_cast<BatteryInterfaceImpl*>(arg);
    if (self != nullptr) {
        self->MonitorLoop();
    }
    return nullptr;
}

bool BatteryInterfaceImpl::SnapshotChanged(const DijunBatteryRoSnapshot& a, const DijunBatteryRoSnapshot& b)
{
    if (a.capacity != b.capacity ||
        a.raw_capacity != b.raw_capacity ||
        a.charge_limit_pct != b.charge_limit_pct ||
        a.bypass_active != b.bypass_active ||
        a.wireless_revchg_active != b.wireless_revchg_active ||
        a.health_state != b.health_state ||
        a.plugged_type != b.plugged_type ||
        a.charge_state != b.charge_state ||
        a.charge_type != b.charge_type ||
        a.icon_type != b.icon_type ||
        a.display_power_mw != b.display_power_mw ||
        a.is_turbo != b.is_turbo ||
        a.present != b.present) {
        return true;
    }
    if ((a.plugged_max_volt_uv == 0) != (b.plugged_max_volt_uv == 0) ||
        (a.plugged_max_curr_ua == 0) != (b.plugged_max_curr_ua == 0)) {
        return true;
    }
    if (AbsDiffI32(a.temperature_tenth_c, b.temperature_tenth_c) >= 10) {
        return true;
    }
    return false;
}

void BatteryInterfaceImpl::FillBatteryInfo(const DijunBatteryRoSnapshot& snap, BatteryInfo& outInfo)
{
    outInfo.capacity = snap.capacity;
    outInfo.voltage = snap.voltage_uv;
    outInfo.temperature = snap.temperature_tenth_c;
    outInfo.healthState = snap.health_state;
    outInfo.pluggedType = snap.plugged_type;
    outInfo.pluggedMaxCurrent = snap.plugged_max_curr_ua;
    outInfo.pluggedMaxVoltage = snap.plugged_max_volt_uv;
    outInfo.chargeState = snap.charge_state;
    outInfo.chargeCounter = snap.charge_counter_uah;
    outInfo.totalEnergy = snap.total_energy_uah;
    outInfo.curAverage = snap.current_avg_ua;
    outInfo.curNow = snap.current_now_ua;
    outInfo.remainEnergy = snap.remain_energy_uah;
    outInfo.present = snap.present;
    outInfo.technology = snap.technology[0] ? snap.technology : "Li-poly";
    outInfo.uevent.clear();
}

void BatteryInterfaceImpl::EmitFastChargeUiEvents(const sptr<IBatteryCallback>& cb,
                                                  const DijunBatteryRoSnapshot& cur,
                                                  bool sendTurbo)
{
    if (cb == nullptr)
        return;
    BatteryInfo ev{};
    FillBatteryInfo(cur, ev);
    ev.uevent = "UI_ICON_TYPE=" + std::to_string(cur.icon_type) + "$sendcommonevent";
    cb->Update(ev);
    ev.uevent = "UI_MAX_POWER=" + std::to_string(cur.display_power_mw) + "$sendcommonevent";
    cb->Update(ev);
    if (sendTurbo && cur.is_turbo != 0) {
        ev.uevent = "BMS_EVT=TURBO_CHARGE$sendcommonevent";
        cb->Update(ev);
    }
}

void BatteryInterfaceImpl::MonitorLoop()
{
    int rapid_ticks_left = 0;

    for (;;) {
        pthread_mutex_lock(&mtx_);
        if (stop_requested_) {
            pthread_mutex_unlock(&mtx_);
            break;
        }
        sptr<IBatteryCallback> cb = callback_;
        bool push_initial = force_initial_push_;
        force_initial_push_ = false;
        int efd = wake_efd_;
        int nlfd = uevent_fd_;
        bool had_prev = has_last_snap_;
        int64_t last_push_ms = last_push_mono_ms_;
        DijunBatteryRoSnapshot prev = last_snap_;
        pthread_mutex_unlock(&mtx_);

        uint64_t sample_epoch = 0;
#ifdef DIJUN_HOST_TEST
        int32_t delay_ms = 0;
#endif
        pthread_mutex_lock(&snap_mtx_);
        sample_epoch = snap_epoch_;
        monitor_sampling_ = true;
#ifdef DIJUN_HOST_TEST
        delay_ms = test_sample_delay_ms_;
#endif
        pthread_mutex_unlock(&snap_mtx_);

#ifdef DIJUN_HOST_TEST
        if (delay_ms > 0) {
            usleep(static_cast<useconds_t>(delay_ms) * 1000u);
        }
#endif
        DijunBatteryRoSnapshot cur{};
        dijun_battery_ro_sample(&cur);

        bool epoch_stale = false;
        const int64_t sample_done_ms = MonotonicNowMs();
        pthread_mutex_lock(&snap_mtx_);
        monitor_sampling_ = false;
#ifdef DIJUN_HOST_TEST
        test_sample_count_++;
#endif
        if (sample_epoch == snap_epoch_) {
            cached_snap_ = cur;
            cached_snap_valid_ = true;
            cached_snap_mono_ms_ = sample_done_ms;
        } else {
            epoch_stale = true;
        }
        pthread_mutex_unlock(&snap_mtx_);

        if (epoch_stale) {
            if (push_initial) {
                pthread_mutex_lock(&mtx_);
                force_initial_push_ = true;
                pthread_mutex_unlock(&mtx_);
            }
            continue;
        }

        /* baseline-R7 (FINDING-W49D-LIVE-01 source guard):
         * Suppress pushing unready fuelgauge low-capacity transient frames to powermgr;
         * poll rapidly (200 ms) and preserve initial push until mca_fuelgauge becomes ready. */
        if (cur.fg_unready != 0) {
            if (push_initial || !had_prev) {
                pthread_mutex_lock(&mtx_);
                force_initial_push_ = true;
                pthread_mutex_unlock(&mtx_);
            }
            if (rapid_ticks_left < 10) {
                rapid_ticks_left = 10;
            }
        } else {
            bool plug_edge = ((push_initial || !had_prev) && cur.plugged_type != 0) ||
                             (had_prev && (prev.plugged_type != cur.plugged_type));
            if (plug_edge || (cur.plugged_type != 0 && cur.display_power_mw == 0)) {
                rapid_ticks_left = 20; /* 4s rapid window for plug edge or PD_PPS handshake */
            }

            bool low_freq_volt_push = had_prev &&
                                      last_push_ms > 0 &&
                                      sample_done_ms >= last_push_ms &&
                                      (sample_done_ms - last_push_ms) >= kLowFreqTelemetryIntervalMs &&
                                      AbsDiffI32(prev.voltage_uv, cur.voltage_uv) >= kLowFreqVoltDeltaUv;
            bool should_notify = push_initial || !had_prev || SnapshotChanged(prev, cur) || low_freq_volt_push;
            if (should_notify) {
                bool pushed = false;
                if (cb != nullptr) {
                    BatteryInfo info{};
                    FillBatteryInfo(cur, info);
                    cb->Update(info);
                    pushed = true;

                    bool ui_changed = (push_initial && cur.plugged_type != 0) ||
                                      (!had_prev && cur.plugged_type != 0) ||
                                      (had_prev && (prev.plugged_type != cur.plugged_type ||
                                                    prev.charge_type != cur.charge_type ||
                                                    prev.icon_type != cur.icon_type ||
                                                    prev.display_power_mw != cur.display_power_mw));
                    if (ui_changed) {
                        bool send_turbo = (cur.is_turbo != 0) && (!had_prev || prev.is_turbo == 0 || push_initial);
                        EmitFastChargeUiEvents(cb, cur, send_turbo);
                    }
                }

                pthread_mutex_lock(&mtx_);
                last_snap_ = cur;
                has_last_snap_ = true;
                if (pushed) {
                    last_push_mono_ms_ = sample_done_ms;
                }
                pthread_mutex_unlock(&mtx_);
            }
        }

        int timeout_ms = (rapid_ticks_left > 0) ? kRapidTimeoutMs : kPollTimeoutMs;
        if (rapid_ticks_left > 0)
            rapid_ticks_left--;

        if (efd >= 0) {
            const int64_t wait_deadline_ms = sample_done_ms + static_cast<int64_t>(timeout_ms);
            for (;;) {
                const int64_t now_ms = MonotonicNowMs();
                const int64_t rem_ms = wait_deadline_ms - now_ms;
                if (rem_ms <= 0)
                    break;

                struct pollfd pfds[2]{};
                nfds_t nfds = 0;
                pfds[nfds].fd = efd;
                pfds[nfds].events = POLLIN;
                nfds++;
                if (nlfd >= 0) {
                    pfds[nfds].fd = nlfd;
                    pfds[nfds].events = POLLIN;
                    nfds++;
                }
                int pr = poll(pfds, nfds, static_cast<int>(rem_ms));
                if (pr < 0) {
                    if (errno == EINTR)
                        continue;
                    break;
                }
                if (pr == 0)
                    break;

                bool woke_by_efd = false;
                if ((pfds[0].revents & POLLIN) != 0) {
                    uint64_t val = 0;
                    while (read(efd, &val, sizeof(val)) > 0) {
                    }
                    woke_by_efd = true;
                }
#ifndef DIJUN_HOST_TEST
                bool saw_batt_uevent = false;
                if (nlfd >= 0 && nfds > 1 && (pfds[1].revents & POLLIN) != 0) {
                    char nlbuf[2048];
                    for (;;) {
                        ssize_t n = recv(nlfd, nlbuf, sizeof(nlbuf) - 1, MSG_DONTWAIT);
                        if (n <= 0)
                            break;
                        nlbuf[n] = '\0';
                        if (IsPowerSupplyUevent(nlbuf, n))
                            saw_batt_uevent = true;
                    }
                }
#endif
                if (woke_by_efd)
                    break;
#ifndef DIJUN_HOST_TEST
                if (saw_batt_uevent) {
                    const int64_t elapsed_ms = MonotonicNowMs() - sample_done_ms;
                    if (elapsed_ms >= kUeventMinSampleIntervalMs)
                        break;
                    /* Debounce uevent bursts: coalesce rapid storms until >=150ms since last sample */
                    const int64_t debounce_deadline = sample_done_ms + kUeventMinSampleIntervalMs;
                    const int64_t eff_deadline = (debounce_deadline < wait_deadline_ms)
                        ? debounce_deadline
                        : wait_deadline_ms;
                    for (;;) {
                        const int64_t drem = eff_deadline - MonotonicNowMs();
                        if (drem <= 0)
                            break;
                        int dpr = poll(pfds, nfds, static_cast<int>(drem));
                        if (dpr < 0) {
                            if (errno == EINTR)
                                continue;
                            break;
                        }
                        if (dpr == 0)
                            break;
                        if ((pfds[0].revents & POLLIN) != 0) {
                            uint64_t val = 0;
                            while (read(efd, &val, sizeof(val)) > 0) {
                            }
                            break;
                        }
                        if (nlfd >= 0 && nfds > 1 && (pfds[1].revents & POLLIN) != 0) {
                            char nlbuf[2048];
                            for (;;) {
                                ssize_t n = recv(nlfd, nlbuf, sizeof(nlbuf) - 1, MSG_DONTWAIT);
                                if (n <= 0)
                                    break;
                            }
                        }
                    }
                    break;
                }
#endif
            }
        } else {
            usleep(static_cast<useconds_t>(timeout_ms) * 1000u);
        }
    }
}

int32_t BatteryInterfaceImpl::Register(const sptr<IBatteryCallback>& event)
{
    if (event == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    pthread_mutex_lock(&mtx_);
    callback_ = event;
    force_initial_push_ = true;
    int32_t rc = StartMonitorLocked();
    if (rc == HDF_SUCCESS) {
        WakeMonitorLocked();
    }
    pthread_mutex_unlock(&mtx_);
    return rc;
}

int32_t BatteryInterfaceImpl::UnRegister()
{
    StopMonitor();
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::ChangePath(const std::string& path)
{
    DIJUN_LOGI(kLogTag, "%{public}s ChangePath path=%{public}s", kBuildId, path.c_str());
    dijun_battery_ro_set_battery_dir(path.c_str());
    InvalidateCachedSnapshot();
    pthread_mutex_lock(&mtx_);
    has_last_snap_ = false;
    last_push_mono_ms_ = 0;
    WakeMonitorLocked();
    pthread_mutex_unlock(&mtx_);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetCapacity(int32_t& capacity)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    capacity = snap.capacity;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetVoltage(int32_t& voltage)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    voltage = snap.voltage_uv;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetTemperature(int32_t& temperature)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    temperature = snap.temperature_tenth_c;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetHealthState(BatteryHealthState& healthState)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    healthState = static_cast<BatteryHealthState>(snap.health_state);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetPluggedType(BatteryPluggedType& pluggedType)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    pluggedType = static_cast<BatteryPluggedType>(snap.plugged_type);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetChargeState(BatteryChargeState& chargeState)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    chargeState = static_cast<BatteryChargeState>(snap.charge_state);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetPresent(bool& present)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    present = (snap.present != 0);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetTechnology(std::string& technology)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    technology = snap.technology[0] ? snap.technology : "Li-poly";
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetTotalEnergy(int32_t& totalEnergy)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    totalEnergy = snap.total_energy_uah;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetCurrentAverage(int32_t& curAverage)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    curAverage = snap.current_avg_ua;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetCurrentNow(int32_t& curNow)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    curNow = snap.current_now_ua;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetRemainEnergy(int32_t& remainEnergy)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    remainEnergy = snap.remain_energy_uah;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetBatteryInfo(BatteryInfo& info)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    FillBatteryInfo(snap, info);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::SetChargingLimit(const std::vector<ChargingLimit>& chargingLimit)
{
    if (chargingLimit.size() > 32) {
        return HDF_ERR_INVALID_PARAM;
    }
    /* Strict read-only mode: record advisory limits in memory only; never touch /sys charger nodes */
    pthread_mutex_lock(&mtx_);
    advisory_limits_ = chargingLimit;
    pthread_mutex_unlock(&mtx_);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetChargeType(ChargeType& type)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    type = static_cast<ChargeType>(snap.charge_type);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::SetBatteryConfig(const std::string& sceneName, const std::string& value)
{
    if (sceneName.empty() || sceneName.size() > 128 || value.size() > 512 ||
        sceneName.find('\0') != std::string::npos ||
        value.find('\0') != std::string::npos) {
        return HDF_ERR_INVALID_PARAM;
    }
#ifdef DIJUN_HOST_TEST
    if (sceneName == "__dijun_test_sysroot") {
        dijun_battery_ro_set_sysroot(value.c_str());
        InvalidateCachedSnapshot();
        pthread_mutex_lock(&mtx_);
        has_last_snap_ = false;
        WakeMonitorLocked();
        pthread_mutex_unlock(&mtx_);
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_sample_delay_ms") {
        long ms = strtol(value.c_str(), nullptr, 10);
        if (ms < 0)
            ms = 0;
        if (ms > 2000)
            ms = 2000;
        pthread_mutex_lock(&snap_mtx_);
        test_sample_delay_ms_ = static_cast<int32_t>(ms);
        pthread_mutex_unlock(&snap_mtx_);
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_reset_stats") {
        pthread_mutex_lock(&snap_mtx_);
        test_sample_count_ = 0;
        test_cache_hits_ = 0;
        pthread_mutex_unlock(&snap_mtx_);
        return HDF_SUCCESS;
    }
#endif
    if (strcasecmp(sceneName.c_str(), "wireless_tx") == 0) {
        bool enable = false;
        if (value == "1") {
            enable = true;
        } else if (value == "0") {
            enable = false;
        } else {
            return HDF_ERR_INVALID_PARAM;
        }
        char sock_path[256]{};
#ifdef DIJUN_HOST_TEST
        char root_copy[192]{};
        pthread_mutex_lock(&mtx_);
        const char* sr = dijun_battery_ro_get_sysroot();
        if (sr != nullptr && sr[0] != '\0' && strcmp(sr, "/") != 0) {
            snprintf(root_copy, sizeof(root_copy), "%s", sr);
        }
        pthread_mutex_unlock(&mtx_);
        if (root_copy[0] != '\0') {
            int n = snprintf(sock_path, sizeof(sock_path), "%s%s", root_copy, kPdJeitaSockRel);
            if (n <= 0 || static_cast<size_t>(n) >= sizeof(sock_path)) {
                return HDF_FAILURE;
            }
        } else {
            snprintf(sock_path, sizeof(sock_path), "%s", kPdJeitaSockRel);
        }
#else
        snprintf(sock_path, sizeof(sock_path), "%s", kPdJeitaSockRel);
#endif
        int32_t drc = DelegateWirelessTxToGuard(sock_path, enable);
        InvalidateCachedSnapshot();
        pthread_mutex_lock(&mtx_);
        WakeMonitorLocked();
        pthread_mutex_unlock(&mtx_);
        return drc;
    }
    /* Memory-only configuration mirror; zero kernel sysfs writes */
    pthread_mutex_lock(&mtx_);
    bool updated = false;
    for (auto& kv : config_kv_) {
        if (kv.first == sceneName) {
            kv.second = value;
            updated = true;
            break;
        }
    }
    if (!updated && config_kv_.size() < 32) {
        config_kv_.push_back(std::make_pair(sceneName, value));
    }
    pthread_mutex_unlock(&mtx_);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetBatteryConfig(const std::string& sceneName, std::string& value)
{
    if (sceneName.empty() || sceneName.find('\0') != std::string::npos) {
        return HDF_ERR_INVALID_PARAM;
    }
    const char* sc = sceneName.c_str();
    if (strcasecmp(sc, "build_tag") == 0) {
        value = kBuildId;
        return HDF_SUCCESS;
    }
    if (strcasecmp(sc, "mode") == 0) {
        value = "read_only";
        return HDF_SUCCESS;
    }
#ifdef DIJUN_HOST_TEST
    if (sceneName == "__dijun_test_sample_count") {
        pthread_mutex_lock(&snap_mtx_);
        uint64_t cnt = test_sample_count_;
        pthread_mutex_unlock(&snap_mtx_);
        value = std::to_string(cnt);
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_cache_hits") {
        pthread_mutex_lock(&snap_mtx_);
        uint64_t hits = test_cache_hits_;
        pthread_mutex_unlock(&snap_mtx_);
        value = std::to_string(hits);
        return HDF_SUCCESS;
    }
#endif
    if (strcasecmp(sc, "charger_type") == 0 ||
        strcasecmp(sc, "icon_type") == 0 ||
        strcasecmp(sc, "max_power") == 0 ||
        strcasecmp(sc, "display_max_power") == 0 ||
        strcasecmp(sc, "inner_max_power") == 0 ||
        strcasecmp(sc, "soc_decimal") == 0 ||
        strcasecmp(sc, "turbo_status") == 0 ||
        strcasecmp(sc, "raw_capacity") == 0 ||
        strcasecmp(sc, "charge_limit_pct") == 0 ||
        strcasecmp(sc, "ui_normalized") == 0 ||
        strcasecmp(sc, "bypass_active") == 0 ||
        strcasecmp(sc, "wireless_revchg_state") == 0 ||
        strcasecmp(sc, "wireless_tx") == 0 ||
        strcasecmp(sc, "battery_health_pct") == 0 ||
        strcasecmp(sc, "charge_full_mah") == 0 ||
        strcasecmp(sc, "charge_design_mah") == 0 ||
        strcasecmp(sc, "charged_mah") == 0) {
        DijunBatteryRoSnapshot snap{};
        GetCachedSnapshot(snap);
        if (strcasecmp(sc, "charger_type") == 0) {
            value = std::to_string(snap.charge_type);
        } else if (strcasecmp(sc, "icon_type") == 0) {
            value = std::to_string(snap.icon_type);
        } else if (strcasecmp(sc, "soc_decimal") == 0) {
            value = std::to_string(snap.soc_decimal);
        } else if (strcasecmp(sc, "turbo_status") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.is_turbo));
        } else if (strcasecmp(sc, "raw_capacity") == 0) {
            value = std::to_string(snap.raw_capacity);
        } else if (strcasecmp(sc, "charge_limit_pct") == 0) {
            value = std::to_string(snap.charge_limit_pct);
        } else if (strcasecmp(sc, "ui_normalized") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.ui_normalized));
        } else if (strcasecmp(sc, "bypass_active") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.bypass_active));
        } else if (strcasecmp(sc, "wireless_revchg_state") == 0 ||
                   strcasecmp(sc, "wireless_tx") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.wireless_revchg_active));
        } else if (strcasecmp(sc, "battery_health_pct") == 0) {
            value = std::to_string(snap.battery_health_pct);
        } else if (strcasecmp(sc, "charge_full_mah") == 0) {
            value = std::to_string(snap.charge_full_mah);
        } else if (strcasecmp(sc, "charge_design_mah") == 0) {
            value = std::to_string(snap.charge_design_mah);
        } else if (strcasecmp(sc, "charged_mah") == 0) {
            value = std::to_string(snap.charged_mah);
        } else {
            value = std::to_string(snap.display_power_mw);
        }
        return HDF_SUCCESS;
    }
    pthread_mutex_lock(&mtx_);
    value.clear();
    for (const auto& kv : config_kv_) {
        if (kv.first == sceneName) {
            value = kv.second;
            break;
        }
    }
    pthread_mutex_unlock(&mtx_);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::IsBatteryConfigSupported(const std::string& sceneName, bool& value)
{
    if (sceneName.empty() || sceneName.find('\0') != std::string::npos) {
        value = false;
        return HDF_ERR_INVALID_PARAM;
    }
    const char* sc = sceneName.c_str();
    value = (strcasecmp(sc, "build_tag") == 0 ||
             strcasecmp(sc, "mode") == 0 ||
             strcasecmp(sc, "charger_type") == 0 ||
             strcasecmp(sc, "icon_type") == 0 ||
             strcasecmp(sc, "max_power") == 0 ||
             strcasecmp(sc, "display_max_power") == 0 ||
             strcasecmp(sc, "inner_max_power") == 0 ||
             strcasecmp(sc, "soc_decimal") == 0 ||
             strcasecmp(sc, "turbo_status") == 0 ||
             strcasecmp(sc, "raw_capacity") == 0 ||
             strcasecmp(sc, "charge_limit_pct") == 0 ||
             strcasecmp(sc, "ui_normalized") == 0 ||
             strcasecmp(sc, "bypass_active") == 0 ||
             strcasecmp(sc, "wireless_revchg_state") == 0 ||
             strcasecmp(sc, "wireless_tx") == 0 ||
             strcasecmp(sc, "battery_health_pct") == 0 ||
             strcasecmp(sc, "charge_full_mah") == 0 ||
             strcasecmp(sc, "charge_design_mah") == 0 ||
             strcasecmp(sc, "charged_mah") == 0);
    return HDF_SUCCESS;
}

extern "C" IBatteryInterface* BatteryInterfaceImplGetInstance(void)
{
    auto* impl = new BatteryInterfaceImpl();
    if (impl != nullptr) {
        impl->Init();
    }
    return impl;
}

} // namespace V2_0
} // namespace Battery
} // namespace HDI
} // namespace OHOS
