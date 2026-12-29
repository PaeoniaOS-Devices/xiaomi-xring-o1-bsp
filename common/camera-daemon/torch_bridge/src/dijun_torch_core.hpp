/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_TORCH_CORE_HPP
#define DIJUN_TORCH_CORE_HPP

#include "dijun_torch_bridge.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace dijun_torch {

constexpr const char *kDefaultSysfsDir = "/sys/kernel/xrisp/xrisp_flash";
constexpr const char *kFallbackSysfsDir = "/sys/devices/platform/18500000.xrisp_flash";
constexpr const char *kKernelXrispDir = "/sys/kernel/xrisp";
constexpr const char *kPlatformDir = "/sys/devices/platform";
constexpr const char *kNodePower = "xrisp_flash_power";
constexpr const char *kNodeTorchEn = "xrisp_flash_torch_en";
constexpr const char *kNodeTorchCurr = "xrisp_flash_torch_curr";
constexpr const char *kNodeTorchDualCurr = "xrisp_flash_torch_dual_curr";
constexpr const char *kDefaultDiagLog = "/data/vendor/torch_diag.log";
constexpr size_t kDiagLogMaxBytes = 65536u;

inline uint64_t mono_ms_now()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000LL);
}

/* Per-channel mA gears (kernel mirrors single-ch write to LED1 & LED2, total = 2x <= 500 mA) */
constexpr uint32_t kTorchGearMa[DIJUN_TORCH_GEAR_COUNT] = {
    40u,  /* Gear 1:  80 mA total */
    80u,  /* Gear 2: 160 mA total */
    130u, /* Gear 3: 260 mA total */
    190u, /* Gear 4: 380 mA total */
    250u, /* Gear 5: 500 mA total, strictly <= 250 mA/ch */
};

inline uint32_t clamp_ma(uint32_t req_ma)
{
    if (req_ma == 0u) {
        return DIJUN_TORCH_DEFAULT_MA;
    }
    if (req_ma < DIJUN_TORCH_MIN_SAFE_MA) {
        return DIJUN_TORCH_MIN_SAFE_MA;
    }
    return (req_ma > DIJUN_TORCH_MAX_MA) ? DIJUN_TORCH_MAX_MA : req_ma;
}

inline uint32_t gear_to_ma(uint32_t gear)
{
    if (gear == 0u) {
        return 0u;
    }
    if (gear >= DIJUN_TORCH_GEAR_COUNT) {
        return kTorchGearMa[DIJUN_TORCH_GEAR_COUNT - 1u];
    }
    return kTorchGearMa[gear - 1u];
}

/* Smooth continuous linear per-channel mapping over [DIJUN_TORCH_MIN_SAFE_MA(6u), DIJUN_TORCH_MAX_MA(250u)].
 * Zero stepped cliff across 1%..100% and strictly <= 250 mA per channel. */
inline uint32_t level_to_ma(float level)
{
    if (!(level > 0.0f)) {
        return 0u;
    }
    const float clamped = (level > 1.0f) ? 1.0f : level;
    uint32_t ma = static_cast<uint32_t>(
        clamped * static_cast<float>(DIJUN_TORCH_MAX_MA) + 0.5f);
    if (ma < DIJUN_TORCH_MIN_SAFE_MA) {
        ma = DIJUN_TORCH_MIN_SAFE_MA;
    }
    if (ma > DIJUN_TORCH_MAX_MA) {
        ma = DIJUN_TORCH_MAX_MA;
    }
    return ma;
}

inline uint32_t clamp_timeout_ms(uint32_t req_ms)
{
    if (req_ms == 0u || req_ms > DIJUN_TORCH_DEFAULT_TIMEOUT_MS) {
        return DIJUN_TORCH_DEFAULT_TIMEOUT_MS;
    }
    return (req_ms < DIJUN_TORCH_MIN_TIMEOUT_MS) ? DIJUN_TORCH_MIN_TIMEOUT_MS : req_ms;
}

inline void copy_str(char *dst, size_t dst_sz, const char *src)
{
    if (!dst || dst_sz == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= dst_sz) {
        n = dst_sz - 1u;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

inline void diag_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
inline void diag_log(const char *fmt, ...)
{
    const char *lp = getenv("DIJUN_TORCH_DIAG_LOG");
    if (!lp || !lp[0]) {
        lp = kDefaultDiagLog;
    }
    struct stat st{};
    if (stat(lp, &st) == 0 && static_cast<size_t>(st.st_size) >= kDiagLogMaxBytes) {
        return;
    }
    int fd = open(lp, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0664);
    if (fd < 0) {
        return;
    }
    char buf[384];
    int pos = snprintf(buf, sizeof(buf), "[%llu] torch-build=%s ",
                       static_cast<unsigned long long>(mono_ms_now()),
                       DIJUN_TORCH_BUILD_TAG);
    if (pos < 0) {
        pos = 0;
    }
    if (static_cast<size_t>(pos) < sizeof(buf) - 2u) {
        va_list ap;
        va_start(ap, fmt);
        int rem = vsnprintf(buf + pos, sizeof(buf) - static_cast<size_t>(pos) - 1u, fmt, ap);
        va_end(ap);
        if (rem > 0) {
            pos += rem;
            if (static_cast<size_t>(pos) >= sizeof(buf) - 1u) {
                pos = static_cast<int>(sizeof(buf) - 2u);
            }
        }
    }
    buf[pos++] = '\n';
    buf[pos] = '\0';
    (void)write(fd, buf, static_cast<size_t>(pos));
    close(fd);
}

inline int build_node_path(char *out, size_t out_sz, const char *dir, const char *node)
{
    int n = snprintf(out, out_sz, "%s/%s", dir, node);
    return (n > 0 && static_cast<size_t>(n) < out_sz) ? 0 : -ENAMETOOLONG;
}

inline int write_sysfs_str(const char *dir, const char *node, const char *val)
{
    char path[256];
    int rc = build_node_path(path, sizeof(path), dir, node);
    if (rc != 0) {
        return rc;
    }
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        diag_log("write_sysfs_str(%s) open(W_ONLY) failed errno=%d", path, err);
        return -err;
    }
    size_t len = strlen(val);
    ssize_t wr = write(fd, val, len);
    int wr_err = (wr < 0) ? errno : 0;
    close(fd);
    if (wr < 0 || static_cast<size_t>(wr) != len) {
        diag_log("write_sysfs_str(%s, '%s') failed wr=%zd errno=%d",
                 path, val, wr, wr_err);
        return (wr_err != 0) ? -wr_err : -EIO;
    }
    return 0;
}

inline bool probe_dir_writable(const char *dir)
{
    if (!dir || !dir[0]) {
        return false;
    }
    const char *nodes[3] = {kNodePower, kNodeTorchEn, kNodeTorchCurr};
    for (int i = 0; i < 3; ++i) {
        char path[256];
        if (build_node_path(path, sizeof(path), dir, nodes[i]) != 0) {
            return false;
        }
        if (access(path, W_OK) != 0) {
            return false;
        }
    }
    return true;
}

inline bool probe_dual_node_writable(const char *dir)
{
    if (!dir || !dir[0]) {
        return false;
    }
    char path[256];
    if (build_node_path(path, sizeof(path), dir, kNodeTorchDualCurr) != 0) {
        return false;
    }
    return access(path, W_OK) == 0;
}

inline int acquire_cross_proc_lock()
{
    const char *env_lock = getenv("DIJUN_TORCH_LOCK_PATH");
    const char *candidates[3] = {
        env_lock,
        "/data/vendor/dijun/dijun_torch.lock",
        "/data/vendor/dijun_torch.lock",
    };
    for (int i = 0; i < 3; ++i) {
        if (!candidates[i] || !candidates[i][0]) {
            continue;
        }
        int fd = open(candidates[i], O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0660);
        if (fd >= 0) {
            while (flock(fd, LOCK_EX) < 0) {
                if (errno != EINTR) {
                    break;
                }
            }
            return fd;
        }
    }
    return -1;
}

inline void release_cross_proc_lock(int fd)
{
    if (fd >= 0) {
        (void)flock(fd, LOCK_UN);
        close(fd);
    }
}

struct TorchState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
    bool cond_inited = false;
    pthread_t wd_thread{};
    bool wd_running = false;
    bool stop_requested = false;
    uint32_t initialized = 0u;
    uint32_t enabled = 0u;
    uint32_t powered = 0u;
    uint32_t current_ma = 0u;
    uint32_t clamped_ma = 0u;
    uint32_t camera_busy = 0u;
    uint32_t sysfs_ok = 0u;
    uint32_t watchdog_timeout_ms = DIJUN_TORCH_DEFAULT_TIMEOUT_MS;
    uint64_t power_up_writes = 0ULL;
    uint64_t power_down_writes = 0ULL;
    uint64_t watchdog_shutoffs = 0ULL;
    uint64_t last_enable_mono_ms = 0ULL;
    char sysfs_dir[160]{};
    char last_reason[32]{};
    dijun_torch_evt_cb cb = nullptr;
    void *cb_ctx = nullptr;
};

class TorchEngine {
public:
    static TorchEngine &Instance()
    {
        static TorchEngine s_eng;
        return s_eng;
    }

    int Init()
    {
        pthread_mutex_lock(&st_.mu);
        if (st_.initialized) {
            RefreshSysfsLocked();
            pthread_mutex_unlock(&st_.mu);
            return 0;
        }
        ResetStateLocked();
        const char *env_to = getenv("DIJUN_TORCH_TIMEOUT_MS");
        if (env_to && env_to[0]) {
            char *endp = nullptr;
            unsigned long v = strtoul(env_to, &endp, 10);
            if (endp && *endp == '\0' && v > 0UL) {
                st_.watchdog_timeout_ms = clamp_timeout_ms(static_cast<uint32_t>(
                    (v > static_cast<unsigned long>(UINT32_MAX)) ? UINT32_MAX : v));
            }
        }
        RefreshSysfsLocked();

        pthread_condattr_t cattr;
        pthread_condattr_init(&cattr);
        (void)pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
        int crc = pthread_cond_init(&st_.cond, &cattr);
        pthread_condattr_destroy(&cattr);
        if (crc != 0) {
            pthread_mutex_unlock(&st_.mu);
            return -crc;
        }
        st_.cond_inited = true;
        st_.stop_requested = false;

        int trc = pthread_create(&st_.wd_thread, nullptr, &TorchEngine::WatchdogThreadEntry, this);
        if (trc != 0) {
            pthread_cond_destroy(&st_.cond);
            st_.cond_inited = false;
            pthread_mutex_unlock(&st_.mu);
            return -trc;
        }
        st_.wd_running = true;
        st_.initialized = 1u;
        copy_str(st_.last_reason, sizeof(st_.last_reason), "init");
        diag_log("init ok sysfs=%s sysfs_ok=%u timeout_ms=%u",
                 st_.sysfs_dir, st_.sysfs_ok, st_.watchdog_timeout_ms);
        pthread_mutex_unlock(&st_.mu);
        return 0;
    }

    void Shutdown()
    {
        pthread_mutex_lock(&st_.mu);
        if (!st_.initialized) {
            pthread_mutex_unlock(&st_.mu);
            return;
        }
        if (st_.enabled || st_.powered) {
            (void)DisableHardwareLocked("shutdown");
        }
        st_.cb = nullptr;
        st_.cb_ctx = nullptr;
        st_.stop_requested = true;
        if (st_.cond_inited) {
            pthread_cond_signal(&st_.cond);
        }
        bool join_needed = st_.wd_running;
        pthread_t th = st_.wd_thread;
        st_.wd_running = false;
        pthread_mutex_unlock(&st_.mu);

        if (join_needed) {
            pthread_join(th, nullptr);
        }

        pthread_mutex_lock(&st_.mu);
        if (st_.cond_inited) {
            pthread_cond_destroy(&st_.cond);
            st_.cond_inited = false;
        }
        st_.initialized = 0u;
        pthread_mutex_unlock(&st_.mu);
    }

    int Set(int enable, uint32_t req_ma)
    {
        if (Init() != 0) {
            return -EIO;
        }
        dijun_torch_evt_cb cb = nullptr;
        void *cb_ctx = nullptr;
        int evt = -1;
        char reason[32];
        reason[0] = '\0';

        pthread_mutex_lock(&st_.mu);
        RefreshSysfsLocked();
        int rc = 0;
        if (enable == 0) {
            rc = DisableHardwareLocked("set_off");
            if (rc == 0 && !st_.camera_busy) {
                evt = DIJUN_TORCH_EVT_OFF;
                copy_str(reason, sizeof(reason), "set_off");
            }
        } else if (st_.camera_busy) {
            diag_log("Set(enable=1 req=%u) rejected: camera_busy", req_ma);
            rc = -EBUSY;
            evt = DIJUN_TORCH_EVT_UNAVAILABLE;
            copy_str(reason, sizeof(reason), "camera_busy");
            copy_str(st_.last_reason, sizeof(st_.last_reason), "camera_busy");
        } else {
            uint32_t eff_ma = clamp_ma(req_ma);
            rc = EnableHardwareLocked(eff_ma, (eff_ma != req_ma && req_ma > DIJUN_TORCH_MAX_MA) ? "clamped_on" : "set_on");
            if (rc == 0) {
                evt = DIJUN_TORCH_EVT_ON;
                copy_str(reason, sizeof(reason), st_.last_reason);
                if (st_.cond_inited) {
                    pthread_cond_signal(&st_.cond);
                }
            }
        }
        if (evt >= 0 && st_.cb) {
            cb = st_.cb;
            cb_ctx = st_.cb_ctx;
        }
        pthread_mutex_unlock(&st_.mu);

        if (cb && evt >= 0) {
            cb(evt, reason, cb_ctx);
        }
        return rc;
    }

    int SetDual(uint32_t led1_ma, uint32_t led2_ma)
    {
        if (led1_ma > DIJUN_TORCH_MAX_MA || led2_ma > DIJUN_TORCH_MAX_MA ||
            (static_cast<uint64_t>(led1_ma) + static_cast<uint64_t>(led2_ma)) >
                DIJUN_TORCH_MAX_TOTAL_MA) {
            diag_log("SetDual(%u, %u) rejected: exceeds 250mA/ch or 500mA total",
                     led1_ma, led2_ma);
            return -EINVAL;
        }
        if (Init() != 0) {
            return -EIO;
        }
        dijun_torch_evt_cb cb = nullptr;
        void *cb_ctx = nullptr;
        int evt = -1;
        char reason[32];
        reason[0] = '\0';

        pthread_mutex_lock(&st_.mu);
        RefreshSysfsLocked();
        int rc = 0;
        if (led1_ma == 0u && led2_ma == 0u) {
            rc = DisableHardwareLocked("set_dual_off");
            if (rc == 0 && !st_.camera_busy) {
                evt = DIJUN_TORCH_EVT_OFF;
                copy_str(reason, sizeof(reason), "set_dual_off");
            }
        } else if (st_.camera_busy) {
            diag_log("SetDual(%u, %u) rejected: camera_busy", led1_ma, led2_ma);
            rc = -EBUSY;
            evt = DIJUN_TORCH_EVT_UNAVAILABLE;
            copy_str(reason, sizeof(reason), "camera_busy");
            copy_str(st_.last_reason, sizeof(st_.last_reason), "camera_busy");
        } else if (!st_.sysfs_ok || !st_.sysfs_dir[0]) {
            diag_log("SetDual(%u, %u) rejected: sysfs_ok=0 dir=%s",
                     led1_ma, led2_ma, st_.sysfs_dir);
            copy_str(st_.last_reason, sizeof(st_.last_reason), "sysfs_unavailable");
            rc = -ENODEV;
        } else if (probe_dual_node_writable(st_.sysfs_dir)) {
            rc = EnableDualHardwareLocked(led1_ma, led2_ma, "set_dual_on");
            if (rc == 0) {
                evt = DIJUN_TORCH_EVT_ON;
                copy_str(reason, sizeof(reason), st_.last_reason);
                if (st_.cond_inited) {
                    pthread_cond_signal(&st_.cond);
                }
            }
        } else if (led1_ma == led2_ma && led1_ma >= DIJUN_TORCH_MIN_SAFE_MA) {
            /* Legacy single-channel sysfs fallback only for symmetric dual-equal loads */
            rc = EnableHardwareLocked(led1_ma, "set_dual_sym_fb");
            if (rc == 0) {
                evt = DIJUN_TORCH_EVT_ON;
                copy_str(reason, sizeof(reason), st_.last_reason);
                if (st_.cond_inited) {
                    pthread_cond_signal(&st_.cond);
                }
            }
        } else {
            diag_log("SetDual(%u, %u) rejected: dual node unavailable for asymmetric load",
                     led1_ma, led2_ma);
            copy_str(st_.last_reason, sizeof(st_.last_reason), "dual_unsupported");
            rc = -ENOTSUP;
        }
        if (evt >= 0 && st_.cb) {
            cb = st_.cb;
            cb_ctx = st_.cb_ctx;
        }
        pthread_mutex_unlock(&st_.mu);

        if (cb && evt >= 0) {
            cb(evt, reason, cb_ctx);
        }
        return rc;
    }

    int SetLevel(float level, uint32_t *out_ma)
    {
        uint32_t ma = level_to_ma(level);
        if (out_ma) {
            *out_ma = ma;
        }
        if (ma == 0u) {
            return Set(0, 0u);
        }
        return Set(1, ma);
    }

    int SetCameraBusy(int busy)
    {
        if (Init() != 0) {
            return -EIO;
        }
        uint32_t new_busy = (busy != 0) ? 1u : 0u;
        dijun_torch_evt_cb cb = nullptr;
        void *cb_ctx = nullptr;
        int evt = -1;
        char reason[32];
        reason[0] = '\0';

        pthread_mutex_lock(&st_.mu);
        uint32_t prev_busy = st_.camera_busy;
        st_.camera_busy = new_busy;
        int rc = 0;
        if (new_busy == 1u) {
            if (st_.enabled || st_.powered) {
                rc = DisableHardwareLocked("camera_preempt");
            }
            if (prev_busy == 0u) {
                evt = DIJUN_TORCH_EVT_UNAVAILABLE;
                copy_str(reason, sizeof(reason), "camera_active");
                copy_str(st_.last_reason, sizeof(st_.last_reason), "camera_active");
            }
        } else if (prev_busy == 1u) {
            evt = DIJUN_TORCH_EVT_OFF;
            copy_str(reason, sizeof(reason), "camera_released");
            copy_str(st_.last_reason, sizeof(st_.last_reason), "camera_released");
        }
        if (evt >= 0 && st_.cb) {
            cb = st_.cb;
            cb_ctx = st_.cb_ctx;
        }
        pthread_mutex_unlock(&st_.mu);

        if (cb && evt >= 0) {
            cb(evt, reason, cb_ctx);
        }
        return rc;
    }

    int SetWatchdogMs(uint32_t timeout_ms)
    {
        if (Init() != 0) {
            return -EIO;
        }
        pthread_mutex_lock(&st_.mu);
        st_.watchdog_timeout_ms = clamp_timeout_ms(timeout_ms);
        if (st_.cond_inited) {
            pthread_cond_signal(&st_.cond);
        }
        pthread_mutex_unlock(&st_.mu);
        return 0;
    }

    int SetCallback(dijun_torch_evt_cb cb, void *user_ctx)
    {
        if (!st_.initialized && cb != nullptr) {
            (void)Init();
        }
        pthread_mutex_lock(&st_.mu);
        st_.cb = cb;
        st_.cb_ctx = user_ctx;
        pthread_mutex_unlock(&st_.mu);
        return 0;
    }

    int GetStatus(struct dijun_torch_status *out)
    {
        if (!out) {
            return -EINVAL;
        }
        pthread_mutex_lock(&st_.mu);
        RefreshSysfsLocked();
        memset(out, 0, sizeof(*out));
        out->initialized = st_.initialized;
        out->enabled = st_.enabled;
        out->powered = st_.powered;
        out->current_ma = st_.current_ma;
        out->clamped_ma = st_.clamped_ma;
        out->camera_busy = st_.camera_busy;
        out->sysfs_ok = st_.sysfs_ok;
        out->watchdog_timeout_ms = st_.watchdog_timeout_ms;
        out->power_up_writes = st_.power_up_writes;
        out->power_down_writes = st_.power_down_writes;
        out->watchdog_shutoffs = st_.watchdog_shutoffs;
        out->last_enable_mono_ms = st_.last_enable_mono_ms;
        copy_str(out->sysfs_dir, sizeof(out->sysfs_dir), st_.sysfs_dir);
        copy_str(out->build_tag, sizeof(out->build_tag), DIJUN_TORCH_BUILD_TAG);
        copy_str(out->last_reason, sizeof(out->last_reason), st_.last_reason);
        pthread_mutex_unlock(&st_.mu);
        return 0;
    }

private:
    TorchEngine() = default;
    ~TorchEngine() = default;
    TorchEngine(const TorchEngine &) = delete;
    TorchEngine &operator=(const TorchEngine &) = delete;

    void ResetStateLocked()
    {
        st_.enabled = 0u;
        st_.powered = 0u;
        st_.current_ma = 0u;
        st_.clamped_ma = 0u;
        st_.camera_busy = 0u;
        st_.sysfs_ok = 0u;
        st_.watchdog_timeout_ms = DIJUN_TORCH_DEFAULT_TIMEOUT_MS;
        st_.power_up_writes = 0ULL;
        st_.power_down_writes = 0ULL;
        st_.watchdog_shutoffs = 0ULL;
        st_.last_enable_mono_ms = 0ULL;
        st_.sysfs_dir[0] = '\0';
        st_.last_reason[0] = '\0';
    }

    void RefreshSysfsLocked()
    {
        const char *env_dir = getenv("DIJUN_TORCH_SYSFS_DIR");
        if (env_dir && env_dir[0]) {
            copy_str(st_.sysfs_dir, sizeof(st_.sysfs_dir), env_dir);
            st_.sysfs_ok = probe_dir_writable(st_.sysfs_dir) ? 1u : 0u;
            return;
        }
        if (probe_dir_writable(kDefaultSysfsDir)) {
            copy_str(st_.sysfs_dir, sizeof(st_.sysfs_dir), kDefaultSysfsDir);
            st_.sysfs_ok = 1u;
            return;
        }
        const char *scan_roots[2] = {kKernelXrispDir, kPlatformDir};
        for (int r = 0; r < 2; ++r) {
            DIR *dp = opendir(scan_roots[r]);
            if (!dp) {
                continue;
            }
            struct dirent *de = nullptr;
            while ((de = readdir(dp)) != nullptr) {
                if (!strstr(de->d_name, "xrisp_flash")) {
                    continue;
                }
                char cand[160];
                int n = snprintf(cand, sizeof(cand), "%s/%s", scan_roots[r], de->d_name);
                if (n > 0 && static_cast<size_t>(n) < sizeof(cand) && probe_dir_writable(cand)) {
                    copy_str(st_.sysfs_dir, sizeof(st_.sysfs_dir), cand);
                    st_.sysfs_ok = 1u;
                    closedir(dp);
                    return;
                }
            }
            closedir(dp);
        }
        if (probe_dir_writable(kFallbackSysfsDir)) {
            copy_str(st_.sysfs_dir, sizeof(st_.sysfs_dir), kFallbackSysfsDir);
            st_.sysfs_ok = 1u;
            return;
        }
        if (st_.sysfs_dir[0] == '\0') {
            copy_str(st_.sysfs_dir, sizeof(st_.sysfs_dir), kDefaultSysfsDir);
        }
        st_.sysfs_ok = probe_dir_writable(st_.sysfs_dir) ? 1u : 0u;
    }

    int EnableHardwareLocked(uint32_t eff_ma, const char *reason)
    {
        if (!st_.sysfs_ok || !st_.sysfs_dir[0]) {
            diag_log("EnableHardware rejected: sysfs_ok=0 dir=%s", st_.sysfs_dir);
            copy_str(st_.last_reason, sizeof(st_.last_reason), "sysfs_unavailable");
            return -ENODEV;
        }
        if (eff_ma > DIJUN_TORCH_MAX_MA) {
            eff_ma = DIJUN_TORCH_MAX_MA;
        }
        if (eff_ma < DIJUN_TORCH_MIN_SAFE_MA) {
            eff_ma = DIJUN_TORCH_MIN_SAFE_MA;
        }

        int lfd = acquire_cross_proc_lock();
        bool powered_here = false;
        int rc = 0;

        if (!st_.powered) {
            rc = write_sysfs_str(st_.sysfs_dir, kNodePower, "1\n");
            if (rc != 0) {
                release_cross_proc_lock(lfd);
                return rc;
            }
            st_.powered = 1u;
            st_.power_up_writes++;
            powered_here = true;
        }

        char curr_buf[24];
        snprintf(curr_buf, sizeof(curr_buf), "%u\n", eff_ma);
        rc = write_sysfs_str(st_.sysfs_dir, kNodeTorchCurr, curr_buf);
        if (rc == 0) {
            rc = write_sysfs_str(st_.sysfs_dir, kNodeTorchEn, "1 1 2 1\n");
        }
        if (rc != 0) {
            if (powered_here && st_.powered) {
                (void)write_sysfs_str(st_.sysfs_dir, kNodeTorchEn, "1 0 2 0\n");
                if (write_sysfs_str(st_.sysfs_dir, kNodePower, "0\n") == 0) {
                    st_.powered = 0u;
                    st_.power_down_writes++;
                }
            }
            release_cross_proc_lock(lfd);
            return rc;
        }

        st_.enabled = 1u;
        st_.current_ma = eff_ma;
        st_.clamped_ma = eff_ma;
        st_.last_enable_mono_ms = mono_ms_now();
        copy_str(st_.last_reason, sizeof(st_.last_reason), reason);
        release_cross_proc_lock(lfd);
        diag_log("torch ON curr=%umA power_up=%llu power_down=%llu",
                 eff_ma,
                 static_cast<unsigned long long>(st_.power_up_writes),
                 static_cast<unsigned long long>(st_.power_down_writes));
        return 0;
    }

    int EnableDualHardwareLocked(uint32_t led1_ma, uint32_t led2_ma, const char *reason)
    {
        if (led1_ma > DIJUN_TORCH_MAX_MA || led2_ma > DIJUN_TORCH_MAX_MA ||
            (static_cast<uint64_t>(led1_ma) + static_cast<uint64_t>(led2_ma)) >
                DIJUN_TORCH_MAX_TOTAL_MA ||
            (led1_ma == 0u && led2_ma == 0u)) {
            return -EINVAL;
        }
        int lfd = acquire_cross_proc_lock();
        bool powered_here = false;
        int rc = 0;

        if (!st_.powered) {
            rc = write_sysfs_str(st_.sysfs_dir, kNodePower, "1\n");
            if (rc != 0) {
                release_cross_proc_lock(lfd);
                return rc;
            }
            st_.powered = 1u;
            st_.power_up_writes++;
            powered_here = true;
        }

        char dual_buf[32];
        char en_buf[24];
        snprintf(dual_buf, sizeof(dual_buf), "%u %u\n", led1_ma, led2_ma);
        snprintf(en_buf, sizeof(en_buf), "1 %u 2 %u\n",
                 led1_ma > 0u ? 1u : 0u, led2_ma > 0u ? 1u : 0u);
        rc = write_sysfs_str(st_.sysfs_dir, kNodeTorchDualCurr, dual_buf);
        if (rc == 0) {
            rc = write_sysfs_str(st_.sysfs_dir, kNodeTorchEn, en_buf);
        }
        if (rc != 0) {
            /* Strict shutoff order: dual_curr="0 0" -> torch_en="1 0 2 0" -> power="0".
             * Drop power unconditionally when st_.powered is set so already-powered
             * write failures never leave power_cnt=1 leaked. */
            if (probe_dual_node_writable(st_.sysfs_dir)) {
                (void)write_sysfs_str(st_.sysfs_dir, kNodeTorchDualCurr, "0 0\n");
            }
            (void)write_sysfs_str(st_.sysfs_dir, kNodeTorchEn, "1 0 2 0\n");
            if (st_.powered) {
                if (write_sysfs_str(st_.sysfs_dir, kNodePower, "0\n") == 0) {
                    st_.powered = 0u;
                    st_.power_down_writes++;
                }
            }
            st_.enabled = 0u;
            st_.current_ma = 0u;
            (void)powered_here;
            release_cross_proc_lock(lfd);
            return rc;
        }

        st_.enabled = 1u;
        st_.current_ma = (led1_ma >= led2_ma) ? led1_ma : led2_ma;
        st_.clamped_ma = (led1_ma + led2_ma) / 2u;
        st_.last_enable_mono_ms = mono_ms_now();
        copy_str(st_.last_reason, sizeof(st_.last_reason), reason);
        release_cross_proc_lock(lfd);
        diag_log("torch DUAL ON led1=%umA led2=%umA power_up=%llu power_down=%llu",
                 led1_ma, led2_ma,
                 static_cast<unsigned long long>(st_.power_up_writes),
                 static_cast<unsigned long long>(st_.power_down_writes));
        return 0;
    }

    int DisableHardwareLocked(const char *reason)
    {
        if (!st_.enabled && !st_.powered) {
            copy_str(st_.last_reason, sizeof(st_.last_reason), reason);
            return 0;
        }
        if (!st_.sysfs_ok || !st_.sysfs_dir[0]) {
            st_.enabled = 0u;
            st_.current_ma = 0u;
            st_.powered = 0u;
            copy_str(st_.last_reason, sizeof(st_.last_reason), "sysfs_lost_off");
            return -ENODEV;
        }
        int lfd = acquire_cross_proc_lock();
        /* Strict shutoff ordering: dual_curr="0 0" -> torch_en="1 0 2 0" -> power="0" */
        if (probe_dual_node_writable(st_.sysfs_dir)) {
            (void)write_sysfs_str(st_.sysfs_dir, kNodeTorchDualCurr, "0 0\n");
        }
        int rc_en = write_sysfs_str(st_.sysfs_dir, kNodeTorchEn, "1 0 2 0\n");
        int rc_pw = 0;
        if (st_.powered) {
            rc_pw = write_sysfs_str(st_.sysfs_dir, kNodePower, "0\n");
            if (rc_pw == 0) {
                st_.powered = 0u;
                st_.power_down_writes++;
            }
        }
        release_cross_proc_lock(lfd);
        st_.enabled = 0u;
        st_.current_ma = 0u;
        copy_str(st_.last_reason, sizeof(st_.last_reason), reason);
        diag_log("torch OFF reason=%s power_up=%llu power_down=%llu",
                 reason,
                 static_cast<unsigned long long>(st_.power_up_writes),
                 static_cast<unsigned long long>(st_.power_down_writes));
        return (rc_en != 0) ? rc_en : rc_pw;
    }

    static void *WatchdogThreadEntry(void *arg)
    {
        static_cast<TorchEngine *>(arg)->WatchdogLoop();
        return nullptr;
    }

    void WatchdogLoop()
    {
        pthread_mutex_lock(&st_.mu);
        while (!st_.stop_requested) {
            if (!st_.enabled) {
                pthread_cond_wait(&st_.cond, &st_.mu);
                continue;
            }
            uint64_t now = mono_ms_now();
            uint64_t deadline_ms = st_.last_enable_mono_ms + static_cast<uint64_t>(st_.watchdog_timeout_ms);
            if (now >= deadline_ms) {
                (void)DisableHardwareLocked("watchdog_timeout");
                st_.watchdog_shutoffs++;
                dijun_torch_evt_cb cb = st_.cb;
                void *ctx = st_.cb_ctx;
                pthread_mutex_unlock(&st_.mu);
                if (cb) {
                    cb(DIJUN_TORCH_EVT_OFF, "watchdog_timeout", ctx);
                }
                pthread_mutex_lock(&st_.mu);
                continue;
            }
            struct timespec ts{};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t rem_ms = deadline_ms - now;
            uint64_t add_ns = static_cast<uint64_t>(ts.tv_nsec) + (rem_ms % 1000ULL) * 1000000ULL;
            ts.tv_sec += static_cast<time_t>(rem_ms / 1000ULL + add_ns / 1000000000ULL);
            ts.tv_nsec = static_cast<long>(add_ns % 1000000000ULL);
            (void)pthread_cond_timedwait(&st_.cond, &st_.mu, &ts);
        }
        pthread_mutex_unlock(&st_.mu);
    }

    TorchState st_;
};

} // namespace dijun_torch

#endif /* DIJUN_TORCH_CORE_HPP */
