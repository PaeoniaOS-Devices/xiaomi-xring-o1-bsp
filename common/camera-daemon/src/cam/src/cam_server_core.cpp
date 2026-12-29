/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * Shared Camera Arbiter & Multi-Sensor AIDL Core (`cam_server_core.cpp`)
 *
 * Wave C4 (Decision 3B) Single-Engine Implementation:
 *   - Routes exclusively through `Os4AidlHalBackend` (stock OS4 AIDL V2
 *     provider + 79 MIVI plugins + 15 suite libs + 6 xr_tuning bins).
 *   - Physically purged legacy single-stream RCI bridge and isolated worker.
 *   - Physically excised all 4 CPU fake post-processing legacies:
 *       1. Radial ellipse CPU fake bokeh
 *       2. 4-frame CPU weighted fake night / MIVI blend
 *       3. CPU soft Hald8Color LUT / filter / >=20x CPU unsharp sharpen
 *       4. Native BLOB JPEG decode -> CPU fake postproc -> soft JPEG re-encode
 *   - Preserves legitimate `jpeg_encoder.cpp` (lossless EXIF injection, true
 *     NV12->JPEG still encoding, front horizontal mirror), 14-bit UltraRAW DNG
 *     + Stage-2 DPS, Wave C1 126 VendorTag/HFR240+SLMT/UDS/arbiter, Route B
 *     <120ms handover, AON preemption, emergency flash-off, idle ToF poweroff,
 *     and Layer-4 0-resident idle reclaim (0 procs, 0 zombies, 0 UDS leaks).
 * ============================================================================ */

#include "cam_server_core.h"
#include "cam_ultraraw_dps.h"
#include "jpeg_encoder.h"
#define DIJUN_AON_PREEMPT_CLIENT_INLINE 1
#include "../../../../aon-gaze-swing/src/dijun_aon_preempt_client.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace {

constexpr bool is_slowmo_or_hfr_mode(uint32_t op_mode) noexcept
{
    return op_mode == 6u || op_mode == 13u;
}

constexpr bool is_fatal_transport_err(int rc) noexcept
{
    return rc == -ETIMEDOUT || rc == -ECONNRESET || rc == -EPIPE || rc == -ENOTCONN;
}

uint64_t resolve_env_u64_ms(const char *env_name, uint64_t default_ms, uint64_t min_ms, uint64_t max_ms) noexcept
{
    const char *v = getenv(env_name);
    if (v && v[0]) {
        char *endp = nullptr;
        unsigned long long parsed = strtoull(v, &endp, 10);
        if (endp && endp != v && *endp == '\0' && parsed >= min_ms && parsed <= max_ms) {
            return static_cast<uint64_t>(parsed);
        }
    }
    return default_ms;
}

constexpr uint64_t kAShareIdleReleaseMs       = 95ULL;
constexpr uint64_t kAShareHmosTapFreshMs      = 500ULL;
constexpr uint64_t kAShareSessionToken        = 0x43414D5348415245ULL;
constexpr uint32_t kAShareBorrowHwMetaMagic   = 0x4D455441u; /* 'META' */
constexpr uint32_t kNightMaxFramePool         = 6u;

struct AShareBorrowHwMetaTail {
    uint32_t magic;
    uint8_t  valid;
    uint8_t  ae_state;
    uint8_t  af_state;
    uint8_t  awb_state;
    uint32_t exposure_us;
    uint32_t iso_gain;
    uint64_t sensor_timestamp_ns;
};

struct AShareBorrowRespExt {
    struct dijun_cam_borrow_resp base;
    AShareBorrowHwMetaTail       hw_meta;
};

static_assert(sizeof(AShareBorrowHwMetaTail) == 24u, "AShareBorrowHwMetaTail must be 24B");
static_assert(sizeof(AShareBorrowRespExt) == 48u, "AShareBorrowRespExt must be 48B");

struct AShareIdleHwLease {
    bool     hw_active;
    bool     release_failed;
    uint32_t sensor_id;
    uint32_t width;
    uint32_t height;
    uint64_t last_frame_ms;
};

struct HmosLiveFrameTap {
    bool     valid;
    uint32_t sensor_id;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint64_t captured_ms;
    struct dijun_hw_result_meta hwm;
    uint8_t *pixels;
    size_t   pixels_cap;
    size_t   pixels_len;
};

struct AShareLeaseEntry {
    const DijunCamServerCore *owner;
    AShareIdleHwLease         lease;
    HmosLiveFrameTap          hmos_tap;
};

pthread_mutex_t  g_ashare_lease_mu = PTHREAD_MUTEX_INITIALIZER;
AShareLeaseEntry g_ashare_leases[16]{};

AShareIdleHwLease ashare_lease_get(const DijunCamServerCore *owner) noexcept
{
    AShareIdleHwLease out{};
    if (!owner) return out;
    pthread_mutex_lock(&g_ashare_lease_mu);
    for (size_t i = 0; i < sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0]); ++i) {
        if (g_ashare_leases[i].owner == owner) {
            out = g_ashare_leases[i].lease;
            break;
        }
    }
    pthread_mutex_unlock(&g_ashare_lease_mu);
    return out;
}

void ashare_lease_set(const DijunCamServerCore *owner, const AShareIdleHwLease &val) noexcept
{
    if (!owner) return;
    pthread_mutex_lock(&g_ashare_lease_mu);
    size_t free_idx = sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0]);
    for (size_t i = 0; i < sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0]); ++i) {
        if (g_ashare_leases[i].owner == owner) {
            g_ashare_leases[i].lease = val;
            pthread_mutex_unlock(&g_ashare_lease_mu);
            return;
        }
        if (g_ashare_leases[i].owner == nullptr && free_idx == sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0])) {
            free_idx = i;
        }
    }
    if (free_idx < sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0])) {
        g_ashare_leases[free_idx].owner = owner;
        g_ashare_leases[free_idx].lease = val;
    }
    pthread_mutex_unlock(&g_ashare_lease_mu);
}

void ashare_hmos_tap_clear(const DijunCamServerCore *owner) noexcept
{
    if (!owner) return;
    pthread_mutex_lock(&g_ashare_lease_mu);
    for (size_t i = 0; i < sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0]); ++i) {
        if (g_ashare_leases[i].owner == owner) {
            g_ashare_leases[i].hmos_tap.valid = false;
            g_ashare_leases[i].hmos_tap.pixels_len = 0u;
            break;
        }
    }
    pthread_mutex_unlock(&g_ashare_lease_mu);
}

void ashare_hmos_tap_store(
    const DijunCamServerCore *owner,
    uint32_t sensor_id,
    uint32_t w,
    uint32_t h,
    uint32_t stride,
    uint64_t now_ms,
    const struct dijun_hw_result_meta &hwm,
    const uint8_t *pixels,
    size_t pixel_bytes) noexcept
{
    if (!owner || !pixels || pixel_bytes == 0u || pixel_bytes > (32u * 1024u * 1024u)) return;
    if ((w & 1u) != 0u || (h & 1u) != 0u || w < 16u || h < 16u || w > 4096u || h > 3072u ||
        stride < w || stride > 8192u) {
        return;
    }
    const uint64_t need_bytes = (static_cast<uint64_t>(stride) * static_cast<uint64_t>(h) * 3ULL) / 2ULL;
    if (need_bytes == 0ULL || pixel_bytes < need_bytes) return;
    pthread_mutex_lock(&g_ashare_lease_mu);
    size_t idx = sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0]);
    size_t free_idx = idx;
    for (size_t i = 0; i < sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0]); ++i) {
        if (g_ashare_leases[i].owner == owner) {
            idx = i;
            break;
        }
        if (g_ashare_leases[i].owner == nullptr && free_idx == sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0])) {
            free_idx = i;
        }
    }
    if (idx == sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0])) {
        if (free_idx == sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0])) {
            pthread_mutex_unlock(&g_ashare_lease_mu);
            return;
        }
        idx = free_idx;
        g_ashare_leases[idx].owner = owner;
    }
    HmosLiveFrameTap &tap = g_ashare_leases[idx].hmos_tap;
    if (tap.pixels_cap < pixel_bytes) {
        uint8_t *nb = static_cast<uint8_t *>(realloc(tap.pixels, pixel_bytes));
        if (!nb) {
            tap.valid = false;
            pthread_mutex_unlock(&g_ashare_lease_mu);
            return;
        }
        tap.pixels = nb;
        tap.pixels_cap = pixel_bytes;
    }
    memcpy(tap.pixels, pixels, pixel_bytes);
    tap.pixels_len = pixel_bytes;
    tap.sensor_id = sensor_id;
    tap.width = w;
    tap.height = h;
    tap.stride = stride;
    tap.captured_ms = now_ms;
    tap.hwm = hwm;
    tap.valid = true;
    pthread_mutex_unlock(&g_ashare_lease_mu);
}

bool ashare_copy_or_scale_nv12(
    uint8_t *dst, size_t dst_cap, uint32_t dst_w, uint32_t dst_h, uint32_t dst_stride,
    const uint8_t *src, size_t src_len, uint32_t src_w, uint32_t src_h, uint32_t src_stride) noexcept
{
    if (!dst || !src) return false;
    if ((dst_w & 1u) != 0u || (dst_h & 1u) != 0u || (src_w & 1u) != 0u || (src_h & 1u) != 0u) return false;
    if (dst_w < 16u || dst_h < 16u || src_w < 16u || src_h < 16u) return false;
    if (dst_w > 4096u || dst_h > 3072u || src_w > 4096u || src_h > 3072u) return false;
    if (dst_stride < dst_w || src_stride < src_w || dst_stride > 8192u || src_stride > 8192u) return false;
    const uint64_t dst_need = (static_cast<uint64_t>(dst_stride) * static_cast<uint64_t>(dst_h) * 3ULL) / 2ULL;
    const uint64_t src_need = (static_cast<uint64_t>(src_stride) * static_cast<uint64_t>(src_h) * 3ULL) / 2ULL;
    if (dst_need > dst_cap || src_need > src_len) return false;

    const uint8_t *src_uv = src + static_cast<size_t>(src_stride) * src_h;
    uint8_t *dst_uv = dst + static_cast<size_t>(dst_stride) * dst_h;
    if (dst_w == src_w && dst_h == src_h) {
        for (uint32_t y = 0u; y < dst_h; ++y) {
            memcpy(dst + static_cast<size_t>(y) * dst_stride, src + static_cast<size_t>(y) * src_stride, dst_w);
        }
        for (uint32_t y = 0u; y < dst_h / 2u; ++y) {
            memcpy(dst_uv + static_cast<size_t>(y) * dst_stride, src_uv + static_cast<size_t>(y) * src_stride, dst_w);
        }
        return true;
    }
    for (uint32_t dy = 0u; dy < dst_h; ++dy) {
        const uint32_t sy = static_cast<uint32_t>((static_cast<uint64_t>(dy) * src_h) / dst_h);
        const uint8_t *srow = src + static_cast<size_t>(sy) * src_stride;
        uint8_t *drow = dst + static_cast<size_t>(dy) * dst_stride;
        for (uint32_t dx = 0u; dx < dst_w; ++dx) {
            const uint32_t sx = static_cast<uint32_t>((static_cast<uint64_t>(dx) * src_w) / dst_w);
            drow[dx] = srow[sx];
        }
    }
    const uint32_t dst_uv_h = dst_h / 2u;
    const uint32_t src_uv_h = src_h / 2u;
    const uint32_t dst_pairs = dst_w / 2u;
    const uint32_t src_pairs = src_w / 2u;
    for (uint32_t dy = 0u; dy < dst_uv_h; ++dy) {
        const uint32_t sy = static_cast<uint32_t>((static_cast<uint64_t>(dy) * src_uv_h) / dst_uv_h);
        const uint8_t *srow = src_uv + static_cast<size_t>(sy) * src_stride;
        uint8_t *drow = dst_uv + static_cast<size_t>(dy) * dst_stride;
        for (uint32_t px = 0u; px < dst_pairs; ++px) {
            const uint32_t sx = static_cast<uint32_t>((static_cast<uint64_t>(px) * src_pairs) / dst_pairs);
            drow[px * 2u + 0u] = srow[sx * 2u + 0u];
            drow[px * 2u + 1u] = srow[sx * 2u + 1u];
        }
    }
    return true;
}

bool ashare_hmos_tap_copy_if_fresh(
    const DijunCamServerCore *owner,
    uint32_t want_sensor_id,
    uint64_t now_ms,
    uint8_t *dst,
    size_t dst_cap,
    uint32_t dst_w,
    uint32_t dst_h,
    uint32_t dst_stride,
    struct dijun_hw_result_meta *out_hwm) noexcept
{
    if (!owner || !dst) return false;
    bool ok = false;
    pthread_mutex_lock(&g_ashare_lease_mu);
    for (size_t i = 0; i < sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0]); ++i) {
        if (g_ashare_leases[i].owner == owner) {
            const HmosLiveFrameTap &tap = g_ashare_leases[i].hmos_tap;
            if (tap.valid && tap.pixels && tap.sensor_id == want_sensor_id &&
                now_ms >= tap.captured_ms && (now_ms - tap.captured_ms) <= kAShareHmosTapFreshMs) {
                ok = ashare_copy_or_scale_nv12(
                    dst, dst_cap, dst_w, dst_h, dst_stride,
                    tap.pixels, tap.pixels_len, tap.width, tap.height, tap.stride);
                if (ok && out_hwm) *out_hwm = tap.hwm;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_ashare_lease_mu);
    return ok;
}

void ashare_lease_erase(const DijunCamServerCore *owner) noexcept
{
    if (!owner) return;
    pthread_mutex_lock(&g_ashare_lease_mu);
    for (size_t i = 0; i < sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0]); ++i) {
        if (g_ashare_leases[i].owner == owner) {
            free(g_ashare_leases[i].hmos_tap.pixels);
            g_ashare_leases[i].hmos_tap = HmosLiveFrameTap{};
            g_ashare_leases[i].owner = nullptr;
            g_ashare_leases[i].lease = AShareIdleHwLease{};
            break;
        }
    }
    pthread_mutex_unlock(&g_ashare_lease_mu);
}

struct dijun_cam_settings ashare_make_clean_settings() noexcept
{
    struct dijun_cam_settings s{};
    s.ae_mode = 1u;
    s.af_mode = 3u;
    s.awb_mode = 1u;
    s.flash_mode = 0u;
    s.fps_min = 15;
    s.fps_max = 30;
    s.jpeg_quality = 90u;
    s.capture_intent = 1u;
    s.operation_mode = 0u;
    return s;
}

void ashare_fill_hw_meta_tail(
    const struct dijun_hw_result_meta &hwm,
    AShareBorrowHwMetaTail *out) noexcept
{
    memset(out, 0, sizeof(*out));
    out->magic = kAShareBorrowHwMetaMagic;
    if (hwm.valid != 0u) {
        out->valid = 1u;
        out->ae_state = hwm.ae_state;
        out->af_state = hwm.focus_state;
        out->awb_state = hwm.awb_state;
        out->exposure_us = hwm.exposure_us;
        out->iso_gain = hwm.iso_gain;
        out->sensor_timestamp_ns = hwm.sensor_timestamp_ns;
    }
}

void ashare_send_preempt_evt_nonblock(int fd, uint32_t new_owner_route) noexcept
{
    if (fd < 0) return;
    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    if (poll(&pfd, 1, 0) <= 0) return;
    if ((pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0 || (pfd.revents & POLLOUT) == 0) {
        return;
    }
    struct dijun_cam_preempt_evt pevt{};
    pevt.victim_session_id = kAShareSessionToken;
    pevt.new_owner_route = new_owner_route;
    pevt.deadline_ms = 50u;

    struct dijun_sc_hdr40 ehdr{};
    ehdr.subsys = DIJUN_SC_SUBSYS_CAM;
    ehdr.opcode = DIJUN_CAM_EVT_PREEMPTED;
    ehdr.flags = DIJUN_SC_FLAG_EVT;
    ehdr.payload_len = sizeof(pevt);
    ehdr.session_handle = kAShareSessionToken;
    int no_fds[1] = {-1};
    (void)dijun_sc_send(fd, &ehdr, &pevt, no_fds, 0);
}

uint64_t resolve_zoom_debounce_ms() noexcept
{
    return resolve_env_u64_ms("DIJUN_CAM_ZOOM_DEBOUNCE_MS", 200ULL, 20ULL, 1000ULL);
}

uint32_t compute_relay_rel_zoom_for_sensor(uint32_t sid, uint32_t z100) noexcept
{
    uint32_t rz = 100u;
    if (sid == 2u) {
        rz = (z100 >= 60u) ? ((z100 * 100u + 30u) / 60u) : 100u;
        if (rz < 100u) rz = 100u;
        if (rz > 12000u) rz = 12000u;
    } else if (sid == 3u) {
        rz = (z100 >= 500u) ? ((z100 * 100u + 250u) / 500u) : 100u;
        if (rz < 100u) rz = 100u;
        if (rz > 2400u) rz = 2400u;
    } else {
        rz = (z100 < 100u) ? 100u : ((z100 > 12000u) ? 12000u : z100);
    }
    return rz;
}

uint64_t monotonic_ms() noexcept
{
    struct timespec ts{};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000ULL);
}

uint64_t monotonic_ns() noexcept
{
    struct timespec ts{};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

void copy_cstr(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

int create_signaled_fence_fd()
{
    return eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
}

int create_memfd_sized(const char *name, size_t bytes)
{
    int mfd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    if (mfd < 0) return -errno;
    if (bytes > 0 && ftruncate(mfd, static_cast<off_t>(bytes)) != 0) {
        int err = -errno;
        close(mfd);
        return err;
    }
    return mfd;
}

class MmapGuard {
public:
    MmapGuard() : ptr_(nullptr), len_(0) {}
    ~MmapGuard() { Reset(); }

    MmapGuard(const MmapGuard &) = delete;
    MmapGuard &operator=(const MmapGuard &) = delete;

    uint8_t *MapFd(int fd, size_t len)
    {
        Reset();
        if (fd < 0 || len == 0) return nullptr;
        void *p = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) return nullptr;
        ptr_ = static_cast<uint8_t *>(p);
        len_ = len;
        return ptr_;
    }

    void Reset()
    {
        if (ptr_ && len_ > 0) munmap(ptr_, len_);
        ptr_ = nullptr;
        len_ = 0;
    }

private:
    uint8_t *ptr_;
    size_t   len_;
};

class ScopedFd {
public:
    explicit ScopedFd(int fd = -1) : fd_(fd) {}
    ~ScopedFd() { Reset(); }

    ScopedFd(const ScopedFd &) = delete;
    ScopedFd &operator=(const ScopedFd &) = delete;

    int Get() const { return fd_; }
    bool Valid() const { return fd_ >= 0; }

    void Reset(int new_fd = -1)
    {
        if (fd_ >= 0 && fd_ != new_fd) close(fd_);
        fd_ = new_fd;
    }

private:
    int fd_;
};

static inline int dijun_sc_send_nofd(
    int fd, const struct dijun_sc_hdr40 *hdr_in, const void *payload, int use_ext40)
{
    static const int kNoFds[1] = {-1};
    return dijun_sc_send(fd, hdr_in, payload, kNoFds, use_ext40);
}

struct ScopedAonPreemptRef {
    DijunCamServerCore *core = nullptr;
    bool TryAcquire(DijunCamServerCore *c)
    {
        if (!c || c->AcquireCameraActiveRef() == 0u) return false;
        core = c;
        return true;
    }
    bool IsArmed() const { return core != nullptr; }
    void TransferToOwner() { core = nullptr; }
    void Release()
    {
        if (core) {
            DijunCamServerCore *c = core;
            core = nullptr;
            (void)c->ReleaseCameraActiveRef();
        }
    }
    ~ScopedAonPreemptRef() { Release(); }
};

int send_status_reply(int fd, const struct dijun_sc_hdr40 &req, int32_t status, const void *payload, uint32_t len)
{
    struct dijun_sc_hdr40 resp{};
    resp.subsys = DIJUN_SC_SUBSYS_CAM;
    resp.opcode = req.opcode;
    resp.flags = DIJUN_SC_FLAG_RESP;
    resp.seq_id = req.seq_id;
    resp.status = status;
    resp.payload_len = len;
    resp.session_handle = req.session_handle;
    return dijun_sc_send_nofd(fd, &resp, payload, 0);
}

uint32_t compute_sensor_mask(const struct dijun_cam_sensor_desc sensors[DIJUN_CAM_MAX_SENSORS])
{
    uint32_t mask = 0;
    for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
        if (sensors[i].online) mask |= (1u << i);
    }
    return mask;
}

/* Async-signal-safe 4-slot path ring for /data/vendor/dijun/camera_active.state */
pthread_mutex_t g_sig_cam_active_pub_mu = PTHREAD_MUTEX_INITIALIZER;
char            g_sig_cam_active_paths[4][256]{};
uint32_t        g_sig_cam_active_slot = 0u;
uint32_t        g_sig_cam_active_dirty = 0u;
uint32_t        g_sig_cam_active_clear_gen = 0u;

void publish_sig_cam_active_path(const char *path) noexcept
{
    if (!path || path[0] != '/') return;
    const size_t plen = strnlen(path, 256u);
    if (plen < 2u || plen >= 256u) return;
    pthread_mutex_lock(&g_sig_cam_active_pub_mu);
    const uint32_t cur = __atomic_load_n(&g_sig_cam_active_slot, __ATOMIC_RELAXED) & 3u;
    if (memcmp(g_sig_cam_active_paths[cur], path, plen + 1u) != 0) {
        const uint32_t nxt = (cur + 1u) & 3u;
        memcpy(g_sig_cam_active_paths[nxt], path, plen);
        g_sig_cam_active_paths[nxt][plen] = '\0';
        __atomic_store_n(&g_sig_cam_active_slot, nxt, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_sig_cam_active_pub_mu);
}

void dec_sig_cam_active_dirty_sat() noexcept
{
    uint32_t cur = __atomic_load_n(&g_sig_cam_active_dirty, __ATOMIC_ACQUIRE);
    while (cur > 0u) {
        if (__atomic_compare_exchange_n(
                &g_sig_cam_active_dirty, &cur, cur - 1u, true,
                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return;
        }
    }
}

pthread_mutex_t g_cam_sock_umask_mu = PTHREAD_MUTEX_INITIALIZER;
constexpr gid_t kCamSockGroupSystem = 1000u;

bool bind_and_harden_cam_socket(
    int fd,
    const char *sock_path,
    const struct sockaddr_un &addr,
    int backlog,
    mode_t target_mode = 0660)
{
    pthread_mutex_lock(&g_cam_sock_umask_mu);
    const mode_t old_um = umask(0077);
    const int brc = bind(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr));
    const int berr = errno;
    (void)umask(old_um);
    pthread_mutex_unlock(&g_cam_sock_umask_mu);
    if (brc != 0) {
        dijun_cam_write_host_event_line("socket_prepare: bind failed path=%s errno=%d", sock_path, berr);
        return false;
    }

    struct stat bst{};
    if (lstat(sock_path, &bst) != 0 || !S_ISSOCK(bst.st_mode)) {
        dijun_cam_write_host_event_line("socket_prepare: post_bind_lstat_fail path=%s errno=%d", sock_path, errno);
        (void)unlink(sock_path);
        return false;
    }
    const ino_t bound_ino = bst.st_ino;

    if (geteuid() == 0 && (bst.st_uid != 0 || bst.st_gid != kCamSockGroupSystem)) {
        if (lchown(sock_path, 0, kCamSockGroupSystem) != 0) {
            dijun_cam_write_host_event_line(
                "socket_prepare: lchown_fail path=%s target_gid=%u errno=%d",
                sock_path, static_cast<unsigned>(kCamSockGroupSystem), errno);
        }
    }

    errno = 0;
    if (((bst.st_mode & 07777) != target_mode && chmod(sock_path, target_mode) != 0) ||
        lstat(sock_path, &bst) != 0 ||
        !S_ISSOCK(bst.st_mode) ||
        bst.st_ino != bound_ino ||
        (bst.st_mode & 07777) != target_mode) {
        dijun_cam_write_host_event_line(
            "socket_prepare: chmod_verify_fail path=%s want=0%o mode=0%o errno=%d",
            sock_path,
            static_cast<unsigned>(target_mode),
            static_cast<unsigned>(bst.st_mode & 07777),
            errno);
        (void)unlink(sock_path);
        return false;
    }

    if (listen(fd, backlog) != 0) {
        dijun_cam_write_host_event_line("socket_prepare: listen failed path=%s errno=%d", sock_path, errno);
        (void)unlink(sock_path);
        return false;
    }
    return true;
}

} // namespace

const char *DijunCamServerCore::ResolveCameraActiveStatePath() noexcept
{
    const char *env_p = getenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
    if (env_p && env_p[0] != '\0') return env_p;
#if defined(DIJUN_HOST_UNITTEST)
    return nullptr;
#else
    return kDefaultCameraActiveStatePath;
#endif
}

const char *DijunCamServerCore::ResolveHostSummaryPath() noexcept
{
    const char *env_p = getenv("DIJUN_CAM_HOST_SUMMARY_PATH");
    if (env_p && env_p[0] != '\0') {
        if (strcmp(env_p, "0") == 0 || strcmp(env_p, "off") == 0 || strcmp(env_p, "none") == 0) {
            return nullptr;
        }
        return env_p;
    }
#if defined(DIJUN_HOST_UNITTEST)
    return nullptr;
#else
    return kDefaultHostSummaryPath;
#endif
}

bool DijunCamServerCore::AtomicWriteReadOnlyFile0644(
    const char *path,
    const char *data,
    size_t len,
    int *out_errno) noexcept
{
    return dijun_cam_atomic_write_ro_0644(path, data, len, out_errno);
}

bool DijunCamServerCore::AtomicWriteCameraActiveState(
    const char *path,
    bool active,
    int *out_errno) noexcept
{
    const char payload[2] = {active ? '1' : '0', '\n'};
    return AtomicWriteReadOnlyFile0644(path, payload, sizeof(payload), out_errno);
}

void DijunCamServerCore::EmergencyClearCameraActiveStateAsyncSafe() noexcept
{
    const int saved_errno = errno;
    __atomic_fetch_add(&g_sig_cam_active_clear_gen, 1u, __ATOMIC_ACQ_REL);
    const uint32_t prev_dirty = __atomic_exchange_n(&g_sig_cam_active_dirty, 0u, __ATOMIC_ACQ_REL);
    if (prev_dirty != 0u) {
        const uint32_t slot = __atomic_load_n(&g_sig_cam_active_slot, __ATOMIC_ACQUIRE) & 3u;
        const char *p = g_sig_cam_active_paths[slot];
        if (p[0] == '/') {
            if (!AtomicWriteCameraActiveState(p, false, nullptr)) {
                __atomic_fetch_add(&g_sig_cam_active_dirty, prev_dirty, __ATOMIC_RELEASE);
            }
        }
    }
    errno = saved_errno;
}

void DijunCamServerCore::LogCameraActiveWriteWarnLocked(const char *path, bool active, int err)
{
    const uint64_t now_ms = monotonic_ms();
    if (cam_active_last_warn_ms_ == 0ULL || now_ms < cam_active_last_warn_ms_ ||
        (now_ms - cam_active_last_warn_ms_) >= 5000ULL) {
        cam_active_last_warn_ms_ = now_ms;
        dijun_cam_write_diag_line(
            "camera_active_state_warn: path=%s active=%u errno=%d (non-fatal)",
            path ? path : "(null)", active ? 1u : 0u, err);
    }
}

uint32_t DijunCamServerCore::AcquireCameraActiveRef()
{
    pthread_mutex_lock(&cam_active_mu_);
    const uint32_t prev = cam_active_refcount_;
    if (prev == 0u) {
        dijun_aon_preempt_diag_t aon_diag{};
        int arc = dijun_aon_preempt_pause_inline(
            nullptr, 0xffffffffu, DIJUN_AON_PREEMPT_TIMEOUT_MS,
            DIJUN_AON_PREEMPT_FLAG_WATCH_PID, &aon_diag);
        const bool aon_ok =
            (arc == DIJUN_AON_PREEMPT_NO_DAEMON) ||
            (arc == DIJUN_AON_PREEMPT_OK && aon_diag.hw_released == 1u);
        if (!aon_ok) {
            dijun_cam_write_diag_line(
                "aon_preempt_pause_failed: rc=%d released=%u hw_state=%u elapsed_us=%u depth=%u -> fail_closed",
                arc, aon_diag.hw_released, aon_diag.hw_state,
                aon_diag.elapsed_us, aon_diag.preempt_depth);
            if (aon_diag.preempt_depth > 0u || arc == -ETIMEDOUT) {
                (void)dijun_aon_preempt_resume_inline(
                    nullptr, 0xffffffffu, 0u,
                    DIJUN_AON_PREEMPT_FLAG_IMMEDIATE_RESUME, nullptr);
            }
            pthread_mutex_unlock(&cam_active_mu_);
            return 0u;
        }
        if (arc != DIJUN_AON_PREEMPT_NO_DAEMON) {
            dijun_cam_write_diag_line(
                "aon_preempt_pause: rc=%d released=%u hw_state=%u elapsed_us=%u depth=%u",
                arc, aon_diag.hw_released, aon_diag.hw_state,
                aon_diag.elapsed_us, aon_diag.preempt_depth);
        }
    }
    if (cam_active_refcount_ < UINT32_MAX) {
        ++cam_active_refcount_;
    }
    const uint32_t cur = cam_active_refcount_;
    if ((prev == 0u && cur == 1u) || (!cam_active_written_active_ && cur >= 1u)) {
        const char *path = ResolveCameraActiveStatePath();
        if (path && path[0] != '\0') {
            publish_sig_cam_active_path(path);
            bool bumped_dirty = false;
            if (!cam_active_sig_registered_) {
                __atomic_fetch_add(&g_sig_cam_active_dirty, 1u, __ATOMIC_RELEASE);
                bumped_dirty = true;
            }
            const uint32_t gen_before =
                __atomic_load_n(&g_sig_cam_active_clear_gen, __ATOMIC_ACQUIRE);
            int werr = 0;
            if (AtomicWriteCameraActiveState(path, true, &werr)) {
                copy_cstr(cam_active_last_path_, sizeof(cam_active_last_path_), path);
                const uint32_t gen_after =
                    __atomic_load_n(&g_sig_cam_active_clear_gen, __ATOMIC_ACQUIRE);
                if (gen_after != gen_before) {
                    int cerr = 0;
                    if (AtomicWriteCameraActiveState(path, false, &cerr)) {
                        cam_active_written_active_ = false;
                        cam_active_needs_clear_ = false;
                        if (bumped_dirty || cam_active_sig_registered_) {
                            dec_sig_cam_active_dirty_sat();
                        }
                        cam_active_sig_registered_ = false;
                        cam_active_last_path_[0] = '\0';
                    } else {
                        cam_active_written_active_ = true;
                        cam_active_needs_clear_ = true;
                        __atomic_fetch_add(&g_sig_cam_active_dirty, 1u, __ATOMIC_RELEASE);
                        cam_active_sig_registered_ = true;
                        LogCameraActiveWriteWarnLocked(path, false, cerr);
                    }
                } else {
                    cam_active_written_active_ = true;
                    cam_active_needs_clear_ = false;
                    if (bumped_dirty) cam_active_sig_registered_ = true;
                }
            } else {
                if (bumped_dirty) dec_sig_cam_active_dirty_sat();
                LogCameraActiveWriteWarnLocked(path, true, werr);
            }
        }
    }
    pthread_mutex_unlock(&cam_active_mu_);
    return cur;
}

uint32_t DijunCamServerCore::ReleaseCameraActiveRef()
{
    pthread_mutex_lock(&cam_active_mu_);
    if (cam_active_refcount_ == 0u) {
        if (cam_active_needs_clear_ || cam_active_written_active_ || cam_active_sig_registered_) {
            const char *path = ResolveCameraActiveStatePath();
            if ((!path || path[0] == '\0') && cam_active_last_path_[0] == '/') {
                path = cam_active_last_path_;
            }
            if (path && path[0] != '\0') {
                int werr = 0;
                if (AtomicWriteCameraActiveState(path, false, &werr)) {
                    cam_active_written_active_ = false;
                    cam_active_needs_clear_ = false;
                    if (cam_active_sig_registered_) {
                        dec_sig_cam_active_dirty_sat();
                        cam_active_sig_registered_ = false;
                    }
                    cam_active_last_path_[0] = '\0';
                } else {
                    LogCameraActiveWriteWarnLocked(path, false, werr);
                }
            }
        }
        pthread_mutex_unlock(&cam_active_mu_);
        return 0u;
    }
    const uint32_t prev = cam_active_refcount_;
    --cam_active_refcount_;
    const uint32_t cur = cam_active_refcount_;
    if (cur == 0u) {
        const char *path = ResolveCameraActiveStatePath();
        if ((!path || path[0] == '\0') && cam_active_last_path_[0] == '/') {
            path = cam_active_last_path_;
        }
        const bool was_live_on_disk =
            cam_active_written_active_ || cam_active_needs_clear_ || cam_active_sig_registered_;
        bool cleared = true;
        if (path && path[0] != '\0') {
            int werr = 0;
            if (!AtomicWriteCameraActiveState(path, false, &werr)) {
                cleared = false;
                LogCameraActiveWriteWarnLocked(path, false, werr);
            }
        } else if (was_live_on_disk) {
            cleared = false;
        }
        if (cleared) {
            cam_active_written_active_ = false;
            cam_active_needs_clear_ = false;
            if (cam_active_sig_registered_) {
                dec_sig_cam_active_dirty_sat();
                cam_active_sig_registered_ = false;
            }
            cam_active_last_path_[0] = '\0';
        } else if (was_live_on_disk) {
            cam_active_needs_clear_ = true;
            if (path && path[0] == '/') {
                copy_cstr(cam_active_last_path_, sizeof(cam_active_last_path_), path);
                publish_sig_cam_active_path(path);
            }
            if (!cam_active_sig_registered_) {
                __atomic_fetch_add(&g_sig_cam_active_dirty, 1u, __ATOMIC_RELEASE);
                cam_active_sig_registered_ = true;
            }
        } else {
            cam_active_last_path_[0] = '\0';
        }
        dijun_aon_preempt_diag_t aon_diag{};
        int arc = dijun_aon_preempt_resume_inline(
            nullptr, 0xffffffffu, DIJUN_AON_RESUME_DELAY_DEFAULT_MS,
            0u, &aon_diag);
        if (arc != DIJUN_AON_PREEMPT_NO_DAEMON) {
            dijun_cam_write_diag_line(
                "aon_preempt_resume: rc=%d hw_state=%u elapsed_us=%u depth=%u",
                arc, aon_diag.hw_state, aon_diag.elapsed_us, aon_diag.preempt_depth);
        }
    }
    pthread_mutex_unlock(&cam_active_mu_);
    if (prev > 0u && cur == 0u) {
        MaybeCleanupTofWhenAllSessionsIdle("camera_active_zero");
    }
    return cur;
}

void DijunCamServerCore::ResetCameraActiveRefs(bool force_write_zero)
{
    pthread_mutex_lock(&cam_active_mu_);
    const bool was_live_on_disk =
        cam_active_written_active_ || cam_active_needs_clear_ || cam_active_sig_registered_;
    const bool had_active_ref = (cam_active_refcount_ > 0u);
    const bool had_active = had_active_ref || was_live_on_disk;
    cam_active_refcount_ = 0u;
    bool cleared = true;
    const char *path = nullptr;
    if (had_active || force_write_zero) {
        path = ResolveCameraActiveStatePath();
        if ((!path || path[0] == '\0') && cam_active_last_path_[0] == '/') {
            path = cam_active_last_path_;
        }
        if (path && path[0] != '\0') {
            int werr = 0;
            if (!AtomicWriteCameraActiveState(path, false, &werr)) {
                cleared = false;
                LogCameraActiveWriteWarnLocked(path, false, werr);
            }
        } else if (was_live_on_disk) {
            cleared = false;
        }
    }
    if (cleared) {
        cam_active_written_active_ = false;
        cam_active_needs_clear_ = false;
        if (cam_active_sig_registered_) {
            dec_sig_cam_active_dirty_sat();
            cam_active_sig_registered_ = false;
        }
        cam_active_last_path_[0] = '\0';
    } else if (was_live_on_disk) {
        cam_active_needs_clear_ = true;
        if (path && path[0] == '/') {
            copy_cstr(cam_active_last_path_, sizeof(cam_active_last_path_), path);
            publish_sig_cam_active_path(path);
        }
        if (!cam_active_sig_registered_) {
            __atomic_fetch_add(&g_sig_cam_active_dirty, 1u, __ATOMIC_RELEASE);
            cam_active_sig_registered_ = true;
        }
    }
    if (had_active_ref) {
        dijun_aon_preempt_diag_t aon_diag{};
        int arc = dijun_aon_preempt_resume_inline(
            nullptr, 0xffffffffu, DIJUN_AON_RESUME_DELAY_DEFAULT_MS,
            0u, &aon_diag);
        if (arc != DIJUN_AON_PREEMPT_NO_DAEMON) {
            dijun_cam_write_diag_line(
                "aon_preempt_resume_reset: rc=%d hw_state=%u elapsed_us=%u depth=%u",
                arc, aon_diag.hw_state, aon_diag.elapsed_us, aon_diag.preempt_depth);
        }
    }
    pthread_mutex_unlock(&cam_active_mu_);
    if (had_active) {
        MaybeCleanupTofWhenAllSessionsIdle("reset_camera_active_refs");
    }
}

uint32_t DijunCamServerCore::tof_idle_cleanup_count()
{
    pthread_mutex_lock(&state_mu_);
    const uint32_t c = tof_idle_cleanup_count_;
    pthread_mutex_unlock(&state_mu_);
    return c;
}

void DijunCamServerCore::MaybeCleanupTofWhenAllSessionsIdle(const char *reason)
{
    pthread_mutex_lock(&cam_active_mu_);
    const uint32_t refcnt = cam_active_refcount_;
    pthread_mutex_unlock(&cam_active_mu_);
    if (refcnt != 0u) return;

    pthread_mutex_lock(&state_mu_);
    const uint64_t cur_sid = active_sid_;
    const uint32_t cur_route = active_route_;
    const bool cur_preempt = preempt_pending_;
    pthread_mutex_unlock(&state_mu_);
    if (cur_sid != 0ULL || cur_route != DIJUN_CAM_ROUTE_NONE || cur_preempt) {
        return;
    }

    (void)dijun_cam_ensure_vi530x_tof_powered_off_idle(reason);
    pthread_mutex_lock(&state_mu_);
    ++tof_idle_cleanup_count_;
    pthread_mutex_unlock(&state_mu_);
}

bool DijunCamServerCore::HasPendingCameraActiveCleanup()
{
    pthread_mutex_lock(&cam_active_mu_);
    const bool pending =
        (cam_active_refcount_ > 0u) || cam_active_sig_registered_ ||
        cam_active_written_active_ || cam_active_needs_clear_;
    pthread_mutex_unlock(&cam_active_mu_);
    return pending;
}

uint32_t DijunCamServerCore::camera_active_refcount()
{
    pthread_mutex_lock(&cam_active_mu_);
    const uint32_t v = cam_active_refcount_;
    pthread_mutex_unlock(&cam_active_mu_);
    return v;
}

bool DijunCamServerCore::HasShareClientLocked(int cfd) const
{
    if (cfd < 0) return false;
    for (size_t i = 0; i < kMaxClients; ++i) {
        if (share_client_fds_[i] == cfd) return true;
    }
    return false;
}

bool DijunCamServerCore::AddShareClientLocked(int cfd)
{
    if (cfd < 0 || HasShareClientLocked(cfd)) return false;
    for (size_t i = 0; i < kMaxClients; ++i) {
        if (share_client_fds_[i] < 0) {
            share_client_fds_[i] = cfd;
            return true;
        }
    }
    return false;
}

bool DijunCamServerCore::RemoveShareClientLocked(int cfd)
{
    if (cfd < 0) return false;
    for (size_t i = 0; i < kMaxClients; ++i) {
        if (share_client_fds_[i] == cfd) {
            share_client_fds_[i] = -1;
            return true;
        }
    }
    return false;
}

bool DijunCamServerCore::ClearAllShareClientsLocked()
{
    bool any = false;
    for (size_t i = 0; i < kMaxClients; ++i) {
        if (share_client_fds_[i] >= 0) {
            share_client_fds_[i] = -1;
            any = true;
        }
    }
    return any;
}

bool DijunCamServerCore::HasAnyShareClientLocked() const
{
    for (size_t i = 0u; i < kMaxClients; ++i) {
        if (share_client_fds_[i] >= 0) return true;
    }
    return false;
}

DijunCamServerCore::DijunCamServerCore()
    : sensors_{},
      jpeg_dump_dir_{},
      next_sid_(0x43414D0000000001ULL),
      next_dps_seq_(1u),
      active_sid_(0ULL),
      active_route_(DIJUN_CAM_ROUTE_NONE),
      active_priority_(0u),
      base_sensor_id_(0u),
      active_sensor_id_(0u),
      logical_zoom_x100_(100u),
      active_zoom_x100_(100u),
      tof_t2w_fallback_active_(0u),
      lens_switch_count_(0u),
      handoff_smooth_frames_(0u),
      last_lens_switch_ms_(0ULL),
      last_zoom_update_ms_(0ULL),
      last_zoom_update_z100_(100u),
      rapid_zoom_streak_(0u),
      deferred_lens_switch_pending_(false),
      deferred_target_sid_(0u),
      deferred_target_z100_(100u),
      deferred_switch_due_ms_(0ULL),
      drag_relay_events_(0u),
      owner_fd_(-1),
      preempt_pending_(false),
      pending_cfd_(-1),
      pending_hdr_{},
      pending_req_{},
      preempt_deadline_ms_(0ULL),
      preview_w_(1920u),
      preview_h_(1080u),
      preview_fmt_(DIJUN_CAM_WIRE_FMT_NV12),
      capture_w_(4096u),
      capture_h_(3072u),
      dps_enabled_(true),
      settings_{},
      exit_on_route_b_(false),
      dps_jobs_{},
      route_b_handover_count_(0u),
      route_a_reclaim_count_(0u),
      borrow_frame_count_(0u),
      dps_completed_count_(0u),
      last_handover_us_(0ULL),
      max_handover_us_(0ULL),
      closed_xrisp_fds_last_(0u),
      zoom_routing_cache_{0u, 100u, 100u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u},
      tof_idle_cleanup_count_(0u),
      active_client_count_(0u),
      idle_lease_reclaim_count_(0u),
      deferred_idle_reclaim_pending_(0),
      active_dps_jobs_cached_(0u),
      dps_timeout_reaps_(0u),
      aidl_lease_acquired_(false),
      aidl_lease_touched_(false),
      lens_generation_(1u),
      stale_frame_drops_(0u),
      night_switch_cancels_(0u),
      still_exif_sof_mismatches_(0u),
      last_emitted_ts_ns_(0ULL),
      last_raw_hw_ts_ns_(0ULL),
      last_wall_ts_ns_(0ULL),
      cam_active_refcount_(0u),
      cam_active_sig_registered_(false),
      cam_active_written_active_(false),
      cam_active_needs_clear_(false),
      owner_state_active_(false),
      share_client_fds_{},
      cam_active_last_path_{},
      cam_active_last_warn_ms_(0ULL),
      aidl_backend_mode_(false),
      aidl_yielded_route_b_(false),
      aidl_ops_(nullptr),
      aidl_ctx_(nullptr),
      warmup_thread_valid_(false),
      warmup_running_(false),
      warmup_is_reacquire_(false),
      warmup_rc_(0),
      prelaunch_warmup_deadline_ms_(0ULL),
      eager_init_hold_until_first_client_(false)
{
    pthread_mutex_init(&state_mu_, nullptr);
    pthread_mutex_init(&cam_active_mu_, nullptr);
    pthread_mutex_init(&warmup_mu_, nullptr);
    memset(&warmup_thread_, 0, sizeof(warmup_thread_));
    for (size_t i = 0; i < kMaxClients; ++i) {
        share_client_fds_[i] = -1;
    }
    copy_cstr(jpeg_dump_dir_, sizeof(jpeg_dump_dir_), "/data/local/tmp");
    settings_.ae_mode = 1u;
    settings_.af_mode = 3u;
    settings_.awb_mode = 1u;
    settings_.fps_min = 15;
    settings_.fps_max = 60;
    settings_.jpeg_quality = 90u;
    settings_.capture_intent = 1u;
    settings_.zoom_ratio_x100 = 100u;
}

DijunCamServerCore::~DijunCamServerCore()
{
    prelaunch_warmup_deadline_ms_ = 0ULL;
    CancelAndJoinAsyncAidlWarmupLocked();
    ashare_lease_erase(this);
    const bool had_share = ClearAllShareClientsLocked();
    if (owner_state_active_ || had_share || HasPendingCameraActiveCleanup()) {
        owner_state_active_ = false;
        ResetCameraActiveRefs(true);
    }
    if (aidl_backend_mode_ && aidl_ops_ && aidl_ops_->shutdown) {
        aidl_ops_->shutdown(aidl_ctx_);
    }
    pthread_mutex_destroy(&warmup_mu_);
    pthread_mutex_destroy(&cam_active_mu_);
    pthread_mutex_destroy(&state_mu_);
}

uint64_t DijunCamServerCore::SanitizeSensorTimestampNs(
    uint64_t raw_hw_ts_ns,
    uint64_t wall_now_ns,
    int32_t target_fps_max,
    uint64_t *io_last_emitted_ts_ns,
    uint64_t *io_last_raw_hw_ts_ns,
    uint64_t *io_last_wall_ns) noexcept
{
    const uint64_t now_wall = (wall_now_ns > 0ULL) ? wall_now_ns : monotonic_ns();
    int32_t eff_fps = (target_fps_max >= 1 && target_fps_max <= 240) ? target_fps_max : 30;
    const uint64_t nom_dt_ns = 1000000000ULL / static_cast<uint64_t>(eff_fps);
    uint64_t min_step_ns = nom_dt_ns / 8ULL;
    if (min_step_ns < 500000ULL) min_step_ns = 500000ULL;
    uint64_t max_dt_ns = nom_dt_ns * 6ULL;
    if (max_dt_ns < 250000000ULL) max_dt_ns = 250000000ULL;

    const uint64_t last_emitted = io_last_emitted_ts_ns ? *io_last_emitted_ts_ns : 0ULL;
    const uint64_t last_raw_hw = io_last_raw_hw_ts_ns ? *io_last_raw_hw_ts_ns : 0ULL;
    const uint64_t last_wall = io_last_wall_ns ? *io_last_wall_ns : 0ULL;

    uint64_t out_ts = now_wall;
    if (last_emitted == 0ULL) {
        if (raw_hw_ts_ns > 0ULL) {
            const uint64_t diff = (raw_hw_ts_ns >= now_wall) ? (raw_hw_ts_ns - now_wall) : (now_wall - raw_hw_ts_ns);
            out_ts = (diff <= 500000000ULL) ? raw_hw_ts_ns : now_wall;
            if (io_last_raw_hw_ts_ns) *io_last_raw_hw_ts_ns = raw_hw_ts_ns;
        }
    } else {
        uint64_t safe_wall_dt = nom_dt_ns;
        if (last_wall > 0ULL && now_wall > last_wall) safe_wall_dt = now_wall - last_wall;
        if (safe_wall_dt < min_step_ns) safe_wall_dt = min_step_ns;
        if (safe_wall_dt > max_dt_ns) safe_wall_dt = max_dt_ns;

        if (raw_hw_ts_ns > 0ULL && last_raw_hw > 0ULL && raw_hw_ts_ns > last_raw_hw) {
            const uint64_t hw_dt = raw_hw_ts_ns - last_raw_hw;
            const uint64_t raw_wall_dt = (last_wall > 0ULL && now_wall > last_wall) ? (now_wall - last_wall) : nom_dt_ns;
            if (hw_dt >= min_step_ns && hw_dt <= max_dt_ns) {
                const uint64_t stepped = last_emitted + hw_dt;
                const uint64_t raw_diff =
                    (raw_hw_ts_ns >= stepped) ? (raw_hw_ts_ns - stepped) : (stepped - raw_hw_ts_ns);
                out_ts = (raw_diff <= 100000000ULL && raw_hw_ts_ns >= last_emitted + min_step_ns)
                             ? raw_hw_ts_ns
                             : stepped;
                if (io_last_raw_hw_ts_ns) *io_last_raw_hw_ts_ns = raw_hw_ts_ns;
            } else if (hw_dt > max_dt_ns) {
                out_ts = last_emitted + safe_wall_dt;
                if (io_last_raw_hw_ts_ns && raw_wall_dt > max_dt_ns) {
                    *io_last_raw_hw_ts_ns = raw_hw_ts_ns;
                }
            } else {
                out_ts = last_emitted + min_step_ns;
                if (io_last_raw_hw_ts_ns) *io_last_raw_hw_ts_ns = raw_hw_ts_ns;
            }
        } else {
            out_ts = last_emitted + safe_wall_dt;
            if (io_last_raw_hw_ts_ns && raw_hw_ts_ns > 0ULL && last_raw_hw == 0ULL) {
                *io_last_raw_hw_ts_ns = raw_hw_ts_ns;
            }
        }
        if (out_ts <= last_emitted) out_ts = last_emitted + min_step_ns;
    }

    if (io_last_emitted_ts_ns) *io_last_emitted_ts_ns = out_ts;
    if (io_last_wall_ns) *io_last_wall_ns = now_wall;
    return out_ts;
}

void DijunCamServerCore::PopulateDefaultSensors(uint32_t backend)
{
    struct {
        uint32_t id;
        uint32_t facing;
        int32_t  orient;
        uint32_t aw;
        uint32_t ah;
        uint32_t pw;
        uint32_t ph;
        uint8_t  flash;
        const char *cam_id;
        const char *name;
    } static const kDefs[DIJUN_CAM_MAX_SENSORS] = {
        {0u, DIJUN_CAM_FACING_BACK,  90,  4096u, 3072u, 1920u, 1080u, 1u, "device/0", "ovx9100"},
        {1u, DIJUN_CAM_FACING_FRONT, 270, 3264u, 2448u, 1920u, 1080u, 0u, "device/1", "ov32b"},
        {2u, DIJUN_CAM_FACING_BACK,  90,  4080u, 3072u, 1920u, 1080u, 0u, "device/2", "s5kjn1"},
        {3u, DIJUN_CAM_FACING_BACK,  90,  4096u, 3072u, 1920u, 1080u, 0u, "device/3", "imx858"},
        {4u, DIJUN_CAM_FACING_BACK,  90,  4096u, 3072u, 1920u, 1080u, 1u, "device/4", "ovx9100_wide"},
    };

    for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
        sensors_[i].sensor_id = kDefs[i].id;
        sensors_[i].facing = kDefs[i].facing;
        sensors_[i].orientation = kDefs[i].orient;
        sensors_[i].active_width = kDefs[i].aw;
        sensors_[i].active_height = kDefs[i].ah;
        sensors_[i].preview_width = kDefs[i].pw;
        sensors_[i].preview_height = kDefs[i].ph;
        sensors_[i].hal_backend = backend;
        sensors_[i].flash_available = kDefs[i].flash;
        sensors_[i].online = 1u;
        copy_cstr(sensors_[i].camera_id, sizeof(sensors_[i].camera_id), kDefs[i].cam_id);
        copy_cstr(sensors_[i].sensor_name, sizeof(sensors_[i].sensor_name), kDefs[i].name);
    }
}

void DijunCamServerCore::InitStandbyNoHardware(const char *jpeg_dump_dir)
{
    if (jpeg_dump_dir && jpeg_dump_dir[0]) {
        copy_cstr(jpeg_dump_dir_, sizeof(jpeg_dump_dir_), jpeg_dump_dir);
    }
    aidl_backend_mode_ = false;
    aidl_yielded_route_b_ = false;
    aidl_lease_acquired_ = false;
    aidl_lease_touched_ = false;
    aidl_ops_ = nullptr;
    aidl_ctx_ = nullptr;
    PopulateDefaultSensors(DIJUN_CAM_BACKEND_DEGRADED_SW);
}

void DijunCamServerCore::RefreshAidlSensorsLocked()
{
    if (!aidl_backend_mode_ || !aidl_ops_ || !aidl_ops_->enum_sensors) return;
    struct dijun_cam_sensor_desc discovered[DIJUN_CAM_MAX_SENSORS];
    memset(discovered, 0, sizeof(discovered));
    uint32_t cnt = aidl_ops_->enum_sensors(aidl_ctx_, discovered, DIJUN_CAM_MAX_SENSORS);
    for (uint32_t i = 0u; i < cnt && i < DIJUN_CAM_MAX_SENSORS; ++i) {
        if (discovered[i].sensor_id < DIJUN_CAM_MAX_SENSORS) {
            sensors_[discovered[i].sensor_id] = discovered[i];
        }
    }
}

void *DijunCamServerCore::AsyncWarmupThreadEntry(void *arg)
{
    auto *self = static_cast<DijunCamServerCore *>(arg);
    if (!self) return nullptr;
    pthread_mutex_lock(&self->warmup_mu_);
    const bool is_reacq = self->warmup_is_reacquire_;
    pthread_mutex_unlock(&self->warmup_mu_);

    int rc = -EINVAL;
    if (self->aidl_backend_mode_ && self->aidl_ops_) {
        if (is_reacq && self->aidl_ops_->reacquire_after_route_b) {
            rc = self->aidl_ops_->reacquire_after_route_b(self->aidl_ctx_);
        } else if (self->aidl_ops_->ensure_ready) {
            rc = self->aidl_ops_->ensure_ready(self->aidl_ctx_);
        } else if (self->aidl_ops_->init) {
            rc = self->aidl_ops_->init(self->aidl_ctx_);
        }
    }

    pthread_mutex_lock(&self->warmup_mu_);
    self->warmup_rc_ = rc;
    self->warmup_running_ = false;
    pthread_mutex_unlock(&self->warmup_mu_);
    return nullptr;
}

bool DijunCamServerCore::IsWarmupRunningLocked() const
{
    pthread_mutex_lock(&warmup_mu_);
    const bool running = warmup_running_;
    pthread_mutex_unlock(&warmup_mu_);
    return running;
}

void DijunCamServerCore::ApplyWarmupResultLocked(int rc, bool was_reacq)
{
    if (rc == 0) {
        aidl_lease_acquired_ = true;
        if (was_reacq) {
            aidl_yielded_route_b_ = false;
            ++route_a_reclaim_count_;
        }
        RefreshAidlSensorsLocked();
    }
    (void)PublishHostSummary(nullptr);
}

void DijunCamServerCore::ReapCompletedWarmupLocked()
{
    pthread_mutex_lock(&warmup_mu_);
    if (!warmup_thread_valid_ || warmup_running_) {
        pthread_mutex_unlock(&warmup_mu_);
        return;
    }
    pthread_t th = warmup_thread_;
    const int rc = warmup_rc_;
    const bool was_reacq = warmup_is_reacquire_;
    warmup_thread_valid_ = false;
    pthread_mutex_unlock(&warmup_mu_);

    (void)pthread_join(th, nullptr);
    ApplyWarmupResultLocked(rc, was_reacq);
}

void DijunCamServerCore::StartAsyncAidlWarmupLocked(bool is_reacquire)
{
    ReapCompletedWarmupLocked();
    if (!aidl_backend_mode_ || !aidl_ops_) return;
    const bool transport_dead =
        (aidl_ops_->is_transport_dead && aidl_ops_->is_transport_dead(aidl_ctx_));
    if (!is_reacquire && aidl_lease_acquired_ && !transport_dead) {
        return;
    }
    if (is_reacquire && !aidl_ops_->reacquire_after_route_b && !aidl_ops_->ensure_ready) {
        return;
    }
    if (!is_reacquire && !aidl_ops_->ensure_ready && !aidl_ops_->init) {
        return;
    }

    pthread_mutex_lock(&warmup_mu_);
    if (warmup_thread_valid_) {
        pthread_mutex_unlock(&warmup_mu_);
        return;
    }
    if (aidl_ops_->clear_cancel_warmup) {
        aidl_ops_->clear_cancel_warmup(aidl_ctx_);
    }
    aidl_lease_touched_ = true;
    warmup_running_ = true;
    warmup_is_reacquire_ = is_reacquire;
    warmup_rc_ = -EINPROGRESS;
    pthread_t th{};
    const int crc = pthread_create(&th, nullptr, &DijunCamServerCore::AsyncWarmupThreadEntry, this);
    if (crc == 0) {
        warmup_thread_ = th;
        warmup_thread_valid_ = true;
    } else {
        warmup_running_ = false;
        warmup_rc_ = -crc;
    }
    pthread_mutex_unlock(&warmup_mu_);
}

int DijunCamServerCore::WaitAsyncAidlWarmupLocked()
{
    pthread_mutex_lock(&warmup_mu_);
    if (!warmup_thread_valid_) {
        pthread_mutex_unlock(&warmup_mu_);
        return 0;
    }
    pthread_t th = warmup_thread_;
    warmup_thread_valid_ = false;
    pthread_mutex_unlock(&warmup_mu_);

    (void)pthread_join(th, nullptr);

    pthread_mutex_lock(&warmup_mu_);
    const int rc = warmup_rc_;
    const bool was_reacq = warmup_is_reacquire_;
    warmup_running_ = false;
    pthread_mutex_unlock(&warmup_mu_);

    ApplyWarmupResultLocked(rc, was_reacq);
    return rc;
}

void DijunCamServerCore::CancelAndJoinAsyncAidlWarmupLocked()
{
    pthread_mutex_lock(&warmup_mu_);
    if (!warmup_thread_valid_) {
        pthread_mutex_unlock(&warmup_mu_);
        return;
    }
    pthread_t th = warmup_thread_;
    warmup_thread_valid_ = false;
    pthread_mutex_unlock(&warmup_mu_);

    if (aidl_backend_mode_ && aidl_ops_ && aidl_ops_->cancel_warmup) {
        aidl_ops_->cancel_warmup(aidl_ctx_);
    }
    (void)pthread_join(th, nullptr);

    pthread_mutex_lock(&warmup_mu_);
    const int rc = warmup_rc_;
    const bool was_reacq = warmup_is_reacquire_;
    warmup_running_ = false;
    pthread_mutex_unlock(&warmup_mu_);

    if (aidl_backend_mode_ && aidl_ops_ && aidl_ops_->clear_cancel_warmup) {
        aidl_ops_->clear_cancel_warmup(aidl_ctx_);
    }
    ApplyWarmupResultLocked(rc, was_reacq);
}

int DijunCamServerCore::EnsureAidlReadyLocked()
{
    if (!aidl_backend_mode_ || !aidl_ops_) return -EINVAL;
    __atomic_store_n(&deferred_idle_reclaim_pending_, 0, __ATOMIC_RELEASE);
    const int wrc = WaitAsyncAidlWarmupLocked();
    const bool transport_dead =
        (aidl_ops_->is_transport_dead && aidl_ops_->is_transport_dead(aidl_ctx_));
    if (wrc == 0 && aidl_lease_acquired_ && !aidl_yielded_route_b_ && !transport_dead) {
        return 0;
    }
    if (aidl_ops_->clear_cancel_warmup) {
        aidl_ops_->clear_cancel_warmup(aidl_ctx_);
    }
    aidl_lease_touched_ = true;
    int rc = 0;
    if (aidl_yielded_route_b_ && aidl_ops_->reacquire_after_route_b) {
        rc = aidl_ops_->reacquire_after_route_b(aidl_ctx_);
        if (rc == 0) {
            aidl_yielded_route_b_ = false;
            ++route_a_reclaim_count_;
        }
    } else if (aidl_ops_->ensure_ready) {
        rc = aidl_ops_->ensure_ready(aidl_ctx_);
    } else if (aidl_ops_->init) {
        rc = aidl_ops_->init(aidl_ctx_);
    } else {
        return -EINVAL;
    }
    if (rc == 0) {
        aidl_lease_acquired_ = true;
        RefreshAidlSensorsLocked();
    }
    (void)PublishHostSummary(nullptr);
    return rc;
}

uint32_t DijunCamServerCore::ReapAndCountActiveDpsJobsLocked()
{
    const uint64_t now = monotonic_ms();
    uint32_t local_active = 0u;
    for (size_t i = 0; i < kMaxDpsJobs; ++i) {
        if (!dps_jobs_[i].active) continue;
        if (dps_jobs_[i].deadline_ms > 0ULL && now >= dps_jobs_[i].deadline_ms) {
            dps_jobs_[i].active = false;
            dps_jobs_[i].owner_fd = -1;
            (void)__atomic_add_fetch(&dps_timeout_reaps_, 1u, __ATOMIC_ACQ_REL);
            continue;
        }
        ++local_active;
    }
    uint32_t backend_active = 0u;
    if (aidl_backend_mode_ && aidl_ops_ && aidl_ops_->active_dps_jobs) {
        backend_active = aidl_ops_->active_dps_jobs(aidl_ctx_);
    }
    const uint32_t total = local_active + backend_active;
    __atomic_store_n(&active_dps_jobs_cached_, total, __ATOMIC_RELEASE);
    return total;
}

void DijunCamServerCore::ReleaseIdleLeaseIfUnusedLocked()
{
    if (!aidl_backend_mode_ || !aidl_ops_ || !aidl_ops_->release_idle_lease) return;
    ReapCompletedWarmupLocked();
    const uint32_t pending_dps = ReapAndCountActiveDpsJobsLocked();
    if (active_sid_ != 0ULL || HasAnyShareClientLocked() || preempt_pending_ || aidl_yielded_route_b_) {
        if (active_sid_ != 0ULL) {
            __atomic_store_n(&deferred_idle_reclaim_pending_, 0, __ATOMIC_RELEASE);
        }
        return;
    }
    if (prelaunch_warmup_deadline_ms_ > 0ULL) {
        if (monotonic_ms() < prelaunch_warmup_deadline_ms_) {
            return;
        }
        prelaunch_warmup_deadline_ms_ = 0ULL;
    }
    if (eager_init_hold_until_first_client_) {
        return;
    }
    CancelAndJoinAsyncAidlWarmupLocked();
    if (!aidl_lease_acquired_ && !aidl_lease_touched_) {
        __atomic_store_n(&deferred_idle_reclaim_pending_, 0, __ATOMIC_RELEASE);
        return;
    }
    /* Wave C4 R1 P0-1: Defer Layer-4 provider lease release while Stage-2 DPS jobs are active */
    if (pending_dps > 0u) {
        __atomic_store_n(&deferred_idle_reclaim_pending_, 1, __ATOMIC_RELEASE);
        return;
    }
    const int rrc = aidl_ops_->release_idle_lease(aidl_ctx_);
    if (rrc == 0) {
        aidl_lease_acquired_ = false;
        aidl_lease_touched_ = false;
        __atomic_store_n(&deferred_idle_reclaim_pending_, 0, __ATOMIC_RELEASE);
        (void)__atomic_add_fetch(&idle_lease_reclaim_count_, 1u, __ATOMIC_ACQ_REL);
    } else if (rrc == -EBUSY) {
        __atomic_store_n(&deferred_idle_reclaim_pending_, 1, __ATOMIC_RELEASE);
    }
    (void)PublishHostSummary(nullptr);
}

int DijunCamServerCore::InitAidlBackend(
    const struct DijunCamAidlOps *ops,
    void *ctx,
    const char *jpeg_dump_dir,
    bool eager_init)
{
    if (jpeg_dump_dir && jpeg_dump_dir[0]) {
        copy_cstr(jpeg_dump_dir_, sizeof(jpeg_dump_dir_), jpeg_dump_dir);
    }
    aidl_backend_mode_ = true;
    aidl_yielded_route_b_ = false;
    aidl_lease_acquired_ = false;
    aidl_lease_touched_ = false;
    eager_init_hold_until_first_client_ = false;
    aidl_ops_ = ops;
    aidl_ctx_ = ctx;

    PopulateDefaultSensors(DIJUN_CAM_BACKEND_DEGRADED_SW);
    if (!ops || (!ops->init && !ops->init_standby)) {
        return -EINVAL;
    }

    int rc = 0;
    if (eager_init) {
        rc = ops->init ? ops->init(ctx) : -EINVAL;
        if (rc == 0) {
            aidl_lease_acquired_ = true;
            aidl_lease_touched_ = true;
            eager_init_hold_until_first_client_ = true;
        }
    } else if (ops->init_standby) {
        rc = ops->init_standby(ctx);
    } else {
        rc = ops->init(ctx);
        if (rc == 0) {
            aidl_lease_acquired_ = true;
            aidl_lease_touched_ = true;
        }
    }
    if (rc == 0) {
        RefreshAidlSensorsLocked();
    }
    (void)PublishHostSummary(nullptr);
    return rc;
}

bool DijunCamServerCore::PublishHostSummary(int *out_errno)
{
    const char *path = ResolveHostSummaryPath();
    if (!path || !path[0]) {
        if (out_errno) *out_errno = 0;
        return false;
    }
    if (aidl_backend_mode_ && aidl_ops_ && aidl_ops_->format_summary) {
        char buf[2048];
        size_t len = aidl_ops_->format_summary(aidl_ctx_, buf, sizeof(buf));
        if (len > 0u) {
            return AtomicWriteReadOnlyFile0644(path, buf, len, out_errno);
        }
    }
    char buf[256];
    int n = snprintf(
        buf, sizeof(buf),
        "mode=standby_no_hw\nactive_clients=%u\nactive_sid=0x%llx\n",
        active_client_count(),
        static_cast<unsigned long long>(active_session_id()));
    if (n <= 0) return false;
    const size_t wlen = (static_cast<size_t>(n) < sizeof(buf)) ? static_cast<size_t>(n) : (sizeof(buf) - 1u);
    return AtomicWriteReadOnlyFile0644(path, buf, wlen, out_errno);
}

struct dijun_os4_hal_status DijunCamServerCore::hal_status()
{
    struct dijun_os4_hal_status st{};
    if (aidl_backend_mode_) {
        if (aidl_ops_ && aidl_ops_->fill_hal_status) {
            aidl_ops_->fill_hal_status(aidl_ctx_, &st);
        } else {
            st.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
            copy_cstr(st.reason, sizeof(st.reason), "aidl_ops_missing");
        }
        return st;
    }
    st.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    copy_cstr(st.reason, sizeof(st.reason), "standby_arbiter_no_hw");
    return st;
}

int DijunCamServerCore::RenderFrameSafe(
    const struct dijun_isp_render_params *params,
    uint8_t *nv12_buf,
    size_t buf_bytes,
    int dmabuf_fd)
{
    if (!aidl_backend_mode_ || !aidl_ops_ || !aidl_ops_->submit_frame || aidl_yielded_route_b_) {
        return -EAGAIN;
    }
    const int32_t aidl_sid =
        (settings_.capture_intent == 3u &&
         (settings_.operation_mode == 2u || settings_.operation_mode == 6u ||
          settings_.operation_mode == 9u || settings_.operation_mode == 12u ||
          settings_.operation_mode == 13u || settings_.operation_mode == 20u ||
          settings_.operation_mode == 24u))
            ? 2
            : 1;
    int send_fd = dmabuf_fd;
    ScopedFd temp_mfd;
    if (send_fd < 0 && nv12_buf && buf_bytes > 0u) {
        temp_mfd.Reset(create_memfd_sized("dijun_aidl_aux", buf_bytes));
        if (!temp_mfd.Valid()) return temp_mfd.Get();
        send_fd = temp_mfd.Get();
    }
    int arc = aidl_ops_->submit_frame(aidl_ctx_, aidl_sid, params, send_fd, &settings_);
    if (arc == -ETIMEDOUT || arc == -EPIPE || arc == -ECONNRESET) {
        (void)PublishHostSummary(nullptr);
    }
    if (arc == 0 && temp_mfd.Valid() && nv12_buf) {
        MmapGuard tmap;
        uint8_t *tp = tmap.MapFd(temp_mfd.Get(), buf_bytes);
        if (tp) memcpy(nv12_buf, tp, buf_bytes);
        tmap.Reset();
    }
    return arc;
}

void DijunCamServerCore::PublishZoomRoutingDiagLocked()
{
    pthread_mutex_lock(&state_mu_);
    zoom_routing_cache_.active_sensor_id = active_sensor_id_;
    zoom_routing_cache_.logical_zoom_x100 = logical_zoom_x100_;
    zoom_routing_cache_.active_zoom_x100 = active_zoom_x100_;
    zoom_routing_cache_.lens_switch_count = lens_switch_count_;
    zoom_routing_cache_.tof_t2w_fallback_active = tof_t2w_fallback_active_;
    zoom_routing_cache_.deferred_lens_switch_pending = deferred_lens_switch_pending_ ? 1u : 0u;
    zoom_routing_cache_.async_lens_switch_inflight = 0u;
    zoom_routing_cache_.reserved_r4p8 = 0u;
    zoom_routing_cache_.drag_relay_events = drag_relay_events_;
    zoom_routing_cache_.async_cfg_completed_count = 0u;
    zoom_routing_cache_.relay_frames_served = 0u;
    pthread_mutex_unlock(&state_mu_);
}

void DijunCamServerCore::GetZoomRoutingDiag(ZoomRoutingDiag *out)
{
    if (!out) return;
    pthread_mutex_lock(&state_mu_);
    *out = zoom_routing_cache_;
    pthread_mutex_unlock(&state_mu_);
}

void DijunCamServerCore::CancelDeferredLensSwitchLocked()
{
    deferred_lens_switch_pending_ = false;
    deferred_target_sid_ = active_sensor_id_;
    deferred_target_z100_ = logical_zoom_x100_;
    deferred_switch_due_ms_ = 0ULL;
    rapid_zoom_streak_ = 0u;
    PublishZoomRoutingDiagLocked();
}

void DijunCamServerCore::MaybeFireDeferredLensSwitchLocked()
{
    if (!deferred_lens_switch_pending_ || active_sid_ == 0ULL || owner_fd_ < 0 ||
        preview_w_ == 0u || preview_h_ == 0u) {
        return;
    }
    if (monotonic_ms() < deferred_switch_due_ms_) return;
    const uint32_t target_z100 = deferred_target_z100_;
    deferred_lens_switch_pending_ = false;
    rapid_zoom_streak_ = 0u;
    (void)RouteZoomAndConfigureLocked(target_z100, true, false);
}

void DijunCamServerCore::ConvergePendingLensSwitchForStillLocked()
{
    if (deferred_lens_switch_pending_) {
        const uint32_t target_z100 = deferred_target_z100_;
        deferred_lens_switch_pending_ = false;
        rapid_zoom_streak_ = 0u;
        (void)RouteZoomAndConfigureLocked(target_z100, true, false);
    }
}

int DijunCamServerCore::RouteZoomAndConfigureLocked(
    uint32_t requested_z100,
    bool allow_configure,
    bool allow_drag_defer)
{
    struct ZoomDiagPublishGuard {
        DijunCamServerCore *self;
        ~ZoomDiagPublishGuard() { self->PublishZoomRoutingDiagLocked(); }
    } zoom_diag_guard{this};

    uint32_t z100 = requested_z100;
    if (z100 == 0u) z100 = 100u;
    else if (z100 < 50u) z100 = 50u;
    else if (z100 > 12000u) z100 = 12000u;
    logical_zoom_x100_ = z100;

    auto clamp_fallback_zoom = [](uint32_t sid, uint32_t raw_z100) -> uint32_t {
        uint32_t cap = (sid == 3u) ? 2400u : 12000u;
        if (raw_z100 < 100u) return 100u;
        return (raw_z100 > cap) ? cap : raw_z100;
    };

    uint32_t target_sid = base_sensor_id_;
    uint32_t rel_zoom = 100u;
    if (base_sensor_id_ == 0u) {
        const bool is_macro_mode = (settings_.operation_mode == 8u || settings_.operation_mode == 9u);
        const uint32_t uw_exit_thresh = (active_sensor_id_ == 2u) ? 98u : 95u;
        const uint32_t tele_enter_thresh = (active_sensor_id_ == 3u) ? 460u : 480u;
        tof_t2w_fallback_active_ = 0u;

        const uint32_t macro_uw_thresh = (active_sensor_id_ == 2u) ? 98u : 95u;
        if (is_macro_mode && z100 < macro_uw_thresh) {
            target_sid = 2u;
            rel_zoom = (z100 >= 60u) ? ((z100 * 100u + 30u) / 60u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
        } else if (is_macro_mode) {
            target_sid = 3u;
            rel_zoom = (z100 >= 500u) ? ((z100 * 100u + 250u) / 500u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
            if (rel_zoom > 2400u) rel_zoom = 2400u;
        } else if (z100 < uw_exit_thresh) {
            target_sid = 2u;
            rel_zoom = (z100 >= 60u) ? ((z100 * 100u + 30u) / 60u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
        } else if (z100 >= tele_enter_thresh) {
            target_sid = 3u;
            rel_zoom = (z100 >= 500u) ? ((z100 * 100u + 250u) / 500u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
            if (rel_zoom > 2400u) rel_zoom = 2400u;
        } else {
            target_sid = 0u;
            rel_zoom = clamp_fallback_zoom(0u, z100);
        }
    } else {
        target_sid = base_sensor_id_;
        rel_zoom = clamp_fallback_zoom(base_sensor_id_, z100);
    }

    const uint32_t prev_sid = active_sensor_id_;
    if (allow_configure && allow_drag_defer &&
        target_sid != prev_sid && preview_w_ > 0u && preview_h_ > 0u) {
        const uint64_t now_sw = monotonic_ms();
        const uint64_t debounce_ms = resolve_zoom_debounce_ms();
        const bool z_moved = (!deferred_lens_switch_pending_ || deferred_target_z100_ != z100);
        deferred_lens_switch_pending_ = true;
        deferred_target_sid_ = target_sid;
        deferred_target_z100_ = z100;
        if (z_moved) deferred_switch_due_ms_ = now_sw + debounce_ms;
        ++drag_relay_events_;
        target_sid = prev_sid;
        rel_zoom = compute_relay_rel_zoom_for_sensor(prev_sid, z100);
    } else if (deferred_lens_switch_pending_ && target_sid == prev_sid) {
        deferred_lens_switch_pending_ = false;
    } else if (target_sid != prev_sid) {
        deferred_lens_switch_pending_ = false;
    }

    if (target_sid != prev_sid) {
        (void)__atomic_add_fetch(&lens_generation_, 1u, __ATOMIC_ACQ_REL);
        last_raw_hw_ts_ns_ = 0ULL;
        for (size_t di = 0u; di < kMaxDpsJobs; ++di) {
            if (dps_jobs_[di].active && dps_jobs_[di].sensor_id == prev_sid) {
                dps_jobs_[di].active = false;
            }
        }
    }

    uint32_t aidl_phys_sid = target_sid;
    uint32_t aidl_rel_z = rel_zoom;
    if (aidl_backend_mode_ && aidl_ops_) {
        if (aidl_ops_->route_zoom_for_sensor) {
            int zrc = aidl_ops_->route_zoom_for_sensor(
                aidl_ctx_, base_sensor_id_, z100, settings_.operation_mode, &aidl_phys_sid, &aidl_rel_z);
            if (zrc != 0) return zrc;
        } else if (aidl_ops_->route_zoom) {
            int zrc = aidl_ops_->route_zoom(
                aidl_ctx_, z100, settings_.operation_mode, &aidl_phys_sid, &aidl_rel_z);
            if (zrc != 0) return zrc;
        }
    }
    if (aidl_phys_sid != active_sensor_id_) {
        ++lens_switch_count_;
        handoff_smooth_frames_ = 8u;
        last_lens_switch_ms_ = monotonic_ms();
    }
    active_sensor_id_ = aidl_phys_sid;
    active_zoom_x100_ = aidl_rel_z;
    return 0;
}

void DijunCamServerCore::FillRenderParamsLocked(
    uint32_t frame_num,
    uint32_t w,
    uint32_t h,
    uint32_t stride,
    uint32_t exp_us,
    uint32_t iso,
    struct dijun_isp_render_params *out) const
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->sensor_id = active_sensor_id_;
    out->frame_number = frame_num;
    out->width = w;
    out->height = h;
    out->stride = stride ? stride : w;
    out->exposure_us = ((settings_.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_EXP) != 0u &&
                        settings_.manual_exposure_ns >= 1000ULL)
                           ? static_cast<uint32_t>(settings_.manual_exposure_ns / 1000ULL)
                           : exp_us;
    out->iso_gain = ((settings_.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_ISO) != 0u &&
                     settings_.manual_iso > 0u)
                        ? settings_.manual_iso
                        : iso;
    out->crop_x = settings_.crop_x;
    out->crop_y = settings_.crop_y;
    out->crop_w = settings_.crop_w;
    out->crop_h = settings_.crop_h;
    out->ae_mode = settings_.ae_mode;
    out->af_mode = settings_.af_mode;
    out->awb_mode = settings_.awb_mode;
    out->fps_min = settings_.fps_min;
    out->fps_max = settings_.fps_max;

    if (active_sensor_id_ == 1u || active_sensor_id_ == 5u) {
        const int32_t front_cap =
            (is_slowmo_or_hfr_mode(settings_.operation_mode) && w <= 1920u && h <= 1080u) ? 120 : 60;
        if (out->fps_max > front_cap) {
            out->fps_max = front_cap;
            if (out->fps_min > front_cap) {
                out->fps_min = (settings_.capture_intent == 3u) ? front_cap : 30;
            }
        }
    } else {
        int32_t rear_cap = 60;
        if (settings_.capture_intent != 3u) {
            if (settings_.operation_mode == 4u || settings_.operation_mode == 17u ||
                settings_.operation_mode == 16u || out->fps_max > 60) {
                rear_cap = 30;
            }
        } else if (w >= 7680u || h >= 4320u) {
            rear_cap = 30;
        } else if (is_slowmo_or_hfr_mode(settings_.operation_mode) && w <= 1920u && h <= 1080u) {
            rear_cap = 240;
        } else if (settings_.fps_max > 60 && settings_.fps_max <= 120 &&
                   (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u)) {
            rear_cap = 120;
        }
        if (out->fps_max > rear_cap) {
            out->fps_max = rear_cap;
            if (out->fps_min > rear_cap) {
                const int32_t floor_fps =
                    (settings_.operation_mode == 4u || settings_.operation_mode == 17u) ? 20 : 24;
                out->fps_min = (settings_.capture_intent == 3u) ? rear_cap : ((rear_cap >= floor_fps) ? floor_fps : rear_cap);
            }
        }
    }

    uint32_t eff_zoom = active_zoom_x100_;
    if (eff_zoom < 100u) eff_zoom = 100u;
    if (eff_zoom > 12000u) eff_zoom = 12000u;
    if (eff_zoom == 100u && logical_zoom_x100_ == 100u && settings_.crop_w > 0u) {
        const struct dijun_cam_sensor_desc *sdesc = FindSensor(active_sensor_id_);
        const uint32_t base_w = (sdesc && sdesc->active_width > 0u) ? sdesc->active_width : 4096u;
        if (base_w > settings_.crop_w) {
            const uint64_t cz = (static_cast<uint64_t>(base_w) * 100ULL) / static_cast<uint64_t>(settings_.crop_w);
            eff_zoom = (cz > 12000ULL) ? 12000u : static_cast<uint32_t>(cz);
        }
    }
    out->zoom_ratio_x100 = eff_zoom;
}

const struct dijun_cam_sensor_desc *DijunCamServerCore::FindSensor(uint32_t sensor_id) const
{
    if (sensor_id >= DIJUN_CAM_MAX_SENSORS) return nullptr;
    return &sensors_[sensor_id];
}

void DijunCamServerCore::BuildEnumResponse(struct dijun_cam_enum_resp *out)
{
    if (!out) return;
    struct dijun_os4_hal_status st = hal_status();
    memset(out, 0, sizeof(*out));
    out->count = DIJUN_CAM_MAX_SENSORS;
    out->hal_backend = st.backend;
    copy_cstr(out->probe_reason, sizeof(out->probe_reason), st.reason);
    memcpy(out->sensors, sensors_, sizeof(sensors_));
}

void DijunCamServerCore::ResetSettingsToDefaultsLocked()
{
    memset(&settings_, 0, sizeof(settings_));
    settings_.ae_mode = 1u;
    settings_.af_mode = 3u;
    settings_.awb_mode = 1u;
    settings_.flash_mode = 0u;
    settings_.fps_min = 24;
    settings_.fps_max = 30;
    settings_.jpeg_quality = 90u;
    settings_.capture_intent = 1u;
    settings_.operation_mode = 0u;
    tof_t2w_fallback_active_ = 0u;
    last_lens_switch_ms_ = 0ULL;
    last_zoom_update_ms_ = 0ULL;
    last_zoom_update_z100_ = 100u;
    rapid_zoom_streak_ = 0u;
    deferred_lens_switch_pending_ = false;
    deferred_target_sid_ = 0u;
    deferred_target_z100_ = 100u;
    deferred_switch_due_ms_ = 0ULL;
}

void DijunCamServerCore::ForceEmergencyFlashOff(const char *reason)
{
    const char *sdir = getenv("DIJUN_TORCH_SYSFS_DIR");
    if (!sdir || !sdir[0]) sdir = "/sys/kernel/xrisp/xrisp_flash";
    char p_en[256], p_leds[256], p_pow[256];
    int n1 = snprintf(p_en, sizeof(p_en), "%s/xrisp_flash_torch_en", sdir);
    int n2 = snprintf(p_leds, sizeof(p_leds), "%s/xrisp_flash_leds_en", sdir);
    int n3 = snprintf(p_pow, sizeof(p_pow), "%s/xrisp_flash_power", sdir);
    if (n1 <= 0 || static_cast<size_t>(n1) >= sizeof(p_en) ||
        n2 <= 0 || static_cast<size_t>(n2) >= sizeof(p_leds) ||
        n3 <= 0 || static_cast<size_t>(n3) >= sizeof(p_pow)) {
        return;
    }
    const bool has_torch = (access(p_en, W_OK) == 0);
    const bool has_leds  = (access(p_leds, W_OK) == 0);
    const bool has_pow   = (access(p_pow, W_OK) == 0);
    if (!has_torch && !has_leds && !has_pow) return;

    const char *lp = getenv("DIJUN_TORCH_LOCK_PATH");
    if (!lp || !lp[0]) lp = "/data/vendor/dijun_torch.lock";
    int lfd = open(lp, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0664);
    if (lfd < 0 && (errno == EACCES || errno == EROFS)) {
        lfd = open(lp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    }
    if (lfd >= 0) {
        struct stat st{};
        if (fstat(lfd, &st) != 0 || !S_ISREG(st.st_mode) || flock(lfd, LOCK_EX) != 0) {
            close(lfd);
            lfd = -1;
        }
    }

    auto write_node = [](const char *path, const char *val) -> int {
        int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
        if (fd < 0) fd = open(path, O_WRONLY | O_CLOEXEC);
        if (fd < 0) return -errno;
        const size_t len = strlen(val);
        ssize_t wr = write(fd, val, len);
        int err = (wr < 0) ? -errno : ((static_cast<size_t>(wr) == len) ? 0 : -EIO);
        close(fd);
        return err;
    };

    int rc_leds = has_leds  ? write_node(p_leds, "1 0 2 0\n") : -ENOENT;
    int rc_en   = has_torch ? write_node(p_en,   "1 0 2 0\n") : -ENOENT;
    int rc_pow  = has_pow   ? write_node(p_pow,  "0\n")       : -ENOENT;
    if (lfd >= 0) {
        (void)flock(lfd, LOCK_UN);
        close(lfd);
    }
    dijun_cam_write_host_event_line(
        "emergency_flash_off: reason=%s flash_mode=%u rc_leds=%d rc_en=%d rc_pow=%d",
        reason ? reason : "unknown",
        static_cast<unsigned>(settings_.flash_mode), rc_leds, rc_en, rc_pow);
}

void DijunCamServerCore::ResetSessionLocked(bool force_flash_off, bool skip_hw_stop)
{
    ashare_hmos_tap_clear(this);
    CancelDeferredLensSwitchLocked();
    prelaunch_warmup_deadline_ms_ = 0ULL;
    eager_init_hold_until_first_client_ = false;
    if (!skip_hw_stop && aidl_backend_mode_) {
        CancelAndJoinAsyncAidlWarmupLocked();
        if (aidl_ops_ && aidl_ops_->stop_stream) {
            (void)aidl_ops_->stop_stream(aidl_ctx_);
        }
    }
    if (force_flash_off || settings_.flash_mode != 0u) {
        ForceEmergencyFlashOff(force_flash_off ? "owner_client_disconnect" : "session_reset_flash_active");
    }
    ResetSettingsToDefaultsLocked();
    preview_fmt_ = DIJUN_CAM_WIRE_FMT_NV12;
    pthread_mutex_lock(&state_mu_);
    __atomic_store_n(&active_sid_, 0ULL, __ATOMIC_RELEASE);
    active_route_ = DIJUN_CAM_ROUTE_NONE;
    pthread_mutex_unlock(&state_mu_);
    active_priority_ = 0u;
    base_sensor_id_ = 0u;
    active_sensor_id_ = 0u;
    logical_zoom_x100_ = 100u;
    active_zoom_x100_ = 100u;
    lens_switch_count_ = 0u;
    handoff_smooth_frames_ = 0u;
    (void)__atomic_add_fetch(&lens_generation_, 1u, __ATOMIC_ACQ_REL);
    last_emitted_ts_ns_ = 0ULL;
    last_raw_hw_ts_ns_ = 0ULL;
    last_wall_ts_ns_ = 0ULL;
    owner_fd_ = -1;
    if (owner_state_active_) {
        owner_state_active_ = false;
        (void)ReleaseCameraActiveRef();
    }
    /* Wave C4 0-resident idle reclaim: drop Layer-4 lease immediately when no client remains */
    if (!skip_hw_stop && aidl_backend_mode_) {
        ReleaseIdleLeaseIfUnusedLocked();
    }
}

void DijunCamServerCore::BroadcastDeviceAvailable(int (&clients)[kMaxClients], int skip_fd)
{
    for (size_t i = 0; i < kMaxClients; ++i) {
        if (clients[i] >= 0 && clients[i] != skip_fd) {
            struct dijun_sc_hdr40 evt{};
            evt.subsys = DIJUN_SC_SUBSYS_CAM;
            evt.opcode = DIJUN_CAM_EVT_DEVICE_AVAILABLE;
            evt.flags = DIJUN_SC_FLAG_EVT;
            (void)dijun_sc_send_nofd(clients[i], &evt, nullptr, 0);
        }
    }
}

void DijunCamServerCore::HandleAcquire(
    int cfd,
    int (&clients)[kMaxClients],
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload)
{
    (void)clients;
    if (hdr.payload_len < sizeof(struct dijun_cam_acquire_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_acquire_req req{};
    memcpy(&req, payload, sizeof(req));
    if (req.sensor_id == 5u) req.sensor_id = 1u;
    else if (req.sensor_id == 4u) req.sensor_id = 0u;
    if (req.sensor_id >= DIJUN_CAM_MAX_SENSORS) {
        (void)send_status_reply(cfd, hdr, -ENODEV, nullptr, 0);
        return;
    }

    const uint64_t t0_ns = monotonic_ns();
    uint32_t eff_prio = req.priority;
    if (eff_prio == 0u) {
        eff_prio = (req.route == DIJUN_CAM_ROUTE_ANCO_B)
                       ? static_cast<uint32_t>(DIJUN_CAM_PRIO_ANCO_HALD8_COLOR_B)
                       : ((req.route == DIJUN_CAM_ROUTE_A_SHARE)
                              ? static_cast<uint32_t>(DIJUN_CAM_PRIO_A_SHARE)
                              : static_cast<uint32_t>(DIJUN_CAM_PRIO_HMOS_A));
    }

    if (req.route == DIJUN_CAM_ROUTE_A_SHARE) {
        if (cfd != owner_fd_ && AddShareClientLocked(cfd)) {
            if (AcquireCameraActiveRef() == 0u) {
                (void)RemoveShareClientLocked(cfd);
                (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                return;
            }
        }
        struct dijun_cam_acquire_resp sresp{};
        sresp.session_id = (cfd == owner_fd_ && active_sid_ != 0ULL) ? active_sid_ : kAShareSessionToken;
        sresp.granted_route = DIJUN_CAM_ROUTE_A_SHARE;
        sresp.sensor_mask = compute_sensor_mask(sensors_);
        sresp.isp_hw_version = 0x00010100u;
        sresp.reserved = hal_status().backend;
        (void)send_status_reply(cfd, hdr, 0, &sresp, sizeof(sresp));
        return;
    }

    if (active_sid_ != 0ULL && owner_fd_ >= 0 && owner_fd_ != cfd) {
        struct pollfd opfd{};
        opfd.fd = owner_fd_;
        const int pr = poll(&opfd, 1, 0);
        if (pr < 0 || (opfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
            dijun_cam_write_diag_line(
                "arbiter_stale_owner_fd_reaped: old_sid=0x%llx old_fd=%d new_fd=%d revents=0x%x",
                static_cast<unsigned long long>(active_sid_), owner_fd_, cfd,
                static_cast<unsigned>(opfd.revents));
            ResetSessionLocked(true);
        }
    }

    const bool need_preempt_other =
        (active_sid_ != 0ULL && owner_fd_ >= 0 && owner_fd_ != cfd) &&
        ((req.route == DIJUN_CAM_ROUTE_ANCO_B && active_route_ != DIJUN_CAM_ROUTE_ANCO_B && eff_prio >= active_priority_) ||
         (eff_prio > active_priority_));

    CamActiveHandoverGuard handover_guard;
    ScopedAonPreemptRef aon_pre_ref;
    const bool will_acquire_owner = (active_sid_ == 0ULL || owner_fd_ == cfd || need_preempt_other);
    if (will_acquire_owner && !owner_state_active_) {
        if (!aon_pre_ref.TryAcquire(this)) {
            (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
            return;
        }
    }

    if (need_preempt_other) {
        if (owner_state_active_) handover_guard.Arm(this);
        const uint32_t victim_prev_route = active_route_;
        struct dijun_cam_preempt_evt pevt{};
        pevt.victim_session_id = active_sid_;
        pevt.new_owner_route = req.route;
        pevt.deadline_ms = 50u;

        struct dijun_sc_hdr40 ehdr{};
        ehdr.subsys = DIJUN_SC_SUBSYS_CAM;
        ehdr.opcode = DIJUN_CAM_EVT_PREEMPTED;
        ehdr.flags = DIJUN_SC_FLAG_EVT;
        ehdr.payload_len = sizeof(pevt);
        ehdr.session_handle = active_sid_;
        (void)dijun_sc_send_nofd(owner_fd_, &ehdr, &pevt, 0);

        ResetSessionLocked(true, req.route == DIJUN_CAM_ROUTE_ANCO_B);
        preempt_pending_ = false;
        pending_cfd_ = -1;

        if (victim_prev_route == DIJUN_CAM_ROUTE_ANCO_B && req.route == DIJUN_CAM_ROUTE_HMOS_A) {
            if (aidl_backend_mode_) {
                if (aidl_ops_ && aidl_ops_->reacquire_after_route_b &&
                    aidl_ops_->reacquire_after_route_b(aidl_ctx_) == 0) {
                    aidl_yielded_route_b_ = false;
                    aidl_lease_acquired_ = true;
                    aidl_lease_touched_ = true;
                    RefreshAidlSensorsLocked();
                }
                (void)PublishHostSummary(nullptr);
            }
            ++route_a_reclaim_count_;
        }
    }

    if (active_sid_ == 0ULL || owner_fd_ == cfd) {
        {
            AShareIdleHwLease ashare = ashare_lease_get(this);
            bool any_other_share = false;
            for (size_t i = 0; i < kMaxClients; ++i) {
                if (share_client_fds_[i] >= 0 && share_client_fds_[i] != cfd) {
                    any_other_share = true;
                    break;
                }
            }
            if (ashare.hw_active || ashare.release_failed || any_other_share) {
                for (size_t i = 0; i < kMaxClients; ++i) {
                    if (share_client_fds_[i] >= 0 && share_client_fds_[i] != cfd) {
                        ashare_send_preempt_evt_nonblock(share_client_fds_[i], req.route);
                    }
                }
                if (ashare.hw_active || ashare.release_failed) {
                    bool hw_confirmed_stopped = true;
                    if (aidl_backend_mode_) {
                        CancelAndJoinAsyncAidlWarmupLocked();
                        if (aidl_ops_ && aidl_ops_->stop_stream) {
                            hw_confirmed_stopped = (aidl_ops_->stop_stream(aidl_ctx_) == 0);
                        }
                    }
                    uint64_t preempt_us = (monotonic_ns() - t0_ns) / 1000ULL;
                    if (preempt_us == 0ULL) preempt_us = 1ULL;
                    last_handover_us_ = preempt_us;
                    if (preempt_us > max_handover_us_) max_handover_us_ = preempt_us;
                    if (!hw_confirmed_stopped) {
                        ashare.hw_active = true;
                        ashare.release_failed = true;
                        ashare_lease_set(this, ashare);
                        handover_guard.Release();
                        (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                        return;
                    }
                    ashare.hw_active = false;
                    ashare.release_failed = false;
                    ashare.last_frame_ms = 0ULL;
                    ashare_lease_set(this, ashare);
                }
            }
        }

        CancelDeferredLensSwitchLocked();
        if (owner_fd_ == cfd && active_sid_ != 0ULL && aidl_backend_mode_) {
            /* P1-5: Cancel & join any in-flight async warmup before stop_stream() so reentrant
             * Acquire never contends with InitCoreIo() on io_mu_ and stalls the server loop. */
            CancelAndJoinAsyncAidlWarmupLocked();
            if (req.sensor_id == active_sensor_id_) {
                if (aidl_ops_ && aidl_ops_->stop_stream) {
                    (void)aidl_ops_->stop_stream(aidl_ctx_);
                }
                preview_w_ = 0u;
                preview_h_ = 0u;
            } else {
                ashare_hmos_tap_clear(this);
                if (aidl_ops_ && aidl_ops_->stop_stream) {
                    (void)aidl_ops_->stop_stream(aidl_ctx_);
                }
                if (req.sensor_id == 1u && settings_.flash_mode != 0u) {
                    ForceEmergencyFlashOff("switch_to_front_sensor");
                    settings_.flash_mode = 0u;
                }
                ResetSettingsToDefaultsLocked();
            }
        }

        if (req.route == DIJUN_CAM_ROUTE_ANCO_B) {
            /* Cancel pending Stage-2 DPS jobs before <120ms Route-B preemption */
            for (size_t di = 0u; di < kMaxDpsJobs; ++di) {
                dps_jobs_[di].active = false;
                dps_jobs_[di].owner_fd = -1;
            }
            __atomic_store_n(&active_dps_jobs_cached_, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&deferred_idle_reclaim_pending_, 0, __ATOMIC_RELEASE);
            uint64_t yield_us = 0ULL;
            if (aidl_backend_mode_) {
                prelaunch_warmup_deadline_ms_ = 0ULL;
                CancelAndJoinAsyncAidlWarmupLocked();
                int yrc = (aidl_ops_ && aidl_ops_->yield_for_route_b)
                              ? aidl_ops_->yield_for_route_b(aidl_ctx_, 120u, &yield_us)
                              : -EINVAL;
                if (yrc != 0) {
                    handover_guard.Release();
                    (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                    return;
                }
                aidl_yielded_route_b_ = true;
                aidl_lease_acquired_ = false;
                aidl_lease_touched_ = false;
                (void)PublishHostSummary(nullptr);
            }
            uint64_t total_us = (monotonic_ns() - t0_ns) / 1000ULL;
            if (total_us == 0ULL) total_us = 1ULL;
            last_handover_us_ = total_us;
            if (total_us > max_handover_us_) max_handover_us_ = total_us;
            closed_xrisp_fds_last_ = 0u;
            ++route_b_handover_count_;
            dijun_cam_write_diag_line(
                "arbiter_route_b_granted: sid=0x%llx prio=%u handover_us=%llu count=%u",
                static_cast<unsigned long long>(next_sid_), eff_prio,
                static_cast<unsigned long long>(total_us), route_b_handover_count_);
        } else if (req.route == DIJUN_CAM_ROUTE_HMOS_A && aidl_backend_mode_) {
            /* P0-6 non-blocking cold-start: launch single-flight async provider warm-up so
             * ICameraHost::OpenCamera returns in <5ms (overlapping OHOS CreateCaptureSession/
             * AddOutput/AttachBufferQueue with Layer-4 cold boot) while preserving A10 0_resident. */
            __atomic_store_n(&deferred_idle_reclaim_pending_, 0, __ATOMIC_RELEASE);
            prelaunch_warmup_deadline_ms_ = 0ULL;
            eager_init_hold_until_first_client_ = false;
            StartAsyncAidlWarmupLocked(aidl_yielded_route_b_);
        }

        const bool was_share = RemoveShareClientLocked(cfd);
        if (!owner_state_active_) {
            if (aon_pre_ref.IsArmed()) {
                owner_state_active_ = true;
                aon_pre_ref.TransferToOwner();
            } else if (AcquireCameraActiveRef() != 0u) {
                owner_state_active_ = true;
            } else {
                if (was_share) (void)ReleaseCameraActiveRef();
                handover_guard.Release();
                (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                return;
            }
        } else {
            aon_pre_ref.Release();
        }
        if (was_share) (void)ReleaseCameraActiveRef();

        pthread_mutex_lock(&state_mu_);
        const uint64_t granted_sid = next_sid_++;
        __atomic_store_n(&active_sid_, granted_sid, __ATOMIC_RELEASE);
        active_route_ = req.route;
        pthread_mutex_unlock(&state_mu_);
        active_priority_ = eff_prio;
        base_sensor_id_ = req.sensor_id;
        active_sensor_id_ = req.sensor_id;
        logical_zoom_x100_ = 100u;
        active_zoom_x100_ = 100u;
        owner_fd_ = cfd;
        handover_guard.Release();

        struct dijun_cam_acquire_resp resp{};
        resp.session_id = granted_sid;
        resp.granted_route = active_route_;
        resp.sensor_mask = compute_sensor_mask(sensors_);
        resp.isp_hw_version = 0x00010100u;
        resp.reserved = hal_status().backend;
        (void)send_status_reply(cfd, hdr, 0, &resp, sizeof(resp));
        return;
    }

    (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
}

void DijunCamServerCore::HandleRelease(
    int cfd,
    int (&clients)[kMaxClients],
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_release_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_release_req req{};
    memcpy(&req, payload, sizeof(req));
    const uint32_t prev_route = active_route_;
    bool released_active = false;

    CamActiveHandoverGuard delayed_handover;
    if (cfd != owner_fd_ && HasShareClientLocked(cfd)) {
        if (RemoveShareClientLocked(cfd)) {
            (void)ReleaseCameraActiveRef();
        }
        if (!HasAnyShareClientLocked() && active_route_ == DIJUN_CAM_ROUTE_NONE) {
            AShareIdleHwLease ashare = ashare_lease_get(this);
            if (ashare.hw_active || ashare.release_failed) {
                bool hw_stopped = true;
                if (aidl_backend_mode_) {
                    CancelAndJoinAsyncAidlWarmupLocked();
                    if (aidl_ops_ && aidl_ops_->stop_stream) {
                        hw_stopped = (aidl_ops_->stop_stream(aidl_ctx_) == 0);
                    }
                    ReleaseIdleLeaseIfUnusedLocked();
                }
                if (hw_stopped) {
                    ashare.hw_active = false;
                    ashare.release_failed = false;
                    ashare.last_frame_ms = 0ULL;
                    ashare_lease_set(this, ashare);
                } else {
                    ashare.hw_active = true;
                    ashare.release_failed = true;
                    ashare_lease_set(this, ashare);
                    (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                    return;
                }
            }
        }
    } else {
        bool allow_cross_fd_owner_release = false;
        if (cfd != owner_fd_ && req.session_id != 0ULL && req.session_id == active_sid_) {
            if (owner_fd_ < 0) {
                allow_cross_fd_owner_release = true;
            } else {
                struct pollfd opfd{};
                opfd.fd = owner_fd_;
                const int pr = poll(&opfd, 1, 0);
                if (pr < 0 || (opfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
                    allow_cross_fd_owner_release = true;
                }
            }
        }
        if ((owner_fd_ == cfd && (req.session_id == 0ULL || req.session_id == active_sid_)) ||
            allow_cross_fd_owner_release) {
            if (preempt_pending_ && pending_cfd_ >= 0 && owner_state_active_) {
                delayed_handover.Arm(this);
            }
            ResetSessionLocked();
            released_active = true;
        }
    }
    (void)send_status_reply(cfd, hdr, 0, nullptr, 0);

    if (preempt_pending_ && pending_cfd_ >= 0 && active_sid_ == 0ULL) {
        int new_fd = pending_cfd_;
        struct dijun_sc_hdr40 nhdr = pending_hdr_;
        struct dijun_cam_acquire_req nreq = pending_req_;
        preempt_pending_ = false;
        pending_cfd_ = -1;
        HandleAcquire(new_fd, clients, nhdr, reinterpret_cast<const uint8_t *>(&nreq));
        delayed_handover.Release();
        return;
    }
    delayed_handover.Release();

    /* Wave C4 0-resident idle reclaim:
     * When Route B (MiuiCamera) exits with NO active Route A waiter, do NOT eagerly spawn
     * the AIDL provider into an unused resident state! Clear the yielded flag and stay in
     * 0-resident STANDBY_IDLE so the next Route A AcquireSession() activates on demand. */
    if (released_active && prev_route == DIJUN_CAM_ROUTE_ANCO_B && active_sid_ == 0ULL) {
        if (aidl_backend_mode_) {
            aidl_yielded_route_b_ = false;
            ReleaseIdleLeaseIfUnusedLocked();
            (void)PublishHostSummary(nullptr);
        }
        ++route_a_reclaim_count_;
        BroadcastDeviceAvailable(clients, cfd);
    }
}

void DijunCamServerCore::HandleConfigure(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_stream_cfg_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_stream_cfg_req cfg{};
    memcpy(&cfg, payload, sizeof(cfg));
    if (cfd != owner_fd_ || cfg.session_id != active_sid_) {
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }
    const bool is_front_base = (base_sensor_id_ == 1u || base_sensor_id_ == 5u);
    preview_w_ = cfg.preview_width ? cfg.preview_width : 1920u;
    preview_h_ = cfg.preview_height ? cfg.preview_height : 1080u;
    preview_fmt_ = (cfg.preview_format == DIJUN_CAM_WIRE_FMT_P010 && !is_front_base)
                       ? DIJUN_CAM_WIRE_FMT_P010
                       : DIJUN_CAM_WIRE_FMT_NV12;
    if (preview_fmt_ == DIJUN_CAM_WIRE_FMT_P010) {
        settings_.hdr_vivid_enable = 1u;
    } else if (cfg.preview_format == DIJUN_CAM_WIRE_FMT_NV12) {
        settings_.hdr_vivid_enable = 0u;
    }
    if (is_front_base) {
        const bool front_slowmo_120_ok =
            is_slowmo_or_hfr_mode(settings_.operation_mode) &&
            (preview_w_ <= 1920u && preview_h_ <= 1080u);
        const int32_t front_fps_cap = front_slowmo_120_ok ? 120 : 60;
        if (settings_.fps_max > front_fps_cap) {
            settings_.fps_max = front_fps_cap;
            if (settings_.fps_min > front_fps_cap) {
                settings_.fps_min = (settings_.capture_intent == 3u) ? front_fps_cap : 30;
            }
        }
    }
    capture_w_ = cfg.capture_width ? cfg.capture_width : 4096u;
    capture_h_ = cfg.capture_height ? cfg.capture_height : 3072u;
    dps_enabled_ = (cfg.dps_enabled != 0);
    last_raw_hw_ts_ns_ = 0ULL;
    CancelDeferredLensSwitchLocked();

    if (!aidl_backend_mode_) {
        (void)send_status_reply(cfd, hdr, -ENODEV, nullptr, 0);
        return;
    }
    int erc = EnsureAidlReadyLocked();
    if (erc != 0) {
        (void)send_status_reply(cfd, hdr, erc, nullptr, 0);
        return;
    }
    int crc = (aidl_ops_ && aidl_ops_->configure_stream)
                  ? aidl_ops_->configure_stream(
                        aidl_ctx_, base_sensor_id_, preview_w_, preview_h_,
                        preview_fmt_, capture_w_, capture_h_, &settings_)
                  : -EINVAL;
    if (crc == 0) {
        (void)RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
    }
    (void)PublishHostSummary(nullptr);
    (void)send_status_reply(cfd, hdr, crc, nullptr, 0);
}

void DijunCamServerCore::HandleStopStream(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_stop_stream_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_stop_stream_req req{};
    memcpy(&req, payload, sizeof(req));
    if (cfd != owner_fd_ || (req.session_id != 0ULL && req.session_id != active_sid_)) {
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }
    const bool keep_warm_hw = (req.reason == DIJUN_CAM_STOP_REASON_KEEP_WARM_HW);
    last_raw_hw_ts_ns_ = 0ULL;
    ashare_hmos_tap_clear(this);
    preview_w_ = 0u;
    preview_h_ = 0u;
    (void)__atomic_add_fetch(&lens_generation_, 1u, __ATOMIC_ACQ_REL);
    CancelDeferredLensSwitchLocked();
    if (aidl_backend_mode_ && !keep_warm_hw) {
        /* P1-5: Cancel & join any in-flight async warmup before stop_stream() to avoid io_mu_ block. */
        CancelAndJoinAsyncAidlWarmupLocked();
        if (aidl_ops_ && aidl_ops_->stop_stream) {
            (void)aidl_ops_->stop_stream(aidl_ctx_);
            (void)PublishHostSummary(nullptr);
        }
    }
    if (!keep_warm_hw && settings_.flash_mode != 0u) {
        ForceEmergencyFlashOff("stop_stream_reset");
        settings_.flash_mode = 0u;
    }
    PublishZoomRoutingDiagLocked();
    (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
}

void DijunCamServerCore::HandleEnumCameras(int cfd, const struct dijun_sc_hdr40 &hdr)
{
    struct dijun_cam_enum_resp resp{};
    BuildEnumResponse(&resp);
    (void)send_status_reply(cfd, hdr, 0, &resp, sizeof(resp));
}

void DijunCamServerCore::HandleGetAbility(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_ability_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_ability_req req{};
    memcpy(&req, payload, sizeof(req));
    uint32_t sid = req.sensor_id;
    bool is_front_wide_alias = (sid == 5u);
    if (req.camera_id[0] != '\0') {
        if (strcmp(req.camera_id, "device/0") == 0 || strcmp(req.camera_id, "0") == 0) sid = 0u;
        else if (strcmp(req.camera_id, "device/1") == 0 || strcmp(req.camera_id, "1") == 0) sid = 1u;
        else if (strcmp(req.camera_id, "device/2") == 0 || strcmp(req.camera_id, "2") == 0) sid = 2u;
        else if (strcmp(req.camera_id, "device/3") == 0 || strcmp(req.camera_id, "3") == 0) sid = 3u;
        else if (strcmp(req.camera_id, "device/4") == 0 || strcmp(req.camera_id, "4") == 0) sid = 4u;
        else if (strcmp(req.camera_id, "device/5") == 0 || strcmp(req.camera_id, "5") == 0) {
            sid = 1u;
            is_front_wide_alias = true;
        }
    }
    if (sid == 5u) {
        sid = 1u;
        is_front_wide_alias = true;
    }
    const struct dijun_cam_sensor_desc *desc = FindSensor(sid);
    if (!desc) {
        (void)send_status_reply(cfd, hdr, -ENODEV, nullptr, 0);
        return;
    }
    struct dijun_cam_sensor_desc out_desc = *desc;
    if (is_front_wide_alias) {
        out_desc.sensor_id = 5u;
        out_desc.facing = DIJUN_CAM_FACING_FRONT;
        copy_cstr(out_desc.camera_id, sizeof(out_desc.camera_id), "device/5");
        copy_cstr(out_desc.sensor_name, sizeof(out_desc.sensor_name), "ov32b_wide");
    }
    (void)send_status_reply(cfd, hdr, 0, &out_desc, sizeof(out_desc));
}

void DijunCamServerCore::HandleUpdateSettings(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload)
{
    constexpr size_t kLegacySettingsSize = __builtin_offsetof(struct dijun_cam_settings, zoom_ratio_x100);
    if (hdr.payload_len < kLegacySettingsSize) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_settings req{};
    size_t copy_len = (hdr.payload_len < sizeof(req)) ? hdr.payload_len : sizeof(req);
    memcpy(&req, payload, copy_len);
    if (cfd != owner_fd_ || (req.session_id != 0ULL && req.session_id != active_sid_)) {
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }
    const int32_t prev_fmin = settings_.fps_min;
    const int32_t prev_fmax = settings_.fps_max;
    const uint32_t prev_op_mode = settings_.operation_mode;
    const uint8_t prev_capture_intent = settings_.capture_intent;
    const uint8_t prev_prepare_state = settings_.zoom_prepare_state;
    settings_ = req;
    settings_.session_id = active_sid_;
    if (settings_.jpeg_quality == 0u || settings_.jpeg_quality > 100u) {
        settings_.jpeg_quality = 90u;
    }
    if (settings_.fps_min <= 0 || settings_.fps_min > 240) {
        settings_.fps_min = prev_fmin > 0 ? prev_fmin : 15;
    }
    if (settings_.fps_max < settings_.fps_min || settings_.fps_max > 240) {
        settings_.fps_max = prev_fmax >= settings_.fps_min ? prev_fmax : 30;
    }

    const bool is_front_base = (base_sensor_id_ == 1u || base_sensor_id_ == 5u);
    const bool allow_front_slowmo_120 = is_front_base && is_slowmo_or_hfr_mode(settings_.operation_mode);
    const int32_t front_fps_cap = allow_front_slowmo_120 ? 120 : 60;
    if (is_front_base && settings_.fps_max > front_fps_cap) {
        settings_.fps_max = front_fps_cap;
        if (settings_.fps_min > front_fps_cap) {
            settings_.fps_min = allow_front_slowmo_120 ? 120 : 30;
        }
    }
    if (settings_.capture_intent == 3u && settings_.fps_max >= 24 && settings_.fps_min < settings_.fps_max) {
        settings_.fps_min = settings_.fps_max;
    }

    uint32_t req_z100 = req.zoom_ratio_x100;
    if (req_z100 == 0u) {
        req_z100 = 100u;
        const struct dijun_cam_sensor_desc *bdesc = FindSensor(base_sensor_id_);
        const uint32_t bw = (bdesc && bdesc->active_width > 0u) ? bdesc->active_width : 4096u;
        if (settings_.crop_w > 0u && bw > settings_.crop_w) {
            const uint64_t cz = (static_cast<uint64_t>(bw) * 100ULL) / static_cast<uint64_t>(settings_.crop_w);
            req_z100 = (cz > 12000ULL) ? 12000u : static_cast<uint32_t>(cz);
        }
    } else if (req_z100 < 50u) {
        req_z100 = 50u;
    } else if (req_z100 > 12000u) {
        req_z100 = 12000u;
    }
    settings_.zoom_ratio_x100 = req_z100;

    const bool mode_or_intent_changed =
        (req.zoom_only_fastpath == 0u) &&
        ((settings_.operation_mode != prev_op_mode) || (settings_.capture_intent != prev_capture_intent));
    const bool fps_changed =
        (req.zoom_only_fastpath == 0u) &&
        ((settings_.fps_min != prev_fmin) || (settings_.fps_max != prev_fmax));
    const bool is_prepare_active = (settings_.zoom_prepare_state != 0u);
    const bool is_prepare_released = (prev_prepare_state != 0u && settings_.zoom_prepare_state == 0u);

    const uint64_t now_upd_ms = monotonic_ms();
    const uint64_t dt_zoom_ms =
        (last_zoom_update_ms_ > 0ULL && now_upd_ms >= last_zoom_update_ms_)
            ? (now_upd_ms - last_zoom_update_ms_)
            : 10000ULL;
    const uint32_t z_delta =
        (req_z100 >= last_zoom_update_z100_)
            ? (req_z100 - last_zoom_update_z100_)
            : (last_zoom_update_z100_ - req_z100);
    if (mode_or_intent_changed || fps_changed || is_prepare_released) {
        rapid_zoom_streak_ = 0u;
    } else if (req.zoom_only_fastpath != 0u) {
        if (z_delta > 0u && z_delta <= 35u && dt_zoom_ms < 200ULL) {
            if (rapid_zoom_streak_ < 1000u) ++rapid_zoom_streak_;
        } else if (z_delta > 35u || dt_zoom_ms >= 200ULL) {
            rapid_zoom_streak_ = 0u;
        }
    }
    if (req_z100 != last_zoom_update_z100_ || is_prepare_active || is_prepare_released ||
        req.zoom_only_fastpath != 0u) {
        last_zoom_update_ms_ = now_upd_ms;
        last_zoom_update_z100_ = req_z100;
    }

    const bool non_zoom_full_update = (req.zoom_only_fastpath == 0u);
    const bool stop_or_reset_path =
        mode_or_intent_changed || fps_changed ||
        (non_zoom_full_update && !is_prepare_active) ||
        preview_w_ == 0u || preview_h_ == 0u;
    if (stop_or_reset_path) {
        CancelDeferredLensSwitchLocked();
    }

    const bool active_drag_relay =
        preview_w_ > 0u && preview_h_ > 0u &&
        !non_zoom_full_update && !mode_or_intent_changed && !fps_changed && !is_prepare_released &&
        (is_prepare_active || rapid_zoom_streak_ >= 2u);

    const int route_rc = RouteZoomAndConfigureLocked(req_z100, true, active_drag_relay);
    if (is_fatal_transport_err(route_rc)) {
        (void)send_status_reply(cfd, hdr, route_rc, nullptr, 0);
        return;
    }

    ReapCompletedWarmupLocked();
    if (aidl_backend_mode_ && aidl_ops_ && aidl_ops_->update_settings) {
        int urc = aidl_ops_->update_settings(aidl_ctx_, &settings_);
        if (is_fatal_transport_err(urc)) {
            (void)send_status_reply(cfd, hdr, urc, nullptr, 0);
            return;
        }
    }
    PublishZoomRoutingDiagLocked();
    (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
}

void DijunCamServerCore::HandleQueueFrame(
    int cfd,
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload,
    int rx_fds[DIJUN_SC_MAX_FDS])
{
    ScopedFd dmabuf_guard((hdr.fd_count >= 1) ? rx_fds[0] : -1);
    ScopedFd acq_guard((hdr.fd_count >= 2) ? rx_fds[1] : -1);
    if (hdr.fd_count > 2) {
        dijun_close_fds(&rx_fds[2], hdr.fd_count - 2);
    }

    if (hdr.payload_len < sizeof(struct dijun_cam_frame_req) || !dmabuf_guard.Valid() || !acq_guard.Valid()) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }

    struct dijun_cam_frame_req req{};
    memcpy(&req, payload, sizeof(req));
    if (cfd != owner_fd_ || req.session_id != active_sid_) {
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }
    if (req.width < 2u || req.height < 2u ||
        (req.width & 1u) != 0u || (req.height & 1u) != 0u ||
        req.width > 16384u || req.height > 16384u) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    const size_t min_p010_unpadded =
        static_cast<size_t>((static_cast<uint64_t>(req.width) * 2ULL * static_cast<uint64_t>(req.height) * 3ULL) / 2ULL);
    const bool is_p010_req =
        (active_sensor_id_ != 1u && active_sensor_id_ != 5u) &&
        (preview_fmt_ == DIJUN_CAM_WIRE_FMT_P010 || settings_.hdr_vivid_enable != 0u) &&
        (req.byte_size >= min_p010_unpadded);
    const uint32_t min_row_bytes = is_p010_req ? (req.width * 2u) : req.width;
    uint32_t eff_stride = req.stride ? req.stride : min_row_bytes;
    if (eff_stride < min_row_bytes) eff_stride = min_row_bytes;
    const size_t min_frame_bytes =
        (static_cast<size_t>(eff_stride) * static_cast<size_t>(req.height) * 3u) / 2u;
    if (req.byte_size < min_frame_bytes || req.byte_size > (96u * 1024u * 1024u)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }

    uint64_t val = 0;
    (void)read(acq_guard.Get(), &val, sizeof(val));
    acq_guard.Reset();

    MmapGuard map;
    uint8_t *pixels = map.MapFd(dmabuf_guard.Get(), req.byte_size);
    if (!pixels) {
        (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
        return;
    }

    const uint32_t frame_gen = __atomic_load_n(&lens_generation_, __ATOMIC_ACQUIRE);

    struct dijun_isp_render_params rparams{};
    FillRenderParamsLocked(
        req.frame_number,
        req.width,
        req.height,
        eff_stride,
        10000u + (req.frame_number & 0xFFu) * 50u,
        (active_sensor_id_ == 1u) ? 200u : 100u,
        &rparams);
    rparams.want_p010 = is_p010_req ? 1u : 0u;
    rparams.hdr_vivid = is_p010_req ? 1u : 0u;

    int rrc = RenderFrameSafe(&rparams, pixels, req.byte_size, dmabuf_guard.Get());
    if (handoff_smooth_frames_ > 0u) --handoff_smooth_frames_;
    if (rrc < 0) {
        map.Reset();
        (void)send_status_reply(cfd, hdr, rrc, nullptr, 0);
        return;
    }
    if (__atomic_load_n(&lens_generation_, __ATOMIC_ACQUIRE) != frame_gen) {
        (void)__atomic_add_fetch(&stale_frame_drops_, 1u, __ATOMIC_ACQ_REL);
        map.Reset();
        (void)send_status_reply(cfd, hdr, -ECANCELED, nullptr, 0);
        return;
    }

    /* Wave C4 (Decision 3B): Zero CPU soft LUT or CPU filter mutation on live ISP frames;
     * all Hald8Color tone styles, filters, and Master Lens profiles run inside stock OS4 MIVI. */
    const bool is_hfr_slowmo =
        is_slowmo_or_hfr_mode(settings_.operation_mode) ||
        (settings_.fps_max >= 100 && settings_.capture_intent == 3u);
    const uint8_t applied_style =
        settings_.hald8_color_style_set ? settings_.hald8_color_color_style : static_cast<uint8_t>(DIJUN_HALD8_COLOR_STYLE_BYPASS);

    uint32_t csum = 0u;
    const uint32_t active_row_b = is_p010_req ? (req.width * 2u) : req.width;
    const size_t active_y_pixels = static_cast<size_t>(req.width) * static_cast<size_t>(req.height);
    const bool sparse_preview_skip_csum =
        (!is_hfr_slowmo && req.frame_number > 1u && (req.frame_number % 30u) != 0u);
    if (sparse_preview_skip_csum) {
        csum = 0u;
    } else if (is_hfr_slowmo) {
        uint32_t h = 2166136261u;
        const uint32_t row_step = (req.height >= 32u) ? 16u : 1u;
        for (uint32_t ry = 0u; ry < req.height; ry += row_step) {
            const uint8_t *row_p = pixels + static_cast<size_t>(ry) * static_cast<size_t>(eff_stride);
            const uint32_t col_step = (active_row_b >= 64u) ? 16u : 1u;
            for (uint32_t rx = 0u; rx < active_row_b; rx += col_step) {
                h ^= row_p[rx];
                h *= 16777619u;
            }
        }
        csum = h;
    } else if (eff_stride == active_row_b) {
        size_t csum_len = static_cast<size_t>(active_row_b) * static_cast<size_t>(req.height);
        if (csum_len > req.byte_size) csum_len = req.byte_size;
        if (active_y_pixels <= (1920u * 1080u)) {
            csum = dijun_fnv1a32(pixels, csum_len);
        } else {
            uint32_t h = 2166136261u;
            for (size_t off = 0u; off < csum_len; off += 1024u) {
                const size_t blk = (off + 64u <= csum_len) ? 64u : (csum_len - off);
                for (size_t k = 0u; k < blk; ++k) {
                    h ^= pixels[off + k];
                    h *= 16777619u;
                }
            }
            csum = h;
        }
    } else {
        uint32_t h = 2166136261u;
        const uint32_t row_step = (req.height >= 32u) ? ((active_y_pixels <= (1920u * 1080u)) ? 4u : 8u) : 1u;
        for (uint32_t ry = 0u; ry < req.height; ry += row_step) {
            const uint8_t *row_p = pixels + static_cast<size_t>(ry) * static_cast<size_t>(eff_stride);
            const uint32_t col_step = (active_row_b >= 64u) ? 4u : 1u;
            for (uint32_t rx = 0u; rx < active_row_b; rx += col_step) {
                h ^= row_p[rx];
                h *= 16777619u;
            }
        }
        csum = h;
    }

    uint8_t sampled_mean_y = 0u;
    if (is_p010_req) {
        dijun_cam_measure_p010_luma_stats(pixels, req.width, req.height, eff_stride, &sampled_mean_y, nullptr);
    } else {
        dijun_cam_measure_nv12_luma_stats(pixels, req.width, req.height, eff_stride, &sampled_mean_y, nullptr);
    }

    struct dijun_hw_result_meta hwm{};
    if (rrc == 0) {
        if (aidl_ops_ && aidl_ops_->get_latest_hw_meta) {
            aidl_ops_->get_latest_hw_meta(aidl_ctx_, &hwm);
        }
        if (!is_p010_req && preview_fmt_ == DIJUN_CAM_WIRE_FMT_NV12 && !is_hfr_slowmo &&
            HasAnyShareClientLocked()) {
            uint32_t tap_sid = active_sensor_id_;
            if (tap_sid == 4u) tap_sid = 0u;
            else if (tap_sid == 5u) tap_sid = 1u;
            if ((tap_sid == 0u || tap_sid == 1u) &&
                (req.width & 1u) == 0u && (req.height & 1u) == 0u) {
                ashare_hmos_tap_store(
                    this, tap_sid, req.width, req.height, eff_stride,
                    monotonic_ms(), hwm, pixels, min_frame_bytes);
            }
        }
    }
    map.Reset();

    ScopedFd rel_fence_guard(create_signaled_fence_fd());
    if (!rel_fence_guard.Valid()) {
        (void)send_status_reply(cfd, hdr, -ENOMEM, nullptr, 0);
        return;
    }

    struct dijun_cam_frame_meta meta{};
    meta.session_id = active_sid_;
    meta.stream_id = req.stream_id;
    meta.frame_number = req.frame_number;
    meta.sensor_timestamp_ns = SanitizeSensorTimestampNs(
        (rrc == 0 && hwm.sensor_timestamp_ns > 0ULL) ? hwm.sensor_timestamp_ns : 0ULL,
        monotonic_ns(),
        settings_.fps_max,
        &last_emitted_ts_ns_,
        &last_raw_hw_ts_ns_,
        &last_wall_ts_ns_);
    meta.exposure_us = rparams.exposure_us;
    meta.analog_gain_iso = rparams.iso_gain;
    meta.focus_state = 1u;
    meta.awb_state = 0u;
    meta.ae_state = 2u;
    meta.mean_luma_y = sampled_mean_y;
    if (rrc == 0 && hwm.valid) {
        if (hwm.exposure_us > 0u) meta.exposure_us = hwm.exposure_us;
        if (hwm.iso_gain > 0u) meta.analog_gain_iso = hwm.iso_gain;
        meta.focus_state = hwm.focus_state;
        meta.awb_state = hwm.awb_state;
        meta.ae_state = hwm.ae_state;
    }
    meta.pixel_checksum_fnv1a = csum;
    meta.byte_size = req.byte_size;
    meta.crop_x = settings_.crop_x;
    meta.crop_y = settings_.crop_y;
    meta.crop_w = settings_.crop_w;
    meta.crop_h = settings_.crop_h;
    meta.ae_mode = settings_.ae_mode;
    meta.af_mode = settings_.af_mode;
    meta.awb_mode = settings_.awb_mode;
    meta.flash_mode = (settings_.flash_mode <= 3u) ? settings_.flash_mode : 0u;
    meta.flash_state = (base_sensor_id_ == 0u || base_sensor_id_ == 4u) ? 1u : 0u;
    meta.operation_mode = settings_.operation_mode;
    meta.wb_kelvin = settings_.manual_wb_kelvin;
    meta.focus_distance_diopters =
        ((settings_.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_FOCUS) != 0u) ? settings_.manual_focus_distance : 1.0f;
    {
        struct dijun_os4_hw_diag hwd{};
        if (aidl_ops_ && aidl_ops_->fill_hw_diag) {
            aidl_ops_->fill_hw_diag(aidl_ctx_, &hwd);
        }
        meta.antibanding_mode = hwd.last_antibanding_mode;
        meta.ois_active = hwd.ois_active_mode;
        meta.tof_available = hwd.tof_node_present;
        meta.flicker_detected_hz = hwd.flicker_detected_hz;
        meta.tof_distance_mm = hwd.tof_distance_mm;
        meta.npu_aiawb_gate = hwd.npu_aiawb_gate;
        meta.bayer_cfa_pattern = hwd.bayer_cfa_pattern;
        meta.ois_gyro_ts_ns = hwd.ois_gyro_sync_ts_ns;
        meta.isz_mode = hwd.isz_active_mode;
        meta.sat_mode_active = static_cast<uint8_t>(
            (hwd.sat_node_present ? 1u : 0u) |
            (hwd.sat_dual_standby_ready ? 2u : 0u) |
            ((handoff_smooth_frames_ > 0u) ? 4u : 0u));
        meta.applied_hald8_color_style = applied_style;
        meta.hdr_vivid_p010 = is_p010_req ? 1u : 0u;
        meta.parallax_comp_dx = hwd.parallax_dx_px;
        meta.parallax_comp_dy = hwd.parallax_dy_px;
    }
    meta.applied_filter_type = settings_.filter_type;
    meta.applied_xmage_effect = settings_.xmage_color_effect;
    const bool cs_effective = (settings_.color_style_active != 0u && settings_.color_style_type != 0u);
    meta.applied_color_style_valid = cs_effective ? 1u : 0u;
    if (cs_effective) {
        memcpy(meta.applied_color_style, settings_.color_style_params, sizeof(meta.applied_color_style));
    }
    meta.hal_backend = (rrc == 0)
                           ? static_cast<uint8_t>(DIJUN_CAM_BACKEND_OS4_HW)
                           : static_cast<uint8_t>(DIJUN_CAM_BACKEND_DEGRADED_SW);

    struct dijun_sc_hdr40 rhdr{};
    rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
    rhdr.opcode = DIJUN_CAM_EVT_FRAME_READY;
    rhdr.flags = DIJUN_SC_FLAG_RESP;
    rhdr.seq_id = hdr.seq_id;
    rhdr.fd_count = 2;
    rhdr.payload_len = sizeof(meta);
    rhdr.session_handle = active_sid_;
    rhdr.fd_roles[0] = DIJUN_SC_FD_DMABUF;
    rhdr.fd_roles[1] = DIJUN_SC_FD_REL_FENCE;

    int out_fds[2] = {dmabuf_guard.Get(), rel_fence_guard.Get()};
    (void)dijun_sc_send(cfd, &rhdr, &meta, out_fds, 2);
}

void DijunCamServerCore::HandleQuickView(
    int cfd,
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload,
    int rx_fds[DIJUN_SC_MAX_FDS])
{
    int qv_fd = (hdr.fd_count >= 1) ? rx_fds[0] : -1;
    int acq_fence = (hdr.fd_count >= 2) ? rx_fds[1] : -1;
    if (hdr.fd_count > 2) dijun_close_fds(&rx_fds[2], hdr.fd_count - 2);

    if (hdr.payload_len < sizeof(struct dijun_cam_quickview_req) || qv_fd < 0 || acq_fence < 0) {
        if (qv_fd >= 0) close(qv_fd);
        if (acq_fence >= 0) close(acq_fence);
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }

    struct dijun_cam_quickview_req req{};
    memcpy(&req, payload, sizeof(req));
    if (cfd != owner_fd_ || req.session_id != active_sid_ || req.qv_byte_size == 0 || req.qv_byte_size > (32u * 1024u * 1024u)) {
        close(qv_fd);
        close(acq_fence);
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }

    uint64_t val = 0;
    (void)read(acq_fence, &val, sizeof(val));
    close(acq_fence);

    MmapGuard map;
    uint8_t *px = map.MapFd(qv_fd, req.qv_byte_size);
    if (!px) {
        close(qv_fd);
        (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
        return;
    }

    const uint32_t aligned_qv_stride = dijun_cam_align256(req.qv_width);
    const size_t aligned_qv_bytes =
        (static_cast<size_t>(aligned_qv_stride) * static_cast<size_t>(req.qv_height) * 3u) / 2u;
    const uint32_t qv_stride =
        (req.qv_width > 0u && req.qv_byte_size >= aligned_qv_bytes) ? aligned_qv_stride : req.qv_width;
    const size_t min_qv_bytes =
        (static_cast<size_t>(qv_stride) * static_cast<size_t>(req.qv_height) * 3u) / 2u;
    if (req.qv_width < 2u || req.qv_height < 2u || req.qv_byte_size < min_qv_bytes) {
        map.Reset();
        close(qv_fd);
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    ConvergePendingLensSwitchForStillLocked();

    struct dijun_isp_render_params rparams{};
    FillRenderParamsLocked(req.capture_seq, req.qv_width, req.qv_height, qv_stride, 8000u, 100u, &rparams);
    int rrc = RenderFrameSafe(&rparams, px, req.qv_byte_size, qv_fd);
    if (rrc < 0) {
        map.Reset();
        close(qv_fd);
        (void)send_status_reply(cfd, hdr, rrc, nullptr, 0);
        return;
    }
    /* Wave C4: Zero CPU LUT postproc on QuickView frame */
    uint32_t qv_csum = 2166136261u;
    for (uint32_t ry = 0u; ry < req.qv_height; ++ry) {
        const uint8_t *row_p = px + static_cast<size_t>(ry) * static_cast<size_t>(qv_stride);
        for (uint32_t rx = 0u; rx < req.qv_width; ++rx) {
            qv_csum ^= row_p[rx];
            qv_csum *= 16777619u;
        }
    }
    map.Reset();

    char image_id[32];
    uint32_t job_seq = next_dps_seq_++;
    snprintf(image_id, sizeof(image_id), "DJ_DPS_%04u", job_seq);

    size_t slot_idx = kMaxDpsJobs;
    for (size_t i = 0; i < kMaxDpsJobs; ++i) {
        if (!dps_jobs_[i].active) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx >= kMaxDpsJobs) slot_idx = job_seq % kMaxDpsJobs;
    dps_jobs_[slot_idx].active = true;
    dps_jobs_[slot_idx].owner_fd = cfd;
    dps_jobs_[slot_idx].session_id = active_sid_;
    dps_jobs_[slot_idx].sensor_id = active_sensor_id_;
    dps_jobs_[slot_idx].full_w = req.full_width ? req.full_width : capture_w_;
    dps_jobs_[slot_idx].full_h = req.full_height ? req.full_height : capture_h_;
    dps_jobs_[slot_idx].zoom_x100 = logical_zoom_x100_;
    dps_jobs_[slot_idx].isz_mode = 0u;
    if (aidl_ops_ && aidl_ops_->fill_hw_diag) {
        struct dijun_os4_hw_diag ahwd{};
        aidl_ops_->fill_hw_diag(aidl_ctx_, &ahwd);
        dps_jobs_[slot_idx].isz_mode = ahwd.isz_active_mode;
    }
    dps_jobs_[slot_idx].hald8_color_style = settings_.hald8_color_color_style;
    dps_jobs_[slot_idx].hald8_color_style_set = settings_.hald8_color_style_set;
    dps_jobs_[slot_idx].mivi_mode = settings_.dps_mivi_mode;
    dps_jobs_[slot_idx].jpeg_orient = ResolveStillExifOrientationDeg(
        active_sensor_id_, settings_.jpeg_orientation, settings_.capture_mirror);
    dps_jobs_[slot_idx].jpeg_qual = settings_.jpeg_quality ? settings_.jpeg_quality : 92u;
    dps_jobs_[slot_idx].deadline_ms =
        monotonic_ms() + resolve_env_u64_ms("DIJUN_CAM_DPS_JOB_TIMEOUT_MS", 10000ULL, 30ULL, 60000ULL);
    copy_cstr(dps_jobs_[slot_idx].image_id, sizeof(dps_jobs_[slot_idx].image_id), image_id);
    (void)ReapAndCountActiveDpsJobsLocked();

    int rel_fence = create_signaled_fence_fd();
    if (rel_fence < 0) {
        close(qv_fd);
        (void)send_status_reply(cfd, hdr, -ENOMEM, nullptr, 0);
        return;
    }

    struct dijun_cam_quickview_resp resp{};
    resp.session_id = active_sid_;
    resp.capture_seq = req.capture_seq;
    resp.qv_checksum_fnv1a = qv_csum;
    copy_cstr(resp.image_id, sizeof(resp.image_id), image_id);

    struct dijun_sc_hdr40 rhdr{};
    rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
    rhdr.opcode = DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW;
    rhdr.flags = DIJUN_SC_FLAG_RESP;
    rhdr.seq_id = hdr.seq_id;
    rhdr.fd_count = 2;
    rhdr.payload_len = sizeof(resp);
    rhdr.session_handle = active_sid_;
    rhdr.fd_roles[0] = DIJUN_SC_FD_DMABUF;
    rhdr.fd_roles[1] = DIJUN_SC_FD_REL_FENCE;

    int out_fds[2] = {qv_fd, rel_fence};
    (void)dijun_sc_send(cfd, &rhdr, &resp, out_fds, 2);
    close(qv_fd);
    close(rel_fence);
}

void DijunCamServerCore::HandleDpsProcess(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_dps_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_dps_req req{};
    memcpy(&req, payload, sizeof(req));

    (void)ReapAndCountActiveDpsJobsLocked();
    DpsJob *found = nullptr;
    for (size_t i = 0; i < kMaxDpsJobs; ++i) {
        if (dps_jobs_[i].active && strcmp(dps_jobs_[i].image_id, req.image_id) == 0) {
            found = &dps_jobs_[i];
            break;
        }
    }
    if (!found) {
        (void)send_status_reply(cfd, hdr, -ENOENT, nullptr, 0);
        if (active_sid_ == 0ULL) ReleaseIdleLeaseIfUnusedLocked();
        return;
    }

    auto finish_dps_job_and_maybe_reclaim = [&]() {
        found->active = false;
        found->owner_fd = -1;
        (void)ReapAndCountActiveDpsJobsLocked();
        if (active_sid_ == 0ULL) {
            ReleaseIdleLeaseIfUnusedLocked();
        }
    };

    uint32_t w = found->full_w ? found->full_w : 1280u;
    uint32_t h = found->full_h ? found->full_h : 960u;
    w &= ~1u;
    h &= ~1u;
    if (w < 16u || h < 16u || w > 8192u || h > 6144u) {
        finish_dps_job_and_maybe_reclaim();
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    const uint32_t hq_stride = dijun_cam_align256(w);
    const uint64_t raw_byte_size =
        (static_cast<uint64_t>(hq_stride) * static_cast<uint64_t>(h) * 3ULL) / 2ULL;
    if (raw_byte_size == 0ULL || raw_byte_size > (128ULL * 1024ULL * 1024ULL)) {
        finish_dps_job_and_maybe_reclaim();
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    const uint32_t byte_size = static_cast<uint32_t>(raw_byte_size);

    ScopedFd hq_fd_guard(create_memfd_sized("dijun_dps_hq", byte_size));
    if (!hq_fd_guard.Valid()) {
        finish_dps_job_and_maybe_reclaim();
        (void)send_status_reply(cfd, hdr, hq_fd_guard.Get(), nullptr, 0);
        return;
    }

    MmapGuard map;
    uint8_t *hq = map.MapFd(hq_fd_guard.Get(), byte_size);
    if (!hq) {
        finish_dps_job_and_maybe_reclaim();
        (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
        return;
    }

    /* Wave C4 (Decision 3B): Direct stock OS4 AIDL MIVI hardware capture passthrough;
     * physically excised legacy 4-frame CPU weighted fake night / Laplacian blend and CPU LUT. */
    struct dijun_isp_render_params rparams{};
    rparams.sensor_id = found->sensor_id;
    rparams.frame_number = 900u;
    rparams.width = w;
    rparams.height = h;
    rparams.stride = hq_stride;
    rparams.exposure_us = 12000u;
    rparams.iso_gain = 64u;
    rparams.zoom_ratio_x100 = found->zoom_x100 ? found->zoom_x100 : 100u;
    int rrc = RenderFrameSafe(&rparams, hq, byte_size, hq_fd_guard.Get());
    if (rrc < 0) {
        map.Reset();
        finish_dps_job_and_maybe_reclaim();
        (void)send_status_reply(cfd, hdr, rrc, nullptr, 0);
        return;
    }

    uint32_t hq_csum = 2166136261u;
    const uint32_t row_step = (static_cast<size_t>(w) * h <= (1920u * 1080u)) ? 1u : 4u;
    for (uint32_t ry = 0u; ry < h; ry += row_step) {
        const uint8_t *row_p = hq + static_cast<size_t>(ry) * static_cast<size_t>(hq_stride);
        for (uint32_t rx = 0u; rx < w; rx += row_step) {
            hq_csum ^= row_p[rx];
            hq_csum *= 16777619u;
        }
    }
    map.Reset();

    ScopedFd rel_fence_guard(create_signaled_fence_fd());
    if (!rel_fence_guard.Valid()) {
        finish_dps_job_and_maybe_reclaim();
        (void)send_status_reply(cfd, hdr, -ENOMEM, nullptr, 0);
        return;
    }

    ++dps_completed_count_;
    struct dijun_cam_dps_done_msg done{};
    done.session_id = found->session_id;
    done.width = w;
    done.height = h;
    done.byte_size = byte_size;
    done.hq_checksum_fnv1a = hq_csum;
    copy_cstr(done.image_id, sizeof(done.image_id), found->image_id);
    done.row_stride = hq_stride;
    done.hq_jpeg_bytes = 0u;
    done.mivi_merged_frames = 1u;
    done.applied_hald8_color_style = found->hald8_color_style_set ? found->hald8_color_style : static_cast<uint8_t>(DIJUN_HALD8_COLOR_STYLE_NATURAL);
    done.isz_mode_used = found->isz_mode;
    done.output_is_jpeg = 0u;

    struct dijun_sc_hdr40 rhdr{};
    rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
    rhdr.opcode = DIJUN_CAM_EVT_DPS_PROCESS_DONE_EXT;
    rhdr.flags = DIJUN_SC_FLAG_RESP;
    rhdr.seq_id = hdr.seq_id;
    rhdr.fd_count = 2;
    rhdr.payload_len = sizeof(done);
    rhdr.session_handle = done.session_id;
    rhdr.fd_roles[0] = DIJUN_SC_FD_DMABUF;
    rhdr.fd_roles[1] = DIJUN_SC_FD_REL_FENCE;

    int out_fds[2] = {hq_fd_guard.Get(), rel_fence_guard.Get()};
    (void)dijun_sc_send(cfd, &rhdr, &done, out_fds, 2);
    finish_dps_job_and_maybe_reclaim();
}

int32_t DijunCamServerCore::ResolveStillExifOrientationDeg(
    uint32_t sensor_id,
    int32_t req_deg,
    uint8_t capture_mirror) noexcept
{
    int32_t norm = req_deg % 360;
    if (norm < 0) norm += 360;
    norm = ((norm + 45) / 90) * 90 % 360;
    if (sensor_id == 1u || sensor_id == 5u) {
        if (capture_mirror != 0u && (norm == 90 || norm == 270)) {
            return (norm + 180) % 360;
        }
        return norm;
    }
    return norm;
}

void DijunCamServerCore::HandleCaptureStill(int cfd, const struct dijun_sc_hdr40 &hdr, const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_still_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_still_req req{};
    memcpy(&req, payload, sizeof(req));
    if (cfd != owner_fd_ || req.session_id != active_sid_) {
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }

    uint32_t w = req.width ? req.width : 1280u;
    uint32_t h = req.height ? req.height : 720u;
    if ((w & 1u) != 0u) w &= ~1u;
    if ((h & 1u) != 0u) h &= ~1u;
    if (w < 16u || h < 16u || w > 8192u || h > 6144u) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    ConvergePendingLensSwitchForStillLocked();

    const bool req_dng = ((req.dump_to_disk & DIJUN_STILL_FLAG_FORMAT_DNG) != 0u);
    if (req_dng) {
        if (active_sensor_id_ == 1u || active_sensor_id_ == 5u) {
            dijun_cam_write_diag_line(
                "still_dng_fail_closed: sensor=%u front camera does not support RAW16 DNG",
                active_sensor_id_);
            (void)send_status_reply(cfd, hdr, -ENOTSUP, nullptr, 0);
            return;
        }
        const uint32_t raw_stride = dijun_cam_align256(w * 2u);
        const size_t raw_bytes = static_cast<size_t>(raw_stride) * static_cast<size_t>(h);
        ScopedFd raw_mfd_guard(create_memfd_sized("dijun_still_raw16", raw_bytes));
        MmapGuard raw_map;
        uint8_t *raw_buf = raw_mfd_guard.Valid() ? raw_map.MapFd(raw_mfd_guard.Get(), raw_bytes) : nullptr;
        if (!raw_buf) {
            (void)send_status_reply(cfd, hdr, -ENOMEM, nullptr, 0);
            return;
        }

        struct dijun_isp_render_params rparams{};
        FillRenderParamsLocked(req.capture_seq, w, h, raw_stride, 15000u, 100u, &rparams);
        struct dijun_flash_converge_stats fstats{};
        uint32_t out_rw = 0u, out_rh = 0u;
        uint8_t out_cfa = 3u;
        float cc_gains[4] = {1.0f, 1.0f, 1.0f, 1.0f};
        uint8_t cc_valid = 0u;
        int raw_rc = -ENODEV;

        if (aidl_backend_mode_) {
            if (aidl_ops_ && aidl_ops_->is_transport_dead && aidl_ops_->is_transport_dead(aidl_ctx_)) {
                raw_rc = -EPIPE;
            } else {
                int erc = EnsureAidlReadyLocked();
                if (erc != 0) {
                    raw_rc = erc;
                } else if (!aidl_ops_ || !aidl_ops_->capture_still || aidl_yielded_route_b_) {
                    raw_rc = -EAGAIN;
                } else {
                    raw_rc = aidl_ops_->capture_still(
                        aidl_ctx_, 3u /* DIJUN_AIDL_STILL_RAW16 */, &rparams,
                        raw_mfd_guard.Get(), raw_buf, raw_bytes, 0u, &settings_,
                        &out_rw, &out_rh, &out_cfa, cc_gains, &cc_valid, &fstats);
                }
            }
        }
        raw_mfd_guard.Reset();

        if (raw_rc != 0 || out_rw < 2u || out_rh < 2u ||
            out_rw > w || out_rh > h || (out_rw & 1u) != 0u || (out_rh & 1u) != 0u) {
            raw_map.Reset();
            const int fail_rc = (raw_rc < 0) ? raw_rc : -ENOTSUP;
            dijun_cam_write_diag_line(
                "still_dng_fail_closed: sensor=%u req=%ux%u rc=%d",
                active_sensor_id_, w, h, fail_rc);
            (void)send_status_reply(cfd, hdr, fail_rc, nullptr, 0);
            return;
        }

        const size_t dng_cap = static_cast<size_t>(out_rw) * static_cast<size_t>(out_rh) * 2u + 8192u;
        ScopedFd dng_fd_guard(create_memfd_sized("dijun_still_raw16_dng", dng_cap));
        if (!dng_fd_guard.Valid()) {
            raw_map.Reset();
            (void)send_status_reply(cfd, hdr, dng_fd_guard.Get(), nullptr, 0);
            return;
        }
        MmapGuard dng_map;
        uint8_t *dng_ptr = dng_map.MapFd(dng_fd_guard.Get(), dng_cap);
        if (!dng_ptr) {
            raw_map.Reset();
            (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
            return;
        }

        struct timespec rt_ts{};
        (void)clock_gettime(CLOCK_REALTIME, &rt_ts);
        struct dijun_jpeg_exif_info exif{};
        exif.orientation_deg = ResolveStillExifOrientationDeg(
            active_sensor_id_, settings_.jpeg_orientation, settings_.capture_mirror);
        exif.exposure_us = fstats.converged_exposure_us ? fstats.converged_exposure_us : rparams.exposure_us;
        exif.iso_speed = fstats.converged_iso_gain ? fstats.converged_iso_gain : rparams.iso_gain;
        exif.sensor_id = active_sensor_id_;
        exif.white_balance_mode =
            ((settings_.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_WB) != 0u || settings_.awb_mode == 0u) ? 1u : 0u;
        exif.timestamp_sec = static_cast<int64_t>(rt_ts.tv_sec);
        exif.subsec_ms = static_cast<uint16_t>((rt_ts.tv_nsec / 1000000L) % 1000L);
        if (active_sensor_id_ == 2u) {
            exif.focal_length_x100 = 200u;
            exif.focal_35mm = 14u;
        } else if (active_sensor_id_ == 3u) {
            exif.focal_length_x100 = 2200u;
            exif.focal_35mm = (logical_zoom_x100_ >= 1000u)
                                  ? static_cast<uint16_t>((24u * logical_zoom_x100_ + 50u) / 100u)
                                  : 120u;
        } else {
            exif.focal_length_x100 = 670u;
            exif.focal_35mm = (logical_zoom_x100_ > 105u)
                                  ? static_cast<uint16_t>((24u * logical_zoom_x100_ + 50u) / 100u)
                                  : 24u;
        }

        struct dijun_dng_meta_info dng_meta{};
        dng_meta.exif = exif;
        dng_meta.cfa_pattern = (out_cfa <= 3u) ? out_cfa : 3u;
        dng_meta.black_level[0] = 1024u;
        dng_meta.black_level[1] = 1024u;
        dng_meta.black_level[2] = 1024u;
        dng_meta.black_level[3] = 1024u;
        dng_meta.white_level = 16383u;
        if (cc_valid && cc_gains[0] > 0.25f && cc_gains[1] > 0.25f && cc_gains[3] > 0.25f &&
            cc_gains[0] < 16.0f && cc_gains[1] < 16.0f && cc_gains[3] < 16.0f) {
            dng_meta.as_shot_neutral_num[0] = static_cast<uint32_t>(1000.0f / cc_gains[0] + 0.5f);
            dng_meta.as_shot_neutral_num[1] = static_cast<uint32_t>(1000.0f / cc_gains[1] + 0.5f);
            dng_meta.as_shot_neutral_num[2] = static_cast<uint32_t>(1000.0f / cc_gains[3] + 0.5f);
            dng_meta.as_shot_neutral_den[0] = 1000u;
            dng_meta.as_shot_neutral_den[1] = 1000u;
            dng_meta.as_shot_neutral_den[2] = 1000u;
        }

        size_t dng_len = 0u;
        struct dijun_dng_validation_result dng_verify{};
        int enc_rc = dijun_ultraraw_encode_and_verify_dng(
            active_sensor_id_, raw_buf, raw_bytes, out_rw, out_rh, raw_stride,
            &dng_meta, dng_ptr, dng_cap, &dng_len, &dng_verify);
        raw_map.Reset();
        if (enc_rc != 0 || dng_len == 0u || !dng_verify.valid) {
            dng_map.Reset();
            (void)send_status_reply(cfd, hdr, (enc_rc != 0) ? enc_rc : -EBADMSG, nullptr, 0);
            return;
        }

        struct dijun_cam_still_resp resp{};
        resp.session_id = active_sid_;
        resp.capture_seq = req.capture_seq;
        resp.width = out_rw;
        resp.height = out_rh;
        resp.jpeg_bytes = static_cast<uint32_t>(dng_len);
        resp.jpeg_checksum_fnv1a = dijun_fnv1a32(dng_ptr, dng_len);
        resp.hal_backend = DIJUN_CAM_BACKEND_OS4_HW;
        resp.converged_exposure_us = exif.exposure_us;
        resp.converged_iso = exif.iso_speed;
        resp.ae_converged = fstats.ae_converged;
        resp.output_format = 1u;
        resp.bayer_cfa_pattern = dng_meta.cfa_pattern;
        resp.applied_hald8_color_style = DIJUN_HALD8_COLOR_STYLE_BYPASS;
        if (aidl_ops_ && aidl_ops_->fill_hw_diag) {
            struct dijun_os4_hw_diag ahwd{};
            aidl_ops_->fill_hw_diag(aidl_ctx_, &ahwd);
            resp.isz_mode_used = ahwd.isz_active_mode;
        }

        if ((req.dump_to_disk & DIJUN_STILL_FLAG_SAVE_DISK) != 0u) {
            char path_buf[sizeof(resp.saved_path)];
            if (req.out_path[0] != '\0') {
                copy_cstr(path_buf, sizeof(path_buf), req.out_path);
            } else {
                const struct dijun_cam_sensor_desc *sdesc = FindSensor(active_sensor_id_);
                const char *sname = sdesc ? sdesc->sensor_name : "sensor";
                snprintf(path_buf, sizeof(path_buf), "%.80s/IMG_%.16s_%04u.dng",
                         jpeg_dump_dir_, sname, req.capture_seq);
            }
            int wrc = dijun_write_file_exact(path_buf, dng_ptr, dng_len);
            if (wrc == 0) {
                resp.saved_to_disk = 1u;
                copy_cstr(resp.saved_path, sizeof(resp.saved_path), path_buf);
            } else {
                dng_map.Reset();
                (void)send_status_reply(cfd, hdr, wrc, nullptr, 0);
                return;
            }
        }

        dng_map.Reset();
        if (ftruncate(dng_fd_guard.Get(), static_cast<off_t>(dng_len)) != 0) {
            (void)send_status_reply(cfd, hdr, -EIO, nullptr, 0);
            return;
        }
        struct dijun_sc_hdr40 rhdr{};
        rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
        rhdr.opcode = DIJUN_CAM_OP_CAPTURE_STILL;
        rhdr.flags = DIJUN_SC_FLAG_RESP;
        rhdr.seq_id = hdr.seq_id;
        rhdr.fd_count = 1;
        rhdr.payload_len = sizeof(resp);
        rhdr.session_handle = active_sid_;
        rhdr.fd_roles[0] = DIJUN_SC_FD_SEALED_MEMFD;
        int out_fds[1] = {dng_fd_guard.Get()};
        (void)dijun_sc_send(cfd, &rhdr, &resp, out_fds, 1);
        return;
    }

    const uint32_t cap_stride = dijun_cam_align256(w);
    size_t nv12_bytes = static_cast<size_t>(cap_stride) * static_cast<size_t>(h + h / 2u);
    size_t still_stage_bytes = nv12_bytes;
    if (still_stage_bytes < (4u * 1024u * 1024u)) {
        still_stage_bytes = 4u * 1024u * 1024u;
    }
    ScopedFd nv12_mfd_guard(create_memfd_sized("dijun_still_nv12", still_stage_bytes));
    MmapGuard nv12_map;
    uint8_t *nv12_buf = nv12_mfd_guard.Valid() ? nv12_map.MapFd(nv12_mfd_guard.Get(), still_stage_bytes) : nullptr;
    if (!nv12_buf) {
        (void)send_status_reply(cfd, hdr, -ENOMEM, nullptr, 0);
        return;
    }

    const uint32_t still_gen = __atomic_load_n(&lens_generation_, __ATOMIC_ACQUIRE);

    struct dijun_isp_render_params rparams{};
    FillRenderParamsLocked(
        req.capture_seq, w, h, cap_stride, 15000u,
        (active_sensor_id_ == 1u) ? 160u : 100u, &rparams);

    const uint32_t flash_flags =
        req.dump_to_disk & (DIJUN_STILL_FLAG_FLASH_AE_CONVERGE | DIJUN_STILL_FLAG_FLASH_TORCH_FILL);
    const uint32_t still_aidl_flags =
        req.dump_to_disk & (DIJUN_STILL_FLAG_FLASH_AE_CONVERGE |
                            DIJUN_STILL_FLAG_FLASH_TORCH_FILL |
                            DIJUN_STILL_FLAG_DEFERRED_STAGE1);
    const bool is_night_still =
        (flash_flags == 0u) &&
        (((req.dump_to_disk & DIJUN_STILL_FLAG_NIGHT_MULTIFRAME) != 0u) || (settings_.operation_mode == 4u));
    if (is_night_still) {
        rparams.night_multiframe = 1u;
        rparams.night_frame_budget = kNightMaxFramePool;
    }

    struct dijun_flash_converge_stats fstats{};
    size_t blob_jpeg_len = 0u;
    int rc = -ENODEV;
    if (aidl_backend_mode_) {
        if (aidl_ops_ && aidl_ops_->is_transport_dead && aidl_ops_->is_transport_dead(aidl_ctx_)) {
            rc = -EPIPE;
        } else {
            int erc = EnsureAidlReadyLocked();
            if (erc != 0) {
                rc = erc;
            } else if (!aidl_ops_ || (!aidl_ops_->capture_still_v2 && !aidl_ops_->capture_still) ||
                       aidl_yielded_route_b_) {
                rc = -EAGAIN;
            } else {
                const uint32_t still_kind = is_night_still ? 2u : ((flash_flags != 0u) ? 1u : 0u);
                if (aidl_ops_->capture_still_v2) {
                    rc = aidl_ops_->capture_still_v2(
                        aidl_ctx_, still_kind, &rparams,
                        nv12_mfd_guard.Get(), nv12_buf, still_stage_bytes, still_aidl_flags, &settings_,
                        nullptr, nullptr, nullptr, nullptr, nullptr, &fstats, &blob_jpeg_len);
                } else {
                    rc = aidl_ops_->capture_still(
                        aidl_ctx_, still_kind, &rparams,
                        nv12_mfd_guard.Get(), nv12_buf, still_stage_bytes, still_aidl_flags, &settings_,
                        nullptr, nullptr, nullptr, nullptr, nullptr, &fstats);
                }
            }
        }
    }
    nv12_mfd_guard.Reset();

    if (rc == -ECANCELED || __atomic_load_n(&lens_generation_, __ATOMIC_ACQUIRE) != still_gen) {
        (void)__atomic_add_fetch(&night_switch_cancels_, 1u, __ATOMIC_ACQ_REL);
        (void)send_status_reply(cfd, hdr, -ECANCELED, nullptr, 0);
        return;
    }
    if (rc < 0) {
        (void)send_status_reply(cfd, hdr, rc, nullptr, 0);
        return;
    }
    const uint32_t still_backend = (rc == 0) ? DIJUN_CAM_BACKEND_OS4_HW : DIJUN_CAM_BACKEND_DEGRADED_SW;

    struct timespec rt_ts{};
    (void)clock_gettime(CLOCK_REALTIME, &rt_ts);
    struct dijun_jpeg_exif_info exif{};
    exif.orientation_deg = ResolveStillExifOrientationDeg(
        active_sensor_id_, settings_.jpeg_orientation, settings_.capture_mirror);
    exif.exposure_us = rparams.exposure_us;
    exif.iso_speed = rparams.iso_gain;
    if (fstats.converged_exposure_us > 0u) {
        exif.exposure_us = fstats.converged_exposure_us;
        if (fstats.converged_iso_gain > 0u) exif.iso_speed = fstats.converged_iso_gain;
    } else if (rc == 0 && aidl_ops_ && aidl_ops_->get_latest_hw_meta) {
        struct dijun_hw_result_meta hwm{};
        aidl_ops_->get_latest_hw_meta(aidl_ctx_, &hwm);
        if (hwm.valid) {
            if (hwm.exposure_us > 0u) exif.exposure_us = hwm.exposure_us;
            if (hwm.iso_gain > 0u) exif.iso_speed = hwm.iso_gain;
        }
    }
    exif.sensor_id = active_sensor_id_;
    exif.white_balance_mode =
        ((settings_.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_WB) != 0u || settings_.awb_mode == 0u) ? 1u : 0u;
    exif.timestamp_sec = static_cast<int64_t>(rt_ts.tv_sec);
    exif.subsec_ms = static_cast<uint16_t>((rt_ts.tv_nsec / 1000000L) % 1000L);
    if (active_sensor_id_ == 1u) {
        exif.focal_length_x100 = 260u;
        exif.focal_35mm = 26u;
    } else if (active_sensor_id_ == 2u) {
        exif.focal_length_x100 = 200u;
        exif.focal_35mm = 14u;
    } else if (active_sensor_id_ == 3u) {
        exif.focal_length_x100 = 2200u;
        exif.focal_35mm = (logical_zoom_x100_ >= 1000u)
                              ? static_cast<uint16_t>((24u * logical_zoom_x100_ + 50u) / 100u)
                              : 120u;
    } else {
        exif.focal_length_x100 = 670u;
        exif.focal_35mm = (logical_zoom_x100_ > 105u)
                              ? static_cast<uint16_t>((24u * logical_zoom_x100_ + 50u) / 100u)
                              : 24u;
    }

    size_t jpeg_cap = ((blob_jpeg_len > nv12_bytes) ? blob_jpeg_len : nv12_bytes) + 65536u;
    ScopedFd jpeg_fd_guard(create_memfd_sized("dijun_still_jpeg", jpeg_cap));
    if (!jpeg_fd_guard.Valid()) {
        nv12_map.Reset();
        (void)send_status_reply(cfd, hdr, jpeg_fd_guard.Get(), nullptr, 0);
        return;
    }

    MmapGuard jpeg_map;
    uint8_t *jpeg_ptr = jpeg_map.MapFd(jpeg_fd_guard.Get(), jpeg_cap);
    if (!jpeg_ptr) {
        nv12_map.Reset();
        (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
        return;
    }

    const uint8_t applied_style =
        settings_.hald8_color_style_set ? settings_.hald8_color_color_style : static_cast<uint8_t>(DIJUN_HALD8_COLOR_STYLE_NATURAL);
    size_t jpeg_len = 0u;

    if (blob_jpeg_len > 0u) {
        /* Wave C4 (Decision 3B): Stock OS4 0x21 BLOB native MIVI JPEG zero-reencode passthrough.
         * Physically excised the legacy decode->CPU-fake-bokeh/unsharp/LUT->soft-JPEG bypass.
         * Only verifies SOF0 dimensions and losslessly injects APP1 EXIF when tags are missing. */
        uint32_t actual_sof_w = 0u, actual_sof_h = 0u;
        if (dijun_jpeg_extract_blob_payload(nv12_buf, blob_jpeg_len, nullptr, nullptr, &actual_sof_w, &actual_sof_h) != 0 ||
            actual_sof_w < 16u || actual_sof_h < 16u) {
            rc = -EBADMSG;
        } else {
            if (actual_sof_w != w || actual_sof_h != h) {
                const bool is_front_sensor = (active_sensor_id_ == 1u || active_sensor_id_ == 5u);
                const bool intentional_highres_gpm_safe_fb =
                    (fstats.highres_gpm_safe_fallback != 0u &&
                     !is_front_sensor &&
                     w >= 8000u && h >= 6000u &&
                     actual_sof_w == 4096u && actual_sof_h == 3072u);
                if (intentional_highres_gpm_safe_fb) {
                    dijun_cam_write_diag_line(
                        "still_blob_highres_gpm_safe_dims: sensor=%u op=%u req=%ux%u actual_sof=%ux%u blob_len=%zu",
                        active_sensor_id_, static_cast<unsigned>(settings_.operation_mode),
                        w, h, actual_sof_w, actual_sof_h, blob_jpeg_len);
                } else {
                    (void)__atomic_add_fetch(&still_exif_sof_mismatches_, 1u, __ATOMIC_ACQ_REL);
                    dijun_cam_write_diag_line(
                        "still_blob_sof_mismatch: sensor=%u req=%ux%u actual_sof=%ux%u blob_len=%zu",
                        active_sensor_id_, w, h, actual_sof_w, actual_sof_h, blob_jpeg_len);
                }
                w = actual_sof_w;
                h = actual_sof_h;
            }
            uint8_t has_orient = 0u, has_focal = 0u, has_focal35 = 0u;
            (void)dijun_jpeg_inspect_exif(nv12_buf, blob_jpeg_len, &has_orient, &has_focal, &has_focal35);
            if (has_orient != 0u && has_focal != 0u) {
                if (blob_jpeg_len > jpeg_cap) {
                    rc = -ENOSPC;
                } else {
                    memcpy(jpeg_ptr, nv12_buf, blob_jpeg_len);
                    jpeg_len = blob_jpeg_len;
                    rc = 0;
                }
            } else {
                rc = dijun_jpeg_inject_exif_lossless(
                    nv12_buf, blob_jpeg_len, actual_sof_w, actual_sof_h, &exif, jpeg_ptr, jpeg_cap, &jpeg_len);
            }
        }
    } else {
        /* Legitimate non-BLOB NV12 still main-chain encoding (e.g. front 0x23 NV12 capture or
         * 50MP NV12 path): keep front horizontal mirror & authentic jpeg_encoder.cpp only,
         * with ZERO handwritten CPU bokeh/unsharp/LUT post-processing. */
        if (settings_.capture_mirror != 0u && (active_sensor_id_ == 1u || active_sensor_id_ == 5u)) {
            (void)dijun_nv12_mirror_horizontal(nv12_buf, w, h, cap_stride);
        }
        const uint32_t qual = req.jpeg_quality ? req.jpeg_quality : settings_.jpeg_quality;
        rc = dijun_nv12_encode_jpeg_with_exif(nv12_buf, w, h, cap_stride, qual, &exif, jpeg_ptr, jpeg_cap, &jpeg_len);
    }
    nv12_map.Reset();
    if (rc != 0 || jpeg_len == 0u) {
        jpeg_map.Reset();
        (void)send_status_reply(cfd, hdr, (rc != 0) ? rc : -EIO, nullptr, 0);
        return;
    }

    uint32_t jpeg_csum = dijun_fnv1a32(jpeg_ptr, jpeg_len);

    struct dijun_cam_still_resp resp{};
    resp.session_id = active_sid_;
    resp.capture_seq = req.capture_seq;
    resp.width = w;
    resp.height = h;
    resp.jpeg_bytes = static_cast<uint32_t>(jpeg_len);
    resp.jpeg_checksum_fnv1a = jpeg_csum;
    resp.hal_backend = still_backend;
    resp.converged_exposure_us = exif.exposure_us;
    resp.converged_iso = exif.iso_speed;
    resp.drained_stale_frames = fstats.drained_stale_frames;
    resp.converged_mean_y = fstats.mean_y;
    resp.clip245_pct = fstats.clip245_pct;
    resp.ae_converged = fstats.ae_converged;
    resp.tone_rolloff_applied = fstats.tone_rolloff_applied;
    resp.output_format = 0u;
    resp.bayer_cfa_pattern = 3u;
    resp.applied_hald8_color_style = applied_style;
    if (aidl_ops_ && aidl_ops_->fill_hw_diag) {
        struct dijun_os4_hw_diag ahwd{};
        aidl_ops_->fill_hw_diag(aidl_ctx_, &ahwd);
        resp.isz_mode_used = ahwd.isz_active_mode;
    }
    resp.night_merged_frames = fstats.merged_frames ? fstats.merged_frames : 1u;
    resp.applied_filter_type = settings_.filter_type;
    resp.applied_color_style_type = settings_.color_style_active ? settings_.color_style_type : 0u;
    resp.night_fusion_mode = fstats.night_fusion_applied ? 1u : 0u;

    if ((req.dump_to_disk & DIJUN_STILL_FLAG_SAVE_DISK) != 0u) {
        char path_buf[sizeof(resp.saved_path)];
        if (req.out_path[0] != '\0') {
            copy_cstr(path_buf, sizeof(path_buf), req.out_path);
        } else {
            const struct dijun_cam_sensor_desc *sdesc = FindSensor(active_sensor_id_);
            const char *sname = sdesc ? sdesc->sensor_name : "sensor";
            snprintf(path_buf, sizeof(path_buf), "%.80s/IMG_%.16s_%04u.jpg",
                     jpeg_dump_dir_, sname, req.capture_seq);
        }
        int wrc = dijun_write_file_exact(path_buf, jpeg_ptr, jpeg_len);
        if (wrc == 0) {
            resp.saved_to_disk = 1u;
            copy_cstr(resp.saved_path, sizeof(resp.saved_path), path_buf);
        } else {
            jpeg_map.Reset();
            (void)send_status_reply(cfd, hdr, wrc, nullptr, 0);
            return;
        }
    }

    jpeg_map.Reset();
    if (ftruncate(jpeg_fd_guard.Get(), static_cast<off_t>(jpeg_len)) != 0) {
        (void)send_status_reply(cfd, hdr, -EIO, nullptr, 0);
        return;
    }

    struct dijun_sc_hdr40 rhdr{};
    rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
    rhdr.opcode = DIJUN_CAM_OP_CAPTURE_STILL;
    rhdr.flags = DIJUN_SC_FLAG_RESP;
    rhdr.seq_id = hdr.seq_id;
    rhdr.fd_count = 1;
    rhdr.payload_len = sizeof(resp);
    rhdr.session_handle = active_sid_;
    rhdr.fd_roles[0] = DIJUN_SC_FD_SEALED_MEMFD;

    int out_fds[1] = {jpeg_fd_guard.Get()};
    (void)dijun_sc_send(cfd, &rhdr, &resp, out_fds, 1);
}

void DijunCamServerCore::HandleSetColorCube(
    int cfd,
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload,
    int rx_fds[DIJUN_SC_MAX_FDS])
{
    dijun_close_fds(rx_fds, hdr.fd_count);
    if (hdr.payload_len < sizeof(struct dijun_cam_color_cube_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    (void)payload;
    /* Wave C4 (Decision 3B): Wire-compatible no-op ack; CPU soft LUT pipeline purged. */
    (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
}

void DijunCamServerCore::HandleSyncHald8ColorConfig(
    int cfd,
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_hald8_color_cfg_sync_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    (void)payload;
    /* Wave C4 (Decision 3B): Wire-compatible ack; Hald8Color tone runs in stock OS4 AIDL MIVI. */
    (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
}

void DijunCamServerCore::HandleBorrowFrame(
    int cfd,
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload)
{
    if (hdr.payload_len < sizeof(struct dijun_cam_borrow_req)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_borrow_req req{};
    memcpy(&req, payload, sizeof(req));
    uint32_t bw = req.width ? req.width : 1280u;
    uint32_t bh = req.height ? req.height : 720u;
    bw &= ~1u;
    bh &= ~1u;
    if (bw < 16u || bh < 16u || bw > 4096u || bh > 3072u) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    uint32_t b_stride = req.row_stride ? req.row_stride : dijun_cam_align256(bw);
    if (b_stride < bw) b_stride = dijun_cam_align256(bw);
    if (b_stride > 8192u) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    const uint64_t byte_size_64 = (static_cast<uint64_t>(b_stride) * static_cast<uint64_t>(bh) * 3ULL) / 2ULL;
    if (byte_size_64 == 0ULL || byte_size_64 > (128ULL * 1024ULL * 1024ULL)) {
        (void)send_status_reply(cfd, hdr, -EOVERFLOW, nullptr, 0);
        return;
    }
    const uint32_t byte_size = static_cast<uint32_t>(byte_size_64);

    const bool is_registered_share = HasShareClientLocked(cfd);
    uint32_t norm_sid = req.sensor_id;
    if (norm_sid == 4u) norm_sid = 0u;
    else if (norm_sid == 5u) norm_sid = 1u;

    if (active_route_ == DIJUN_CAM_ROUTE_ANCO_B || aidl_yielded_route_b_) {
        (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
        return;
    }

    if (is_registered_share) {
        if (norm_sid != 0u && norm_sid != 1u) {
            (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
            return;
        }
        int mfd = create_memfd_sized("dijun_borrow_nv12", byte_size);
        if (mfd < 0) {
            (void)send_status_reply(cfd, hdr, mfd, nullptr, 0);
            return;
        }
        MmapGuard map;
        uint8_t *px = map.MapFd(mfd, byte_size);
        if (!px) {
            close(mfd);
            (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
            return;
        }

        struct dijun_isp_render_params rp{};
        rp.sensor_id = norm_sid;
        rp.frame_number = borrow_frame_count_ + 1u;
        rp.width = bw;
        rp.height = bh;
        rp.stride = b_stride;
        rp.exposure_us = 12000u;
        rp.iso_gain = 100u;
        rp.zoom_ratio_x100 = 100u;

        int hw_rc = -EAGAIN;
        uint32_t out_source_route = DIJUN_CAM_ROUTE_A_SHARE;
        struct dijun_hw_result_meta captured_hwm{};

        if (active_route_ == DIJUN_CAM_ROUTE_HMOS_A) {
            out_source_route = DIJUN_CAM_ROUTE_HMOS_A;
            uint32_t active_norm_sid = active_sensor_id_;
            if (active_norm_sid == 4u) active_norm_sid = 0u;
            else if (active_norm_sid == 5u) active_norm_sid = 1u;
            if (active_norm_sid != norm_sid ||
                preview_fmt_ != DIJUN_CAM_WIRE_FMT_NV12 ||
                is_slowmo_or_hfr_mode(settings_.operation_mode)) {
                map.Reset();
                close(mfd);
                (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                return;
            }
            if (ashare_hmos_tap_copy_if_fresh(
                    this, norm_sid, monotonic_ms(),
                    px, byte_size, bw, bh, b_stride, &captured_hwm)) {
                hw_rc = 0;
            } else {
                hw_rc = -EAGAIN;
            }
        } else {
            out_source_route = DIJUN_CAM_ROUTE_A_SHARE;
            AShareIdleHwLease ashare = ashare_lease_get(this);
            if (ashare.release_failed) {
                map.Reset();
                close(mfd);
                (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                return;
            }
            if (!aidl_backend_mode_) {
                map.Reset();
                close(mfd);
                (void)send_status_reply(cfd, hdr, -ENODEV, nullptr, 0);
                return;
            }
            int erc = EnsureAidlReadyLocked();
            if (erc != 0 || !aidl_ops_ || !aidl_ops_->configure_stream || !aidl_ops_->submit_frame) {
                map.Reset();
                close(mfd);
                (void)send_status_reply(cfd, hdr, (erc != 0) ? erc : -ENODEV, nullptr, 0);
                return;
            }
            const bool need_cfg = !ashare.hw_active ||
                                  ashare.sensor_id != norm_sid ||
                                  ashare.width != bw ||
                                  ashare.height != bh;
            struct dijun_cam_settings clean_set = ashare_make_clean_settings();
            if (need_cfg) {
                if (ashare.hw_active && aidl_ops_->stop_stream) {
                    (void)aidl_ops_->stop_stream(aidl_ctx_);
                }
                int crc = aidl_ops_->configure_stream(
                    aidl_ctx_, norm_sid, bw, bh, DIJUN_CAM_WIRE_FMT_NV12,
                    bw, bh, &clean_set);
                if (crc != 0) {
                    ashare.hw_active = false;
                    ashare_lease_set(this, ashare);
                    map.Reset();
                    close(mfd);
                    (void)send_status_reply(cfd, hdr, crc, nullptr, 0);
                    return;
                }
                ashare.hw_active = true;
                ashare.release_failed = false;
                ashare.sensor_id = norm_sid;
                ashare.width = bw;
                ashare.height = bh;
                ashare.last_frame_ms = monotonic_ms();
                ashare_lease_set(this, ashare);
            }
            int arc = aidl_ops_->submit_frame(aidl_ctx_, 1, &rp, mfd, &clean_set);
            if (arc == 0) {
                hw_rc = 0;
                if (aidl_ops_->get_latest_hw_meta) {
                    aidl_ops_->get_latest_hw_meta(aidl_ctx_, &captured_hwm);
                }
                ashare.last_frame_ms = monotonic_ms();
                ashare_lease_set(this, ashare);
            } else {
                hw_rc = arc;
            }
        }

        if (hw_rc != 0) {
            map.Reset();
            close(mfd);
            (void)send_status_reply(cfd, hdr, hw_rc, nullptr, 0);
            return;
        }

        uint32_t csum = 2166136261u;
        for (uint32_t ry = 0u; ry < bh; ry += 4u) {
            const uint8_t *row_p = px + static_cast<size_t>(ry) * b_stride;
            for (uint32_t rx = 0u; rx < bw; rx += 4u) {
                csum ^= row_p[rx];
                csum *= 16777619u;
            }
        }
        map.Reset();

        ++borrow_frame_count_;
        AShareBorrowRespExt resp_ext{};
        resp_ext.base.width = bw;
        resp_ext.base.height = bh;
        resp_ext.base.row_stride = b_stride;
        resp_ext.base.byte_size = byte_size;
        resp_ext.base.checksum_fnv1a = csum;
        resp_ext.base.source_route = out_source_route;
        ashare_fill_hw_meta_tail(captured_hwm, &resp_ext.hw_meta);

        struct dijun_sc_hdr40 rhdr{};
        rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
        rhdr.opcode = DIJUN_CAM_OP_BORROW_FRAME;
        rhdr.flags = DIJUN_SC_FLAG_RESP;
        rhdr.seq_id = hdr.seq_id;
        rhdr.fd_count = 1;
        rhdr.payload_len = sizeof(resp_ext);
        rhdr.fd_roles[0] = DIJUN_SC_FD_DMABUF;

        int out_fds[1] = {mfd};
        (void)dijun_sc_send(cfd, &rhdr, &resp_ext, out_fds, 1);
        close(mfd);
        return;
    }

    /* Unregistered caller: strictly Fail-Closed when no active HMOS_A HW stream (zero synthetic color bars) */
    if (active_route_ != DIJUN_CAM_ROUTE_HMOS_A) {
        (void)send_status_reply(cfd, hdr, -EAGAIN, nullptr, 0);
        return;
    }

    int mfd = create_memfd_sized("dijun_borrow_nv12", byte_size);
    if (mfd < 0) {
        (void)send_status_reply(cfd, hdr, mfd, nullptr, 0);
        return;
    }
    MmapGuard map;
    uint8_t *px = map.MapFd(mfd, byte_size);
    if (!px) {
        close(mfd);
        (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
        return;
    }

    struct dijun_isp_render_params rp{};
    rp.sensor_id = (req.sensor_id <= 4u) ? req.sensor_id : 0u;
    rp.frame_number = borrow_frame_count_ + 1u;
    rp.width = bw;
    rp.height = bh;
    rp.stride = b_stride;
    rp.exposure_us = 12000u;
    rp.iso_gain = 100u;
    rp.zoom_ratio_x100 = 100u;
    int rrc = RenderFrameSafe(&rp, px, byte_size, mfd);
    if (rrc < 0) {
        map.Reset();
        close(mfd);
        (void)send_status_reply(cfd, hdr, rrc, nullptr, 0);
        return;
    }
    uint32_t csum = 2166136261u;
    for (uint32_t ry = 0u; ry < bh; ry += 4u) {
        const uint8_t *row_p = px + static_cast<size_t>(ry) * b_stride;
        for (uint32_t rx = 0u; rx < bw; rx += 4u) {
            csum ^= row_p[rx];
            csum *= 16777619u;
        }
    }
    map.Reset();

    ++borrow_frame_count_;
    struct dijun_cam_borrow_resp resp{};
    resp.width = bw;
    resp.height = bh;
    resp.row_stride = b_stride;
    resp.byte_size = byte_size;
    resp.checksum_fnv1a = csum;
    resp.source_route = active_route_;

    struct dijun_sc_hdr40 rhdr{};
    rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
    rhdr.opcode = DIJUN_CAM_OP_BORROW_FRAME;
    rhdr.flags = DIJUN_SC_FLAG_RESP;
    rhdr.seq_id = hdr.seq_id;
    rhdr.fd_count = 1;
    rhdr.payload_len = sizeof(resp);
    rhdr.fd_roles[0] = DIJUN_SC_FD_DMABUF;

    int out_fds[1] = {mfd};
    (void)dijun_sc_send(cfd, &rhdr, &resp, out_fds, 1);
    close(mfd);
}

void DijunCamServerCore::GetArbiterDiag(struct dijun_cam_arbiter_diag_resp *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    struct dijun_os4_hw_diag hwd{};
    if (aidl_backend_mode_ && aidl_ops_ && aidl_ops_->fill_hw_diag) {
        aidl_ops_->fill_hw_diag(aidl_ctx_, &hwd);
    }
    out->active_route = active_route_;
    out->active_priority = active_priority_;
    out->active_session_id = active_sid_;
    out->isp_yielded_to_route_b = aidl_yielded_route_b_ ? 1u : 0u;
    out->route_b_handover_count = route_b_handover_count_;
    out->route_a_reclaim_count = route_a_reclaim_count_;
    out->borrow_frame_count = borrow_frame_count_;
    out->last_handover_us = last_handover_us_;
    out->max_handover_us = max_handover_us_;
    out->closed_xrisp_fds_last = closed_xrisp_fds_last_;
    out->sat_node_present = hwd.sat_node_present;
    out->isz_mode_active = hwd.isz_active_mode;
    out->npu_aiawb_gate = hwd.npu_aiawb_gate;
    out->hald8_color_global_enabled = 0u;
    out->hald8_color_last_style = settings_.hald8_color_style_set ? settings_.hald8_color_color_style : 0u;
    out->dps_completed_count = dps_completed_count_;
    out->isp_worker_pid = 0;
    out->isp_worker_generation = 0u;
}

void DijunCamServerCore::HandlePrelaunchWarmup(
    int cfd,
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload)
{
    struct dijun_cam_prelaunch_req req{};
    if (payload && hdr.payload_len >= sizeof(req)) {
        memcpy(&req, payload, sizeof(req));
    }
    if (aidl_backend_mode_ && active_sid_ == 0ULL && !preempt_pending_ && !aidl_yielded_route_b_) {
        uint64_t ttl_ms = 5000ULL;
        const char *env_ttl = getenv("DIJUN_CAM_PRELAUNCH_WARMUP_TTL_MS");
        if (env_ttl && env_ttl[0]) {
            const long v = strtol(env_ttl, nullptr, 10);
            if (v >= 50L && v <= 15000L) {
                ttl_ms = static_cast<uint64_t>(v);
            }
        }
        if (req.ttl_ms >= 50u && req.ttl_ms <= 15000u) {
            ttl_ms = static_cast<uint64_t>(req.ttl_ms);
        }
        prelaunch_warmup_deadline_ms_ = monotonic_ms() + ttl_ms;
        StartAsyncAidlWarmupLocked(false);
    }
    (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
}

void DijunCamServerCore::HandlePrewarmProvider(
    int cfd,
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload)
{
    uint32_t req_ttl = DIJUN_CAM_PREWARM_DEFAULT_TTL_MS;
    char req_tag[24];
    copy_cstr(req_tag, sizeof(req_tag), "face_pickup");

    if (hdr.payload_len > 0u && (!payload || hdr.payload_len < sizeof(struct dijun_cam_prewarm_req))) {
        struct dijun_cam_prewarm_resp bad_resp{};
        bad_resp.state_code = DIJUN_CAM_PREWARM_STATE_FAILED;
        (void)send_status_reply(cfd, hdr, -EINVAL, &bad_resp, sizeof(bad_resp));
        return;
    }
    if (payload && hdr.payload_len >= sizeof(struct dijun_cam_prewarm_req)) {
        struct dijun_cam_prewarm_req req{};
        memcpy(&req, payload, sizeof(req));
        if (req.ttl_ms != 0u) {
            req_ttl = req.ttl_ms;
        }
        req.tag[sizeof(req.tag) - 1u] = '\0';
        if (req.tag[0] != '\0') {
            copy_cstr(req_tag, sizeof(req_tag), req.tag);
        }
    }
    if (req_ttl < DIJUN_CAM_PREWARM_MIN_TTL_MS) req_ttl = DIJUN_CAM_PREWARM_MIN_TTL_MS;
    if (req_ttl > DIJUN_CAM_PREWARM_MAX_TTL_MS) req_ttl = DIJUN_CAM_PREWARM_MAX_TTL_MS;

    struct dijun_cam_prewarm_resp resp{};
    resp.state_code = DIJUN_CAM_PREWARM_STATE_FAILED;
    resp.clamped_ttl_ms = req_ttl;
    resp.prewarm_flag = 0u;

    /* Never interfere with Route-B (AnCo camera) handover or active preemption */
    if (preempt_pending_ || aidl_yielded_route_b_) {
        (void)send_status_reply(cfd, hdr, -EBUSY, &resp, sizeof(resp));
        return;
    }
    if (!aidl_backend_mode_ || !aidl_ops_ || !aidl_ops_->prewarm_provider) {
        (void)send_status_reply(cfd, hdr, -ENOSYS, &resp, sizeof(resp));
        return;
    }

    uint32_t clamped_ttl = req_ttl;
    uint32_t st_code = DIJUN_CAM_PREWARM_STATE_FAILED;
    uint32_t pw_flag = 0u;
    int rc = aidl_ops_->prewarm_provider(aidl_ctx_, req_ttl, req_tag, &clamped_ttl, &st_code, &pw_flag);
    resp.state_code = st_code;
    resp.clamped_ttl_ms = (clamped_ttl > DIJUN_CAM_PREWARM_MAX_TTL_MS) ? DIJUN_CAM_PREWARM_MAX_TTL_MS : clamped_ttl;
    resp.prewarm_flag = pw_flag ? 1u : 0u;
    (void)send_status_reply(cfd, hdr, rc, &resp, sizeof(resp));
}

void DijunCamServerCore::HandleGetArbiterDiag(int cfd, const struct dijun_sc_hdr40 &hdr)
{
    struct dijun_cam_arbiter_diag_resp resp{};
    GetArbiterDiag(&resp);
    (void)send_status_reply(cfd, hdr, 0, &resp, sizeof(resp));
}

void DijunCamServerCore::HandleFrame(
    int cfd,
    int (&clients)[kMaxClients],
    const struct dijun_sc_hdr40 &hdr,
    const uint8_t *payload,
    int rx_fds[DIJUN_SC_MAX_FDS])
{
    if (hdr.flags & DIJUN_SC_FLAG_PING) {
        dijun_close_fds(rx_fds, hdr.fd_count);
        (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
        return;
    }

    switch (hdr.opcode) {
    case DIJUN_CAM_OP_ACQUIRE_SESSION:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleAcquire(cfd, clients, hdr, payload);
        break;
    case DIJUN_CAM_OP_RELEASE_SESSION:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleRelease(cfd, clients, hdr, payload);
        break;
    case DIJUN_CAM_OP_CONFIGURE_STREAMS:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleConfigure(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_STOP_STREAM:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleStopStream(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_SET_COLOR_CUBE:
        HandleSetColorCube(cfd, hdr, payload, rx_fds);
        break;
    case DIJUN_CAM_OP_SYNC_HALD8_COLOR_CONFIG:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleSyncHald8ColorConfig(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_PRELAUNCH_WARMUP:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandlePrelaunchWarmup(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_PREWARM_PROVIDER:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandlePrewarmProvider(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_ENUM_CAMERAS:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleEnumCameras(cfd, hdr);
        break;
    case DIJUN_CAM_OP_GET_ABILITY:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleGetAbility(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_UPDATE_SETTINGS:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleUpdateSettings(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_QUEUE_FRAME:
        HandleQueueFrame(cfd, hdr, payload, rx_fds);
        break;
    case DIJUN_CAM_OP_BORROW_FRAME:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleBorrowFrame(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_CAPTURE_STAGE1_QUICKVIEW:
        HandleQuickView(cfd, hdr, payload, rx_fds);
        break;
    case DIJUN_CAM_OP_DPS_PROCESS_IMAGE:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleDpsProcess(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_CAPTURE_STILL:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleCaptureStill(cfd, hdr, payload);
        break;
    case DIJUN_CAM_OP_GET_ARBITER_DIAG:
        dijun_close_fds(rx_fds, hdr.fd_count);
        HandleGetArbiterDiag(cfd, hdr);
        break;
    default:
        dijun_close_fds(rx_fds, hdr.fd_count);
        (void)send_status_reply(cfd, hdr, -ENOSYS, nullptr, 0);
        break;
    }
}

void DijunCamServerCore::OnClientClosed(int cfd, int (&clients)[kMaxClients])
{
    const uint32_t prev_route = active_route_;
    /* Wave C4 R1 P0-1: Detach owner_fd instead of destroying active Stage-2 DPS jobs so
     * background ProcessImageStage2 can complete cleanly after foreground Close() disconnect.
     * Unclaimed DPS jobs are deterministically reaped via deadline_ms in TickWatchdog(). */
    for (size_t i = 0; i < kMaxDpsJobs; ++i) {
        if (dps_jobs_[i].active && dps_jobs_[i].owner_fd == cfd) {
            dps_jobs_[i].owner_fd = -1;
        }
    }
    if (preempt_pending_ && pending_cfd_ == cfd) {
        preempt_pending_ = false;
        pending_cfd_ = -1;
    }
    if (RemoveShareClientLocked(cfd)) {
        (void)ReleaseCameraActiveRef();
        if (!HasAnyShareClientLocked() && active_route_ == DIJUN_CAM_ROUTE_NONE) {
            AShareIdleHwLease ashare = ashare_lease_get(this);
            if (ashare.hw_active || ashare.release_failed) {
                bool hw_stopped = true;
                if (aidl_backend_mode_) {
                    CancelAndJoinAsyncAidlWarmupLocked();
                    if (aidl_ops_ && aidl_ops_->stop_stream) {
                        hw_stopped = (aidl_ops_->stop_stream(aidl_ctx_) == 0);
                    }
                    ReleaseIdleLeaseIfUnusedLocked();
                }
                if (hw_stopped) {
                    ashare.hw_active = false;
                    ashare.release_failed = false;
                    ashare.last_frame_ms = 0ULL;
                    ashare_lease_set(this, ashare);
                } else {
                    ashare.hw_active = true;
                    ashare.release_failed = true;
                    ashare_lease_set(this, ashare);
                }
            }
        }
    }
    if (owner_fd_ == cfd) {
        CamActiveHandoverGuard delayed_handover;
        if (preempt_pending_ && pending_cfd_ >= 0 && owner_state_active_) {
            delayed_handover.Arm(this);
        }
        ResetSessionLocked(true);
        if (preempt_pending_ && pending_cfd_ >= 0) {
            int new_fd = pending_cfd_;
            struct dijun_sc_hdr40 nhdr = pending_hdr_;
            struct dijun_cam_acquire_req nreq = pending_req_;
            preempt_pending_ = false;
            pending_cfd_ = -1;
            HandleAcquire(new_fd, clients, nhdr, reinterpret_cast<const uint8_t *>(&nreq));
            delayed_handover.Release();
            return;
        }
        delayed_handover.Release();
        if (prev_route == DIJUN_CAM_ROUTE_ANCO_B) {
            /* Stay in 0-resident STANDBY_IDLE when Route B disconnects with no Route A waiter */
            if (aidl_backend_mode_) {
                aidl_yielded_route_b_ = false;
                ReleaseIdleLeaseIfUnusedLocked();
                (void)PublishHostSummary(nullptr);
            }
            ++route_a_reclaim_count_;
            BroadcastDeviceAvailable(clients, cfd);
        }
    }
}

void DijunCamServerCore::TickWatchdog(int (&clients)[kMaxClients])
{
    ReapCompletedWarmupLocked();
    if (active_route_ == DIJUN_CAM_ROUTE_NONE) {
        AShareIdleHwLease ashare = ashare_lease_get(this);
        if ((ashare.hw_active && ashare.last_frame_ms > 0ULL &&
             monotonic_ms() >= ashare.last_frame_ms + kAShareIdleReleaseMs) ||
            ashare.release_failed) {
            bool hw_stopped = true;
            if (aidl_backend_mode_) {
                CancelAndJoinAsyncAidlWarmupLocked();
                if (aidl_ops_ && aidl_ops_->stop_stream) {
                    hw_stopped = (aidl_ops_->stop_stream(aidl_ctx_) == 0);
                }
                ReleaseIdleLeaseIfUnusedLocked();
            }
            if (hw_stopped) {
                ashare.hw_active = false;
                ashare.release_failed = false;
                ashare.last_frame_ms = 0ULL;
                ashare_lease_set(this, ashare);
            } else {
                ashare.hw_active = true;
                ashare.release_failed = true;
                ashare_lease_set(this, ashare);
            }
        }
        /* Periodic idempotent 0-resident idle reclaim guard */
        ReleaseIdleLeaseIfUnusedLocked();
    }
    if (preempt_pending_ && pending_cfd_ >= 0 && monotonic_ms() >= preempt_deadline_ms_) {
        CamActiveHandoverGuard delayed_handover;
        if (owner_state_active_) delayed_handover.Arm(this);
        ResetSessionLocked();
        int new_fd = pending_cfd_;
        struct dijun_sc_hdr40 nhdr = pending_hdr_;
        struct dijun_cam_acquire_req nreq = pending_req_;
        preempt_pending_ = false;
        pending_cfd_ = -1;
        HandleAcquire(new_fd, clients, nhdr, reinterpret_cast<const uint8_t *>(&nreq));
        delayed_handover.Release();
    }
    MaybeFireDeferredLensSwitchLocked();
}

int DijunCamServerCore::RunLoop(const char *sock_path, bool allow_self_uid, volatile sig_atomic_t *stop_flag)
{
    if (!sock_path || !sock_path[0]) sock_path = DIJUN_CAM_SOCKET_PATH;

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) return 1;

    char lock_path[128]{};
    if (strcmp(sock_path, DIJUN_CAM_SOCKET_PATH) == 0) {
        copy_cstr(lock_path, sizeof(lock_path), DIJUN_CAM_LOCK_PATH);
    } else {
        snprintf(lock_path, sizeof(lock_path), "%.118s.lock", sock_path);
    }
    int lock_fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0664);
    if (lock_fd >= 0) {
        int frc = 0;
        do {
            frc = flock(lock_fd, LOCK_EX | LOCK_NB);
        } while (frc != 0 && errno == EINTR);
        if (frc != 0 && (errno == EWOULDBLOCK || errno == EAGAIN)) {
            dijun_cam_write_host_event_line(
                "instance_locked: lock_path=%s sock=%s action=exit_clean_0",
                lock_path, sock_path);
            close(lock_fd);
            return 0;
        }
    }

    int listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (listen_fd < 0) {
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }
    copy_cstr(addr.sun_path, sizeof(addr.sun_path), sock_path);

    struct stat stale_st{};
    if (lstat(sock_path, &stale_st) == 0) {
        if (S_ISSOCK(stale_st.st_mode)) {
            int urc = unlink(sock_path);
            dijun_cam_write_diag_line(
                "socket_prepare: stale_socket_unlinked path=%s rc=%d errno=%d",
                sock_path, urc, (urc == 0) ? 0 : errno);
        } else {
            dijun_cam_write_host_event_line(
                "socket_prepare: refuse_unlink_non_socket path=%s mode=0%o",
                sock_path, static_cast<unsigned>(stale_st.st_mode));
            close(listen_fd);
            if (lock_fd >= 0) close(lock_fd);
            return 1;
        }
    }

    if (!bind_and_harden_cam_socket(listen_fd, sock_path, addr, 8)) {
        close(listen_fd);
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }

    ResetCameraActiveRefs(true);

    int borrow_listen_fd = -1;
    char borrow_sock_path[108]{};
    const char *env_bsock = getenv("DIJUN_CAMERA_BORROW_SOCK");
    if (env_bsock && env_bsock[0]) {
        if (strcmp(env_bsock, "0") != 0 &&
            strcmp(env_bsock, "off") != 0 &&
            strcmp(env_bsock, "none") != 0 &&
            strlen(env_bsock) < sizeof(addr.sun_path) &&
            strcmp(env_bsock, sock_path) != 0) {
            copy_cstr(borrow_sock_path, sizeof(borrow_sock_path), env_bsock);
        }
    } else if (strcmp(sock_path, DIJUN_CAM_SOCKET_PATH) == 0) {
        copy_cstr(borrow_sock_path, sizeof(borrow_sock_path), DIJUN_CAM_BORROW_SOCKET_PATH);
    } else {
        const size_t slen = strlen(sock_path);
        if (slen > 7u && strcmp(sock_path + slen - 7u, "/cam.v1") == 0 &&
            (slen - 7u + 19u) < sizeof(addr.sun_path)) {
            memcpy(borrow_sock_path, sock_path, slen - 7u);
            copy_cstr(borrow_sock_path + (slen - 7u),
                      sizeof(borrow_sock_path) - (slen - 7u),
                      "/camera_borrow.sock");
        } else if (slen + 7u < sizeof(addr.sun_path)) {
            snprintf(borrow_sock_path, sizeof(borrow_sock_path), "%s.borrow", sock_path);
        }
    }

    if (borrow_sock_path[0] && strcmp(borrow_sock_path, sock_path) != 0) {
        struct stat bst{};
        if (lstat(borrow_sock_path, &bst) == 0 && S_ISSOCK(bst.st_mode)) {
            (void)unlink(borrow_sock_path);
        }
        int bfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (bfd >= 0) {
            struct sockaddr_un baddr{};
            baddr.sun_family = AF_UNIX;
            copy_cstr(baddr.sun_path, sizeof(baddr.sun_path), borrow_sock_path);
            if (bind_and_harden_cam_socket(bfd, borrow_sock_path, baddr, 4, 0666)) {
                borrow_listen_fd = bfd;
                dijun_cam_write_diag_line("socket_prepare: borrow_socket_ready path=%s mode=0666", borrow_sock_path);
            } else {
                close(bfd);
                borrow_sock_path[0] = '\0';
            }
        }
    }

    const uid_t uid_allowlist[4] = {0u, 1013u, 1047u, 3028u};
    /* Borrow/Prewarm socket allows face_auth_host (UID 1114) + AnCo/camera/system UIDs;
     * SELinux policy.31 enforces MAC (denies normal_hap/system_basic_hap/sh/hdcd).
     * Borrow clients are strictly gated:
     *   - All allowed borrow UIDs (incl. UID 1114): PING, BORROW_FRAME, PREWARM_PROVIDER.
     *   - Non-1114 borrow UIDs (e.g. AnCo dijun_anco_cam_bridge UID 1013): additionally
     *     ACQUIRE_SESSION(route==DIJUN_CAM_ROUTE_A_SHARE only) & RELEASE_SESSION(kAShareSessionToken only).
     *   - All exclusive/privileged ops (HMOS_A, ANCO_B, CAPTURE_STILL, CONFIGURE_STREAMS, etc.) -> -EACCES. */
    const uid_t borrow_uid_allowlist[7] = {0u, 1000u, 1006u, 1013u, 1047u, 1114u, 3028u};
    int clients[kMaxClients];
    bool client_is_borrow[kMaxClients];
    uid_t client_peer_uid[kMaxClients];
    for (size_t i = 0; i < kMaxClients; ++i) {
        clients[i] = -1;
        client_is_borrow[i] = false;
        client_peer_uid[i] = static_cast<uid_t>(-1);
    }
    __atomic_store_n(&active_client_count_, 0u, __ATOMIC_RELEASE);

    auto sync_client_count = [&]() {
        uint32_t cnt = 0u;
        for (size_t i = 0; i < kMaxClients; ++i) {
            if (clients[i] >= 0) ++cnt;
        }
        __atomic_store_n(&active_client_count_, cnt, __ATOMIC_RELEASE);
    };

    uint8_t payload[4096];
    while (!stop_flag || !__atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) {
        TickWatchdog(clients);

        struct pollfd pfds[2 + kMaxClients];
        pfds[0].fd = listen_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        for (size_t i = 0; i < kMaxClients; ++i) {
            pfds[1 + i].fd = clients[i];
            pfds[1 + i].events = (clients[i] >= 0) ? POLLIN : 0;
            pfds[1 + i].revents = 0;
        }
        pfds[1 + kMaxClients].fd = borrow_listen_fd;
        pfds[1 + kMaxClients].events = (borrow_listen_fd >= 0) ? POLLIN : 0;
        pfds[1 + kMaxClients].revents = 0;

        int poll_to_ms = 25;
        if (deferred_lens_switch_pending_) {
            const uint64_t now_p = monotonic_ms();
            if (now_p >= deferred_switch_due_ms_) {
                poll_to_ms = 1;
            } else {
                const uint64_t rem_p = deferred_switch_due_ms_ - now_p;
                if (rem_p < static_cast<uint64_t>(poll_to_ms)) {
                    poll_to_ms = (rem_p < 5ULL) ? 5 : static_cast<int>(rem_p);
                }
            }
        }
        int pr = poll(pfds, 2 + kMaxClients, poll_to_ms);
        if (pr <= 0) continue;

        auto accept_client_from = [&](int lfd) {
            int cfd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd >= 0) {
                uid_t peer_uid = 0;
                pid_t peer_pid = 0;
                const bool is_borrow = (lfd == borrow_listen_fd);
                const int cred_rc = is_borrow
                    ? dijun_sc_check_peercred(cfd, borrow_uid_allowlist, 7, allow_self_uid ? 1 : 0, &peer_uid, &peer_pid)
                    : dijun_sc_check_peercred(cfd, uid_allowlist, 4, allow_self_uid ? 1 : 0, &peer_uid, &peer_pid);
                if (cred_rc != 0) {
                    close(cfd);
                } else {
                    bool placed = false;
                    for (size_t i = 0; i < kMaxClients; ++i) {
                        if (clients[i] < 0) {
                            clients[i] = cfd;
                            client_is_borrow[i] = is_borrow;
                            client_peer_uid[i] = peer_uid;
                            placed = true;
                            sync_client_count();
                            break;
                        }
                    }
                    if (!placed) close(cfd);
                }
            }
        };

        if (pfds[0].revents & POLLIN) accept_client_from(listen_fd);
        if (borrow_listen_fd >= 0 && (pfds[1 + kMaxClients].revents & POLLIN)) {
            accept_client_from(borrow_listen_fd);
        }

        for (size_t i = 0; i < kMaxClients; ++i) {
            int cfd = clients[i];
            if (cfd < 0) continue;
            if (pfds[1 + i].revents & (POLLHUP | POLLERR | POLLNVAL)) {
                OnClientClosed(cfd, clients);
                close(cfd);
                clients[i] = -1;
                client_is_borrow[i] = false;
                client_peer_uid[i] = static_cast<uid_t>(-1);
                sync_client_count();
                continue;
            }
            if (pfds[1 + i].revents & POLLIN) {
                struct dijun_sc_hdr40 hdr{};
                int rx_fds[DIJUN_SC_MAX_FDS];
                int rc = dijun_sc_recv(cfd, &hdr, payload, sizeof(payload), rx_fds, nullptr);
                if (rc == 0) {
                    if (client_is_borrow[i]) {
                        bool borrow_allowed = false;
                        bool borrow_noop_release = false;
                        if ((hdr.flags & DIJUN_SC_FLAG_PING) ||
                            hdr.opcode == DIJUN_CAM_OP_BORROW_FRAME ||
                            hdr.opcode == DIJUN_CAM_OP_PREWARM_PROVIDER) {
                            borrow_allowed = true;
                        } else if (client_peer_uid[i] != 1114u &&
                                   hdr.opcode == DIJUN_CAM_OP_ACQUIRE_SESSION &&
                                   hdr.payload_len >= sizeof(struct dijun_cam_acquire_req)) {
                            struct dijun_cam_acquire_req areq{};
                            memcpy(&areq, payload, sizeof(areq));
                            if (areq.route == DIJUN_CAM_ROUTE_A_SHARE) {
                                borrow_allowed = true;
                            }
                        } else if (client_peer_uid[i] != 1114u &&
                                   hdr.opcode == DIJUN_CAM_OP_RELEASE_SESSION &&
                                   cfd != owner_fd_ &&
                                   hdr.payload_len >= sizeof(struct dijun_cam_release_req)) {
                            struct dijun_cam_release_req rreq{};
                            memcpy(&rreq, payload, sizeof(rreq));
                            if (rreq.session_id == kAShareSessionToken) {
                                if (HasShareClientLocked(cfd)) {
                                    borrow_allowed = true;
                                } else {
                                    borrow_noop_release = true;
                                }
                            }
                        }
                        if (borrow_noop_release) {
                            dijun_close_fds(rx_fds, hdr.fd_count);
                            (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
                        } else if (!borrow_allowed) {
                            dijun_close_fds(rx_fds, hdr.fd_count);
                            (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
                        } else {
                            HandleFrame(cfd, clients, hdr, payload, rx_fds);
                        }
                    } else {
                        HandleFrame(cfd, clients, hdr, payload, rx_fds);
                    }
                } else if (rc != -EAGAIN && rc != -EINTR) {
                    OnClientClosed(cfd, clients);
                    close(cfd);
                    clients[i] = -1;
                    client_is_borrow[i] = false;
                    client_peer_uid[i] = static_cast<uid_t>(-1);
                    sync_client_count();
                }
            }
        }
    }

    for (size_t i = 0; i < kMaxClients; ++i) {
        if (clients[i] >= 0) {
            OnClientClosed(clients[i], clients);
            close(clients[i]);
            clients[i] = -1;
        }
    }
    __atomic_store_n(&active_client_count_, 0u, __ATOMIC_RELEASE);
    for (size_t i = 0; i < kMaxDpsJobs; ++i) {
        dps_jobs_[i].active = false;
        dps_jobs_[i].owner_fd = -1;
    }
    __atomic_store_n(&active_dps_jobs_cached_, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&deferred_idle_reclaim_pending_, 0, __ATOMIC_RELEASE);
    (void)ClearAllShareClientsLocked();
    ashare_lease_erase(this);
    owner_state_active_ = false;
    prelaunch_warmup_deadline_ms_ = 0ULL;
    eager_init_hold_until_first_client_ = false;
    CancelAndJoinAsyncAidlWarmupLocked();
    ReleaseIdleLeaseIfUnusedLocked();
    if (borrow_listen_fd >= 0) {
        close(borrow_listen_fd);
        if (borrow_sock_path[0]) (void)unlink(borrow_sock_path);
    }
    close(listen_fd);
    (void)unlink(sock_path);
    ResetCameraActiveRefs(true);
    MaybeCleanupTofWhenAllSessionsIdle("server_shutdown");
    if (lock_fd >= 0) {
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
    }
    return 0;
}
