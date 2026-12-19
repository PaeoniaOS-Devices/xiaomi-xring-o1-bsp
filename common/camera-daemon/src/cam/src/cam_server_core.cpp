/* SPDX-License-Identifier: Apache-2.0 */
#include "cam_server_core.h"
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
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#ifndef SYS_close_range
#if defined(__aarch64__) || defined(__x86_64__)
#define SYS_close_range 436
#endif
#endif

struct IspWorkerPlacementTag {};
inline void *operator new(size_t, void *p, IspWorkerPlacementTag) noexcept
{
    return p;
}

namespace {

/* OHOS_OP_MODE_SLOW_MOTION(6) and OHOS_OP_MODE_HIGH_FRAME_RATE(13, camera v1_3/Types.idl:72) */
constexpr bool is_slowmo_or_hfr_mode(uint32_t op_mode) noexcept
{
    return op_mode == 6u || op_mode == 13u;
}

constexpr bool is_worker_rpc_fatal_transport_err(int rc) noexcept
{
    return rc == -ETIMEDOUT || rc == -ECONNRESET || rc == -EPIPE || rc == -ENOTCONN;
}

int resolve_worker_rpc_timeout_ms(const char *env_name, int default_ms, int min_ms, int max_ms) noexcept
{
    const char *v = getenv(env_name);
    if (v && v[0]) {
        char *endp = nullptr;
        long parsed = strtol(v, &endp, 10);
        if (endp && endp != v && *endp == '\0' && parsed >= min_ms && parsed <= max_ms) {
            return static_cast<int>(parsed);
        }
    }
    return default_ms;
}

uint64_t resolve_rpc_wd_u64_ms(const char *env_name, uint64_t default_ms, uint64_t min_ms, uint64_t max_ms) noexcept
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

/* S2-W2 Route A-Share idle on-demand hardware ISP lease + HMOS_A passive live-frame tap
 * (zero ABI change to cam_server_core.h):
 * - Isolated worker mode: kAShareIdleReleaseMs=95ms + <=25ms RunLoop poll + <=25ms STOP_STREAM
 *   + direct SIGKILL+waitpid(0) (zero spin loops) <= 145ms < 200ms hard cap; preemption <= 15ms < 50ms.
 * - Direct HW mode: bounded deadline stop task (<=25ms preempt / <=35ms release) using CLOCK_MONOTONIC
 *   condvar so default 1200ms HAL teardown can NEVER stall RunLoop past 50ms/200ms; fails closed (-EBUSY).
 * - While HMOS_A is active, A_SHARE NEVER calls RenderOrCaptureFrame/ConfigureStream; it copies exclusively
 *   from HmosLiveFrameTap (zero HW stream disruption or sensor switching, strict even NV12 geometry). */
constexpr uint64_t kAShareIdleReleaseMs       = 95ULL;
constexpr uint64_t kAShareDirectPreemptMs     = 25ULL;
constexpr uint64_t kAShareDirectReleaseMs     = 35ULL;
constexpr uint64_t kAShareHmosTapFreshMs      = 500ULL;
constexpr uint64_t kAShareSessionToken     = 0x43414D5348415245ULL;
constexpr uint32_t kAShareBorrowHwMetaMagic = 0x4D455441u; /* 'META' */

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
    uint32_t worker_generation;
    int      runloop_listen_fd;
    const int *runloop_clients;
    size_t   runloop_max_clients;
};

struct HmosLiveFrameTap {
    bool     valid;
    uint32_t sensor_id;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint64_t captured_ms;
    Os4HalBridge::dijun_hw_result_meta hwm;
    uint8_t *pixels;
    size_t   pixels_cap;
    size_t   pixels_len;
};

struct AShareDirectStopTask {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool            inited;
    bool            thread_created;
    bool            running;
    bool            done;
    bool            ok;
    bool            timed_out;
    bool            permanent_failed;
    pthread_t       tid;
    Os4HalBridge   *bridge;
};

struct AShareIdleHwLeaseSlot {
    const DijunCamServerCore *owner;
    AShareIdleHwLease         lease;
    HmosLiveFrameTap          hmos_tap;
    AShareDirectStopTask      direct_stop;
};

pthread_mutex_t g_ashare_lease_mu = PTHREAD_MUTEX_INITIALIZER;
AShareIdleHwLeaseSlot g_ashare_leases[16]{};

struct timespec ashare_mono_deadline_ms(uint64_t add_ms) noexcept
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const uint64_t ns_total = static_cast<uint64_t>(ts.tv_nsec) + (add_ms % 1000ULL) * 1000000ULL;
    ts.tv_sec += static_cast<time_t>(add_ms / 1000ULL + ns_total / 1000000000ULL);
    ts.tv_nsec = static_cast<long>(ns_total % 1000000000ULL);
    return ts;
}

void *ashare_direct_stop_worker_fn(void *arg)
{
    auto *task = static_cast<AShareDirectStopTask *>(arg);
    Os4HalBridge *br = task->bridge;
    bool ok = false;
    bool td_to = false;
    if (br) {
        const uint64_t to_before = br->hw_diag().hw_teardown_timeouts;
        br->StopStream();
        br->ClearLastValidFrame();
        const struct dijun_os4_hw_diag d_after = br->hw_diag();
        td_to = (d_after.hw_teardown_timeouts != to_before);
        ok = (!td_to && d_after.stream_configured == 0u);
    }
    pthread_mutex_lock(&task->mu);
    task->ok = ok;
    task->timed_out = td_to;
    task->permanent_failed = !ok;
    task->running = false;
    task->done = true;
    pthread_cond_broadcast(&task->cv);
    pthread_mutex_unlock(&task->mu);
    return nullptr;
}

AShareDirectStopTask *ashare_get_or_init_direct_stop_task(const DijunCamServerCore *owner) noexcept
{
    if (!owner) return nullptr;
    AShareDirectStopTask *out = nullptr;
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
    if (idx == sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0]) &&
        free_idx < sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0])) {
        idx = free_idx;
        g_ashare_leases[idx].owner = owner;
        g_ashare_leases[idx].lease.runloop_listen_fd = -1;
    }
    if (idx < sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0])) {
        AShareDirectStopTask &t = g_ashare_leases[idx].direct_stop;
        if (!t.inited) {
            pthread_mutex_init(&t.mu, nullptr);
            pthread_condattr_t cattr;
            pthread_condattr_init(&cattr);
            (void)pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
            pthread_cond_init(&t.cv, &cattr);
            pthread_condattr_destroy(&cattr);
            t.inited = true;
            t.thread_created = false;
            t.running = false;
            t.done = false;
            t.ok = false;
            t.timed_out = false;
            t.permanent_failed = false;
            t.bridge = nullptr;
        }
        out = &t;
    }
    pthread_mutex_unlock(&g_ashare_lease_mu);
    return out;
}

/* Non-blocking poll/reap of any in-flight direct StopStream worker thread.
 * Returns true if a direct stop task exists/was reaped, setting out_running & out_ok. */
bool ashare_direct_stop_poll_nonblock(
    const DijunCamServerCore *owner,
    bool *out_running,
    bool *out_ok,
    bool *out_permanent_failed) noexcept
{
    if (out_running) *out_running = false;
    if (out_ok) *out_ok = false;
    if (out_permanent_failed) *out_permanent_failed = false;
    AShareDirectStopTask *task = ashare_get_or_init_direct_stop_task(owner);
    if (!task) return false;

    pthread_t join_tid{};
    bool need_join = false;
    bool running = false;
    bool done = false;
    bool ok = false;
    bool perm_fail = false;

    pthread_mutex_lock(&task->mu);
    running = task->running;
    done = task->done;
    ok = task->ok;
    perm_fail = task->permanent_failed;
    if (task->thread_created && !task->running) {
        join_tid = task->tid;
        task->thread_created = false;
        need_join = true;
    }
    if (done && !running && ok) {
        task->done = false;
        task->ok = false;
        task->timed_out = false;
        task->permanent_failed = false;
    }
    pthread_mutex_unlock(&task->mu);

    if (need_join) {
        (void)pthread_join(join_tid, nullptr);
    }
    if (out_running) *out_running = running;
    if (out_ok) *out_ok = (done && ok);
    if (out_permanent_failed) *out_permanent_failed = (done && perm_fail);
    return (running || done);
}

/* Fast lock-safe check (never touches hal_bridge_.hw_lock_): returns true while a background
 * direct StopStream is still draining OR after a real HAL teardown timeout permanently latched. */
bool ashare_direct_stop_is_blocked(
    const DijunCamServerCore *owner,
    bool *out_running,
    bool *out_perm_failed) noexcept
{
    bool running = false;
    bool ok = false;
    bool perm_fail = false;
    (void)ashare_direct_stop_poll_nonblock(owner, &running, &ok, &perm_fail);
    if (out_running) *out_running = running;
    if (out_perm_failed) *out_perm_failed = perm_fail;
    return (running || perm_fail);
}

/* Permanently latch a direct-mode HAL teardown failure until this DijunCamServerCore instance
 * is destroyed & recreated (prevents a second StopStream no-op or ReleaseIspForRouteB UAF). */
void ashare_direct_stop_latch_permanent_failure(const DijunCamServerCore *owner) noexcept
{
    AShareDirectStopTask *task = ashare_get_or_init_direct_stop_task(owner);
    if (!task) return;
    pthread_mutex_lock(&task->mu);
    task->done = true;
    task->ok = false;
    task->timed_out = true;
    task->permanent_failed = true;
    pthread_mutex_unlock(&task->mu);
}

/* Hard-deadline direct-mode StopStream (no setenv(), 100% TSan safe).
 * Guarantees caller NEVER blocks past budget_ms even under default 1200ms HAL teardown hang.
 * Once a real HAL teardown failure occurs (permanent_failed == true), it stays irreversibly latched:
 * NEVER retries StopStream and NEVER returns true until this server instance is destroyed. */
bool ashare_stop_direct_hw_bounded(
    const DijunCamServerCore *owner,
    Os4HalBridge &br,
    uint64_t budget_ms,
    bool *out_timed_out) noexcept
{
    if (out_timed_out) *out_timed_out = false;
    AShareDirectStopTask *task = ashare_get_or_init_direct_stop_task(owner);
    if (!task) return false;

    pthread_mutex_lock(&task->mu);
    if (task->permanent_failed) {
        pthread_t jt{};
        bool need_join = false;
        if (task->thread_created && !task->running) {
            jt = task->tid;
            task->thread_created = false;
            need_join = true;
        }
        pthread_mutex_unlock(&task->mu);
        if (need_join) {
            (void)pthread_join(jt, nullptr);
        }
        if (out_timed_out) *out_timed_out = true;
        return false;
    }

    if (task->thread_created && !task->running) {
        pthread_t jt = task->tid;
        task->thread_created = false;
        const bool prev_done = task->done;
        const bool prev_ok = task->ok;
        if (prev_done && prev_ok) {
            task->done = false;
            task->ok = false;
            task->timed_out = false;
        }
        pthread_mutex_unlock(&task->mu);
        (void)pthread_join(jt, nullptr);
        if (prev_done && prev_ok) {
            return true;
        }
        pthread_mutex_lock(&task->mu);
        if (task->permanent_failed) {
            pthread_mutex_unlock(&task->mu);
            if (out_timed_out) *out_timed_out = true;
            return false;
        }
    }

    if (!task->running) {
        task->bridge = &br;
        task->running = true;
        task->done = false;
        task->ok = false;
        task->timed_out = false;
        if (pthread_create(&task->tid, nullptr, ashare_direct_stop_worker_fn, task) != 0) {
            task->running = false;
            task->thread_created = false;
            pthread_mutex_unlock(&task->mu);
            return false;
        }
        task->thread_created = true;
    }

    const struct timespec dl = ashare_mono_deadline_ms(budget_ms);
    int wrc = 0;
    while (task->running && wrc != ETIMEDOUT) {
        wrc = pthread_cond_timedwait(&task->cv, &task->mu, &dl);
        if (wrc != 0 && wrc != EINTR && wrc != ETIMEDOUT) {
            break;
        }
    }

    if (task->running) {
        pthread_mutex_unlock(&task->mu);
        if (out_timed_out) *out_timed_out = true;
        return false;
    }

    pthread_t jt{};
    bool need_join = false;
    if (task->thread_created) {
        jt = task->tid;
        task->thread_created = false;
        need_join = true;
    }
    const bool ok = task->ok;
    const bool td_to = task->timed_out;
    if (ok) {
        task->done = false;
        task->ok = false;
        task->timed_out = false;
    }
    pthread_mutex_unlock(&task->mu);

    if (need_join) {
        (void)pthread_join(jt, nullptr);
    }
    if (out_timed_out) *out_timed_out = td_to;
    return ok;
}

AShareIdleHwLease ashare_lease_get(const DijunCamServerCore *owner) noexcept
{
    AShareIdleHwLease out{};
    out.runloop_listen_fd = -1;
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

void ashare_set_runloop_watch(const DijunCamServerCore *owner, int listen_fd, const int *clients, size_t max_clients) noexcept
{
    if (!owner) return;
    AShareIdleHwLease cur = ashare_lease_get(owner);
    cur.runloop_listen_fd = listen_fd;
    cur.runloop_clients = clients;
    cur.runloop_max_clients = max_clients;
    ashare_lease_set(owner, cur);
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
    const Os4HalBridge::dijun_hw_result_meta &hwm,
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
        g_ashare_leases[idx].lease.runloop_listen_fd = -1;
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
    Os4HalBridge::dijun_hw_result_meta *out_hwm) noexcept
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
                if (ok && out_hwm) {
                    *out_hwm = tap.hwm;
                }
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
    pthread_t join_tid{};
    bool need_join = false;
    AShareDirectStopTask *task = nullptr;

    pthread_mutex_lock(&g_ashare_lease_mu);
    for (size_t i = 0; i < sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0]); ++i) {
        if (g_ashare_leases[i].owner == owner) {
            if (g_ashare_leases[i].direct_stop.inited) {
                task = &g_ashare_leases[i].direct_stop;
                pthread_mutex_lock(&task->mu);
                if (task->thread_created) {
                    join_tid = task->tid;
                    task->thread_created = false;
                    need_join = true;
                }
                pthread_mutex_unlock(&task->mu);
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_ashare_lease_mu);

    if (need_join) {
        (void)pthread_join(join_tid, nullptr);
    }

    pthread_mutex_lock(&g_ashare_lease_mu);
    for (size_t i = 0; i < sizeof(g_ashare_leases) / sizeof(g_ashare_leases[0]); ++i) {
        if (g_ashare_leases[i].owner == owner) {
            if (g_ashare_leases[i].direct_stop.inited) {
                pthread_cond_destroy(&g_ashare_leases[i].direct_stop.cv);
                pthread_mutex_destroy(&g_ashare_leases[i].direct_stop.mu);
                g_ashare_leases[i].direct_stop = AShareDirectStopTask{};
            }
            free(g_ashare_leases[i].hmos_tap.pixels);
            g_ashare_leases[i].hmos_tap = HmosLiveFrameTap{};
            g_ashare_leases[i].owner = nullptr;
            g_ashare_leases[i].lease = AShareIdleHwLease{};
            g_ashare_leases[i].lease.runloop_listen_fd = -1;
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
    s.operation_mode = 0u; /* Strictly standard linear preview (never touches slowmo / night / HFR modes) */
    return s;
}

void ashare_fill_hw_meta_tail(
    const Os4HalBridge::dijun_hw_result_meta &hwm,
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
    pfd.revents = 0;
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
    return resolve_rpc_wd_u64_ms("DIJUN_CAM_ZOOM_DEBOUNCE_MS", 200ULL, 20ULL, 1000ULL);
}

uint64_t resolve_relay_max_age_ms() noexcept
{
    return resolve_rpc_wd_u64_ms("DIJUN_CAM_RELAY_MAX_AGE_MS", 1500ULL, 50ULL, 5000ULL);
}

uint32_t resolve_prewarm_wait_ms() noexcept
{
    return static_cast<uint32_t>(resolve_rpc_wd_u64_ms("DIJUN_CAM_PREWARM_WAIT_MS", 150ULL, 20ULL, 450ULL));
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

enum IspWorkerOpcode : uint16_t {
    DIJUN_ISP_WKR_EVT_READY        = 0xF001u,
    DIJUN_ISP_WKR_EVT_STAGE        = 0xF002u,
    DIJUN_ISP_WKR_OP_CONFIGURE     = 0xF010u,
    DIJUN_ISP_WKR_OP_UPDATE_SET    = 0xF011u,
    DIJUN_ISP_WKR_OP_STOP_STREAM   = 0xF012u,
    DIJUN_ISP_WKR_OP_RENDER_FRAME  = 0xF013u,
    DIJUN_ISP_WKR_OP_CAPTURE_STILL = 0xF014u,
    DIJUN_ISP_WKR_OP_QUERY_DIAG    = 0xF015u,
    DIJUN_ISP_WKR_OP_CAPTURE_RAW16 = 0xF016u,
    DIJUN_ISP_WKR_OP_REFRESH_SENSOR = 0xF017u,
    DIJUN_ISP_WKR_EVT_CANCEL_NIGHT  = 0xF01Eu,
    DIJUN_ISP_WKR_OP_YIELD_EXIT     = 0xF01Fu,
};

struct IspWorkerStageMsg {
    uint32_t stage;      /* 1=preflight_start, 2=preflight_pass, 3=preflight_fail, 4=main_init_start */
    int32_t  rc;
    uint32_t hw_cams;
    uint32_t reserved;
    uint64_t elapsed_ms;
    char     reason[64];
};

const char *reprobe_trigger_to_str(DijunCamServerCore::ReprobeTrigger t) noexcept
{
    switch (t) {
    case DijunCamServerCore::ReprobeTrigger::kClientAcquire:
        return "client_acquire";
    case DijunCamServerCore::ReprobeTrigger::kClientEnum:
        return "client_enum";
    case DijunCamServerCore::ReprobeTrigger::kSensorReady:
        return "sensor_ready";
    case DijunCamServerCore::ReprobeTrigger::kPeriodicTick:
    default:
        return "backoff";
    }
}

const char *worker_state_to_str(int32_t st) noexcept
{
    switch (st) {
    case 0: return "idle";
    case 1: return "starting";
    case 2: return "ready";
    case 3: return "degraded";
    case 4: return "yielded_route_b";
    case 5: return "reap_pending";
    default: return "unknown";
    }
}

const char *init_phase_to_str(uint32_t ph) noexcept
{
    switch (ph) {
    case 1u: return "preflight";
    case 2u: return "main_init";
    case 3u: return "done";
    case 0u:
    default: return "none";
    }
}

struct IspWorkerReadyMsg {
    uint32_t failed_sensor_mask;
    struct dijun_os4_hal_status status;
    struct dijun_os4_hw_diag hw_diag;
};

struct IspWorkerConfigReq {
    uint32_t sensor_id;
    uint32_t preview_w;
    uint32_t preview_h;
    uint32_t preview_fmt;
    uint32_t capture_w;
    uint32_t capture_h;
    uint32_t rel_zoom_x100;
    uint32_t sat_smooth_frames;
    uint8_t  ois_on;
    uint8_t  sat_from_sid;
    uint8_t  sat_to_sid;
    uint8_t  prewarm_first_frame;
    struct dijun_cam_settings settings;
};

struct IspWorkerSettingsReq {
    struct dijun_cam_settings settings;
    uint32_t rel_zoom_x100;
    uint32_t sat_smooth_frames;
    uint8_t  ois_on;
    uint8_t  update_fps;
    uint8_t  sat_from_sid;
    uint8_t  sat_to_sid;
};

struct IspWorkerStateResp {
    int32_t  rc;
    uint32_t failed_sensor_mask;
    struct dijun_os4_hal_status status;
    struct dijun_os4_hw_diag hw_diag;
};

struct IspWorkerRenderReq {
    struct dijun_isp_render_params params;
    uint32_t buf_bytes;
    uint32_t rel_zoom_x100;
    uint8_t  sync_zoom_ois;
    uint8_t  ois_on;
    uint8_t  video_stab_mode;
    uint8_t  reserved_z;
};

struct IspWorkerRenderResp {
    int32_t  rrc;
    uint32_t failed_sensor_mask;
    Os4HalBridge::dijun_hw_result_meta hwm;
    struct dijun_os4_hw_diag hw_diag;
};

struct IspWorkerStillReq {
    struct dijun_isp_render_params params;
    uint32_t flash_flags;
    uint32_t buf_bytes;
};

struct IspWorkerStillResp {
    int32_t  rrc;
    Os4HalBridge::dijun_flash_converge_stats fstats;
    Os4HalBridge::dijun_hw_result_meta hwm;
    struct dijun_os4_hw_diag hw_diag;
};

struct IspWorkerRaw16Req {
    struct dijun_isp_render_params params;
    uint32_t dst_stride_bytes;
    uint32_t buf_bytes;
};

struct IspWorkerRaw16Resp {
    int32_t  rrc;
    uint32_t out_width;
    uint32_t out_height;
    uint8_t  out_cfa_pattern;
    uint8_t  cc_gains_valid;
    uint8_t  pad[2];
    float    cc_gains[4];
    Os4HalBridge::dijun_flash_converge_stats fstats;
    Os4HalBridge::dijun_hw_result_meta hwm;
    struct dijun_os4_hw_diag hw_diag;
};

[[noreturn]] void isp_worker_raw_exit(int code)
{
    for (;;) {
        syscall(SYS_exit_group, code);
    }
}

void isp_worker_sigterm_fast_exit(int)
{
    isp_worker_raw_exit(0);
}

uint32_t collect_bridge_failed_mask(const Os4HalBridge &br)
{
    uint32_t mask = 0u;
    for (uint32_t i = 0u; i < DIJUN_CAM_MAX_SENSORS; ++i) {
        if (br.IsSensorFailed(i)) {
            mask |= (1u << i);
        }
    }
    return mask;
}

uint64_t monotonic_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000ULL);
}

uint64_t monotonic_ns()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

static constexpr uint64_t kWorkerSigkillReapBudgetMs = 80ULL;

#if defined(DIJUN_HOST_UNITTEST)
static pthread_mutex_t g_test_reap_hooks_mu = PTHREAD_MUTEX_INITIALIZER;
static DijunCamServerCore::TestWorkerReapHooks g_test_reap_hooks{};
static bool g_test_reap_hooks_installed = false;
#endif

static uint64_t resolve_worker_reap_budget_ms() noexcept
{
#if defined(DIJUN_HOST_UNITTEST)
    pthread_mutex_lock(&g_test_reap_hooks_mu);
    const bool has_h = g_test_reap_hooks_installed;
    const uint64_t h_ms = g_test_reap_hooks.reap_budget_ms;
    pthread_mutex_unlock(&g_test_reap_hooks_mu);
    if (has_h && h_ms > 0ULL) {
        return h_ms;
    }
#endif
    const char *env = getenv("DIJUN_CAM_WORKER_REAP_BUDGET_MS");
    if (env && env[0]) {
        char *endp = nullptr;
        unsigned long long v = strtoull(env, &endp, 10);
        if (endp && endp != env && *endp == '\0') {
            if (v < 5ULL) v = 5ULL;
            if (v > 2000ULL) v = 2000ULL;
            return static_cast<uint64_t>(v);
        }
    }
    return kWorkerSigkillReapBudgetMs;
}

static pid_t worker_waitpid_wnohang(pid_t pid, int *out_ws) noexcept
{
#if defined(DIJUN_HOST_UNITTEST)
    pthread_mutex_lock(&g_test_reap_hooks_mu);
    auto fn = g_test_reap_hooks_installed ? g_test_reap_hooks.waitpid_fn : nullptr;
    void *ctx = g_test_reap_hooks.ctx;
    pthread_mutex_unlock(&g_test_reap_hooks_mu);
    if (fn) {
        return fn(pid, out_ws, WNOHANG, ctx);
    }
#endif
    pid_t wr = 0;
    do {
        wr = waitpid(pid, out_ws, WNOHANG);
    } while (wr < 0 && errno == EINTR);
    return wr;
}

static int worker_send_signal(pid_t pid, int sig) noexcept
{
#if defined(DIJUN_HOST_UNITTEST)
    pthread_mutex_lock(&g_test_reap_hooks_mu);
    auto fn = g_test_reap_hooks_installed ? g_test_reap_hooks.kill_fn : nullptr;
    void *ctx = g_test_reap_hooks.ctx;
    pthread_mutex_unlock(&g_test_reap_hooks_mu);
    if (fn) {
        return fn(pid, sig, ctx);
    }
#endif
    return kill(pid, sig);
}

/* Bounded SIGKILL + WNOHANG poll reap (P1-11):
 * Returns true iff target_pid is confirmed exited/reaped (wr == target_pid or ECHILD).
 * Returns false if still unreaped after budget_ms (e.g. D-state wedged kernel ioctl),
 * so caller marks worker_reap_pending_pid_ and forbids respawning until confirmed exited. */
static bool bounded_sigkill_and_poll_reap(
    pid_t target_pid,
    uint64_t budget_ms,
    bool *out_sent_sigkill,
    int *out_wstatus) noexcept
{
    if (out_sent_sigkill) *out_sent_sigkill = false;
    if (out_wstatus) *out_wstatus = 0;
    if (target_pid <= 1) {
        return true;
    }

    int ws = 0;
    pid_t wr = worker_waitpid_wnohang(target_pid, &ws);
    if (wr == target_pid || (wr < 0 && errno == ECHILD)) {
        if (out_wstatus) *out_wstatus = ws;
        return true;
    }

    (void)worker_send_signal(target_pid, SIGKILL);
    if (out_sent_sigkill) *out_sent_sigkill = true;

    const uint64_t deadline_ms = monotonic_ms() + budget_ms;
    for (;;) {
        wr = worker_waitpid_wnohang(target_pid, &ws);
        if (wr == target_pid || (wr < 0 && errno == ECHILD)) {
            if (out_wstatus) *out_wstatus = ws;
            return true;
        }
        if (monotonic_ms() >= deadline_ms) {
            return false;
        }
        usleep(1000);
    }
}

/* Preemptible, strictly bounded worker RPC exclusively for Route A-Share idle HW lease:
 * - Polls worker_sock_fd alongside primary listen_fd and all non-share client fds every <=5ms.
 * - Immediately returns -ECANCELED if any high-priority (HMOS_A/ANCO_B) arrival is detected.
 * - Never blocks beyond max_wait_ms and never mutates HMOS_A watchdog counters. */
int ashare_worker_rpc_preemptible(
    int worker_sock_fd,
    uint32_t &seq_gen,
    uint16_t opcode,
    const void *req_payload,
    uint32_t req_len,
    const int *tx_fds,
    uint16_t tx_fd_count,
    void *resp_payload,
    size_t resp_cap,
    int max_wait_ms,
    bool watch_high_prio,
    int listen_fd,
    const int *clients,
    const int *share_fds,
    size_t max_clients) noexcept
{
    if (worker_sock_fd < 0) return -ENOTCONN;

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = opcode;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.fd_count = tx_fd_count;
    hdr.seq_id = seq_gen++;
    hdr.payload_len = req_len;

    int no_fds[1] = {-1};
    const int *send_fds = (tx_fd_count > 0u && tx_fds) ? tx_fds : no_fds;
    int src = dijun_sc_send(worker_sock_fd, &hdr, req_payload, send_fds, 0);
    if (src != 0) return src;

    uint8_t scratch[2048];
    const uint64_t t0 = monotonic_ms();
    const uint64_t budget = (max_wait_ms > 0) ? static_cast<uint64_t>(max_wait_ms) : 25ULL;

    while (true) {
        const uint64_t now = monotonic_ms();
        if (now >= t0 + budget) {
            return -ETIMEDOUT;
        }
        int step = static_cast<int>((t0 + budget) - now);
        if (step > 5) step = 5;

        struct pollfd pfds[2 + 32]{};
        nfds_t nfds = 0u;
        pfds[nfds].fd = worker_sock_fd;
        pfds[nfds].events = POLLIN;
        ++nfds;

        if (watch_high_prio) {
            if (listen_fd >= 0 && nfds < (sizeof(pfds) / sizeof(pfds[0]))) {
                pfds[nfds].fd = listen_fd;
                pfds[nfds].events = POLLIN;
                ++nfds;
            }
            if (clients && max_clients > 0u) {
                for (size_t i = 0; i < max_clients && nfds < (sizeof(pfds) / sizeof(pfds[0])); ++i) {
                    const int c = clients[i];
                    if (c < 0) continue;
                    bool is_share = false;
                    if (share_fds) {
                        for (size_t j = 0; j < max_clients; ++j) {
                            if (share_fds[j] == c) {
                                is_share = true;
                                break;
                            }
                        }
                    }
                    if (!is_share) {
                        pfds[nfds].fd = c;
                        pfds[nfds].events = POLLIN;
                        ++nfds;
                    }
                }
            }
        }

        int pr = poll(pfds, nfds, step);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (pr == 0) continue;

        /* High-priority arrival on listen_fd or non-share client -> abort A_SHARE immediately (<5ms) */
        for (nfds_t k = 1u; k < nfds; ++k) {
            if (pfds[k].revents & POLLIN) {
                return -ECANCELED;
            }
        }

        if (pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) {
            return -ECONNRESET;
        }
        if (pfds[0].revents & POLLIN) {
            struct dijun_sc_hdr40 rhdr{};
            int rx_fds[DIJUN_SC_MAX_FDS];
            int rrc = dijun_sc_recv(worker_sock_fd, &rhdr, scratch, sizeof(scratch), rx_fds, nullptr);
            dijun_close_fds(rx_fds, rhdr.fd_count);
            if (rrc != 0) return rrc;
            if ((rhdr.flags & DIJUN_SC_FLAG_EVT) != 0u ||
                rhdr.opcode == DIJUN_ISP_WKR_EVT_STAGE ||
                rhdr.opcode == DIJUN_ISP_WKR_EVT_READY) {
                continue;
            }
            if (rhdr.opcode == opcode && rhdr.seq_id == hdr.seq_id) {
                if (rhdr.status != 0) return rhdr.status;
                if (resp_payload && resp_cap > 0u) {
                    const size_t ncopy = (rhdr.payload_len < resp_cap) ? rhdr.payload_len : resp_cap;
                    if (ncopy > 0u) memcpy(resp_payload, scratch, ncopy);
                }
                return 0;
            }
        }
    }
}

/* Bounded SIGKILL + WNOHANG poll reap for an already hung or preempted A_SHARE ISP worker (P1-11):
 * Eliminates unbounded blocking waitpid(0) hangs when a wedged worker is stuck in D-state.
 * Returns true iff old PID was confirmed reaped; otherwise records worker_reap_pending_pid
 * and marks worker_state=5 (reap_pending) to block any new hardware worker respawn. */
bool ashare_force_sigkill_and_reap_now(
    int &worker_sock_fd,
    pid_t &worker_pid,
    pid_t &worker_reap_pending_pid,
    uint64_t &worker_reap_pending_since_ms,
    uint32_t &worker_reap_timeouts,
    pthread_mutex_t &reprobe_mu,
    int &worker_state,
    bool &ondemand_active) noexcept
{
    if (worker_sock_fd >= 0) {
        close(worker_sock_fd);
        worker_sock_fd = -1;
    }
    pthread_mutex_lock(&reprobe_mu);
    const pid_t target_pid = worker_pid;
    worker_pid = -1;
    ondemand_active = false;
    pthread_mutex_unlock(&reprobe_mu);

    bool reaped = true;
    if (target_pid > 1) {
        reaped = bounded_sigkill_and_poll_reap(
            target_pid, resolve_worker_reap_budget_ms(), nullptr, nullptr);
    }

    pthread_mutex_lock(&reprobe_mu);
    if (reaped) {
        if (worker_reap_pending_pid == target_pid) {
            worker_reap_pending_pid = -1;
            worker_reap_pending_since_ms = 0ULL;
        }
        if (worker_reap_pending_pid <= 1) {
            worker_state = 0;
        }
    } else {
        worker_reap_pending_pid = target_pid;
        worker_reap_pending_since_ms = monotonic_ms();
        ++worker_reap_timeouts;
        worker_state = 5; /* reap_pending */
    }
    pthread_mutex_unlock(&reprobe_mu);
    return reaped;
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

int create_signaled_fence_fd()
{
    return eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
}

int create_memfd_sized(const char *name, size_t bytes)
{
    int mfd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    if (mfd < 0) {
        return -errno;
    }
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

    uint8_t *AllocAnon(size_t len)
    {
        Reset();
        if (len == 0) {
            return nullptr;
        }
        void *p = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            return nullptr;
        }
        ptr_ = static_cast<uint8_t *>(p);
        len_ = len;
        return ptr_;
    }

    uint8_t *MapFd(int fd, size_t len)
    {
        Reset();
        if (fd < 0 || len == 0) {
            return nullptr;
        }
        void *p = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) {
            return nullptr;
        }
        ptr_ = static_cast<uint8_t *>(p);
        len_ = len;
        return ptr_;
    }

    void Reset()
    {
        if (ptr_ && len_ > 0) {
            munmap(ptr_, len_);
        }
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
        if (fd_ >= 0 && fd_ != new_fd) {
            close(fd_);
        }
        fd_ = new_fd;
    }

    int Release()
    {
        const int old = fd_;
        fd_ = -1;
        return old;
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
        if (!c) {
            return false;
        }
        if (c->AcquireCameraActiveRef() == 0u) {
            return false;
        }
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
        if (sensors[i].online) {
            mask |= (1u << i);
        }
    }
    return mask;
}

/* Async-signal-safe 4-slot path ring for /data/vendor/dijun/camera_active.state */
pthread_mutex_t g_sig_cam_active_pub_mu = PTHREAD_MUTEX_INITIALIZER;
char            g_sig_cam_active_paths[4][256]{};
uint32_t        g_sig_cam_active_slot = 0u;
uint32_t        g_sig_cam_active_dirty = 0u;
uint32_t        g_sig_cam_active_clear_gen = 0u;
uint32_t        g_sig_cam_active_fork_depth = 0u;
int32_t         g_sig_cam_active_guard_pid = 0;

struct ScopedForkSigGuard {
    bool armed = false;
    ScopedForkSigGuard() noexcept
    {
        __atomic_store_n(&g_sig_cam_active_guard_pid, static_cast<int32_t>(getpid()), __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_sig_cam_active_fork_depth, 1u, __ATOMIC_ACQ_REL);
        armed = true;
    }
    void DisarmInParent() noexcept
    {
        if (armed) {
            armed = false;
            (void)__atomic_fetch_sub(&g_sig_cam_active_fork_depth, 1u, __ATOMIC_ACQ_REL);
        }
    }
    void MarkChild() noexcept
    {
        /* Child retains parent's guard_pid & fork_depth>=1 (COW) so even an immediate
         * SIGTERM prior to MarkChild() or execv() never clears the parent's state file. */
        armed = false;
        __atomic_store_n(&g_sig_cam_active_dirty, 0u, __ATOMIC_RELEASE);
    }
    ~ScopedForkSigGuard() noexcept { DisarmInParent(); }
};

void publish_sig_cam_active_path(const char *path) noexcept
{
    if (!path || path[0] != '/') {
        return;
    }
    const size_t plen = strnlen(path, 256u);
    if (plen < 2u || plen >= 256u) {
        return;
    }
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

} // namespace

const char *DijunCamServerCore::ResolveCameraActiveStatePath() noexcept
{
    const char *env_p = getenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
    if (env_p && env_p[0] != '\0') {
        return env_p;
    }
#if defined(DIJUN_HOST_UNITTEST)
    /* Keep host unit tests isolated from host filesystem unless explicitly opted in via env. */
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

const char *DijunCamServerCore::ResolveSensorSocketPath() noexcept
{
    const char *env_p = getenv("DIJUN_SENSOR_SOCKET_PATH");
    if (env_p && env_p[0] != '\0') {
        if (strcmp(env_p, "0") == 0 || strcmp(env_p, "off") == 0 || strcmp(env_p, "none") == 0) {
            return nullptr;
        }
        return env_p;
    }
#if defined(DIJUN_HOST_UNITTEST)
    return nullptr;
#else
    return kDefaultSensorSocketPath;
#endif
}

uint64_t DijunCamServerCore::ResolveOnDemandReprobeCooldownMs() noexcept
{
    const char *env_ms = getenv("DIJUN_CAM_REPROBE_COOLDOWN_MS");
    if (env_ms && env_ms[0] != '\0') {
        char *endp = nullptr;
        errno = 0;
        unsigned long long v = strtoull(env_ms, &endp, 10);
        if (errno == 0 && endp != env_ms && *endp == '\0') {
#if defined(DIJUN_HOST_UNITTEST)
            constexpr unsigned long long kMinMs = 20ULL;
#else
            constexpr unsigned long long kMinMs = 1000ULL;
#endif
            if (v >= kMinMs && v <= 300000ULL) {
                return static_cast<uint64_t>(v);
            }
        }
    }
    return kDefaultOnDemandReprobeCooldownMs;
}

uint64_t DijunCamServerCore::CalcStageWatchdogBudgetMs(uint64_t probe_timeout_ms) noexcept
{
    return (probe_timeout_ms > UINT64_MAX - kStageWatchdogGraceMs)
               ? UINT64_MAX
               : (probe_timeout_ms + kStageWatchdogGraceMs);
}

uint64_t DijunCamServerCore::CalcTotalWatchdogBudgetMs(
    uint64_t probe_timeout_ms,
    bool skip_preflight) noexcept
{
    const uint64_t stage = CalcStageWatchdogBudgetMs(probe_timeout_ms);
    if (skip_preflight) {
        return stage;
    }
    return (stage > UINT64_MAX / 2ULL) ? UINT64_MAX : (2ULL * stage);
}

bool DijunCamServerCore::AtomicWriteReadOnlyFile0644(
    const char *path,
    const char *data,
    size_t len,
    int *out_errno) noexcept
{
    return Os4HalBridge::AtomicWriteReadOnlyFile0644(path, data, len, out_errno);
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
    if (__atomic_load_n(&g_sig_cam_active_fork_depth, __ATOMIC_ACQUIRE) != 0u) {
        const int32_t gpid = __atomic_load_n(&g_sig_cam_active_guard_pid, __ATOMIC_ACQUIRE);
        if (gpid > 0 && gpid != static_cast<int32_t>(getpid())) {
            errno = saved_errno;
            return;
        }
    }
    __atomic_fetch_add(&g_sig_cam_active_clear_gen, 1u, __ATOMIC_ACQ_REL);
    const uint32_t prev_dirty = __atomic_exchange_n(&g_sig_cam_active_dirty, 0u, __ATOMIC_ACQ_REL);
    if (prev_dirty != 0u) {
        const uint32_t slot = __atomic_load_n(&g_sig_cam_active_slot, __ATOMIC_ACQUIRE) & 3u;
        const char *p = g_sig_cam_active_paths[slot];
        if (p[0] == '/') {
            if (!AtomicWriteCameraActiveState(p, false, nullptr)) {
                /* Retain dirty counter on transient failure so a retry signal clears "1\n". */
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
        Os4HalBridge::WriteDiagLine(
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
            Os4HalBridge::WriteDiagLine(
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
            Os4HalBridge::WriteDiagLine(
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
                    /* An async SIGTERM/SIGINT/SIGHUP clear raced with writing "1\n".
                     * Immediately restore "0\n" so shutdown cannot strand active state. */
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
                    if (bumped_dirty) {
                        cam_active_sig_registered_ = true;
                    }
                }
            } else {
                if (bumped_dirty) {
                    dec_sig_cam_active_dirty_sat();
                }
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
            /* Keep signal dirty & cached path armed on failed clear so SIGTERM, destructor,
             * or a subsequent release retries instead of stranding "1\n" on disk. */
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
            Os4HalBridge::WriteDiagLine(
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
            Os4HalBridge::WriteDiagLine(
                "aon_preempt_resume_reset: rc=%d hw_state=%u elapsed_us=%u depth=%u",
                arc, aon_diag.hw_state, aon_diag.elapsed_us, aon_diag.preempt_depth);
        }
    }
    pthread_mutex_unlock(&cam_active_mu_);
    if (had_active) {
        MaybeCleanupTofWhenAllSessionsIdle("reset_camera_active_refs");
    }
}

uint32_t DijunCamServerCore::slowmo_hung_opmode_mask()
{
    pthread_mutex_lock(&worker_reprobe_mu_);
    const uint32_t m = slowmo_hung_opmode_mask_;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    return m;
}

uint32_t DijunCamServerCore::rpc_timeout_kills()
{
    pthread_mutex_lock(&worker_reprobe_mu_);
    const uint32_t k = worker_rpc_timeout_kills_;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    return k;
}

uint32_t DijunCamServerCore::tof_idle_cleanup_count()
{
    pthread_mutex_lock(&worker_reprobe_mu_);
    const uint32_t c = tof_idle_cleanup_count_;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    return c;
}

void DijunCamServerCore::MaybeCleanupTofWhenAllSessionsIdle(const char *reason)
{
    /* Strictly guard against powering off vi530x while ANY session (primary, A_SHARE,
     * Route B AnCo Hald8Color, or pending preemption handover) is still active. */
    pthread_mutex_lock(&cam_active_mu_);
    const uint32_t refcnt = cam_active_refcount_;
    pthread_mutex_unlock(&cam_active_mu_);
    if (refcnt != 0u) {
        return;
    }
    pthread_mutex_lock(&worker_reprobe_mu_);
    const uint64_t cur_sid = active_sid_;
    const uint32_t cur_route = active_route_;
    const bool cur_preempt = preempt_pending_;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    if (cur_sid != 0ULL || cur_route != DIJUN_CAM_ROUTE_NONE || cur_preempt) {
        return;
    }

    (void)Os4HalBridge::EnsureVi530xTofPoweredOffIdle(reason);
    pthread_mutex_lock(&worker_reprobe_mu_);
    ++tof_idle_cleanup_count_;
    pthread_mutex_unlock(&worker_reprobe_mu_);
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
        if (share_client_fds_[i] == cfd) {
            return true;
        }
    }
    return false;
}

bool DijunCamServerCore::AddShareClientLocked(int cfd)
{
    if (cfd < 0 || HasShareClientLocked(cfd)) {
        return false;
    }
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

DijunCamServerCore::DijunCamServerCore()
    : async_probe_requested_(false),
      hal_published_(false),
      async_probe_state_(0),
      probe_thread_started_(false),
      probe_thread_(0),
      probe_wake_fd_(-1),
      preflight_pid_(-1),
      preflight_pipe_fd_(-1),
      preflight_state_(0),
      preflight_rx_buf_{},
      preflight_rx_len_(0),
      probe_start_ms_(0),
      probe_timeout_ms_(static_cast<uint64_t>(DIJUN_DEFAULT_PREFLIGHT_TIMEOUT_MS)),
      probe_timed_out_(false),
      async_cfg_{},
      async_provider_{},
      async_mapper_{},
      async_xrisp_{},
      async_isp_fw_{},
      next_sid_(0x43414D0000000001ULL),
      next_dps_seq_(1),
      active_sid_(0),
      active_route_(DIJUN_CAM_ROUTE_NONE),
      active_priority_(0),
      base_sensor_id_(0),
      active_sensor_id_(0),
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
      async_cfg_inflight_(false),
      async_cfg_seq_(0u),
      async_cfg_target_sid_(0u),
      async_cfg_prev_sid_(0u),
      async_cfg_start_ms_(0ULL),
      async_cfg_timeout_ms_(2800),
      async_cfg_resync_needed_(false),
      async_cfg_settings_dirty_(false),
      async_cfg_resync_hops_(0u),
      drag_relay_events_(0u),
      async_cfg_completed_count_(0u),
      relay_frames_served_(0u),
      relay_frame_buf_(nullptr),
      relay_frame_cap_(0u),
      relay_frame_bytes_(0u),
      relay_frame_w_(0u),
      relay_frame_h_(0u),
      relay_frame_stride_(0u),
      relay_frame_sensor_id_(0u),
      relay_frame_base_sensor_id_(0u),
      relay_frame_logical_zoom_x100_(100u),
      relay_frame_active_zoom_x100_(100u),
      relay_frame_gen_(0u),
      relay_frame_ts_ms_(0ULL),
      relay_frame_is_p010_(false),
      relay_frame_was_hw_(false),
      relay_frame_valid_(false),
      worker_zoom_ois_dirty_(false),
      stale_async_cfg_seq_(0u),
      stale_async_cfg_drops_(0u),
      owner_fd_(-1),
      preempt_pending_(false),
      pending_cfd_(-1),
      pending_hdr_{},
      pending_req_{},
      preempt_deadline_ms_(0),
      preview_w_(1920),
      preview_h_(1080),
      preview_fmt_(DIJUN_CAM_WIRE_FMT_NV12),
      capture_w_(4096),
      capture_h_(3072),
      dps_enabled_(true),
      exit_on_route_b_(false),
      dps_jobs_{},
      route_b_handover_count_(0u),
      route_a_reclaim_count_(0u),
      borrow_frame_count_(0u),
      dps_completed_count_(0u),
      last_handover_us_(0ULL),
      max_handover_us_(0ULL),
      closed_xrisp_fds_last_(0u),
      isolated_worker_mode_(false),
      worker_state_(0),
      worker_pid_(-1),
      worker_reap_pending_pid_(-1),
      worker_reap_pending_since_ms_(0ULL),
      worker_reap_timeouts_(0u),
      worker_sock_fd_(-1),
      worker_seq_gen_(1u),
      worker_generation_(0u),
      worker_crash_streak_(0u),
      worker_degraded_retries_(0u),
      worker_ondemand_reprobes_(0u),
      worker_total_reprobes_(0u),
      worker_init_phase_(0u),
      worker_skip_preflight_cur_(false),
      worker_spawn_ms_(0ULL),
      worker_phase_start_ms_(0ULL),
      worker_degraded_since_ms_(0ULL),
      worker_last_reprobe_ms_(0ULL),
      worker_reprobe_cooldown_ms_(kDefaultOnDemandReprobeCooldownMs),
      worker_last_pf_ms_(0ULL),
      worker_last_main_ms_(0ULL),
      worker_last_total_ms_(0ULL),
      worker_last_pf_cams_(0u),
      worker_last_pf_status_{},
      worker_last_fail_reason_{},
      worker_last_trigger_{},
      sensor_sock_sampled_(false),
      sensor_sock_seen_(false),
      sensor_sock_edge_pending_(false),
      sensor_sock_summary_dirty_(false),
      sensor_sock_reconnect_count_(0u),
      sensor_sock_dev_(0),
      sensor_sock_ino_(0),
      sensor_sock_last_poll_ms_(0ULL),
      sensor_prereq_backoff_until_ms_(0ULL),
      worker_reprobe_in_flight_(false),
      worker_ondemand_attempt_active_(false),
      runloop_active_(false),
      runloop_tid_(0),
      pending_async_reprobe_trigger_(0u),
      watchdog_diag_cache_{},
      zoom_routing_cache_{0u, 100u, 100u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u},
      worker_preflight_passed_once_(false),
      worker_stream_configured_(false),
      worker_session_touched_(false),
      worker_consec_timeout_count_(0u),
      worker_rpc_timeout_kills_(0u),
      worker_rpc_respawn_window_start_ms_(0ULL),
      worker_rpc_respawns_in_window_(0u),
      worker_rpc_respawn_backoff_until_ms_(0ULL),
      worker_rpc_respawn_pending_(false),
      slowmo_hung_opmode_mask_(0u),
      worker_inflight_configure_opmode_(-1),
      worker_active_hal_opmode_(-1),
      tof_idle_cleanup_count_(0u),
      worker_failed_sensor_mask_(0u),
      lens_generation_(1u),
      stale_frame_drops_(0u),
      night_switch_cancels_(0u),
      last_emitted_ts_ns_(0ULL),
      last_raw_hw_ts_ns_(0ULL),
      last_wall_ts_ns_(0ULL),
      worker_last_status_{},
      worker_last_hw_diag_{},
      worker_last_hw_meta_{},
      worker_exe_path_{},
      cam_active_refcount_(0u),
      cam_active_sig_registered_(false),
      cam_active_written_active_(false),
      cam_active_needs_clear_(false),
      owner_state_active_(false),
      share_client_fds_{},
      cam_active_last_path_{},
      cam_active_last_warn_ms_(0ULL)
#if defined(DIJUN_HOST_UNITTEST)
      , test_relay_frame_valid_(0u),
      test_relay_frame_cap_(0u),
      test_preview_w_(1920u),
      test_preview_h_(1080u),
      test_stale_async_cfg_seq_(0u),
      test_stale_async_cfg_drops_(0u)
#endif
{
    pthread_mutex_init(&worker_reprobe_mu_, nullptr);
    pthread_mutex_init(&cam_active_mu_, nullptr);
    copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "none");
    copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), "none");
    copy_cstr(worker_last_trigger_, sizeof(worker_last_trigger_), "boot");
    for (size_t i = 0; i < kMaxClients; ++i) {
        share_client_fds_[i] = -1;
    }
    copy_cstr(jpeg_dump_dir_, sizeof(jpeg_dump_dir_), "/data/local/tmp");
    copy_cstr(worker_exe_path_, sizeof(worker_exe_path_), "/proc/self/exe");
    memset(&settings_, 0, sizeof(settings_));
    settings_.ae_mode = 1;
    settings_.af_mode = 3;
    settings_.awb_mode = 1;
    settings_.fps_min = 15;
    settings_.fps_max = 60;
    settings_.jpeg_quality = 90;
    settings_.capture_intent = 1u;
    settings_.zoom_ratio_x100 = 100u;
    memset(sensors_, 0, sizeof(sensors_));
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
            /* Same clock domain (<=500ms offset): emit authentic HW timestamp directly.
             * Cross-domain (e.g. CLOCK_BOOTTIME vs CLOCK_MONOTONIC): anchor to monotonic wall
             * and preserve exact hardware frame-to-frame deltas on subsequent frames. */
            out_ts = (diff <= 500000000ULL) ? raw_hw_ts_ns : now_wall;
            if (io_last_raw_hw_ts_ns) {
                *io_last_raw_hw_ts_ns = raw_hw_ts_ns;
            }
        }
    } else {
        uint64_t safe_wall_dt = nom_dt_ns;
        if (last_wall > 0ULL && now_wall > last_wall) {
            safe_wall_dt = now_wall - last_wall;
        }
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
                if (io_last_raw_hw_ts_ns) {
                    *io_last_raw_hw_ts_ns = raw_hw_ts_ns;
                }
            } else if (hw_dt > max_dt_ns) {
                /* Huge forward HW jump: clamp to bounded wall/nominal step.
                 * Only re-anchor last_raw_hw when wall clock also elapsed > max_dt_ns (genuine pause);
                 * single-frame HW spike must NOT poison last_raw_hw! */
                out_ts = last_emitted + safe_wall_dt;
                if (io_last_raw_hw_ts_ns && raw_wall_dt > max_dt_ns) {
                    *io_last_raw_hw_ts_ns = raw_hw_ts_ns;
                }
            } else {
                /* Duplicate/sub-threshold HW jitter: advance by min_step_ns */
                out_ts = last_emitted + min_step_ns;
                if (io_last_raw_hw_ts_ns) {
                    *io_last_raw_hw_ts_ns = raw_hw_ts_ns;
                }
            }
        } else {
            /* Zero HW timestamp, backward jump, or identical HW stamp -> safe monotonic fallback.
             * Preserve last_raw_hw across single-frame backward/zero glitches unless establishing initial anchor. */
            out_ts = last_emitted + safe_wall_dt;
            if (io_last_raw_hw_ts_ns && raw_hw_ts_ns > 0ULL && last_raw_hw == 0ULL) {
                *io_last_raw_hw_ts_ns = raw_hw_ts_ns;
            }
        }
        if (out_ts <= last_emitted) {
            out_ts = last_emitted + min_step_ns;
        }
    }

    if (io_last_emitted_ts_ns) *io_last_emitted_ts_ns = out_ts;
    if (io_last_wall_ns) *io_last_wall_ns = now_wall;
    return out_ts;
}

DijunCamServerCore::~DijunCamServerCore()
{
    ashare_lease_erase(this);
    const bool had_share = ClearAllShareClientsLocked();
    if (owner_state_active_ || had_share || HasPendingCameraActiveCleanup()) {
        owner_state_active_ = false;
        ResetCameraActiveRefs(true);
    }
    if (isolated_worker_mode_) {
        CloseAndReapIspWorker(true, nullptr, nullptr);
    }
    CleanupPreflightChild();
    JoinOrDetachAsyncProbe(true);
    if (probe_wake_fd_ >= 0) {
        close(probe_wake_fd_);
        probe_wake_fd_ = -1;
    }
    if (!isolated_worker_mode_ &&
        (!async_probe_requested_ ||
         __atomic_load_n(&async_probe_state_, __ATOMIC_ACQUIRE) == 2)) {
        hal_bridge_.Shutdown();
    }
    fallback_bridge_.Shutdown();
    hald8_color_lut_.Shutdown();
    if (relay_frame_buf_) {
        free(relay_frame_buf_);
        relay_frame_buf_ = nullptr;
        relay_frame_cap_ = 0u;
    }
    pthread_mutex_destroy(&cam_active_mu_);
    pthread_mutex_destroy(&worker_reprobe_mu_);
}

void DijunCamServerCore::PopulateDefaultSensors(uint32_t backend)
{
    /* Canonical dijun (Xiaomi 15S Pro / XRING O1) physical sensor layout */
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

void DijunCamServerCore::Init(const struct dijun_os4_probe_cfg *hal_cfg, const char *jpeg_dump_dir)
{
    if (jpeg_dump_dir && jpeg_dump_dir[0]) {
        copy_cstr(jpeg_dump_dir_, sizeof(jpeg_dump_dir_), jpeg_dump_dir);
    }

    async_probe_requested_ = false;
    hal_published_ = true;
    __atomic_store_n(&async_probe_state_, 2, __ATOMIC_RELEASE);

    hal_bridge_.Init(hal_cfg);
    (void)hald8_color_lut_.Init(nullptr);
    {
        struct dijun_hald8_color_lut_stats lst = hald8_color_lut_.stats();
        Os4HalBridge::WriteDiagLine(
            "hald8_color_lut_init: lut_src_mask=0x%x global_en=%u def_style=%u src=[%u,%u,%u,%u,%u]%s",
            lst.png_load_ok_mask, lst.global_enabled, lst.default_style,
            lst.slot_source[0], lst.slot_source[1], lst.slot_source[2], lst.slot_source[3], lst.slot_source[4],
            (lst.png_load_ok_mask != 0x0Fu) ? " WARN_FALLBACK_ANALYTICAL" : "");
    }
    PopulateDefaultSensors(hal_bridge_.status().backend);
}

void DijunCamServerCore::InitAsync(const struct dijun_os4_probe_cfg *hal_cfg, const char *jpeg_dump_dir)
{
    if (jpeg_dump_dir && jpeg_dump_dir[0]) {
        copy_cstr(jpeg_dump_dir_, sizeof(jpeg_dump_dir_), jpeg_dump_dir);
    }
    (void)hald8_color_lut_.Init(nullptr);

    CleanupPreflightChild();
    preflight_state_ = 0;
    preflight_rx_len_ = 0;
    memset(preflight_rx_buf_, 0, sizeof(preflight_rx_buf_));

    struct dijun_os4_probe_cfg sw_cfg{};
    sw_cfg.enable_hw_probe = 0;
    sw_cfg.quiet_internal_init = 1;
    fallback_bridge_.Init(&sw_cfg);
    fallback_bridge_.SetFallbackTag("os4_hw_initializing");

    probe_timeout_ms_ = static_cast<uint64_t>(DIJUN_DEFAULT_PREFLIGHT_TIMEOUT_MS);
    if (hal_cfg && hal_cfg->preflight_timeout_ms >= 50u && hal_cfg->preflight_timeout_ms <= 30000u) {
        probe_timeout_ms_ = static_cast<uint64_t>(hal_cfg->preflight_timeout_ms);
    } else {
        const char *env_to = getenv("DIJUN_HAL_PROBE_TIMEOUT_MS");
        if (env_to && env_to[0]) {
            unsigned long long parsed = strtoull(env_to, nullptr, 10);
            if (parsed >= 50ULL && parsed <= 30000ULL) {
                probe_timeout_ms_ = static_cast<uint64_t>(parsed);
            }
        }
    }
    probe_start_ms_ = 0;
    probe_timed_out_ = false;

    memset(&async_cfg_, 0, sizeof(async_cfg_));
    if (hal_cfg) {
        async_cfg_.enable_hw_probe = hal_cfg->enable_hw_probe;
        async_cfg_.require_xrisp_dev = hal_cfg->require_xrisp_dev;
        async_cfg_.skip_fork_preflight = hal_cfg->skip_fork_preflight;
        async_cfg_.preflight_timeout_ms = hal_cfg->preflight_timeout_ms;
        if (hal_cfg->provider_so_path && hal_cfg->provider_so_path[0]) {
            copy_cstr(async_provider_, sizeof(async_provider_), hal_cfg->provider_so_path);
            async_cfg_.provider_so_path = async_provider_;
        }
        if (hal_cfg->mapper_so_path && hal_cfg->mapper_so_path[0]) {
            copy_cstr(async_mapper_, sizeof(async_mapper_), hal_cfg->mapper_so_path);
            async_cfg_.mapper_so_path = async_mapper_;
        }
        if (hal_cfg->xrisp_dev_path && hal_cfg->xrisp_dev_path[0]) {
            copy_cstr(async_xrisp_, sizeof(async_xrisp_), hal_cfg->xrisp_dev_path);
            async_cfg_.xrisp_dev_path = async_xrisp_;
        }
        if (hal_cfg->isp_fw_path && hal_cfg->isp_fw_path[0]) {
            copy_cstr(async_isp_fw_, sizeof(async_isp_fw_), hal_cfg->isp_fw_path);
            async_cfg_.isp_fw_path = async_isp_fw_;
        }
    }

    async_probe_requested_ = true;
    pthread_mutex_lock(&worker_reprobe_mu_);
    isolated_worker_mode_ = false;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    hal_published_ = false;
    __atomic_store_n(&async_probe_state_, 0, __ATOMIC_RELEASE);
    PopulateDefaultSensors(DIJUN_CAM_BACKEND_DEGRADED_SW);
}

void DijunCamServerCore::InitIsolatedWorker(
    const struct dijun_os4_probe_cfg *hal_cfg,
    const char *jpeg_dump_dir,
    const char *worker_exe_path)
{
    CloseAndReapIspWorker(true, nullptr, nullptr);
    CleanupPreflightChild();

    if (jpeg_dump_dir && jpeg_dump_dir[0]) {
        copy_cstr(jpeg_dump_dir_, sizeof(jpeg_dump_dir_), jpeg_dump_dir);
    }
    copy_cstr(
        worker_exe_path_,
        sizeof(worker_exe_path_),
        (worker_exe_path && worker_exe_path[0]) ? worker_exe_path : "/proc/self/exe");

    (void)hald8_color_lut_.Init(nullptr);
    {
        struct dijun_hald8_color_lut_stats lst = hald8_color_lut_.stats();
        Os4HalBridge::WriteDiagLine(
            "hald8_color_lut_init_worker: lut_src_mask=0x%x global_en=%u def_style=%u src=[%u,%u,%u,%u,%u]%s",
            lst.png_load_ok_mask, lst.global_enabled, lst.default_style,
            lst.slot_source[0], lst.slot_source[1], lst.slot_source[2], lst.slot_source[3], lst.slot_source[4],
            (lst.png_load_ok_mask != 0x0Fu) ? " WARN_FALLBACK_ANALYTICAL" : "");
    }

    struct dijun_os4_probe_cfg sw_cfg{};
    sw_cfg.enable_hw_probe = 0;
    sw_cfg.quiet_internal_init = 1;
    fallback_bridge_.Init(&sw_cfg);
    fallback_bridge_.SetFallbackTag("os4_hw_initializing");

    probe_timeout_ms_ = static_cast<uint64_t>(DIJUN_DEFAULT_PREFLIGHT_TIMEOUT_MS);
    if (hal_cfg && hal_cfg->preflight_timeout_ms >= 50u && hal_cfg->preflight_timeout_ms <= 30000u) {
        probe_timeout_ms_ = static_cast<uint64_t>(hal_cfg->preflight_timeout_ms);
    } else {
        const char *env_to = getenv("DIJUN_HAL_PROBE_TIMEOUT_MS");
        if (env_to && env_to[0]) {
            unsigned long long parsed = strtoull(env_to, nullptr, 10);
            if (parsed >= 50ULL && parsed <= 30000ULL) {
                probe_timeout_ms_ = static_cast<uint64_t>(parsed);
            }
        }
    }

    memset(&async_cfg_, 0, sizeof(async_cfg_));
    async_provider_[0] = '\0';
    async_mapper_[0] = '\0';
    async_xrisp_[0] = '\0';
    async_isp_fw_[0] = '\0';
    if (hal_cfg) {
        async_cfg_.enable_hw_probe = hal_cfg->enable_hw_probe;
        async_cfg_.require_xrisp_dev = hal_cfg->require_xrisp_dev;
        async_cfg_.skip_fork_preflight = hal_cfg->skip_fork_preflight;
        async_cfg_.preflight_timeout_ms = hal_cfg->preflight_timeout_ms;
        if (hal_cfg->provider_so_path && hal_cfg->provider_so_path[0]) {
            copy_cstr(async_provider_, sizeof(async_provider_), hal_cfg->provider_so_path);
            async_cfg_.provider_so_path = async_provider_;
        }
        if (hal_cfg->mapper_so_path && hal_cfg->mapper_so_path[0]) {
            copy_cstr(async_mapper_, sizeof(async_mapper_), hal_cfg->mapper_so_path);
            async_cfg_.mapper_so_path = async_mapper_;
        }
        if (hal_cfg->xrisp_dev_path && hal_cfg->xrisp_dev_path[0]) {
            copy_cstr(async_xrisp_, sizeof(async_xrisp_), hal_cfg->xrisp_dev_path);
            async_cfg_.xrisp_dev_path = async_xrisp_;
        }
        if (hal_cfg->isp_fw_path && hal_cfg->isp_fw_path[0]) {
            copy_cstr(async_isp_fw_, sizeof(async_isp_fw_), hal_cfg->isp_fw_path);
            async_cfg_.isp_fw_path = async_isp_fw_;
        }
    }

    async_probe_requested_ = false;
    hal_published_ = false;
    pthread_mutex_lock(&worker_reprobe_mu_);
    isolated_worker_mode_ = true;
    worker_state_ = 0;
    worker_pid_ = -1;
    worker_reap_pending_pid_ = -1;
    worker_reap_pending_since_ms_ = 0ULL;
    worker_reap_timeouts_ = 0u;
    worker_sock_fd_ = -1;
    worker_seq_gen_ = 1u;
    worker_generation_ = 0u;
    worker_crash_streak_ = 0u;
    worker_degraded_retries_ = 0u;
    worker_ondemand_reprobes_ = 0u;
    worker_total_reprobes_ = 0u;
    worker_init_phase_ = 0u;
    worker_skip_preflight_cur_ = (async_cfg_.skip_fork_preflight != 0u);
    worker_spawn_ms_ = 0ULL;
    worker_phase_start_ms_ = 0ULL;
    worker_degraded_since_ms_ = 0ULL;
    worker_last_reprobe_ms_ = 0ULL;
    worker_reprobe_cooldown_ms_ = ResolveOnDemandReprobeCooldownMs();
    worker_last_pf_ms_ = 0ULL;
    worker_last_main_ms_ = 0ULL;
    worker_last_total_ms_ = 0ULL;
    worker_last_pf_cams_ = 0u;
    copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "none");
    copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), "none");
    copy_cstr(worker_last_trigger_, sizeof(worker_last_trigger_), "boot");
    sensor_sock_sampled_ = false;
    sensor_sock_seen_ = false;
    sensor_sock_edge_pending_ = false;
    sensor_sock_summary_dirty_ = false;
    sensor_sock_reconnect_count_ = 0u;
    sensor_sock_dev_ = 0;
    sensor_sock_ino_ = 0;
    sensor_sock_last_poll_ms_ = 0ULL;
    sensor_prereq_backoff_until_ms_ = 0ULL;
    worker_reprobe_in_flight_ = false;
    worker_ondemand_attempt_active_ = false;
    pending_async_reprobe_trigger_ = 0u;
    worker_preflight_passed_once_ = false;
    worker_stream_configured_ = false;
    worker_session_touched_ = false;
    worker_consec_timeout_count_ = 0u;
    worker_rpc_timeout_kills_ = 0u;
    worker_rpc_respawn_window_start_ms_ = 0ULL;
    worker_rpc_respawns_in_window_ = 0u;
    worker_rpc_respawn_backoff_until_ms_ = 0ULL;
    worker_rpc_respawn_pending_ = false;
    slowmo_hung_opmode_mask_ = 0u;
    worker_inflight_configure_opmode_ = -1;
    worker_active_hal_opmode_ = -1;
    tof_idle_cleanup_count_ = 0u;
    worker_failed_sensor_mask_ = 0u;
    memset(&worker_last_status_, 0, sizeof(worker_last_status_));
    memset(&worker_last_hw_diag_, 0, sizeof(worker_last_hw_diag_));
    memset(&worker_last_hw_meta_, 0, sizeof(worker_last_hw_meta_));
    worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "os4_hw_initializing");
    pthread_mutex_unlock(&worker_reprobe_mu_);
    (void)SampleSensorSocketEdge(monotonic_ms(), true);
    SyncWatchdogDiagSnapshot(false, false);
    PopulateDefaultSensors(DIJUN_CAM_BACKEND_DEGRADED_SW);
}

bool DijunCamServerCore::IsIspWorkerArgv(int argc, char **argv)
{
    if (argc < 3 || !argv) {
        return false;
    }
    for (int i = 1; i < argc; ++i) {
        if (argv[i] && strcmp(argv[i], "--isp-worker-fd") == 0) {
            return true;
        }
    }
    return false;
}

int DijunCamServerCore::RunIspWorkerMain(int argc, char **argv)
{
    (void)prctl(PR_SET_NAME, reinterpret_cast<unsigned long>("xring_isp_wkr"), 0UL, 0UL, 0UL);
    (void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_DFL);

    struct sigaction sa{};
    sa.sa_handler = isp_worker_sigterm_fast_exit;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, nullptr);
    (void)sigaction(SIGINT, &sa, nullptr);

    int ipc_fd = -1;
    const char *main_pid_str = nullptr;
    const char *provider_so = nullptr;
    const char *mapper_so = nullptr;
    const char *xrisp_dev = nullptr;
    const char *isp_fw = nullptr;
    uint32_t preflight_timeout_ms = 0u;
    uint32_t slowmo_hung_mask = 0u;
    uint8_t skip_preflight = 0u;
    uint8_t require_xrisp = 1u;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--isp-worker-fd") == 0 && i + 1 < argc) {
            ipc_fd = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--main-pid") == 0 && i + 1 < argc) {
            main_pid_str = argv[++i];
        } else if (strcmp(argv[i], "--provider-so") == 0 && i + 1 < argc) {
            provider_so = argv[++i];
        } else if (strcmp(argv[i], "--mapper-so") == 0 && i + 1 < argc) {
            mapper_so = argv[++i];
        } else if (strcmp(argv[i], "--xrisp-dev") == 0 && i + 1 < argc) {
            xrisp_dev = argv[++i];
        } else if (strcmp(argv[i], "--isp-fw") == 0 && i + 1 < argc) {
            isp_fw = argv[++i];
        } else if (strcmp(argv[i], "--preflight-timeout-ms") == 0 && i + 1 < argc) {
            unsigned long v = strtoul(argv[++i], nullptr, 10);
            if (v >= 50UL && v <= 30000UL) {
                preflight_timeout_ms = static_cast<uint32_t>(v);
            }
        } else if (strcmp(argv[i], "--slowmo-hung-mask") == 0 && i + 1 < argc) {
            unsigned long v = strtoul(argv[++i], nullptr, 0);
            slowmo_hung_mask = static_cast<uint32_t>(v) & Os4HalBridge::kSlowmoHungMaskAll;
        } else if (strcmp(argv[i], "--skip-preflight") == 0) {
            skip_preflight = 1u;
        } else if (strcmp(argv[i], "--no-require-xrisp") == 0) {
            require_xrisp = 0u;
        }
    }

    if (ipc_fd < 0) {
        isp_worker_raw_exit(2);
    }
    (void)fcntl(ipc_fd, F_SETFD, FD_CLOEXEC);
    if (main_pid_str && main_pid_str[0]) {
        setenv("DIJUN_CAM_HOST_MAIN_PID", main_pid_str, 1);
    }

    Os4HalBridge::InstallHostCrashLogger();
    /* Defensive chdir("/") so librcam_hwcaps.so relative path
     * "sys/bus/i2c/devices/i2c-10/10-0063/uevent" resolves reliably from root. */
#if !defined(DIJUN_HOST_UNITTEST)
    (void)Os4HalBridge::EnsureRootCwdForFlashProbe(provider_so);
#else
    if (const char *fcr = getenv("DIJUN_FORCE_CHDIR_ROOT"); fcr && fcr[0] == '1') {
        (void)Os4HalBridge::EnsureRootCwdForFlashProbe(provider_so);
    }
#endif

    alignas(Os4HalBridge) static uint8_t s_worker_bridge_storage[sizeof(Os4HalBridge)];
    Os4HalBridge *bridge = new (s_worker_bridge_storage, IspWorkerPlacementTag{}) Os4HalBridge();

    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = provider_so;
    cfg.mapper_so_path = mapper_so;
    cfg.xrisp_dev_path = xrisp_dev;
    cfg.isp_fw_path = isp_fw;
    cfg.enable_hw_probe = 1u;
    cfg.require_xrisp_dev = require_xrisp;
    cfg.skip_fork_preflight = skip_preflight;
    cfg.preflight_timeout_ms = preflight_timeout_ms;

    struct WorkerStageCbCtx {
        int ipc_fd;
    };
    WorkerStageCbCtx stage_ctx{ipc_fd};
    auto stage_cb = [](void *vctx, uint32_t stage, int32_t rc, uint32_t hw_cams,
                       uint64_t elapsed_ms, const char *reason) {
        auto *sctx = static_cast<WorkerStageCbCtx *>(vctx);
        if (!sctx || sctx->ipc_fd < 0) {
            return;
        }
        struct IspWorkerStageMsg smsg{};
        smsg.stage = stage;
        smsg.rc = rc;
        smsg.hw_cams = hw_cams;
        smsg.elapsed_ms = elapsed_ms;
        if (reason && reason[0]) {
            copy_cstr(smsg.reason, sizeof(smsg.reason), reason);
        }
        struct dijun_sc_hdr40 ehdr{};
        ehdr.subsys = DIJUN_SC_SUBSYS_CAM;
        ehdr.opcode = DIJUN_ISP_WKR_EVT_STAGE;
        ehdr.flags = DIJUN_SC_FLAG_EVT;
        ehdr.payload_len = sizeof(smsg);
        (void)dijun_sc_send_nofd(sctx->ipc_fd, &ehdr, &smsg, 0);
    };
    auto config_op_cb = [](void *vctx, int32_t hal_op_mode) {
        auto *sctx = static_cast<WorkerStageCbCtx *>(vctx);
        if (!sctx || sctx->ipc_fd < 0) {
            return;
        }
        struct pollfd wpfd{};
        wpfd.fd = sctx->ipc_fd;
        wpfd.events = POLLOUT;
        if (poll(&wpfd, 1, 0) <= 0 || !(wpfd.revents & POLLOUT)) {
            return;
        }
        struct IspWorkerStageMsg smsg{};
        smsg.stage = 10u; /* in-flight ConfigureStream HAL opMode notification */
        smsg.rc = hal_op_mode;
        struct dijun_sc_hdr40 ehdr{};
        ehdr.subsys = DIJUN_SC_SUBSYS_CAM;
        ehdr.opcode = DIJUN_ISP_WKR_EVT_STAGE;
        ehdr.flags = DIJUN_SC_FLAG_EVT;
        ehdr.payload_len = sizeof(smsg);
        (void)dijun_sc_send_nofd(sctx->ipc_fd, &ehdr, &smsg, 0);
    };
    bridge->SetSlowmoHungOpModeMask(slowmo_hung_mask);
    bridge->SetConfigureOpCallback(config_op_cb, &stage_ctx);
    bridge->SetPreflightStageCallback(stage_cb, &stage_ctx);
    bridge->Init(&cfg);
    bridge->SetPreflightStageCallback(nullptr, nullptr);

    {
        struct IspWorkerReadyMsg rdy{};
        rdy.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
        rdy.status = bridge->status_snapshot();
        rdy.hw_diag = bridge->hw_diag();
        struct dijun_sc_hdr40 ehdr{};
        ehdr.subsys = DIJUN_SC_SUBSYS_CAM;
        ehdr.opcode = DIJUN_ISP_WKR_EVT_READY;
        ehdr.flags = DIJUN_SC_FLAG_EVT;
        ehdr.payload_len = sizeof(rdy);
        if (dijun_sc_send_nofd(ipc_fd, &ehdr, &rdy, 0) != 0) {
            isp_worker_raw_exit(0);
        }
    }

    uint8_t rx_buf[4096];
    for (;;) {
        struct pollfd pfd{};
        pfd.fd = ipc_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            isp_worker_raw_exit(0);
        }
        if (pfd.revents & POLLIN) {
            struct dijun_sc_hdr40 hdr{};
            int rx_fds[DIJUN_SC_MAX_FDS];
            int rc = dijun_sc_recv(ipc_fd, &hdr, rx_buf, sizeof(rx_buf), rx_fds, nullptr);
            if (rc != 0) {
                isp_worker_raw_exit(0);
            }

            if (hdr.opcode == DIJUN_ISP_WKR_EVT_CANCEL_NIGHT) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                continue;
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_YIELD_EXIT) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                uint32_t closed_fds = Os4HalBridge::CountOpenXrispFdsForPid(0, xrisp_dev);
                (void)send_status_reply(ipc_fd, hdr, 0, &closed_fds, sizeof(closed_fds));
                close(ipc_fd);
                isp_worker_raw_exit(0);
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_CONFIGURE) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                if (hdr.payload_len < sizeof(struct IspWorkerConfigReq)) {
                    (void)send_status_reply(ipc_fd, hdr, -EINVAL, nullptr, 0);
                    continue;
                }
                struct IspWorkerConfigReq creq{};
                memcpy(&creq, rx_buf, sizeof(creq));
                if (creq.sat_smooth_frames > 0u) {
                    bridge->SetSatTransitionHint(creq.sat_from_sid, creq.sat_to_sid, creq.sat_smooth_frames);
                }
                bridge->UpdateZoomAndOis(creq.rel_zoom_x100, creq.settings.video_stab_mode, creq.ois_on != 0u);
                bridge->Update3ASettings(creq.settings);
                (void)bridge->UpdateFpsRange(creq.settings.fps_min, creq.settings.fps_max);
                int crc = bridge->ConfigureStream(
                    creq.sensor_id, creq.preview_w, creq.preview_h, creq.capture_w, creq.capture_h);
                (void)bridge->UpdateFpsRange(creq.settings.fps_min, creq.settings.fps_max);
                bridge->Update3ASettings(creq.settings);
                if (crc == 0 && creq.prewarm_first_frame != 0u) {
                    bridge->SetActiveClientFd(ipc_fd);
                    (void)bridge->PrewarmFirstFrame(resolve_prewarm_wait_ms());
                    bridge->SetActiveClientFd(-1);
                }

                struct IspWorkerStateResp sresp{};
                sresp.rc = crc;
                sresp.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
                sresp.status = bridge->status_snapshot();
                sresp.hw_diag = bridge->hw_diag();
                {
                    struct pollfd wpfd{ipc_fd, POLLOUT, 0};
                    if (poll(&wpfd, 1, 0) > 0 && (wpfd.revents & POLLOUT)) {
                        struct IspWorkerStageMsg smsg{};
                        smsg.stage = 11u; /* committed active HAL opMode after ConfigureStream */
                        smsg.rc = (crc == 0) ? sresp.hw_diag.last_hal_op_mode : -1;
                        struct dijun_sc_hdr40 ehdr{};
                        ehdr.subsys = DIJUN_SC_SUBSYS_CAM;
                        ehdr.opcode = DIJUN_ISP_WKR_EVT_STAGE;
                        ehdr.flags = DIJUN_SC_FLAG_EVT;
                        ehdr.payload_len = sizeof(smsg);
                        (void)dijun_sc_send_nofd(ipc_fd, &ehdr, &smsg, 0);
                    }
                }
                (void)send_status_reply(ipc_fd, hdr, 0, &sresp, sizeof(sresp));
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_UPDATE_SET) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                if (hdr.payload_len < sizeof(struct IspWorkerSettingsReq)) {
                    (void)send_status_reply(ipc_fd, hdr, -EINVAL, nullptr, 0);
                    continue;
                }
#if defined(DIJUN_HOST_UNITTEST)
                {
                    const char *hang_u_env = getenv("DIJUN_TEST_WKR_HANG_UPDATE_MS");
                    if (hang_u_env && hang_u_env[0]) {
                        const long dms = strtol(hang_u_env, nullptr, 10);
                        const char *skip_file = getenv("DIJUN_TEST_WKR_HANG_UPDATE_ONCE_FILE");
                        bool do_hang = (dms > 0L);
                        if (do_hang && skip_file && skip_file[0]) {
                            int sfd = open(skip_file, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
                            if (sfd >= 0) {
                                close(sfd);
                                do_hang = true;
                            } else {
                                do_hang = false;
                            }
                        }
                        if (do_hang) {
                            const long clamped = (dms > 15000L) ? 15000L : dms;
                            for (long rem = clamped; rem > 0L; rem -= 20L) {
                                usleep(static_cast<useconds_t>((rem > 20L ? 20L : rem) * 1000L));
                            }
                        }
                    }
                    const char *hup_u_env = getenv("DIJUN_TEST_WKR_DROP_SOCK_ON_UPDATE");
                    if (hup_u_env && strcmp(hup_u_env, "1") == 0) {
                        /* Adversarial test: close IPC socket while process stays alive (half-dead worker) */
                        close(ipc_fd);
                        for (int sl = 0; sl < 200; ++sl) {
                            usleep(20000);
                        }
                        isp_worker_raw_exit(0);
                    }
                }
#endif
                struct IspWorkerSettingsReq sreq{};
                memcpy(&sreq, rx_buf, sizeof(sreq));
                if (sreq.sat_smooth_frames > 0u) {
                    bridge->SetSatTransitionHint(sreq.sat_from_sid, sreq.sat_to_sid, sreq.sat_smooth_frames);
                }
                bridge->UpdateZoomAndOis(sreq.rel_zoom_x100, sreq.settings.video_stab_mode, sreq.ois_on != 0u);
                bridge->Update3ASettings(sreq.settings);
                if (sreq.update_fps != 0u) {
                    (void)bridge->UpdateFpsRange(sreq.settings.fps_min, sreq.settings.fps_max);
                }
                struct IspWorkerStateResp sresp{};
                sresp.rc = 0;
                sresp.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
                sresp.status = bridge->status_snapshot();
                sresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &sresp, sizeof(sresp));
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_STOP_STREAM) {
                dijun_close_fds(rx_fds, hdr.fd_count);
#if defined(DIJUN_HOST_UNITTEST)
                if (const char *hang_s_env = getenv("DIJUN_TEST_WKR_HANG_STOP_MS"); hang_s_env && hang_s_env[0]) {
                    const long dms = strtol(hang_s_env, nullptr, 10);
                    if (dms > 0L) {
                        const long clamped = (dms > 15000L) ? 15000L : dms;
                        for (long rem = clamped; rem > 0L; rem -= 20L) {
                            usleep(static_cast<useconds_t>((rem > 20L ? 20L : rem) * 1000L));
                        }
                    }
                }
#endif
                uint8_t clear_last = (hdr.payload_len >= 1u) ? rx_buf[0] : 0u;
                bridge->StopStream();
                if (clear_last != 0u) {
                    bridge->ClearLastValidFrame();
                }
                struct IspWorkerStateResp sresp{};
                sresp.rc = 0;
                sresp.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
                sresp.status = bridge->status_snapshot();
                sresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &sresp, sizeof(sresp));
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_RENDER_FRAME) {
                int target_fd = (hdr.fd_count >= 1u) ? rx_fds[0] : -1;
                if (hdr.fd_count > 1u) {
                    dijun_close_fds(&rx_fds[1], hdr.fd_count - 1u);
                }
                if (hdr.payload_len < sizeof(struct IspWorkerRenderReq) || target_fd < 0) {
                    if (target_fd >= 0) close(target_fd);
                    (void)send_status_reply(ipc_fd, hdr, -EINVAL, nullptr, 0);
                    continue;
                }
                struct IspWorkerRenderReq rreq{};
                memcpy(&rreq, rx_buf, sizeof(rreq));
                MmapGuard map;
                uint8_t *px = map.MapFd(target_fd, rreq.buf_bytes);
                if (!px) {
                    close(target_fd);
                    (void)send_status_reply(ipc_fd, hdr, -EFAULT, nullptr, 0);
                    continue;
                }
#if defined(DIJUN_HOST_UNITTEST)
                if (const char *hrm_env = getenv("DIJUN_TEST_WKR_HANG_RENDER_OP_MASK"); hrm_env && hrm_env[0]) {
                    const unsigned long hrm = strtoul(hrm_env, nullptr, 0);
                    const int32_t cur_op = bridge->hw_diag().last_hal_op_mode;
                    const bool match_r =
                        ((hrm & 0x1UL) && (cur_op == 0x0001 || cur_op == 0x800D)) ||
                        ((hrm & 0x2UL) && cur_op == 0x8004) ||
                        ((hrm & 0x4UL) && cur_op == 0) ||
                        ((hrm & 0x8UL) != 0UL) ||
                        ((hrm & 0x10UL) && cur_op == 0x0001);
                    if (match_r) {
                        long dms = 5000L;
                        if (const char *ht_env = getenv("DIJUN_TEST_WKR_HANG_RENDER_MS"); ht_env && ht_env[0]) {
                            const long v = strtol(ht_env, nullptr, 10);
                            if (v >= 50L && v <= 15000L) dms = v;
                        }
                        for (long rem = dms; rem > 0L; rem -= 20L) {
                            usleep(static_cast<useconds_t>((rem > 20L ? 20L : rem) * 1000L));
                        }
                    }
                }
#endif
                if (rreq.sync_zoom_ois != 0u) {
                    bridge->UpdateZoomAndOis(rreq.rel_zoom_x100, rreq.video_stab_mode, rreq.ois_on != 0u);
                }
                int rrc = bridge->RenderOrCaptureFrame(&rreq.params, px, rreq.buf_bytes, target_fd);
                map.Reset();
                close(target_fd);

                struct IspWorkerRenderResp rresp{};
                rresp.rrc = rrc;
                rresp.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
                bridge->GetLatestHwMeta(&rresp.hwm);
                rresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &rresp, sizeof(rresp));
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_CAPTURE_STILL) {
                ScopedFd target_fd_guard((hdr.fd_count >= 1u) ? rx_fds[0] : -1);
                if (hdr.fd_count > 1u) {
                    dijun_close_fds(&rx_fds[1], hdr.fd_count - 1u);
                }
                if (hdr.payload_len < sizeof(struct IspWorkerStillReq) || !target_fd_guard.Valid()) {
                    (void)send_status_reply(ipc_fd, hdr, -EINVAL, nullptr, 0);
                    continue;
                }
                struct IspWorkerStillReq sreq{};
                memcpy(&sreq, rx_buf, sizeof(sreq));
                MmapGuard map;
                uint8_t *px = map.MapFd(target_fd_guard.Get(), sreq.buf_bytes);
                if (!px) {
                    (void)send_status_reply(ipc_fd, hdr, -EFAULT, nullptr, 0);
                    continue;
                }
                struct IspWorkerStillResp stresp{};
                const bool wkr_is_night = (sreq.flash_flags == 0u && sreq.params.night_multiframe != 0u);
                if (wkr_is_night) {
                    bridge->SetActiveClientFd(ipc_fd);
                }
                if (sreq.flash_flags != 0u) {
                    stresp.rrc = bridge->CaptureStillWithFlashAeConvergence(
                        &sreq.params, sreq.flash_flags, px, sreq.buf_bytes, &stresp.fstats);
                } else {
                    stresp.rrc = bridge->CaptureStillConverged(
                        &sreq.params, px, sreq.buf_bytes, &stresp.fstats);
                }
                if (wkr_is_night) {
                    bridge->SetActiveClientFd(-1);
                }
                map.Reset();
                target_fd_guard.Reset();
                bridge->GetLatestHwMeta(&stresp.hwm);
                stresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &stresp, sizeof(stresp));
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_CAPTURE_RAW16) {
                int target_fd = (hdr.fd_count >= 1u) ? rx_fds[0] : -1;
                if (hdr.fd_count > 1u) {
                    dijun_close_fds(&rx_fds[1], hdr.fd_count - 1u);
                }
                if (hdr.payload_len < sizeof(struct IspWorkerRaw16Req) || target_fd < 0) {
                    if (target_fd >= 0) close(target_fd);
                    (void)send_status_reply(ipc_fd, hdr, -EINVAL, nullptr, 0);
                    continue;
                }
                struct IspWorkerRaw16Req rreq{};
                memcpy(&rreq, rx_buf, sizeof(rreq));
                if (rreq.buf_bytes == 0u || rreq.buf_bytes > (256u * 1024u * 1024u) ||
                    rreq.params.width < 2u || rreq.params.height < 2u ||
                    rreq.params.width > 16384u || rreq.params.height > 16384u ||
                    (rreq.dst_stride_bytes != 0u &&
                     static_cast<uint64_t>(rreq.dst_stride_bytes) < static_cast<uint64_t>(rreq.params.width) * 2ULL)) {
                    close(target_fd);
                    (void)send_status_reply(ipc_fd, hdr, -EINVAL, nullptr, 0);
                    continue;
                }
                struct stat fd_st{};
                if (fstat(target_fd, &fd_st) != 0 || fd_st.st_size < static_cast<off_t>(rreq.buf_bytes)) {
                    close(target_fd);
                    (void)send_status_reply(ipc_fd, hdr, -EINVAL, nullptr, 0);
                    continue;
                }
                MmapGuard map;
                uint8_t *px = map.MapFd(target_fd, rreq.buf_bytes);
                if (!px) {
                    close(target_fd);
                    (void)send_status_reply(ipc_fd, hdr, -EFAULT, nullptr, 0);
                    continue;
                }
                struct IspWorkerRaw16Resp rresp{};
                rresp.rrc = bridge->CaptureStillRaw16(
                    &rreq.params, px, rreq.buf_bytes, rreq.dst_stride_bytes,
                    &rresp.out_width, &rresp.out_height, &rresp.out_cfa_pattern, &rresp.fstats);
                map.Reset();
                close(target_fd);
                bridge->GetLatestAwbDiag(rresp.cc_gains, &rresp.cc_gains_valid, nullptr);
                bridge->GetLatestHwMeta(&rresp.hwm);
                rresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &rresp, sizeof(rresp));
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_QUERY_DIAG) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                bridge->RefreshPeripheralTelemetry();
                (void)bridge->EvaluateAiAwbGuard(nullptr);
                struct IspWorkerStateResp sresp{};
                sresp.rc = 0;
                sresp.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
                sresp.status = bridge->status_snapshot();
                sresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &sresp, sizeof(sresp));
            } else if (hdr.opcode == DIJUN_ISP_WKR_OP_REFRESH_SENSOR) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                bridge->RefreshPeripheralTelemetry();
                struct IspWorkerStateResp sresp{};
                sresp.rc = 0;
                sresp.failed_sensor_mask = collect_bridge_failed_mask(*bridge);
                sresp.status = bridge->status_snapshot();
                sresp.hw_diag = bridge->hw_diag();
                (void)send_status_reply(ipc_fd, hdr, 0, &sresp, sizeof(sresp));
            } else {
                dijun_close_fds(rx_fds, hdr.fd_count);
                (void)send_status_reply(ipc_fd, hdr, -ENOSYS, nullptr, 0);
            }
            continue;
        }
        if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
            isp_worker_raw_exit(0);
        }
    }
}

int DijunCamServerCore::SpawnIspWorker(const char *trigger_name)
{
    if (!isolated_worker_mode_) {
        return 0;
    }
    if (!PollPendingWorkerReap()) {
        pthread_mutex_lock(&worker_reprobe_mu_);
        const pid_t ppid = worker_reap_pending_pid_;
        worker_state_ = 5;
        worker_init_phase_ = 3u;
        worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "worker_reap_pending");
        copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), "worker_reap_pending");
        pthread_mutex_unlock(&worker_reprobe_mu_);
        fallback_bridge_.SetFallbackTag("worker_reap_pending");
        SyncWatchdogDiagSnapshot(true, true);
        Os4HalBridge::WriteHostEventLine(
            "isp_worker_spawn_blocked_reap_pending: pending_pid=%d trigger=%s",
            static_cast<int>(ppid),
            (trigger_name && trigger_name[0]) ? trigger_name : "unknown");
        return -EBUSY;
    }
    if (worker_pid_ > 0 || worker_sock_fd_ >= 0) {
        CloseAndReapIspWorker(false, nullptr, nullptr);
        if (!PollPendingWorkerReap()) {
            return -EBUSY;
        }
    }

    if (trigger_name && trigger_name[0]) {
        pthread_mutex_lock(&worker_reprobe_mu_);
        copy_cstr(worker_last_trigger_, sizeof(worker_last_trigger_), trigger_name);
        pthread_mutex_unlock(&worker_reprobe_mu_);
    }

    if (!async_cfg_.enable_hw_probe) {
        pthread_mutex_lock(&worker_reprobe_mu_);
        worker_state_ = 3;
        worker_init_phase_ = 3u;
        worker_degraded_since_ms_ = monotonic_ms();
        worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "hw_probe_disabled");
        copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), "hw_probe_disabled");
        copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "skipped");
        pthread_mutex_unlock(&worker_reprobe_mu_);
        fallback_bridge_.SetFallbackTag("hw_probe_disabled");
        for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
            sensors_[i].hal_backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        }
        hal_published_ = true;
        SyncWatchdogDiagSnapshot(true, false);
        return 0;
    }

    struct dijun_os4_hal_status node_st{};
    (void)Os4HalBridge::ProbeHardwareNodesStatic(&async_cfg_, &node_st);
    if (async_cfg_.require_xrisp_dev && !node_st.xrisp_present) {
        pthread_mutex_lock(&worker_reprobe_mu_);
        worker_state_ = 3;
        worker_init_phase_ = 3u;
        worker_degraded_since_ms_ = monotonic_ms();
        worker_last_status_ = node_st;
        worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "xrisp_node_absent");
        copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), "xrisp_node_absent");
        copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "failed");
        pthread_mutex_unlock(&worker_reprobe_mu_);
        fallback_bridge_.SetFallbackTag("xrisp_node_absent");
        for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
            sensors_[i].hal_backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        }
        hal_published_ = true;
        SyncWatchdogDiagSnapshot(true, true);
        return 0;
    }

    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) != 0) {
        int err = -errno;
        pthread_mutex_lock(&worker_reprobe_mu_);
        worker_state_ = 3;
        worker_init_phase_ = 3u;
        worker_degraded_since_ms_ = monotonic_ms();
        worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "worker_socketpair_failed");
        copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), "worker_socketpair_failed");
        copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "failed");
        pthread_mutex_unlock(&worker_reprobe_mu_);
        hal_published_ = true;
        SyncWatchdogDiagSnapshot(true, true);
        return err;
    }
    (void)fcntl(sv[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(sv[1], F_SETFD, 0);

    char fd_str[16]{};
    char main_pid_str[16]{};
    char pf_to_str[24]{};
    char slowmo_mask_str[16]{};
    snprintf(fd_str, sizeof(fd_str), "%d", sv[1]);
    snprintf(main_pid_str, sizeof(main_pid_str), "%d", static_cast<int>(getpid()));
    snprintf(pf_to_str, sizeof(pf_to_str), "%llu", static_cast<unsigned long long>(probe_timeout_ms_));
    pthread_mutex_lock(&worker_reprobe_mu_);
    const uint32_t cur_hung_mask = slowmo_hung_opmode_mask_;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    snprintf(slowmo_mask_str, sizeof(slowmo_mask_str), "0x%x", cur_hung_mask);

    const bool skip_pf = (worker_preflight_passed_once_ || async_cfg_.skip_fork_preflight != 0u);

    const char *raw_argv[24];
    size_t ac = 0u;
    raw_argv[ac++] = "xring_isp_worker";
    raw_argv[ac++] = "--isp-worker-fd";
    raw_argv[ac++] = fd_str;
    raw_argv[ac++] = "--main-pid";
    raw_argv[ac++] = main_pid_str;
    raw_argv[ac++] = "--preflight-timeout-ms";
    raw_argv[ac++] = pf_to_str;
    if (cur_hung_mask != 0u) {
        raw_argv[ac++] = "--slowmo-hung-mask";
        raw_argv[ac++] = slowmo_mask_str;
    }
    if (skip_pf) {
        raw_argv[ac++] = "--skip-preflight";
    }
    if (!async_cfg_.require_xrisp_dev) {
        raw_argv[ac++] = "--no-require-xrisp";
    }
    if (async_provider_[0]) {
        raw_argv[ac++] = "--provider-so";
        raw_argv[ac++] = async_provider_;
    }
    if (async_mapper_[0]) {
        raw_argv[ac++] = "--mapper-so";
        raw_argv[ac++] = async_mapper_;
    }
    if (async_xrisp_[0]) {
        raw_argv[ac++] = "--xrisp-dev";
        raw_argv[ac++] = async_xrisp_;
    }
    if (async_isp_fw_[0]) {
        raw_argv[ac++] = "--isp-fw";
        raw_argv[ac++] = async_isp_fw_;
    }
    raw_argv[ac] = nullptr;

    fflush(nullptr);
    ScopedForkSigGuard fork_sig_guard;
    pid_t pid = fork();
    if (pid < 0) {
        int err = -errno;
        fork_sig_guard.DisarmInParent();
        close(sv[0]);
        close(sv[1]);
        pthread_mutex_lock(&worker_reprobe_mu_);
        worker_state_ = 3;
        worker_init_phase_ = 3u;
        worker_degraded_since_ms_ = monotonic_ms();
        worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "worker_fork_failed");
        copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), "worker_fork_failed");
        copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "failed");
        pthread_mutex_unlock(&worker_reprobe_mu_);
        hal_published_ = true;
        SyncWatchdogDiagSnapshot(true, true);
        return err;
    }
    if (pid == 0) {
        fork_sig_guard.MarkChild();
        /* Async-signal-safe child exec prologue:
         * Release ALL inherited parent fds (cam.v1.lock flock, listen_fd, borrow_sock, clients)
         * except sv[1], set PDEATHSIG, and execv fresh xring_isp_worker image! */
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL);
        close(sv[0]);
        bool closed_via_range = false;
#ifdef SYS_close_range
        int cr1 = 0;
        if (sv[1] > 3) {
            cr1 = static_cast<int>(syscall(SYS_close_range, 3u, static_cast<unsigned int>(sv[1] - 1), 0u));
        }
        int cr2 = static_cast<int>(syscall(SYS_close_range, static_cast<unsigned int>(sv[1] + 1), ~0u, 0u));
        if (cr1 == 0 && cr2 == 0) {
            closed_via_range = true;
        }
#endif
        if (!closed_via_range) {
            for (int fd = 3; fd < 1024; ++fd) {
                if (fd != sv[1]) {
                    (void)close(fd);
                }
            }
        }
        execv(worker_exe_path_, const_cast<char *const *>(raw_argv));
        isp_worker_raw_exit(127);
    }

    close(sv[1]);
    const uint64_t spawn_now_ms = monotonic_ms();
    uint32_t gen_cur = 0u;
    const uint64_t stage_budget_ms = CalcStageWatchdogBudgetMs(probe_timeout_ms_);
    const uint64_t total_budget_ms = CalcTotalWatchdogBudgetMs(probe_timeout_ms_, skip_pf);
    pthread_mutex_lock(&worker_reprobe_mu_);
    worker_pid_ = pid;
    worker_sock_fd_ = sv[0];
    worker_state_ = 1; /* starting */
    worker_init_phase_ = skip_pf ? 2u : 1u;
    worker_skip_preflight_cur_ = skip_pf;
    worker_spawn_ms_ = spawn_now_ms;
    worker_phase_start_ms_ = spawn_now_ms;
    worker_last_pf_ms_ = 0ULL;
    worker_last_main_ms_ = 0ULL;
    worker_last_total_ms_ = 0ULL;
    worker_last_pf_cams_ = 0u;
    copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), skip_pf ? "skipped" : "running");
    worker_stream_configured_ = false;
    worker_session_touched_ = false;
    worker_consec_timeout_count_ = 0u;
    worker_inflight_configure_opmode_ = -1;
    worker_active_hal_opmode_ = -1;
    worker_failed_sensor_mask_ = 0u;
    ++worker_generation_;
    gen_cur = worker_generation_;
    hal_published_ = false;
    worker_last_status_.xrisp_present = node_st.xrisp_present;
    worker_last_status_.isp_fw_present = node_st.isp_fw_present;
    worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "os4_hw_initializing");
    pthread_mutex_unlock(&worker_reprobe_mu_);
    SyncWatchdogDiagSnapshot(true, false);
    Os4HalBridge::WriteDiagLine(
        "isp_worker_spawned: worker_pid=%d generation=%u skip_preflight=%u stage_budget_ms=%llu total_budget_ms=%llu exe=%s",
        static_cast<int>(pid),
        gen_cur,
        skip_pf ? 1u : 0u,
        static_cast<unsigned long long>(stage_budget_ms),
        static_cast<unsigned long long>(total_budget_ms),
        worker_exe_path_);
    return 0;
}

bool DijunCamServerCore::IsHardwarePrereqReadyForReprobe() const
{
    if (!IsProviderCandidateReadable()) {
        return false;
    }
    if (!async_cfg_.require_xrisp_dev) {
        return true;
    }
    if (async_xrisp_[0] != '\0') {
        return access(async_xrisp_, R_OK) == 0;
    }
    return access("/dev/xrisp-manager", R_OK) == 0 || access("/dev/media0", R_OK) == 0;
}

bool DijunCamServerCore::SampleSensorSocketEdge(uint64_t now_ms, bool force_sample)
{
    const char *spath = ResolveSensorSocketPath();
    if (!spath || !spath[0]) {
        pthread_mutex_lock(&worker_reprobe_mu_);
        sensor_sock_sampled_ = true;
        sensor_sock_seen_ = false;
        sensor_sock_dev_ = 0;
        sensor_sock_ino_ = 0;
        sensor_sock_last_poll_ms_ = now_ms;
        pthread_mutex_unlock(&worker_reprobe_mu_);
        return false;
    }

    if (!force_sample) {
        pthread_mutex_lock(&worker_reprobe_mu_);
        const uint64_t last_poll = sensor_sock_last_poll_ms_;
        const bool already_sampled = sensor_sock_sampled_;
        pthread_mutex_unlock(&worker_reprobe_mu_);
        if (already_sampled && now_ms >= last_poll && (now_ms - last_poll) < 50ULL) {
            return false;
        }
    }

    struct stat sst{};
    const bool present = (lstat(spath, &sst) == 0 && S_ISSOCK(sst.st_mode));
    bool raised_edge = false;
    pthread_mutex_lock(&worker_reprobe_mu_);
    sensor_sock_last_poll_ms_ = now_ms;
    if (present) {
        const bool changed = (!sensor_sock_seen_ ||
                              sst.st_dev != sensor_sock_dev_ ||
                              sst.st_ino != sensor_sock_ino_);
        if (changed && sensor_sock_sampled_) {
            sensor_sock_edge_pending_ = true;
            sensor_sock_summary_dirty_ = true;
            raised_edge = true;
        }
        sensor_sock_seen_ = true;
        sensor_sock_dev_ = sst.st_dev;
        sensor_sock_ino_ = sst.st_ino;
    } else {
        if (sensor_sock_seen_ && sensor_sock_sampled_) {
            sensor_sock_summary_dirty_ = true;
        }
        sensor_sock_seen_ = false;
        sensor_sock_dev_ = 0;
        sensor_sock_ino_ = 0;
    }
    sensor_sock_sampled_ = true;
    pthread_mutex_unlock(&worker_reprobe_mu_);

    if (raised_edge) {
        Os4HalBridge::WriteDiagLine("isp_worker_sensor_sock_ready: path=%s", spath);
    }
    return raised_edge;
}

void DijunCamServerCore::WriteHostStatusFileAtomic(const struct dijun_os4_hal_status &st) const
{
    const char *st_path = getenv("DIJUN_CAM_HOST_STATUS_FILE");
    if (!st_path || !st_path[0]) {
#if defined(DIJUN_HOST_UNITTEST)
        return;
#else
        st_path = "/dev/unix/socket/dijun/cam.host.status";
#endif
    }
#if defined(DIJUN_HOST_UNITTEST)
    char abs_st_path[256]{};
    if (st_path[0] != '/') {
        char cwd_buf[192]{};
        if (getcwd(cwd_buf, sizeof(cwd_buf)) != nullptr) {
            int pn = snprintf(abs_st_path, sizeof(abs_st_path), "%s/%s", cwd_buf, st_path);
            if (pn > 0 && static_cast<size_t>(pn) < sizeof(abs_st_path)) {
                st_path = abs_st_path;
            }
        }
    }
#endif
    char sbuf[256]{};
    int sn = snprintf(
        sbuf, sizeof(sbuf),
        "ns=%s pid=%d backend=%s(%u) reason=%s xrisp=%u fw=%u cams=%u\n",
#if defined(__ANDROID__)
        "bionic_sidecar",
#else
        "ohos_host",
#endif
        static_cast<int>(getpid()),
        (st.backend == DIJUN_CAM_BACKEND_OS4_HW) ? "OS4_HW" : "DEGRADED_SW",
        st.backend,
        st.reason[0] ? st.reason : "unknown",
        st.xrisp_present,
        st.isp_fw_present,
        st.hw_camera_count);
    if (sn > 0) {
        const size_t wlen = (static_cast<size_t>(sn) < sizeof(sbuf))
                                ? static_cast<size_t>(sn)
                                : (sizeof(sbuf) - 1u);
        (void)AtomicWriteReadOnlyFile0644(st_path, sbuf, wlen, nullptr);
    }
}

void DijunCamServerCore::SyncWatchdogDiagSnapshot(bool publish_summary, bool publish_host_status)
{
    struct dijun_os4_hal_status status_copy{};
    const uint64_t now_ms = monotonic_ms();
    pthread_mutex_lock(&worker_reprobe_mu_);
    WorkerWatchdogDiag d{};
    d.worker_state = worker_state_;
    d.worker_pid = (worker_pid_ > 0) ? static_cast<int32_t>(worker_pid_) : 0;
    d.generation = worker_generation_;
    d.init_phase = worker_init_phase_;
    d.backend = worker_last_status_.backend;
    d.xrisp_present = worker_last_status_.xrisp_present;
    d.isp_fw_present = worker_last_status_.isp_fw_present;
    d.hw_camera_count = worker_last_status_.hw_camera_count;
    d.preflight_hw_cams = worker_last_pf_cams_;
    d.degraded_retries = worker_degraded_retries_;
    d.ondemand_reprobes = worker_ondemand_reprobes_;
    d.total_reprobes = worker_total_reprobes_;
    d.crash_streak = worker_crash_streak_;
    d.sensor_sock_ready = sensor_sock_seen_ ? 1u : 0u;
    d.preflight_elapsed_ms = worker_last_pf_ms_;
    d.main_init_elapsed_ms = worker_last_main_ms_;
    d.total_init_elapsed_ms = worker_last_total_ms_;
    d.probe_timeout_ms = probe_timeout_ms_;
    d.stage_budget_ms = CalcStageWatchdogBudgetMs(probe_timeout_ms_);
    d.total_budget_ms = CalcTotalWatchdogBudgetMs(probe_timeout_ms_, worker_skip_preflight_cur_);
    d.cooldown_ms = worker_reprobe_cooldown_ms_;
    d.updated_mono_ms = now_ms;
    copy_cstr(d.preflight_status, sizeof(d.preflight_status),
              worker_last_pf_status_[0] ? worker_last_pf_status_ : "none");
    copy_cstr(d.reason, sizeof(d.reason),
              worker_last_status_.reason[0] ? worker_last_status_.reason : "unknown");
    copy_cstr(d.last_fail_reason, sizeof(d.last_fail_reason),
              worker_last_fail_reason_[0] ? worker_last_fail_reason_ : "none");
    copy_cstr(d.last_trigger, sizeof(d.last_trigger),
              worker_last_trigger_[0] ? worker_last_trigger_ : "boot");
    d.rpc_timeout_kills = worker_rpc_timeout_kills_;
    d.slowmo_hung_opmode_mask = slowmo_hung_opmode_mask_;
    d.worker_consec_timeouts = worker_consec_timeout_count_;
    d.tof_idle_cleanups = tof_idle_cleanup_count_;
    d.sensor_sock_reconnects = sensor_sock_reconnect_count_;
    status_copy = worker_last_status_;
    pthread_mutex_unlock(&worker_reprobe_mu_);

    /* Write atomic on-disk status/summary files BEFORE publishing watchdog_diag_cache_
     * (strictly lock-free) so any reader observing a state transition via GetWorkerWatchdogDiag()
     * is guaranteed to observe the matching renamed files on disk without a stale-read window. */
    if (publish_host_status) {
        WriteHostStatusFileAtomic(status_copy);
    }
    if (publish_summary) {
        const char *sum_path = ResolveHostSummaryPath();
        if (sum_path && sum_path[0]) {
            (void)WriteHostSummarySnapshot(sum_path, d, nullptr);
        }
    }

    pthread_mutex_lock(&worker_reprobe_mu_);
    watchdog_diag_cache_ = d;
    pthread_mutex_unlock(&worker_reprobe_mu_);
}

void DijunCamServerCore::GetWorkerWatchdogDiag(WorkerWatchdogDiag *out)
{
    if (!out) {
        return;
    }
    pthread_mutex_lock(&worker_reprobe_mu_);
    *out = watchdog_diag_cache_;
    out->rpc_timeout_kills = worker_rpc_timeout_kills_;
    out->slowmo_hung_opmode_mask = slowmo_hung_opmode_mask_;
    out->worker_consec_timeouts = worker_consec_timeout_count_;
    out->tof_idle_cleanups = tof_idle_cleanup_count_;
    pthread_mutex_unlock(&worker_reprobe_mu_);
}

void DijunCamServerCore::GetZoomRoutingDiag(ZoomRoutingDiag *out)
{
    if (!out) {
        return;
    }
    pthread_mutex_lock(&worker_reprobe_mu_);
    *out = zoom_routing_cache_;
    pthread_mutex_unlock(&worker_reprobe_mu_);
}

bool DijunCamServerCore::WriteHostSummarySnapshot(
    const char *path,
    const WorkerWatchdogDiag &d,
    int *out_errno) noexcept
{
    if (!path || !path[0]) {
        if (out_errno) {
            *out_errno = 0;
        }
        return false;
    }
    char buf[1024]{};
    int n = snprintf(
        buf, sizeof(buf),
        "version=1\n"
        "ns=%s\n"
        "pid=%d\n"
        "worker_pid=%d\n"
        "generation=%u\n"
        "worker_state=%s\n"
        "backend=%s(%u)\n"
        "reason=%s\n"
        "last_fail_reason=%s\n"
        "init_phase=%s\n"
        "preflight_status=%s\n"
        "preflight_hw_cams=%u\n"
        "preflight_elapsed_ms=%llu\n"
        "main_init_elapsed_ms=%llu\n"
        "total_init_elapsed_ms=%llu\n"
        "probe_timeout_ms=%llu\n"
        "stage_budget_ms=%llu\n"
        "total_budget_ms=%llu\n"
        "degraded_retries=%u\n"
        "ondemand_reprobes=%u\n"
        "total_reprobes=%u\n"
        "crash_streak=%u\n"
        "last_trigger=%s\n"
        "sensor_sock_ready=%u\n"
        "cooldown_ms=%llu\n"
        "xrisp=%u\n"
        "fw=%u\n"
        "cams=%u\n"
        "rpc_timeout_kills=%u\n"
        "slowmo_hung_opmode_mask=0x%x\n"
        "tof_idle_cleanups=%u\n"
        "sensor_sock_reconnects=%u\n"
        "updated_mono_ms=%llu\n",
#if defined(__ANDROID__)
        "bionic_sidecar",
#else
        "ohos_host",
#endif
        static_cast<int>(getpid()),
        d.worker_pid,
        d.generation,
        worker_state_to_str(d.worker_state),
        (d.backend == DIJUN_CAM_BACKEND_OS4_HW) ? "OS4_HW" : "DEGRADED_SW",
        d.backend,
        d.reason[0] ? d.reason : "unknown",
        d.last_fail_reason[0] ? d.last_fail_reason : "none",
        init_phase_to_str(d.init_phase),
        d.preflight_status[0] ? d.preflight_status : "none",
        d.preflight_hw_cams,
        static_cast<unsigned long long>(d.preflight_elapsed_ms),
        static_cast<unsigned long long>(d.main_init_elapsed_ms),
        static_cast<unsigned long long>(d.total_init_elapsed_ms),
        static_cast<unsigned long long>(d.probe_timeout_ms),
        static_cast<unsigned long long>(d.stage_budget_ms),
        static_cast<unsigned long long>(d.total_budget_ms),
        d.degraded_retries,
        d.ondemand_reprobes,
        d.total_reprobes,
        d.crash_streak,
        d.last_trigger[0] ? d.last_trigger : "boot",
        d.sensor_sock_ready,
        static_cast<unsigned long long>(d.cooldown_ms),
        d.xrisp_present,
        d.isp_fw_present,
        d.hw_camera_count,
        d.rpc_timeout_kills,
        d.slowmo_hung_opmode_mask,
        d.tof_idle_cleanups,
        d.sensor_sock_reconnects,
        static_cast<unsigned long long>(d.updated_mono_ms));
    if (n <= 0) {
        if (out_errno) {
            *out_errno = EINVAL;
        }
        return false;
    }
    const size_t wlen = (static_cast<size_t>(n) < sizeof(buf))
                            ? static_cast<size_t>(n)
                            : (sizeof(buf) - 1u);
    return AtomicWriteReadOnlyFile0644(path, buf, wlen, out_errno);
}

bool DijunCamServerCore::PublishHostSummary(int *out_errno)
{
    const char *path = ResolveHostSummaryPath();
    if (!path || !path[0]) {
        if (out_errno) {
            *out_errno = 0;
        }
        return false;
    }
    WorkerWatchdogDiag d{};
    GetWorkerWatchdogDiag(&d);
    return WriteHostSummarySnapshot(path, d, out_errno);
}

bool DijunCamServerCore::TryRequestOnDemandReprobe(ReprobeTrigger trigger)
{
    const uint64_t now_ms = monotonic_ms();
    bool is_initial_backoff = false;
    uint32_t log_retry = 0u;
    uint32_t log_ondemand = 0u;
    uint32_t log_streak = 0u;
    char prev_reason[64]{};

    pthread_mutex_lock(&worker_reprobe_mu_);
    if (!isolated_worker_mode_ || !async_cfg_.enable_hw_probe ||
        active_route_ == DIJUN_CAM_ROUTE_ANCO_B) {
        pthread_mutex_unlock(&worker_reprobe_mu_);
        return false;
    }
    if (worker_state_ != 3 || worker_pid_ > 0 || worker_reap_pending_pid_ > 1 ||
        worker_reprobe_in_flight_) {
        pthread_mutex_unlock(&worker_reprobe_mu_);
        return false;
    }
    if (worker_rpc_respawn_pending_ && now_ms < worker_rpc_respawn_backoff_until_ms_) {
        pthread_mutex_unlock(&worker_reprobe_mu_);
        return false;
    }

    const bool in_initial_window =
        (worker_crash_streak_ <= 3u && worker_degraded_retries_ < kInitialDegradedBackoffRetries);
    if (in_initial_window) {
        const uint32_t shift = (worker_degraded_retries_ < 4u) ? worker_degraded_retries_ : 4u;
        const uint64_t backoff_ms = 200ULL << shift;
        if (now_ms < worker_degraded_since_ms_ ||
            (now_ms - worker_degraded_since_ms_) < backoff_ms) {
            pthread_mutex_unlock(&worker_reprobe_mu_);
            return false;
        }
        is_initial_backoff = true;
    } else {
        if (trigger == ReprobeTrigger::kPeriodicTick) {
            pthread_mutex_unlock(&worker_reprobe_mu_);
            return false;
        }
        const uint64_t gate_ms =
            (worker_degraded_since_ms_ >= worker_last_reprobe_ms_)
                ? worker_degraded_since_ms_
                : worker_last_reprobe_ms_;
        const uint64_t cooldown_ms = worker_reprobe_cooldown_ms_;
        if (now_ms < gate_ms || (now_ms - gate_ms) < cooldown_ms) {
            pthread_mutex_unlock(&worker_reprobe_mu_);
            return false;
        }
    }

    if (!in_initial_window && trigger == ReprobeTrigger::kSensorReady &&
        now_ms < sensor_prereq_backoff_until_ms_) {
        pthread_mutex_unlock(&worker_reprobe_mu_);
        return false;
    }

    /* Cross-thread callers while RunLoop is active enqueue safely without calling fork() directly. */
    if (runloop_active_ && !pthread_equal(pthread_self(), runloop_tid_)) {
        const uint32_t encoded = static_cast<uint32_t>(trigger) + 1u;
        const bool accepted = (pending_async_reprobe_trigger_ == 0u);
        if (accepted) {
            pending_async_reprobe_trigger_ = encoded;
        }
        pthread_mutex_unlock(&worker_reprobe_mu_);
        return accepted;
    }

    worker_reprobe_in_flight_ = true;
    pthread_mutex_unlock(&worker_reprobe_mu_);

    /* Strictly outside worker_reprobe_mu_: filesystem check & fork/exec! */
    const bool prereq_ok = IsHardwarePrereqReadyForReprobe();
    if (!prereq_ok) {
        pthread_mutex_lock(&worker_reprobe_mu_);
        if (trigger == ReprobeTrigger::kSensorReady) {
            sensor_prereq_backoff_until_ms_ = now_ms + 500ULL;
        }
        worker_reprobe_in_flight_ = false;
        pthread_mutex_unlock(&worker_reprobe_mu_);
        return false;
    }

    const char *trig_name =
        is_initial_backoff && trigger == ReprobeTrigger::kPeriodicTick
            ? "backoff"
            : reprobe_trigger_to_str(trigger);

    pthread_mutex_lock(&worker_reprobe_mu_);
    if (worker_state_ != 3 || worker_pid_ > 0 || worker_reap_pending_pid_ > 1) {
        worker_reprobe_in_flight_ = false;
        pthread_mutex_unlock(&worker_reprobe_mu_);
        return false;
    }
    if (is_initial_backoff) {
        ++worker_degraded_retries_;
        worker_ondemand_attempt_active_ = false;
    } else {
        ++worker_ondemand_reprobes_;
        /* Keep initial backoff budget exhausted and mark this spawn as a single on-demand
         * attempt so a failed or crashing reprobe drops straight back to DEGRADED_SW(3)
         * after ONE attempt (respecting cooldown_ms), without resetting crash_streak_
         * prematurely or triggering a secondary 8-shot backoff / 4-shot crash storm. */
        if (worker_degraded_retries_ < kInitialDegradedBackoffRetries) {
            worker_degraded_retries_ = kInitialDegradedBackoffRetries;
        }
        worker_ondemand_attempt_active_ = true;
    }
    ++worker_total_reprobes_;
    worker_last_reprobe_ms_ = now_ms;
    sensor_prereq_backoff_until_ms_ = 0ULL;
    if (trigger == ReprobeTrigger::kSensorReady) {
        sensor_sock_edge_pending_ = false;
    }
    log_retry = worker_degraded_retries_;
    log_ondemand = worker_ondemand_reprobes_;
    log_streak = worker_crash_streak_;
    copy_cstr(prev_reason, sizeof(prev_reason), worker_last_status_.reason);
    copy_cstr(worker_last_trigger_, sizeof(worker_last_trigger_), trig_name);
    worker_state_ = 0;
    pthread_mutex_unlock(&worker_reprobe_mu_);

    Os4HalBridge::WriteDiagLine(
        "isp_worker_degraded_self_heal_retry: trigger=%s mode=%s retry=%u ondemand=%u streak=%u prev_reason=%s",
        trig_name,
        is_initial_backoff ? "initial_backoff" : "ondemand_cooldown",
        log_retry,
        log_ondemand,
        log_streak,
        prev_reason);

    const int spawn_rc = SpawnIspWorker(trig_name);

    pthread_mutex_lock(&worker_reprobe_mu_);
    const bool spawned_ok = (spawn_rc == 0 && worker_state_ == 1);
    if (!spawned_ok) {
        worker_ondemand_attempt_active_ = false;
    }
    worker_reprobe_in_flight_ = false;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    return spawned_ok;
}

bool DijunCamServerCore::IsProviderCandidateReadable() const
{
    if (async_provider_[0] != '\0') {
        return access(async_provider_, R_OK) == 0;
    }
    static const char *const kDefaultProviders[] = {
        "/vendor/lib64/librcam_rci_provider_wrapper.so",
        "/vendor/lib64/hw/camera.xring.so",
        "/odm/lib64/librcam_rci_provider_wrapper.so",
    };
    for (size_t i = 0; i < sizeof(kDefaultProviders) / sizeof(kDefaultProviders[0]); ++i) {
        if (access(kDefaultProviders[i], R_OK) == 0) {
            return true;
        }
    }
    return false;
}

pid_t DijunCamServerCore::worker_reap_pending_pid()
{
    pthread_mutex_lock(&worker_reprobe_mu_);
    const pid_t p = worker_reap_pending_pid_;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    return p;
}

uint32_t DijunCamServerCore::worker_reap_timeouts()
{
    pthread_mutex_lock(&worker_reprobe_mu_);
    const uint32_t c = worker_reap_timeouts_;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    return c;
}

bool DijunCamServerCore::PollPendingWorkerReap()
{
    pthread_mutex_lock(&worker_reprobe_mu_);
    const pid_t ppid = worker_reap_pending_pid_;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    if (ppid <= 1) {
        return true;
    }

    int ws = 0;
    const pid_t wr = worker_waitpid_wnohang(ppid, &ws);
    if (wr == 0) {
        (void)worker_send_signal(ppid, SIGKILL);
        return false;
    }
    if (wr == ppid || (wr < 0 && errno == ECHILD)) {
        const uint64_t now_ms = monotonic_ms();
        uint64_t waited_ms = 0ULL;
        pthread_mutex_lock(&worker_reprobe_mu_);
        if (worker_reap_pending_pid_ == ppid) {
            if (worker_reap_pending_since_ms_ > 0ULL && now_ms >= worker_reap_pending_since_ms_) {
                waited_ms = now_ms - worker_reap_pending_since_ms_;
            }
            worker_reap_pending_pid_ = -1;
            worker_reap_pending_since_ms_ = 0ULL;
            if (worker_state_ == 5) {
                worker_state_ = 3;
                worker_degraded_since_ms_ = now_ms;
                copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "worker_reap_cleared");
            }
        }
        pthread_mutex_unlock(&worker_reprobe_mu_);
        MaybeCleanupTofWhenAllSessionsIdle("reap_pending_cleared");
        Os4HalBridge::WriteHostEventLine(
            "isp_worker_reap_pending_cleared: pid=%d waited_ms=%llu",
            static_cast<int>(ppid),
            static_cast<unsigned long long>(waited_ms));
        SyncWatchdogDiagSnapshot(true, true);
        return true;
    }
    return false;
}

#if defined(DIJUN_HOST_UNITTEST)
void DijunCamServerCore::TestSetWorkerReapHooks(const TestWorkerReapHooks *hooks) noexcept
{
    pthread_mutex_lock(&g_test_reap_hooks_mu);
    if (hooks) {
        g_test_reap_hooks = *hooks;
        g_test_reap_hooks_installed = true;
    } else {
        g_test_reap_hooks = {};
        g_test_reap_hooks_installed = false;
    }
    pthread_mutex_unlock(&g_test_reap_hooks_mu);
}

void DijunCamServerCore::TestInjectWorkerForReap(pid_t pid, int sock_fd, int state)
{
    pthread_mutex_lock(&worker_reprobe_mu_);
    isolated_worker_mode_ = true;
    worker_pid_ = pid;
    worker_sock_fd_ = sock_fd;
    worker_state_ = state;
    pthread_mutex_unlock(&worker_reprobe_mu_);
}

void DijunCamServerCore::TestTriggerRpcTimeoutWatchdog(uint16_t opcode, bool is_timeout)
{
    HandleWorkerRpcTimeoutWatchdog(opcode, is_timeout);
}

int DijunCamServerCore::TestTrySpawnIspWorker(const char *trigger_name)
{
    return SpawnIspWorker(trigger_name);
}

bool DijunCamServerCore::TestTryDispatchPendingRpcRespawn(uint64_t now_ms)
{
    return TryDispatchPendingRpcWatchdogRespawn(now_ms);
}
#endif

int DijunCamServerCore::EnsureIspWorkerStarted()
{
    if (!isolated_worker_mode_) {
        return 0;
    }
    if (!PollPendingWorkerReap()) {
        return 0;
    }
    if (worker_state_ == 0 && worker_pid_ <= 0) {
        return SpawnIspWorker("boot");
    }
    if (TryDispatchPendingRpcWatchdogRespawn(monotonic_ms())) {
        return 0;
    }
    /* W49G-T3 + C-P0-1 Self-Healing: initial 8-shot exponential backoff (200ms..3200ms) while assets mount;
     * after 8 shots are exhausted, never lock permanently in DEGRADED_SW -- client Acquire/Enum or
     * sensor.v1 socket readiness triggers cooldown-throttled on-demand reprobe via TryRequestOnDemandReprobe(). */
    (void)TryRequestOnDemandReprobe(ReprobeTrigger::kPeriodicTick);
    return 0;
}

void DijunCamServerCore::CloseAndReapIspWorker(
    bool fast_yield_route_b,
    uint32_t *out_closed_fds,
    uint64_t *out_elapsed_us)
{
    if (out_closed_fds) *out_closed_fds = 0u;
    if (out_elapsed_us) *out_elapsed_us = 0ULL;

    const uint64_t t0_ns = monotonic_ns();
    uint32_t closed_fds = 0u;

    if (worker_pid_ > 0) {
        closed_fds = Os4HalBridge::CountOpenXrispFdsForPid(
            static_cast<int32_t>(worker_pid_),
            async_xrisp_[0] ? async_xrisp_ : nullptr);
    }

    if (fast_yield_route_b && stale_async_cfg_seq_ != 0u) {
        ++stale_async_cfg_drops_;
    }
    if (worker_sock_fd_ >= 0 && worker_pid_ > 0 && !(fast_yield_route_b && stale_async_cfg_seq_ != 0u)) {
        struct dijun_sc_hdr40 yhdr{};
        yhdr.subsys = DIJUN_SC_SUBSYS_CAM;
        yhdr.opcode = DIJUN_ISP_WKR_OP_YIELD_EXIT;
        yhdr.flags = DIJUN_SC_FLAG_REQ;
        yhdr.seq_id = worker_seq_gen_++;
        if (dijun_sc_send_nofd(worker_sock_fd_, &yhdr, nullptr, 0) == 0) {
            const uint64_t wait_budget_ms = fast_yield_route_b ? 12ULL : 25ULL;
            const uint64_t yt0 = monotonic_ms();
            uint8_t ybuf[2048];
            for (int drain = 0; drain < 8; ++drain) {
                const uint64_t ynow = monotonic_ms();
                if (ynow >= yt0 + wait_budget_ms) {
                    break;
                }
                const int rem = static_cast<int>((yt0 + wait_budget_ms) - ynow);
                struct pollfd pfd{worker_sock_fd_, POLLIN, 0};
                if (poll(&pfd, 1, rem) <= 0 || !(pfd.revents & POLLIN)) {
                    break;
                }
                struct dijun_sc_hdr40 rhdr{};
                int rx_fds[DIJUN_SC_MAX_FDS];
                if (dijun_sc_recv(worker_sock_fd_, &rhdr, ybuf, sizeof(ybuf), rx_fds, nullptr) != 0) {
                    break;
                }
                dijun_close_fds(rx_fds, rhdr.fd_count);
                if (rhdr.opcode == DIJUN_ISP_WKR_EVT_STAGE ||
                    rhdr.opcode == DIJUN_ISP_WKR_EVT_READY) {
                    continue;
                }
                if (rhdr.opcode == DIJUN_ISP_WKR_OP_YIELD_EXIT &&
                    rhdr.seq_id == yhdr.seq_id &&
                    rhdr.payload_len >= sizeof(uint32_t)) {
                    uint32_t rep_fds = 0u;
                    memcpy(&rep_fds, ybuf, sizeof(rep_fds));
                    if (rep_fds > closed_fds) {
                        closed_fds = rep_fds;
                    }
                    break;
                }
            }
        }
    }

    if (worker_sock_fd_ >= 0) {
        close(worker_sock_fd_);
        worker_sock_fd_ = -1;
    }

    if (worker_pid_ > 1) {
        const pid_t target_pid = worker_pid_;
        int ws = 0;
        pid_t wr = worker_waitpid_wnohang(target_pid, &ws);
        for (int spin = 0; wr == 0 && spin < 10; ++spin) {
            usleep(1000);
            wr = worker_waitpid_wnohang(target_pid, &ws);
        }
        if (wr == 0) {
            /* Escalate to SIGTERM (async-signal-safe SYS_exit_group(0) in worker) */
            (void)worker_send_signal(target_pid, SIGTERM);
            for (int spin = 0; wr == 0 && spin < 20; ++spin) {
                usleep(1000);
                wr = worker_waitpid_wnohang(target_pid, &ws);
            }
        }
        bool reaped = (wr == target_pid || (wr < 0 && errno == ECHILD));
        if (!reaped) {
            /* P1-11: Bounded SIGKILL + WNOHANG poll instead of unbounded blocking waitpid(0). */
            reaped = bounded_sigkill_and_poll_reap(
                target_pid, resolve_worker_reap_budget_ms(), nullptr, &ws);
        }
        pthread_mutex_lock(&worker_reprobe_mu_);
        worker_pid_ = -1;
        if (reaped) {
            if (worker_reap_pending_pid_ == target_pid) {
                worker_reap_pending_pid_ = -1;
                worker_reap_pending_since_ms_ = 0ULL;
            }
        } else {
            worker_reap_pending_pid_ = target_pid;
            worker_reap_pending_since_ms_ = monotonic_ms();
            ++worker_reap_timeouts_;
            worker_state_ = 5; /* reap_pending: forbid hardware respawn until old PID exits */
            worker_init_phase_ = 3u;
            worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
            copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "worker_reap_pending");
            copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), "worker_reap_pending");
        }
        pthread_mutex_unlock(&worker_reprobe_mu_);
        Os4HalBridge::WriteDiagLine(
            reaped
                ? "isp_worker_terminated: pid=%d route_b=%u closed_xrisp_fds=%u elapsed_us=%llu"
                : "isp_worker_reap_pending: pid=%d route_b=%u closed_xrisp_fds=%u elapsed_us=%llu",
            static_cast<int>(target_pid),
            fast_yield_route_b ? 1u : 0u,
            closed_fds,
            static_cast<unsigned long long>((monotonic_ns() - t0_ns) / 1000ULL));
    } else if (worker_pid_ > 0) {
        pthread_mutex_lock(&worker_reprobe_mu_);
        worker_pid_ = -1;
        pthread_mutex_unlock(&worker_reprobe_mu_);
    }

    pthread_mutex_lock(&worker_reprobe_mu_);
    worker_stream_configured_ = false;
    worker_session_touched_ = false;
    worker_consec_timeout_count_ = 0u;
    worker_inflight_configure_opmode_ = -1;
    worker_active_hal_opmode_ = -1;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    async_cfg_inflight_ = false;
    async_cfg_seq_ = 0u;
    stale_async_cfg_seq_ = 0u;
    async_cfg_resync_needed_ = false;
    async_cfg_settings_dirty_ = false;
    async_cfg_resync_hops_ = 0u;
    worker_zoom_ois_dirty_ = false;
    PublishZoomRoutingDiagLocked();
    if (out_closed_fds) *out_closed_fds = closed_fds;
    if (out_elapsed_us) *out_elapsed_us = (monotonic_ns() - t0_ns) / 1000ULL;
}

bool DijunCamServerCore::TryDispatchPendingRpcWatchdogRespawn(uint64_t now_ms)
{
    if (!isolated_worker_mode_ || !async_cfg_.enable_hw_probe) {
        return false;
    }
    if (!PollPendingWorkerReap()) {
        return false;
    }
    const uint64_t window_ms =
        resolve_rpc_wd_u64_ms("DIJUN_CAM_RPC_WD_WINDOW_MS", kRpcWatchdogWindowMs, 100ULL, 600000ULL);
    pthread_mutex_lock(&worker_reprobe_mu_);
    if (!worker_rpc_respawn_pending_ || worker_state_ != 3 || worker_pid_ > 0 ||
        worker_reap_pending_pid_ > 1 || worker_reprobe_in_flight_ ||
        active_route_ == DIJUN_CAM_ROUTE_ANCO_B) {
        pthread_mutex_unlock(&worker_reprobe_mu_);
        return false;
    }
    if (now_ms < worker_rpc_respawn_backoff_until_ms_) {
        pthread_mutex_unlock(&worker_reprobe_mu_);
        return false;
    }
    if (worker_rpc_respawn_window_start_ms_ == 0ULL ||
        now_ms < worker_rpc_respawn_window_start_ms_ ||
        (now_ms - worker_rpc_respawn_window_start_ms_) >= window_ms) {
        worker_rpc_respawn_window_start_ms_ = now_ms;
        worker_rpc_respawns_in_window_ = 0u;
    }
    if (worker_rpc_respawns_in_window_ >= kRpcWatchdogMaxRespawnsPerWindow) {
        const uint64_t rem =
            (worker_rpc_respawn_window_start_ms_ + window_ms > now_ms)
                ? (worker_rpc_respawn_window_start_ms_ + window_ms - now_ms)
                : 0ULL;
        if (rem > 0ULL) {
            worker_rpc_respawn_backoff_until_ms_ = now_ms + rem;
            pthread_mutex_unlock(&worker_reprobe_mu_);
            return false;
        }
        worker_rpc_respawn_window_start_ms_ = now_ms;
        worker_rpc_respawns_in_window_ = 0u;
    }
    worker_rpc_respawn_pending_ = false;
    worker_reprobe_in_flight_ = true;
    ++worker_rpc_respawns_in_window_;
    worker_state_ = 0;
    pthread_mutex_unlock(&worker_reprobe_mu_);

    const int src = SpawnIspWorker("rpc_timeout_backoff");

    pthread_mutex_lock(&worker_reprobe_mu_);
    const bool spawned_ok = (src == 0 && worker_state_ == 1);
    worker_reprobe_in_flight_ = false;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    return spawned_ok;
}

void DijunCamServerCore::HandleWorkerRpcTimeoutWatchdog(uint16_t opcode, bool is_timeout)
{
    if (!isolated_worker_mode_) {
        return;
    }
    const uint64_t now_ms = monotonic_ms();
    const uint64_t window_ms =
        resolve_rpc_wd_u64_ms("DIJUN_CAM_RPC_WD_WINDOW_MS", kRpcWatchdogWindowMs, 100ULL, 600000ULL);
    const uint64_t base_backoff_ms =
        resolve_rpc_wd_u64_ms("DIJUN_CAM_RPC_WD_BASE_BACKOFF_MS", kRpcWatchdogBaseBackoffMs, 20ULL, 60000ULL);

    /* Identify if a SLOW-MO/HFR HAL opMode hard-hung inside CONFIGURE, RENDER_FRAME, UPDATE_SET,
     * or STOP_STREAM. Prefer worker-reported stage=10 in-flight opMode, then stage=11 / last
     * committed active HAL opMode; fall back to deterministic prediction only on CONFIGURE before
     * stage=10 arrives. PHOTO and normal 60fps VIDEO timeouts NEVER mutate slowmo_hung_opmode_mask_. */
    const int32_t reported_op = worker_inflight_configure_opmode_;
    const int32_t active_op = worker_active_hal_opmode_;
    const int32_t culprit_op = (reported_op >= 0) ? reported_op : active_op;
    const bool in_slowmo_hfr =
        is_slowmo_or_hfr_mode(settings_.operation_mode) &&
        settings_.fps_max >= 100 &&
        preview_w_ <= 1920u && preview_h_ <= 1080u;
    const bool is_slowmo_trackable_op =
        (opcode == DIJUN_ISP_WKR_OP_CONFIGURE ||
         opcode == DIJUN_ISP_WKR_OP_RENDER_FRAME ||
         opcode == DIJUN_ISP_WKR_OP_UPDATE_SET ||
         opcode == DIJUN_ISP_WKR_OP_STOP_STREAM);

    pid_t target_pid = -1;
    int sock_to_close = -1;
    uint32_t kills_after = 0u;
    uint32_t mask_after = 0u;
    bool mask_advanced = false;
    bool allow_immediate_respawn = false;
    uint64_t applied_backoff_ms = 0ULL;

    pthread_mutex_lock(&worker_reprobe_mu_);
    uint32_t new_hung_bit = 0u;
    if (is_timeout && is_slowmo_trackable_op) {
        if (culprit_op == 0x0001) {
            new_hung_bit = Os4HalBridge::kSlowmoHungBit0x0001;
        } else if (culprit_op == 0x800D) {
            new_hung_bit = Os4HalBridge::kSlowmoHungBit0x800D;
        } else if (culprit_op == 0x8004 && in_slowmo_hfr) {
            new_hung_bit = Os4HalBridge::kSlowmoHungBit0x8004;
        } else if (culprit_op < 0 && opcode == DIJUN_ISP_WKR_OP_CONFIGURE && in_slowmo_hfr) {
            if ((slowmo_hung_opmode_mask_ & Os4HalBridge::kSlowmoHungBit0x0001) == 0u) {
                new_hung_bit = Os4HalBridge::kSlowmoHungBit0x0001;
            } else if ((slowmo_hung_opmode_mask_ & Os4HalBridge::kSlowmoHungBit0x8004) == 0u) {
                new_hung_bit = Os4HalBridge::kSlowmoHungBit0x8004;
            }
        }
    }
    if (new_hung_bit != 0u && (slowmo_hung_opmode_mask_ & new_hung_bit) == 0u) {
        slowmo_hung_opmode_mask_ |= new_hung_bit;
        mask_advanced = true;
    }
    mask_after = slowmo_hung_opmode_mask_;

    target_pid = worker_pid_;
    sock_to_close = worker_sock_fd_;
    worker_sock_fd_ = -1;
    worker_state_ = 3; /* Immediately leave fake 'ready' state */
    worker_init_phase_ = 3u;
    worker_stream_configured_ = false;
    worker_session_touched_ = false;
    worker_consec_timeout_count_ = 0u;
    worker_inflight_configure_opmode_ = -1;
    worker_active_hal_opmode_ = -1;
    async_cfg_inflight_ = false;
    async_cfg_seq_ = 0u;
    stale_async_cfg_seq_ = 0u;
    async_cfg_resync_needed_ = false;
    async_cfg_settings_dirty_ = false;
    async_cfg_resync_hops_ = 0u;
    worker_zoom_ois_dirty_ = false;
    zoom_routing_cache_.async_lens_switch_inflight = 0u;
    SyncTestProbeAtomicsLocked();
    worker_reprobe_in_flight_ = true;
    ++worker_rpc_timeout_kills_;
    kills_after = worker_rpc_timeout_kills_;
    worker_degraded_since_ms_ = now_ms;
    worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "rpc_timeout_watchdog");
    copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), "rpc_timeout_watchdog");
    copy_cstr(worker_last_trigger_, sizeof(worker_last_trigger_), "rpc_timeout_watchdog");
    pthread_mutex_unlock(&worker_reprobe_mu_);

    /* Strictly outside worker_reprobe_mu_: close RPC socket + bounded SIGKILL + WNOHANG reap!
     * P1-11: If worker does not exit within reap budget (e.g. wedged in kernel D-state), mark
     * worker_reap_pending_pid_ / worker_state_=5 and strictly forbid respawning a new hardware
     * worker instance until PollPendingWorkerReap() confirms the old PID has exited. */
    if (sock_to_close >= 0) {
        close(sock_to_close);
    }
    int reap_wstatus = 0;
    bool sent_sigkill = false;
    bool reaped_ok = true;
    if (target_pid > 1) {
        reaped_ok = bounded_sigkill_and_poll_reap(
            target_pid, resolve_worker_reap_budget_ms(), &sent_sigkill, &reap_wstatus);
    }

    if (reaped_ok) {
        /* Kernel has now closed all fds of target_pid (including /dev/vi530x -> tof_release -> __power_off).
         * If no sessions are active, also run idle ToF verification cleanup. */
        MaybeCleanupTofWhenAllSessionsIdle("rpc_timeout_watchdog");
    }

    const uint64_t post_kill_ms = monotonic_ms();
    pthread_mutex_lock(&worker_reprobe_mu_);
    if (worker_pid_ == target_pid) {
        worker_pid_ = -1;
    }
    if (worker_rpc_respawn_window_start_ms_ == 0ULL ||
        post_kill_ms < worker_rpc_respawn_window_start_ms_ ||
        (post_kill_ms - worker_rpc_respawn_window_start_ms_) >= window_ms) {
        worker_rpc_respawn_window_start_ms_ = post_kill_ms;
        worker_rpc_respawns_in_window_ = 0u;
    }

    if (!reaped_ok) {
        allow_immediate_respawn = false;
        worker_reap_pending_pid_ = target_pid;
        worker_reap_pending_since_ms_ = post_kill_ms;
        ++worker_reap_timeouts_;
        worker_state_ = 5; /* reap_pending */
        worker_rpc_respawn_pending_ =
            (active_route_ != DIJUN_CAM_ROUTE_ANCO_B && async_cfg_.enable_hw_probe);
        worker_rpc_respawn_backoff_until_ms_ = post_kill_ms + base_backoff_ms;
        applied_backoff_ms = base_backoff_ms;
        copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "worker_reap_pending");
        copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), "worker_reap_pending");
    } else if (active_route_ == DIJUN_CAM_ROUTE_ANCO_B || !async_cfg_.enable_hw_probe) {
        allow_immediate_respawn = false;
        worker_rpc_respawn_pending_ = false;
    } else if (worker_rpc_respawns_in_window_ == 0u ||
               (mask_advanced && worker_rpc_respawns_in_window_ < kRpcWatchdogMaxRespawnsPerWindow)) {
        allow_immediate_respawn = true;
        worker_rpc_respawn_pending_ = false;
        ++worker_rpc_respawns_in_window_;
        worker_state_ = 0;
    } else {
        allow_immediate_respawn = false;
        const uint32_t exp_idx = (worker_rpc_respawns_in_window_ > 4u) ? 4u : worker_rpc_respawns_in_window_;
        uint64_t b_ms = base_backoff_ms << (exp_idx - 1u);
        if (worker_rpc_respawns_in_window_ >= kRpcWatchdogMaxRespawnsPerWindow) {
            const uint64_t win_end = worker_rpc_respawn_window_start_ms_ + window_ms;
            if (win_end > post_kill_ms && (win_end - post_kill_ms) > b_ms) {
                b_ms = win_end - post_kill_ms;
            }
        }
        applied_backoff_ms = b_ms;
        worker_rpc_respawn_pending_ = true;
        worker_rpc_respawn_backoff_until_ms_ = post_kill_ms + b_ms;
        copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "rpc_timeout_backoff");
    }
    pthread_mutex_unlock(&worker_reprobe_mu_);

    Os4HalBridge::WriteHostEventLine(
        "isp_worker_rpc_timeout_watchdog: opcode=0x%x killed_pid=%d sigkill=%u reaped=%u kills=%u hung_mask=0x%x reported_op=0x%x active_op=0x%x action=%s backoff_ms=%llu",
        static_cast<unsigned>(opcode),
        static_cast<int>(target_pid),
        sent_sigkill ? 1u : 0u,
        reaped_ok ? 1u : 0u,
        kills_after,
        mask_after,
        static_cast<unsigned>(reported_op),
        static_cast<unsigned>(active_op),
        !reaped_ok ? "reap_pending_deferred"
                   : (allow_immediate_respawn ? "respawn_now" : "backoff_deferred"),
        static_cast<unsigned long long>(applied_backoff_ms));

    if (allow_immediate_respawn) {
        (void)SpawnIspWorker("rpc_timeout_watchdog");
    } else {
        fallback_bridge_.SetFallbackTag(reaped_ok ? "rpc_timeout_watchdog" : "worker_reap_pending");
        SyncWatchdogDiagSnapshot(true, true);
    }

    pthread_mutex_lock(&worker_reprobe_mu_);
    worker_reprobe_in_flight_ = false;
    pthread_mutex_unlock(&worker_reprobe_mu_);
}

void DijunCamServerCore::PumpIspWorkerEvents(int wait_ms)
{
    if (!isolated_worker_mode_) {
        return;
    }
    (void)PollPendingWorkerReap();
    if (worker_sock_fd_ >= 0) {
        for (int pkt_idx = 0; pkt_idx < 8 && worker_sock_fd_ >= 0; ++pkt_idx) {
            struct pollfd pfd{worker_sock_fd_, POLLIN, 0};
            int pr = poll(&pfd, 1, (pkt_idx == 0) ? wait_ms : 0);
            if (pr <= 0 || !(pfd.revents & POLLIN)) {
                break;
            }
            uint8_t buf[2048];
            struct dijun_sc_hdr40 hdr{};
            int rx_fds[DIJUN_SC_MAX_FDS];
            if (dijun_sc_recv(worker_sock_fd_, &hdr, buf, sizeof(buf), rx_fds, nullptr) != 0) {
                break;
            }
            dijun_close_fds(rx_fds, hdr.fd_count);

            if (hdr.opcode == DIJUN_ISP_WKR_EVT_STAGE &&
                hdr.payload_len >= sizeof(struct IspWorkerStageMsg)) {
                struct IspWorkerStageMsg smsg{};
                memcpy(&smsg, buf, sizeof(smsg));
                if (smsg.stage == 10u) {
                    if (stale_async_cfg_seq_ == 0u) {
                        worker_inflight_configure_opmode_ = smsg.rc;
                        worker_active_hal_opmode_ = smsg.rc;
                    }
                    continue;
                }
                if (smsg.stage == 11u) {
                    if (stale_async_cfg_seq_ == 0u) {
                        worker_active_hal_opmode_ = smsg.rc;
                    }
                    continue;
                }
                smsg.reason[sizeof(smsg.reason) - 1u] = '\0';
                const uint64_t now_ms = monotonic_ms();
                uint64_t pf_ms_log = 0ULL;
                uint32_t gen_log = 0u;
                pid_t pid_log = -1;
                bool reset_to_main = false;
                pthread_mutex_lock(&worker_reprobe_mu_);
                gen_log = worker_generation_;
                pid_log = worker_pid_;
                if (smsg.stage == 1u) {
                    worker_init_phase_ = 1u;
                    copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "running");
                } else if (smsg.stage == 2u) {
                    /* Preflight PASS: reset phase watchdog clock so main_init gets its own independent budget! */
                    worker_init_phase_ = 2u;
                    worker_phase_start_ms_ = now_ms;
                    const uint64_t fallback_pf =
                        (now_ms >= worker_spawn_ms_) ? (now_ms - worker_spawn_ms_) : 0ULL;
                    worker_last_pf_ms_ = (smsg.elapsed_ms > 0ULL) ? smsg.elapsed_ms : fallback_pf;
                    worker_last_pf_cams_ = smsg.hw_cams;
                    copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "pass");
                    pf_ms_log = worker_last_pf_ms_;
                    reset_to_main = true;
                } else if (smsg.stage == 3u) {
                    const uint64_t fallback_pf =
                        (now_ms >= worker_spawn_ms_) ? (now_ms - worker_spawn_ms_) : 0ULL;
                    worker_last_pf_ms_ = (smsg.elapsed_ms > 0ULL) ? smsg.elapsed_ms : fallback_pf;
                    worker_last_pf_cams_ = smsg.hw_cams;
                    if (smsg.rc == -ETIMEDOUT ||
                        strcmp(smsg.reason, "hal_probe_timeout_fallback") == 0) {
                        copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "timeout");
                    } else if (strncmp(smsg.reason, "preflight_child_sig", 19) == 0) {
                        copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "crashed");
                    } else {
                        copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "failed");
                    }
                    if (smsg.reason[0]) {
                        copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), smsg.reason);
                    }
                } else if (smsg.stage == 4u) {
                    worker_init_phase_ = 2u;
                    worker_phase_start_ms_ = now_ms;
                    copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "skipped");
                }
                pthread_mutex_unlock(&worker_reprobe_mu_);
                if (reset_to_main) {
                    Os4HalBridge::WriteDiagLine(
                        "isp_worker_stage_progress: worker_pid=%d generation=%u stage=preflight_pass hw_cams=%u pf_ms=%llu main_budget_ms=%llu total_budget_ms=%llu",
                        static_cast<int>(pid_log),
                        gen_log,
                        smsg.hw_cams,
                        static_cast<unsigned long long>(pf_ms_log),
                        static_cast<unsigned long long>(CalcStageWatchdogBudgetMs(probe_timeout_ms_)),
                        static_cast<unsigned long long>(CalcTotalWatchdogBudgetMs(probe_timeout_ms_, false)));
                }
                SyncWatchdogDiagSnapshot(true, false);
                continue;
            }

            if (hdr.opcode == DIJUN_ISP_WKR_OP_CONFIGURE &&
                stale_async_cfg_seq_ != 0u &&
                hdr.seq_id == stale_async_cfg_seq_) {
                stale_async_cfg_seq_ = 0u;
                ++stale_async_cfg_drops_;
                SyncTestProbeAtomicsLocked();
                continue;
            }

            if (async_cfg_inflight_ &&
                hdr.opcode == DIJUN_ISP_WKR_OP_CONFIGURE &&
                hdr.seq_id == async_cfg_seq_) {
                struct IspWorkerStateResp sresp{};
                const bool has_sresp = (hdr.payload_len >= sizeof(sresp));
                if (has_sresp) {
                    memcpy(&sresp, buf, sizeof(sresp));
                }
                CompleteAsyncWorkerConfigureLocked(hdr.status, has_sresp ? &sresp : nullptr);
                continue;
            }

            if (hdr.opcode == DIJUN_ISP_WKR_EVT_READY &&
                hdr.payload_len >= sizeof(struct IspWorkerReadyMsg)) {
                struct IspWorkerReadyMsg rdy{};
                memcpy(&rdy, buf, sizeof(rdy));
                rdy.status.reason[sizeof(rdy.status.reason) - 1u] = '\0';
                const uint64_t now_ms = monotonic_ms();
                const pid_t rdy_pid = worker_pid_;
                uint32_t gen_log = 0u;
                uint64_t log_pf_ms = 0ULL;
                uint64_t log_main_ms = 0ULL;
                uint64_t log_total_ms = 0ULL;
                worker_failed_sensor_mask_ = rdy.failed_sensor_mask;
                worker_last_hw_diag_ = rdy.hw_diag;
                for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
                    sensors_[i].hal_backend = rdy.status.backend;
                }
                const bool is_hw_ok = (rdy.status.backend == DIJUN_CAM_BACKEND_OS4_HW);
                pthread_mutex_lock(&worker_reprobe_mu_);
                gen_log = worker_generation_;
                worker_last_status_ = rdy.status;
                if (worker_spawn_ms_ > 0ULL && now_ms >= worker_spawn_ms_) {
                    worker_last_total_ms_ = now_ms - worker_spawn_ms_;
                }
                if (worker_init_phase_ == 2u && worker_phase_start_ms_ > 0ULL &&
                    now_ms >= worker_phase_start_ms_) {
                    worker_last_main_ms_ = now_ms - worker_phase_start_ms_;
                }
                log_pf_ms = worker_last_pf_ms_;
                log_main_ms = worker_last_main_ms_;
                log_total_ms = worker_last_total_ms_;
                worker_init_phase_ = 3u;
                worker_ondemand_attempt_active_ = false;
                if (is_hw_ok) {
                    worker_preflight_passed_once_ = true;
                    worker_state_ = 2; /* ready */
                    worker_crash_streak_ = 0u;
                    worker_degraded_retries_ = 0u;
                    worker_degraded_since_ms_ = 0ULL;
                    worker_consec_timeout_count_ = 0u;
                    worker_rpc_respawn_pending_ = false;
                    sensor_sock_edge_pending_ = false;
                } else {
                    worker_state_ = 3; /* degraded */
                    worker_degraded_since_ms_ = now_ms;
                    if (rdy.status.reason[0]) {
                        copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), rdy.status.reason);
                    }
                }
                pthread_mutex_unlock(&worker_reprobe_mu_);
                if (!is_hw_ok) {
                    fallback_bridge_.SetFallbackTag(rdy.status.reason);
                    /* Reap idle degraded child so it never hangs forever in poll(-1)
                     * and allows EnsureIspWorkerStarted()/TryRequestOnDemandReprobe() to self-heal. */
                    CloseAndReapIspWorker(false, nullptr, nullptr);
                }
                hal_published_ = true;
                SyncWatchdogDiagSnapshot(true, true);
                Os4HalBridge::WriteDiagLine(
                    "isp_worker_ready: worker_pid=%d generation=%u backend=%u reason=%s pf_ms=%llu main_ms=%llu total_ms=%llu",
                    static_cast<int>(rdy_pid),
                    gen_log,
                    rdy.status.backend,
                    rdy.status.reason,
                    static_cast<unsigned long long>(log_pf_ms),
                    static_cast<unsigned long long>(log_main_ms),
                    static_cast<unsigned long long>(log_total_ms));
                return;
            }
        }
    }

    if (worker_pid_ > 0) {
        int ws = 0;
        pid_t wr = waitpid(worker_pid_, &ws, WNOHANG);
        if (wr == worker_pid_) {
            const pid_t dead_pid = worker_pid_;
            const uint64_t now_ms = monotonic_ms();
            pthread_mutex_lock(&worker_reprobe_mu_);
            worker_pid_ = -1;
            pthread_mutex_unlock(&worker_reprobe_mu_);
            if (worker_sock_fd_ >= 0) {
                close(worker_sock_fd_);
                worker_sock_fd_ = -1;
            }
            worker_stream_configured_ = false;
            worker_active_hal_opmode_ = -1;
            async_cfg_inflight_ = false;
            async_cfg_seq_ = 0u;
            stale_async_cfg_seq_ = 0u;
            async_cfg_resync_needed_ = false;
            async_cfg_settings_dirty_ = false;
            async_cfg_resync_hops_ = 0u;
            worker_zoom_ois_dirty_ = false;
            PublishZoomRoutingDiagLocked();
            if (worker_state_ != 4 && active_route_ != DIJUN_CAM_ROUTE_ANCO_B) {
                uint32_t streak_cur = 0u;
                bool allow_crash_restart = false;
                pthread_mutex_lock(&worker_reprobe_mu_);
                ++worker_crash_streak_;
                streak_cur = worker_crash_streak_;
                allow_crash_restart = (!worker_ondemand_attempt_active_ && streak_cur <= 3u);
                if (!allow_crash_restart) {
                    worker_ondemand_attempt_active_ = false;
                }
                if (worker_spawn_ms_ > 0ULL && now_ms >= worker_spawn_ms_) {
                    worker_last_total_ms_ = now_ms - worker_spawn_ms_;
                }
                if (worker_init_phase_ == 1u) {
                    copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "crashed");
                }
                copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), "worker_unexpected_exit");
                pthread_mutex_unlock(&worker_reprobe_mu_);
                Os4HalBridge::WriteHostEventLine(
                    "isp_worker_unexpected_exit: pid=%d wstatus=0x%x streak=%u",
                    static_cast<int>(dead_pid), ws, streak_cur);
                if (allow_crash_restart) {
                    pthread_mutex_lock(&worker_reprobe_mu_);
                    worker_state_ = 0;
                    pthread_mutex_unlock(&worker_reprobe_mu_);
                    (void)SpawnIspWorker("crash_restart");
                } else {
                    pthread_mutex_lock(&worker_reprobe_mu_);
                    worker_state_ = 3;
                    worker_init_phase_ = 3u;
                    worker_degraded_since_ms_ = now_ms;
                    worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
                    copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "worker_crash_fallback");
                    copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_), "worker_crash_fallback");
                    pthread_mutex_unlock(&worker_reprobe_mu_);
                    fallback_bridge_.SetFallbackTag("worker_crash_fallback");
                    hal_published_ = true;
                    SyncWatchdogDiagSnapshot(true, true);
                }
            }
            return;
        }
        if (worker_state_ == 1 && worker_spawn_ms_ > 0ULL) {
            const uint64_t now_ms = monotonic_ms();
            const uint64_t total_elapsed =
                (now_ms >= worker_spawn_ms_) ? (now_ms - worker_spawn_ms_) : 0ULL;
            const uint64_t phase_base =
                (worker_phase_start_ms_ > 0ULL) ? worker_phase_start_ms_ : worker_spawn_ms_;
            const uint64_t phase_elapsed =
                (now_ms >= phase_base) ? (now_ms - phase_base) : 0ULL;
            const uint64_t stage_budget = CalcStageWatchdogBudgetMs(probe_timeout_ms_);
            const uint64_t total_budget =
                CalcTotalWatchdogBudgetMs(probe_timeout_ms_, worker_skip_preflight_cur_);
            if (phase_elapsed >= stage_budget || total_elapsed >= total_budget) {
                const uint32_t timed_phase = worker_init_phase_;
                const char *phase_name = (timed_phase == 1u) ? "preflight" : "main_init";
                const char *detail_reason =
                    (timed_phase == 1u) ? "preflight_stage_timeout" : "main_init_stage_timeout";
                Os4HalBridge::WriteHostEventLine(
                    "isp_worker_init_timeout: worker_pid=%d phase=%s phase_ms=%llu stage_budget_ms=%llu elapsed_ms=%llu total_budget_ms=%llu action=fallback_degraded_sw",
                    static_cast<int>(worker_pid_),
                    phase_name,
                    static_cast<unsigned long long>(phase_elapsed),
                    static_cast<unsigned long long>(stage_budget),
                    static_cast<unsigned long long>(total_elapsed),
                    static_cast<unsigned long long>(total_budget));
                CloseAndReapIspWorker(false, nullptr, nullptr);
                const uint64_t deg_now = monotonic_ms();
                pthread_mutex_lock(&worker_reprobe_mu_);
                const bool still_reap_pending = (worker_reap_pending_pid_ > 1);
                worker_state_ = still_reap_pending ? 5 : 3;
                worker_init_phase_ = 3u;
                worker_ondemand_attempt_active_ = false;
                worker_degraded_since_ms_ = deg_now;
                worker_last_total_ms_ = total_elapsed;
                if (timed_phase == 1u) {
                    worker_last_pf_ms_ = phase_elapsed;
                    copy_cstr(worker_last_pf_status_, sizeof(worker_last_pf_status_), "timeout");
                } else {
                    worker_last_main_ms_ = phase_elapsed;
                }
                worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
                copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason),
                          still_reap_pending ? "worker_reap_pending" : "hal_probe_timeout_fallback");
                copy_cstr(worker_last_fail_reason_, sizeof(worker_last_fail_reason_),
                          still_reap_pending ? "worker_reap_pending" : detail_reason);
                pthread_mutex_unlock(&worker_reprobe_mu_);
                fallback_bridge_.SetFallbackTag(
                    still_reap_pending ? "worker_reap_pending" : "hal_probe_timeout_fallback");
                hal_published_ = true;
                SyncWatchdogDiagSnapshot(true, true);
            }
        }
    }

    if (async_cfg_inflight_ && worker_state_ == 2) {
        const uint64_t now_ms = monotonic_ms();
        const uint64_t to_ms =
            (async_cfg_timeout_ms_ > 0) ? static_cast<uint64_t>(async_cfg_timeout_ms_) : 2800ULL;
        if (now_ms >= async_cfg_start_ms_ + to_ms) {
            async_cfg_inflight_ = false;
            async_cfg_seq_ = 0u;
            stale_async_cfg_seq_ = 0u;
            async_cfg_resync_needed_ = false;
            async_cfg_settings_dirty_ = false;
            async_cfg_resync_hops_ = 0u;
            worker_zoom_ois_dirty_ = false;
            PublishZoomRoutingDiagLocked();
            HandleWorkerRpcTimeoutWatchdog(DIJUN_ISP_WKR_OP_CONFIGURE, true);
        }
    }
}

bool DijunCamServerCore::WaitIspWorkerReadyBounded(uint32_t max_wait_ms)
{
    if (!isolated_worker_mode_) {
        return false;
    }
    (void)EnsureIspWorkerStarted();
    if (worker_state_ == 2) {
        return true;
    }
    if (worker_state_ != 1) {
        return false;
    }
    uint32_t budget = max_wait_ms;
    const uint64_t max_allowed = CalcTotalWatchdogBudgetMs(probe_timeout_ms_, worker_skip_preflight_cur_);
    if (static_cast<uint64_t>(budget) > max_allowed) {
        budget = static_cast<uint32_t>(max_allowed);
    }
    const uint64_t t0 = monotonic_ms();
    while (worker_state_ == 1) {
        const uint64_t now = monotonic_ms();
        if (now >= t0 + budget) {
            break;
        }
        int step = static_cast<int>((t0 + budget) - now);
        if (step > 20) step = 20;
        PumpIspWorkerEvents(step);
    }
    return (worker_state_ == 2);
}

int DijunCamServerCore::WorkerRpc(
    uint16_t opcode,
    const void *req_payload,
    uint32_t req_len,
    const int *tx_fds,
    uint16_t tx_fd_count,
    void *resp_payload,
    size_t resp_cap,
    int timeout_ms,
    int cancel_watch_client_fd)
{
    if (async_cfg_inflight_) {
        DrainAsyncWorkerConfigureLocked(opcode == DIJUN_ISP_WKR_OP_STOP_STREAM || opcode == DIJUN_ISP_WKR_OP_CONFIGURE);
    }
    if (stale_async_cfg_seq_ != 0u) {
        PumpIspWorkerEvents(0);
    }
    if (worker_sock_fd_ < 0 || worker_state_ != 2) {
        return -ENOTCONN;
    }
    if (opcode == DIJUN_ISP_WKR_OP_CONFIGURE) {
        worker_inflight_configure_opmode_ = -1;
    }
    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = opcode;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.fd_count = tx_fd_count;
    hdr.seq_id = worker_seq_gen_++;
    hdr.payload_len = req_len;

    int rc = dijun_sc_send(worker_sock_fd_, &hdr, req_payload, tx_fds, 0);
    if (rc != 0) {
        worker_inflight_configure_opmode_ = -1;
        PumpIspWorkerEvents(0);
        if (worker_state_ == 2) {
            HandleWorkerRpcTimeoutWatchdog(opcode, false);
        }
        return rc;
    }

    uint8_t scratch[2048];
    const uint64_t t0 = monotonic_ms();
    const uint64_t budget = (timeout_ms > 0) ? static_cast<uint64_t>(timeout_ms) : 2000ULL;
    bool night_cancel_watched_done = false;
    while (worker_sock_fd_ >= 0) {
        const uint64_t now = monotonic_ms();
        if (now >= t0 + budget) {
            uint32_t consec_to = 0u;
            if (opcode != DIJUN_ISP_WKR_OP_REFRESH_SENSOR) {
                pthread_mutex_lock(&worker_reprobe_mu_);
                if (worker_consec_timeout_count_ < UINT32_MAX) {
                    ++worker_consec_timeout_count_;
                }
                consec_to = worker_consec_timeout_count_;
                pthread_mutex_unlock(&worker_reprobe_mu_);
            }

            const int32_t active_op =
                (worker_inflight_configure_opmode_ >= 0) ? worker_inflight_configure_opmode_ : worker_active_hal_opmode_;
            const bool slowmo_render_hang =
                (opcode == DIJUN_ISP_WKR_OP_RENDER_FRAME &&
                 is_slowmo_or_hfr_mode(settings_.operation_mode) &&
                 (active_op == 0x0001 || active_op == 0x8004 || active_op == 0x800D));
            bool trigger_watchdog = false;
            if (opcode == DIJUN_ISP_WKR_OP_CONFIGURE || opcode == DIJUN_ISP_WKR_OP_STOP_STREAM || slowmo_render_hang) {
                trigger_watchdog = true;
            } else if (opcode == DIJUN_ISP_WKR_OP_UPDATE_SET ||
                       opcode == DIJUN_ISP_WKR_OP_RENDER_FRAME ||
                       opcode == DIJUN_ISP_WKR_OP_CAPTURE_STILL ||
                       opcode == DIJUN_ISP_WKR_OP_CAPTURE_RAW16) {
                trigger_watchdog = (consec_to >= kRpcWatchdogConsecTimeoutThreshold);
            }
            if (trigger_watchdog) {
                HandleWorkerRpcTimeoutWatchdog(opcode);
            } else {
                worker_inflight_configure_opmode_ = -1;
            }
            return -ETIMEDOUT;
        }
        int step = static_cast<int>((t0 + budget) - now);
        if (step > 25) step = 25;
        struct pollfd pfds[2]{};
        pfds[0].fd = worker_sock_fd_;
        pfds[0].events = POLLIN;
        nfds_t nfds = 1u;
        if (cancel_watch_client_fd >= 0 && !night_cancel_watched_done) {
            pfds[1].fd = cancel_watch_client_fd;
            pfds[1].events = POLLIN | POLLHUP | POLLERR;
            nfds = 2u;
        }
        int pr = poll(pfds, nfds, step);
        if (pr < 0) {
            if (errno == EINTR) continue;
            worker_inflight_configure_opmode_ = -1;
            return -errno;
        }
        if (pr == 0) {
            continue;
        }
        if (nfds == 2u && pfds[1].revents != 0) {
            bool want_cancel = ((pfds[1].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0);
            if (!want_cancel && (pfds[1].revents & POLLIN) != 0) {
                struct dijun_sc_hdr24 peek_hdr{};
                ssize_t pk = recv(cancel_watch_client_fd, &peek_hdr, sizeof(peek_hdr), MSG_PEEK | MSG_DONTWAIT);
                if (pk >= static_cast<ssize_t>(sizeof(peek_hdr)) &&
                    peek_hdr.magic == DIJUN_SC_MAGIC &&
                    (peek_hdr.opcode == DIJUN_CAM_OP_UPDATE_SETTINGS ||
                     peek_hdr.opcode == DIJUN_CAM_OP_STOP_STREAM ||
                     peek_hdr.opcode == DIJUN_CAM_OP_RELEASE_SESSION ||
                     peek_hdr.opcode == DIJUN_CAM_OP_ACQUIRE_SESSION ||
                     peek_hdr.opcode == DIJUN_CAM_OP_QUEUE_FRAME)) {
                    want_cancel = true;
                }
            }
            if (want_cancel) {
                struct dijun_sc_hdr40 chdr{};
                chdr.subsys = DIJUN_SC_SUBSYS_CAM;
                chdr.opcode = DIJUN_ISP_WKR_EVT_CANCEL_NIGHT;
                chdr.flags = DIJUN_SC_FLAG_EVT;
                chdr.seq_id = 0u;
                chdr.payload_len = 0u;
                (void)dijun_sc_send_nofd(worker_sock_fd_, &chdr, nullptr, 0);
            }
            /* Stop polling pfds[1] after first event/packet to avoid busy-spin on unread head packet */
            night_cancel_watched_done = true;
        }
        if (pfds[0].revents & POLLIN) {
            struct dijun_sc_hdr40 rhdr{};
            int rx_fds[DIJUN_SC_MAX_FDS];
            int rrc = dijun_sc_recv(worker_sock_fd_, &rhdr, scratch, sizeof(scratch), rx_fds, nullptr);
            if (rrc != 0) {
                worker_inflight_configure_opmode_ = -1;
                PumpIspWorkerEvents(0);
                if (worker_state_ == 2) {
                    HandleWorkerRpcTimeoutWatchdog(opcode, false);
                }
                return rrc;
            }
            dijun_close_fds(rx_fds, rhdr.fd_count);
            if (rhdr.opcode == DIJUN_ISP_WKR_EVT_STAGE) {
                if (rhdr.payload_len >= sizeof(struct IspWorkerStageMsg) && stale_async_cfg_seq_ == 0u) {
                    struct IspWorkerStageMsg smsg{};
                    memcpy(&smsg, scratch, sizeof(smsg));
                    if (smsg.stage == 10u) {
                        worker_inflight_configure_opmode_ = smsg.rc;
                        worker_active_hal_opmode_ = smsg.rc;
                    } else if (smsg.stage == 11u) {
                        worker_active_hal_opmode_ = smsg.rc;
                    }
                }
                continue;
            }
            if (rhdr.opcode == DIJUN_ISP_WKR_OP_CONFIGURE &&
                stale_async_cfg_seq_ != 0u &&
                rhdr.seq_id == stale_async_cfg_seq_) {
                stale_async_cfg_seq_ = 0u;
                ++stale_async_cfg_drops_;
                SyncTestProbeAtomicsLocked();
                continue;
            }
            if (rhdr.opcode == DIJUN_ISP_WKR_EVT_READY &&
                rhdr.payload_len >= sizeof(struct IspWorkerReadyMsg)) {
                struct IspWorkerReadyMsg rdy{};
                memcpy(&rdy, scratch, sizeof(rdy));
                worker_failed_sensor_mask_ = rdy.failed_sensor_mask;
                pthread_mutex_lock(&worker_reprobe_mu_);
                worker_last_status_ = rdy.status;
                pthread_mutex_unlock(&worker_reprobe_mu_);
                worker_last_hw_diag_ = rdy.hw_diag;
                continue;
            }
            if (rhdr.seq_id == hdr.seq_id && rhdr.opcode == opcode) {
                pthread_mutex_lock(&worker_reprobe_mu_);
                worker_consec_timeout_count_ = 0u;
                pthread_mutex_unlock(&worker_reprobe_mu_);
                worker_inflight_configure_opmode_ = -1;
                if (resp_payload && resp_cap > 0u && rhdr.payload_len > 0u) {
                    const size_t cp = (rhdr.payload_len <= resp_cap) ? rhdr.payload_len : resp_cap;
                    memcpy(resp_payload, scratch, cp);
                }
                return rhdr.status;
            }
            continue;
        }
        if (pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) {
            worker_inflight_configure_opmode_ = -1;
            PumpIspWorkerEvents(0);
            if (worker_state_ == 2) {
                HandleWorkerRpcTimeoutWatchdog(opcode, false);
            }
            return -ECONNRESET;
        }
    }
    worker_inflight_configure_opmode_ = -1;
    return -ENOTCONN;
}

bool DijunCamServerCore::IsEffectiveSensorFailed(uint32_t sensor_id) const
{
    if (isolated_worker_mode_) {
        return (sensor_id < 32u) && ((worker_failed_sensor_mask_ & (1u << sensor_id)) != 0u);
    }
    return hal_bridge_.IsSensorFailed(sensor_id);
}

int DijunCamServerCore::WorkerConfigureCurrentLocked(uint32_t ready_wait_ms)
{
    const uint64_t t_wait0 = monotonic_ms();
    if (!WaitIspWorkerReadyBounded(ready_wait_ms)) {
        return (worker_state_ == 1) ? -ETIMEDOUT : 0;
    }
    const uint64_t waited_ms = monotonic_ms() - t_wait0;
    struct IspWorkerConfigReq creq{};
    creq.sensor_id = active_sensor_id_;
    creq.preview_w = preview_w_;
    creq.preview_h = preview_h_;
    creq.preview_fmt = preview_fmt_;
    creq.capture_w = capture_w_;
    creq.capture_h = capture_h_;
    creq.rel_zoom_x100 = active_zoom_x100_;
    creq.sat_smooth_frames = handoff_smooth_frames_;
    creq.sat_from_sid = static_cast<uint8_t>(base_sensor_id_);
    creq.sat_to_sid = static_cast<uint8_t>(active_sensor_id_);
    const bool ois_cap = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
    creq.ois_on = (ois_cap && settings_.ois_mode != 2u) ? 1u : 0u;
    creq.settings = settings_;

    struct IspWorkerStateResp sresp{};
    /* Strictly exceeds worst-case StopStreamLocked(1200ms) + teardown barrier(600ms) + open/alloc,
     * while staying safely below client UpdateSettings(3000ms) timeout! */
    int cfg_timeout_ms = resolve_worker_rpc_timeout_ms("DIJUN_CAM_WKR_CFG_TIMEOUT_MS", 2800, 50, 10000);
    if (ready_wait_ms <= 1200u && waited_ms > 0ULL && static_cast<uint64_t>(cfg_timeout_ms) > waited_ms + 400ULL) {
        cfg_timeout_ms -= static_cast<int>(waited_ms);
    }
    worker_session_touched_ = true;
    int rpc = WorkerRpc(DIJUN_ISP_WKR_OP_CONFIGURE, &creq, sizeof(creq), nullptr, 0u, &sresp, sizeof(sresp), cfg_timeout_ms);
    if (rpc != 0) {
        worker_stream_configured_ = false;
        return rpc;
    }
    worker_failed_sensor_mask_ = sresp.failed_sensor_mask;
    pthread_mutex_lock(&worker_reprobe_mu_);
    worker_last_status_ = sresp.status;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    worker_last_hw_diag_ = sresp.hw_diag;
    worker_stream_configured_ = (sresp.rc == 0);
    worker_active_hal_opmode_ = (sresp.rc == 0) ? static_cast<int32_t>(sresp.hw_diag.last_hal_op_mode) : -1;
    return sresp.rc;
}

void *DijunCamServerCore::HalProbeThreadEntry(void *arg)
{
    DijunCamServerCore *self = static_cast<DijunCamServerCore *>(arg);
    self->hal_bridge_.Init(&self->async_cfg_);
    __atomic_store_n(&self->async_probe_state_, 2, __ATOMIC_RELEASE);
    int wfd = __atomic_load_n(&self->probe_wake_fd_, __ATOMIC_ACQUIRE);
    if (wfd >= 0) {
        uint64_t one = 1ULL;
        (void)write(wfd, &one, sizeof(one));
    }
    return nullptr;
}

void DijunCamServerCore::CleanupPreflightChild()
{
    if (preflight_pid_ > 0) {
        (void)bounded_sigkill_and_poll_reap(
            preflight_pid_, resolve_worker_reap_budget_ms(), nullptr, nullptr);
        preflight_pid_ = -1;
    }
    if (preflight_pipe_fd_ >= 0) {
        close(preflight_pipe_fd_);
        preflight_pipe_fd_ = -1;
    }
}

void DijunCamServerCore::FinalizePreflightFailure(const char *reason, const char *stage, int32_t err, bool is_timeout)
{
    if (is_timeout) {
        probe_timed_out_ = true;
    }
    fallback_bridge_.SetFallbackTag(reason);
    hal_bridge_.ForceDegradedStatus(reason, stage, err);
    for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
        sensors_[i].hal_backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    }
    __atomic_store_n(&async_probe_state_, 2, __ATOMIC_RELEASE);
    hal_published_ = true;
}

void DijunCamServerCore::StartInProcessHalProbeThread()
{
    if (probe_thread_started_) {
        return;
    }
    /* Give Phase 2 in-process HW init a fresh full probe_timeout_ms_ budget after preflight PASS */
    probe_start_ms_ = monotonic_ms();
    probe_timed_out_ = false;
    if (probe_wake_fd_ < 0) {
        int efd = static_cast<int>(syscall(SYS_eventfd2, 0U, EFD_NONBLOCK | EFD_CLOEXEC));
        __atomic_store_n(&probe_wake_fd_, efd, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&async_probe_state_, 1, __ATOMIC_RELEASE);
    if (pthread_create(&probe_thread_, nullptr, HalProbeThreadEntry, this) == 0) {
        probe_thread_started_ = true;
    } else {
        FinalizePreflightFailure("probe_thread_create_failed", "pthread_create", -EAGAIN, false);
    }
}

void DijunCamServerCore::StartAsyncHalProbeIfNeeded(int listen_fd)
{
    if (!async_probe_requested_ || hal_published_ || probe_thread_started_ || preflight_state_ != 0) {
        return;
    }
    probe_start_ms_ = monotonic_ms();
    probe_timed_out_ = false;
    Os4HalBridge::WriteDiagLine(
        "async_probe_start: timeout_ms=%llu fork_preflight=%u",
        static_cast<unsigned long long>(probe_timeout_ms_),
        async_cfg_.skip_fork_preflight ? 0u : 1u);

    if (!async_cfg_.enable_hw_probe) {
        FinalizePreflightFailure("hw_probe_disabled", "hw_probe_disabled", 0, false);
        return;
    }

    struct dijun_os4_hal_status node_st{};
    (void)Os4HalBridge::ProbeHardwareNodesStatic(&async_cfg_, &node_st);
    if (async_cfg_.require_xrisp_dev && !node_st.xrisp_present) {
        Os4HalBridge::WriteDiagLine("init_step=fallback reason=xrisp_node_absent");
        FinalizePreflightFailure("xrisp_node_absent", "xrisp_node_absent", -ENOENT, false);
        return;
    }

    if (async_cfg_.skip_fork_preflight) {
        preflight_state_ = 2;
        StartInProcessHalProbeThread();
        return;
    }

    /* P0 进程隔离预检：在启动任何后台线程之前先 fork() 一次性预检子进程，
       彻底隔离原厂 librcam_rci_module.so RciModule.cpp:476 abort() 风险！ */
    int pfd[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        Os4HalBridge::WriteHostEventLine(
            "preflight_fork_failed: pipe2 errno=%d action=stay_degraded_sw", errno);
        preflight_state_ = 3;
        FinalizePreflightFailure("preflight_pipe_failed", "preflight_pipe", -errno, false);
        return;
    }

    fflush(nullptr); /* Flush parent stdio buffers before fork() to avoid duplicated output on child abort() */
    ScopedForkSigGuard fork_sig_guard;
    pid_t pid = fork();
    if (pid < 0) {
        int err = errno;
        fork_sig_guard.DisarmInParent();
        close(pfd[0]);
        close(pfd[1]);
        Os4HalBridge::WriteHostEventLine(
            "preflight_fork_failed: fork errno=%d action=stay_degraded_sw", err);
        preflight_state_ = 3;
        FinalizePreflightFailure("preflight_fork_failed", "preflight_fork", -err, false);
        return;
    }
    if (pid == 0) {
        fork_sig_guard.MarkChild();
        /* Child: close parent fds before running vendor HAL preflight */
        if (listen_fd >= 0) close(listen_fd);
        if (probe_wake_fd_ >= 0) close(probe_wake_fd_);
        close(pfd[0]);
        Os4HalBridge::RunPreflightChildAndExit(&async_cfg_, pfd[1]);
    }

    /* Parent: non-blocking watch in RunLoop poll() */
    close(pfd[1]);
    int fl = fcntl(pfd[0], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
    preflight_pid_ = pid;
    preflight_pipe_fd_ = pfd[0];
    preflight_rx_len_ = 0u;
    memset(preflight_rx_buf_, 0, sizeof(preflight_rx_buf_));
    preflight_state_ = 1;
    Os4HalBridge::WriteDiagLine(
        "preflight_async_forked: child_pid=%d timeout_ms=%llu",
        static_cast<int>(pid),
        static_cast<unsigned long long>(probe_timeout_ms_));
}

void DijunCamServerCore::SyncAsyncProbeCompletion()
{
    if (!async_probe_requested_ || hal_published_) {
        return;
    }

    /* Phase 1: Monitor fork() isolated preflight child without blocking RunLoop */
    if (preflight_state_ == 1 && preflight_pid_ > 0) {
        bool pipe_eof = false;
        if (preflight_pipe_fd_ >= 0) {
            while (preflight_rx_len_ < sizeof(preflight_rx_buf_)) {
                ssize_t n = read(preflight_pipe_fd_,
                                 preflight_rx_buf_ + preflight_rx_len_,
                                 sizeof(preflight_rx_buf_) - preflight_rx_len_);
                if (n > 0) {
                    preflight_rx_len_ += static_cast<size_t>(n);
                } else if (n == 0) {
                    pipe_eof = true;
                    break;
                } else if (errno == EINTR) {
                    continue;
                } else {
                    break;
                }
            }
        }

        int wstatus = 0;
        pid_t wr = waitpid(preflight_pid_, &wstatus, WNOHANG);
        if (wr == 0 && pipe_eof) {
            /* Child closed write end (normal exit or signal death); reap promptly to avoid busy-poll */
            for (int spin = 0; spin < 20 && wr == 0; ++spin) {
                usleep(1000);
                wr = waitpid(preflight_pid_, &wstatus, WNOHANG);
            }
        }

        if (wr == preflight_pid_) {
            const pid_t reaped_pid = preflight_pid_;
            preflight_pid_ = -1;
            if (preflight_pipe_fd_ >= 0) {
                while (preflight_rx_len_ < sizeof(preflight_rx_buf_)) {
                    ssize_t n = read(preflight_pipe_fd_,
                                     preflight_rx_buf_ + preflight_rx_len_,
                                     sizeof(preflight_rx_buf_) - preflight_rx_len_);
                    if (n > 0) {
                        preflight_rx_len_ += static_cast<size_t>(n);
                    } else if (n < 0 && errno == EINTR) {
                        continue;
                    } else {
                        break;
                    }
                }
                close(preflight_pipe_fd_);
                preflight_pipe_fd_ = -1;
            }

            const uint64_t elapsed = probe_start_ms_ ? (monotonic_ms() - probe_start_ms_) : 0ULL;
            struct dijun_os4_preflight_result parsed{};
            bool has_valid_res = false;
            if (preflight_rx_len_ == sizeof(parsed)) {
                memcpy(&parsed, preflight_rx_buf_, sizeof(parsed));
                if (parsed.magic == DIJUN_OS4_PREFLIGHT_MAGIC) {
                    has_valid_res = true;
                }
            }

            const int crash_sig =
                WIFSIGNALED(wstatus)
                    ? WTERMSIG(wstatus)
                    : ((has_valid_res && parsed.crash_sig > 0) ? parsed.crash_sig : 0);
            if (crash_sig > 0) {
                char reason[64]{};
                if (crash_sig == SIGABRT) {
                    copy_cstr(reason, sizeof(reason), "preflight_child_sigabrt");
                } else {
                    snprintf(reason, sizeof(reason), "preflight_child_sig_%d", crash_sig);
                }
                preflight_state_ = 3;
                Os4HalBridge::WriteHostEventLine(
                    "preflight_result: status=CRASHED child_pid=%d signal=%d(%s) elapsed_ms=%llu detail=%s action=stay_degraded_sw",
                    static_cast<int>(reaped_pid),
                    crash_sig,
                    Os4HalBridge::SignalName(crash_sig),
                    static_cast<unsigned long long>(elapsed),
                    (has_valid_res && parsed.detail[0]) ? parsed.detail : "<none>");
                FinalizePreflightFailure(reason, "preflight_child_crashed", -EFAULT, false);
                return;
            }

            const int ecode = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
            if (ecode == 0 && has_valid_res && parsed.rc == 0 && parsed.hw_camera_count > 0u) {
                preflight_state_ = 2;
                Os4HalBridge::WriteDiagLine(
                    "preflight_result: status=PASS child_pid=%d hw_cams=%u mapper_loaded=%u elapsed_ms=%llu action=enter_os4_hw",
                    static_cast<int>(reaped_pid),
                    parsed.hw_camera_count,
                    parsed.mapper_loaded,
                    static_cast<unsigned long long>(elapsed));
                /* Child verified safe + hardware cameras present; parent now enters in-process HW init
                 * with a fresh Phase 2 watchdog clock. */
                async_cfg_.skip_fork_preflight = 1u;
                probe_start_ms_ = monotonic_ms();
                StartInProcessHalProbeThread();
                return;
            }

            preflight_state_ = 3;
            const char *fail_reason =
                (has_valid_res && parsed.reason[0]) ? parsed.reason : "preflight_child_failed";
            const char *fail_stage =
                (has_valid_res && parsed.stage[0]) ? parsed.stage : "preflight_child_failed";
            const int32_t fail_err = (has_valid_res && parsed.rc < 0) ? parsed.rc : -ENODEV;
            Os4HalBridge::WriteHostEventLine(
                "preflight_result: status=FAILED child_pid=%d exit_code=%d rc=%d reason=%s hw_cams=%u detail=%s elapsed_ms=%llu action=stay_degraded_sw",
                static_cast<int>(reaped_pid),
                ecode,
                fail_err,
                fail_reason,
                has_valid_res ? parsed.hw_camera_count : 0u,
                has_valid_res ? parsed.detail : "",
                static_cast<unsigned long long>(elapsed));
            FinalizePreflightFailure(fail_reason, fail_stage, fail_err, false);
            return;
        }

        if (probe_start_ms_ > 0ULL) {
            uint64_t elapsed = monotonic_ms() - probe_start_ms_;
            if (elapsed >= probe_timeout_ms_) {
                const pid_t hung_pid = preflight_pid_;
                Os4HalBridge::WriteHostEventLine(
                    "hal_probe_timeout: elapsed_ms=%llu timeout_ms=%llu child_pid=%d action=fallback_render_nonblocking",
                    static_cast<unsigned long long>(elapsed),
                    static_cast<unsigned long long>(probe_timeout_ms_),
                    static_cast<int>(hung_pid));
                CleanupPreflightChild();
                preflight_state_ = 4;
                FinalizePreflightFailure("hal_probe_timeout_fallback", "preflight_timeout", -ETIMEDOUT, true);
                return;
            }
        }
        return;
    }

    /* Phase 2: In-process HalProbeThread completion (only reached after preflight PASS) */
    if (__atomic_load_n(&async_probe_state_, __ATOMIC_ACQUIRE) == 2) {
        struct dijun_os4_hal_status st = hal_bridge_.status_snapshot();
        for (uint32_t i = 0; i < DIJUN_CAM_MAX_SENSORS; ++i) {
            sensors_[i].hal_backend = st.backend;
        }
        hal_published_ = true;
        Os4HalBridge::WriteDiagLine(
            "async_probe_completed: backend=%u reason=%s elapsed_ms=%llu",
            st.backend,
            st.reason,
            static_cast<unsigned long long>(probe_start_ms_ ? (monotonic_ms() - probe_start_ms_) : 0ULL));
        return;
    }
    if (!probe_timed_out_ && probe_start_ms_ > 0ULL) {
        uint64_t elapsed = monotonic_ms() - probe_start_ms_;
        if (elapsed >= probe_timeout_ms_) {
            probe_timed_out_ = true;
            fallback_bridge_.SetFallbackTag("hal_probe_timeout_fallback");
            Os4HalBridge::WriteDiagLine(
                "hal_probe_timeout: elapsed_ms=%llu timeout_ms=%llu action=fallback_render_nonblocking",
                static_cast<unsigned long long>(elapsed),
                static_cast<unsigned long long>(probe_timeout_ms_));
        }
    }
}

void DijunCamServerCore::JoinOrDetachAsyncProbe(bool is_stopping)
{
    if (!probe_thread_started_) {
        return;
    }
    /* Wait briefly for probe thread so normal shutdowns / unit tests join cleanly (0 LSan leaks).
     * If vendor HAL dlopen/Init is stuck in futex wait during SIGTERM, detach rather than hang. */
    int wait_ms = is_stopping ? 200 : 1000;
    const char *env_join = getenv("DIJUN_PROBE_JOIN_WAIT_MS");
    if (env_join && env_join[0]) {
        int parsed = atoi(env_join);
        if (parsed >= 20 && parsed <= 10000) {
            wait_ms = parsed;
        }
    }
    while (wait_ms > 0 && __atomic_load_n(&async_probe_state_, __ATOMIC_ACQUIRE) != 2) {
        usleep(5000);
        wait_ms -= 5;
    }
    if (__atomic_load_n(&async_probe_state_, __ATOMIC_ACQUIRE) == 2) {
        (void)pthread_join(probe_thread_, nullptr);
    } else {
        (void)pthread_detach(probe_thread_);
    }
    probe_thread_started_ = false;
}

struct dijun_os4_hal_status DijunCamServerCore::hal_status()
{
    if (isolated_worker_mode_) {
        PumpIspWorkerEvents(0);
        if (worker_state_ == 4) {
            struct dijun_os4_hal_status st = worker_last_status_;
            st.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
            st.provider_loaded = 0u;
            copy_cstr(st.reason, sizeof(st.reason), "yielded_to_route_b_hald8_color");
            return st;
        }
        if (hal_published_) {
            return worker_last_status_;
        }
        struct dijun_os4_hal_status st{};
        st.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        copy_cstr(st.reason, sizeof(st.reason), "os4_hw_initializing");
        return st;
    }
    SyncAsyncProbeCompletion();
    {
        bool ds_running = false;
        bool ds_perm_fail = false;
        if (ashare_direct_stop_is_blocked(this, &ds_running, &ds_perm_fail)) {
            struct dijun_os4_hal_status st{};
            st.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
            copy_cstr(st.reason, sizeof(st.reason),
                      ds_running ? "direct_hw_teardown_in_flight" : "direct_hw_teardown_failed");
            return st;
        }
    }
    if (!async_probe_requested_ || hal_published_) {
        return hal_bridge_.status_snapshot();
    }
    struct dijun_os4_hal_status st{};
    st.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
    copy_cstr(st.reason, sizeof(st.reason),
              probe_timed_out_ ? "hal_probe_timeout_fallback" : "os4_hw_initializing");
    return st;
}

int DijunCamServerCore::RenderFrameSafe(
    const struct dijun_isp_render_params *params,
    uint8_t *nv12_buf,
    size_t buf_bytes,
    int dmabuf_fd)
{
    if (isolated_worker_mode_) {
        if (WaitIspWorkerReadyBounded(3500u)) {
            if (!worker_stream_configured_) {
                /* Auto-reconfigure respawned ISP worker after worker_unexpected_exit/crash_restart
                 * so stream resumes HW frames transparently without killing StreamOperator. */
                int crc = WorkerConfigureCurrentLocked();
                if (crc != 0 || !worker_stream_configured_) {
                    return fallback_bridge_.RenderOrCaptureFrame(params, nv12_buf, buf_bytes, dmabuf_fd);
                }
            }
            int temp_mfd = -1;
            int send_fd = dmabuf_fd;
            if (send_fd < 0) {
                temp_mfd = create_memfd_sized("dijun_wkr_aux", buf_bytes);
                send_fd = temp_mfd;
            }
            if (send_fd >= 0) {
                struct IspWorkerRenderReq rreq{};
                rreq.params = *params;
                rreq.buf_bytes = static_cast<uint32_t>(buf_bytes);
                rreq.rel_zoom_x100 = active_zoom_x100_;
                if (worker_zoom_ois_dirty_) {
                    const bool ois_cap = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
                    rreq.sync_zoom_ois = 1u;
                    rreq.ois_on = (ois_cap && settings_.ois_mode != 2u) ? 1u : 0u;
                    rreq.video_stab_mode = settings_.video_stab_mode;
                }
                struct IspWorkerRenderResp rresp{};
                int tx_fds[1] = {send_fd};
                const int render_to_ms = resolve_worker_rpc_timeout_ms("DIJUN_CAM_WKR_RENDER_TIMEOUT_MS", 2800, 50, 10000);
                int rpc = WorkerRpc(
                    DIJUN_ISP_WKR_OP_RENDER_FRAME,
                    &rreq, sizeof(rreq),
                    tx_fds, 1u,
                    &rresp, sizeof(rresp),
                    render_to_ms);
                if (rpc == 0) {
                    worker_zoom_ois_dirty_ = false;
                    if (temp_mfd >= 0) {
                        MmapGuard tmap;
                        uint8_t *tp = tmap.MapFd(temp_mfd, buf_bytes);
                        if (tp && nv12_buf) {
                            memcpy(nv12_buf, tp, buf_bytes);
                        }
                        tmap.Reset();
                        close(temp_mfd);
                    }
                    worker_failed_sensor_mask_ = rresp.failed_sensor_mask;
                    worker_last_hw_meta_ = rresp.hwm;
                    worker_last_hw_diag_ = rresp.hw_diag;
                    worker_active_hal_opmode_ = static_cast<int32_t>(rresp.hw_diag.last_hal_op_mode);
                    if (active_sensor_id_ != base_sensor_id_ && IsEffectiveSensorFailed(active_sensor_id_)) {
                        active_sensor_id_ = base_sensor_id_;
                        RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
                    }
                    return rresp.rrc;
                }
                if (temp_mfd >= 0) {
                    close(temp_mfd);
                }
            }
        }
        return fallback_bridge_.RenderOrCaptureFrame(params, nv12_buf, buf_bytes, dmabuf_fd);
    }
    SyncAsyncProbeCompletion();
    if (ashare_direct_stop_is_blocked(this, nullptr, nullptr)) {
        return -EBUSY;
    }
    if (!async_probe_requested_ || hal_published_) {
        int rc = hal_bridge_.RenderOrCaptureFrame(params, nv12_buf, buf_bytes, dmabuf_fd);
        if (active_sensor_id_ != base_sensor_id_ && hal_bridge_.IsSensorFailed(active_sensor_id_)) {
            active_sensor_id_ = base_sensor_id_;
            RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
        }
        return rc;
    }
    return fallback_bridge_.RenderOrCaptureFrame(params, nv12_buf, buf_bytes, dmabuf_fd);
}

void DijunCamServerCore::PublishZoomRoutingDiagLocked()
{
    SyncTestProbeAtomicsLocked();
    pthread_mutex_lock(&worker_reprobe_mu_);
    zoom_routing_cache_.active_sensor_id = active_sensor_id_;
    zoom_routing_cache_.logical_zoom_x100 = logical_zoom_x100_;
    zoom_routing_cache_.active_zoom_x100 = active_zoom_x100_;
    zoom_routing_cache_.lens_switch_count = lens_switch_count_;
    zoom_routing_cache_.tof_t2w_fallback_active = tof_t2w_fallback_active_;
    zoom_routing_cache_.deferred_lens_switch_pending = deferred_lens_switch_pending_ ? 1u : 0u;
    zoom_routing_cache_.async_lens_switch_inflight = async_cfg_inflight_ ? 1u : 0u;
    zoom_routing_cache_.reserved_r4p8 = 0u;
    zoom_routing_cache_.drag_relay_events = drag_relay_events_;
    zoom_routing_cache_.async_cfg_completed_count = async_cfg_completed_count_;
    zoom_routing_cache_.relay_frames_served = relay_frames_served_;
    pthread_mutex_unlock(&worker_reprobe_mu_);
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

void DijunCamServerCore::InvalidateRelayFrameLocked(bool release_buffer)
{
    relay_frame_valid_ = false;
    relay_frame_bytes_ = 0u;
    relay_frame_w_ = 0u;
    relay_frame_h_ = 0u;
    relay_frame_stride_ = 0u;
    relay_frame_sensor_id_ = 0u;
    relay_frame_base_sensor_id_ = 0u;
    relay_frame_logical_zoom_x100_ = 100u;
    relay_frame_active_zoom_x100_ = 100u;
    relay_frame_gen_ = 0u;
    relay_frame_ts_ms_ = 0ULL;
    if (release_buffer && relay_frame_buf_) {
        free(relay_frame_buf_);
        relay_frame_buf_ = nullptr;
        relay_frame_cap_ = 0u;
    }
    SyncTestProbeAtomicsLocked();
}

void DijunCamServerCore::CacheRelayFrameLocked(
    const uint8_t *pixels,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    size_t byte_size,
    bool is_p010,
    bool was_hw)
{
    // Only the latest frame may be relayed. Bound the copy, not the backing allocation.
    relay_frame_valid_ = false;
    relay_frame_bytes_ = 0u;
    relay_frame_gen_ = 0u;
    relay_frame_ts_ms_ = 0ULL;
    static constexpr size_t kMaxRelayFrameBytes = 16u * 1024u * 1024u;
    const uint32_t bpp = is_p010 ? 2u : 1u;
    if (!pixels || width < 2u || height < 2u ||
        (width & 1u) != 0u || (height & 1u) != 0u ||
        stride == 0u || width > stride / bpp ||
        height > (kMaxRelayFrameBytes * 2u / 3u) / stride) {
        SyncTestProbeAtomicsLocked();
        return;
    }
    const size_t min_bytes = (static_cast<size_t>(stride) * static_cast<size_t>(height) * 3u) / 2u;
    if (byte_size < min_bytes || min_bytes > kMaxRelayFrameBytes) {
        SyncTestProbeAtomicsLocked();
        return;
    }
    if (relay_frame_cap_ < min_bytes) {
        uint8_t *nb = static_cast<uint8_t *>(realloc(relay_frame_buf_, min_bytes));
        if (!nb) {
            relay_frame_valid_ = false;
            SyncTestProbeAtomicsLocked();
            return;
        }
        relay_frame_buf_ = nb;
        relay_frame_cap_ = min_bytes;
    }
    memcpy(relay_frame_buf_, pixels, min_bytes);
    relay_frame_bytes_ = min_bytes;
    relay_frame_w_ = width;
    relay_frame_h_ = height;
    relay_frame_stride_ = stride;
    relay_frame_sensor_id_ = active_sensor_id_;
    relay_frame_base_sensor_id_ = base_sensor_id_;
    relay_frame_logical_zoom_x100_ = logical_zoom_x100_;
    relay_frame_active_zoom_x100_ = active_zoom_x100_;
    relay_frame_gen_ = __atomic_load_n(&lens_generation_, __ATOMIC_ACQUIRE);
    relay_frame_ts_ms_ = monotonic_ms();
    relay_frame_is_p010_ = is_p010;
    relay_frame_was_hw_ = was_hw;
    relay_frame_valid_ = true;
    SyncTestProbeAtomicsLocked();
}

int DijunCamServerCore::RenderRelayZoomFrameLocked(
    uint8_t *dst_pixels,
    uint32_t width,
    uint32_t height,
    uint32_t dst_stride,
    size_t dst_bytes,
    bool is_p010)
{
    if (!relay_frame_valid_ || !relay_frame_buf_ || !dst_pixels ||
        width < 2u || height < 2u ||
        relay_frame_w_ != width || relay_frame_h_ != height ||
        relay_frame_is_p010_ != is_p010) {
        return -EAGAIN;
    }
    if ((width & 1u) != 0u || (height & 1u) != 0u) {
        return -EINVAL;
    }
    if (relay_frame_base_sensor_id_ != base_sensor_id_) {
        InvalidateRelayFrameLocked(false);
        return -EAGAIN;
    }
    const uint64_t now_ms = monotonic_ms();
    const uint64_t max_age_ms = resolve_relay_max_age_ms();
    if (relay_frame_ts_ms_ == 0ULL || now_ms < relay_frame_ts_ms_ ||
        (now_ms - relay_frame_ts_ms_) > max_age_ms) {
        InvalidateRelayFrameLocked(false);
        return -EAGAIN;
    }
    const uint32_t cur_gen = __atomic_load_n(&lens_generation_, __ATOMIC_ACQUIRE);
    static constexpr uint32_t kMaxRelayGenSpan = 4u;
    if ((cur_gen - relay_frame_gen_) > kMaxRelayGenSpan) {
        InvalidateRelayFrameLocked(false);
        return -EAGAIN;
    }
    const uint32_t bpp = is_p010 ? 2u : 1u;
    if (dst_stride == 0u || relay_frame_stride_ == 0u ||
        width > dst_stride / bpp || width > relay_frame_stride_ / bpp) {
        return -EINVAL;
    }
    const uint32_t active_row_bytes = width * bpp;
    const size_t dst_need = (static_cast<size_t>(dst_stride) * static_cast<size_t>(height) * 3u) / 2u;
    const size_t src_need = (static_cast<size_t>(relay_frame_stride_) * static_cast<size_t>(height) * 3u) / 2u;
    if (dst_bytes < dst_need || relay_frame_bytes_ < src_need) {
        return -EINVAL;
    }

    uint32_t extra_z100 = 100u;
    if (relay_frame_logical_zoom_x100_ >= 50u && logical_zoom_x100_ > relay_frame_logical_zoom_x100_) {
        const uint64_t ez = (static_cast<uint64_t>(logical_zoom_x100_) * 100ULL +
                             static_cast<uint64_t>(relay_frame_logical_zoom_x100_) / 2ULL) /
                            static_cast<uint64_t>(relay_frame_logical_zoom_x100_);
        extra_z100 = (ez > 800ULL) ? 800u : static_cast<uint32_t>(ez);
    }

    const uint8_t *src_y = relay_frame_buf_;
    const uint8_t *src_uv = relay_frame_buf_ + static_cast<size_t>(relay_frame_stride_) * static_cast<size_t>(height);
    uint8_t *dst_y = dst_pixels;
    uint8_t *dst_uv = dst_pixels + static_cast<size_t>(dst_stride) * static_cast<size_t>(height);
    const uint32_t uv_h = height / 2u;

    if (extra_z100 <= 102u) {
        for (uint32_t ry = 0u; ry < height; ++ry) {
            memcpy(dst_y + static_cast<size_t>(ry) * dst_stride,
                   src_y + static_cast<size_t>(ry) * relay_frame_stride_,
                   active_row_bytes);
        }
        for (uint32_t uy = 0u; uy < uv_h; ++uy) {
            memcpy(dst_uv + static_cast<size_t>(uy) * dst_stride,
                   src_uv + static_cast<size_t>(uy) * relay_frame_stride_,
                   active_row_bytes);
        }
        return 0;
    }

    uint32_t cw = static_cast<uint32_t>((static_cast<uint64_t>(width) * 100ULL) / static_cast<uint64_t>(extra_z100));
    uint32_t ch = static_cast<uint32_t>((static_cast<uint64_t>(height) * 100ULL) / static_cast<uint64_t>(extra_z100));
    cw &= ~1u;
    ch &= ~1u;
    if (cw < 2u) cw = 2u;
    if (ch < 2u) ch = 2u;
    if (cw > width) cw = width;
    if (ch > height) ch = height;
    const uint32_t cx = ((width - cw) / 2u) & ~1u;
    const uint32_t cy = ((height - ch) / 2u) & ~1u;
    const uint32_t uv_w = width / 2u;
    const uint32_t uv_cw = cw / 2u;
    const uint32_t uv_ch = ch / 2u;
    const uint32_t uv_cx = cx / 2u;
    const uint32_t uv_cy = cy / 2u;

    const uint64_t step_x = (static_cast<uint64_t>(cw) << 16u) / static_cast<uint64_t>(width);
    const uint64_t step_uv_x = (uv_w > 0u) ? ((static_cast<uint64_t>(uv_cw) << 16u) / static_cast<uint64_t>(uv_w)) : 0ULL;

    if (!is_p010) {
        for (uint32_t ry = 0u; ry < height; ++ry) {
            const uint32_t sy = cy + static_cast<uint32_t>((static_cast<uint64_t>(ry) * ch) / height);
            const uint8_t *srow = src_y + static_cast<size_t>(sy) * relay_frame_stride_;
            uint8_t *drow = dst_y + static_cast<size_t>(ry) * dst_stride;
            uint64_t acc_x = 0ULL;
            for (uint32_t rx = 0u; rx < width; ++rx) {
                const uint32_t sx = cx + static_cast<uint32_t>(acc_x >> 16u);
                acc_x += step_x;
                drow[rx] = srow[sx];
            }
        }
        for (uint32_t uy = 0u; uy < uv_h; ++uy) {
            const uint32_t suy = uv_cy + static_cast<uint32_t>((static_cast<uint64_t>(uy) * uv_ch) / uv_h);
            const uint8_t *srow = src_uv + static_cast<size_t>(suy) * relay_frame_stride_;
            uint8_t *drow = dst_uv + static_cast<size_t>(uy) * dst_stride;
            uint64_t acc_ux = 0ULL;
            for (uint32_t ux = 0u; ux < uv_w; ++ux) {
                const uint32_t sux = uv_cx + static_cast<uint32_t>(acc_ux >> 16u);
                acc_ux += step_uv_x;
                drow[ux * 2u] = srow[sux * 2u];
                drow[ux * 2u + 1u] = srow[sux * 2u + 1u];
            }
        }
    } else {
        for (uint32_t ry = 0u; ry < height; ++ry) {
            const uint32_t sy = cy + static_cast<uint32_t>((static_cast<uint64_t>(ry) * ch) / height);
            const uint8_t *srow = src_y + static_cast<size_t>(sy) * relay_frame_stride_;
            uint8_t *drow = dst_y + static_cast<size_t>(ry) * dst_stride;
            uint64_t acc_x = 0ULL;
            for (uint32_t rx = 0u; rx < width; ++rx) {
                const uint32_t sx = cx + static_cast<uint32_t>(acc_x >> 16u);
                acc_x += step_x;
                memcpy(drow + static_cast<size_t>(rx) * 2u, srow + static_cast<size_t>(sx) * 2u, 2u);
            }
        }
        for (uint32_t uy = 0u; uy < uv_h; ++uy) {
            const uint32_t suy = uv_cy + static_cast<uint32_t>((static_cast<uint64_t>(uy) * uv_ch) / uv_h);
            const uint8_t *srow = src_uv + static_cast<size_t>(suy) * relay_frame_stride_;
            uint8_t *drow = dst_uv + static_cast<size_t>(uy) * dst_stride;
            uint64_t acc_ux = 0ULL;
            for (uint32_t ux = 0u; ux < uv_w; ++ux) {
                const uint32_t sux = uv_cx + static_cast<uint32_t>(acc_ux >> 16u);
                acc_ux += step_uv_x;
                memcpy(drow + static_cast<size_t>(ux) * 4u, srow + static_cast<size_t>(sux) * 4u, 4u);
            }
        }
    }
    return 0;
}

int DijunCamServerCore::StartAsyncWorkerConfigureLocked(uint32_t prev_sid)
{
    if (!isolated_worker_mode_ || worker_state_ != 2 || worker_sock_fd_ < 0 || async_cfg_inflight_) {
        return -EAGAIN;
    }
    struct IspWorkerConfigReq creq{};
    creq.sensor_id = active_sensor_id_;
    creq.preview_w = preview_w_;
    creq.preview_h = preview_h_;
    creq.preview_fmt = preview_fmt_;
    creq.capture_w = capture_w_;
    creq.capture_h = capture_h_;
    creq.rel_zoom_x100 = active_zoom_x100_;
    creq.sat_smooth_frames = handoff_smooth_frames_;
    creq.sat_from_sid = static_cast<uint8_t>(prev_sid);
    creq.sat_to_sid = static_cast<uint8_t>(active_sensor_id_);
    const bool ois_cap = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
    creq.ois_on = (ois_cap && settings_.ois_mode != 2u) ? 1u : 0u;
    creq.prewarm_first_frame = 1u;
    creq.settings = settings_;

    struct dijun_sc_hdr40 hdr{};
    hdr.subsys = DIJUN_SC_SUBSYS_CAM;
    hdr.opcode = DIJUN_ISP_WKR_OP_CONFIGURE;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.fd_count = 0u;
    hdr.seq_id = worker_seq_gen_++;
    hdr.payload_len = sizeof(creq);

    worker_inflight_configure_opmode_ = -1;
    worker_session_touched_ = true;
    int rc = dijun_sc_send_nofd(worker_sock_fd_, &hdr, &creq, 0);
    if (rc != 0) {
        worker_stream_configured_ = false;
        worker_inflight_configure_opmode_ = -1;
        PumpIspWorkerEvents(0);
        if (worker_state_ == 2) {
            HandleWorkerRpcTimeoutWatchdog(DIJUN_ISP_WKR_OP_CONFIGURE, false);
        }
        return rc;
    }

    async_cfg_inflight_ = true;
    async_cfg_seq_ = hdr.seq_id;
    async_cfg_target_sid_ = active_sensor_id_;
    async_cfg_prev_sid_ = prev_sid;
    async_cfg_start_ms_ = monotonic_ms();
    async_cfg_timeout_ms_ = resolve_worker_rpc_timeout_ms("DIJUN_CAM_WKR_CFG_TIMEOUT_MS", 2800, 50, 10000);
    async_cfg_resync_needed_ = false;
    async_cfg_settings_dirty_ = false;
    PublishZoomRoutingDiagLocked();
    return 0;
}

void DijunCamServerCore::CompleteAsyncWorkerConfigureLocked(int rpc_status, const void *state_resp_ptr)
{
    const uint32_t completed_sid = async_cfg_target_sid_;
    const bool want_resync = async_cfg_resync_needed_;
    bool want_settings = async_cfg_settings_dirty_;
    async_cfg_inflight_ = false;
    async_cfg_seq_ = 0u;
    async_cfg_resync_needed_ = false;
    async_cfg_settings_dirty_ = false;
    worker_inflight_configure_opmode_ = -1;

    const auto *sresp = static_cast<const struct IspWorkerStateResp *>(state_resp_ptr);
    if (rpc_status != 0 || !sresp) {
        worker_stream_configured_ = false;
        async_cfg_resync_hops_ = 0u;
        InvalidateRelayFrameLocked(false);
        (void)__atomic_add_fetch(&lens_generation_, 1u, __ATOMIC_ACQ_REL);
        PublishZoomRoutingDiagLocked();
        return;
    }

    pthread_mutex_lock(&worker_reprobe_mu_);
    worker_consec_timeout_count_ = 0u;
    worker_last_status_ = sresp->status;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    worker_failed_sensor_mask_ = sresp->failed_sensor_mask;
    worker_last_hw_diag_ = sresp->hw_diag;
    worker_stream_configured_ = (sresp->rc == 0);
    worker_active_hal_opmode_ = (sresp->rc == 0) ? static_cast<int32_t>(sresp->hw_diag.last_hal_op_mode) : -1;
    last_raw_hw_ts_ns_ = 0ULL;
    ++async_cfg_completed_count_;

    const bool completed_failed = (sresp->rc != 0 || IsEffectiveSensorFailed(completed_sid));
    const bool has_valid_resync =
        want_resync &&
        (active_sensor_id_ != completed_sid) &&
        !IsEffectiveSensorFailed(active_sensor_id_) &&
        (preview_w_ > 0u && preview_h_ > 0u);
    bool gen_bumped = false;
    bool urgent_fallback_settings = false;
    if (completed_failed) {
        InvalidateRelayFrameLocked(false);
        (void)__atomic_add_fetch(&lens_generation_, 1u, __ATOMIC_ACQ_REL);
        gen_bumped = true;
    }

    if (has_valid_resync) {
        if (!gen_bumped) {
            (void)__atomic_add_fetch(&lens_generation_, 1u, __ATOMIC_ACQ_REL);
            gen_bumped = true;
        }
        if (async_cfg_resync_hops_ < 4u && worker_state_ == 2 && worker_sock_fd_ >= 0) {
            ++async_cfg_resync_hops_;
            if (StartAsyncWorkerConfigureLocked(completed_sid) == 0) {
                return;
            }
        }
        async_cfg_resync_hops_ = 0u;
        InvalidateRelayFrameLocked(false);
        if (worker_state_ == 2 && worker_sock_fd_ >= 0 && preview_w_ > 0u && preview_h_ > 0u) {
            int crc = WorkerConfigureCurrentLocked(900u);
            if ((crc != 0 || IsEffectiveSensorFailed(active_sensor_id_)) &&
                active_sensor_id_ != base_sensor_id_) {
                active_sensor_id_ = base_sensor_id_;
                active_zoom_x100_ = compute_relay_rel_zoom_for_sensor(base_sensor_id_, logical_zoom_x100_);
                if (crc != 0 || base_sensor_id_ != 0u) {
                    (void)WorkerConfigureCurrentLocked(900u);
                }
            }
        } else if (worker_stream_configured_ && !completed_failed) {
            active_sensor_id_ = completed_sid;
            active_zoom_x100_ = compute_relay_rel_zoom_for_sensor(completed_sid, logical_zoom_x100_);
        }
        want_settings = true;
        urgent_fallback_settings = true;
    } else if (completed_failed && completed_sid != base_sensor_id_) {
        active_sensor_id_ = base_sensor_id_;
        active_zoom_x100_ = compute_relay_rel_zoom_for_sensor(base_sensor_id_, logical_zoom_x100_);
        if (async_cfg_resync_hops_ < 2u && worker_state_ == 2 && worker_sock_fd_ >= 0 &&
            preview_w_ > 0u && preview_h_ > 0u && (sresp->rc != 0 || base_sensor_id_ != 0u)) {
            ++async_cfg_resync_hops_;
            if (StartAsyncWorkerConfigureLocked(completed_sid) == 0) {
                return;
            }
        }
        async_cfg_resync_hops_ = 0u;
        if (sresp->rc != 0 && worker_state_ == 2 && worker_sock_fd_ >= 0 &&
            preview_w_ > 0u && preview_h_ > 0u) {
            (void)WorkerConfigureCurrentLocked(900u);
        }
        /* Worker internally fell back to primary cam=0 with the failed secondary lens's rel_zoom
         * (e.g. 1.0x for tele); push updated base-sensor rel_zoom (e.g. 5.0x) immediately. */
        want_settings = true;
        urgent_fallback_settings = true;
    } else {
        async_cfg_resync_hops_ = 0u;
    }

    if (want_settings && worker_state_ == 2 && worker_sock_fd_ >= 0 && worker_stream_configured_) {
        if (!urgent_fallback_settings && settings_.zoom_only_fastpath != 0u) {
            worker_zoom_ois_dirty_ = true;
        } else {
            struct IspWorkerSettingsReq sreq{};
            sreq.settings = settings_;
            sreq.rel_zoom_x100 = active_zoom_x100_;
            const bool ois_cap = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
            sreq.ois_on = (ois_cap && settings_.ois_mode != 2u) ? 1u : 0u;
            sreq.update_fps = 0u;
            struct IspWorkerStateResp uresp{};
            const int upd_to_ms = resolve_worker_rpc_timeout_ms("DIJUN_CAM_WKR_UPDATE_TIMEOUT_MS", 1500, 50, 5000);
            if (WorkerRpc(DIJUN_ISP_WKR_OP_UPDATE_SET, &sreq, sizeof(sreq), nullptr, 0u,
                          &uresp, sizeof(uresp), upd_to_ms) == 0) {
                worker_zoom_ois_dirty_ = false;
                worker_failed_sensor_mask_ = uresp.failed_sensor_mask;
                pthread_mutex_lock(&worker_reprobe_mu_);
                worker_last_status_ = uresp.status;
                pthread_mutex_unlock(&worker_reprobe_mu_);
                worker_last_hw_diag_ = uresp.hw_diag;
            }
        }
    }
    PublishZoomRoutingDiagLocked();
}

void DijunCamServerCore::DrainAsyncWorkerConfigureLocked(bool suppress_resync)
{
    if (!isolated_worker_mode_ || !async_cfg_inflight_) {
        return;
    }
    if (suppress_resync) {
        async_cfg_resync_needed_ = false;
        async_cfg_settings_dirty_ = false;
        if (worker_sock_fd_ >= 0) {
            struct pollfd wpfd{worker_sock_fd_, POLLOUT, 0};
            if (poll(&wpfd, 1, 0) > 0 && (wpfd.revents & POLLOUT)) {
                struct dijun_sc_hdr40 chdr{};
                chdr.subsys = DIJUN_SC_SUBSYS_CAM;
                chdr.opcode = DIJUN_ISP_WKR_EVT_CANCEL_NIGHT;
                chdr.flags = DIJUN_SC_FLAG_EVT;
                chdr.seq_id = 0u;
                chdr.payload_len = 0u;
                (void)dijun_sc_send_nofd(worker_sock_fd_, &chdr, nullptr, 0);
            }
        }
    }
    const uint64_t t0 = monotonic_ms();
    const uint64_t per_hop =
        (async_cfg_timeout_ms_ > 0) ? static_cast<uint64_t>(async_cfg_timeout_ms_) : 2800ULL;
    const uint64_t elapsed_so_far =
        (async_cfg_start_ms_ > 0ULL && t0 >= async_cfg_start_ms_) ? (t0 - async_cfg_start_ms_) : 0ULL;
    const uint64_t rem_hop = (per_hop > elapsed_so_far) ? (per_hop - elapsed_so_far) : 100ULL;
    const uint64_t suppress_cap = resolve_rpc_wd_u64_ms("DIJUN_CAM_ASYNC_DRAIN_MS", 900ULL, 50ULL, 2800ULL);
    const uint64_t hard_cap =
        suppress_resync
            ? ((rem_hop < suppress_cap) ? rem_hop : suppress_cap)
            : (rem_hop + per_hop + 600ULL);
    while (async_cfg_inflight_ && worker_sock_fd_ >= 0 && worker_state_ == 2) {
        const uint64_t now = monotonic_ms();
        if (now >= t0 + hard_cap) {
            async_cfg_inflight_ = false;
            async_cfg_seq_ = 0u;
            async_cfg_resync_needed_ = false;
            async_cfg_settings_dirty_ = false;
            async_cfg_resync_hops_ = 0u;
            worker_zoom_ois_dirty_ = false;
            PublishZoomRoutingDiagLocked();
            HandleWorkerRpcTimeoutWatchdog(DIJUN_ISP_WKR_OP_CONFIGURE, true);
            break;
        }
        uint64_t rem = (t0 + hard_cap) - now;
        int step = (rem > 15ULL) ? 15 : static_cast<int>(rem);
        if (step < 1) step = 1;
        PumpIspWorkerEvents(step);
    }
}

void DijunCamServerCore::MaybeFireDeferredLensSwitchLocked()
{
    if (!deferred_lens_switch_pending_ || active_sid_ == 0ULL || owner_fd_ < 0 ||
        preview_w_ == 0u || preview_h_ == 0u) {
        return;
    }
    const uint64_t now_ms = monotonic_ms();
    if (now_ms < deferred_switch_due_ms_) {
        return;
    }
    if (isolated_worker_mode_ && async_cfg_inflight_) {
        return;
    }
    const uint32_t target_z100 = deferred_target_z100_;
    deferred_lens_switch_pending_ = false;
    rapid_zoom_streak_ = 0u;
    const bool allow_async =
        isolated_worker_mode_ && worker_state_ == 2 && worker_stream_configured_ &&
        !is_slowmo_or_hfr_mode(settings_.operation_mode);
    const int drc = RouteZoomAndConfigureLocked(target_z100, true, 900u, false, allow_async);
    if (is_worker_rpc_fatal_transport_err(drc)) {
        return;
    }
    if (isolated_worker_mode_ && !async_cfg_inflight_ && worker_state_ == 2 && worker_sock_fd_ >= 0) {
        struct IspWorkerSettingsReq sreq{};
        sreq.settings = settings_;
        sreq.rel_zoom_x100 = active_zoom_x100_;
        const bool ois_cap = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
        sreq.ois_on = (ois_cap && settings_.ois_mode != 2u) ? 1u : 0u;
        sreq.update_fps = 0u;
        struct IspWorkerStateResp sresp{};
        const int upd_to_ms = resolve_worker_rpc_timeout_ms("DIJUN_CAM_WKR_UPDATE_TIMEOUT_MS", 1500, 50, 5000);
        if (WorkerRpc(DIJUN_ISP_WKR_OP_UPDATE_SET, &sreq, sizeof(sreq), nullptr, 0u,
                      &sresp, sizeof(sresp), upd_to_ms) == 0) {
            worker_failed_sensor_mask_ = sresp.failed_sensor_mask;
            pthread_mutex_lock(&worker_reprobe_mu_);
            worker_last_status_ = sresp.status;
            pthread_mutex_unlock(&worker_reprobe_mu_);
            worker_last_hw_diag_ = sresp.hw_diag;
        }
    }
}

void DijunCamServerCore::ConvergePendingLensSwitchForStillLocked()
{
    if (isolated_worker_mode_ && async_cfg_inflight_) {
        DrainAsyncWorkerConfigureLocked(false);
    }
    if (deferred_lens_switch_pending_) {
        const uint32_t target_z100 = deferred_target_z100_;
        deferred_lens_switch_pending_ = false;
        rapid_zoom_streak_ = 0u;
        (void)RouteZoomAndConfigureLocked(target_z100, true, 900u, false, false);
    }
    if (isolated_worker_mode_ && async_cfg_inflight_) {
        DrainAsyncWorkerConfigureLocked(false);
    }
    if (isolated_worker_mode_ && worker_zoom_ois_dirty_ && !async_cfg_inflight_ &&
        worker_state_ == 2 && worker_sock_fd_ >= 0 && worker_stream_configured_) {
        struct IspWorkerSettingsReq sreq{};
        sreq.settings = settings_;
        sreq.rel_zoom_x100 = active_zoom_x100_;
        const bool ois_cap = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
        sreq.ois_on = (ois_cap && settings_.ois_mode != 2u) ? 1u : 0u;
        sreq.update_fps = 0u;
        struct IspWorkerStateResp sresp{};
        const int upd_to_ms = resolve_worker_rpc_timeout_ms("DIJUN_CAM_WKR_UPDATE_TIMEOUT_MS", 1500, 50, 5000);
        if (WorkerRpc(DIJUN_ISP_WKR_OP_UPDATE_SET, &sreq, sizeof(sreq), nullptr, 0u,
                      &sresp, sizeof(sresp), upd_to_ms) == 0) {
            worker_zoom_ois_dirty_ = false;
            worker_failed_sensor_mask_ = sresp.failed_sensor_mask;
            pthread_mutex_lock(&worker_reprobe_mu_);
            worker_last_status_ = sresp.status;
            pthread_mutex_unlock(&worker_reprobe_mu_);
            worker_last_hw_diag_ = sresp.hw_diag;
        }
    }
}

int DijunCamServerCore::RouteZoomAndConfigureLocked(
    uint32_t requested_z100,
    bool allow_configure,
    uint32_t ready_wait_ms,
    bool allow_drag_defer,
    bool allow_async_switch)
{
    struct ZoomDiagPublishGuard {
        DijunCamServerCore *self;
        ~ZoomDiagPublishGuard() {
            self->PublishZoomRoutingDiagLocked();
        }
    } zoom_diag_guard{this};
    /* MOD05: Unlock 120.0x (12000u) with smooth clamp (NEVER snap back to 1.0x on overshoot!) */
    uint32_t z100 = requested_z100;
    if (z100 == 0u) {
        z100 = 100u;
    } else if (z100 < 50u) {
        z100 = 50u;
    } else if (z100 > 12000u) {
        z100 = 12000u;
    }
    logical_zoom_x100_ = z100;

    uint32_t target_sid = base_sensor_id_;
    uint32_t rel_zoom = 100u;

    /* MOD05 True SAT Multi-Sensor Zoom Routing + 2x/10x 50MP ISZ + ToF T2W Fallback + 120x:
     *   0.50x..0.94x  -> s5kjn1 ultra-wide (sensor 2, 14mm 0.6x native, hysteresis out at 0.98x)
     *   0.95x..4.79x  -> ovx9100 main wide (sensor 0, 24mm 1.0x + 2.0x..4.79x 50MP 1:1 ISZ crop)
     *   >= 4.80x..120 -> semco_imx858 5x periscope tele (sensor 3, 120mm 5.0x + 10x..120x 50MP ISZ,
     *                    rel_zoom 100..2400u, hysteresis down at 4.60x)
     *   Macro mode    -> z<=1.8x s5kjn1 (cam=2); z>=2.5x imx858 telephoto macro (cam=3)
     *   ToF T2W       -> OS4 satFallbackT2W=30:40cm (enter <300mm, exit >=400mm), fallback to cam=0
     *                    with smooth rel_zoom clamp [100..12000u] (NEVER snaps to 1.0x!) */
    auto clamp_fallback_zoom = [](uint32_t sid, uint32_t raw_z100) -> uint32_t {
        uint32_t cap = (sid == 3u) ? 2400u : 12000u;
        if (raw_z100 < 100u) return 100u;
        return (raw_z100 > cap) ? cap : raw_z100;
    };

    if (base_sensor_id_ == 0u) {
        const bool is_macro_mode =
            (settings_.operation_mode == 8u /* CAPTURE_MACRO */ ||
             settings_.operation_mode == 9u /* VIDEO_MACRO */);
        const uint32_t uw_exit_thresh = (active_sensor_id_ == 2u) ? 98u : 95u;
        const uint32_t tele_enter_thresh = (active_sensor_id_ == 3u) ? 460u : 480u;
        if (!isolated_worker_mode_ && allow_configure &&
            (z100 >= 460u || tof_t2w_fallback_active_ != 0u) &&
            (!async_probe_requested_ || hal_published_)) {
            /* Passive evdev/sysfs ToF refresh (zero open/close on /dev/vi530x) so T2W
             * fallback enters (<300mm) and exits (>=400mm) live during zoom drags. */
            hal_bridge_.RefreshTofTelemetry();
        }
        const uint16_t tof_mm = isolated_worker_mode_
                                    ? worker_last_hw_diag_.tof_distance_mm
                                    : hal_bridge_.hw_diag().tof_distance_mm;
        if (tof_mm >= 20u) {
            if (tof_mm < 300u) {
                tof_t2w_fallback_active_ = 1u;
            } else if (tof_mm >= 400u) {
                tof_t2w_fallback_active_ = 0u;
            }
        } else {
            tof_t2w_fallback_active_ = 0u;
        }

        if (is_macro_mode && z100 <= 180u && !IsEffectiveSensorFailed(2u)) {
            target_sid = 2u; /* S5KJN1 Ultra-Wide Macro close-focus routing */
            rel_zoom = (z100 * 166u + 50u) / 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
        } else if (is_macro_mode && z100 >= 250u && !IsEffectiveSensorFailed(3u)) {
            target_sid = 3u; /* IMX858 Telephoto Macro routing */
            rel_zoom = (z100 >= 500u) ? ((z100 * 100u + 250u) / 500u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
            if (rel_zoom > 2400u) rel_zoom = 2400u;
        } else if (z100 < uw_exit_thresh && !IsEffectiveSensorFailed(2u)) {
            target_sid = 2u; /* S5KJN1 Ultra-Wide */
            rel_zoom = (z100 >= 60u) ? ((z100 * 100u + 30u) / 60u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
        } else if (z100 >= tele_enter_thresh && !tof_t2w_fallback_active_ && !IsEffectiveSensorFailed(3u)) {
            target_sid = 3u; /* IMX858 5x Periscope Telephoto */
            rel_zoom = (z100 >= 500u) ? ((z100 * 100u + 250u) / 500u) : 100u;
            if (rel_zoom < 100u) rel_zoom = 100u;
            if (rel_zoom > 2400u) rel_zoom = 2400u; /* 5x * 24x = 120.0x */
        } else {
            target_sid = 0u; /* OVX9100 Main Wide (1x..4.79x or tele fallback up to 120.0x clamped) */
            rel_zoom = clamp_fallback_zoom(0u, z100);
        }
    } else {
        target_sid = base_sensor_id_;
        rel_zoom = clamp_fallback_zoom(base_sensor_id_, z100);
    }

    const uint32_t prev_sid = active_sensor_id_;
    /* Clamp failed secondary sensor BEFORE drag-defer / lens_generation_ bump so failed lenses
     * never defer or spuriously drop frames when clamping back to base_sensor_id_. */
    if (IsEffectiveSensorFailed(target_sid) && target_sid != base_sensor_id_) {
        target_sid = base_sensor_id_;
        rel_zoom = clamp_fallback_zoom(base_sensor_id_, z100);
    }
    /* R4P8-C1 Layer 1: Active continuous zoom drag digital relay.
     * While user is dragging the zoom wheel/slider (PREPARE_ZOOM == 1 or high-frequency small steps)
     * across physical lens thresholds (0.6x <-> 1.0x <-> 5.0x), NEVER stall UpdateSettings on
     * synchronous sensor teardown/reconfigure! Hold the active physical lens with smooth equivalent
     * digital crop and schedule a debounced background physical switch once dragging pauses/stops.
     * Direct discrete shortcut taps (0.6x / 1x / 5x) bypass drag defer for instant switching. */
    if (allow_configure && allow_drag_defer &&
        target_sid != prev_sid && !IsEffectiveSensorFailed(prev_sid) &&
        preview_w_ > 0u && preview_h_ > 0u) {
        const uint64_t now_sw = monotonic_ms();
        const uint64_t debounce_ms = resolve_zoom_debounce_ms();
        const bool z_moved = (!deferred_lens_switch_pending_ || deferred_target_z100_ != z100);
        deferred_lens_switch_pending_ = true;
        deferred_target_sid_ = target_sid;
        deferred_target_z100_ = z100;
        if (z_moved) {
            deferred_switch_due_ms_ = now_sw + debounce_ms;
        }
        ++drag_relay_events_;
        target_sid = prev_sid;
        rel_zoom = compute_relay_rel_zoom_for_sensor(prev_sid, z100);
    } else if (deferred_lens_switch_pending_ && target_sid == prev_sid && !allow_drag_defer) {
        deferred_lens_switch_pending_ = false;
    } else if (deferred_lens_switch_pending_ && target_sid == prev_sid && allow_drag_defer) {
        /* User dragged back into the currently active physical lens zone: cancel pending switch! */
        deferred_lens_switch_pending_ = false;
    } else if (target_sid != prev_sid) {
        /* Committing physical switch now: clear any prior deferred switch record */
        deferred_lens_switch_pending_ = false;
    }
    /* R4-A4 Repair 4: Strict cancel-before-switch mutual exclusion when changing physical lens.
     * Bump lens_generation_, re-anchor HW timestamp baseline, cancel any in-flight multi-frame
     * night burst, and purge stale previous-lens DPS jobs so mismatched buffers can never
     * contaminate the new sensor stream. */
    if (target_sid != prev_sid) {
        (void)__atomic_add_fetch(&lens_generation_, 1u, __ATOMIC_ACQ_REL);
        last_raw_hw_ts_ns_ = 0ULL;
        if (!isolated_worker_mode_) {
            (void)hal_bridge_.CancelInFlightCaptureAndBumpGeneration();
        }
        (void)fallback_bridge_.CancelInFlightCaptureAndBumpGeneration();
        for (size_t di = 0u; di < kMaxDpsJobs; ++di) {
            if (dps_jobs_[di].active && dps_jobs_[di].sensor_id == prev_sid) {
                dps_jobs_[di].active = false;
            }
        }
    }
    if (isolated_worker_mode_) {
        active_sensor_id_ = target_sid;
        active_zoom_x100_ = rel_zoom;
        if (allow_configure && active_sensor_id_ != prev_sid && preview_w_ > 0u && preview_h_ > 0u) {
            handoff_smooth_frames_ = 8u;
            if (allow_async_switch && worker_state_ == 2 && worker_sock_fd_ >= 0 && worker_stream_configured_) {
                if (async_cfg_inflight_) {
                    /* Coalesce back-to-back physical switches while a prior async configure is in flight:
                     * keep UpdateSettings < 1ms and jump straight to the latest lens when worker finishes. */
                    async_cfg_resync_needed_ = (active_sensor_id_ != async_cfg_target_sid_);
                    async_cfg_settings_dirty_ = true;
                } else {
                    const int arc = StartAsyncWorkerConfigureLocked(prev_sid);
                    if (is_worker_rpc_fatal_transport_err(arc)) {
                        ++lens_switch_count_;
                        last_lens_switch_ms_ = monotonic_ms();
                        return arc;
                    }
                    if (arc != 0) {
                        /* Fallback to synchronous configure if async send declined */
                        int crc = WorkerConfigureCurrentLocked(ready_wait_ms);
                        if (is_worker_rpc_fatal_transport_err(crc)) {
                            ++lens_switch_count_;
                            last_lens_switch_ms_ = monotonic_ms();
                            return crc;
                        }
                    }
                }
                ++lens_switch_count_;
                last_lens_switch_ms_ = monotonic_ms();
                return 0;
            }
            int crc = WorkerConfigureCurrentLocked(ready_wait_ms);
            if (is_worker_rpc_fatal_transport_err(crc)) {
                if (active_sensor_id_ != prev_sid) {
                    ++lens_switch_count_;
                    last_lens_switch_ms_ = monotonic_ms();
                }
                return crc;
            }
            if ((crc != 0 || IsEffectiveSensorFailed(active_sensor_id_)) && active_sensor_id_ != base_sensor_id_) {
                active_sensor_id_ = base_sensor_id_;
                active_zoom_x100_ = clamp_fallback_zoom(base_sensor_id_, z100);
                if (crc != 0 || base_sensor_id_ != 0u) {
                    int fb_rc = WorkerConfigureCurrentLocked(ready_wait_ms);
                    if (is_worker_rpc_fatal_transport_err(fb_rc)) {
                        return fb_rc;
                    }
                }
            }
        }
        if (active_sensor_id_ != prev_sid) {
            ++lens_switch_count_;
            handoff_smooth_frames_ = 8u;
            last_lens_switch_ms_ = monotonic_ms();
        }
        return 0;
    }

    if (allow_configure && target_sid != active_sensor_id_ && preview_w_ > 0u && preview_h_ > 0u) {
        SyncAsyncProbeCompletion();
        if (!async_probe_requested_ || hal_published_) {
            int crc = hal_bridge_.ConfigureStream(target_sid, preview_w_, preview_h_, capture_w_, capture_h_);
            if ((crc != 0 || hal_bridge_.IsSensorFailed(target_sid)) && target_sid != base_sensor_id_) {
                target_sid = base_sensor_id_;
                rel_zoom = clamp_fallback_zoom(base_sensor_id_, z100);
                if (crc != 0 || base_sensor_id_ != 0u) {
                    (void)hal_bridge_.ConfigureStream(target_sid, preview_w_, preview_h_, capture_w_, capture_h_);
                }
            }
        }
    } else if (hal_bridge_.IsSensorFailed(target_sid) && target_sid != base_sensor_id_) {
        target_sid = base_sensor_id_;
        rel_zoom = clamp_fallback_zoom(base_sensor_id_, z100);
    }

    active_sensor_id_ = target_sid;
    active_zoom_x100_ = rel_zoom;
    if (active_sensor_id_ != prev_sid) {
        ++lens_switch_count_;
        handoff_smooth_frames_ = 8u;
        last_lens_switch_ms_ = monotonic_ms();
        if (!async_probe_requested_ || hal_published_) {
            hal_bridge_.SetSatTransitionHint(prev_sid, active_sensor_id_, 8u);
        }
    }
    const bool ois_cap = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
    const bool ois_on = ois_cap && (settings_.ois_mode != 2u);
    if (!async_probe_requested_ || hal_published_) {
        hal_bridge_.UpdateZoomAndOis(active_zoom_x100_, settings_.video_stab_mode, ois_on);
    }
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
        }
        if (out->fps_max > rear_cap) {
            out->fps_max = rear_cap;
            if (out->fps_min > rear_cap) {
                out->fps_min = (settings_.capture_intent == 3u) ? rear_cap : ((rear_cap >= 15) ? 15 : rear_cap);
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
    if (sensor_id >= DIJUN_CAM_MAX_SENSORS) {
        return nullptr;
    }
    return &sensors_[sensor_id];
}

void DijunCamServerCore::BuildEnumResponse(struct dijun_cam_enum_resp *out)
{
    if (!out) {
        return;
    }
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
    settings_.fps_min = 15;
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
    if (!sdir || !sdir[0]) {
        sdir = "/sys/kernel/xrisp/xrisp_flash";
    }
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
    if (!has_torch && !has_leds && !has_pow) {
        return;
    }

    const char *lp = getenv("DIJUN_TORCH_LOCK_PATH");
    if (!lp || !lp[0]) {
        lp = "/data/vendor/dijun_torch.lock";
    }
    int lfd = open(lp, O_CREAT | O_RDWR | O_CLOEXEC, 0660);
    if (lfd >= 0) {
        (void)flock(lfd, LOCK_EX);
    }

    auto write_node = [](const char *path, const char *val) -> int {
        int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
        if (fd < 0) {
            fd = open(path, O_WRONLY | O_CLOEXEC);
        }
        if (fd < 0) return -errno;
        const size_t len = strlen(val);
        ssize_t wr = write(fd, val, len);
        int err = (wr < 0) ? -errno : ((static_cast<size_t>(wr) == len) ? 0 : -EIO);
        close(fd);
        return err;
    };

    /* W43-CAM / MOD05 Root-Cause Fix for xrisp_flash SGM37864:
     * 1) Kernel xrisp_flash_sgm37864_dev.c enforces TORCH_MIN_CURRENT = 1 mA (1..500 mA);
     *    writing "0\n" to xrisp_flash_torch_curr ALWAYS returns -EINVAL (-22) and must NEVER be done!
     * 2) Both main flash pulse (xrisp_flash_leds_en) and torch (xrisp_flash_torch_en) MUST be
     *    disabled with exact kernel 4-int format "1 0 2 0\n" BEFORE cutting xrisp_flash_power ("0\n")!
     * 3) xrisp_flash_power is write-only (show == NULL); writing "0\n" safely resets power_cnt and
     *    returns pinctrl to sleep state (working around sgm37864_dev.c:630 MODE_MASK OR quirk). */
    int rc_leds = has_leds  ? write_node(p_leds, "1 0 2 0\n") : -ENOENT;
    int rc_en   = has_torch ? write_node(p_en,   "1 0 2 0\n") : -ENOENT;
    int rc_pow  = has_pow   ? write_node(p_pow,  "0\n")       : -ENOENT;
    if (lfd >= 0) {
        (void)flock(lfd, LOCK_UN);
        close(lfd);
    }
    Os4HalBridge::WriteHostEventLine(
        "emergency_flash_off: reason=%s flash_mode=%u rc_leds=%d rc_en=%d rc_pow=%d",
        reason ? reason : "unknown",
        static_cast<unsigned>(settings_.flash_mode), rc_leds, rc_en, rc_pow);
}

void DijunCamServerCore::ResetSessionLocked(bool force_flash_off, bool skip_hw_stop)
{
    ashare_hmos_tap_clear(this);
    CancelDeferredLensSwitchLocked();
    InvalidateRelayFrameLocked(true);
    if (!skip_hw_stop) {
        if (isolated_worker_mode_) {
            DrainAsyncWorkerConfigureLocked(true);
            PumpIspWorkerEvents(0);
            if (worker_state_ == 2 && (worker_stream_configured_ || worker_session_touched_)) {
                uint8_t clr = 0u;
                struct IspWorkerStateResp sresp{};
                const int stop_to_ms = resolve_worker_rpc_timeout_ms("DIJUN_CAM_WKR_STOP_TIMEOUT_MS", 1500, 50, 5000);
                (void)WorkerRpc(DIJUN_ISP_WKR_OP_STOP_STREAM, &clr, sizeof(clr), nullptr, 0u, &sresp, sizeof(sresp), stop_to_ms);
                worker_stream_configured_ = false;
                worker_session_touched_ = false;
                worker_active_hal_opmode_ = -1;
            }
        } else {
            SyncAsyncProbeCompletion();
            if ((!async_probe_requested_ || hal_published_) &&
                !ashare_direct_stop_is_blocked(this, nullptr, nullptr)) {
                hal_bridge_.StopStream();
            }
        }
    } else {
        if (isolated_worker_mode_ && async_cfg_inflight_) {
            stale_async_cfg_seq_ = async_cfg_seq_;
            if (worker_sock_fd_ >= 0) {
                struct pollfd wpfd{worker_sock_fd_, POLLOUT, 0};
                if (poll(&wpfd, 1, 0) > 0 && (wpfd.revents & POLLOUT)) {
                    struct dijun_sc_hdr40 chdr{};
                    chdr.subsys = DIJUN_SC_SUBSYS_CAM;
                    chdr.opcode = DIJUN_ISP_WKR_EVT_CANCEL_NIGHT;
                    chdr.flags = DIJUN_SC_FLAG_EVT;
                    chdr.seq_id = 0u;
                    chdr.payload_len = 0u;
                    (void)dijun_sc_send_nofd(worker_sock_fd_, &chdr, nullptr, 0);
                }
            }
        }
        async_cfg_inflight_ = false;
        async_cfg_seq_ = 0u;
        async_cfg_resync_needed_ = false;
        async_cfg_settings_dirty_ = false;
        async_cfg_resync_hops_ = 0u;
        worker_zoom_ois_dirty_ = false;
    }
    if (force_flash_off || settings_.flash_mode != 0u) {
        ForceEmergencyFlashOff(force_flash_off ? "owner_client_disconnect" : "session_reset_flash_active");
    }
    ResetSettingsToDefaultsLocked();
    preview_fmt_ = DIJUN_CAM_WIRE_FMT_NV12;
    pthread_mutex_lock(&worker_reprobe_mu_);
    active_sid_ = 0;
    active_route_ = DIJUN_CAM_ROUTE_NONE;
    pthread_mutex_unlock(&worker_reprobe_mu_);
    active_priority_ = 0;
    base_sensor_id_ = 0;
    active_sensor_id_ = 0;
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
    SyncTestProbeAtomicsLocked();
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
    if (req.sensor_id == 5u) {
        req.sensor_id = 1u;
    } else if (req.sensor_id == 4u) {
        req.sensor_id = 0u;
    }
    if (req.sensor_id >= DIJUN_CAM_MAX_SENSORS) {
        (void)send_status_reply(cfd, hdr, -ENODEV, nullptr, 0);
        return;
    }

    const uint64_t t0_ns = monotonic_ns();
    uint32_t eff_prio = req.priority;
    if (eff_prio == 0) {
        eff_prio = (req.route == DIJUN_CAM_ROUTE_ANCO_B)
                       ? static_cast<uint32_t>(DIJUN_CAM_PRIO_ANCO_HALD8_COLOR_B)
                       : ((req.route == DIJUN_CAM_ROUTE_A_SHARE)
                              ? static_cast<uint32_t>(DIJUN_CAM_PRIO_A_SHARE)
                              : static_cast<uint32_t>(DIJUN_CAM_PRIO_HMOS_A));
    }

    /* Route A-Share (ordinary container apps) never takes ISP session ownership; use BorrowFrame.
     * Issue dedicated share token 0x43414D5348415245 ("CAMSHARE") for non-owner clients so an
     * A_SHARE peer never receives or replays the primary owner's active_sid_. */
    if (req.route == DIJUN_CAM_ROUTE_A_SHARE) {
        if (cfd != owner_fd_ && AddShareClientLocked(cfd)) {
            if (AcquireCameraActiveRef() == 0u) {
                (void)RemoveShareClientLocked(cfd);
                (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                return;
            }
        }
        struct dijun_cam_acquire_resp sresp{};
        sresp.session_id = (cfd == owner_fd_ && active_sid_ != 0ULL)
                               ? active_sid_
                               : 0x43414D5348415245ULL;
        sresp.granted_route = DIJUN_CAM_ROUTE_A_SHARE;
        sresp.sensor_mask = compute_sensor_mask(sensors_);
        sresp.isp_hw_version = 0x00010100u;
        sresp.reserved = hal_status().backend;
        (void)send_status_reply(cfd, hdr, 0, &sresp, sizeof(sresp));
        return;
    }

    const bool need_preempt_other =
        (active_sid_ != 0 && owner_fd_ >= 0 && owner_fd_ != cfd) &&
        ((req.route == DIJUN_CAM_ROUTE_ANCO_B && active_route_ != DIJUN_CAM_ROUTE_ANCO_B && eff_prio >= active_priority_) ||
         (eff_prio > active_priority_));

    /* Hold a transient handover ref across synchronous preemption so camera_active.state
     * stays seamlessly at "1\n" without a transient 1->0->1 flicker window for sensor_bridge. */
    CamActiveHandoverGuard handover_guard;

    /* P0-04: Synchronously preempt XRING O1 AON BEFORE any ISP startup, worker spawn, or
     * Route-B reclaim! Fail-closed (-EBUSY) if AON hardware release is not confirmed. */
    ScopedAonPreemptRef aon_pre_ref;
    const bool will_acquire_owner = (active_sid_ == 0 || owner_fd_ == cfd || need_preempt_other);
    if (will_acquire_owner && !owner_state_active_) {
        if (!aon_pre_ref.TryAcquire(this)) {
            (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
            return;
        }
    }

    if (need_preempt_other) {
        if (owner_state_active_) {
            handover_guard.Arm(this);
        }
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

        /* Immediately reset server-side session & flash (<60ms deterministic handover guarantee:
         * when Route B preempts Route A, skip synchronous StopStream() and immediately terminate
         * the isolated ISP worker subprocess or run short-timeout ReleaseIspForRouteB!) */
        ResetSessionLocked(true, req.route == DIJUN_CAM_ROUTE_ANCO_B);
        preempt_pending_ = false;
        pending_cfd_ = -1;

        if (victim_prev_route == DIJUN_CAM_ROUTE_ANCO_B && req.route == DIJUN_CAM_ROUTE_HMOS_A) {
            if (isolated_worker_mode_) {
                pthread_mutex_lock(&worker_reprobe_mu_);
                worker_state_ = 0;
                worker_ondemand_attempt_active_ = false;
                pthread_mutex_unlock(&worker_reprobe_mu_);
                (void)SpawnIspWorker("route_reclaim");
            } else {
                (void)hal_bridge_.ReacquireIspAfterRouteB();
            }
            ++route_a_reclaim_count_;
        }
    }

    if (active_sid_ == 0 || owner_fd_ == cfd) {
        /* Preempt any idle Route A-Share PRIO=10 hardware lease deterministically (<50ms)
         * before granting HMOS_A or ANCO_B ownership. Never clear hw_active or authorize a new
         * owner unless hardware stream stop or isolated worker SIGKILL+reap is verified. */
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
                    bool hw_confirmed_stopped = false;
                    bool was_force_reaped = false;
                    if (isolated_worker_mode_) {
                        PumpIspWorkerEvents(0);
                        if (req.route == DIJUN_CAM_ROUTE_ANCO_B) {
                            /* Route B requires full worker teardown & kernel xrisp FD closure;
                             * NEVER set hw_confirmed_stopped until worker is physically reaped. */
                            if (worker_pid_ > 0 || worker_sock_fd_ >= 0) {
                                (void)ashare_force_sigkill_and_reap_now(
                                    worker_sock_fd_, worker_pid_, worker_reap_pending_pid_,
                                    worker_reap_pending_since_ms_, worker_reap_timeouts_,
                                    worker_reprobe_mu_, worker_state_, worker_ondemand_attempt_active_);
                                CloseAndReapIspWorker(true, nullptr, nullptr);
                            }
                            hw_confirmed_stopped = (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1 && worker_sock_fd_ < 0);
                            was_force_reaped = hw_confirmed_stopped;
                        } else if (worker_state_ == 2 && worker_sock_fd_ >= 0) {
                            uint8_t clr = 1u;
                            struct IspWorkerStateResp sresp{};
                            int src = ashare_worker_rpc_preemptible(
                                worker_sock_fd_, worker_seq_gen_,
                                DIJUN_ISP_WKR_OP_STOP_STREAM, &clr, sizeof(clr),
                                nullptr, 0u, &sresp, sizeof(sresp),
                                15, false, -1, nullptr, nullptr, 0u);
                            if (src == 0 && sresp.rc == 0 && sresp.hw_diag.stream_configured == 0u) {
                                hw_confirmed_stopped = true;
                                worker_last_hw_diag_ = sresp.hw_diag;
                            } else {
                                /* StopStream hung or failed: bounded SIGKILL + WNOHANG reap */
                                (void)ashare_force_sigkill_and_reap_now(
                                    worker_sock_fd_, worker_pid_, worker_reap_pending_pid_,
                                    worker_reap_pending_since_ms_, worker_reap_timeouts_,
                                    worker_reprobe_mu_, worker_state_, worker_ondemand_attempt_active_);
                                CloseAndReapIspWorker(true, nullptr, nullptr);
                                hw_confirmed_stopped = (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1 && worker_sock_fd_ < 0);
                                was_force_reaped = hw_confirmed_stopped;
                            }
                        } else if (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1) {
                            hw_confirmed_stopped = true;
                        } else {
                            (void)ashare_force_sigkill_and_reap_now(
                                worker_sock_fd_, worker_pid_, worker_reap_pending_pid_,
                                worker_reap_pending_since_ms_, worker_reap_timeouts_,
                                worker_reprobe_mu_, worker_state_, worker_ondemand_attempt_active_);
                            CloseAndReapIspWorker(true, nullptr, nullptr);
                            hw_confirmed_stopped = (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1 && worker_sock_fd_ < 0);
                            was_force_reaped = hw_confirmed_stopped;
                        }
                        worker_stream_configured_ = false;
                        worker_session_touched_ = false;
                        worker_active_hal_opmode_ = -1;
                    } else {
                        /* Direct HW mode (both HMOS_A & ANCO_B): enforce <=25ms hard deadline;
                         * NEVER skip stop verification for ANCO_B and NEVER block 1200ms. */
                        SyncAsyncProbeCompletion();
                        if (!async_probe_requested_ || hal_published_) {
                            bool td_to = false;
                            hw_confirmed_stopped = ashare_stop_direct_hw_bounded(
                                this, hal_bridge_, kAShareDirectPreemptMs, &td_to);
                        } else {
                            hw_confirmed_stopped = true;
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
                        Os4HalBridge::WriteDiagLine(
                            "ashare_idle_hw_preempt_failed: new_route=%u sensor=%u handover_us=%llu",
                            req.route, ashare.sensor_id, static_cast<unsigned long long>(preempt_us));
                        handover_guard.Release();
                        (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                        return;
                    }

                    ashare.hw_active = false;
                    ashare.release_failed = false;
                    ashare.last_frame_ms = 0ULL;
                    ashare_lease_set(this, ashare);
                    Os4HalBridge::WriteDiagLine(
                        "%s: new_route=%u sensor=%u handover_us=%llu",
                        was_force_reaped ? "ashare_idle_hw_force_reaped" : "ashare_idle_hw_preempted",
                        req.route, ashare.sensor_id, static_cast<unsigned long long>(preempt_us));
                }
            }
        }
        /* Always cancel any pending deferred zoom timer / stale relay buffer on session
         * acquire or same-sensor re-acquire so prior drag state can never fire into new session. */
        CancelDeferredLensSwitchLocked();
        InvalidateRelayFrameLocked(false);
        if (isolated_worker_mode_ && async_cfg_inflight_ && req.route != DIJUN_CAM_ROUTE_ANCO_B) {
            DrainAsyncWorkerConfigureLocked(true);
        }
        if (owner_fd_ == cfd && active_sid_ != 0 && req.sensor_id != active_sensor_id_) {
            ashare_hmos_tap_clear(this);
            if (isolated_worker_mode_) {
                PumpIspWorkerEvents(0);
                if (worker_state_ == 2) {
                    uint8_t clr = 1u;
                    struct IspWorkerStateResp sresp{};
                    const int stop_to_ms = resolve_worker_rpc_timeout_ms("DIJUN_CAM_WKR_STOP_TIMEOUT_MS", 1500, 50, 5000);
                    (void)WorkerRpc(DIJUN_ISP_WKR_OP_STOP_STREAM, &clr, sizeof(clr), nullptr, 0u, &sresp, sizeof(sresp), stop_to_ms);
                    worker_stream_configured_ = false;
                    worker_session_touched_ = false;
                    worker_active_hal_opmode_ = -1;
                }
            } else {
                SyncAsyncProbeCompletion();
                if (!async_probe_requested_ || hal_published_) {
                    hal_bridge_.StopStream();
                    hal_bridge_.ClearLastValidFrame();
                }
            }
            if (req.sensor_id == 1u && settings_.flash_mode != 0u) {
                ForceEmergencyFlashOff("switch_to_front_sensor");
                settings_.flash_mode = 0u;
            }
            ResetSettingsToDefaultsLocked();
        }

        if (req.route == DIJUN_CAM_ROUTE_ANCO_B) {
            uint32_t closed_fds = 0u;
            uint64_t yield_us = 0ULL;
            if (isolated_worker_mode_) {
                CloseAndReapIspWorker(true, &closed_fds, &yield_us);
                pthread_mutex_lock(&worker_reprobe_mu_);
                worker_state_ = 4; /* yielded_route_b */
                worker_init_phase_ = 0u;
                worker_ondemand_attempt_active_ = false;
                worker_last_status_.backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
                worker_last_status_.provider_loaded = 0u;
                copy_cstr(worker_last_status_.reason, sizeof(worker_last_status_.reason), "yielded_to_route_b_hald8_color");
                pthread_mutex_unlock(&worker_reprobe_mu_);
                SyncWatchdogDiagSnapshot(true, false);
            } else {
                SyncAsyncProbeCompletion();
                bool ds_running = false, ds_ok = false, ds_perm_fail = false;
                (void)ashare_direct_stop_poll_nonblock(this, &ds_running, &ds_ok, &ds_perm_fail);
                if (ds_running || ds_perm_fail) {
                    handover_guard.Release();
                    (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                    return;
                }
                /* Verify active direct HAL stream teardown BEFORE ReleaseIspForRouteB() can destroy
                 * the provider or dlclose() libraries, even when no A_SHARE lease was active (e.g.
                 * HMOS_A active preview directly preempted by ANCO_B via ResetSessionLocked(true,true)). */
                if (!async_probe_requested_ || hal_published_) {
                    if (hal_bridge_.hw_diag().stream_configured != 0u) {
                        bool td_to = false;
                        if (!ashare_stop_direct_hw_bounded(this, hal_bridge_, kAShareDirectPreemptMs, &td_to)) {
                            AShareIdleHwLease ashare_fail = ashare_lease_get(this);
                            ashare_fail.hw_active = true;
                            ashare_fail.release_failed = true;
                            ashare_lease_set(this, ashare_fail);
                            Os4HalBridge::WriteDiagLine(
                                "arbiter_route_b_prestop_failed: td_to=%u provider_preserved=1",
                                td_to ? 1u : 0u);
                            handover_guard.Release();
                            (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                            return;
                        }
                    }
                }
                const uint64_t td_before = hal_bridge_.hw_diag().hw_teardown_timeouts;
                int rrc = hal_bridge_.ReleaseIspForRouteB(40u, &closed_fds, &yield_us);
                const struct dijun_os4_hw_diag d_after = hal_bridge_.hw_diag();
                if (rrc != 0 || d_after.hw_teardown_timeouts != td_before || d_after.stream_configured != 0u) {
                    ashare_direct_stop_latch_permanent_failure(this);
                    AShareIdleHwLease ashare_fail = ashare_lease_get(this);
                    ashare_fail.hw_active = true;
                    ashare_fail.release_failed = true;
                    ashare_lease_set(this, ashare_fail);
                    Os4HalBridge::WriteDiagLine(
                        "arbiter_route_b_yield_failed: rrc=%d td_delta=%llu stream_cfg=%u",
                        rrc,
                        static_cast<unsigned long long>(d_after.hw_teardown_timeouts - td_before),
                        static_cast<unsigned>(d_after.stream_configured));
                    handover_guard.Release();
                    (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                    return;
                }
            }
            uint64_t total_us = (monotonic_ns() - t0_ns) / 1000ULL;
            if (total_us == 0ULL) total_us = 1ULL;
            last_handover_us_ = total_us;
            if (total_us > max_handover_us_) max_handover_us_ = total_us;
            closed_xrisp_fds_last_ = closed_fds;
            ++route_b_handover_count_;
            Os4HalBridge::WriteDiagLine(
                "arbiter_route_b_granted: sid=0x%llx prio=%u handover_us=%llu closed_xrisp_fds=%u count=%u",
                static_cast<unsigned long long>(next_sid_), eff_prio,
                static_cast<unsigned long long>(total_us), closed_fds, route_b_handover_count_);
        } else if (req.route == DIJUN_CAM_ROUTE_HMOS_A) {
            if (isolated_worker_mode_) {
                if (worker_state_ == 4) {
                    pthread_mutex_lock(&worker_reprobe_mu_);
                    worker_state_ = 0;
                    worker_ondemand_attempt_active_ = false;
                    pthread_mutex_unlock(&worker_reprobe_mu_);
                    (void)SpawnIspWorker("route_reclaim");
                    ++route_a_reclaim_count_;
                } else {
                    const bool was_degraded = (worker_state_ == 3);
                    if (was_degraded) {
                        (void)TryRequestOnDemandReprobe(ReprobeTrigger::kClientAcquire);
                    } else {
                        (void)EnsureIspWorkerStarted();
                    }
                    if (was_degraded && worker_state_ == 1) {
                        (void)WaitIspWorkerReadyBounded(1500u);
                    }
                }
            } else if (hal_bridge_.is_isp_yielded_to_route_b()) {
                (void)hal_bridge_.ReacquireIspAfterRouteB();
                ++route_a_reclaim_count_;
            }
        }

        pthread_mutex_lock(&worker_reprobe_mu_);
        active_sid_ = next_sid_++;
        active_route_ = req.route;
        pthread_mutex_unlock(&worker_reprobe_mu_);
        active_priority_ = eff_prio;
        base_sensor_id_ = req.sensor_id;
        active_sensor_id_ = req.sensor_id;
        logical_zoom_x100_ = 100u;
        active_zoom_x100_ = 100u;
        owner_fd_ = cfd;
        const bool was_share = RemoveShareClientLocked(cfd);
        if (!owner_state_active_) {
            if (aon_pre_ref.IsArmed()) {
                owner_state_active_ = true;
                aon_pre_ref.TransferToOwner();
            } else if (AcquireCameraActiveRef() != 0u) {
                owner_state_active_ = true;
            } else {
                handover_guard.Release();
                (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                return;
            }
        } else {
            aon_pre_ref.Release();
        }
        if (was_share) {
            (void)ReleaseCameraActiveRef();
        }
        handover_guard.Release();

        struct dijun_cam_acquire_resp resp{};
        resp.session_id = active_sid_;
        resp.granted_route = active_route_;
        resp.sensor_mask = compute_sensor_mask(sensors_);
        resp.isp_hw_version = 0x00010100u;
        resp.reserved = (isolated_worker_mode_ && req.route == DIJUN_CAM_ROUTE_HMOS_A && worker_preflight_passed_once_)
                            ? static_cast<uint32_t>(DIJUN_CAM_BACKEND_OS4_HW)
                            : hal_status().backend;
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
    uint32_t prev_route = active_route_;
    bool released_active = false;

    CamActiveHandoverGuard delayed_handover;
    if (cfd != owner_fd_ && HasShareClientLocked(cfd)) {
        /* A_SHARE client releasing MUST only drop its own share reference and never tear down
         * the active primary owner session! If this was the last A_SHARE client holding an
         * idle PRIO=10 hardware lease, release the ISP stream immediately (<50ms). */
        if (RemoveShareClientLocked(cfd)) {
            (void)ReleaseCameraActiveRef();
        }
        bool any_share_left = false;
        for (size_t i = 0; i < kMaxClients; ++i) {
            if (share_client_fds_[i] >= 0) {
                any_share_left = true;
                break;
            }
        }
        if (!any_share_left && active_route_ == DIJUN_CAM_ROUTE_NONE) {
            AShareIdleHwLease ashare = ashare_lease_get(this);
            if (ashare.hw_active || ashare.release_failed) {
                bool hw_stopped = false;
                bool force_reaped = false;
                if (isolated_worker_mode_) {
                    PumpIspWorkerEvents(0);
                    if (worker_state_ == 2 && worker_sock_fd_ >= 0) {
                        uint8_t clr = 1u;
                        struct IspWorkerStateResp sresp{};
                        int src = ashare_worker_rpc_preemptible(
                            worker_sock_fd_, worker_seq_gen_,
                            DIJUN_ISP_WKR_OP_STOP_STREAM, &clr, sizeof(clr),
                            nullptr, 0u, &sresp, sizeof(sresp),
                            25, false, -1, nullptr, nullptr, 0u);
                        if (src == 0 && sresp.rc == 0 && sresp.hw_diag.stream_configured == 0u) {
                            hw_stopped = true;
                            worker_last_hw_diag_ = sresp.hw_diag;
                        } else {
                            (void)ashare_force_sigkill_and_reap_now(
                                worker_sock_fd_, worker_pid_, worker_reap_pending_pid_,
                                worker_reap_pending_since_ms_, worker_reap_timeouts_,
                                worker_reprobe_mu_, worker_state_, worker_ondemand_attempt_active_);
                            CloseAndReapIspWorker(true, nullptr, nullptr);
                            hw_stopped = (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1 && worker_sock_fd_ < 0);
                            force_reaped = hw_stopped;
                        }
                    } else if (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1) {
                        hw_stopped = true;
                    } else {
                        (void)ashare_force_sigkill_and_reap_now(
                            worker_sock_fd_, worker_pid_, worker_reap_pending_pid_,
                            worker_reap_pending_since_ms_, worker_reap_timeouts_,
                            worker_reprobe_mu_, worker_state_, worker_ondemand_attempt_active_);
                        CloseAndReapIspWorker(true, nullptr, nullptr);
                        hw_stopped = (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1 && worker_sock_fd_ < 0);
                        force_reaped = hw_stopped;
                    }
                    worker_stream_configured_ = false;
                    worker_session_touched_ = false;
                    worker_active_hal_opmode_ = -1;
                } else {
                    SyncAsyncProbeCompletion();
                    if (!async_probe_requested_ || hal_published_) {
                        bool td_to = false;
                        hw_stopped = ashare_stop_direct_hw_bounded(
                            this, hal_bridge_, kAShareDirectReleaseMs, &td_to);
                    } else {
                        hw_stopped = true;
                    }
                }
                if (hw_stopped) {
                    ashare.hw_active = false;
                    ashare.release_failed = false;
                    ashare.last_frame_ms = 0ULL;
                    ashare_lease_set(this, ashare);
                    Os4HalBridge::WriteDiagLine(
                        "%s: reason=client_release",
                        force_reaped ? "ashare_idle_hw_force_reaped" : "ashare_idle_hw_released");
                } else {
                    ashare.hw_active = true;
                    ashare.release_failed = true;
                    ashare_lease_set(this, ashare);
                    Os4HalBridge::WriteDiagLine("ashare_idle_hw_release_failed: reason=client_release");
                    (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                    return;
                }
            }
        }
    } else {
        bool allow_cross_fd_owner_release = false;
        if (cfd != owner_fd_ && req.session_id != 0ULL && req.session_id == active_sid_) {
            /* Permit cross-fd session_id release (DijunCamClientSession hard-abort reconnect)
             * ONLY when the previous owner fd is already disconnected (POLLHUP/POLLERR/POLLNVAL).
             * Rejects idempotent A_SHARE retries and third-party/borrow_sock kills on live owners. */
            if (owner_fd_ < 0) {
                allow_cross_fd_owner_release = true;
            } else {
                struct pollfd opfd{};
                opfd.fd = owner_fd_;
                opfd.events = 0;
                opfd.revents = 0;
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

    if (preempt_pending_ && pending_cfd_ >= 0 && active_sid_ == 0) {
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

    if (released_active && prev_route == DIJUN_CAM_ROUTE_ANCO_B && active_sid_ == 0) {
        if (isolated_worker_mode_) {
            pthread_mutex_lock(&worker_reprobe_mu_);
            worker_state_ = 0;
            worker_ondemand_attempt_active_ = false;
            pthread_mutex_unlock(&worker_reprobe_mu_);
            (void)SpawnIspWorker("route_reclaim");
        } else {
            (void)hal_bridge_.ReacquireIspAfterRouteB();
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
    InvalidateRelayFrameLocked();

    if (isolated_worker_mode_) {
        DrainAsyncWorkerConfigureLocked(true);
        (void)RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
        int crc = WorkerConfigureCurrentLocked();
        if (is_worker_rpc_fatal_transport_err(crc)) {
            (void)send_status_reply(cfd, hdr, crc, nullptr, 0);
            return;
        }
        if ((crc != 0 || IsEffectiveSensorFailed(active_sensor_id_)) && active_sensor_id_ != base_sensor_id_) {
            active_sensor_id_ = base_sensor_id_;
            (void)RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
            if (crc != 0 || base_sensor_id_ != 0u) {
                int fb_rc = WorkerConfigureCurrentLocked();
                if (is_worker_rpc_fatal_transport_err(fb_rc)) {
                    (void)send_status_reply(cfd, hdr, fb_rc, nullptr, 0);
                    return;
                }
            } else {
                struct IspWorkerSettingsReq sreq{};
                sreq.settings = settings_;
                sreq.rel_zoom_x100 = active_zoom_x100_;
                const bool ois_cap = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
                sreq.ois_on = (ois_cap && settings_.ois_mode != 2u) ? 1u : 0u;
                struct IspWorkerStateResp sresp{};
                const int upd_to_ms = resolve_worker_rpc_timeout_ms("DIJUN_CAM_WKR_UPDATE_TIMEOUT_MS", 1500, 50, 5000);
                const int urc = WorkerRpc(
                    DIJUN_ISP_WKR_OP_UPDATE_SET, &sreq, sizeof(sreq), nullptr, 0u, &sresp, sizeof(sresp), upd_to_ms);
                if (is_worker_rpc_fatal_transport_err(urc)) {
                    (void)send_status_reply(cfd, hdr, urc, nullptr, 0);
                    return;
                }
                if (urc == 0) {
                    worker_failed_sensor_mask_ = sresp.failed_sensor_mask;
                    pthread_mutex_lock(&worker_reprobe_mu_);
                    worker_last_status_ = sresp.status;
                    pthread_mutex_unlock(&worker_reprobe_mu_);
                    worker_last_hw_diag_ = sresp.hw_diag;
                }
            }
        }
        (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
        return;
    }

    SyncAsyncProbeCompletion();
    RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
    if (!async_probe_requested_ || hal_published_) {
        hal_bridge_.Update3ASettings(settings_);
        (void)hal_bridge_.UpdateFpsRange(settings_.fps_min, settings_.fps_max);
        int crc = hal_bridge_.ConfigureStream(active_sensor_id_, preview_w_, preview_h_, capture_w_, capture_h_);
        if ((crc != 0 || hal_bridge_.IsSensorFailed(active_sensor_id_)) && active_sensor_id_ != base_sensor_id_) {
            active_sensor_id_ = base_sensor_id_;
            RouteZoomAndConfigureLocked(logical_zoom_x100_, false);
            if (crc != 0 || base_sensor_id_ != 0u) {
                (void)hal_bridge_.ConfigureStream(active_sensor_id_, preview_w_, preview_h_, capture_w_, capture_h_);
            }
        }
        (void)hal_bridge_.UpdateFpsRange(settings_.fps_min, settings_.fps_max);
        hal_bridge_.Update3ASettings(settings_);
    }
    (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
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
    worker_zoom_ois_dirty_ = false;
    (void)__atomic_add_fetch(&lens_generation_, 1u, __ATOMIC_ACQ_REL);
    CancelDeferredLensSwitchLocked();
    InvalidateRelayFrameLocked(true);
    if (isolated_worker_mode_) {
        DrainAsyncWorkerConfigureLocked(true);
        PumpIspWorkerEvents(0);
        if (!keep_warm_hw && worker_state_ == 2) {
            uint8_t clr = 0u;
            struct IspWorkerStateResp sresp{};
            const int stop_to_ms = resolve_worker_rpc_timeout_ms("DIJUN_CAM_WKR_STOP_TIMEOUT_MS", 1500, 50, 5000);
            (void)WorkerRpc(DIJUN_ISP_WKR_OP_STOP_STREAM, &clr, sizeof(clr), nullptr, 0u, &sresp, sizeof(sresp), stop_to_ms);
            worker_stream_configured_ = false;
            worker_session_touched_ = false;
            worker_active_hal_opmode_ = -1;
        }
    } else if (!keep_warm_hw) {
        SyncAsyncProbeCompletion();
        if (!async_probe_requested_ || hal_published_) {
            hal_bridge_.StopStream();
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
    if (isolated_worker_mode_ && worker_state_ == 3 && active_route_ != DIJUN_CAM_ROUTE_ANCO_B) {
        (void)TryRequestOnDemandReprobe(ReprobeTrigger::kClientEnum);
    }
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
    if (cfd != owner_fd_ || (req.session_id != 0 && req.session_id != active_sid_)) {
        (void)send_status_reply(cfd, hdr, -EACCES, nullptr, 0);
        return;
    }
    const int32_t prev_fmin = settings_.fps_min;
    const int32_t prev_fmax = settings_.fps_max;
    const uint32_t prev_op_mode = settings_.operation_mode;
    const uint8_t prev_capture_intent = settings_.capture_intent;
    const uint32_t prev_active_zoom = active_zoom_x100_;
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
    /* Preserve requested 120fps in front SLOW-MO (op=6) across UpdateSettings -> ConfigureStreams
     * sequencing (e.g. switching from 4K60 VIDEO to 1080p120 SLOW-MO); HandleConfigure and
     * Os4HalBridge enforce the active <=1080p resolution ceiling so 4K never exceeds 60fps. */
    const bool is_front_base = (base_sensor_id_ == 1u || base_sensor_id_ == 5u);
    const bool allow_front_slowmo_120 =
        is_front_base && is_slowmo_or_hfr_mode(settings_.operation_mode);
    const int32_t front_fps_cap = allow_front_slowmo_120 ? 120 : 60;
    if (is_front_base && settings_.fps_max > front_fps_cap) {
        settings_.fps_max = front_fps_cap;
        if (settings_.fps_min > front_fps_cap) {
            settings_.fps_min = allow_front_slowmo_120 ? 120 : 30;
        }
    }
    if (settings_.capture_intent == 3u) {
        if (settings_.fps_max >= 24 && settings_.fps_min < settings_.fps_max) {
            settings_.fps_min = settings_.fps_max;
        }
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
        ((settings_.operation_mode != prev_op_mode) ||
         (settings_.capture_intent != prev_capture_intent));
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
            if (rapid_zoom_streak_ < 1000u) {
                ++rapid_zoom_streak_;
            }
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
        if (preview_w_ == 0u || preview_h_ == 0u) {
            InvalidateRelayFrameLocked(false);
        }
        if (isolated_worker_mode_ && async_cfg_inflight_) {
            DrainAsyncWorkerConfigureLocked(true);
        }
    } else if (isolated_worker_mode_ && async_cfg_inflight_) {
        /* Poll once non-blockingly so a just-completed async lens switch commits immediately */
        PumpIspWorkerEvents(0);
    }

    const bool active_drag_relay =
        preview_w_ > 0u && preview_h_ > 0u &&
        !non_zoom_full_update && !mode_or_intent_changed && !fps_changed && !is_prepare_released &&
        (is_prepare_active || rapid_zoom_streak_ >= 2u);
    const bool allow_async_switch =
        isolated_worker_mode_ && !non_zoom_full_update && !mode_or_intent_changed && !fps_changed &&
        preview_w_ > 0u && preview_h_ > 0u &&
        !is_slowmo_or_hfr_mode(settings_.operation_mode) &&
        worker_state_ == 2 && worker_stream_configured_;

    const uint32_t prev_sid_before_route = active_sensor_id_;
    const bool was_async_inflight = async_cfg_inflight_;
    const int route_rc = RouteZoomAndConfigureLocked(
        req_z100, true, 900u, active_drag_relay, allow_async_switch);
    if (is_worker_rpc_fatal_transport_err(route_rc)) {
        /* R3.1-F1 (#10-A): Short-circuit immediately on CONFIGURE -ETIMEDOUT/-ECONNRESET/-EPIPE!
         * NEVER stack another 1500ms UPDATE_SET on top of 2800ms CONFIGURE (which exceeds
         * cam_client_session 3000ms deadline and produces 4300ms sticky blackscreen). */
        (void)send_status_reply(cfd, hdr, route_rc, nullptr, 0);
        return;
    }

    if (isolated_worker_mode_ && async_cfg_inflight_) {
        /* Async physical lens configure is in flight: NEVER block UpdateSettings on synchronous
         * UPDATE_SET (which would drain the configure). If this tick updated zoom/settings while
         * an earlier async configure was already in flight, mark dirty so completion syncs it. */
        if (was_async_inflight) {
            async_cfg_settings_dirty_ = true;
        }
        PublishZoomRoutingDiagLocked();
        (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
        return;
    }

    int32_t active_fmin = settings_.fps_min;
    int32_t active_fmax = settings_.fps_max;
    if (is_front_base) {
        if (!(is_slowmo_or_hfr_mode(settings_.operation_mode) && preview_w_ <= 1920u && preview_h_ <= 1080u) &&
            active_fmax > 60) {
            active_fmax = 60;
            if (active_fmin > 60) {
                active_fmin = (settings_.capture_intent == 3u) ? 60 : 30;
            }
        }
    } else {
        int32_t rear_active_cap = 60;
        const bool rear_slowmo_hfr =
            is_slowmo_or_hfr_mode(settings_.operation_mode) && preview_w_ <= 1920u && preview_h_ <= 1080u;
        if (preview_w_ >= 7680u || preview_h_ >= 4320u) {
            rear_active_cap = 30;
        } else if (rear_slowmo_hfr) {
            /* R3.2-D: Keep 120/240fps HFR cap during BOTH SLOW-MO preview (intent=1) and record (intent=3)! */
            rear_active_cap = 240;
        } else if (settings_.capture_intent != 3u) {
            if (settings_.operation_mode == 4u || settings_.operation_mode == 17u ||
                settings_.operation_mode == 16u || active_fmax > 60) {
                rear_active_cap = 30;
            }
        }
        if (active_fmax > rear_active_cap) {
            active_fmax = rear_active_cap;
            if (active_fmin > rear_active_cap) {
                active_fmin = (settings_.capture_intent == 3u || rear_slowmo_hfr)
                                  ? rear_active_cap
                                  : ((rear_active_cap >= 15) ? 15 : rear_active_cap);
            }
        }
    }

    if (isolated_worker_mode_) {
        if (req.zoom_only_fastpath != 0u && worker_session_touched_ &&
            active_sensor_id_ == prev_sid_before_route) {
            /* Never block single-threaded RunLoop with synchronous pipe UPDATE_SET on zoom-only ticks:
             * piggyback updated zoom/OIS on the next RENDER_FRAME or still convergence if changed. */
            if (active_zoom_x100_ != prev_active_zoom) {
                worker_zoom_ois_dirty_ = true;
            }
            (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
            return;
        }
        if (WaitIspWorkerReadyBounded(1200u)) {
            struct IspWorkerSettingsReq sreq{};
            sreq.settings = settings_;
            sreq.settings.fps_min = active_fmin;
            sreq.settings.fps_max = active_fmax;
            sreq.rel_zoom_x100 = active_zoom_x100_;
            sreq.sat_smooth_frames = (active_sensor_id_ != prev_sid_before_route) ? 8u : 0u;
            sreq.sat_from_sid = static_cast<uint8_t>(prev_sid_before_route);
            sreq.sat_to_sid = static_cast<uint8_t>(active_sensor_id_);
            const bool ois_cap = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
            sreq.ois_on = (ois_cap && settings_.ois_mode != 2u) ? 1u : 0u;
            sreq.update_fps =
                (req.zoom_only_fastpath == 0u &&
                 (settings_.fps_min != prev_fmin || settings_.fps_max != prev_fmax ||
                  settings_.capture_intent == 3u ||
                  is_slowmo_or_hfr_mode(settings_.operation_mode) ||
                  active_fmin != settings_.fps_min ||
                  active_fmax != settings_.fps_max))
                    ? 1u
                    : 0u;
            struct IspWorkerStateResp sresp{};
            const int upd_to_ms = resolve_worker_rpc_timeout_ms("DIJUN_CAM_WKR_UPDATE_TIMEOUT_MS", 1500, 50, 5000);
            worker_session_touched_ = true;
            const int urc = WorkerRpc(
                DIJUN_ISP_WKR_OP_UPDATE_SET, &sreq, sizeof(sreq), nullptr, 0u, &sresp, sizeof(sresp), upd_to_ms);
            if (is_worker_rpc_fatal_transport_err(urc)) {
                (void)send_status_reply(cfd, hdr, urc, nullptr, 0);
                return;
            }
            if (urc == 0) {
                worker_failed_sensor_mask_ = sresp.failed_sensor_mask;
                pthread_mutex_lock(&worker_reprobe_mu_);
                worker_last_status_ = sresp.status;
                pthread_mutex_unlock(&worker_reprobe_mu_);
                const uint16_t prev_tof_mm = worker_last_hw_diag_.tof_distance_mm;
                worker_last_hw_diag_ = sresp.hw_diag;
                const bool tof_crossed =
                    (sresp.hw_diag.tof_distance_mm != prev_tof_mm) &&
                    ((sresp.hw_diag.tof_distance_mm >= 20u && sresp.hw_diag.tof_distance_mm < 300u && tof_t2w_fallback_active_ == 0u) ||
                     ((sresp.hw_diag.tof_distance_mm == 0u || sresp.hw_diag.tof_distance_mm >= 400u) && tof_t2w_fallback_active_ != 0u));
                /* Only run secondary T2W re-route when fresh ToF distance actually crossed 300/400mm */
                if (req.zoom_only_fastpath == 0u && tof_crossed &&
                    base_sensor_id_ == 0u && (req_z100 >= 460u || tof_t2w_fallback_active_ != 0u)) {
                    const uint8_t prev_t2w = tof_t2w_fallback_active_;
                    const uint32_t sid_before_t2w = active_sensor_id_;
                    const int t2w_rc = RouteZoomAndConfigureLocked(req_z100, true, 900u);
                    if (is_worker_rpc_fatal_transport_err(t2w_rc)) {
                        (void)send_status_reply(cfd, hdr, t2w_rc, nullptr, 0);
                        return;
                    }
                    if (tof_t2w_fallback_active_ != prev_t2w || active_sensor_id_ != sid_before_t2w) {
                        sreq.rel_zoom_x100 = active_zoom_x100_;
                        sreq.sat_smooth_frames = (active_sensor_id_ != sid_before_t2w) ? 8u : 0u;
                        sreq.sat_from_sid = static_cast<uint8_t>(sid_before_t2w);
                        sreq.sat_to_sid = static_cast<uint8_t>(active_sensor_id_);
                        const bool ois_cap2 = (active_sensor_id_ == 0u || active_sensor_id_ == 3u || active_sensor_id_ == 4u);
                        sreq.ois_on = (ois_cap2 && settings_.ois_mode != 2u) ? 1u : 0u;
                        sreq.update_fps = 0u;
                        const int urc2 = WorkerRpc(
                            DIJUN_ISP_WKR_OP_UPDATE_SET, &sreq, sizeof(sreq), nullptr, 0u, &sresp, sizeof(sresp), upd_to_ms);
                        if (is_worker_rpc_fatal_transport_err(urc2)) {
                            (void)send_status_reply(cfd, hdr, urc2, nullptr, 0);
                            return;
                        }
                        if (urc2 == 0) {
                            worker_failed_sensor_mask_ = sresp.failed_sensor_mask;
                            pthread_mutex_lock(&worker_reprobe_mu_);
                            worker_last_status_ = sresp.status;
                            pthread_mutex_unlock(&worker_reprobe_mu_);
                            worker_last_hw_diag_ = sresp.hw_diag;
                        }
                    }
                }
            }
        }
        (void)send_status_reply(cfd, hdr, 0, nullptr, 0);
        return;
    }

    SyncAsyncProbeCompletion();
    if (!async_probe_requested_ || hal_published_) {
        struct dijun_cam_settings active_st = settings_;
        active_st.fps_min = active_fmin;
        active_st.fps_max = active_fmax;
        hal_bridge_.Update3ASettings(active_st);
        if (settings_.fps_min != prev_fmin || settings_.fps_max != prev_fmax ||
            settings_.capture_intent == 3u || active_fmin != settings_.fps_min ||
            active_fmax != settings_.fps_max) {
            (void)hal_bridge_.UpdateFpsRange(active_fmin, active_fmax);
        }
    }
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
        InvalidateRelayFrameLocked(false);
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
    if (eff_stride < min_row_bytes) {
        eff_stride = min_row_bytes;
    }
    const size_t min_frame_bytes =
        (static_cast<size_t>(eff_stride) * static_cast<size_t>(req.height) * 3u) / 2u;
    if (req.byte_size < min_frame_bytes || req.byte_size > (96u * 1024u * 1024u)) {
        InvalidateRelayFrameLocked(false);
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }

    uint64_t val = 0;
    (void)read(acq_guard.Get(), &val, sizeof(val));
    acq_guard.Reset();

    MmapGuard map;
    uint8_t *pixels = map.MapFd(dmabuf_guard.Get(), req.byte_size);
    if (!pixels) {
        InvalidateRelayFrameLocked(false);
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

    hal_bridge_.SetActiveClientFd(cfd);
    bool served_from_relay = false;
    int rrc = 0;
    if (isolated_worker_mode_ && async_cfg_inflight_) {
        PumpIspWorkerEvents(0);
    }
    if (isolated_worker_mode_ && async_cfg_inflight_) {
        if (RenderRelayZoomFrameLocked(pixels, req.width, req.height, eff_stride, req.byte_size, is_p010_req) == 0) {
            served_from_relay = true;
            rrc = relay_frame_was_hw_ ? 0 : 1;
            ++relay_frames_served_;
            PublishZoomRoutingDiagLocked();
        } else {
            served_from_relay = true;
            rrc = fallback_bridge_.RenderOrCaptureFrame(&rparams, pixels, req.byte_size, dmabuf_guard.Get());
        }
    } else {
        rrc = RenderFrameSafe(&rparams, pixels, req.byte_size, dmabuf_guard.Get());
    }
    hal_bridge_.SetActiveClientFd(-1);
    if (handoff_smooth_frames_ > 0u) {
        --handoff_smooth_frames_;
    }
    if (rrc < 0) {
        InvalidateRelayFrameLocked(false);
        map.Reset();
        (void)send_status_reply(cfd, hdr, rrc, nullptr, 0);
        return;
    }
    if (__atomic_load_n(&lens_generation_, __ATOMIC_ACQUIRE) != frame_gen) {
        InvalidateRelayFrameLocked(false);
        (void)__atomic_add_fetch(&stale_frame_drops_, 1u, __ATOMIC_ACQ_REL);
        map.Reset();
        (void)send_status_reply(cfd, hdr, -ECANCELED, nullptr, 0);
        return;
    }
    if (!served_from_relay) {
        CacheRelayFrameLocked(pixels, req.width, req.height, eff_stride, req.byte_size, is_p010_req, rrc == 0);
    }

    /* R4-A4 Repair 1 & 2 (#554 [M3]):
     * In HFR / Slow-Motion modes, bypass heavy 3D LUT ONLY when the active color pipeline is
     * strictly default Style 0 (no non-zero XMAGE, Filter, ColorStyle, or custom ColorCube).
     * Non-zero styles/filters are ALWAYS honored in both preview and slow-mo! */
    const bool is_hfr_slowmo =
        is_slowmo_or_hfr_mode(settings_.operation_mode) ||
        (settings_.fps_max >= 100 && settings_.capture_intent == 3u);
    bool has_custom_color_sliders = false;
    if (settings_.color_style_active != 0u && settings_.color_style_type != 0u) {
        const float *p = settings_.color_style_params;
        auto is_fin_f32 = [](float v) -> bool {
            uint32_t b = 0u;
            memcpy(&b, &v, 4u);
            return (b & 0x7F800000u) != 0x7F800000u;
        };
        /* HarmonyOS .130 uses -1.0f as UNSET sentinel for vignette/noise/lambency (p[4..6]),
         * so only values > 0.01f indicate an active custom slider (never break Style 0 HFR bypass). */
        if ((is_fin_f32(p[1]) && (p[1] < 0.49f || p[1] > 0.51f)) ||
            (is_fin_f32(p[2]) && (p[2] < 0.49f || p[2] > 0.51f)) ||
            (is_fin_f32(p[3]) && (p[3] < 0.49f || p[3] > 0.51f)) ||
            (is_fin_f32(p[4]) && p[4] > 0.01f) ||
            (is_fin_f32(p[5]) && p[5] > 0.01f) ||
            (is_fin_f32(p[6]) && p[6] > 0.01f)) {
            has_custom_color_sliders = true;
        }
    }
    const bool has_non_default_color =
        (settings_.filter_type != 0u) ||
        (settings_.xmage_color_effect != 0u) ||
        (settings_.color_style_active != 0u && settings_.color_style_type != 0u) ||
        has_custom_color_sliders ||
        (settings_.hald8_color_style_set != 0u && settings_.hald8_color_color_style != 0u &&
         settings_.hald8_color_color_style != DIJUN_HALD8_COLOR_STYLE_BYPASS) ||
        hald8_color_lut_.has_custom_cube();
    const bool slowmo_style0_bypass = (is_hfr_slowmo && !has_non_default_color);

    uint8_t applied_style = DIJUN_HALD8_COLOR_STYLE_BYPASS;
    if (!is_p010_req) {
        /* MOD05 Bug-LUT-2 fix: Preview shares unified ResolveEffectiveStyle() with still capture
         * (including default Style 0 = 130_Hald8ColorNatural.png) for WYSIWYG viewfinder/photo parity.
         * Never applied to 10-bit P010 buffers or PRO-RAW DNG viewfinder unless explicitly enabled. */
        const char *live_lut_env = getenv("DIJUN_HALD8_COLOR_LIVE_PREVIEW");
        const bool live_lut_forced_off = (live_lut_env && live_lut_env[0] == '0');
        const bool is_pro_raw_bypass =
            (settings_.raw_dng_requested != 0u && settings_.hald8_color_style_set == 0u && !hald8_color_lut_.has_custom_cube());
        if (!live_lut_forced_off && !is_pro_raw_bypass && !slowmo_style0_bypass) {
            (void)hald8_color_lut_.ApplyToNv12(
                pixels,
                req.width,
                req.height,
                eff_stride,
                settings_.hald8_color_color_style,
                settings_.hald8_color_style_set != 0u,
                &applied_style);
        }
        if (settings_.filter_type != 0u || settings_.color_style_active != 0u) {
            (void)dijun_nv12_apply_filter_and_color_style(
                pixels,
                req.width,
                req.height,
                eff_stride,
                settings_.filter_type,
                settings_.color_style_active,
                settings_.color_style_params);
        }
    }

    uint32_t csum = 0u;
    const uint32_t active_row_b = is_p010_req ? (req.width * 2u) : req.width;
    const size_t active_y_pixels = static_cast<size_t>(req.width) * static_cast<size_t>(req.height);
    if (is_hfr_slowmo) {
        /* R4-A4 Repair 1: 1/16 sparse stride-safe hash on HFR/Slow-Mo hot path (cuts 1080p240 CPU
         * checksum load by ~94% without ever touching right-hand DMA padding [active_row_b..eff_stride)). */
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
        if (csum_len > req.byte_size) {
            csum_len = req.byte_size;
        }
        if (active_y_pixels <= (1920u * 1080u)) {
            csum = dijun_fnv1a32(pixels, csum_len);
        } else {
            /* W38-R4 4K60 optimization: stride-sample 64B blocks every 1024B to save ~700 MB/s CPU hash overhead */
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
        /* Post-W48 256B row-stride aware hash: sample ONLY [0..active_row_b) active bytes per row,
         * never reading right-hand DMA padding [active_row_b..eff_stride). Use 4x4 stride sampling
         * under normal preview so TSan/CPU hot path stays sub-millisecond while still detecting LUT/filter diffs. */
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
        Os4HalBridge::MeasureP010LumaStats(
            pixels, req.width, req.height, eff_stride,
            &sampled_mean_y, nullptr);
    } else {
        Os4HalBridge::MeasureNv12LumaStats(
            pixels, req.width, req.height, eff_stride,
            &sampled_mean_y, nullptr);
    }
    Os4HalBridge::dijun_hw_result_meta hwm{};
    if (rrc == 0) {
        if (isolated_worker_mode_) {
            hwm = worker_last_hw_meta_;
        } else {
            hal_bridge_.GetLatestHwMeta(&hwm);
        }
        /* Passive HMOS_A live-frame tap for registered Route A-Share clients:
         * Copies ONLY when an A_SHARE client is connected and HMOS_A is running standard NV12 on
         * sensor 0/1, so A_SHARE borrow never touches/reconfigures HMOS_A hardware streams. */
        if (!is_p010_req && preview_fmt_ == DIJUN_CAM_WIRE_FMT_NV12 && !is_hfr_slowmo) {
            bool any_share = false;
            for (size_t si = 0; si < kMaxClients; ++si) {
                if (share_client_fds_[si] >= 0) {
                    any_share = true;
                    break;
                }
            }
            if (any_share) {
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
        (!served_from_relay && rrc == 0 && hwm.sensor_timestamp_ns > 0ULL) ? hwm.sensor_timestamp_ns : 0ULL,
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
        struct dijun_os4_hw_diag hwd = isolated_worker_mode_ ? worker_last_hw_diag_ : hal_bridge_.hw_diag();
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
    if (hdr.fd_count > 2) {
        dijun_close_fds(&rx_fds[2], hdr.fd_count - 2);
    }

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
    FillRenderParamsLocked(
        req.capture_seq,
        req.qv_width,
        req.qv_height,
        qv_stride,
        8000u,
        100u,
        &rparams);
    (void)RenderFrameSafe(&rparams, px, req.qv_byte_size, qv_fd);
    (void)hald8_color_lut_.ApplyToNv12(
        px,
        req.qv_width,
        req.qv_height,
        qv_stride,
        settings_.hald8_color_color_style,
        settings_.hald8_color_style_set != 0u,
        nullptr);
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
    if (slot_idx >= kMaxDpsJobs) {
        slot_idx = job_seq % kMaxDpsJobs;
    }
    dps_jobs_[slot_idx].active = true;
    dps_jobs_[slot_idx].owner_fd = cfd;
    dps_jobs_[slot_idx].session_id = active_sid_;
    dps_jobs_[slot_idx].sensor_id = active_sensor_id_;
    dps_jobs_[slot_idx].full_w = req.full_width ? req.full_width : capture_w_;
    dps_jobs_[slot_idx].full_h = req.full_height ? req.full_height : capture_h_;
    dps_jobs_[slot_idx].zoom_x100 = logical_zoom_x100_;
    dps_jobs_[slot_idx].isz_mode = isolated_worker_mode_
                                       ? worker_last_hw_diag_.isz_active_mode
                                       : hal_bridge_.hw_diag().isz_active_mode;
    dps_jobs_[slot_idx].hald8_color_style = settings_.hald8_color_color_style;
    dps_jobs_[slot_idx].hald8_color_style_set = settings_.hald8_color_style_set;
    dps_jobs_[slot_idx].mivi_mode = settings_.dps_mivi_mode;
    dps_jobs_[slot_idx].jpeg_orient = settings_.jpeg_orientation;
    dps_jobs_[slot_idx].jpeg_qual = settings_.jpeg_quality ? settings_.jpeg_quality : 92u;
    copy_cstr(dps_jobs_[slot_idx].image_id, sizeof(dps_jobs_[slot_idx].image_id), image_id);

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

    DpsJob *found = nullptr;
    for (size_t i = 0; i < kMaxDpsJobs; ++i) {
        if (dps_jobs_[i].active && strcmp(dps_jobs_[i].image_id, req.image_id) == 0) {
            found = &dps_jobs_[i];
            break;
        }
    }
    if (!found) {
        (void)send_status_reply(cfd, hdr, -ENOENT, nullptr, 0);
        return;
    }

    uint32_t w = found->full_w ? found->full_w : 1280u;
    uint32_t h = found->full_h ? found->full_h : 960u;
    w &= ~1u;
    h &= ~1u;
    if (w < 16u || h < 16u || w > 8192u || h > 6144u) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    const uint32_t hq_stride = dijun_cam_align256(w);
    const uint64_t raw_byte_size =
        (static_cast<uint64_t>(hq_stride) * static_cast<uint64_t>(h) * 3ULL) / 2ULL;
    if (raw_byte_size == 0ULL || raw_byte_size > (64ULL * 1024ULL * 1024ULL)) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    const uint32_t byte_size = static_cast<uint32_t>(raw_byte_size);

    ScopedFd hq_fd_guard(create_memfd_sized("dijun_dps_hq", byte_size));
    if (!hq_fd_guard.Valid()) {
        (void)send_status_reply(cfd, hdr, hq_fd_guard.Get(), nullptr, 0);
        return;
    }

    MmapGuard map;
    uint8_t *hq = map.MapFd(hq_fd_guard.Get(), byte_size);
    if (!hq) {
        (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
        return;
    }

    /* Stage-2 MIVI 4-Frame Multi-Frame Temporal/HDR Refinement:
     *   Frame 0 (EV0 base) + Frame 1 (EV0 temporal denoise) +
     *   Frame 2 (EV-1 highlight recovery) + Frame 3 (EV+1 shadow lift),
     *   streaming-accumulated into `hq` with bounded scratch memory. */
    MmapGuard aux_map;
    uint8_t *aux = aux_map.AllocAnon(byte_size);
    const uint32_t mivi_exps[4] = {12000u, 12000u, 6000u, 22000u};
    const uint32_t mivi_isos[4] = {64u, 64u, 50u, 125u};

    struct dijun_isp_render_params rparams{};
    rparams.sensor_id = found->sensor_id;
    rparams.frame_number = 900u;
    rparams.width = w;
    rparams.height = h;
    rparams.stride = hq_stride;
    rparams.exposure_us = mivi_exps[0];
    rparams.iso_gain = mivi_isos[0];
    rparams.zoom_ratio_x100 = found->zoom_x100 ? found->zoom_x100 : 100u;
    (void)RenderFrameSafe(&rparams, hq, byte_size, hq_fd_guard.Get());

    uint8_t merged_frames = 1u;
    if (aux != nullptr) {
        const size_t uv_off = static_cast<size_t>(hq_stride) * static_cast<size_t>(h);
        const uint32_t uv_h = h >> 1;
        for (uint32_t fi = 1u; fi < 4u; ++fi) {
            rparams.frame_number = 900u + fi;
            rparams.exposure_us = mivi_exps[fi];
            rparams.iso_gain = mivi_isos[fi];
            if (RenderFrameSafe(&rparams, aux, byte_size, -1) < 0) {
                break;
            }
            for (uint32_t y = 0u; y < h; ++y) {
                uint8_t *dy = hq + static_cast<size_t>(y) * hq_stride;
                const uint8_t *sy = aux + static_cast<size_t>(y) * hq_stride;
                if (fi == 1u) {
                    /* Temporal denoise pass (50/50 EV0 blend) */
                    for (uint32_t x = 0u; x < w; ++x) {
                        dy[x] = static_cast<uint8_t>((static_cast<uint32_t>(dy[x]) + sy[x] + 1u) >> 1);
                    }
                } else if (fi == 2u) {
                    /* EV-1 highlight recovery on clipped/near-clipped regions (Y > 216) */
                    for (uint32_t x = 0u; x < w; ++x) {
                        const uint32_t base_v = dy[x];
                        if (base_v > 216u) {
                            dy[x] = static_cast<uint8_t>((base_v * 2u + static_cast<uint32_t>(sy[x]) * 2u + 2u) >> 2);
                        } else {
                            dy[x] = static_cast<uint8_t>((base_v * 3u + static_cast<uint32_t>(sy[x]) + 2u) >> 2);
                        }
                    }
                } else {
                    /* EV+1 shadow lift on deep shadows (Y < 52) + local detail micro-contrast */
                    for (uint32_t x = 0u; x < w; ++x) {
                        const uint32_t base_v = dy[x];
                        uint32_t fused = (base_v < 52u)
                                             ? ((base_v * 2u + static_cast<uint32_t>(sy[x]) * 2u + 2u) >> 2)
                                             : ((base_v * 5u + static_cast<uint32_t>(sy[x]) + 3u) / 6u);
                        if (x > 0u && x + 1u < w) {
                            int32_t lap = static_cast<int32_t>(fused) * 2 -
                                          static_cast<int32_t>(dy[x - 1u]) -
                                          static_cast<int32_t>(dy[x + 1u]);
                            int32_t sharp = static_cast<int32_t>(fused) + (lap >> 3);
                            if (sharp < 0) sharp = 0;
                            if (sharp > 255) sharp = 255;
                            fused = static_cast<uint32_t>(sharp);
                        }
                        dy[x] = static_cast<uint8_t>(fused);
                    }
                }
            }
            for (uint32_t y = 0u; y < uv_h; ++y) {
                uint8_t *duv = hq + uv_off + static_cast<size_t>(y) * hq_stride;
                const uint8_t *suv = aux + uv_off + static_cast<size_t>(y) * hq_stride;
                for (uint32_t x = 0u; x < w; ++x) {
                    duv[x] = static_cast<uint8_t>((static_cast<uint32_t>(duv[x]) * 3u + suv[x] + 2u) >> 2);
                }
            }
            ++merged_frames;
        }
        aux_map.Reset();
    }

    uint8_t applied_style = DIJUN_HALD8_COLOR_STYLE_BYPASS;
    (void)hald8_color_lut_.ApplyToNv12(
        hq,
        w,
        h,
        hq_stride,
        found->hald8_color_style,
        found->hald8_color_style_set != 0u,
        &applied_style);
    if (settings_.filter_type != 0u || settings_.color_style_active != 0u) {
        (void)dijun_nv12_apply_filter_and_color_style(
            hq, w, h, hq_stride,
            settings_.filter_type, settings_.color_style_active, settings_.color_style_params);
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
    done.mivi_merged_frames = merged_frames;
    done.applied_hald8_color_style = applied_style;
    done.isz_mode_used = found->isz_mode;
    done.output_is_jpeg = 0u;
    found->active = false;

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
        /* MOD05 authentic 14-bit HAL_PIXEL_FORMAT_RAW16(32) PRO-RAW DNG path.
         * Strictly Fail-Closed: NEVER synthesize fake NV12->Bayer DNG (WhiteLevel=1023)! */
        if (active_sensor_id_ == 1u || active_sensor_id_ == 5u) {
            Os4HalBridge::WriteDiagLine("still_dng_fail_closed: sensor=%u front camera does not support RAW16 DNG",
                                        active_sensor_id_);
            (void)send_status_reply(cfd, hdr, -ENOTSUP, nullptr, 0);
            return;
        }
        const uint32_t raw_stride = dijun_cam_align256(w * 2u);
        const size_t raw_bytes = static_cast<size_t>(raw_stride) * static_cast<size_t>(h);
        ScopedFd raw_mfd_guard;
        MmapGuard raw_map;
        uint8_t *raw_buf = nullptr;
        if (isolated_worker_mode_) {
            raw_mfd_guard.Reset(create_memfd_sized("dijun_still_raw16", raw_bytes));
            if (raw_mfd_guard.Valid()) {
                raw_buf = raw_map.MapFd(raw_mfd_guard.Get(), raw_bytes);
            }
        } else {
            raw_buf = raw_map.AllocAnon(raw_bytes);
        }
        if (!raw_buf) {
            (void)send_status_reply(cfd, hdr, -ENOMEM, nullptr, 0);
            return;
        }

        struct dijun_isp_render_params rparams{};
        FillRenderParamsLocked(req.capture_seq, w, h, raw_stride, 15000u, 100u, &rparams);
        Os4HalBridge::dijun_flash_converge_stats fstats{};
        uint32_t out_rw = 0u, out_rh = 0u;
        uint8_t out_cfa = 3u;
        float cc_gains[4] = {1.0f, 1.0f, 1.0f, 1.0f};
        uint8_t cc_valid = 0u;
        int raw_rc = -ENODEV;

        if (isolated_worker_mode_) {
            if (raw_mfd_guard.Valid() && WaitIspWorkerReadyBounded(3500u)) {
                int cfg_rc = 0;
                if (!worker_stream_configured_) {
                    cfg_rc = WorkerConfigureCurrentLocked();
                }
                if (is_worker_rpc_fatal_transport_err(cfg_rc)) {
                    raw_rc = cfg_rc;
                } else {
                struct IspWorkerRaw16Req wreq{};
                wreq.params = rparams;
                wreq.dst_stride_bytes = raw_stride;
                wreq.buf_bytes = static_cast<uint32_t>(raw_bytes);
                struct IspWorkerRaw16Resp wresp{};
                int tx_fds[1] = {raw_mfd_guard.Get()};
                int rpc_rc = WorkerRpc(
                    DIJUN_ISP_WKR_OP_CAPTURE_RAW16,
                    &wreq, sizeof(wreq),
                    tx_fds, 1u,
                    &wresp, sizeof(wresp),
                    8000);
                if (rpc_rc == 0) {
                    raw_rc = wresp.rrc;
                    out_rw = wresp.out_width;
                    out_rh = wresp.out_height;
                    out_cfa = wresp.out_cfa_pattern;
                    cc_valid = wresp.cc_gains_valid;
                    memcpy(cc_gains, wresp.cc_gains, sizeof(cc_gains));
                    fstats = wresp.fstats;
                    worker_last_hw_meta_ = wresp.hwm;
                    worker_last_hw_diag_ = wresp.hw_diag;
                } else {
                    raw_rc = rpc_rc;
                }
                }
            }
            raw_mfd_guard.Reset();
        } else {
            SyncAsyncProbeCompletion();
            if (!async_probe_requested_ || hal_published_) {
                raw_rc = hal_bridge_.CaptureStillRaw16(
                    &rparams, raw_buf, raw_bytes, raw_stride, &out_rw, &out_rh, &out_cfa, &fstats);
                if (raw_rc == 0) {
                    hal_bridge_.GetLatestAwbDiag(cc_gains, &cc_valid, nullptr);
                }
            } else {
                raw_rc = -EAGAIN;
            }
        }

        if (raw_rc != 0 || out_rw < 2u || out_rh < 2u ||
            out_rw > w || out_rh > h || (out_rw & 1u) != 0u || (out_rh & 1u) != 0u) {
            raw_map.Reset();
            const int fail_rc = (raw_rc < 0) ? raw_rc : -ENOTSUP;
            Os4HalBridge::WriteDiagLine(
                "still_dng_fail_closed: sensor=%u req=%ux%u rc=%d (no synthetic NV12->Bayer fallback)",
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
        exif.orientation_deg = settings_.jpeg_orientation;
        exif.exposure_us = fstats.converged_exposure_us ? fstats.converged_exposure_us : rparams.exposure_us;
        exif.iso_speed = fstats.converged_iso_gain ? fstats.converged_iso_gain : rparams.iso_gain;
        exif.sensor_id = active_sensor_id_;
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
        dng_meta.black_level[0] = 1024u; /* 14-bit OB level (64 << 4) */
        dng_meta.black_level[1] = 1024u;
        dng_meta.black_level[2] = 1024u;
        dng_meta.black_level[3] = 1024u;
        dng_meta.white_level = 16383u;   /* True 14-bit UltraRAW WhiteLevel (0x3FFF) */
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
        int enc_rc = dijun_raw16_encode_bayer_dng(
            raw_buf, out_rw, out_rh, raw_stride, &dng_meta, dng_ptr, dng_cap, &dng_len);
        raw_map.Reset();
        if (enc_rc != 0 || dng_len == 0u) {
            dng_map.Reset();
            (void)send_status_reply(cfd, hdr, (enc_rc != 0) ? enc_rc : -EIO, nullptr, 0);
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
        resp.output_format = 1u; /* Authentic 14-bit RAW16 DNG */
        resp.bayer_cfa_pattern = dng_meta.cfa_pattern;
        resp.applied_hald8_color_style = DIJUN_HALD8_COLOR_STYLE_BYPASS;
        resp.isz_mode_used = isolated_worker_mode_
                                 ? worker_last_hw_diag_.isz_active_mode
                                 : hal_bridge_.hw_diag().isz_active_mode;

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
    ScopedFd nv12_mfd_guard;
    MmapGuard nv12_map;
    uint8_t *nv12_buf = nullptr;
    if (isolated_worker_mode_) {
        nv12_mfd_guard.Reset(create_memfd_sized("dijun_still_nv12", nv12_bytes));
        if (nv12_mfd_guard.Valid()) {
            nv12_buf = nv12_map.MapFd(nv12_mfd_guard.Get(), nv12_bytes);
        }
    } else {
        nv12_buf = nv12_map.AllocAnon(nv12_bytes);
    }
    if (!nv12_buf) {
        (void)send_status_reply(cfd, hdr, -ENOMEM, nullptr, 0);
        return;
    }

    const uint32_t still_gen = __atomic_load_n(&lens_generation_, __ATOMIC_ACQUIRE);

    struct dijun_isp_render_params rparams{};
    FillRenderParamsLocked(
        req.capture_seq,
        w,
        h,
        cap_stride,
        15000u,
        (active_sensor_id_ == 1u) ? 160u : 100u,
        &rparams);

    const uint32_t flash_flags =
        req.dump_to_disk & (DIJUN_STILL_FLAG_FLASH_AE_CONVERGE | DIJUN_STILL_FLAG_FLASH_TORCH_FILL);
    const bool is_night_still =
        (flash_flags == 0u) &&
        (((req.dump_to_disk & DIJUN_STILL_FLAG_NIGHT_MULTIFRAME) != 0u) || (settings_.operation_mode == 4u));
    if (is_night_still) {
        rparams.night_multiframe = 1u;
        rparams.night_frame_budget = Os4HalBridge::kNightMaxFramePool;
    }

    Os4HalBridge::dijun_flash_converge_stats fstats{};
    int rc = 0;
    if (isolated_worker_mode_) {
        bool did_wkr = false;
        if (nv12_mfd_guard.Valid() && WaitIspWorkerReadyBounded(3500u)) {
            struct IspWorkerStillReq sreq{};
            sreq.params = rparams;
            sreq.flash_flags = flash_flags;
            sreq.buf_bytes = static_cast<uint32_t>(nv12_bytes);
            struct IspWorkerStillResp stresp{};
            int tx_fds[1] = {nv12_mfd_guard.Get()};
            const int still_to_ms = is_night_still ? 9000 : 5000;
            if (WorkerRpc(
                    DIJUN_ISP_WKR_OP_CAPTURE_STILL,
                    &sreq, sizeof(sreq),
                    tx_fds, 1u,
                    &stresp, sizeof(stresp),
                    still_to_ms,
                    is_night_still ? cfd : -1) == 0) {
                rc = stresp.rrc;
                fstats = stresp.fstats;
                worker_last_hw_meta_ = stresp.hwm;
                worker_last_hw_diag_ = stresp.hw_diag;
                did_wkr = true;
            }
        }
        if (!did_wkr) {
            if (is_night_still) {
                fallback_bridge_.SetActiveClientFd(cfd);
                rc = fallback_bridge_.CaptureStillConverged(&rparams, nv12_buf, nv12_bytes, &fstats);
                fallback_bridge_.SetActiveClientFd(-1);
            } else {
                rc = fallback_bridge_.RenderOrCaptureFrame(&rparams, nv12_buf, nv12_bytes, nv12_mfd_guard.Get());
                if (rc >= 0) {
                    Os4HalBridge::MeasureNv12LumaStats(nv12_buf, w, h, cap_stride, &fstats.mean_y, &fstats.clip245_pct);
                }
            }
        }
        nv12_mfd_guard.Reset();
    } else if (flash_flags != 0u) {
        SyncAsyncProbeCompletion();
        if (!async_probe_requested_ || hal_published_) {
            rc = hal_bridge_.CaptureStillWithFlashAeConvergence(
                &rparams, flash_flags, nv12_buf, nv12_bytes, &fstats);
        } else {
            struct dijun_isp_render_params sw_p = rparams;
            sw_p.exposure_us = 6500u;
            sw_p.iso_gain = 100u;
            rc = fallback_bridge_.RenderOrCaptureFrame(&sw_p, nv12_buf, nv12_bytes, 0);
            fstats.converged_exposure_us = sw_p.exposure_us;
            fstats.converged_iso_gain = sw_p.iso_gain;
            fstats.ae_converged = 1u;
            Os4HalBridge::MeasureNv12LumaStats(nv12_buf, w, h, cap_stride, &fstats.mean_y, &fstats.clip245_pct);
        }
    } else {
        SyncAsyncProbeCompletion();
        if (!async_probe_requested_ || hal_published_) {
            if (is_night_still) {
                hal_bridge_.SetActiveClientFd(cfd);
            }
            rc = hal_bridge_.CaptureStillConverged(&rparams, nv12_buf, nv12_bytes, &fstats);
            if (is_night_still) {
                hal_bridge_.SetActiveClientFd(-1);
            }
        } else if (is_night_still) {
            fallback_bridge_.SetActiveClientFd(cfd);
            rc = fallback_bridge_.CaptureStillConverged(&rparams, nv12_buf, nv12_bytes, &fstats);
            fallback_bridge_.SetActiveClientFd(-1);
        } else {
            rc = fallback_bridge_.RenderOrCaptureFrame(&rparams, nv12_buf, nv12_bytes, 0);
            if (rc >= 0) {
                Os4HalBridge::MeasureNv12LumaStats(nv12_buf, w, h, cap_stride, &fstats.mean_y, &fstats.clip245_pct);
            }
        }
    }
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

    uint8_t applied_style = DIJUN_HALD8_COLOR_STYLE_BYPASS;
    {
        /* Post-W48 5x / 2x / 1.5x / 1x Portrait radial edge-preserving bokeh refinement (opMode == 3) */
        if (settings_.operation_mode == 3u && w >= 64u && h >= 64u) {
            const int64_t cx = static_cast<int64_t>(w / 2u);
            const int64_t cy = static_cast<int64_t>(h / 2u);
            const int64_t rx2 = (static_cast<int64_t>(w) * static_cast<int64_t>(w)) / 9LL + 1LL;
            const int64_t ry2 = (static_cast<int64_t>(h) * static_cast<int64_t>(h)) / 9LL + 1LL;
            for (uint32_t y = 1u; y + 1u < h; ++y) {
                const int64_t dy = static_cast<int64_t>(y) - cy;
                const int64_t ny_q10 = (dy * dy * 1024LL) / ry2;
                uint8_t *row_cur = nv12_buf + static_cast<size_t>(y) * cap_stride;
                const uint8_t *row_up = row_cur - cap_stride;
                const uint8_t *row_dn = row_cur + cap_stride;
                for (uint32_t x = 2u; x + 2u < w; ++x) {
                    const int64_t dx = static_cast<int64_t>(x) - cx;
                    const int64_t r_q10 = (dx * dx * 1024LL) / rx2 + ny_q10;
                    if (r_q10 > 1024LL) {
                        const uint32_t blur =
                            (static_cast<uint32_t>(row_cur[x - 2u]) +
                             static_cast<uint32_t>(row_cur[x + 2u]) +
                             static_cast<uint32_t>(row_up[x]) +
                             static_cast<uint32_t>(row_dn[x]) + 2u) >> 2;
                        const uint32_t w_blur = (r_q10 > 2048LL) ? 3u : 2u;
                        row_cur[x] = static_cast<uint8_t>(
                            (static_cast<uint32_t>(row_cur[x]) * (4u - w_blur) + blur * w_blur + 2u) >> 2);
                    }
                }
            }
        }
        /* MOD05: Subtle 3x3 unsharp luminance detail boost for >=20x..120x ultra-tele JPEG stills */
        if (logical_zoom_x100_ >= 2000u && w >= 64u && h >= 64u) {
            uint8_t *prev_row = static_cast<uint8_t *>(malloc(w));
            uint8_t *cur_copy = static_cast<uint8_t *>(malloc(w));
            if (prev_row && cur_copy) {
                memcpy(prev_row, nv12_buf, w);
                for (uint32_t y = 1u; y + 1u < h; ++y) {
                    uint8_t *rcur = nv12_buf + static_cast<size_t>(y) * cap_stride;
                    const uint8_t *rdn = rcur + cap_stride;
                    memcpy(cur_copy, rcur, w);
                    for (uint32_t x = 1u; x + 1u < w; ++x) {
                        const int32_t center = static_cast<int32_t>(cur_copy[x]);
                        const int32_t avg4 =
                            (static_cast<int32_t>(prev_row[x]) + static_cast<int32_t>(rdn[x]) +
                             static_cast<int32_t>(cur_copy[x - 1u]) + static_cast<int32_t>(cur_copy[x + 1u]) + 2) >> 2;
                        int32_t sh = center + ((center - avg4) >> 1);
                        if (sh < 0) sh = 0; else if (sh > 255) sh = 255;
                        rcur[x] = static_cast<uint8_t>(sh);
                    }
                    memcpy(prev_row, cur_copy, w);
                }
            }
            free(prev_row);
            free(cur_copy);
        }
        (void)hald8_color_lut_.ApplyToNv12(
            nv12_buf,
            w,
            h,
            cap_stride,
            settings_.hald8_color_color_style,
            settings_.hald8_color_style_set != 0u,
            &applied_style);
        if (settings_.filter_type != 0u || settings_.color_style_active != 0u) {
            (void)dijun_nv12_apply_filter_and_color_style(
                nv12_buf,
                w,
                h,
                cap_stride,
                settings_.filter_type,
                settings_.color_style_active,
                settings_.color_style_params);
        }
    }

    size_t jpeg_cap = nv12_bytes + 8192u;
    ScopedFd jpeg_fd_guard(create_memfd_sized("dijun_still_jpeg", jpeg_cap));
    if (!jpeg_fd_guard.Valid()) {
        (void)send_status_reply(cfd, hdr, jpeg_fd_guard.Get(), nullptr, 0);
        return;
    }

    MmapGuard jpeg_map;
    uint8_t *jpeg_ptr = jpeg_map.MapFd(jpeg_fd_guard.Get(), jpeg_cap);
    if (!jpeg_ptr) {
        (void)send_status_reply(cfd, hdr, -EFAULT, nullptr, 0);
        return;
    }

    struct timespec rt_ts{};
    (void)clock_gettime(CLOCK_REALTIME, &rt_ts);
    struct dijun_jpeg_exif_info exif{};
    exif.orientation_deg = settings_.jpeg_orientation;
    exif.exposure_us = rparams.exposure_us;
    exif.iso_speed = rparams.iso_gain;
    if (fstats.converged_exposure_us > 0u) {
        exif.exposure_us = fstats.converged_exposure_us;
        if (fstats.converged_iso_gain > 0u) {
            exif.iso_speed = fstats.converged_iso_gain;
        }
    } else if (rc == 0) {
        Os4HalBridge::dijun_hw_result_meta hwm{};
        if (isolated_worker_mode_) {
            hwm = worker_last_hw_meta_;
        } else {
            hal_bridge_.GetLatestHwMeta(&hwm);
        }
        if (hwm.valid) {
            if (hwm.exposure_us > 0u) exif.exposure_us = hwm.exposure_us;
            if (hwm.iso_gain > 0u) exif.iso_speed = hwm.iso_gain;
        }
    }
    exif.sensor_id = active_sensor_id_;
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

    /* Optional lightweight Hald8Color optical frame watermark (default OFF via hald8_color_watermark.conf) */
    {
        struct dijun_watermark_cfg wm_cfg{};
        dijun_load_hald8_color_watermark_config(&wm_cfg);
        if (wm_cfg.enabled != 0u) {
            (void)dijun_nv12_apply_hald8_color_watermark(nv12_buf, nv12_bytes, w, h, cap_stride, &exif, &wm_cfg);
        }
    }

    size_t jpeg_len = 0;
    {
        uint32_t qual = req.jpeg_quality ? req.jpeg_quality : settings_.jpeg_quality;
        rc = dijun_nv12_encode_jpeg_with_exif(nv12_buf, w, h, cap_stride, qual, &exif, jpeg_ptr, jpeg_cap, &jpeg_len);
    }
    nv12_map.Reset();
    if (rc != 0 || jpeg_len == 0) {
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
    resp.isz_mode_used = isolated_worker_mode_
                             ? worker_last_hw_diag_.isz_active_mode
                             : hal_bridge_.hw_diag().isz_active_mode;
    resp.night_merged_frames = fstats.merged_frames ? fstats.merged_frames : 1u;
    resp.applied_filter_type = settings_.filter_type;
    resp.applied_color_style_type = settings_.color_style_active ? settings_.color_style_type : 0u;
    resp.night_fusion_mode = fstats.night_fusion_applied
                                 ? ((still_backend == DIJUN_CAM_BACKEND_OS4_HW) ? 1u : 2u)
                                 : 0u;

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
    int cube_fd = (hdr.fd_count >= 1) ? rx_fds[0] : -1;
    if (hdr.fd_count > 1) {
        dijun_close_fds(&rx_fds[1], hdr.fd_count - 1);
    }
    if (hdr.payload_len < sizeof(struct dijun_cam_color_cube_req)) {
        if (cube_fd >= 0) close(cube_fd);
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    struct dijun_cam_color_cube_req req{};
    memcpy(&req, payload, sizeof(req));
    int rc = hald8_color_lut_.SetCustomColorCube(cube_fd, req.byte_size, req.enable != 0u);
    if (cube_fd >= 0) {
        close(cube_fd);
    }
    (void)send_status_reply(cfd, hdr, rc, nullptr, 0);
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
    struct dijun_cam_hald8_color_cfg_sync_req req{};
    memcpy(&req, payload, sizeof(req));
    int rc = hald8_color_lut_.SetGlobalRuntimeOverride(
        req.global_enabled, req.default_style, req.persist_shared != 0u);
    (void)send_status_reply(cfd, hdr, rc, nullptr, 0);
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
    if (b_stride < bw) {
        b_stride = dijun_cam_align256(bw);
    }
    if (b_stride > 8192u) {
        (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
        return;
    }
    const uint64_t byte_size_64 = (static_cast<uint64_t>(b_stride) * static_cast<uint64_t>(bh) * 3ULL) / 2ULL;
    if (byte_size_64 == 0ULL || byte_size_64 > (64ULL * 1024ULL * 1024ULL)) {
        (void)send_status_reply(cfd, hdr, -EOVERFLOW, nullptr, 0);
        return;
    }
    const uint32_t byte_size = static_cast<uint32_t>(byte_size_64);

    const bool is_registered_share = HasShareClientLocked(cfd);
    uint32_t norm_sid = req.sensor_id;
    if (norm_sid == 4u) norm_sid = 0u;
    else if (norm_sid == 5u) norm_sid = 1u;

    if (!isolated_worker_mode_ && ashare_direct_stop_is_blocked(this, nullptr, nullptr)) {
        (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
        return;
    }

    const bool isp_yielded = isolated_worker_mode_
                                 ? (worker_state_ == 4)
                                 : hal_bridge_.is_isp_yielded_to_route_b();

    if (is_registered_share) {
        /* S2-W2 registered Route A-Share (PRIO=10) contract:
         * - Only rear main (0: OVX9100) and front (1: OV32B) linear NV12 streams allowed.
         * - Strict fail-closed (ZERO synthetic color bars!) when ISP yielded to ANCO_B or HW unavailable.
         * - When active_route_ == HMOS_A: borrow non-intrusively from active HW without mutating HMOS_A state.
         * - When active_route_ == NONE: start transient PRIO=10 op_mode=0 linear NV12 HW lease (auto-released
         *   in <50ms on HMOS_A/ANCO_B preemption and <200ms on idle/close). */
        if (norm_sid != 0u && norm_sid != 1u) {
            (void)send_status_reply(cfd, hdr, -EINVAL, nullptr, 0);
            return;
        }
        if (active_route_ == DIJUN_CAM_ROUTE_ANCO_B || isp_yielded) {
            (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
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
        Os4HalBridge::dijun_hw_result_meta captured_hwm{};

        if (active_route_ == DIJUN_CAM_ROUTE_HMOS_A) {
            /* Zero-interference HMOS_A borrow: NEVER invoke RenderOrCaptureFrame/ConfigureStream!
             * Reject sensor mismatch, P010 HDR Vivid, or HFR/slow-mo with -EBUSY, and copy
             * purely from the passive HmosLiveFrameTap populated by HMOS_A's own QueueFrame. */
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
            /* active_route_ == DIJUN_CAM_ROUTE_NONE: idle on-demand PRIO=10 real HW ISP lease */
            out_source_route = DIJUN_CAM_ROUTE_A_SHARE;
            AShareIdleHwLease ashare = ashare_lease_get(this);
            if (ashare.release_failed) {
                map.Reset();
                close(mfd);
                (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                return;
            }
            if (isolated_worker_mode_) {
                PumpIspWorkerEvents(0);
                if (worker_state_ == 0) {
                    (void)EnsureIspWorkerStarted();
                }
                if (worker_state_ == 1) {
                    (void)WaitIspWorkerReadyBounded(40u);
                }
                if (worker_state_ == 1) {
                    map.Reset();
                    close(mfd);
                    (void)send_status_reply(cfd, hdr, -EAGAIN, nullptr, 0);
                    return;
                }
                if (worker_state_ != 2 || worker_sock_fd_ < 0 ||
                    worker_last_status_.backend != DIJUN_CAM_BACKEND_OS4_HW) {
                    map.Reset();
                    close(mfd);
                    (void)send_status_reply(cfd, hdr, -ENODEV, nullptr, 0);
                    return;
                }
                const bool need_cfg = !ashare.hw_active ||
                                      ashare.sensor_id != norm_sid ||
                                      ashare.width != bw ||
                                      ashare.height != bh ||
                                      ashare.worker_generation != worker_generation_;
                if (need_cfg) {
                    if (ashare.hw_active && ashare.worker_generation == worker_generation_) {
                        uint8_t clr = 1u;
                        struct IspWorkerStateResp stop_resp{};
                        int src = ashare_worker_rpc_preemptible(
                            worker_sock_fd_, worker_seq_gen_,
                            DIJUN_ISP_WKR_OP_STOP_STREAM, &clr, sizeof(clr),
                            nullptr, 0u, &stop_resp, sizeof(stop_resp),
                            25, true, ashare.runloop_listen_fd,
                            ashare.runloop_clients, share_client_fds_, ashare.runloop_max_clients);
                        if (src != 0 || stop_resp.rc != 0 || stop_resp.hw_diag.stream_configured != 0u) {
                            (void)ashare_force_sigkill_and_reap_now(
                                worker_sock_fd_, worker_pid_, worker_reap_pending_pid_,
                                worker_reap_pending_since_ms_, worker_reap_timeouts_,
                                worker_reprobe_mu_, worker_state_, worker_ondemand_attempt_active_);
                            CloseAndReapIspWorker(true, nullptr, nullptr);
                            worker_stream_configured_ = false;
                            worker_session_touched_ = false;
                            worker_active_hal_opmode_ = -1;
                            ashare.hw_active = false;
                            ashare.last_frame_ms = 0ULL;
                            ashare_lease_set(this, ashare);
                            map.Reset();
                            close(mfd);
                            (void)send_status_reply(cfd, hdr, (src == -ECANCELED) ? -EBUSY : -EAGAIN, nullptr, 0);
                            return;
                        }
                    }
                    struct IspWorkerConfigReq creq{};
                    creq.sensor_id = norm_sid;
                    creq.preview_w = bw;
                    creq.preview_h = bh;
                    creq.preview_fmt = DIJUN_CAM_WIRE_FMT_NV12;
                    creq.capture_w = bw;
                    creq.capture_h = bh;
                    creq.rel_zoom_x100 = 100u;
                    creq.sat_smooth_frames = 0u;
                    creq.sat_from_sid = static_cast<uint8_t>(norm_sid);
                    creq.sat_to_sid = static_cast<uint8_t>(norm_sid);
                    creq.ois_on = (norm_sid == 0u) ? 1u : 0u;
                    creq.settings = ashare_make_clean_settings();
                    struct IspWorkerStateResp cfg_resp{};
                    int crc = ashare_worker_rpc_preemptible(
                        worker_sock_fd_, worker_seq_gen_,
                        DIJUN_ISP_WKR_OP_CONFIGURE, &creq, sizeof(creq),
                        nullptr, 0u, &cfg_resp, sizeof(cfg_resp),
                        150, true, ashare.runloop_listen_fd,
                        ashare.runloop_clients, share_client_fds_, ashare.runloop_max_clients);
                    /* Never mark worker_stream_configured_ so HMOS_A always configures its own stream cleanly */
                    worker_stream_configured_ = false;
                    worker_active_hal_opmode_ = -1;
                    if (crc == -ECANCELED || crc == -ETIMEDOUT || crc == -ECONNRESET) {
                        (void)ashare_force_sigkill_and_reap_now(
                            worker_sock_fd_, worker_pid_, worker_reap_pending_pid_,
                            worker_reap_pending_since_ms_, worker_reap_timeouts_,
                            worker_reprobe_mu_, worker_state_, worker_ondemand_attempt_active_);
                        CloseAndReapIspWorker(true, nullptr, nullptr);
                        ashare.hw_active = false;
                        ashare.last_frame_ms = 0ULL;
                        ashare_lease_set(this, ashare);
                        map.Reset();
                        close(mfd);
                        (void)send_status_reply(cfd, hdr, (crc == -ECANCELED) ? -EBUSY : -EAGAIN, nullptr, 0);
                        return;
                    }
                    if (crc != 0 || cfg_resp.rc != 0 ||
                        cfg_resp.status.backend != DIJUN_CAM_BACKEND_OS4_HW) {
                        ashare.hw_active = false;
                        ashare_lease_set(this, ashare);
                        map.Reset();
                        close(mfd);
                        (void)send_status_reply(cfd, hdr, -EAGAIN, nullptr, 0);
                        return;
                    }
                    ashare.hw_active = true;
                    ashare.release_failed = false;
                    ashare.sensor_id = norm_sid;
                    ashare.width = bw;
                    ashare.height = bh;
                    ashare.last_frame_ms = monotonic_ms();
                    ashare.worker_generation = worker_generation_;
                    ashare_lease_set(this, ashare);
                }
                struct IspWorkerRenderReq rreq{};
                rreq.params = rp;
                rreq.buf_bytes = byte_size;
                struct IspWorkerRenderResp rresp{};
                int tx_fds[1] = {mfd};
                int rpc = ashare_worker_rpc_preemptible(
                    worker_sock_fd_, worker_seq_gen_,
                    DIJUN_ISP_WKR_OP_RENDER_FRAME, &rreq, sizeof(rreq),
                    tx_fds, 1u, &rresp, sizeof(rresp),
                    250, true, ashare.runloop_listen_fd,
                    ashare.runloop_clients, share_client_fds_, ashare.runloop_max_clients);
                if (rpc == -ECANCELED || rpc == -ETIMEDOUT || rpc == -ECONNRESET) {
                    /* High-priority arrival or hung render -> bounded SIGKILL+WNOHANG reap and yield RunLoop */
                    (void)ashare_force_sigkill_and_reap_now(
                        worker_sock_fd_, worker_pid_, worker_reap_pending_pid_,
                        worker_reap_pending_since_ms_, worker_reap_timeouts_,
                        worker_reprobe_mu_, worker_state_, worker_ondemand_attempt_active_);
                    CloseAndReapIspWorker(true, nullptr, nullptr);
                    worker_stream_configured_ = false;
                    worker_session_touched_ = false;
                    worker_active_hal_opmode_ = -1;
                    ashare.hw_active = false;
                    ashare.last_frame_ms = 0ULL;
                    ashare_lease_set(this, ashare);
                    Os4HalBridge::WriteDiagLine(
                        "ashare_idle_hw_force_reaped: reason=%s",
                        (rpc == -ECANCELED) ? "inflight_preempt" : "inflight_render_timeout");
                    hw_rc = (rpc == -ECANCELED) ? -EBUSY : -EAGAIN;
                } else if (rpc == 0 && rresp.rrc == 0) {
                    hw_rc = 0;
                    captured_hwm = rresp.hwm;
                    ashare.last_frame_ms = monotonic_ms();
                    ashare_lease_set(this, ashare);
                }
            } else {
                SyncAsyncProbeCompletion();
                if ((async_probe_requested_ && !hal_published_) ||
                    hal_bridge_.status_snapshot().backend != DIJUN_CAM_BACKEND_OS4_HW) {
                    map.Reset();
                    close(mfd);
                    (void)send_status_reply(cfd, hdr, -ENODEV, nullptr, 0);
                    return;
                }
                const bool need_cfg = !ashare.hw_active ||
                                      ashare.sensor_id != norm_sid ||
                                      ashare.width != bw ||
                                      ashare.height != bh;
                if (need_cfg) {
                    if (ashare.hw_active) {
                        bool td_to = false;
                        if (!ashare_stop_direct_hw_bounded(this, hal_bridge_, kAShareDirectPreemptMs, &td_to)) {
                            ashare.release_failed = true;
                            ashare_lease_set(this, ashare);
                            map.Reset();
                            close(mfd);
                            (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                            return;
                        }
                    }
                    struct dijun_cam_settings clean_set = ashare_make_clean_settings();
                    hal_bridge_.UpdateZoomAndOis(100u, 0u, norm_sid == 0u);
                    hal_bridge_.Update3ASettings(clean_set);
                    (void)hal_bridge_.UpdateFpsRange(clean_set.fps_min, clean_set.fps_max);
                    int crc = hal_bridge_.ConfigureStream(norm_sid, bw, bh, bw, bh);
                    if (crc != 0 || hal_bridge_.IsSensorFailed(norm_sid)) {
                        ashare.hw_active = false;
                        ashare_lease_set(this, ashare);
                        map.Reset();
                        close(mfd);
                        (void)send_status_reply(cfd, hdr, -EAGAIN, nullptr, 0);
                        return;
                    }
                    (void)hal_bridge_.UpdateFpsRange(clean_set.fps_min, clean_set.fps_max);
                    hal_bridge_.Update3ASettings(clean_set);
                    ashare.hw_active = true;
                    ashare.release_failed = false;
                    ashare.sensor_id = norm_sid;
                    ashare.width = bw;
                    ashare.height = bh;
                    ashare.last_frame_ms = monotonic_ms();
                    ashare.worker_generation = 0u;
                    ashare_lease_set(this, ashare);
                }
                int rrc = hal_bridge_.RenderOrCaptureFrame(&rp, px, byte_size, mfd);
                if (rrc == 0) {
                    hw_rc = 0;
                    hal_bridge_.GetLatestHwMeta(&captured_hwm);
                    ashare.last_frame_ms = monotonic_ms();
                    ashare_lease_set(this, ashare);
                }
            }
        }

        if (hw_rc != 0) {
            /* Strict fail-closed: never emit synthetic color bars for registered A_SHARE clients */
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

    /* Legacy unregistered caller compatibility (e.g. DijunHald8ColorSessionArbiter::BorrowFrameForContainerApp):
     * NEVER acquires /dev/xrisp-manager and NEVER preempts Route A or Route B! */
    struct dijun_isp_render_params rp{};
    rp.sensor_id = (req.sensor_id <= 4u) ? req.sensor_id : 0u;
    rp.frame_number = borrow_frame_count_ + 1u;
    rp.width = bw;
    rp.height = bh;
    rp.stride = b_stride;
    rp.exposure_us = 12000u;
    rp.iso_gain = 100u;
    rp.zoom_ratio_x100 = 100u;
    if (active_route_ == DIJUN_CAM_ROUTE_ANCO_B || isp_yielded) {
        (void)fallback_bridge_.RenderOrCaptureFrame(&rp, px, byte_size, mfd);
    } else if (active_route_ == DIJUN_CAM_ROUTE_HMOS_A) {
        (void)RenderFrameSafe(&rp, px, byte_size, mfd);
    } else {
        (void)fallback_bridge_.RenderOrCaptureFrame(&rp, px, byte_size, mfd);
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
    resp.source_route = active_route_ ? active_route_ : static_cast<uint32_t>(DIJUN_CAM_ROUTE_A_SHARE);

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
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    hald8_color_lut_.RefreshRuntimeConfig();
    struct dijun_os4_hw_diag hwd{};
    if (isolated_worker_mode_) {
        if (worker_state_ == 1) {
            (void)WaitIspWorkerReadyBounded(1500u);
        } else {
            PumpIspWorkerEvents(0);
        }
        if (worker_state_ == 2) {
            struct IspWorkerStateResp sresp{};
            if (WorkerRpc(DIJUN_ISP_WKR_OP_QUERY_DIAG, nullptr, 0u, nullptr, 0u, &sresp, sizeof(sresp), 300) == 0) {
                worker_failed_sensor_mask_ = sresp.failed_sensor_mask;
                pthread_mutex_lock(&worker_reprobe_mu_);
                worker_last_status_ = sresp.status;
                pthread_mutex_unlock(&worker_reprobe_mu_);
                worker_last_hw_diag_ = sresp.hw_diag;
            }
        }
        hwd = worker_last_hw_diag_;
    } else if (!ashare_direct_stop_is_blocked(this, nullptr, nullptr)) {
        hwd = hal_bridge_.hw_diag();
    }
    struct dijun_hald8_color_lut_stats lst = hald8_color_lut_.stats();
    out->active_route = active_route_;
    out->active_priority = active_priority_;
    out->active_session_id = active_sid_;
    out->isp_yielded_to_route_b = isolated_worker_mode_
                                      ? ((worker_state_ == 4) ? 1u : 0u)
                                      : (ashare_direct_stop_is_blocked(this, nullptr, nullptr)
                                             ? 0u
                                             : (hal_bridge_.is_isp_yielded_to_route_b() ? 1u : 0u));
    out->route_b_handover_count = route_b_handover_count_;
    out->route_a_reclaim_count = route_a_reclaim_count_;
    out->borrow_frame_count = borrow_frame_count_;
    out->last_handover_us = last_handover_us_;
    out->max_handover_us = max_handover_us_;
    out->closed_xrisp_fds_last = closed_xrisp_fds_last_;
    out->sat_node_present = hwd.sat_node_present;
    out->isz_mode_active = hwd.isz_active_mode;
    out->npu_aiawb_gate = hwd.npu_aiawb_gate;
    out->hald8_color_global_enabled = lst.global_enabled;
    out->hald8_color_last_style = lst.last_applied_style;
    out->dps_completed_count = dps_completed_count_;
    out->isp_worker_pid = (isolated_worker_mode_ && worker_pid_ > 0) ? static_cast<int32_t>(worker_pid_) : 0;
    out->isp_worker_generation = isolated_worker_mode_ ? worker_generation_ : 0u;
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

    /* Direct-mode unified RunLoop gate: while a background StopStream holds hal_bridge_.hw_lock_
     * OR after a real HAL teardown failure is permanently latched, NEVER allow any client request
     * to block on hal_bridge_.hw_lock_ or clear/bypass the failure latch! */
    if (!isolated_worker_mode_) {
        bool ds_running = false, ds_ok = false, ds_perm_fail = false;
        (void)ashare_direct_stop_poll_nonblock(this, &ds_running, &ds_ok, &ds_perm_fail);
        if (ds_ok) {
            AShareIdleHwLease ashare_clr = ashare_lease_get(this);
            if (ashare_clr.hw_active || ashare_clr.release_failed) {
                ashare_clr.hw_active = false;
                ashare_clr.release_failed = false;
                ashare_clr.last_frame_ms = 0ULL;
                ashare_lease_set(this, ashare_clr);
                Os4HalBridge::WriteDiagLine("ashare_idle_hw_released: reason=bg_direct_stop_completed");
            }
        } else if (ds_running || ds_perm_fail) {
            if (hdr.opcode == DIJUN_CAM_OP_RELEASE_SESSION) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                if (cfd != owner_fd_ && RemoveShareClientLocked(cfd)) {
                    (void)ReleaseCameraActiveRef();
                }
                (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                return;
            }
            if (hdr.opcode == DIJUN_CAM_OP_DPS_PROCESS_IMAGE) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                struct dijun_sc_hdr40 dps_hdr = hdr;
                dps_hdr.opcode = DIJUN_CAM_EVT_DPS_PROCESS_DONE_EXT;
                (void)send_status_reply(cfd, dps_hdr, -EBUSY, nullptr, 0);
                return;
            }
            if (hdr.opcode != DIJUN_CAM_OP_ENUM_CAMERAS &&
                hdr.opcode != DIJUN_CAM_OP_GET_ABILITY &&
                hdr.opcode != DIJUN_CAM_OP_GET_ARBITER_DIAG &&
                hdr.opcode != DIJUN_CAM_OP_SYNC_HALD8_COLOR_CONFIG &&
                hdr.opcode != DIJUN_CAM_OP_SET_COLOR_CUBE) {
                dijun_close_fds(rx_fds, hdr.fd_count);
                (void)send_status_reply(cfd, hdr, -EBUSY, nullptr, 0);
                return;
            }
        }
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
    uint32_t prev_route = active_route_;
    for (size_t i = 0; i < kMaxDpsJobs; ++i) {
        if (dps_jobs_[i].active && dps_jobs_[i].owner_fd == cfd) {
            dps_jobs_[i].active = false;
        }
    }
    if (preempt_pending_ && pending_cfd_ == cfd) {
        preempt_pending_ = false;
        pending_cfd_ = -1;
    }
    if (RemoveShareClientLocked(cfd)) {
        (void)ReleaseCameraActiveRef();
        bool any_share_left = false;
        for (size_t i = 0; i < kMaxClients; ++i) {
            if (share_client_fds_[i] >= 0) {
                any_share_left = true;
                break;
            }
        }
        if (!any_share_left && active_route_ == DIJUN_CAM_ROUTE_NONE) {
            AShareIdleHwLease ashare = ashare_lease_get(this);
            if (ashare.hw_active || ashare.release_failed) {
                bool hw_stopped = false;
                bool force_reaped = false;
                if (isolated_worker_mode_) {
                    PumpIspWorkerEvents(0);
                    if (worker_state_ == 2 && worker_sock_fd_ >= 0) {
                        uint8_t clr = 1u;
                        struct IspWorkerStateResp sresp{};
                        int src = ashare_worker_rpc_preemptible(
                            worker_sock_fd_, worker_seq_gen_,
                            DIJUN_ISP_WKR_OP_STOP_STREAM, &clr, sizeof(clr),
                            nullptr, 0u, &sresp, sizeof(sresp),
                            25, false, -1, nullptr, nullptr, 0u);
                        if (src == 0 && sresp.rc == 0 && sresp.hw_diag.stream_configured == 0u) {
                            hw_stopped = true;
                            worker_last_hw_diag_ = sresp.hw_diag;
                        } else {
                            (void)ashare_force_sigkill_and_reap_now(
                                worker_sock_fd_, worker_pid_, worker_reap_pending_pid_,
                                worker_reap_pending_since_ms_, worker_reap_timeouts_,
                                worker_reprobe_mu_, worker_state_, worker_ondemand_attempt_active_);
                            CloseAndReapIspWorker(true, nullptr, nullptr);
                            hw_stopped = (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1 && worker_sock_fd_ < 0);
                            force_reaped = hw_stopped;
                        }
                    } else if (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1) {
                        hw_stopped = true;
                    } else {
                        (void)ashare_force_sigkill_and_reap_now(
                            worker_sock_fd_, worker_pid_, worker_reap_pending_pid_,
                            worker_reap_pending_since_ms_, worker_reap_timeouts_,
                            worker_reprobe_mu_, worker_state_, worker_ondemand_attempt_active_);
                        CloseAndReapIspWorker(true, nullptr, nullptr);
                        hw_stopped = (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1 && worker_sock_fd_ < 0);
                        force_reaped = hw_stopped;
                    }
                    worker_stream_configured_ = false;
                    worker_session_touched_ = false;
                    worker_active_hal_opmode_ = -1;
                } else {
                    SyncAsyncProbeCompletion();
                    if (!async_probe_requested_ || hal_published_) {
                        bool ds_running = false, ds_ok = false, ds_perm_fail = false;
                        (void)ashare_direct_stop_poll_nonblock(this, &ds_running, &ds_ok, &ds_perm_fail);
                        if (ds_running || ds_perm_fail) {
                            hw_stopped = false;
                        } else if (ds_ok) {
                            hw_stopped = true;
                        } else {
                            bool td_to = false;
                            hw_stopped = ashare_stop_direct_hw_bounded(
                                this, hal_bridge_, kAShareDirectReleaseMs, &td_to);
                        }
                    } else {
                        hw_stopped = true;
                    }
                }
                if (hw_stopped) {
                    ashare.hw_active = false;
                    ashare.release_failed = false;
                    ashare.last_frame_ms = 0ULL;
                    ashare_lease_set(this, ashare);
                    Os4HalBridge::WriteDiagLine(
                        "%s: reason=client_disconnect",
                        force_reaped ? "ashare_idle_hw_force_reaped" : "ashare_idle_hw_released");
                } else {
                    ashare.hw_active = true;
                    ashare.release_failed = true;
                    ashare_lease_set(this, ashare);
                    Os4HalBridge::WriteDiagLine("ashare_idle_hw_release_failed: reason=client_disconnect");
                }
            }
        }
    }
    if (owner_fd_ == cfd) {
        /* Safety-critical: force flash/torch LED to 0 mA on ANY abnormal owner disconnect even if
         * flash was lit directly via DijunInCamFlashController without a prior UpdateSettings(). */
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
            if (isolated_worker_mode_) {
                pthread_mutex_lock(&worker_reprobe_mu_);
                worker_state_ = 0;
                worker_ondemand_attempt_active_ = false;
                pthread_mutex_unlock(&worker_reprobe_mu_);
                (void)SpawnIspWorker("route_reclaim");
            } else {
                SyncAsyncProbeCompletion();
                if (!async_probe_requested_ || hal_published_) {
                    (void)hal_bridge_.ReacquireIspAfterRouteB();
                }
            }
            ++route_a_reclaim_count_;
            BroadcastDeviceAvailable(clients, cfd);
        }
    }
}

void DijunCamServerCore::TickWatchdog(int (&clients)[kMaxClients])
{
    if (isolated_worker_mode_) {
        const uint64_t now_ms = monotonic_ms();
        (void)SampleSensorSocketEdge(now_ms, false);

        uint32_t queued_trig = 0u;
        bool sensor_edge_pending = false;
        bool sensor_summary_dirty = false;
        pthread_mutex_lock(&worker_reprobe_mu_);
        queued_trig = pending_async_reprobe_trigger_;
        pending_async_reprobe_trigger_ = 0u;
        sensor_edge_pending = sensor_sock_edge_pending_;
        sensor_summary_dirty = sensor_sock_summary_dirty_;
        sensor_sock_summary_dirty_ = false;
        if (worker_state_ == 2 && active_route_ != DIJUN_CAM_ROUTE_ANCO_B && sensor_edge_pending) {
            /* R3.5.5 F3: Consume live sensor.v1 arrival/restart edge in healthy OS4_HW state
             * only when HMOS_A owns the worker (preserve edge across ANCO_B handover). */
            sensor_sock_edge_pending_ = false;
        }
        pthread_mutex_unlock(&worker_reprobe_mu_);

        if (worker_state_ == 2 && active_route_ != DIJUN_CAM_ROUTE_ANCO_B) {
            if (sensor_edge_pending) {
                Os4HalBridge::WriteDiagLine("isp_worker_sensor_sock_reconnect_live: worker_state=2");
                bool refresh_ok = false;
                if (worker_sock_fd_ >= 0) {
                    struct IspWorkerStateResp rresp{};
                    if (WorkerRpc(DIJUN_ISP_WKR_OP_REFRESH_SENSOR, nullptr, 0u, nullptr, 0u,
                                  &rresp, sizeof(rresp), 300) == 0) {
                        refresh_ok = true;
                        worker_failed_sensor_mask_ = rresp.failed_sensor_mask;
                        pthread_mutex_lock(&worker_reprobe_mu_);
                        worker_last_status_ = rresp.status;
                        pthread_mutex_unlock(&worker_reprobe_mu_);
                        worker_last_hw_diag_ = rresp.hw_diag;
                    } else {
                        Os4HalBridge::WriteDiagLine("isp_worker_sensor_sock_reconnect_failed: worker_state=2");
                    }
                }
                if (refresh_ok) {
                    pthread_mutex_lock(&worker_reprobe_mu_);
                    ++sensor_sock_reconnect_count_;
                    pthread_mutex_unlock(&worker_reprobe_mu_);
                }
                SyncWatchdogDiagSnapshot(true, false);
            } else if (sensor_summary_dirty) {
                SyncWatchdogDiagSnapshot(true, false);
            }
        } else if (worker_state_ == 3 && active_route_ != DIJUN_CAM_ROUTE_ANCO_B) {
            if (sensor_summary_dirty) {
                SyncWatchdogDiagSnapshot(true, false);
            }
            bool spawned = TryDispatchPendingRpcWatchdogRespawn(now_ms);
            if (!spawned && queued_trig > 0u) {
                spawned = TryRequestOnDemandReprobe(
                    static_cast<ReprobeTrigger>(queued_trig - 1u));
            }
            if (!spawned && sensor_edge_pending) {
                spawned = TryRequestOnDemandReprobe(ReprobeTrigger::kSensorReady);
            }
            if (!spawned) {
                (void)EnsureIspWorkerStarted();
            }
        } else if (sensor_summary_dirty) {
            SyncWatchdogDiagSnapshot(true, false);
        }
    }
    if (active_route_ == DIJUN_CAM_ROUTE_NONE) {
        AShareIdleHwLease ashare = ashare_lease_get(this);
        if ((ashare.hw_active && ashare.last_frame_ms > 0ULL &&
             monotonic_ms() >= ashare.last_frame_ms + kAShareIdleReleaseMs) ||
            ashare.release_failed) {
            bool hw_stopped = false;
            bool force_reaped = false;
            if (isolated_worker_mode_) {
                PumpIspWorkerEvents(0);
                if (worker_state_ == 2 && worker_sock_fd_ >= 0) {
                    uint8_t clr = 1u;
                    struct IspWorkerStateResp sresp{};
                    int src = ashare_worker_rpc_preemptible(
                        worker_sock_fd_, worker_seq_gen_,
                        DIJUN_ISP_WKR_OP_STOP_STREAM, &clr, sizeof(clr),
                        nullptr, 0u, &sresp, sizeof(sresp),
                        25, false, -1, nullptr, nullptr, 0u);
                    if (src == 0 && sresp.rc == 0 && sresp.hw_diag.stream_configured == 0u) {
                        hw_stopped = true;
                        worker_last_hw_diag_ = sresp.hw_diag;
                    } else {
                        (void)ashare_force_sigkill_and_reap_now(
                            worker_sock_fd_, worker_pid_, worker_reap_pending_pid_,
                            worker_reap_pending_since_ms_, worker_reap_timeouts_,
                            worker_reprobe_mu_, worker_state_, worker_ondemand_attempt_active_);
                        CloseAndReapIspWorker(true, nullptr, nullptr);
                        hw_stopped = (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1 && worker_sock_fd_ < 0);
                        force_reaped = hw_stopped;
                    }
                } else if (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1) {
                    hw_stopped = true;
                } else {
                    (void)ashare_force_sigkill_and_reap_now(
                        worker_sock_fd_, worker_pid_, worker_reap_pending_pid_,
                        worker_reap_pending_since_ms_, worker_reap_timeouts_,
                        worker_reprobe_mu_, worker_state_, worker_ondemand_attempt_active_);
                    CloseAndReapIspWorker(true, nullptr, nullptr);
                    hw_stopped = (worker_pid_ <= 0 && worker_reap_pending_pid_ <= 1 && worker_sock_fd_ < 0);
                    force_reaped = hw_stopped;
                }
                worker_stream_configured_ = false;
                worker_session_touched_ = false;
                worker_active_hal_opmode_ = -1;
            } else {
                SyncAsyncProbeCompletion();
                if (!async_probe_requested_ || hal_published_) {
                    bool ds_running = false, ds_ok = false, ds_perm_fail = false;
                    (void)ashare_direct_stop_poll_nonblock(this, &ds_running, &ds_ok, &ds_perm_fail);
                    if (ds_running) {
                        /* Background direct StopStream is still draining; keep fail-closed & avoid blocking RunLoop */
                        hw_stopped = false;
                        ashare.hw_active = true;
                        ashare.release_failed = true;
                        ashare_lease_set(this, ashare);
                        goto ashare_wd_done;
                    } else if (ds_ok) {
                        hw_stopped = true;
                    } else if (ds_perm_fail && ashare.release_failed) {
                        /* Permanent teardown failure already observed; stay fail-closed without spinning */
                        goto ashare_wd_done;
                    } else {
                        bool td_to = false;
                        hw_stopped = ashare_stop_direct_hw_bounded(
                            this, hal_bridge_, kAShareDirectReleaseMs, &td_to);
                    }
                } else {
                    hw_stopped = true;
                }
            }
            if (hw_stopped) {
                ashare.hw_active = false;
                ashare.release_failed = false;
                ashare.last_frame_ms = 0ULL;
                ashare_lease_set(this, ashare);
                Os4HalBridge::WriteDiagLine(
                    "%s: reason=idle_timeout",
                    force_reaped ? "ashare_idle_hw_force_reaped" : "ashare_idle_hw_released");
            } else {
                ashare.hw_active = true;
                ashare.release_failed = true;
                ashare_lease_set(this, ashare);
                Os4HalBridge::WriteDiagLine("ashare_idle_hw_release_failed: reason=idle_timeout");
            }
        ashare_wd_done:;
        }
    }
    if (preempt_pending_ && pending_cfd_ >= 0 && monotonic_ms() >= preempt_deadline_ms_) {
        CamActiveHandoverGuard delayed_handover;
        if (owner_state_active_) {
            delayed_handover.Arm(this);
        }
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

static pthread_mutex_t g_cam_sock_umask_mu = PTHREAD_MUTEX_INITIALIZER;
static constexpr gid_t kCamSockGroupSystem = 1000u; /* shared by xring_cam_host, CameraDaemon, camera_service, anco_viewport, hald8_color_arbiter */

/* Atomically create a 0660 root:system AF_UNIX SOCK_SEQPACKET listener before listen():
 *   - Mutex-serialized umask(0077) avoids transient 0666/world exposure without affecting mkdir() S_IXUSR.
 *   - lstat() pins S_ISSOCK + bound_ino before optional lchown(0, 1000) and chmod(0660) (zero fchmod).
 *   - Secondary lstat() verifies inode identity and exact 0660 mode prior to listen(). */
static bool bind_and_harden_cam_socket(int fd, const char *sock_path, const struct sockaddr_un &addr, int backlog)
{
    pthread_mutex_lock(&g_cam_sock_umask_mu);
    const mode_t old_um = umask(0077);
    const int brc = bind(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr));
    const int berr = errno;
    (void)umask(old_um);
    pthread_mutex_unlock(&g_cam_sock_umask_mu);
    if (brc != 0) {
        Os4HalBridge::WriteHostEventLine("socket_prepare: bind failed path=%s errno=%d", sock_path, berr);
        return false;
    }

    struct stat bst{};
    if (lstat(sock_path, &bst) != 0 || !S_ISSOCK(bst.st_mode)) {
        Os4HalBridge::WriteHostEventLine("socket_prepare: post_bind_lstat_fail path=%s errno=%d", sock_path, errno);
        (void)unlink(sock_path);
        return false;
    }
    const ino_t bound_ino = bst.st_ino;

    if (geteuid() == 0 && (bst.st_uid != 0 || bst.st_gid != kCamSockGroupSystem)) {
        if (lchown(sock_path, 0, kCamSockGroupSystem) != 0) {
            Os4HalBridge::WriteHostEventLine(
                "socket_prepare: lchown_fail path=%s target_gid=%u errno=%d",
                sock_path, static_cast<unsigned>(kCamSockGroupSystem), errno);
        }
    }

    errno = 0;
    if (((bst.st_mode & 07777) != 0660 && chmod(sock_path, 0660) != 0) ||
        lstat(sock_path, &bst) != 0 ||
        !S_ISSOCK(bst.st_mode) ||
        bst.st_ino != bound_ino ||
        (bst.st_mode & 07777) != 0660) {
        Os4HalBridge::WriteHostEventLine(
            "socket_prepare: chmod_0660_verify_fail path=%s mode=0%o errno=%d",
            sock_path, static_cast<unsigned>(bst.st_mode & 07777), errno);
        (void)unlink(sock_path);
        return false;
    }

    if (listen(fd, backlog) != 0) {
        Os4HalBridge::WriteHostEventLine("socket_prepare: listen failed path=%s errno=%d", sock_path, errno);
        (void)unlink(sock_path);
        return false;
    }
    return true;
}

int DijunCamServerCore::RunLoop(const char *sock_path, bool allow_self_uid, volatile sig_atomic_t *stop_flag)
{
    if (!sock_path || !sock_path[0]) {
        sock_path = DIJUN_CAM_SOCKET_PATH;
    }

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return 1;
    }

    /* P1 Single-Instance flock Guard:
     * Acquire non-blocking exclusive flock BEFORE unlinking or binding cam.v1 / camera_borrow.sock
     * so transient duplicate spawns cleanly exit 0 without unlinking live sockets! */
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
            Os4HalBridge::WriteHostEventLine(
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

    /* 安全清理残余死 socket（仅当 lstat 确认为 S_ISSOCK 时 unlink，防误删常规文件/目录） */
    struct stat stale_st{};
    if (lstat(sock_path, &stale_st) == 0) {
        if (S_ISSOCK(stale_st.st_mode)) {
            int urc = unlink(sock_path);
            Os4HalBridge::WriteDiagLine(
                "socket_prepare: stale_socket_unlinked path=%s rc=%d errno=%d",
                sock_path, urc, (urc == 0) ? 0 : errno);
        } else {
            Os4HalBridge::WriteHostEventLine(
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

    /* Clear any stale camera_active.state left by a prior SIGKILL only AFTER holding flock
     * AND successfully binding/listening on sock_path so failed launches never clobber "1\n". */
    ResetCameraActiveRefs(true);

    /* P1-CAM-BORROW-SOCK-DEFAULT:
     * Hard-default DIJUN_CAMERA_BORROW_SOCK to /dev/unix/socket/dijun/camera_borrow.sock
     * (or <dir>/camera_borrow.sock when sock_path ends with /cam.v1, or <sock_path>.borrow)
     * without requiring any environment variable! */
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
            if (bind_and_harden_cam_socket(bfd, borrow_sock_path, baddr, 4)) {
                borrow_listen_fd = bfd;
                Os4HalBridge::WriteDiagLine("socket_prepare: borrow_socket_ready path=%s mode=0660", borrow_sock_path);
            } else {
                close(bfd);
                borrow_sock_path[0] = '\0';
            }
        }
    }

    pthread_mutex_lock(&worker_reprobe_mu_);
    runloop_active_ = true;
    runloop_tid_ = pthread_self();
    pending_async_reprobe_trigger_ = 0u;
    pthread_mutex_unlock(&worker_reprobe_mu_);

    /* Spawn isolated xring_isp_worker (or legacy async preflight) AFTER sockets are bound & listening. */
    if (isolated_worker_mode_) {
        (void)EnsureIspWorkerStarted();
    } else {
        StartAsyncHalProbeIfNeeded(listen_fd);
    }

    const uid_t uid_allowlist[4] = {0u, 1013u, 1047u, 3028u};
    int clients[kMaxClients];
    for (size_t i = 0; i < kMaxClients; ++i) {
        clients[i] = -1;
    }
    ashare_set_runloop_watch(this, listen_fd, clients, kMaxClients);

    uint8_t payload[4096];
    while (!stop_flag || !__atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) {
        if (isolated_worker_mode_) {
            PumpIspWorkerEvents(0);
        } else {
            SyncAsyncProbeCompletion();
        }
        TickWatchdog(clients);

        struct pollfd pfds[5 + kMaxClients];
        pfds[0].fd = listen_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        for (size_t i = 0; i < kMaxClients; ++i) {
            pfds[1 + i].fd = clients[i];
            pfds[1 + i].events = (clients[i] >= 0) ? POLLIN : 0;
            pfds[1 + i].revents = 0;
        }
        int wfd = __atomic_load_n(&probe_wake_fd_, __ATOMIC_ACQUIRE);
        pfds[1 + kMaxClients].fd = (!isolated_worker_mode_ && wfd >= 0 && !hal_published_) ? wfd : -1;
        pfds[1 + kMaxClients].events = (pfds[1 + kMaxClients].fd >= 0) ? POLLIN : 0;
        pfds[1 + kMaxClients].revents = 0;

        pfds[2 + kMaxClients].fd = (!isolated_worker_mode_ && preflight_state_ == 1 && preflight_pipe_fd_ >= 0) ? preflight_pipe_fd_ : -1;
        pfds[2 + kMaxClients].events = (pfds[2 + kMaxClients].fd >= 0) ? POLLIN : 0;
        pfds[2 + kMaxClients].revents = 0;

        pfds[3 + kMaxClients].fd = borrow_listen_fd;
        pfds[3 + kMaxClients].events = (borrow_listen_fd >= 0) ? POLLIN : 0;
        pfds[3 + kMaxClients].revents = 0;

        pfds[4 + kMaxClients].fd = (isolated_worker_mode_ && worker_sock_fd_ >= 0) ? worker_sock_fd_ : -1;
        pfds[4 + kMaxClients].events = (pfds[4 + kMaxClients].fd >= 0) ? POLLIN : 0;
        pfds[4 + kMaxClients].revents = 0;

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
        int pr = poll(pfds, 5 + kMaxClients, poll_to_ms);
        if (pr <= 0) {
            continue;
        }
        if (isolated_worker_mode_ && (pfds[4 + kMaxClients].revents & (POLLIN | POLLHUP | POLLERR))) {
            PumpIspWorkerEvents(0);
        }
        if (!isolated_worker_mode_ && (pfds[2 + kMaxClients].revents & (POLLIN | POLLHUP | POLLERR))) {
            SyncAsyncProbeCompletion();
        }
        if (!isolated_worker_mode_ && (pfds[1 + kMaxClients].revents & POLLIN)) {
            uint64_t val = 0;
            while (read(wfd, &val, sizeof(val)) > 0) {}
            SyncAsyncProbeCompletion();
        }

        auto accept_client_from = [&](int lfd) {
            int cfd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd >= 0) {
                uid_t peer_uid = 0;
                pid_t peer_pid = 0;
                if (lfd == listen_fd &&
                    dijun_sc_check_peercred(cfd, uid_allowlist, 4, allow_self_uid ? 1 : 0, &peer_uid, &peer_pid) != 0) {
                    close(cfd);
                } else {
                    bool placed = false;
                    for (size_t i = 0; i < kMaxClients; ++i) {
                        if (clients[i] < 0) {
                            clients[i] = cfd;
                            placed = true;
                            break;
                        }
                    }
                    if (!placed) {
                        close(cfd);
                    }
                }
            }
        };

        if (pfds[0].revents & POLLIN) {
            accept_client_from(listen_fd);
        }
        if (borrow_listen_fd >= 0 && (pfds[3 + kMaxClients].revents & POLLIN)) {
            accept_client_from(borrow_listen_fd);
        }

        for (size_t i = 0; i < kMaxClients; ++i) {
            int cfd = clients[i];
            if (cfd < 0) {
                continue;
            }
            if (pfds[1 + i].revents & (POLLHUP | POLLERR | POLLNVAL)) {
                OnClientClosed(cfd, clients);
                close(cfd);
                clients[i] = -1;
                continue;
            }
            if (pfds[1 + i].revents & POLLIN) {
                struct dijun_sc_hdr40 hdr{};
                int rx_fds[DIJUN_SC_MAX_FDS];
                int rc = dijun_sc_recv(cfd, &hdr, payload, sizeof(payload), rx_fds, nullptr);
                if (rc == 0) {
                    HandleFrame(cfd, clients, hdr, payload, rx_fds);
                } else if (rc != -EAGAIN && rc != -EINTR) {
                    OnClientClosed(cfd, clients);
                    close(cfd);
                    clients[i] = -1;
                }
            }
        }
    }

    ashare_set_runloop_watch(this, -1, nullptr, 0u);
    pthread_mutex_lock(&worker_reprobe_mu_);
    runloop_active_ = false;
    pending_async_reprobe_trigger_ = 0u;
    pthread_mutex_unlock(&worker_reprobe_mu_);

    for (size_t i = 0; i < kMaxClients; ++i) {
        if (clients[i] >= 0) {
            OnClientClosed(clients[i], clients);
            close(clients[i]);
            clients[i] = -1;
        }
    }
    (void)ClearAllShareClientsLocked();
    ashare_lease_erase(this);
    owner_state_active_ = false;
    if (borrow_listen_fd >= 0) {
        close(borrow_listen_fd);
        if (borrow_sock_path[0]) {
            (void)unlink(borrow_sock_path);
        }
    }
    close(listen_fd);
    (void)unlink(sock_path);
    if (isolated_worker_mode_) {
        CloseAndReapIspWorker(true, nullptr, nullptr);
    } else {
        CleanupPreflightChild();
        JoinOrDetachAsyncProbe(stop_flag && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE));
    }
    ResetCameraActiveRefs(true);
    if (isolated_worker_mode_) {
        MaybeCleanupTofWhenAllSessionsIdle("server_shutdown_post_worker_reap");
    }
    if (probe_wake_fd_ >= 0) {
        close(probe_wake_fd_);
        probe_wake_fd_ = -1;
    }
    if (lock_fd >= 0) {
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
    }
    return 0;
}
