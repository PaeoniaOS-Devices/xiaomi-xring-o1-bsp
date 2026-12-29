/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * b000046-r3 Track 4 Unit & Integration Gate (4-Fix Hardening + Anti-Regression)
 *
 * Covers:
 *   T1 (P0-A): 50MP HIGH-RES (mode=14, 8192x6144)
 *     - T1A: ShouldUseHighResGpmSafeFallback pure logic + mutation counter-proofs
 *     - T1B: highres_gpm_upscale_supported=false preflight -> zero 8192x6144 GPM
 *            crash, safe 4096x3072 HW JPEG on sid=0 (0x9002) & sid=4 (0x0000 in==out)
 *     - T1C: L10316 0x0000 NORMAL 50MP -EPIPE reconnect + reconfigure + retry
 *            recovery (Direct + HBM), latch persistence, FormatDiagSummary r3_cam
 *     - T1D: Opt-in 0x9004 omits com.xiaomi.camera.sdk.enabled (0x9002 retains it)
 *   T2 (P0-B): SlowMo 1080p@120fps HFR
 *     - T2A: 0x0001 VIDEO stream format == 0x22 (RciStreamIntentVideo), >=10 VIDEO
 *            pool slots, complete 3A req[0] metadata
 *     - T2B: Pipelined 2x4-frame double-buffered HFR overlap (Direct + HBM split
 *            callbacks + TSan concurrent callback thread) -> preview_pipe NEVER
 *            drains to 0, zero HBM exhaustion, zero DMA races, zero leaks
 *     - T2C: CamBackendRouter stale fps_max=30 -> 120fps promotion + 5-EIO
 *            fallback onto 8-slot async-pipelined 0x8004@60fps (never 32fps)
 *   T3 (P0-C): SuperNight (NIGHT, mode=4)
 *     - T3A: Timeout hierarchy invariant (6000+1500+3500 <= 12000 < 14500) +
 *            counter-proof rejecting old inverted 12000 > 10500 config
 *     - T3B: SuperNight Darkroom stall (-ETIMEDOUT) -> DIJUN_AIDL_TX_SESS_FLUSH ->
 *            clean 0x9002 retry with explicit supernight.mode=0 & enabled=0 (Direct + HBM)
 *     - T3C: Flush -EPIPE -> reconnect + reconfigure 0x9002 + clean retry OK
 *     - T3D: Double stall -> bounded error return, zero hang, zero inflight/FD leak
 *   T4 (P1-D + Zero-Regression Guards):
 *     - 0x8004 1080p60/4K60 8-slot VIDEO pool + pipe_target=4 + WriteDiagFile
 *       180-frame throttling; regular rear photo, 5x macro, front camera, A10
 *       ReleaseIdleLease zero-resident teardown; GLOBAL fd_delta == 0.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cam_backend_router.h"
#include "cam_client_session.h"
#include "cam_hal_types.h"
#include "cam_hfr_slmt_pipeline.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"
#include "os4_aidl_hal_backend.h"

#include <atomic>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "dijun_camera_daemon.cpp"

#ifndef SYS_memfd_create
#define SYS_memfd_create 319
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace {

int g_pass = 0;
int g_fail = 0;

#define TCHECK(cond, msg)                                                      \
    do {                                                                       \
        if (cond) {                                                            \
            ++g_pass;                                                          \
        } else {                                                               \
            ++g_fail;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    while (struct dirent *de = readdir(d)) {
        if (de->d_name[0] == '.') continue;
        ++cnt;
    }
    closedir(d);
    return cnt;
}

int make_memfd_sized(const char *name, size_t bytes)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    if (fd < 0) return -1;
    if (ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

void write_valid_jpeg_blob_to_fd(int fd, uint32_t w, uint32_t h)
{
    if (fd < 0) return;
    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size < 128) return;
    const size_t sz = static_cast<size_t>(st.st_size);
    void *mp = mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mp == MAP_FAILED) return;
    uint8_t *p = static_cast<uint8_t *>(mp);
    memset(p, 0, sz);

    /* Minimal valid JFIF + SOF0(w, h) + SOS + EOI + Android CameraBlob(0x00FF) trailer */
    size_t pos = 0u;
    p[pos++] = 0xFFu; p[pos++] = 0xD8u; /* SOI */
    /* APP0 JFIF */
    p[pos++] = 0xFFu; p[pos++] = 0xE0u;
    p[pos++] = 0x00u; p[pos++] = 0x10u;
    memcpy(p + pos, "JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00", 14u);
    pos += 14u;
    /* DQT */
    p[pos++] = 0xFFu; p[pos++] = 0xDBu;
    p[pos++] = 0x00u; p[pos++] = 0x43u;
    p[pos++] = 0x00u;
    for (int i = 0; i < 64; ++i) p[pos++] = 16u;
    /* SOF0 */
    p[pos++] = 0xFFu; p[pos++] = 0xC0u;
    p[pos++] = 0x00u; p[pos++] = 0x0Bu;
    p[pos++] = 0x08u;
    p[pos++] = static_cast<uint8_t>((h >> 8) & 0xFFu);
    p[pos++] = static_cast<uint8_t>(h & 0xFFu);
    p[pos++] = static_cast<uint8_t>((w >> 8) & 0xFFu);
    p[pos++] = static_cast<uint8_t>(w & 0xFFu);
    p[pos++] = 0x01u; p[pos++] = 0x01u; p[pos++] = 0x11u; p[pos++] = 0x00u;
    /* SOS + >=1024B entropy (matching ValidateJpegStructureAndSof photo floor) + EOI */
    p[pos++] = 0xFFu; p[pos++] = 0xDAu;
    p[pos++] = 0x00u; p[pos++] = 0x08u;
    p[pos++] = 0x01u; p[pos++] = 0x01u; p[pos++] = 0x00u;
    p[pos++] = 0x00u; p[pos++] = 0x3Fu; p[pos++] = 0x00u;
    for (int i = 0; i < 1200; ++i) p[pos++] = static_cast<uint8_t>(0x10u + (i & 0x1Fu));
    p[pos++] = 0xFFu; p[pos++] = 0xD9u; /* EOI */

    if (sz >= pos + 8u) {
        const uint32_t blob_id = 0x00FFu;
        const uint32_t blob_sz = static_cast<uint32_t>(pos);
        memcpy(p + sz - 8u, &blob_id, 4u);
        memcpy(p + sz - 4u, &blob_sz, 4u);
    }
    munmap(mp, sz);
}

void write_nv12_pattern_to_fd(int fd, uint32_t w, uint32_t h, uint8_t tag)
{
    if (fd < 0) return;
    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size < 64) return;
    const size_t sz = static_cast<size_t>(st.st_size);
    const size_t need = static_cast<size_t>(w) * static_cast<size_t>(h) * 3u / 2u;
    const size_t map_sz = (sz < need) ? sz : need;
    void *mp = mmap(nullptr, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mp == MAP_FAILED) return;
    uint8_t *p = static_cast<uint8_t *>(mp);
    const size_t y_bytes = static_cast<size_t>(w) * static_cast<size_t>(h);
    const size_t cy = (y_bytes < map_sz) ? y_bytes : map_sz;
    for (size_t i = 0u; i < cy; i += 64u) {
        p[i] = static_cast<uint8_t>(0x30u + ((tag + (i >> 6)) & 0x5Fu));
    }
    if (map_sz > cy) {
        memset(p + cy, 0x80u, map_sz - cy);
    }
    munmap(mp, map_sz);
}

/* ==================== Full-Fidelity Mock AIDL Provider for b000046-r3 ==================== */

constexpr uint32_t kMockProvHandle     = 11u;
constexpr uint32_t kMockAllocHandle    = 12u;
constexpr uint32_t kMockPostProcHandle = 13u;
constexpr uint32_t kMockDevBase        = 100u;
constexpr uint32_t kMockSessBase       = 200u;

constexpr uint32_t kVtagRoleId     = 0x80000001u;
constexpr uint32_t kVtagAppModule  = 0x80000002u;
constexpr uint32_t kVtagSdkEnabled = 0x80000003u;
constexpr uint32_t kVtagHeicSnap   = 0x80000004u;
constexpr uint32_t kVtagMiviSnMode = 0x80000005u;
constexpr uint32_t kVtagSnEnabled  = 0x80000006u;
constexpr uint32_t kVtagRemosaic   = 0x80000007u;
constexpr uint32_t kVtagSessionOp  = 0x80000008u;

struct MockStreamRec {
    int32_t  id = 0;
    int32_t  w = 0;
    int32_t  h = 0;
    int32_t  fmt = 0;
    uint64_t usage = 0ULL;
    int32_t  buf_size = 0;
};

struct MockReqBufRec {
    int32_t sid = 0;
    int64_t bid = 0LL;
};

struct MockReqRec {
    uint32_t fn = 0u;
    std::vector<MockReqBufRec> bufs;
    bool     has_sdk_en = false;
    uint8_t  sdk_en = 0u;
    bool     has_sn_mode = false;
    uint8_t  sn_mode = 0u;
    bool     has_sn_en = false;
    uint8_t  sn_en = 0u;
    bool     has_app_mod = false;
    int32_t  app_mod = 0;
    bool     has_ae_antibanding = false;
    bool     has_zoom_ratio = false;
    bool     has_fps = false;
    int32_t  fps_min = 0;
    int32_t  fps_max = 0;
};

struct MockAllocSlot {
    int      fd = -1;
    int32_t  stream_id = 0;
    uint32_t w = 0u;
    uint32_t h = 0u;
    int32_t  fmt = 0;
    int64_t  bid = 0LL;
    bool     busy_in_hal = false;
};

struct R3MockProvider {
    Os4AidlHalBackend *backend = nullptr;
    std::mutex mu;

    /* Configuration flags */
    bool enable_hbm = false;
    bool strict_0x0001_video_fmt_0x22 = true; /* enforces OS4 GetStreamIntent 0x22+0x10000 */
    bool crash_normal_50mp_epipe = false;     /* simulates 3.4s EDR SIGABRT on 0x0000 8192x6144 */
    bool crash_0x9004_epipe = false;          /* simulates -EPIPE crash on opt-in 0x9004 SuperHD */
    bool stall_supernight_mode2 = false;      /* simulates SuperNight Darkroom hang (no callback) */
    bool stall_all_stills = false;            /* simulates both Stage-1 and Stage-2 stall */
    bool fail_flush_with_epipe = false;       /* simulates transport drop during FLUSH */
    bool fail_flush_with_etimedout = false;   /* simulates hung alive provider timing out FLUSH */
    std::atomic<bool> *external_wedged_flag = nullptr; /* cleared only by SOCK_SEQPACKET RECLAIM FORCE */
    uint32_t override_blob_sof_w = 0u;        /* forces unexpected SOF width on BLOB JPEGs when non-zero */
    uint32_t override_blob_sof_h = 0u;        /* forces unexpected SOF height on BLOB JPEGs when non-zero */
    bool fail_0x0001_with_eio = false;        /* simulates 0x0001 runtime NOTIFY error -> 5-EIO fallback */
    bool async_split_hfr_cb = false;          /* delivers HFR VIDEO & PREVIEW on background thread */
    bool keep_video_override_0x22 = false;    /* keeps HalStream.overrideFormat=0x22 on VIDEO */
    bool reject_video_0x22_alloc = false;     /* forces AllocateGrallocSlotIo 0x22->0x23 fallback on VIDEO */
    bool reject_hfr_overlap_with_eio = false; /* rejects overlapping 2nd HFR batch with -EIO */
    bool reject_hfr_overlap_with_epipe = false; /* drops transport on overlapping 2nd HFR batch */
    uint32_t partial_hfr_overlap_accept = 0u; /* if >0, overlap 2nd HFR batch returns num_proc=partial_hfr_overlap_accept */
    bool hold_preview_hbm_slots = false;      /* omits HFR PREVIEW split callback to hold HBM slots */
    bool crash_supernight_epipe = false;      /* simulates -EPIPE crash during SuperNight Stage-1 */

    /* Deterministic fake monotonic clock & deadline / TOCTOU instrumentation (P1-3) */
    bool use_fake_clock = false;
    std::atomic<uint64_t> fake_clock_us{10000000ULL};
    uint64_t fake_lease_advance_us = 0ULL;
    uint64_t fake_bg_svc_advance_us = 0ULL;
    uint64_t fake_postproc_iface_advance_us = 0ULL;
    uint64_t fake_discover_advance_us = 0ULL;
    uint64_t fake_last_cam_chars_advance_us = 0ULL;
    uint64_t fake_proc_req_advance_us = 0ULL;
    uint64_t fake_flush_advance_us = 0ULL;
    uint64_t fake_reconfig_advance_us = 0ULL;
    bool provide_postproc_svc = false;
    bool skip_initial_pool_alloc_for_still = false;
    bool fail_alloc_with_etimedout = false;
    bool stall_preview_frames = false;
    bool deliver_unsignaled_release_fence = false;
    bool enforce_fake_tx_timeout = false;
    bool record_init_tx_overrides = false;
    bool invalidate_session_after_first_proc_req = false;
    bool set_dead_after_first_proc_req = false;
    std::atomic<uint32_t> last_flush_seen_override_ms{0u};
    std::atomic<bool> *block_pump_flag = nullptr;
    std::atomic<bool> *in_pump_flag = nullptr;
    std::atomic<bool> *block_check_prov_flag = nullptr;
    std::atomic<bool> *entered_check_prov_flag = nullptr;
    std::atomic<bool> *release_check_prov_flag = nullptr;
    std::atomic<uint32_t> check_provider_svc_calls{0u};
    std::atomic<uint32_t> probe_postproc_svc_calls{0u};
    std::atomic<uint32_t> postproc_close_calls{0u};
    std::atomic<uint32_t> get_cam_dev_calls{0u};
    std::atomic<uint32_t> alloc_still_calls{0u};
    std::atomic<uint64_t> alloc_seen_deadline_us{0ULL};
    std::atomic<uint32_t> alloc_seen_override_ms{0u};
    std::atomic<uint32_t> zero_override_violations{0u};
    std::atomic<uint32_t> init_tx_observed{0u};
    std::vector<uint32_t> observed_init_overrides;

    /* Runtime state & telemetry */
    uint32_t next_sess_handle = kMockSessBase;
    uint32_t active_dev_cam_num = 0u;
    uint32_t active_sess_handle = 0u;
    uint32_t active_op_mode = 0u;
    uint64_t dev_cb_ptr = 0ULL;
    uint64_t dev_cb_cookie = 0ULL;

    std::vector<MockStreamRec> last_streams;
    std::vector<MockReqRec>    all_reqs;
    std::vector<MockAllocSlot> alloc_slots;
    std::vector<std::pair<int32_t, uint64_t>> video_alloc_attempts;

    bool     last_sess_has_sdk_en = false;
    uint8_t  last_sess_sdk_en = 0u;
    bool     last_sess_has_remosaic = false;
    uint8_t  last_sess_remosaic = 0u;
    int32_t  last_sess_app_mod = 0;
    int32_t  last_sess_fps[2] = {0, 0};

    std::atomic<uint32_t> cfg_count{0u};
    std::atomic<uint32_t> cfg_8192_count{0u};
    std::atomic<uint32_t> proc_req_txns{0u};
    std::atomic<uint32_t> flush_count{0u};
    std::atomic<uint32_t> normal_50mp_crash_count{0u};
    std::atomic<uint32_t> super_hd_0x9004_crash_count{0u};
    std::atomic<uint32_t> hbm_max_buf_exceeded{0u};
    std::atomic<uint32_t> dma_race_count{0u};
    std::atomic<uint32_t> lease_acquires{0u};
    std::atomic<uint32_t> lease_releases{0u};
    std::atomic<uint32_t> max_concurrent_hfr_inflight{0u};
    std::atomic<uint32_t> cur_hfr_inflight{0u};
    std::atomic<uint32_t> hfr_overlap_reject_count{0u};
    std::atomic<uint32_t> sess_close_while_wedged{0u};

    /* Background callback queue for TSan concurrent split-callback tests */
    struct PendingCb {
        uint32_t fn = 0u;
        int32_t  sid = 0;
        int64_t  bid = 0LL;
        int32_t  err_code = 0;
        uint32_t delay_us = 0u;
    };
    std::vector<PendingCb> cb_queue;
    std::atomic<bool> cb_stop{false};
    std::thread cb_thread;

    ~R3MockProvider()
    {
        StopCbThread();
        ClearAllocSlots();
    }

    void StartCbThread()
    {
        cb_stop.store(false, std::memory_order_release);
        cb_thread = std::thread([this]() {
            while (!cb_stop.load(std::memory_order_acquire)) {
                PendingCb item{};
                bool have = false;
                {
                    std::lock_guard<std::mutex> lk(mu);
                    if (!cb_queue.empty()) {
                        item = cb_queue.front();
                        cb_queue.erase(cb_queue.begin());
                        have = true;
                    }
                }
                if (!have) {
                    struct timespec ts{0, 500000L};
                    nanosleep(&ts, nullptr);
                    continue;
                }
                if (item.delay_us > 0u) {
                    struct timespec ts{0, static_cast<long>(item.delay_us) * 1000L};
                    nanosleep(&ts, nullptr);
                }
                DeliverOneResult(item.fn, item.sid, item.bid, item.err_code);
            }
        });
    }

    void StopCbThread()
    {
        cb_stop.store(true, std::memory_order_release);
        if (cb_thread.joinable()) {
            cb_thread.join();
        }
        std::lock_guard<std::mutex> lk(mu);
        cb_queue.clear();
    }

    void ClearAllocSlots()
    {
        std::lock_guard<std::mutex> lk(mu);
        for (auto &s : alloc_slots) {
            if (s.fd >= 0) close(s.fd);
            s.fd = -1;
        }
        alloc_slots.clear();
    }

    int64_t RequestHbmBuffer(int32_t sid, uint32_t w, uint32_t h, int32_t fmt, bool is_blob)
    {
        if (!backend || dev_cb_ptr == 0ULL) return 0LL;
        uint8_t req_b[512]{}, rep_b[4096]{};
        struct dijun_aidl_parcel_buf hreq{}, hrep{};
        dijun_aidl_parcel_init(&hreq, req_b, sizeof(req_b));
        dijun_aidl_parcel_init(&hrep, rep_b, sizeof(rep_b));
        dijun_aidl_parcel_write_interface_token(&hreq, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&hreq, 1); /* 1 BufferRequest */
        dijun_aidl_parcel_write_i32(&hreq, 1);
        size_t sp = 0u;
        dijun_aidl_parcel_begin_parcelable(&hreq, &sp);
        dijun_aidl_parcel_write_i32(&hreq, sid);
        dijun_aidl_parcel_write_i32(&hreq, 1);
        dijun_aidl_parcel_end_parcelable(&hreq, sp);
        dijun_aidl_parcel_write_i32(&hreq, 1);

        int rc = backend->HandleCallbackTransaction(
            DIJUN_AIDL_TX_CB_REQ_BUFFERS, &hreq, &hrep);
        if (rc != 0) {
            hbm_max_buf_exceeded.fetch_add(1u);
            return 0LL;
        }
        int32_t exc = 0, serr = 0, req_status = -1, arr_cnt = 0;
        if (!dijun_aidl_parcel_read_status_header(&hrep, &exc, &serr) || exc != 0 ||
            !dijun_aidl_parcel_read_i32(&hrep, &req_status) || req_status != 0 ||
            !dijun_aidl_parcel_read_i32(&hrep, &arr_cnt) || arr_cnt < 1) {
            hbm_max_buf_exceeded.fetch_add(1u);
            return 0LL;
        }
        int32_t present = 0;
        size_t end_sbr = 0u;
        int32_t r_sid = 0, union_pres = 0, val_tag = -1;
        if (!dijun_aidl_parcel_read_i32(&hrep, &present) || present == 0 ||
            !dijun_aidl_parcel_begin_read_parcelable(&hrep, &end_sbr) ||
            !dijun_aidl_parcel_read_i32(&hrep, &r_sid) ||
            !dijun_aidl_parcel_read_i32(&hrep, &union_pres) || union_pres == 0 ||
            !dijun_aidl_parcel_read_i32(&hrep, &val_tag)) {
            hbm_max_buf_exceeded.fetch_add(1u);
            return 0LL;
        }
        if (val_tag != 1) {
            hbm_max_buf_exceeded.fetch_add(1u);
            return 0LL;
        }
        int32_t bcnt = 0;
        if (!dijun_aidl_parcel_read_i32(&hrep, &bcnt) || bcnt < 1) {
            hbm_max_buf_exceeded.fetch_add(1u);
            return 0LL;
        }
        int32_t bp = 0;
        size_t end_sb = 0u;
        int32_t b_sid = 0;
        int64_t bid = 0LL;
        if (!dijun_aidl_parcel_read_i32(&hrep, &bp) || bp == 0 ||
            !dijun_aidl_parcel_begin_read_parcelable(&hrep, &end_sb) ||
            !dijun_aidl_parcel_read_i32(&hrep, &b_sid) ||
            !dijun_aidl_parcel_read_i64(&hrep, &bid)) {
            hbm_max_buf_exceeded.fetch_add(1u);
            return 0LL;
        }
        /* Write real pixel/JPEG payload into matching alloc slot fd */
        int target_fd = -1;
        {
            std::lock_guard<std::mutex> lk(mu);
            /* Match bid or first slot of matching stream_id */
            for (auto &sl : alloc_slots) {
                if (sl.bid == bid && sl.fd >= 0) {
                    target_fd = sl.fd;
                    break;
                }
            }
            if (target_fd < 0) {
                /* Bind bid to next unbound slot of matching stream_id */
                for (auto &sl : alloc_slots) {
                    if (sl.stream_id == sid && sl.bid == 0LL && sl.fd >= 0) {
                        sl.bid = bid;
                        target_fd = sl.fd;
                        break;
                    }
                }
            }
            if (target_fd < 0) {
                for (auto &sl : alloc_slots) {
                    if (sl.stream_id == sid && sl.fd >= 0) {
                        target_fd = sl.fd;
                        break;
                    }
                }
            }
        }
        /* Note: HandleCallbackTransaction (3-arg test helper) writes live pool fds without
         * dup'ing into hrep.fds[], so mock MUST NOT close hrep.fds[]! */
        if (target_fd >= 0) {
            if (is_blob || fmt == DIJUN_HAL_PIXEL_FMT_BLOB) {
                const uint32_t jw = (override_blob_sof_w > 0u) ? override_blob_sof_w : w;
                const uint32_t jh = (override_blob_sof_h > 0u) ? override_blob_sof_h : h;
                write_valid_jpeg_blob_to_fd(target_fd, jw, jh);
            } else {
                write_nv12_pattern_to_fd(target_fd, w, h, static_cast<uint8_t>(bid & 0xFF));
            }
        }
        return bid;
    }

    void DeliverOneResult(uint32_t fn, int32_t sid, int64_t bid, int32_t err_code, int rel_fence_fd = -1)
    {
        if (!backend || dev_cb_ptr == 0ULL) return;
        uint8_t cb_b[2048]{}, rep_b[256]{};
        struct dijun_aidl_parcel_buf in{}, out{};
        dijun_aidl_parcel_init(&in, cb_b, sizeof(cb_b));
        dijun_aidl_parcel_init(&out, rep_b, sizeof(rep_b));

        if (err_code != 0) {
            /* NOTIFY error: cnt(1) -> present(1) -> utag(0=ERROR) -> sub_present(1) -> ErrorMsg */
            dijun_aidl_parcel_write_interface_token(&in, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&in, 1); /* 1 NotifyMsg */
            dijun_aidl_parcel_write_i32(&in, 1); /* NotifyMsg present */
            dijun_aidl_parcel_write_i32(&in, 0); /* union tag: 0=ERROR */
            dijun_aidl_parcel_write_i32(&in, 1); /* non-null ErrorMsg */
            size_t esp = 0u;
            dijun_aidl_parcel_begin_parcelable(&in, &esp);
            dijun_aidl_parcel_write_i32(&in, static_cast<int32_t>(fn));
            dijun_aidl_parcel_write_i32(&in, sid);
            dijun_aidl_parcel_write_i32(&in, err_code);
            dijun_aidl_parcel_end_parcelable(&in, esp);
            (void)backend->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_NOTIFY, &in, &out);
        } else {
            /* PROCESS_CAPTURE_RESULT delivering output buffer */
            dijun_aidl_parcel_write_interface_token(&in, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&in, 1); /* 1 CaptureResult */
            dijun_aidl_parcel_write_i32(&in, 1); /* non-null */
            size_t rsp = 0u;
            dijun_aidl_parcel_begin_parcelable(&in, &rsp);
            dijun_aidl_parcel_write_i32(&in, static_cast<int32_t>(fn));
            dijun_aidl_parcel_write_i64(&in, 0LL); /* fmqResultSize */
            dijun_aidl_parcel_write_i32(&in, 1);   /* CameraMetadata */
            size_t msp = 0u;
            dijun_aidl_parcel_begin_parcelable(&in, &msp);
            dijun_aidl_parcel_write_byte_array(&in, nullptr, 0u);
            dijun_aidl_parcel_end_parcelable(&in, msp);
            /* outputBuffers[1] */
            dijun_aidl_parcel_write_i32(&in, 1);
            dijun_aidl_parcel_write_i32(&in, 1);
            size_t bsp = 0u;
            dijun_aidl_parcel_begin_parcelable(&in, &bsp);
            dijun_aidl_parcel_write_i32(&in, sid);
            dijun_aidl_parcel_write_i64(&in, bid);
            dijun_aidl_parcel_write_i32(&in, 1); /* buffer handle */
            size_t hsp = 0u;
            dijun_aidl_parcel_begin_parcelable(&in, &hsp);
            dijun_aidl_parcel_write_i32(&in, 0);
            dijun_aidl_parcel_write_i32(&in, 0);
            dijun_aidl_parcel_end_parcelable(&in, hsp);
            dijun_aidl_parcel_write_i32(&in, 0); /* BufferStatus::OK */
            /* acquireFence */
            dijun_aidl_parcel_write_i32(&in, 1);
            size_t f1 = 0u;
            dijun_aidl_parcel_begin_parcelable(&in, &f1);
            dijun_aidl_parcel_write_i32(&in, 0);
            dijun_aidl_parcel_write_i32(&in, 0);
            dijun_aidl_parcel_end_parcelable(&in, f1);
            /* releaseFence */
            dijun_aidl_parcel_write_i32(&in, 1);
            size_t f2 = 0u;
            dijun_aidl_parcel_begin_parcelable(&in, &f2);
            if (rel_fence_fd >= 0) {
                dijun_aidl_parcel_write_i32(&in, 1);
                dijun_aidl_parcel_write_pfd(&in, rel_fence_fd);
                dijun_aidl_parcel_write_i32(&in, 0);
            } else {
                dijun_aidl_parcel_write_i32(&in, 0);
                dijun_aidl_parcel_write_i32(&in, 0);
            }
            dijun_aidl_parcel_end_parcelable(&in, f2);
            dijun_aidl_parcel_end_parcelable(&in, bsp);
            /* inputBuffer (empty) */
            dijun_aidl_parcel_write_i32(&in, 1);
            size_t isp = 0u;
            dijun_aidl_parcel_begin_parcelable(&in, &isp);
            dijun_aidl_parcel_write_i32(&in, -1);
            dijun_aidl_parcel_write_i64(&in, 0LL);
            dijun_aidl_parcel_write_i32(&in, 0);
            dijun_aidl_parcel_write_i32(&in, 0);
            dijun_aidl_parcel_write_i32(&in, 0);
            dijun_aidl_parcel_write_i32(&in, 0);
            dijun_aidl_parcel_end_parcelable(&in, isp);
            dijun_aidl_parcel_write_i32(&in, 1); /* partialResult */
            dijun_aidl_parcel_write_i32(&in, 0); /* physicalCameraMetadata */
            dijun_aidl_parcel_end_parcelable(&in, rsp);

            (void)backend->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &in, &out);
        }
        if (sid == DIJUN_AIDL_STREAM_VIDEO && cur_hfr_inflight.load() > 0u) {
            cur_hfr_inflight.fetch_sub(1u);
        }
        if (bid != 0LL) {
            std::lock_guard<std::mutex> lk(mu);
            for (auto &sl : alloc_slots) {
                if (sl.bid == bid) sl.busy_in_hal = false;
            }
        }
    }

    static bool skip_native_handle(struct dijun_aidl_parcel_buf *p)
    {
        int32_t pres = 0;
        if (!dijun_aidl_parcel_read_i32(p, &pres)) return false;
        if (pres == 0) return true;
        size_t end_pos = 0u;
        if (!dijun_aidl_parcel_begin_read_parcelable(p, &end_pos)) return false;
        return dijun_aidl_parcel_end_read_parcelable(p, end_pos);
    }

    static bool read_camera_metadata_blob(struct dijun_aidl_parcel_buf *p, std::vector<uint8_t> *out)
    {
        out->clear();
        int32_t pres = 0;
        if (!dijun_aidl_parcel_read_i32(p, &pres)) return false;
        if (pres == 0) return true;
        size_t end_pos = 0u;
        if (!dijun_aidl_parcel_begin_read_parcelable(p, &end_pos)) return false;
        uint8_t tmp[4096];
        size_t got = 0u;
        if (!dijun_aidl_parcel_read_byte_array(p, tmp, sizeof(tmp), &got)) return false;
        out->assign(tmp, tmp + got);
        return dijun_aidl_parcel_end_read_parcelable(p, end_pos);
    }

    static bool read_stream_buffer_id(struct dijun_aidl_parcel_buf *p, int32_t *out_sid, int64_t *out_bid)
    {
        int32_t pres = 0;
        if (!dijun_aidl_parcel_read_i32(p, &pres)) return false;
        if (pres == 0) return true;
        size_t end_pos = 0u;
        if (!dijun_aidl_parcel_begin_read_parcelable(p, &end_pos)) return false;
        if (!dijun_aidl_parcel_read_i32(p, out_sid)) return false;
        if (!dijun_aidl_parcel_read_i64(p, out_bid)) return false;
        return dijun_aidl_parcel_end_read_parcelable(p, end_pos);
    }

    static int MockOpen(const char *, void *) { return 0; }
    static void MockClose(void *) {}
    static int MockAcquire(uint32_t, void *) { return 0; }
    static int MockRelease(uint32_t, void *) { return 0; }
    static int MockPump(uint32_t ms, void *ctx)
    {
        auto *m = static_cast<R3MockProvider *>(ctx);
        if (m && m->use_fake_clock) {
            const uint32_t step = (ms > 0u) ? ms : 1u;
            m->fake_clock_us.fetch_add(static_cast<uint64_t>(step) * 1000ULL, std::memory_order_acq_rel);
            return 0;
        }
        if (m && m->block_pump_flag && m->block_pump_flag->load(std::memory_order_acquire)) {
            if (m->in_pump_flag) m->in_pump_flag->store(true, std::memory_order_release);
            struct timespec ts{0, 5000000L};
            nanosleep(&ts, nullptr);
            return 0;
        }
        struct timespec ts{0, static_cast<long>((ms > 5u ? 5u : ms)) * 1000000L};
        nanosleep(&ts, nullptr);
        return 0;
    }
    static uint64_t MockNowUs(void *ctx)
    {
        auto *m = static_cast<R3MockProvider *>(ctx);
        if (m && m->use_fake_clock) {
            return m->fake_clock_us.load(std::memory_order_acquire);
        }
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000L);
    }

    static int MockLeaseReq(const char *, const char *cmd, char *rb, size_t rcap, uint32_t, void *ctx)
    {
        auto *m = static_cast<R3MockProvider *>(ctx);
        if (strncmp(cmd, "ACQUIRE", 7) == 0) {
            m->lease_acquires.fetch_add(1u);
            if (m->use_fake_clock && m->fake_lease_advance_us > 0ULL) {
                m->fake_clock_us.fetch_add(m->fake_lease_advance_us, std::memory_order_acq_rel);
            }
            snprintf(rb, rcap, "OK LEASE=4603 PID=4603");
            return 0;
        }
        if (strncmp(cmd, "RELEASE", 7) == 0) {
            m->lease_releases.fetch_add(1u);
            snprintf(rb, rcap, "OK RELEASED");
            return 0;
        }
        snprintf(rb, rcap, "OK");
        return 0;
    }

    static void WriteVendorTag(struct dijun_aidl_parcel_buf *rep, uint32_t id, const char *name, int32_t ty)
    {
        dijun_aidl_parcel_write_i32(rep, 1);
        size_t sp = 0u;
        dijun_aidl_parcel_begin_parcelable(rep, &sp);
        dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(id));
        dijun_aidl_parcel_write_string16(rep, name);
        dijun_aidl_parcel_write_i32(rep, ty);
        dijun_aidl_parcel_end_parcelable(rep, sp);
    }

    static void BuildCameraChars(uint32_t cam_num, bool hbm, uint8_t *out, size_t cap, size_t *out_len)
    {
        /* Camera map matching dijun:
         *  0 = logical rear SAT (role 60, physical 4/2/3 -> 0/2/3)
         *  1 = front (facing=0 front, role 1)
         *  2 = physical 0.6x UW (role 21)
         *  3 = physical 5x tele (role 23)
         *  4 = physical 1x 50MP wide (role 0) */
        const uint8_t facing = (cam_num == 1u) ? 0u : 1u; /* Android: 0=FRONT, 1=BACK */
        const uint8_t flash = (cam_num == 1u) ? 0u : 1u;
        const int32_t orient = (cam_num == 1u) ? 270 : 90;
        const float focal = (cam_num == 2u) ? 2.0f : ((cam_num == 3u) ? 22.0f : ((cam_num == 1u) ? 2.6f : 6.7f));
        const int32_t active_arr[4] = {0, 0, (cam_num == 4u) ? 8192 : 4096, (cam_num == 4u) ? 6144 : 3072};
        const int32_t max_jpg = (cam_num == 4u) ? (76 * 1024 * 1024) : (24 * 1024 * 1024);
        const uint8_t caps[2] = {0u, 11u /* LOGICAL_MULTI_CAMERA */};
        const char phys_str[] = "4\0" "2\0" "3";
        const uint8_t hbm_ver = 0u; /* HIDL_DEVICE_3_5 */
        const int32_t role_id = (cam_num == 0u) ? 60 : ((cam_num == 1u) ? 1 : ((cam_num == 2u) ? 21 : ((cam_num == 3u) ? 23 : 0)));

        uint32_t tags[12];
        uint8_t types[12];
        uint32_t counts[12];
        const void *datas[12];
        size_t n = 0u;
        auto add = [&](uint32_t t, uint8_t ty, uint32_t c, const void *d) {
            tags[n] = t; types[n] = ty; counts[n] = c; datas[n] = d; ++n;
        };
        add(DIJUN_ANDROID_FLASH_INFO_AVAILABLE, 0u, 1u, &flash);
        add(DIJUN_ANDROID_JPEG_MAX_SIZE, 1u, 1u, &max_jpg);
        add(DIJUN_ANDROID_LENS_FACING, 0u, 1u, &facing);
        add(DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS, 2u, 1u, &focal);
        add(DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES, 0u, (cam_num == 0u) ? 2u : 1u, caps);
        add(DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE, 1u, 4u, active_arr);
        add(DIJUN_ANDROID_SENSOR_ORIENTATION, 1u, 1u, &orient);
        if (cam_num == 0u) {
            add(DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS, 0u, sizeof(phys_str), phys_str);
        }
        if (hbm) {
            add(DIJUN_ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION, 0u, 1u, &hbm_ver);
        }
        add(kVtagRoleId, 1u, 1u, &role_id);

        for (size_t i = 1u; i < n; ++i) {
            uint32_t kt = tags[i]; uint8_t ky = types[i]; uint32_t kc = counts[i]; const void *kd = datas[i];
            size_t j = i;
            while (j > 0u && tags[j - 1u] > kt) {
                tags[j] = tags[j - 1u]; types[j] = types[j - 1u]; counts[j] = counts[j - 1u]; datas[j] = datas[j - 1u];
                --j;
            }
            tags[j] = kt; types[j] = ky; counts[j] = kc; datas[j] = kd;
        }
        *out_len = dijun_android_meta_build_simple(out, cap, tags, types, counts, datas, n);
    }

    static int MockTransact(
        uint32_t handle,
        uint32_t code,
        uint32_t,
        const struct dijun_aidl_parcel_buf *req_in,
        struct dijun_aidl_parcel_buf *rep,
        void *ctx)
    {
        auto *m = static_cast<R3MockProvider *>(ctx);
        struct dijun_aidl_parcel_buf req = *req_in;
        req.pos = 0u;
        char iface[128]{};
        /* Skip interface token: strict_mode(i32) + work_source(i32) + header(i32) + string16 */
        int32_t tok_hdr = 0;
        (void)dijun_aidl_parcel_read_i32(&req, &tok_hdr);
        (void)dijun_aidl_parcel_read_i32(&req, &tok_hdr);
        (void)dijun_aidl_parcel_read_i32(&req, &tok_hdr);
        (void)dijun_aidl_parcel_read_string16(&req, iface, sizeof(iface));

        /* 1. ServiceManager checkService */
        if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
            char svc[128]{};
            dijun_aidl_parcel_read_string16(&req, svc, sizeof(svc));
            if (m->record_init_tx_overrides && m->backend) {
                const uint32_t ov = m->backend->GetActiveTransactTimeoutOverrideMsForTest();
                m->init_tx_observed.fetch_add(1u);
                if (ov == 0u) m->zero_override_violations.fetch_add(1u);
                std::lock_guard<std::mutex> lk(m->mu);
                m->observed_init_overrides.push_back(ov);
            }
            dijun_aidl_parcel_write_i32(rep, 0);
            if (strstr(svc, "ICameraProvider") != nullptr) {
                if (m->block_check_prov_flag && m->block_check_prov_flag->load(std::memory_order_acquire)) {
                    if (m->entered_check_prov_flag) {
                        m->entered_check_prov_flag->store(true, std::memory_order_release);
                    }
                    while (m->release_check_prov_flag && !m->release_check_prov_flag->load(std::memory_order_acquire)) {
                        struct timespec nap{0, 1000000L};
                        nanosleep(&nap, nullptr);
                    }
                }
                m->check_provider_svc_calls.fetch_add(1u);
                dijun_aidl_parcel_write_strong_binder_handle(rep, kMockProvHandle, 1);
            } else if (strstr(svc, "IAllocator") != nullptr) {
                dijun_aidl_parcel_write_strong_binder_handle(rep, kMockAllocHandle, 1);
            } else if (strstr(svc, "IBGService") != nullptr) {
                if (m->use_fake_clock && m->fake_bg_svc_advance_us > 0ULL) {
                    m->fake_clock_us.fetch_add(m->fake_bg_svc_advance_us, std::memory_order_acq_rel);
                }
                dijun_aidl_parcel_write_null_strong_binder(rep);
            } else if (strstr(svc, "IPostProcService") != nullptr) {
                m->probe_postproc_svc_calls.fetch_add(1u);
                if (m->provide_postproc_svc) {
                    dijun_aidl_parcel_write_strong_binder_handle(rep, kMockPostProcHandle, 1);
                } else {
                    dijun_aidl_parcel_write_null_strong_binder(rep);
                }
            } else {
                dijun_aidl_parcel_write_null_strong_binder(rep);
            }
            return 0;
        }

        /* 1b. IPostProcService::INTERFACE & close */
        if (handle == kMockPostProcHandle && code == DIJUN_AIDL_TX_INTERFACE) {
            if (m->use_fake_clock && m->fake_postproc_iface_advance_us > 0ULL) {
                m->fake_clock_us.fetch_add(m->fake_postproc_iface_advance_us, std::memory_order_acq_rel);
            }
            dijun_aidl_parcel_write_string16(rep, DIJUN_POSTPROC_DESCRIPTOR);
            return 0;
        }
        if (handle == kMockPostProcHandle && code == DIJUN_POSTPROC_TX_CLOSE) {
            m->postproc_close_calls.fetch_add(1u);
            if (m->record_init_tx_overrides && m->backend &&
                m->backend->GetActiveTransactTimeoutOverrideMsForTest() == 0u) {
                m->zero_override_violations.fetch_add(1u);
            }
            dijun_aidl_parcel_write_i32(rep, 0);
            return 0;
        }

        /* 2. IAllocator::INTERFACE & allocate2 */
        if (handle == kMockAllocHandle && code == DIJUN_AIDL_TX_INTERFACE) {
            dijun_aidl_parcel_write_string16(rep, DIJUN_AIDL_ALLOCATOR_DESCRIPTOR);
            return 0;
        }
        if (handle == kMockAllocHandle && code == DIJUN_AIDL_TX_ALLOC_ALLOCATE2) {
            int32_t pres = 0;
            size_t end_desc = 0u;
            dijun_aidl_parcel_read_i32(&req, &pres);
            dijun_aidl_parcel_begin_read_parcelable(&req, &end_desc);
            uint8_t name128[128]{};
            size_t nlen = 0u;
            dijun_aidl_parcel_read_byte_array(&req, name128, sizeof(name128), &nlen);
            int32_t aw = 0, ah = 0, layers = 0, afmt = 0;
            int64_t ausage = 0;
            dijun_aidl_parcel_read_i32(&req, &aw);
            dijun_aidl_parcel_read_i32(&req, &ah);
            dijun_aidl_parcel_read_i32(&req, &layers);
            dijun_aidl_parcel_read_i32(&req, &afmt);
            dijun_aidl_parcel_read_i64(&req, &ausage);
            dijun_aidl_parcel_end_read_parcelable(&req, end_desc);

            int32_t sid_from_name = 1;
            const char *sptr = strstr(reinterpret_cast<const char *>(name128), "_s");
            if (sptr) sid_from_name = atoi(sptr + 2);

            if (sid_from_name == DIJUN_AIDL_STREAM_STILL) {
                m->alloc_still_calls.fetch_add(1u);
                if (m->backend) {
                    m->alloc_seen_deadline_us.store(m->backend->GetActiveTransactDeadlineUsForTest());
                    m->alloc_seen_override_ms.store(m->backend->GetActiveTransactTimeoutOverrideMsForTest());
                }
                if (m->skip_initial_pool_alloc_for_still) {
                    return -EIO;
                }
                if (m->fail_alloc_with_etimedout) {
                    return -ETIMEDOUT;
                }
            }

            if (sid_from_name == DIJUN_AIDL_STREAM_VIDEO) {
                std::lock_guard<std::mutex> lk(m->mu);
                m->video_alloc_attempts.push_back({afmt, static_cast<uint64_t>(ausage)});
            }
            if (m->reject_video_0x22_alloc &&
                sid_from_name == DIJUN_AIDL_STREAM_VIDEO &&
                afmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED) {
                dijun_aidl_parcel_write_i32(rep, -8); /* EX_SERVICE_SPECIFIC */
                dijun_aidl_parcel_write_i32(rep, -EINVAL);
                return 0;
            }

            const bool is_blob = (afmt == DIJUN_HAL_PIXEL_FMT_BLOB);
            const size_t bytes = is_blob ? static_cast<size_t>(aw > 4096 ? aw : 4096)
                                         : (static_cast<size_t>(aw) * static_cast<size_t>(ah) * 3u / 2u);
            /* Cap mock memfd for 75MB 50MP BLOB to 256 KiB when testing? No, keep real size or 512 KiB
             * so mmap/CopyDeliveredSlotToCallerFd works cleanly without hogging RAM. Wait: 75MB sparse
             * memfd uses 0 physical pages until touched! Even better: real size works with 0 RSS! */
            int fd = make_memfd_sized("r3_mock_buf", bytes);
            int afd = make_memfd_sized("r3_mock_attr", 4096u);
            if (fd < 0 || afd < 0) {
                if (fd >= 0) close(fd);
                if (afd >= 0) close(afd);
                return -ENOMEM;
            }
            /* Keep our own dup of fd for writing frame data; pass fd+afd into reply parcel
             * (backend owns returned fds and closes them on FreeOwnedHbmSlotsLocked). */
            int mock_dup = fcntl(fd, F_DUPFD_CLOEXEC, 0);
            {
                std::lock_guard<std::mutex> lk(m->mu);
                MockAllocSlot sl{};
                sl.fd = mock_dup;
                sl.stream_id = sid_from_name;
                sl.w = static_cast<uint32_t>(aw);
                sl.h = static_cast<uint32_t>(ah);
                sl.fmt = afmt;
                m->alloc_slots.push_back(sl);
            }

            dijun_aidl_parcel_write_i32(rep, 0); /* EX_NONE */
            dijun_aidl_parcel_write_i32(rep, 1); /* AllocationResult present */
            size_t ar_sp = 0u;
            dijun_aidl_parcel_begin_parcelable(rep, &ar_sp);
            dijun_aidl_parcel_write_i32(rep, aw); /* stride */
            dijun_aidl_parcel_write_i32(rep, 1);  /* buffers[1] */
            dijun_aidl_parcel_write_i32(rep, 1);  /* buffer[0] present */
            struct dijun_xring_private_handle xph{};
            dijun_aidl_fill_xring_private_handle(
                &xph, fd, afd, 4096ULL,
                static_cast<uint32_t>(aw), static_cast<uint32_t>(ah),
                static_cast<uint32_t>(aw), static_cast<uint32_t>(afmt),
                static_cast<uint32_t>(bytes));
            dijun_aidl_parcel_write_xring_native_handle(rep, &xph);
            dijun_aidl_parcel_end_parcelable(rep, ar_sp);
            return 0;
        }

        /* 3. ICameraProvider */
        if (handle == kMockProvHandle) {
            if (m->record_init_tx_overrides && m->backend &&
                (code == DIJUN_AIDL_TX_PROV_SET_CALLBACK ||
                 code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS ||
                 code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS)) {
                const uint32_t ov = m->backend->GetActiveTransactTimeoutOverrideMsForTest();
                m->init_tx_observed.fetch_add(1u);
                if (ov == 0u) m->zero_override_violations.fetch_add(1u);
                std::lock_guard<std::mutex> lk(m->mu);
                m->observed_init_overrides.push_back(ov);
            }
            if (code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
                dijun_aidl_parcel_write_i32(rep, 0);
                return 0;
            }
            if (code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
                dijun_aidl_parcel_write_i32(rep, 0);
                dijun_aidl_parcel_write_i32(rep, 1); /* 1 section */
                dijun_aidl_parcel_write_i32(rep, 1);
                size_t sec_sp = 0u;
                dijun_aidl_parcel_begin_parcelable(rep, &sec_sp);
                dijun_aidl_parcel_write_string16(rep, "com.xiaomi");
                dijun_aidl_parcel_write_i32(rep, 8);
                WriteVendorTag(rep, kVtagRoleId, "cameraid.role.cameraId", 1);
                WriteVendorTag(rep, kVtagAppModule, "xiaomi.app.module", 1);
                WriteVendorTag(rep, kVtagSdkEnabled, "camera.sdk.enabled", 0);
                WriteVendorTag(rep, kVtagHeicSnap, "xiaomi.HeicSnapshot.enabled", 0);
                WriteVendorTag(rep, kVtagMiviSnMode, "xiaomi.mivi.supernight.mode", 0);
                WriteVendorTag(rep, kVtagSnEnabled, "xiaomi.supernight.enabled", 0);
                WriteVendorTag(rep, kVtagRemosaic, "xiaomi.remosaic.enabled", 0);
                WriteVendorTag(rep, kVtagSessionOp, "sessionparams.operation", 1);
                dijun_aidl_parcel_end_parcelable(rep, sec_sp);
                return 0;
            }
            if (code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
                if (m->use_fake_clock && m->fake_discover_advance_us > 0ULL) {
                    m->fake_clock_us.fetch_add(m->fake_discover_advance_us, std::memory_order_acq_rel);
                }
                dijun_aidl_parcel_write_i32(rep, 0);
                dijun_aidl_parcel_write_i32(rep, 5);
                dijun_aidl_parcel_write_string16(rep, "device@1.1/vendor_xring/0");
                dijun_aidl_parcel_write_string16(rep, "device@1.1/vendor_xring/1");
                dijun_aidl_parcel_write_string16(rep, "device@1.1/vendor_xring/2");
                dijun_aidl_parcel_write_string16(rep, "device@1.1/vendor_xring/3");
                dijun_aidl_parcel_write_string16(rep, "device@1.1/vendor_xring/4");
                return 0;
            }
            if (code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
                m->get_cam_dev_calls.fetch_add(1u);
                char id_str[64]{};
                dijun_aidl_parcel_read_string16(&req, id_str, sizeof(id_str));
                uint32_t num = 0u;
                const char *sl = strrchr(id_str, '/');
                if (sl) num = static_cast<uint32_t>(atoi(sl + 1));
                dijun_aidl_parcel_write_i32(rep, 0);
                dijun_aidl_parcel_write_strong_binder_handle(rep, kMockDevBase + num, 1);
                return 0;
            }
        }

        /* 4. ICameraDevice */
        if (handle >= kMockDevBase && handle < kMockDevBase + 16u) {
            const uint32_t cam_num = handle - kMockDevBase;
            if (code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
                if (cam_num == 4u && m->use_fake_clock && m->fake_last_cam_chars_advance_us > 0ULL) {
                    m->fake_clock_us.fetch_add(m->fake_last_cam_chars_advance_us, std::memory_order_acq_rel);
                }
                uint8_t meta[1024]{};
                size_t mlen = 0u;
                BuildCameraChars(cam_num, m->enable_hbm, meta, sizeof(meta), &mlen);
                dijun_aidl_parcel_write_i32(rep, 0);
                dijun_aidl_parcel_write_i32(rep, 1);
                size_t msp = 0u;
                dijun_aidl_parcel_begin_parcelable(rep, &msp);
                dijun_aidl_parcel_write_byte_array(rep, meta, mlen);
                dijun_aidl_parcel_end_parcelable(rep, msp);
                return 0;
            }
            if (code == DIJUN_AIDL_TX_DEV_OPEN) {
                /* Extract local callback binder ptr/cookie from req flat_binder_object */
                if (req.offset_count > 0u) {
                    const size_t off = static_cast<size_t>(req.offsets[0]);
                    if (off + 24u <= req.size) {
                        uint64_t ptr = 0ULL, cookie = 0ULL;
                        memcpy(&ptr, req.data + off + 8u, 8u);
                        memcpy(&cookie, req.data + off + 16u, 8u);
                        std::lock_guard<std::mutex> lk(m->mu);
                        m->dev_cb_ptr = ptr;
                        m->dev_cb_cookie = cookie;
                    }
                }
                uint32_t sh = 0u;
                {
                    std::lock_guard<std::mutex> lk(m->mu);
                    m->active_dev_cam_num = cam_num;
                    sh = ++m->next_sess_handle;
                    m->active_sess_handle = sh;
                }
                dijun_aidl_parcel_write_i32(rep, 0);
                dijun_aidl_parcel_write_strong_binder_handle(rep, sh, 1);
                return 0;
            }
        }

        /* 5. ICameraDeviceSession */
        if (handle >= kMockSessBase) {
            if (code == DIJUN_AIDL_TX_SESS_CLOSE) {
                if (m->external_wedged_flag && m->external_wedged_flag->load(std::memory_order_acquire)) {
                    m->sess_close_while_wedged.fetch_add(1u);
                }
                dijun_aidl_parcel_write_i32(rep, 0);
                return 0;
            }
            if (code == DIJUN_AIDL_TX_SESS_FLUSH) {
                m->flush_count.fetch_add(1u);
                if (m->backend) {
                    m->last_flush_seen_override_ms.store(
                        m->backend->GetActiveTransactTimeoutOverrideMsForTest(),
                        std::memory_order_release);
                }
                if (m->use_fake_clock && m->fake_flush_advance_us > 0ULL) {
                    m->fake_clock_us.fetch_add(m->fake_flush_advance_us, std::memory_order_acq_rel);
                }
                if (m->fail_flush_with_epipe) {
                    m->fail_flush_with_epipe = false;
                    return -EPIPE;
                }
                if (m->fail_flush_with_etimedout) {
                    m->fail_flush_with_etimedout = false;
                    return -ETIMEDOUT;
                }
                dijun_aidl_parcel_write_i32(rep, 0);
                return 0;
            }
            if (code == DIJUN_AIDL_TX_SESS_CONFIGURE) {
                if (m->use_fake_clock && m->fake_reconfig_advance_us > 0ULL) {
                    m->fake_clock_us.fetch_add(m->fake_reconfig_advance_us, std::memory_order_acq_rel);
                }
                if (m->external_wedged_flag && m->external_wedged_flag->load(std::memory_order_acquire)) {
                    return -ETIMEDOUT;
                }
                int32_t pres = 0, scnt = 0;
                size_t end_cfg = 0u;
                dijun_aidl_parcel_read_i32(&req, &pres);
                dijun_aidl_parcel_begin_read_parcelable(&req, &end_cfg);
                dijun_aidl_parcel_read_i32(&req, &scnt);
                std::vector<MockStreamRec> sts;
                for (int32_t i = 0; i < scnt; ++i) {
                    int32_t sp_pres = 0;
                    size_t end_st = 0u;
                    dijun_aidl_parcel_read_i32(&req, &sp_pres);
                    dijun_aidl_parcel_begin_read_parcelable(&req, &end_st);
                    MockStreamRec sr{};
                    int32_t stype = 0, ds = 0, rot = 0;
                    int64_t u64 = 0;
                    char phys[32]{};
                    dijun_aidl_parcel_read_i32(&req, &sr.id);
                    dijun_aidl_parcel_read_i32(&req, &stype);
                    dijun_aidl_parcel_read_i32(&req, &sr.w);
                    dijun_aidl_parcel_read_i32(&req, &sr.h);
                    dijun_aidl_parcel_read_i32(&req, &sr.fmt);
                    dijun_aidl_parcel_read_i64(&req, &u64);
                    sr.usage = static_cast<uint64_t>(u64);
                    dijun_aidl_parcel_read_i32(&req, &ds);
                    dijun_aidl_parcel_read_i32(&req, &rot);
                    dijun_aidl_parcel_read_string16(&req, phys, sizeof(phys));
                    dijun_aidl_parcel_read_i32(&req, &sr.buf_size);
                    dijun_aidl_parcel_end_read_parcelable(&req, end_st);
                    sts.push_back(sr);
                }
                int32_t op_mode = 0;
                dijun_aidl_parcel_read_i32(&req, &op_mode);
                std::vector<uint8_t> smeta;
                read_camera_metadata_blob(&req, &smeta);
                dijun_aidl_parcel_end_read_parcelable(&req, end_cfg);

                /* Strict OS4 StreamBufferUtils::GetStreamIntent check on 0x0001 HFR! */
                if (m->strict_0x0001_video_fmt_0x22 &&
                    static_cast<uint32_t>(op_mode) == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
                    bool vid_ok = false;
                    for (const auto &s : sts) {
                        if (s.id == DIJUN_AIDL_STREAM_VIDEO &&
                            s.fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED &&
                            (s.usage & 0x10000ULL) != 0ULL) {
                            vid_ok = true;
                        }
                    }
                    if (!vid_ok) {
                        dijun_aidl_parcel_write_i32(rep, -8); /* EX_SERVICE_SPECIFIC */
                        dijun_aidl_parcel_write_i32(rep, -EINVAL);
                        return 0;
                    }
                }

                {
                    std::lock_guard<std::mutex> lk(m->mu);
                    m->last_streams = sts;
                    m->active_op_mode = static_cast<uint32_t>(op_mode);
                    m->last_sess_has_sdk_en = false;
                    m->last_sess_sdk_en = 0u;
                    m->last_sess_has_remosaic = false;
                    m->last_sess_remosaic = 0u;
                    m->last_sess_app_mod = 0;
                    m->last_sess_fps[0] = m->last_sess_fps[1] = 0;
                    size_t cnt_out = 0u;
                    uint8_t u8v = 0u;
                    if (dijun_android_meta_find_u8(smeta.data(), smeta.size(), kVtagSdkEnabled, &u8v, 1u, &cnt_out) && cnt_out == 1u) {
                        m->last_sess_has_sdk_en = true;
                        m->last_sess_sdk_en = u8v;
                    }
                    if (dijun_android_meta_find_u8(smeta.data(), smeta.size(), kVtagRemosaic, &u8v, 1u, &cnt_out) && cnt_out == 1u) {
                        m->last_sess_has_remosaic = true;
                        m->last_sess_remosaic = u8v;
                    }
                    int32_t i32v = 0;
                    if (dijun_android_meta_find_i32(smeta.data(), smeta.size(), kVtagAppModule, &i32v, 1u, &cnt_out) && cnt_out == 1u) {
                        m->last_sess_app_mod = i32v;
                    }
                    int32_t fps2[2]{};
                    if (dijun_android_meta_find_i32(smeta.data(), smeta.size(), DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE, fps2, 2u, &cnt_out) && cnt_out == 2u) {
                        m->last_sess_fps[0] = fps2[0];
                        m->last_sess_fps[1] = fps2[1];
                    }
                    for (auto &sl : m->alloc_slots) {
                        if (sl.fd >= 0) close(sl.fd);
                        sl.fd = -1;
                    }
                    m->alloc_slots.clear();
                }
                m->cfg_count.fetch_add(1u);
                for (const auto &s : sts) {
                    if (s.w >= 8000 && s.h >= 6000) m->cfg_8192_count.fetch_add(1u);
                }

                dijun_aidl_parcel_write_i32(rep, 0); /* EX_NONE */
                dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(sts.size()));
                for (const auto &s : sts) {
                    dijun_aidl_parcel_write_i32(rep, 1);
                    size_t hsp = 0u;
                    dijun_aidl_parcel_begin_parcelable(rep, &hsp);
                    dijun_aidl_parcel_write_i32(rep, s.id);
                    const int32_t ovr_fmt =
                        (s.fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED &&
                         !(m->keep_video_override_0x22 && s.id == DIJUN_AIDL_STREAM_VIDEO))
                            ? DIJUN_HAL_PIXEL_FMT_YCBCR_420_888
                            : s.fmt;
                    dijun_aidl_parcel_write_i32(rep, ovr_fmt);
                    dijun_aidl_parcel_write_i64(rep, static_cast<int64_t>(s.usage));
                    dijun_aidl_parcel_write_i64(rep, 0LL);
                    dijun_aidl_parcel_write_i32(rep, (s.id == DIJUN_AIDL_STREAM_VIDEO) ? 8 : 6);
                    dijun_aidl_parcel_write_i32(rep, 0);
                    dijun_aidl_parcel_write_string16(rep, "");
                    dijun_aidl_parcel_write_bool(rep, false);
                    dijun_aidl_parcel_end_parcelable(rep, hsp);
                }
                return 0;
            }

            if (code == DIJUN_AIDL_TX_SESS_PROC_REQ) {
                if (m->external_wedged_flag && m->external_wedged_flag->load(std::memory_order_acquire)) {
                    return -ETIMEDOUT;
                }
                int32_t rcnt = 0;
                dijun_aidl_parcel_read_i32(&req, &rcnt);
                std::vector<MockReqRec> batch;
                for (int32_t r = 0; r < rcnt; ++r) {
                    int32_t rpres = 0;
                    size_t end_req = 0u;
                    dijun_aidl_parcel_read_i32(&req, &rpres);
                    dijun_aidl_parcel_begin_read_parcelable(&req, &end_req);
                    MockReqRec rec{};
                    int32_t fn = 0;
                    int64_t fmq_sz = 0;
                    dijun_aidl_parcel_read_i32(&req, &fn);
                    rec.fn = static_cast<uint32_t>(fn);
                    dijun_aidl_parcel_read_i64(&req, &fmq_sz);
                    std::vector<uint8_t> rmeta;
                    read_camera_metadata_blob(&req, &rmeta);
                    int32_t in_sid = -1; int64_t in_bid = 0;
                    read_stream_buffer_id(&req, &in_sid, &in_bid);
                    int32_t iw = 0, ih = 0, ob_cnt = 0;
                    dijun_aidl_parcel_read_i32(&req, &iw);
                    dijun_aidl_parcel_read_i32(&req, &ih);
                    dijun_aidl_parcel_read_i32(&req, &ob_cnt);
                    for (int32_t b = 0; b < ob_cnt; ++b) {
                        MockReqBufRec br{};
                        read_stream_buffer_id(&req, &br.sid, &br.bid);
                        rec.bufs.push_back(br);
                    }
                    dijun_aidl_parcel_end_read_parcelable(&req, end_req);

                    /* Parse key metadata tags */
                    size_t cnt_out = 0u;
                    uint8_t u8v = 0u;
                    if (dijun_android_meta_find_u8(rmeta.data(), rmeta.size(), kVtagSdkEnabled, &u8v, 1u, &cnt_out) && cnt_out == 1u) {
                        rec.has_sdk_en = true; rec.sdk_en = u8v;
                    }
                    if (dijun_android_meta_find_u8(rmeta.data(), rmeta.size(), kVtagMiviSnMode, &u8v, 1u, &cnt_out) && cnt_out == 1u) {
                        rec.has_sn_mode = true; rec.sn_mode = u8v;
                    }
                    if (dijun_android_meta_find_u8(rmeta.data(), rmeta.size(), kVtagSnEnabled, &u8v, 1u, &cnt_out) && cnt_out == 1u) {
                        rec.has_sn_en = true; rec.sn_en = u8v;
                    }
                    if (dijun_android_meta_find_u8(rmeta.data(), rmeta.size(), DIJUN_ANDROID_CONTROL_AE_ANTIBANDING_MODE, &u8v, 1u, &cnt_out) && cnt_out == 1u) {
                        rec.has_ae_antibanding = true;
                    }
                    float fv = 0.0f;
                    if (dijun_android_meta_find_f32(rmeta.data(), rmeta.size(), DIJUN_ANDROID_CONTROL_ZOOM_RATIO, &fv, 1u, &cnt_out) && cnt_out == 1u) {
                        rec.has_zoom_ratio = true;
                    }
                    int32_t i32v = 0;
                    if (dijun_android_meta_find_i32(rmeta.data(), rmeta.size(), kVtagAppModule, &i32v, 1u, &cnt_out) && cnt_out == 1u) {
                        rec.has_app_mod = true; rec.app_mod = i32v;
                    }
                    int32_t fps2[2]{};
                    if (dijun_android_meta_find_i32(rmeta.data(), rmeta.size(), DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE, fps2, 2u, &cnt_out) && cnt_out == 2u) {
                        rec.has_fps = true; rec.fps_min = fps2[0]; rec.fps_max = fps2[1];
                    }
                    batch.push_back(rec);
                }

                /* Check P0-A simulated 3.4s EDR SIGABRT (-EPIPE) on 0x0000 8192x6144 STILL */
                bool is_normal_50mp_still = false;
                uint32_t cur_op = 0u;
                std::vector<MockStreamRec> sts_snap;
                {
                    std::lock_guard<std::mutex> lk(m->mu);
                    cur_op = m->active_op_mode;
                    sts_snap = m->last_streams;
                    for (const auto &r : batch) m->all_reqs.push_back(r);
                }
                for (const auto &r : batch) {
                    for (const auto &b : r.bufs) {
                        if (b.sid == DIJUN_AIDL_STREAM_STILL && cur_op == DIJUN_OS4_OPMODE_NORMAL) {
                            for (const auto &s : sts_snap) {
                                if (s.id == DIJUN_AIDL_STREAM_STILL && s.w >= 8000 && s.h >= 6000) {
                                    is_normal_50mp_still = true;
                                }
                            }
                        }
                    }
                }
                if (m->crash_normal_50mp_epipe && is_normal_50mp_still) {
                    m->normal_50mp_crash_count.fetch_add(1u);
                    return -EPIPE;
                }
                if (m->crash_0x9004_epipe && cur_op == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) {
                    m->super_hd_0x9004_crash_count.fetch_add(1u);
                    return -EPIPE;
                }
                if (m->crash_supernight_epipe) {
                    for (const auto &r : batch) {
                        if (r.has_sn_mode && r.sn_mode == 2u) {
                            m->crash_supernight_epipe = false;
                            return -EPIPE;
                        }
                    }
                }
                int32_t eff_accept_rcnt = rcnt;
                if (cur_op == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED && rcnt >= 2 &&
                    m->proc_req_txns.load() >= 1u &&
                    m->backend && m->backend->GetActiveInflightCountForTest() >= static_cast<size_t>(rcnt) * 2u) {
                    if (m->reject_hfr_overlap_with_epipe) {
                        m->hfr_overlap_reject_count.fetch_add(1u);
                        return -EPIPE;
                    }
                    if (m->reject_hfr_overlap_with_eio) {
                        m->hfr_overlap_reject_count.fetch_add(1u);
                        dijun_aidl_parcel_write_i32(rep, -8); /* EX_SERVICE_SPECIFIC -> -EIO */
                        dijun_aidl_parcel_write_i32(rep, -EIO);
                        return 0;
                    }
                    if (m->partial_hfr_overlap_accept > 0u &&
                        static_cast<int32_t>(m->partial_hfr_overlap_accept) < rcnt) {
                        m->hfr_overlap_reject_count.fetch_add(1u);
                        eff_accept_rcnt = static_cast<int32_t>(m->partial_hfr_overlap_accept);
                        if (batch.size() > static_cast<size_t>(eff_accept_rcnt)) {
                            batch.resize(static_cast<size_t>(eff_accept_rcnt));
                        }
                    }
                }

                if (m->use_fake_clock && m->fake_proc_req_advance_us > 0ULL) {
                    const uint32_t ov_ms = m->backend ? m->backend->GetActiveTransactTimeoutOverrideMsForTest() : 0u;
                    if (m->enforce_fake_tx_timeout && ov_ms > 0u &&
                        m->fake_proc_req_advance_us >= static_cast<uint64_t>(ov_ms) * 1000ULL) {
                        m->fake_clock_us.fetch_add(static_cast<uint64_t>(ov_ms) * 1000ULL, std::memory_order_acq_rel);
                        return -ETIMEDOUT;
                    }
                    m->fake_clock_us.fetch_add(m->fake_proc_req_advance_us, std::memory_order_acq_rel);
                }
                m->proc_req_txns.fetch_add(1u);

                /* Prepare reply */
                dijun_aidl_parcel_write_i32(rep, 0);
                dijun_aidl_parcel_write_i32(rep, eff_accept_rcnt);

                /* Deliver callbacks for each request in batch */
                for (const auto &r : batch) {
                    bool is_still_req = false;
                    for (const auto &b : r.bufs) {
                        if (b.sid == DIJUN_AIDL_STREAM_STILL) is_still_req = true;
                    }
                    if (is_still_req) {
                        if (m->stall_all_stills) continue;
                        if (m->stall_supernight_mode2 && r.has_sn_mode && r.sn_mode == 2u) {
                            /* Emulate Darkroom hang: omit callback -> triggers Stage-1 -ETIMEDOUT */
                            if (m->external_wedged_flag) {
                                m->external_wedged_flag->store(true, std::memory_order_release);
                            }
                            continue;
                        }
                    }

                    for (const auto &b : r.bufs) {
                        uint32_t sw = 1920u, sh = 1080u;
                        int32_t sfmt = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
                        for (const auto &s : sts_snap) {
                            if (s.id == b.sid) {
                                sw = static_cast<uint32_t>(s.w);
                                sh = static_cast<uint32_t>(s.h);
                                sfmt = s.fmt;
                                break;
                            }
                        }
                        const bool is_blob = (sfmt == DIJUN_HAL_PIXEL_FMT_BLOB);
                        int64_t use_bid = b.bid;
                        if (m->enable_hbm && use_bid == 0LL) {
                            use_bid = m->RequestHbmBuffer(b.sid, sw, sh, sfmt, is_blob);
                        } else if (use_bid != 0LL) {
                            int tfd = -1;
                            {
                                std::lock_guard<std::mutex> lk(m->mu);
                                for (auto &sl : m->alloc_slots) {
                                    if (sl.bid == use_bid && sl.fd >= 0) {
                                        if (sl.busy_in_hal) m->dma_race_count.fetch_add(1u);
                                        sl.busy_in_hal = true;
                                        tfd = sl.fd;
                                        break;
                                    }
                                }
                                if (tfd < 0) {
                                    for (auto &sl : m->alloc_slots) {
                                        if (sl.stream_id == b.sid && sl.bid == 0LL && sl.fd >= 0) {
                                            sl.bid = use_bid;
                                            sl.busy_in_hal = true;
                                            tfd = sl.fd;
                                            break;
                                        }
                                    }
                                }
                            }
                            if (tfd >= 0) {
                                if (is_blob) {
                                    const uint32_t jw = (m->override_blob_sof_w > 0u) ? m->override_blob_sof_w : sw;
                                    const uint32_t jh = (m->override_blob_sof_h > 0u) ? m->override_blob_sof_h : sh;
                                    write_valid_jpeg_blob_to_fd(tfd, jw, jh);
                                } else {
                                    write_nv12_pattern_to_fd(tfd, sw, sh, static_cast<uint8_t>(r.fn & 0xFFu));
                                }
                            }
                        }

                        int32_t err_code = 0;
                        if (m->fail_0x0001_with_eio &&
                            cur_op == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED &&
                            b.sid == DIJUN_AIDL_STREAM_VIDEO) {
                            err_code = 3; /* ERROR_REQUEST */
                        }

                        if (b.sid == DIJUN_AIDL_STREAM_VIDEO &&
                            cur_op == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
                            uint32_t cur_inf = m->cur_hfr_inflight.fetch_add(1u) + 1u;
                            uint32_t prev_max = m->max_concurrent_hfr_inflight.load();
                            while (cur_inf > prev_max &&
                                   !m->max_concurrent_hfr_inflight.compare_exchange_weak(prev_max, cur_inf)) {}
                        }

                        if (m->stall_preview_frames && b.sid == DIJUN_AIDL_STREAM_PREVIEW) {
                            continue;
                        }
                        if (m->hold_preview_hbm_slots &&
                            cur_op == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED &&
                            b.sid == DIJUN_AIDL_STREAM_PREVIEW) {
                            /* Simulate lagging split PREVIEW callback holding HBM slot */
                            continue;
                        }
                        if (m->async_split_hfr_cb && cur_op == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
                            std::lock_guard<std::mutex> lk(m->mu);
                            PendingCb cb{};
                            cb.fn = r.fn;
                            cb.sid = b.sid;
                            cb.bid = use_bid;
                            cb.err_code = err_code;
                            /* Split callback order: VIDEO delivers fast, PREVIEW lags by 1.5ms */
                            cb.delay_us = (b.sid == DIJUN_AIDL_STREAM_PREVIEW) ? 1500u : 200u;
                            m->cb_queue.push_back(cb);
                        } else {
                            if (m->deliver_unsignaled_release_fence && is_still_req) {
                                int efd = eventfd(0u, EFD_NONBLOCK | EFD_CLOEXEC);
                                m->DeliverOneResult(r.fn, b.sid, use_bid, err_code, efd);
                                /* HandleCallbackInternal dups release_fence_fd via F_DUPFD_CLOEXEC; close mock's fd! */
                                if (efd >= 0) close(efd);
                            } else {
                                m->DeliverOneResult(r.fn, b.sid, use_bid, err_code);
                            }
                        }
                    }
                }
                if (m->proc_req_txns.load(std::memory_order_acquire) == 1u && m->backend) {
                    if (m->invalidate_session_after_first_proc_req) {
                        m->backend->SetActiveSessionHandleForTest(0u, true);
                    }
                    if (m->set_dead_after_first_proc_req) {
                        m->backend->SetTransportDeadForTest(true);
                    }
                }
                return 0;
            }
        }

        return -ENOSYS;
    }
};

void init_backend(
    Os4AidlHalBackend &b,
    R3MockProvider &mock,
    const std::string &truth_conf,
    bool gpm_upscale_supported = true,
    bool allow_super_hd_0x9004 = false,
    uint32_t night_stage_ms = 0u)
{
    mock.backend = &b;
    struct dijun_aidl_binder_ops bops{};
    bops.open_binder = &R3MockProvider::MockOpen;
    bops.close_binder = &R3MockProvider::MockClose;
    bops.transact = &R3MockProvider::MockTransact;
    bops.acquire_handle = &R3MockProvider::MockAcquire;
    bops.release_handle = &R3MockProvider::MockRelease;
    bops.pump_callbacks = &R3MockProvider::MockPump;
    bops.now_us = &R3MockProvider::MockNowUs;
    b.SetTransportOps(&bops, &mock);

    struct dijun_aidl_lease_ops lops{};
    lops.request = &R3MockProvider::MockLeaseReq;
    b.SetLeaseOps(&lops, &mock);

    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);
    snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
    snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_conf.c_str());
    cfg.highres_gpm_upscale_supported = gpm_upscale_supported;
    cfg.allow_super_hd_0x9004 = allow_super_hd_0x9004;
    cfg.night_supernight_stage_timeout_ms = night_stage_ms;
    TCHECK(b.Init(&cfg) == 0, "init_backend Init() ok");
}

void write_truth_conf(const std::string &path)
{
    FILE *fp = fopen(path.c_str(), "w");
    if (!fp) return;
    fprintf(fp,
            "camera_role_id = com.xiaomi.cameraid.role.cameraId\n"
            "app_module = com.xiaomi.xiaomi.app.module\n"
            "camera_sdk_enabled = com.xiaomi.camera.sdk.enabled\n"
            "heic_snapshot_enabled = com.xiaomi.xiaomi.HeicSnapshot.enabled\n"
            "mivi_supernight_mode = com.xiaomi.xiaomi.mivi.supernight.mode\n"
            "supernight_enabled = com.xiaomi.xiaomi.supernight.enabled\n"
            "remosaic_enabled = com.xiaomi.xiaomi.remosaic.enabled\n"
            "session_operation = com.xiaomi.sessionparams.operation\n");
    fclose(fp);
}

void write_provider_conf(const std::string &path, const std::string &dir)
{
    FILE *fp = fopen(path.c_str(), "w");
    if (!fp) return;
    fprintf(fp,
            "enable=1\n"
            "backend_mode=aidl_dual\n"
            "isolate_mount_ns=0\n"
            "binderfs_mount_dir=%s/binderfs\n"
            "control_sock_path=%s/prov.sock\n"
            "start_timeout_ms=5000\n",
            dir.c_str(), dir.c_str());
    fclose(fp);
}

struct R3ServerThreadHelper {
    DijunCamServerCore *srv = nullptr;
    std::string sock;
    volatile sig_atomic_t stop = 0;
    pthread_t tid{};
    bool started = false;

    static void *Entry(void *arg)
    {
        auto *self = static_cast<R3ServerThreadHelper *>(arg);
        (void)self->srv->RunLoop(self->sock.c_str(), true, &self->stop);
        return nullptr;
    }
    bool Start(DijunCamServerCore *s, const std::string &sp)
    {
        srv = s;
        sock = sp;
        unlink(sock.c_str());
        stop = 0;
        if (pthread_create(&tid, nullptr, &Entry, this) != 0) return false;
        started = true;
        for (int i = 0; i < 60 && access(sock.c_str(), F_OK) != 0; ++i) usleep(5000u);
        return access(sock.c_str(), F_OK) == 0;
    }
    void Stop()
    {
        if (!started) return;
        __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd >= 0) {
            struct sockaddr_un sa{};
            sa.sun_family = AF_UNIX;
            snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock.c_str());
            (void)connect(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa));
            close(fd);
        }
        pthread_join(tid, nullptr);
        started = false;
        unlink(sock.c_str());
    }
};

std::vector<uint8_t> make_fps_blob_r3(int32_t fmin, int32_t fmax)
{
    using namespace OHOS::Camera;
    MetaEntry e{};
    e.tag_id = OHOS_CONTROL_AE_TARGET_FPS_RANGE;
    e.data_type = OHOS_META_TYPE_INT32;
    e.count = 2u;
    e.raw.resize(8u);
    int32_t vals[2] = {fmin, fmax};
    memcpy(e.raw.data(), vals, 8u);
    std::vector<uint8_t> blob;
    (void)OhosMetadataCodec::EncodeEntries({e}, blob);
    return blob;
}

/* Real local AF_UNIX SOCK_SEQPACKET cam_provider_v1 control socket mock for T3F:
 * Verifies exact production RELEASE -> RECLAIM FORCE -> ACQUIRE wire protocol
 * without custom_lease_ops_, matching cam_provider_sidecar_ctrl.c:4290-4365 semantics
 * where RELEASE only drops lease count (does NOT un-wedge provider) and ONLY
 * RECLAIM FORCE tears down the hung provider and clears `provider_wedged`. */
struct R3SeqPacketCtrlServer {
    std::string sock_path;
    int listen_fd = -1;
    std::atomic<bool> stop{false};
    std::atomic<bool> provider_wedged{false};
    bool always_stopping = false;
    uint32_t stopping_replies_remaining = 0u;
    uint32_t acquire_err11_stopping_remaining = 0u; /* simulates realistic ERR -11 STOPPING on ACQUIRE */
    uint32_t acquire_err10_stopping_remaining = 0u; /* simulates realistic ERR -10 STOPPING (-ECHILD) crash race */
    bool acquire_always_err11_stopping = false;
    uint32_t acquire_stall_ms_after_first = 0u;     /* simulates stalled respawn ACQUIRE on lease >= 2 */
    uint32_t release_stall_ms = 0u;                 /* simulates slow RELEASE response on wedged ctrl */
    bool in_backoff = false;                        /* cleared to false only by RECLAIM FORCE */

    std::mutex mu;
    std::vector<std::string> cmd_log;
    uint64_t next_lease_id = 0ULL;
    uint32_t reclaim_force_count = 0u;
    uint32_t acquire_attempts = 0u;
    std::thread th;
    bool started = false;

    bool Start(const std::string &path)
    {
        sock_path = path;
        unlink(sock_path.c_str());
        struct sockaddr_un addr{};
        if (sock_path.size() >= sizeof(addr.sun_path)) return false;
        listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (listen_fd < 0) return false;
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1u);
        if (bind(listen_fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0 ||
            listen(listen_fd, 16) != 0) {
            close(listen_fd);
            listen_fd = -1;
            return false;
        }
        stop.store(false, std::memory_order_release);
        started = true;
        th = std::thread([this]() { Run(); });
        return true;
    }

    void Stop()
    {
        if (!started) return;
        stop.store(true, std::memory_order_release);
        if (th.joinable()) th.join();
        if (listen_fd >= 0) {
            close(listen_fd);
            listen_fd = -1;
        }
        unlink(sock_path.c_str());
        started = false;
    }

    ~R3SeqPacketCtrlServer() { Stop(); }

    void Run()
    {
        std::vector<int> peers;
        while (!stop.load(std::memory_order_acquire)) {
            std::vector<struct pollfd> pfds;
            pfds.reserve(1u + peers.size());
            pfds.push_back(pollfd{listen_fd, POLLIN, 0});
            for (int pfd : peers) pfds.push_back(pollfd{pfd, POLLIN, 0});
            int pr = poll(pfds.data(), static_cast<nfds_t>(pfds.size()), 10);
            if (pr <= 0) continue;

            if ((pfds[0].revents & POLLIN) != 0) {
                for (;;) {
                    int cfd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
                    if (cfd < 0) break;
                    peers.push_back(cfd);
                }
            }
            for (size_t i = peers.size(); i > 0u; --i) {
                const size_t idx = i - 1u;
                if (idx + 1u >= pfds.size()) continue;
                const short rev = pfds[idx + 1u].revents;
                if ((rev & (POLLIN | POLLHUP | POLLERR)) == 0) continue;
                char buf[256]{};
                ssize_t n = recv(peers[idx], buf, sizeof(buf) - 1u, MSG_DONTWAIT);
                if (n <= 0) {
                    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                    close(peers[idx]);
                    peers.erase(peers.begin() + static_cast<ptrdiff_t>(idx));
                    continue;
                }
                buf[n] = '\0';
                std::string cmd(buf);
                char resp[160]{};
                uint32_t delay_ms = 0u;
                {
                    std::lock_guard<std::mutex> lk(mu);
                    cmd_log.push_back(cmd);
                    if (strncmp(buf, "ACQUIRE", 7u) == 0) {
                        ++acquire_attempts;
                        if (acquire_attempts > 1u && acquire_stall_ms_after_first > 0u) {
                            delay_ms = acquire_stall_ms_after_first;
                        }
                        if (acquire_always_err11_stopping) {
                            snprintf(resp, sizeof(resp), "ERR -11 STOPPING");
                        } else if (acquire_attempts > 1u && acquire_err10_stopping_remaining > 0u) {
                            --acquire_err10_stopping_remaining;
                            snprintf(resp, sizeof(resp), "ERR -10 STOPPING");
                        } else if (acquire_attempts > 1u && acquire_err11_stopping_remaining > 0u) {
                            --acquire_err11_stopping_remaining;
                            snprintf(resp, sizeof(resp), "ERR -11 STOPPING");
                        } else if (acquire_attempts > 1u && in_backoff) {
                            snprintf(resp, sizeof(resp), "ERR -11 BACKOFF");
                        } else {
                            const uint64_t lid = ++next_lease_id;
                            snprintf(resp, sizeof(resp),
                                     "OK READY lease=%llu binderfs=/mock provider_pid=4242 resident=1",
                                     static_cast<unsigned long long>(lid));
                        }
                    } else if (strncmp(buf, "RELEASE", 7u) == 0) {
                        /* RELEASE alone does NOT kill a hung provider (READY->DRAINING only) */
                        if (release_stall_ms > 0u) delay_ms = release_stall_ms;
                        snprintf(resp, sizeof(resp), "OK RELEASED active=0 state=DRAINING");
                    } else if (strcmp(buf, "HEARTBEAT") == 0) {
                        snprintf(resp, sizeof(resp), "OK ALIVE active=1 state=READY");
                    } else if (strcmp(buf, "RECLAIM FORCE") == 0) {
                        ++reclaim_force_count;
                        in_backoff = false;
                        if (always_stopping) {
                            provider_wedged.store(false, std::memory_order_release);
                            snprintf(resp, sizeof(resp), "OK STOPPING resident=1");
                        } else if (stopping_replies_remaining > 0u) {
                            --stopping_replies_remaining;
                            snprintf(resp, sizeof(resp), "OK STOPPING resident=1");
                        } else {
                            provider_wedged.store(false, std::memory_order_release);
                            snprintf(resp, sizeof(resp), "OK IDLE resident=0");
                        }
                    } else {
                        snprintf(resp, sizeof(resp), "ERR -22 unknown");
                    }
                }
                if (delay_ms > 0u) {
                    uint32_t rem = delay_ms;
                    while (rem > 0u && !stop.load(std::memory_order_acquire)) {
                        const uint32_t step = (rem > 10u) ? 10u : rem;
                        struct timespec nap{0, static_cast<long>(step) * 1000000L};
                        nanosleep(&nap, nullptr);
                        rem -= step;
                    }
                }
                (void)send(peers[idx], resp, strlen(resp), MSG_NOSIGNAL);
            }
        }
        for (int pfd : peers) close(pfd);
    }
};

struct R3FrontBlobOverrideCtx {
    CamBackendRouter *router = nullptr;
    uint32_t sof_w = 4096u;
    uint32_t sof_h = 3072u;
};

int r3_front_blob_capture_still_v2(
    void *ctx,
    uint32_t /*still_kind*/,
    const struct dijun_isp_render_params * /*params*/,
    int dmabuf_fd,
    uint8_t *mapped_buf,
    size_t buf_bytes,
    uint32_t /*flash_flags*/,
    const struct dijun_cam_settings * /*settings*/,
    uint32_t * /*out_raw_w*/,
    uint32_t * /*out_raw_h*/,
    uint8_t * /*out_raw_cfa*/,
    float /*out_cc_gains*/[4],
    uint8_t * /*out_cc_valid*/,
    struct dijun_flash_converge_stats * /*out_fstats*/,
    size_t *out_blob_jpeg_len)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    if (!fctx || dmabuf_fd < 0 || !mapped_buf || buf_bytes < 4096u || !out_blob_jpeg_len) return -EINVAL;
    write_valid_jpeg_blob_to_fd(dmabuf_fd, fctx->sof_w, fctx->sof_h);
    uint32_t bsz = 0u;
    memcpy(&bsz, mapped_buf + buf_bytes - 4u, 4u);
    *out_blob_jpeg_len = bsz;
    return (bsz >= 64u) ? 0 : -EIO;
}

int r3_fwd_init(void *ctx)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    return CamBackendRouter::ServerOps()->init(fctx->router);
}
int r3_fwd_ensure_ready(void *ctx)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    return CamBackendRouter::ServerOps()->ensure_ready(fctx->router);
}
int r3_fwd_release_idle_lease(void *ctx)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    return CamBackendRouter::ServerOps()->release_idle_lease(fctx->router);
}
void r3_fwd_shutdown(void *ctx)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    CamBackendRouter::ServerOps()->shutdown(fctx->router);
}
int r3_fwd_configure_stream(
    void *ctx, uint32_t sid, uint32_t pw, uint32_t ph, uint32_t fmt, uint32_t cw, uint32_t ch,
    const struct dijun_cam_settings *s)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    return CamBackendRouter::ServerOps()->configure_stream(fctx->router, sid, pw, ph, fmt, cw, ch, s);
}
int r3_fwd_stop_stream(void *ctx)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    return CamBackendRouter::ServerOps()->stop_stream(fctx->router);
}
int r3_fwd_update_settings(void *ctx, const struct dijun_cam_settings *s)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    return CamBackendRouter::ServerOps()->update_settings(fctx->router, s);
}
bool r3_fwd_is_transport_dead(void *ctx)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    return CamBackendRouter::ServerOps()->is_transport_dead(fctx->router);
}
uint32_t r3_fwd_enum_sensors(void *ctx, struct dijun_cam_sensor_desc *out, uint32_t max_n)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    return CamBackendRouter::ServerOps()->enum_sensors(fctx->router, out, max_n);
}
void r3_fwd_fill_hal_status(void *ctx, struct dijun_os4_hal_status *out)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    CamBackendRouter::ServerOps()->fill_hal_status(fctx->router, out);
}
void r3_fwd_get_latest_hw_meta(void *ctx, struct dijun_hw_result_meta *out)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    CamBackendRouter::ServerOps()->get_latest_hw_meta(fctx->router, out);
}
void r3_fwd_fill_hw_diag(void *ctx, struct dijun_os4_hw_diag *out)
{
    auto *fctx = static_cast<R3FrontBlobOverrideCtx *>(ctx);
    CamBackendRouter::ServerOps()->fill_hw_diag(fctx->router, out);
}

/* ==================== T1: P0-A 50MP HIGH-RES ==================== */

void run_t1_highres_50mp(const std::string &truth_conf, const std::string &scratch_dir)
{
    printf("=== [T1] P0-A 50MP HIGH-RES Preflight Guard + L10316 Normal Reconnect/Retry + 0x9004 No-SDK ===\n");

    /* T1A: Pure helper + mutation counter-proofs */
    TCHECK(!Os4AidlHalBackend::ShouldUseHighResGpmSafeFallback(false, 14u, 8192u, 6144u, false, false, true, false),
           "T1A gpm_ok=true latched=false does NOT downgrade 8192x6144");
    TCHECK(Os4AidlHalBackend::ShouldUseHighResGpmSafeFallback(false, 14u, 8192u, 6144u, false, false, false, false),
           "T1A gpm_ok=false guards mode=14 8192x6144 BEFORE XrCamProvider SIGABRT");
    TCHECK(Os4AidlHalBackend::ShouldUseHighResGpmSafeFallback(false, 14u, 0u, 0u, false, false, false, false),
           "T1A gpm_ok=false guards preview-only mode=14 (0x0) onto safe 0x9002 4096x3072");
    TCHECK(!Os4AidlHalBackend::ShouldUseHighResGpmSafeFallback(false, 14u, 4096u, 2304u, false, false, false, false),
           "T1A explicit non-50MP 16:9 (4096x2304) in mode=14 is NOT clobbered to 4096x3072");
    TCHECK(!Os4AidlHalBackend::ShouldUseHighResGpmSafeFallback(false, 14u, 3072u, 3072u, false, false, false, false),
           "T1A explicit non-50MP 1:1 (3072x3072) in mode=14 is NOT clobbered to 4096x3072");
    TCHECK(Os4AidlHalBackend::ShouldUseHighResGpmSafeFallback(false, 0u, 8192u, 6144u, false, false, true, true),
           "T1A runtime latched_off=true guards subsequent 8192x6144 captures");
    TCHECK(!Os4AidlHalBackend::ShouldUseHighResGpmSafeFallback(false, 1u, 4096u, 3072u, false, false, false, false),
           "T1A regular 12MP photo unaffected by GPM guard");
    TCHECK(!Os4AidlHalBackend::ShouldUseHighResGpmSafeFallback(true, 14u, 8192u, 6144u, false, false, false, false),
           "T1A front camera unaffected by GPM guard");
    TCHECK(!Os4AidlHalBackend::ShouldUseHighResGpmSafeFallback(false, 14u, 8192u, 6144u, true, false, false, false),
           "T1A RAW16 UltraRAW unaffected by GPM guard");
    TCHECK(!Os4AidlHalBackend::ShouldUseHighResGpmSafeFallback(false, 14u, 8192u, 6144u, false, true, false, false),
           "T1A opt-in 0x9004 unaffected by 0x0000 GPM guard");

    /* T1B: Live-device OpenCL-absent preflight (gpm_upscale_supported=false) -> ZERO 8192x6144 GPM crash! */
    for (uint32_t req_sid : {0u, 4u}) {
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.crash_normal_50mp_epipe = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf, /*gpm_upscale_supported=*/false);

        TCHECK(b.ConfigureStreams(req_sid, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T1B preflight-guarded mode=14 ConfigureStreams ok");
        TCHECK(mock.cfg_8192_count.load() == 0u && mock.normal_50mp_crash_count.load() == 0u,
               "T1B preflight guard NEVER submits doomed 8192x6144 GPM config to XrCamProvider");
        if (req_sid == 0u) {
            TCHECK(mock.active_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
                       mock.last_streams.size() == 2u &&
                       mock.last_streams[1].w == 4096 && mock.last_streams[1].h == 3072 &&
                       mock.last_streams[1].fmt == DIJUN_HAL_PIXEL_FMT_BLOB,
                   "T1B sid=0 preflight routes cleanly to silicon-proven 0x9002 4096x3072 BLOB");
        } else {
            TCHECK(mock.active_op_mode == DIJUN_OS4_OPMODE_NORMAL &&
                       mock.last_streams.size() == 2u &&
                       mock.last_streams[1].w == 4096 && mock.last_streams[1].h == 3072 &&
                       mock.last_streams[1].fmt == DIJUN_HAL_PIXEL_FMT_BLOB,
                   "T1B sid=4 preflight routes cleanly to 0x0000 4096x3072 BLOB (in==out, GPMUpscale=Disable)");
        }

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t1b_still", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = req_sid; p.frame_number = 10u; p.width = 8192u; p.height = 6144u; p.stride = 8192u;
        struct dijun_cam_settings set{};
        set.operation_mode = 14u;
        size_t jpg_len = 0u;
        const uint32_t cfgs_before = mock.cfg_count.load();
        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        uint32_t sof_w = 0u, sof_h = 0u;
        const bool t1b_ok = (rc == 0 && jpg_len >= 64u &&
                             dijun_jpeg_extract_blob_payload(mp, jpg_len, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                             sof_w == 4096u && sof_h == 3072u);
        if (!t1b_ok) {
            struct dijun_aidl_backend_diag ed{}; b.GetDiag(&ed);
            fprintf(stderr, "  [DIAG T1B sid=%u] rc=%d jpg_len=%zu sof=%ux%u stage=%s reason=%s rej=%u\n",
                    req_sid, rc, jpg_len, sof_w, sof_h, dijun_aidl_stage_name(ed.fail_stage), ed.reason, ed.still_blob_integrity_rejects);
        }
        TCHECK(t1b_ok,
               "T1B CaptureStill produces valid 4096x3072 JPEG with zero SIGABRT");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(mock.cfg_count.load() == cfgs_before &&
                   d.still_sof_dim_mismatches == 0u &&
                   d.highres_gpm_preflight_guarded >= 1u,
               "T1B zero redundant reconfigure, zero SOF dim mismatch, preflight guard counter incremented");
        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
    }

    /* T1C: L10316 runtime 0x0000 NORMAL 50MP -EPIPE reconnect + reconfigure + retry (Direct & HBM) */
    for (bool hbm : {false, true}) {
        R3MockProvider mock;
        mock.enable_hbm = hbm;
        mock.crash_normal_50mp_epipe = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf, /*gpm_upscale_supported=*/true);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T1C initial 0x0000 NORMAL 8192x6144 ConfigureStreams ok");
        TCHECK(mock.active_op_mode == DIJUN_OS4_OPMODE_NORMAL &&
                   mock.last_streams.size() == 2u &&
                   mock.last_streams[1].w == 8192 && mock.last_streams[1].h == 6144 &&
                   mock.last_streams[1].fmt == DIJUN_HAL_PIXEL_FMT_BLOB,
               "T1C initial config sent 0x0000 NORMAL 8192x6144 BLOB");

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t1c_still", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 20u; p.width = 8192u; p.height = 6144u; p.stride = 8192u;
        struct dijun_cam_settings set{};
        set.operation_mode = 14u;
        size_t jpg_len = 0u;

        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        uint32_t sof_w = 0u, sof_h = 0u;
        TCHECK(rc == 0 && jpg_len >= 64u &&
                   dijun_jpeg_extract_blob_payload(mp, jpg_len, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                   sof_w == 4096u && sof_h == 3072u,
               hbm ? "T1C(HBM) L10316 -EPIPE auto-reconnect+retry produced valid JPEG"
                   : "T1C(Direct) L10316 -EPIPE auto-reconnect+retry produced valid JPEG");

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(mock.normal_50mp_crash_count.load() == 1u &&
                   d.highres_normal_reconnect_retry_count == 1u &&
                   d.still_sof_dim_mismatches == 0u &&
                   d.fail_stage == DIJUN_AIDL_STAGE_NONE &&
                   d.last_errno == 0 &&
                   d.reconnect_attempts >= 1u,
               "T1C exact 1 crash -> latched off, fault cleared, reconnect+retry counter preserved");

        /* Second shutter in mode=14 MUST stay latched off (ZERO second crash!) */
        jpg_len = 0u;
        p.frame_number = 21u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &p, mfd, mp, cap_sz, 0u, &set,
                              nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len) == 0 &&
                   mock.normal_50mp_crash_count.load() == 1u,
               "T1C second mode=14 shutter stays latched on safe 4096x3072 with 0 extra crashes");

        char sum[4096]{};
        b.FormatDiagSummary(sum, sizeof(sum));
        TCHECK(strstr(sum, "r7_1=cinema_no_sat:") != nullptr &&
                   strstr(sum, "r3_cam=hr_retry:1,hr_gpm_guard:") != nullptr,
               "T1C FormatDiagSummary preserves r7_1 and exposes r3_cam telemetry");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
    }

    /* T1D: Opt-in 0x9004 MUST NOT inject com.xiaomi.camera.sdk.enabled=1 (0x9002 retains it) */
    {
        R3MockProvider mock;
        mock.enable_hbm = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf, true, /*allow_super_hd_0x9004=*/true);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T1D opt-in 0x9004 ConfigureStreams ok");
        TCHECK(mock.active_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC &&
                   mock.last_sess_has_remosaic && mock.last_sess_remosaic == 1u &&
                   !mock.last_sess_has_sdk_en,
               "T1D 0x9004 sessionParams sets remosaic=1 and OMITS com.xiaomi.camera.sdk.enabled");

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t1d_9004", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 30u; p.width = 8192u; p.height = 6144u; p.stride = 8192u;
        struct dijun_cam_settings set{}; set.operation_mode = 14u;
        size_t jpg_len = 0u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &p, mfd, mp, cap_sz, 0u, &set,
                              nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len) == 0,
               "T1D 0x9004 CaptureStill ok");
        TCHECK(!mock.all_reqs.empty() && !mock.all_reqs.back().has_sdk_en,
               "T1D 0x9004 CaptureRequest OMITS com.xiaomi.camera.sdk.enabled");

        /* Confirm 0x9002 SAT still injects com.xiaomi.camera.sdk.enabled=1 */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 1u, false,
                                  nullptr, 0u, nullptr) == 0 &&
                   mock.active_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
                   mock.last_sess_has_sdk_en && mock.last_sess_sdk_en == 1u,
               "T1D 0x9002 SAT still injects com.xiaomi.camera.sdk.enabled=1");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
    }

    /* T1E (b000046-r4 P0-2 / NEW-AG): Strictly Fail-Closed DefaultConfig + isolated OpenCL probe.
     *   - DefaultConfig ALWAYS sets highres_gpm_upscale_supported=false (even if env is unset/0/1).
     *   - Static access(R_OK) MUST NEVER approve 8192x6144 even when a genuine working OpenCL .so,
     *     Mali .so, and RW /dev/mali0 all exist without explicit DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE=1.
     *   - Even with explicit opt-in ("1"), the isolated child probe MUST pass dlopen +
     *     clGetPlatformIDs + clGetDeviceIDs(GPU) + clCreateContext; any failure, crash (SIGABRT/
     *     SIGSEGV), or timeout MUST Fail-Closed false with zero zombies and zero FD leaks. */
    {
        const int fd_t1e_start = count_open_fds();
        const std::string p_mali_hyb = scratch_dir + "/probe_hybris_mali.so";
        const std::string p_mali_dev = scratch_dir + "/probe_dev_mali0";
        const std::string p_empty_ocl = scratch_dir + "/probe_empty_libOpenCL.so";
        const std::string p_missing = scratch_dir + "/probe_does_not_exist";
        auto touch_file = [](const std::string &path, mode_t mode) {
            int fd = open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, mode);
            if (fd >= 0) {
                (void)fchmod(fd, mode);
                close(fd);
            }
        };
        auto build_fake_ocl_so = [&](const std::string &tag, const char *c_src) -> std::string {
            const std::string src_p = scratch_dir + "/fake_ocl_" + tag + ".c";
            const std::string so_p = scratch_dir + "/fake_ocl_" + tag + ".so";
            FILE *fp = fopen(src_p.c_str(), "w");
            if (!fp) return "";
            fputs(c_src, fp);
            fclose(fp);
            const pid_t cpid = fork();
            if (cpid == 0) {
                setenv("TMPDIR", scratch_dir.c_str(), 1);
                char *const argv_cc[] = {
                    const_cast<char *>("/usr/bin/clang"),
                    const_cast<char *>("-shared"),
                    const_cast<char *>("-fPIC"),
                    const_cast<char *>("-O2"),
                    const_cast<char *>("-Wno-unused-parameter"),
                    const_cast<char *>(src_p.c_str()),
                    const_cast<char *>("-o"),
                    const_cast<char *>(so_p.c_str()),
                    nullptr,
                };
                execv("/usr/bin/clang", argv_cc);
                _exit(127);
            }
            int st = 0;
            if (cpid > 0) {
                while (waitpid(cpid, &st, 0) < 0 && errno == EINTR) {}
            }
            unlink(src_p.c_str());
            return (cpid > 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0) ? so_p : "";
        };

        touch_file(p_mali_hyb, 0644);
        touch_file(p_mali_dev, 0666);
        touch_file(p_empty_ocl, 0644);

        /* 1. DefaultConfig Fail-Closed gate (unset / "0" / even "1" never bypasses runtime probe) */
        const char *orig_gpm_env = getenv("DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE");
        const bool had_orig_gpm_env = (orig_gpm_env != nullptr);
        const std::string saved_gpm_env = had_orig_gpm_env ? std::string(orig_gpm_env) : std::string();
        {
            unsetenv("DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE");
            struct dijun_aidl_backend_cfg dcfg{};
            Os4AidlHalBackend::InitDefaultConfig(&dcfg);
            TCHECK(!dcfg.highres_gpm_upscale_supported,
                   "T1E InitDefaultConfig defaults highres_gpm_upscale_supported to Fail-Closed false (env unset)");

            setenv("DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE", "0", 1);
            Os4AidlHalBackend::InitDefaultConfig(&dcfg);
            TCHECK(!dcfg.highres_gpm_upscale_supported,
                   "T1E InitDefaultConfig keeps highres_gpm_upscale_supported false when env=0");

            setenv("DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE", "1", 1);
            Os4AidlHalBackend::InitDefaultConfig(&dcfg);
            TCHECK(!dcfg.highres_gpm_upscale_supported,
                   "T1E InitDefaultConfig NEVER bypasses OpenCL probe even when env=1");
        }
        if (had_orig_gpm_env) {
            setenv("DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE", saved_gpm_env.c_str(), 1);
        } else {
            unsetenv("DIJUN_CAM_ALLOW_50MP_GPM_UPSCALE");
        }

        /* 2. Build fake OpenCL shared objects for full isolated-probe coverage */
        const std::string so_ok = build_fake_ocl_so("ok",
            "#include <stdint.h>\n"
            "#include <stddef.h>\n"
            "static int g_plat = 1, g_dev = 2, g_ctx = 3;\n"
            "int32_t clGetPlatformIDs(uint32_t n, void **p, uint32_t *out) {\n"
            "  if (out) *out = 1u;\n"
            "  if (p && n >= 1u) p[0] = &g_plat;\n"
            "  return 0;\n"
            "}\n"
            "int32_t clGetDeviceIDs(void *pl, uint64_t dt, uint32_t n, void **d, uint32_t *out) {\n"
            "  if (pl != &g_plat || (dt & 4ULL) == 0ULL) return -1;\n"
            "  if (out) *out = 1u;\n"
            "  if (d && n >= 1u) d[0] = &g_dev;\n"
            "  return 0;\n"
            "}\n"
            "void *clCreateContext(const intptr_t *props, uint32_t nd, void *const *devs,\n"
            "                      void (*cb)(const char *, const void *, size_t, void *),\n"
            "                      void *ud, int32_t *err) {\n"
            "  if (!props || props[0] != 0x1084 || props[1] != (intptr_t)&g_plat || nd != 1u || !devs || devs[0] != &g_dev) {\n"
            "    if (err) *err = -30; return NULL;\n"
            "  }\n"
            "  if (err) *err = 0;\n"
            "  return &g_ctx;\n"
            "}\n"
            "int32_t clReleaseContext(void *ctx) { return (ctx == &g_ctx) ? 0 : -34; }\n");

        const std::string so_missing_sym = build_fake_ocl_so("nosym",
            "#include <stdint.h>\n"
            "int32_t clGetPlatformIDs(uint32_t n, void **p, uint32_t *out) { if (out) *out = 1u; return 0; }\n"
            "int32_t clGetDeviceIDs(void *pl, uint64_t dt, uint32_t n, void **d, uint32_t *out) { if (out) *out = 1u; return 0; }\n");

        const std::string so_no_plat = build_fake_ocl_so("noplat",
            "#include <stdint.h>\n"
            "#include <stddef.h>\n"
            "int32_t clGetPlatformIDs(uint32_t n, void **p, uint32_t *out) { if (out) *out = 0u; return -1001; }\n"
            "int32_t clGetDeviceIDs(void *pl, uint64_t dt, uint32_t n, void **d, uint32_t *out) { return -1; }\n"
            "void *clCreateContext(const intptr_t *pr, uint32_t nd, void *const *dv, void (*cb)(const char *, const void *, size_t, void *), void *ud, int32_t *e) { if (e) *e = -1; return NULL; }\n");

        const std::string so_no_gpu = build_fake_ocl_so("nogpu",
            "#include <stdint.h>\n"
            "#include <stddef.h>\n"
            "static int g_plat = 1;\n"
            "int32_t clGetPlatformIDs(uint32_t n, void **p, uint32_t *out) { if (out) *out = 1u; if (p && n >= 1u) p[0] = &g_plat; return 0; }\n"
            "int32_t clGetDeviceIDs(void *pl, uint64_t dt, uint32_t n, void **d, uint32_t *out) { if (out) *out = 0u; return -1; }\n"
            "void *clCreateContext(const intptr_t *pr, uint32_t nd, void *const *dv, void (*cb)(const char *, const void *, size_t, void *), void *ud, int32_t *e) { if (e) *e = -1; return NULL; }\n");

        const std::string so_ctx_fail = build_fake_ocl_so("ctxfail",
            "#include <stdint.h>\n"
            "#include <stddef.h>\n"
            "static int g_plat = 1, g_dev = 2;\n"
            "int32_t clGetPlatformIDs(uint32_t n, void **p, uint32_t *out) { if (out) *out = 1u; if (p && n >= 1u) p[0] = &g_plat; return 0; }\n"
            "int32_t clGetDeviceIDs(void *pl, uint64_t dt, uint32_t n, void **d, uint32_t *out) { if (out) *out = 1u; if (d && n >= 1u) d[0] = &g_dev; return 0; }\n"
            "void *clCreateContext(const intptr_t *pr, uint32_t nd, void *const *dv, void (*cb)(const char *, const void *, size_t, void *), void *ud, int32_t *e) { if (e) *e = -6; return NULL; }\n");

        const std::string so_ctx_bad_err = build_fake_ocl_so("ctxbaderr",
            "#include <stdint.h>\n"
            "#include <stddef.h>\n"
            "static int g_plat = 1, g_dev = 2, g_ctx = 3;\n"
            "int32_t clGetPlatformIDs(uint32_t n, void **p, uint32_t *out) { if (out) *out = 1u; if (p && n >= 1u) p[0] = &g_plat; return 0; }\n"
            "int32_t clGetDeviceIDs(void *pl, uint64_t dt, uint32_t n, void **d, uint32_t *out) { if (out) *out = 1u; if (d && n >= 1u) d[0] = &g_dev; return 0; }\n"
            "void *clCreateContext(const intptr_t *pr, uint32_t nd, void *const *dv, void (*cb)(const char *, const void *, size_t, void *), void *ud, int32_t *e) { if (e) *e = -30; return &g_ctx; }\n");

        const std::string so_crash_abrt = build_fake_ocl_so("abrt",
            "#include <signal.h>\n"
            "#include <stdint.h>\n"
            "#include <stddef.h>\n"
            "static int g_plat = 1, g_dev = 2;\n"
            "int32_t clGetPlatformIDs(uint32_t n, void **p, uint32_t *out) { if (out) *out = 1u; if (p && n >= 1u) p[0] = &g_plat; return 0; }\n"
            "int32_t clGetDeviceIDs(void *pl, uint64_t dt, uint32_t n, void **d, uint32_t *out) { if (out) *out = 1u; if (d && n >= 1u) d[0] = &g_dev; return 0; }\n"
            "void *clCreateContext(const intptr_t *pr, uint32_t nd, void *const *dv, void (*cb)(const char *, const void *, size_t, void *), void *ud, int32_t *e) { raise(SIGABRT); return NULL; }\n");

        const std::string so_crash_segv = build_fake_ocl_so("segv",
            "#include <signal.h>\n"
            "#include <stdint.h>\n"
            "#include <stddef.h>\n"
            "static int g_plat = 1, g_dev = 2;\n"
            "int32_t clGetPlatformIDs(uint32_t n, void **p, uint32_t *out) { if (out) *out = 1u; if (p && n >= 1u) p[0] = &g_plat; return 0; }\n"
            "int32_t clGetDeviceIDs(void *pl, uint64_t dt, uint32_t n, void **d, uint32_t *out) { if (out) *out = 1u; if (d && n >= 1u) d[0] = &g_dev; return 0; }\n"
            "void *clCreateContext(const intptr_t *pr, uint32_t nd, void *const *dv, void (*cb)(const char *, const void *, size_t, void *), void *ud, int32_t *e) { raise(SIGSEGV); return NULL; }\n");

        const std::string so_hang = build_fake_ocl_so("hang",
            "#include <stdint.h>\n"
            "#include <stddef.h>\n"
            "#include <unistd.h>\n"
            "static int g_plat = 1, g_dev = 2;\n"
            "int32_t clGetPlatformIDs(uint32_t n, void **p, uint32_t *out) { if (out) *out = 1u; if (p && n >= 1u) p[0] = &g_plat; return 0; }\n"
            "int32_t clGetDeviceIDs(void *pl, uint64_t dt, uint32_t n, void **d, uint32_t *out) { if (out) *out = 1u; if (d && n >= 1u) d[0] = &g_dev; return 0; }\n"
            "void *clCreateContext(const intptr_t *pr, uint32_t nd, void *const *dv, void (*cb)(const char *, const void *, size_t, void *), void *ud, int32_t *e) { sleep(30); return NULL; }\n");

        TCHECK(!so_ok.empty() && !so_missing_sym.empty() && !so_no_plat.empty() &&
                   !so_no_gpu.empty() && !so_ctx_fail.empty() && !so_ctx_bad_err.empty() &&
                   !so_crash_abrt.empty() && !so_crash_segv.empty() && !so_hang.empty(),
               "T1E compiled all 9 isolated fake OpenCL probe libraries");

        /* 3. Without explicit opt-in ("1"), ALWAYS Fail-Closed false even when working OpenCL + Mali + /dev/mali0 exist! */
        for (const char *bad_env : {static_cast<const char *>(nullptr), "", "0", "true", "2", "10"}) {
            TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                       so_ok.c_str(), p_mali_hyb.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), bad_env),
                   "T1E without explicit env=='1' ALWAYS returns false even when working OpenCL + Mali + /dev/mali0 exist");
        }

        /* 4. With explicit opt-in ("1"): static access(R_OK) on empty/non-ELF file MUST fail closed */
        TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                   p_empty_ocl.c_str(), p_mali_hyb.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), "1"),
               "T1E opt-in='1' rejects static non-ELF libOpenCL.so (stops access(R_OK) false positive)");
        TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                   p_missing.c_str(), p_mali_hyb.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), "1"),
               "T1E opt-in='1' missing libOpenCL.so -> false");
        TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                   so_ok.c_str(), p_missing.c_str(), p_missing.c_str(), p_mali_dev.c_str(), "1"),
               "T1E opt-in='1' missing libGLES_mali.so -> false");
        TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                   so_ok.c_str(), p_missing.c_str(), p_mali_hyb.c_str(), p_missing.c_str(), "1"),
               "T1E opt-in='1' missing /dev/mali0 -> false");
        if (geteuid() != 0) {
            (void)chmod(p_mali_dev.c_str(), 0444);
            TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                       so_ok.c_str(), p_missing.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), "1"),
                   "T1E opt-in='1' read-only /dev/mali0 -> false");
            (void)chmod(p_mali_dev.c_str(), 0666);
        }

        /* 5. With explicit opt-in ("1"): failure at ANY OpenCL stage or child signal crash / hang -> Fail-Closed false */
        TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                   so_missing_sym.c_str(), p_missing.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), "1"),
               "T1E opt-in='1' missing clCreateContext symbol -> false");
        TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                   so_no_plat.c_str(), p_missing.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), "1"),
               "T1E opt-in='1' clGetPlatformIDs 0 platforms -> false");
        TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                   so_no_gpu.c_str(), p_missing.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), "1"),
               "T1E opt-in='1' clGetDeviceIDs no GPU -> false");
        TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                   so_ctx_fail.c_str(), p_missing.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), "1"),
               "T1E opt-in='1' clCreateContext NULL -> false");
        TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                   so_ctx_bad_err.c_str(), p_missing.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), "1"),
               "T1E opt-in='1' clCreateContext non-zero errcode -> false");
        TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                   so_crash_abrt.c_str(), p_missing.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), "1"),
               "T1E opt-in='1' child SIGABRT isolated & Fail-Closed false");
        TCHECK(!Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                   so_crash_segv.c_str(), p_missing.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), "1"),
               "T1E opt-in='1' child SIGSEGV isolated & Fail-Closed false");

        {
            struct timespec ts0{}, ts1{};
            clock_gettime(CLOCK_MONOTONIC, &ts0);
            const bool hang_ok = Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                so_hang.c_str(), p_missing.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), "1", 250u);
            clock_gettime(CLOCK_MONOTONIC, &ts1);
            const int64_t el_ms = (ts1.tv_sec - ts0.tv_sec) * 1000LL + (ts1.tv_nsec - ts0.tv_nsec) / 1000000LL;
            TCHECK(!hang_ok && el_ms >= 200LL && el_ms < 2500LL,
                   "T1E opt-in='1' hanging child killed cleanly on timeout_ms=250 -> Fail-Closed false");
        }

        /* 6. Positive gate: opt-in='1' + Mali + /dev/mali0 RW + full OpenCL API pass -> true */
        TCHECK(Os4AidlHalBackend::ProbeHighResOpenClUpscaleSupport(
                   so_ok.c_str(), p_missing.c_str(), p_mali_hyb.c_str(), p_mali_dev.c_str(), "1"),
               "T1E opt-in='1' + working dlopen/clGetPlatformIDs/clGetDeviceIDs/clCreateContext -> true");

        /* 7. Zero zombies & zero FD leaks across all 15+ probe invocations */
        int zst = 0;
        const pid_t zpid = waitpid(-1, &zst, WNOHANG);
        TCHECK(zpid == -1 && errno == ECHILD, "T1E zero un-reaped zombie probe child processes");
        TCHECK(count_open_fds() == fd_t1e_start, "T1E zero FD leak across all isolated OpenCL probes");

        unlink(p_mali_hyb.c_str());
        unlink(p_mali_dev.c_str());
        unlink(p_empty_ocl.c_str());
        if (!so_ok.empty()) unlink(so_ok.c_str());
        if (!so_missing_sym.empty()) unlink(so_missing_sym.c_str());
        if (!so_no_plat.empty()) unlink(so_no_plat.c_str());
        if (!so_no_gpu.empty()) unlink(so_no_gpu.c_str());
        if (!so_ctx_fail.empty()) unlink(so_ctx_fail.c_str());
        if (!so_ctx_bad_err.empty()) unlink(so_ctx_bad_err.c_str());
        if (!so_crash_abrt.empty()) unlink(so_crash_abrt.c_str());
        if (!so_crash_segv.empty()) unlink(so_crash_segv.c_str());
        if (!so_hang.empty()) unlink(so_hang.c_str());
    }

    /* T1F (Review Fix #3): DijunCamServerCore::HandleCaptureStill 50MP GPM safe fallback SOF
     * exemption MUST cover ALL rear >=8000x6000 requests (mode=14 HIGH-RES, mode=1 PHOTO 50MP,
     * mode=10 PRO 50MP) returning 4096x3072, while still flagging unexpected dims AND front! */
    {
        const std::string pconf = scratch_dir + "/t1f_prov.conf";
        const std::string diag_p = scratch_dir + "/t1f_diag.txt";
        const std::string act_p = scratch_dir + "/t1f_active.state";
        const std::string cam_sock = scratch_dir + "/t1f_cam.v1";
        const std::string dump_d = scratch_dir + "/t1f_caps";
        (void)mkdir(dump_d.c_str(), 0755);
        write_provider_conf(pconf, scratch_dir);
        setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_p.c_str(), 1);
        setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", act_p.c_str(), 1);

        R3MockProvider mock;
        mock.enable_hbm = true;
        CamBackendRouter router;
        TCHECK(router.LoadConfigFile(pconf.c_str()) == 0, "T1F LoadConfigFile ok");
        router.SetHighResGpmUpscaleSupported(false);
        mock.backend = &router.aidl_backend();
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        struct dijun_aidl_lease_ops lops{};
        lops.request = &R3MockProvider::MockLeaseReq;
        router.aidl_backend().SetTransportOps(&bops, &mock);
        router.aidl_backend().SetLeaseOps(&lops, &mock);

        DijunCamServerCore core;
        TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, dump_d.c_str(), true) == 0,
               "T1F InitAidlBackend ok");
        R3ServerThreadHelper runner;
        TCHECK(runner.Start(&core, cam_sock), "T1F ServerRunner started");

        DijunCamClientSession cli;
        TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T1F client connect ok");
        struct dijun_cam_acquire_resp aresp{};
        TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0, "T1F acquire rear ok");
        TCHECK(cli.ConfigureStreams(1920u, 1440u, 8192u, 6144u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0,
               "T1F configure rear 8192x6144 ok");

        /* T1F-1..3: Rear mode=14 (HIGH-RES), mode=1 (PHOTO 50MP), mode=10 (PRO 50MP) -> 0 SOF mismatch */
        const uint32_t rear_modes[3] = {14u, 1u, 10u};
        for (size_t mi = 0u; mi < 3u; ++mi) {
            struct dijun_cam_settings st{};
            st.session_id = aresp.session_id;
            st.operation_mode = rear_modes[mi];
            st.ae_mode = 1u; st.af_mode = 4u; st.awb_mode = 1u;
            st.fps_min = 15; st.fps_max = 30; st.jpeg_quality = 95u;
            TCHECK(cli.UpdateSettings(st) == 0, "T1F UpdateSettings rear 50MP ok");
            int jfd = -1;
            struct dijun_cam_still_resp sresp{};
            int crc = cli.CaptureStill(static_cast<uint32_t>(10u + mi), 8192u, 6144u, 95u, false, nullptr,
                                       &jfd, &sresp, 0u);
            TCHECK(crc == 0 && jfd >= 0 && sresp.width == 4096u && sresp.height == 3072u &&
                       core.still_exif_sof_mismatches() == 0u,
                   "T1F rear 50MP GPM safe fallback (mode=14/1/10) yields 4096x3072 with 0 SOF mismatch");
            if (jfd >= 0) close(jfd);
        }

        /* T1F-4 (Negative): Rear 50MP returning unexpected SOF 1920x1440 MUST increment mismatch! */
        mock.override_blob_sof_w = 1920u;
        mock.override_blob_sof_h = 1440u;
        {
            int jfd = -1;
            struct dijun_cam_still_resp sresp{};
            int crc = cli.CaptureStill(20u, 8192u, 6144u, 95u, false, nullptr, &jfd, &sresp, 0u);
            TCHECK(crc == 0 && jfd >= 0 && sresp.width == 1920u && sresp.height == 1440u &&
                       core.still_exif_sof_mismatches() == 1u,
                   "T1F-4 negative: rear 50MP unexpected SOF 1920x1440 increments still_exif_sof_mismatches");
            if (jfd >= 0) close(jfd);
        }
        mock.override_blob_sof_w = 0u;
        mock.override_blob_sof_h = 0u;

        cli.ReleaseSession(0);
        cli.Disconnect();
        runner.Stop();
        router.Shutdown();

        /* T1F-5 (Negative / Front): Front sensor_id=1 requesting 8192x6144 -> 4096x3072 MUST NOT be exempt */
        {
            R3MockProvider fmock;
            fmock.enable_hbm = true;
            CamBackendRouter frouter;
            TCHECK(frouter.LoadConfigFile(pconf.c_str()) == 0, "T1F-5 LoadConfigFile ok");
            frouter.SetHighResGpmUpscaleSupported(false);
            fmock.backend = &frouter.aidl_backend();
            frouter.aidl_backend().SetTransportOps(&bops, &fmock);
            frouter.aidl_backend().SetLeaseOps(&lops, &fmock);

            R3FrontBlobOverrideCtx fctx{};
            fctx.router = &frouter;
            fctx.sof_w = 4096u;
            fctx.sof_h = 3072u;
            struct DijunCamAidlOps fops{};
            fops.init = &r3_fwd_init;
            fops.ensure_ready = &r3_fwd_ensure_ready;
            fops.release_idle_lease = &r3_fwd_release_idle_lease;
            fops.shutdown = &r3_fwd_shutdown;
            fops.enum_sensors = &r3_fwd_enum_sensors;
            fops.fill_hal_status = &r3_fwd_fill_hal_status;
            fops.configure_stream = &r3_fwd_configure_stream;
            fops.stop_stream = &r3_fwd_stop_stream;
            fops.update_settings = &r3_fwd_update_settings;
            fops.capture_still_v2 = &r3_front_blob_capture_still_v2;
            fops.get_latest_hw_meta = &r3_fwd_get_latest_hw_meta;
            fops.fill_hw_diag = &r3_fwd_fill_hw_diag;
            fops.is_transport_dead = &r3_fwd_is_transport_dead;

            DijunCamServerCore fcore;
            TCHECK(fcore.InitAidlBackend(&fops, &fctx, dump_d.c_str(), true) == 0,
                   "T1F-5 InitAidlBackend front ok");
            R3ServerThreadHelper frunner;
            TCHECK(frunner.Start(&fcore, cam_sock), "T1F-5 front ServerRunner started");

            DijunCamClientSession fcli;
            TCHECK(fcli.Connect(cam_sock.c_str()) == 0, "T1F-5 front client connect ok");
            struct dijun_cam_acquire_resp faresp{};
            TCHECK(fcli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &faresp) == 0,
                   "T1F-5 acquire front device/1 ok");
            TCHECK(fcli.ConfigureStreams(1920u, 1440u, 8192u, 6144u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0,
                   "T1F-5 configure front ok");
            struct dijun_cam_settings fst{};
            fst.session_id = faresp.session_id;
            fst.operation_mode = 14u;
            fst.jpeg_quality = 95u;
            TCHECK(fcli.UpdateSettings(fst) == 0, "T1F-5 front UpdateSettings ok");

            int jfd = -1;
            struct dijun_cam_still_resp fsresp{};
            int crc = fcli.CaptureStill(30u, 8192u, 6144u, 95u, false, nullptr, &jfd, &fsresp, 0u);
            TCHECK(crc == 0 && jfd >= 0 && fsresp.width == 4096u && fsresp.height == 3072u &&
                       fcore.still_exif_sof_mismatches() == 1u,
                   "T1F-5 negative: front sensor_id=1 is NOT exempt from 50MP SOF mismatch counter");
            if (jfd >= 0) close(jfd);

            fcli.ReleaseSession(0);
            fcli.Disconnect();
            frunner.Stop();
            frouter.Shutdown();
        }

        /* T1F-6 (P2-1 Negative): Rear 50MP with highres_gpm_upscale_supported=true (GPM safe
         * fallback NOT triggered!) unexpectedly returning 4096x3072 SOF MUST increment mismatch! */
        {
            R3MockProvider umock;
            umock.enable_hbm = true;
            umock.override_blob_sof_w = 4096u;
            umock.override_blob_sof_h = 3072u;
            CamBackendRouter urouter;
            TCHECK(urouter.LoadConfigFile(pconf.c_str()) == 0, "T1F-6 LoadConfigFile ok");
            urouter.SetHighResGpmUpscaleSupported(true);
            umock.backend = &urouter.aidl_backend();
            urouter.aidl_backend().SetTransportOps(&bops, &umock);
            urouter.aidl_backend().SetLeaseOps(&lops, &umock);

            DijunCamServerCore ucore;
            TCHECK(ucore.InitAidlBackend(CamBackendRouter::ServerOps(), &urouter, dump_d.c_str(), true) == 0,
                   "T1F-6 InitAidlBackend ok");
            R3ServerThreadHelper urunner;
            TCHECK(urunner.Start(&ucore, cam_sock), "T1F-6 ServerRunner started");

            DijunCamClientSession ucli;
            TCHECK(ucli.Connect(cam_sock.c_str()) == 0, "T1F-6 client connect ok");
            struct dijun_cam_acquire_resp uaresp{};
            TCHECK(ucli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &uaresp) == 0,
                   "T1F-6 acquire rear ok");
            TCHECK(ucli.ConfigureStreams(1920u, 1440u, 8192u, 6144u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0,
                   "T1F-6 configure rear 8192x6144 ok");
            struct dijun_cam_settings ust{};
            ust.session_id = uaresp.session_id;
            ust.operation_mode = 14u;
            ust.jpeg_quality = 95u;
            TCHECK(ucli.UpdateSettings(ust) == 0, "T1F-6 UpdateSettings ok");

            int jfd = -1;
            struct dijun_cam_still_resp usresp{};
            int crc = ucli.CaptureStill(31u, 8192u, 6144u, 95u, false, nullptr, &jfd, &usresp, 0u);
            TCHECK(crc == 0 && jfd >= 0 && usresp.width == 4096u && usresp.height == 3072u &&
                       ucore.still_exif_sof_mismatches() == 1u,
                   "T1F-6 P2-1 negative: unrequested 50MP->4096x3072 downgrade without GPM fallback increments mismatch");
            if (jfd >= 0) close(jfd);

            ucli.ReleaseSession(0);
            ucli.Disconnect();
            urunner.Stop();
            urouter.Shutdown();
        }

        unlink(pconf.c_str());
        unlink(diag_p.c_str());
        unlink(act_p.c_str());
        rmdir(dump_d.c_str());
        unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
        unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
    }

    /* T1G: P0-A 50MP -EPIPE crash recovery over real SOCK_SEQPACKET clears BACKOFF via
     * RECLAIM FORCE and retries transient ERR -10 STOPPING (-ECHILD) crash-race cleanly! */
    {
        R3SeqPacketCtrlServer ctrl;
        ctrl.in_backoff = true;
        ctrl.acquire_err10_stopping_remaining = 1u; /* simulates ACQUIRE beating SIGCHLD -> ERR -10 STOPPING */
        const std::string spath = scratch_dir + "/t1g_p0a.v1";
        TCHECK(ctrl.Start(spath), "T1G SOCK_SEQPACKET server started");

        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.crash_normal_50mp_epipe = true;
        Os4AidlHalBackend b;
        mock.backend = &b;
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        b.SetTransportOps(&bops, &mock);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", spath.c_str());
        snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
        snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_conf.c_str());
        cfg.highres_gpm_upscale_supported = true;
        cfg.night_reconnect_budget_ms = 600u;
        TCHECK(b.Init(&cfg) == 0, "T1G Init ok");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T1G ConfigureStreams 8192x6144 ok");

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t1g_50mp", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 25u; p.width = 8192u; p.height = 6144u; p.stride = 8192u;
        struct dijun_cam_settings set{}; set.operation_mode = 14u;
        size_t jpg_len = 0u;

        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        uint32_t rf_cnt = 0u, acq_cnt = 0u;
        {
            std::lock_guard<std::mutex> lk(ctrl.mu);
            rf_cnt = ctrl.reclaim_force_count;
            acq_cnt = ctrl.acquire_attempts;
        }
        uint32_t sof_w = 0u, sof_h = 0u;
        TCHECK(rc == 0 && jpg_len >= 64u &&
                   dijun_jpeg_extract_blob_payload(mp, jpg_len, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                   sof_w == 4096u && sof_h == 3072u &&
                   rf_cnt >= 1u && acq_cnt >= 3u,
               "T1G 50MP -EPIPE recovery issued RECLAIM FORCE (clearing BACKOFF) + survived ERR -10 STOPPING");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
        ctrl.Stop();
    }

    /* T1H (b000046-r4 P0-2 / NEW-AG): End-to-end Default Fail-Closed + Cross-A10 ReleaseIdleLease
     * Latch Persistence (normal_highres_8192_gpm_latched_off_ & super_hd_0x9004_runtime_latched_off_)
     * + Shutdown Lifecycle Reset. */
    {
        /* T1H-1: Default InitDefaultConfig + Default CamBackendRouter (no SetHighResGpmUpscaleSupported)
         * -> first 50MP shutter routes directly to safe 4096x3072 with 0x 8192x6144 submits and 0 crashes! */
        {
            R3MockProvider mock;
            mock.enable_hbm = true;
            mock.crash_normal_50mp_epipe = true;
            Os4AidlHalBackend b;
            mock.backend = &b;
            struct dijun_aidl_binder_ops bops{};
            bops.open_binder = &R3MockProvider::MockOpen;
            bops.close_binder = &R3MockProvider::MockClose;
            bops.transact = &R3MockProvider::MockTransact;
            bops.acquire_handle = &R3MockProvider::MockAcquire;
            bops.release_handle = &R3MockProvider::MockRelease;
            bops.pump_callbacks = &R3MockProvider::MockPump;
            bops.now_us = &R3MockProvider::MockNowUs;
            struct dijun_aidl_lease_ops lops{};
            lops.request = &R3MockProvider::MockLeaseReq;
            b.SetTransportOps(&bops, &mock);
            b.SetLeaseOps(&lops, &mock);

            struct dijun_aidl_backend_cfg cfg{};
            Os4AidlHalBackend::InitDefaultConfig(&cfg);
            snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
            snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_conf.c_str());
            /* Intentionally DO NOT override cfg.highres_gpm_upscale_supported! */
            TCHECK(!cfg.highres_gpm_upscale_supported, "T1H-1 InitDefaultConfig default is Fail-Closed false");
            TCHECK(b.Init(&cfg) == 0, "T1H-1 default backend Init ok");
            TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                      nullptr, 0u, nullptr) == 0,
                   "T1H-1 default mode=14 ConfigureStreams ok");
            const size_t cap_sz = 2u * 1024u * 1024u;
            int mfd = make_memfd_sized("t1h1_default_50mp", cap_sz);
            uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
            struct dijun_isp_render_params p{};
            p.sensor_id = 0u; p.frame_number = 41u; p.width = 8192u; p.height = 6144u; p.stride = 8192u;
            struct dijun_cam_settings set{}; set.operation_mode = 14u;
            size_t jpg_len = 0u;
            uint32_t sof_w = 0u, sof_h = 0u;
            int rc = b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &p, mfd, mp, cap_sz, 0u, &set,
                                    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
            TCHECK(rc == 0 && jpg_len >= 64u &&
                       dijun_jpeg_extract_blob_payload(mp, jpg_len, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                       sof_w == 4096u && sof_h == 3072u &&
                       mock.cfg_8192_count.load() == 0u &&
                       mock.normal_50mp_crash_count.load() == 0u,
                   "T1H-1 default Fail-Closed: first 50MP shot yields safe 4096x3072 with 0x 8192 configs & 0 crashes");
            munmap(mp, cap_sz);
            close(mfd);
            b.Shutdown();
        }
        {
            const std::string pconf = scratch_dir + "/t1h1_prov.conf";
            const std::string diag_p = scratch_dir + "/t1h1_diag.txt";
            write_provider_conf(pconf, scratch_dir);
            setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_p.c_str(), 1);
            R3MockProvider rmock;
            rmock.enable_hbm = true;
            rmock.crash_normal_50mp_epipe = true;
            CamBackendRouter rrouter;
            TCHECK(rrouter.LoadConfigFile(pconf.c_str()) == 0, "T1H-1 router LoadConfigFile ok");
            /* Intentionally DO NOT call rrouter.SetHighResGpmUpscaleSupported(...)! */
            rmock.backend = &rrouter.aidl_backend();
            struct dijun_aidl_binder_ops bops{};
            bops.open_binder = &R3MockProvider::MockOpen;
            bops.close_binder = &R3MockProvider::MockClose;
            bops.transact = &R3MockProvider::MockTransact;
            bops.acquire_handle = &R3MockProvider::MockAcquire;
            bops.release_handle = &R3MockProvider::MockRelease;
            bops.pump_callbacks = &R3MockProvider::MockPump;
            bops.now_us = &R3MockProvider::MockNowUs;
            struct dijun_aidl_lease_ops lops{};
            lops.request = &R3MockProvider::MockLeaseReq;
            rrouter.aidl_backend().SetTransportOps(&bops, &rmock);
            rrouter.aidl_backend().SetLeaseOps(&lops, &rmock);
            TCHECK(rrouter.InitAidlBackend(truth_conf.c_str(), truth_conf.c_str()) == 0,
                   "T1H-1 default router InitAidlBackend ok");
            TCHECK(rrouter.aidl_backend().ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                                           nullptr, 0u, nullptr) == 0 &&
                       rmock.cfg_8192_count.load() == 0u &&
                       rmock.active_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
                       rmock.last_streams.size() == 2u &&
                       rmock.last_streams[1].w == 4096 && rmock.last_streams[1].h == 3072,
                   "T1H-1 default CamBackendRouter fails closed to safe 4096x3072 (0x 8192 configs)");
            rrouter.Shutdown();
            unlink(pconf.c_str());
            unlink(diag_p.c_str());
            unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
        }

        /* T1H-2: normal_highres_8192_gpm_latched_off_ MUST survive A10 ReleaseIdleLease + re-open
         * (both EnsureReady() production path AND direct Init() path), and reset cleanly on Shutdown(). */
        {
            R3MockProvider mock;
            mock.enable_hbm = true;
            mock.crash_normal_50mp_epipe = true;
            Os4AidlHalBackend b;
            init_backend(b, mock, truth_conf, /*gpm_upscale_supported=*/true);

            TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                      nullptr, 0u, nullptr) == 0,
                   "T1H-2 opt-in initial 8192x6144 ConfigureStreams ok");
            TCHECK(mock.cfg_8192_count.load() == 1u, "T1H-2 opt-in initial config submitted 8192x6144 once");

            const size_t cap_sz = 2u * 1024u * 1024u;
            int mfd = make_memfd_sized("t1h2_latch", cap_sz);
            uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
            struct dijun_isp_render_params p{};
            p.sensor_id = 0u; p.frame_number = 51u; p.width = 8192u; p.height = 6144u; p.stride = 8192u;
            struct dijun_cam_settings set{}; set.operation_mode = 14u;
            size_t jpg_len = 0u;
            uint32_t sof_w = 0u, sof_h = 0u;

            /* Shot 1: triggers -EPIPE -> latches normal_highres_8192_gpm_latched_off_ = true */
            int rc1 = b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &p, mfd, mp, cap_sz, 0u, &set,
                                     nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
            struct dijun_aidl_backend_diag d1{};
            b.GetDiag(&d1);
            char sum1[4096]{};
            b.FormatDiagSummary(sum1, sizeof(sum1));
            TCHECK(rc1 == 0 && jpg_len >= 64u &&
                       dijun_jpeg_extract_blob_payload(mp, jpg_len, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                       sof_w == 4096u && sof_h == 3072u &&
                       mock.normal_50mp_crash_count.load() == 1u &&
                       d1.normal_highres_8192_gpm_latched_off &&
                       strstr(sum1, "hr_gpm_off:1") != nullptr,
                   "T1H-2 Shot 1 latched normal_highres_8192_gpm_latched_off_ = true after single crash");

            /* A10 0-resident idle reclaim (ReleaseIdleLease) MUST preserve latch! */
            TCHECK(b.ReleaseIdleLease() == 0, "T1H-2 A10 ReleaseIdleLease ok");
            struct dijun_aidl_backend_diag d_idle{};
            b.GetDiag(&d_idle);
            TCHECK(d_idle.state == DIJUN_AIDL_STATE_STANDBY_IDLE &&
                       d_idle.normal_highres_8192_gpm_latched_off,
                   "T1H-2 ReleaseIdleLease preserved normal_highres_8192_gpm_latched_off == true");

            /* Re-open Path A (production EnsureReady -> ReconnectCoreIo): MUST NOT re-attempt 8192 or re-crash! */
            TCHECK(b.EnsureReady() == 0, "T1H-2 re-open EnsureReady() ok");
            TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                      nullptr, 0u, nullptr) == 0,
                   "T1H-2 post-ReleaseIdleLease ConfigureStreams ok");
            jpg_len = 0u; sof_w = 0u; sof_h = 0u;
            p.frame_number = 52u;
            int rc2 = b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &p, mfd, mp, cap_sz, 0u, &set,
                                     nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
            struct dijun_aidl_backend_diag d2{};
            b.GetDiag(&d2);
            TCHECK(rc2 == 0 && jpg_len >= 64u &&
                       dijun_jpeg_extract_blob_payload(mp, jpg_len, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                       sof_w == 4096u && sof_h == 3072u &&
                       mock.cfg_8192_count.load() == 1u &&
                       mock.normal_50mp_crash_count.load() == 1u &&
                       d2.normal_highres_8192_gpm_latched_off,
                   "T1H-2 post-ReleaseIdleLease+EnsureReady Shot 2 stays latched on 4096x3072 (0 extra 8192, 0 re-crash)");

            /* Re-open Path B (ReleaseIdleLease + direct Init(&cfg)): MUST ALSO stay latched until Shutdown()! */
            TCHECK(b.ReleaseIdleLease() == 0, "T1H-2 second A10 ReleaseIdleLease ok");
            struct dijun_aidl_backend_cfg rcfg{};
            Os4AidlHalBackend::InitDefaultConfig(&rcfg);
            snprintf(rcfg.truth_dict_path, sizeof(rcfg.truth_dict_path), "%s", truth_conf.c_str());
            snprintf(rcfg.truth_dict_override_path, sizeof(rcfg.truth_dict_override_path), "%s", truth_conf.c_str());
            rcfg.highres_gpm_upscale_supported = true;
            TCHECK(b.Init(&rcfg) == 0, "T1H-2 post-ReleaseIdleLease direct Init() ok");
            TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                      nullptr, 0u, nullptr) == 0 &&
                       mock.cfg_8192_count.load() == 1u &&
                       mock.normal_50mp_crash_count.load() == 1u,
                   "T1H-2 post-ReleaseIdleLease+Init keeps normal_highres_8192_gpm_latched_off_ == true");

            /* Explicit Shutdown() resets lifecycle latches cleanly */
            b.Shutdown();
            struct dijun_aidl_backend_diag d_sd{};
            b.GetDiag(&d_sd);
            TCHECK(d_sd.state == DIJUN_AIDL_STATE_UNINIT && !d_sd.normal_highres_8192_gpm_latched_off,
                   "T1H-2 Shutdown() clears normal_highres_8192_gpm_latched_off cleanly at lifecycle end");

            /* After Shutdown() + fresh Init(opt-in=true), latch is reset and 8192 is attempted again (verifying Shutdown reset) */
            TCHECK(b.Init(&rcfg) == 0 &&
                       b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                          nullptr, 0u, nullptr) == 0 &&
                       mock.cfg_8192_count.load() == 2u,
                   "T1H-2 fresh lifecycle after Shutdown() re-enables opt-in 8192 (consistent testable Shutdown semantics)");

            munmap(mp, cap_sz);
            close(mfd);
            b.Shutdown();
        }

        /* T1H-3: super_hd_0x9004_runtime_latched_off_ shares identical cross-ReleaseIdleLease persistence
         * and Shutdown() lifecycle reset semantics! */
        {
            R3MockProvider mock;
            mock.enable_hbm = true;
            mock.crash_0x9004_epipe = true;
            Os4AidlHalBackend b;
            init_backend(b, mock, truth_conf, /*gpm_upscale_supported=*/true, /*allow_super_hd_0x9004=*/true);

            TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                      nullptr, 0u, nullptr) == 0 &&
                       mock.active_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC,
                   "T1H-3 opt-in 0x9004 initially configured");

            const size_t cap_sz = 2u * 1024u * 1024u;
            int mfd = make_memfd_sized("t1h3_9004_latch", cap_sz);
            uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
            struct dijun_isp_render_params p{};
            p.sensor_id = 0u; p.frame_number = 61u; p.width = 8192u; p.height = 6144u; p.stride = 8192u;
            struct dijun_cam_settings set{}; set.operation_mode = 14u;
            size_t jpg_len = 0u;
            TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &p, mfd, mp, cap_sz, 0u, &set,
                                  nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len) == 0 &&
                       mock.super_hd_0x9004_crash_count.load() == 1u &&
                       mock.active_op_mode == DIJUN_OS4_OPMODE_NORMAL,
                   "T1H-3 0x9004 -EPIPE latched off and recovered onto 0x0000 NORMAL");

            TCHECK(b.ReleaseIdleLease() == 0 && b.EnsureReady() == 0,
                   "T1H-3 ReleaseIdleLease + EnsureReady ok");
            TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                      nullptr, 0u, nullptr) == 0 &&
                       mock.active_op_mode == DIJUN_OS4_OPMODE_NORMAL &&
                       mock.super_hd_0x9004_crash_count.load() == 1u,
                   "T1H-3 super_hd_0x9004_runtime_latched_off_ persists across ReleaseIdleLease (no 0x9004 re-entry)");

            b.Shutdown();
            struct dijun_aidl_backend_cfg rcfg{};
            Os4AidlHalBackend::InitDefaultConfig(&rcfg);
            snprintf(rcfg.truth_dict_path, sizeof(rcfg.truth_dict_path), "%s", truth_conf.c_str());
            snprintf(rcfg.truth_dict_override_path, sizeof(rcfg.truth_dict_override_path), "%s", truth_conf.c_str());
            rcfg.highres_gpm_upscale_supported = true;
            rcfg.allow_super_hd_0x9004 = true;
            TCHECK(b.Init(&rcfg) == 0 &&
                       b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                          nullptr, 0u, nullptr) == 0 &&
                       mock.active_op_mode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC,
                   "T1H-3 Shutdown() resets super_hd_0x9004_runtime_latched_off_ consistently with normal_highres latch");

            munmap(mp, cap_sz);
            close(mfd);
            b.Shutdown();
        }
    }
}

/* ==================== T2: P0-B SlowMo 1080p@120fps HFR ==================== */

void run_t2_slowmo_hfr(const std::string &truth_conf, const std::string &scratch_dir)
{
    printf("=== [T2] P0-B SlowMo 0x0001 0x22 Intent + Pipelined Double-Buffer Overlap + Stale-FPS Promotion ===\n");

    /* T2A: ResolveVideoStreamFormat pure checks + strict OS4 0x22 GetStreamIntent */
    TCHECK(Os4AidlHalBackend::ResolveVideoStreamFormat(
               DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED, false, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888) ==
               DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED,
           "T2A 0x0001 CONSTRAINED_HIGH_SPEED resolves VIDEO format to 0x22 IMPLEMENTATION_DEFINED");
    TCHECK(Os4AidlHalBackend::ResolveVideoStreamFormat(
               DIJUN_OS4_OPMODE_VIDEO_STD, true, DIJUN_HAL_PIXEL_FMT_YCBCR_P010) ==
               DIJUN_HAL_PIXEL_FMT_YCBCR_P010,
           "T2A 0x8004 HDR Vivid preserves P010 (0x36)");
    TCHECK(Os4AidlHalBackend::ResolveVideoStreamFormat(
               DIJUN_OS4_OPMODE_VIDEO_STD, true, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888) ==
               DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
           "T2A 0x8004 SDR preserves YCBCR_420_888 (0x23)");

    /* T2B: 20-frame pipelined double-buffered overlap (Direct + HBM + TSan split-callback thread) */
    for (bool hbm : {false, true}) {
        R3MockProvider mock;
        mock.enable_hbm = hbm;
        mock.strict_0x0001_video_fmt_0x22 = true;
        mock.async_split_hfr_cb = true;
        mock.StartCbThread();

        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 0u, 0u, 0, 4096u, 3072u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0,
               "T2B 0x0001 ConfigureStreams passes strict OS4 0x22 GetStreamIntent check");
        TCHECK(mock.active_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED &&
                   mock.last_streams.size() == 2u &&
                   mock.last_streams[0].fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED &&
                   mock.last_streams[1].id == DIJUN_AIDL_STREAM_VIDEO &&
                   mock.last_streams[1].fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED &&
                   (mock.last_streams[1].usage & 0x10000ULL) != 0ULL,
               "T2B 0x0001 VIDEO stream carries 0x22 + HW_VIDEO_ENCODER(0x10000)");

        struct dijun_aidl_backend_diag d0{};
        b.GetDiag(&d0);
        TCHECK(d0.alloc_buffers_active >= 12u,
               "T2B 0x0001 PopulateStreamAllocPoolIo pre-allocates expanded HFR pool (>=12 slots)");

        const size_t f_sz = 1920u * 1080u * 3u / 2u;
        int vfd = make_memfd_sized("t2b_hfr_ovlp", f_sz);
        struct dijun_cam_settings hfr_set{};
        hfr_set.operation_mode = 13u;
        hfr_set.fps_min = 120;
        hfr_set.fps_max = 120;

        bool all_ok = true;
        for (uint32_t f = 1u; f <= 20u; ++f) {
            uint32_t np = 0u;
            int rc = b.SubmitConstrainedHighSpeedFrame(
                f, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
                DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 120u, &hfr_set, &np, 1000u,
                /*allow_pipeline_overlap=*/true);
            if (rc != 0) all_ok = false;
        }
        TCHECK(b.DrainPreviewPipeline(500u) == 0, "T2B DrainPreviewPipeline clean");
        /* Let any lagging split PREVIEW callback settle */
        struct timespec settle{0, 10000000L};
        nanosleep(&settle, nullptr);

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(all_ok &&
                   d.hfr_overlap_batches_submitted >= 4u &&
                   d.preview_inflight_peak >= 8u &&
                   mock.hbm_max_buf_exceeded.load() == 0u &&
                   mock.dma_race_count.load() == 0u &&
                   b.GetActiveInflightCountForTest() == 0u &&
                   b.GetCheckedOutHbmCountForTest(0) == 0u,
               hbm ? "T2B(HBM+TSan) 20 overlapping HFR frames: peak>=8, overlap>=4, 0 HBM/DMA/leak faults"
                   : "T2B(Direct+TSan) 20 overlapping HFR frames: peak>=8, overlap>=4, 0 HBM/DMA/leak faults");

        /* Verify complete 3A metadata on batch req[0] */
        bool saw_complete_3a = false;
        {
            std::lock_guard<std::mutex> lk(mock.mu);
            for (const auto &r : mock.all_reqs) {
                if (r.has_ae_antibanding && r.has_zoom_ratio && r.has_fps &&
                    r.fps_min == 120 && r.fps_max == 120 &&
                    r.has_app_mod && r.app_mod == DIJUN_XIAOMI_APP_MODULE_SLOWMO) {
                    saw_complete_3a = true;
                    break;
                }
            }
        }
        TCHECK(saw_complete_3a, "T2B 0x0001 HFR batch req[0] carries complete 3A + FPS=[120,120] + SLOWMO(0xAC)");

        mock.StopCbThread();
        close(vfd);
        b.Shutdown();
    }

    /* T2C: CamBackendRouter stale fps_max=30 -> 120fps HFR + 5-EIO fallback to 8-slot 0x8004@60fps */
    {
        const std::string pconf = scratch_dir + "/t2c_provider.conf";
        write_provider_conf(pconf, scratch_dir);

        R3MockProvider mock;
        mock.enable_hbm = true;
        CamBackendRouter router;
        TCHECK(router.LoadConfigFile(pconf.c_str()) == 0, "T2C router LoadConfigFile ok");

        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        mock.backend = &router.aidl_backend();
        router.aidl_backend().SetTransportOps(&bops, &mock);
        struct dijun_aidl_lease_ops lops{&R3MockProvider::MockLeaseReq};
        router.aidl_backend().SetLeaseOps(&lops, &mock);

        TCHECK(router.InitAidlBackend(truth_conf.c_str(), truth_conf.c_str()) == 0, "T2C router InitAidlBackend ok");
        TCHECK(router.aidl_backend().ConfigureStreams(
                   0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 0u, 0u, 13u, false,
                   nullptr, 0u, nullptr, false, 120, 120) == 0,
               "T2C ConfigureStreams mode=13 ok");

        const size_t f_sz = 1920u * 1080u * 3u / 2u;
        int vfd = make_memfd_sized("t2c_router_hfr", f_sz);
        const struct DijunCamAidlOps *ops = CamBackendRouter::ServerOps();
        struct dijun_cam_settings stale_set{};
        stale_set.operation_mode = 13u;
        stale_set.fps_min = 24;
        stale_set.fps_max = 30; /* Stale Photo FPS after switching to SlowMo! */
        stale_set.hfr_slmt_mode = 0u;

        bool router_ok = true;
        for (uint32_t f = 1u; f <= 8u; ++f) {
            struct dijun_isp_render_params rp{};
            rp.frame_number = f; rp.width = 1920u; rp.height = 1080u; rp.stride = 1920u;
            if (ops->submit_frame(&router, DIJUN_AIDL_STREAM_VIDEO, &rp, vfd, &stale_set) != 0) {
                router_ok = false;
            }
        }
        struct dijun_aidl_backend_diag d{};
        router.aidl_backend().GetDiag(&d);
        TCHECK(router_ok &&
                   d.hfr_batches_submitted >= 2u &&
                   d.hfr_overlap_batches_submitted >= 1u &&
                   d.hfr_fallback_60fps_count == 0u,
               "T2C Router OpsSubmitFrame promotes stale fps_max=30 on mode=13 -> pipelined 120fps HFR!");

        /* Now arm 0x0001 runtime NOTIFY error -> verify 5-EIO fallback lands on 8-slot async 0x8004@60fps */
        TCHECK(router.aidl_backend().DrainPreviewPipeline(200u) == 0, "T2C drain before error inject ok");
        mock.fail_0x0001_with_eio = true;
        int fb_ok_frames = 0;
        for (uint32_t f = 20u; f <= 30u; ++f) {
            struct dijun_isp_render_params rp{};
            rp.frame_number = f; rp.width = 1920u; rp.height = 1080u; rp.stride = 1920u;
            if (ops->submit_frame(&router, DIJUN_AIDL_STREAM_VIDEO, &rp, vfd, &stale_set) == 0) {
                ++fb_ok_frames;
            }
        }
        router.aidl_backend().GetDiag(&d);
        const bool t2c_fb_ok = (fb_ok_frames >= 6 &&
                                mock.active_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD &&
                                d.hfr_fallback_60fps_count == 1u &&
                                d.preview_pipeline_depth >= 4u);
        if (!t2c_fb_ok) {
            fprintf(stderr, "  [DIAG T2C] fb_ok=%d op=0x%x fb_cnt=%u pipe_depth=%u alloc=%u stage=%s reason=%s\n",
                    fb_ok_frames, mock.active_op_mode, d.hfr_fallback_60fps_count,
                    d.preview_pipeline_depth, d.alloc_buffers_active,
                    dijun_aidl_stage_name(d.fail_stage), d.reason);
        }
        TCHECK(t2c_fb_ok,
               "T2C 5-EIO fallback transitions to async-pipelined (depth>=4) 0x8004@60fps (never serial 32fps)");

        close(vfd);
        router.Shutdown();
    }

    /* T2D: AllocateGrallocSlotIo VIDEO 0x22->0x23 fallback preserves HW_VIDEO_ENCODER (0x30003) */
    {
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.keep_video_override_0x22 = true;
        mock.reject_video_0x22_alloc = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 0u, 0u, 0, 0u, 0u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0,
               "T2D 0x0001 ConfigureStreams with VIDEO 0x22->0x23 alloc fallback ok");
        bool saw_video_0x23_with_enc = false;
        bool saw_video_without_enc = false;
        {
            std::lock_guard<std::mutex> lk(mock.mu);
            for (const auto &a : mock.video_alloc_attempts) {
                if ((a.second & 0x10000ULL) == 0ULL) saw_video_without_enc = true;
                if (a.first == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888 && a.second == 0x30003ULL) {
                    saw_video_0x23_with_enc = true;
                }
            }
        }
        TCHECK(saw_video_0x23_with_enc && !saw_video_without_enc,
               "T2D AllocateGrallocSlotIo VIDEO 0x22->0x23 fallback preserves HW_VIDEO_ENCODER (0x30003, never 0x20103)");
        b.Shutdown();
    }

    /* T2E: Overlap refill -EIO latches off overlap cleanly (1 reject, zero 4x hammering);
     *      Overlap refill -EPIPE propagates immediately without 1500ms stall! */
    {
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.reject_hfr_overlap_with_eio = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 0u, 0u, 0, 0u, 0u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0,
               "T2E-1 ConfigureStreams ok");
        const size_t f_sz = 1920u * 1080u * 3u / 2u;
        int vfd = make_memfd_sized("t2e_ovlp_eio", f_sz);
        struct dijun_cam_settings hfr_set{};
        hfr_set.operation_mode = 13u; hfr_set.fps_min = 120; hfr_set.fps_max = 120;
        bool all_ok = true;
        for (uint32_t f = 1u; f <= 12u; ++f) {
            uint32_t np = 0u;
            if (b.SubmitConstrainedHighSpeedFrame(
                    f, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
                    DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 120u, &hfr_set, &np, 500u,
                    /*allow_pipeline_overlap=*/true) != 0) {
                all_ok = false;
            }
        }
        TCHECK(all_ok && mock.hfr_overlap_reject_count.load() == 1u &&
                   mock.active_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED &&
                   b.GetActiveInflightCountForTest() == 0u,
               "T2E-1 overlap refill -EIO latches off overlap after 1 rejection (no 4x/batch hammering)");
        close(vfd);
        b.Shutdown();
    }
    {
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.reject_hfr_overlap_with_epipe = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 0u, 0u, 0, 0u, 0u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0,
               "T2E-2 ConfigureStreams ok");
        const size_t f_sz = 1920u * 1080u * 3u / 2u;
        int vfd = make_memfd_sized("t2e_ovlp_epipe", f_sz);
        struct dijun_cam_settings hfr_set{};
        hfr_set.operation_mode = 13u; hfr_set.fps_min = 120; hfr_set.fps_max = 120;
        uint32_t np = 0u;
        const uint64_t t0 = R3MockProvider::MockNowUs(nullptr);
        int rc = b.SubmitConstrainedHighSpeedFrame(
            1u, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
            DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 120u, &hfr_set, &np, 1500u,
            /*allow_pipeline_overlap=*/true);
        const uint64_t dt_ms = (R3MockProvider::MockNowUs(nullptr) - t0) / 1000ULL;
        TCHECK(rc == -EPIPE && dt_ms < 400ULL && mock.hfr_overlap_reject_count.load() == 1u,
               "T2E-2 overlap refill -EPIPE propagates immediately without 1500ms Dequeue stall");
        close(vfd);
        b.Shutdown();
    }
    {
        /* T2E-3: Partial Camera3 batch acceptance (num_proc=2 out of 4) on overlap refill MUST
         * enqueue only accepted=2 frames, free unaccepted tail inflight/HBM slots, and back off cleanly! */
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.partial_hfr_overlap_accept = 2u;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 0u, 0u, 0, 0u, 0u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0,
               "T2E-3 ConfigureStreams ok");
        const size_t f_sz = 1920u * 1080u * 3u / 2u;
        int vfd = make_memfd_sized("t2e_ovlp_partial", f_sz);
        struct dijun_cam_settings hfr_set{};
        hfr_set.operation_mode = 13u; hfr_set.fps_min = 120; hfr_set.fps_max = 120;
        bool all_ok = true;
        const uint64_t t0 = R3MockProvider::MockNowUs(nullptr);
        for (uint32_t f = 1u; f <= 10u; ++f) {
            uint32_t np = 0u;
            if (b.SubmitConstrainedHighSpeedFrame(
                    f, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
                    DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 120u, &hfr_set, &np, 500u,
                    /*allow_pipeline_overlap=*/true) != 0) {
                all_ok = false;
            }
        }
        const uint64_t dt_ms = (R3MockProvider::MockNowUs(nullptr) - t0) / 1000ULL;
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(all_ok && dt_ms < 500ULL &&
                   mock.hfr_overlap_reject_count.load() == 1u &&
                   d.hfr_fallback_60fps_count == 0u &&
                   mock.active_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED &&
                   b.GetActiveInflightCountForTest() == 0u &&
                   b.GetCheckedOutHbmCountForTest(0) == 0u,
               "T2E-3 partial batch accept (num_proc=2/4) cleans unaccepted tail with 0 timeout/leaks/fallback");
        close(vfd);
        b.Shutdown();
    }

    /* T2F: Lagging split PREVIEW callbacks holding all PREVIEW HBM slots MUST NOT cause MAX_BUFFER_EXCEEDED */
    {
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.hold_preview_hbm_slots = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 0u, 0u, 0, 0u, 0u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0,
               "T2F ConfigureStreams ok");
        const size_t f_sz = 1920u * 1080u * 3u / 2u;
        int vfd = make_memfd_sized("t2f_hbm_prev_hold", f_sz);
        struct dijun_cam_settings hfr_set{};
        hfr_set.operation_mode = 13u; hfr_set.fps_min = 120; hfr_set.fps_max = 120;
        bool all_ok = true;
        for (uint32_t f = 1u; f <= 32u; ++f) {
            uint32_t np = 0u;
            if (b.SubmitConstrainedHighSpeedFrame(
                    f, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
                    DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 120u, &hfr_set, &np, 500u,
                    /*allow_pipeline_overlap=*/true) != 0) {
                all_ok = false;
            }
        }
        TCHECK(b.DrainPreviewPipeline(200u) == 0, "T2F drain ok");
        TCHECK(all_ok && mock.hbm_max_buf_exceeded.load() == 0u,
               "T2F HBM free-slot guard prevents MAX_BUFFER_EXCEEDED even when all PREVIEW HBM slots are held");
        close(vfd);
        b.Shutdown();
    }

    /* T2G (Review Fix #2): SlowMo 240fps -> 120fps gear switch in dijun_camera_daemon Capture()
     * MUST NOT be locked back to 240fps by preserve_hfr_fps, while stale <100fps AND preview
     * captures with an active video subscription remain strictly protected. */
    {
        using namespace OHOS::HDI::Camera;
        const uint32_t sm = OHOS::Camera::OHOS_OP_MODE_SLOW_MOTION;
        const uint32_t hfr = OHOS::Camera::OHOS_OP_MODE_HIGH_FRAME_RATE;

        /* T2G-1: Pure ShouldPreserveSlowMoHfrFps truth table + mutation counter-proofs */
        TCHECK(!ShouldPreserveSlowMoHfrFps(false, sm, 1920u, 1080u, 240, 120, true, false),
               "T2G-1 rear 1080p SlowMo video 240->120 gear switch ALLOWED");
        TCHECK(!ShouldPreserveSlowMoHfrFps(false, hfr, 1920u, 1080u, 240, 120, true, true),
               "T2G-1 rear 1080p HFR video 240->120 gear switch ALLOWED even with existing video sub");
        TCHECK(!ShouldPreserveSlowMoHfrFps(false, sm, 1920u, 1080u, 120, 240, true, false),
               "T2G-1 rear 1080p SlowMo video 120->240 gear switch ALLOWED");
        TCHECK(ShouldPreserveSlowMoHfrFps(false, sm, 1920u, 1080u, 240, 30, true, false),
               "T2G-1 rear 1080p SlowMo video stale 30fps BLOCKED (preserves 240)");
        TCHECK(ShouldPreserveSlowMoHfrFps(false, sm, 1920u, 1080u, 240, 60, true, false),
               "T2G-1 rear 1080p SlowMo video stale 60fps BLOCKED (preserves 240)");
        TCHECK(ShouldPreserveSlowMoHfrFps(false, sm, 1920u, 1080u, 120, 30, true, false),
               "T2G-1 rear 1080p SlowMo video stale 30fps BLOCKED (preserves 120)");
        TCHECK(ShouldPreserveSlowMoHfrFps(false, sm, 1920u, 1080u, 240, 120, false, true),
               "T2G-1 preview capture 120fps while 240fps video sub active BLOCKED (preserves 240)");
        TCHECK(ShouldPreserveSlowMoHfrFps(false, sm, 1920u, 1080u, 240, 30, false, false),
               "T2G-1 preview-only capture stale 30fps BLOCKED (preserves 240)");
        TCHECK(!ShouldPreserveSlowMoHfrFps(false, sm, 1920u, 1080u, 240, 120, false, false),
               "T2G-1 preview-only capture explicit 120fps without video sub ALLOWED");
        TCHECK(ShouldPreserveSlowMoHfrFps(true, sm, 1920u, 1080u, 120, 30, false, true),
               "T2G-1 front SlowMo preview 30fps while 120fps video sub active BLOCKED");
        TCHECK(!ShouldPreserveSlowMoHfrFps(false, sm, 3840u, 2160u, 120, 60, true, false),
               "T2G-1 rear 4K does not lock to 120fps");
        TCHECK(!ShouldPreserveSlowMoHfrFps(false, 2u, 1920u, 1080u, 120, 60, true, false),
               "T2G-1 non-SlowMo VIDEO op_mode=2 unaffected");

        /* T2G-2: Full end-to-end DijunStreamOperatorImpl::Capture() IPC verification */
        const std::string pconf = scratch_dir + "/t2g_prov.conf";
        const std::string diag_p = scratch_dir + "/t2g_diag.txt";
        const std::string act_p = scratch_dir + "/t2g_active.state";
        const std::string cam_sock = scratch_dir + "/t2g_cam.v1";
        const std::string dump_d = scratch_dir + "/t2g_caps";
        (void)mkdir(dump_d.c_str(), 0755);
        write_provider_conf(pconf, scratch_dir);
        setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_p.c_str(), 1);
        setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", act_p.c_str(), 1);

        R3MockProvider mock;
        mock.enable_hbm = true;
        CamBackendRouter router;
        TCHECK(router.LoadConfigFile(pconf.c_str()) == 0, "T2G-2 LoadConfigFile ok");
        mock.backend = &router.aidl_backend();
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        struct dijun_aidl_lease_ops lops{};
        lops.request = &R3MockProvider::MockLeaseReq;
        router.aidl_backend().SetTransportOps(&bops, &mock);
        router.aidl_backend().SetLeaseOps(&lops, &mock);

        DijunCamServerCore core;
        TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, dump_d.c_str(), true) == 0,
               "T2G-2 InitAidlBackend ok");
        R3ServerThreadHelper runner;
        TCHECK(runner.Start(&core, cam_sock), "T2G-2 ServerRunner started");

        DijunCamClientSession cli;
        TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T2G-2 client connect ok");
        OHOS::sptr<DijunCameraHostImpl> host(new DijunCameraHostImpl(&cli));
        OHOS::sptr<OHOS::HDI::HdiBase> dev_hdi;
        TCHECK(host->OpenCamera_V1_7("device/0", nullptr, dev_hdi) == 0, "T2G-2 OpenCamera rear ok");
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_hdi.GetRefPtr());
        OHOS::sptr<OHOS::HDI::HdiBase> op_hdi;
        TCHECK(dev->GetStreamOperator_V1_5(nullptr, op_hdi) == 0, "T2G-2 GetStreamOperator ok");
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_hdi.GetRefPtr());

        StreamInfoLite s_prev{};
        s_prev.streamId_ = 10; s_prev.width_ = 1920; s_prev.height_ = 1080;
        s_prev.format_ = 1003; s_prev.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        StreamInfoLite s_vid{};
        s_vid.streamId_ = 11; s_vid.width_ = 1920; s_vid.height_ = 1080;
        s_vid.format_ = 1003; s_vid.intent_ = DIJUN_STREAM_INTENT_VIDEO;
        TCHECK(op->CreateStreams({s_prev, s_vid}) == 0, "T2G-2 CreateStreams ok");
        TCHECK(op->CommitStreams(static_cast<int32_t>(sm), make_fps_blob_r3(240, 240)) == 0,
               "T2G-2 CommitStreams SLOW_MOTION 240fps ok");

        auto snap_fps = [&]() -> std::pair<int32_t, int32_t> {
            struct dijun_cam_settings s{};
            if (!op->SnapshotSharedSettings(&s)) return {0, 0};
            return {s.fps_min, s.fps_max};
        };
        TCHECK(snap_fps().second == 240, "T2G-2 initial SlowMo fps_max == 240");

        /* Start 240fps video capture */
        CaptureInfoLite cap_v240{};
        cap_v240.streamIds_ = {11};
        cap_v240.captureSetting_ = make_fps_blob_r3(240, 240);
        TCHECK(op->Capture(401, cap_v240, true) == 0 && snap_fps().second == 240,
               "T2G-2 video capture starts at 240fps");

        /* Preview capture carrying 120fps while 240fps video sub active MUST NOT downgrade */
        CaptureInfoLite cap_p120{};
        cap_p120.streamIds_ = {10};
        cap_p120.captureSetting_ = make_fps_blob_r3(120, 120);
        TCHECK(op->Capture(402, cap_p120, true) == 0 && snap_fps().second == 240,
               "T2G-2 preview 120fps while video sub active preserves 240fps");

        /* Stale video capture carrying 30fps MUST NOT downgrade 240fps */
        CaptureInfoLite cap_v30{};
        cap_v30.streamIds_ = {11};
        cap_v30.captureSetting_ = make_fps_blob_r3(30, 30);
        TCHECK(op->Capture(403, cap_v30, true) == 0 && snap_fps().second == 240,
               "T2G-2 stale video 30fps blocked and preserves 240fps");

        /* UpdateSettings carrying stale 30fps while active at 240fps MUST preserve 240fps (not drop to 120)! */
        TCHECK(dev->UpdateSettings(make_fps_blob_r3(30, 30)) == 0 &&
                   snap_fps().first == 240 && snap_fps().second == 240,
               "T2G-2 UpdateSettings stale 30fps during 240fps SlowMo preserves 240fps (never drops to 120)");

        /* Explicit UpdateSettings 240fps -> 120fps gear switch MUST SUCCEED! */
        TCHECK(dev->UpdateSettings(make_fps_blob_r3(120, 120)) == 0 &&
                   snap_fps().first == 120 && snap_fps().second == 120,
               "T2G-2 UpdateSettings explicit 240fps -> 120fps gear switch SUCCEEDS");

        /* Restore 240fps for Capture() switch checks */
        TCHECK(dev->UpdateSettings(make_fps_blob_r3(240, 240)) == 0 &&
                   snap_fps().second == 240,
               "T2G-2 UpdateSettings 120fps -> 240fps restores 240fps");

        /* Explicit video gear switch 240fps -> 120fps MUST SUCCEED! */
        CaptureInfoLite cap_v120{};
        cap_v120.streamIds_ = {11};
        cap_v120.captureSetting_ = make_fps_blob_r3(120, 120);
        TCHECK(op->Capture(404, cap_v120, true) == 0 &&
                   snap_fps().first == 120 && snap_fps().second == 120,
               "T2G-2 explicit SlowMo video gear switch 240fps -> 120fps SUCCEEDS");

        /* Switch back up 120fps -> 240fps MUST SUCCEED! */
        TCHECK(op->Capture(405, cap_v240, true) == 0 &&
                   snap_fps().first == 240 && snap_fps().second == 240,
               "T2G-2 explicit SlowMo video gear switch 120fps -> 240fps SUCCEEDS");

        (void)op->CancelCapture(405);
        (void)op->CancelCapture(404);
        (void)op->CancelCapture(403);
        (void)op->CancelCapture(402);
        (void)op->CancelCapture(401);
        TCHECK(op->ReleaseStreams({10, 11}) == 0, "T2G-2 ReleaseStreams ok");
        TCHECK(dev->Close() == 0, "T2G-2 Close device ok");
        host = nullptr;
        cli.Disconnect();
        runner.Stop();
        router.Shutdown();

        unlink(pconf.c_str());
        unlink(diag_p.c_str());
        unlink(act_p.c_str());
        rmdir(dump_d.c_str());
        unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
        unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
    }

    /* T2H (P1-1 Deterministic TSan Regression): Use host-only DIJUN_HOST_UNITTEST hook placed
     * immediately after pthread_mutex_unlock(&mu_) and before the early-exit return in
     * SubmitConstrainedHighSpeedFrame::submit_one_hfr_batch so a concurrent thread deterministically
     * mutates transport_dead_ under mu_ (both false->true and true->false) WITHOUT establishing a
     * killer->main happens-before edge (relaxed handoff + monotonic wall-clock wait). If production
     * reverts to lockless post-unlock `transport_dead_` read (either at return or right after
     * unlock), TSan MUST deterministically report a data race (TSAN_RC=66) AND return-value
     * snapshot semantics fail in Normal/ASan as well! */
    {
        struct HfrEarlyExitRaceCtx {
            std::atomic<uint32_t> entered{0u};
            std::atomic<bool> start_killer{false};
            std::atomic<bool> killer_done{false};
            std::atomic<bool> abort_wait{false};
            static uint64_t MonoNowUs()
            {
                struct timespec ts{};
                clock_gettime(CLOCK_MONOTONIC, &ts);
                return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL +
                       static_cast<uint64_t>(ts.tv_nsec / 1000L);
            }
            static void Hook(void *vctx)
            {
                auto *c = static_cast<HfrEarlyExitRaceCtx *>(vctx);
                c->entered.fetch_add(1u, std::memory_order_relaxed);
                /* Wake killer and wait for its locked write using memory_order_relaxed ONLY so
                 * TSan retains no killer->main happens-before edge across the unlock->return gap. */
                c->start_killer.store(true, std::memory_order_relaxed);
                const uint64_t deadline_us = MonoNowUs() + 2000000ULL;
                uint32_t spins = 0u;
                while (!c->killer_done.load(std::memory_order_relaxed) &&
                       !c->abort_wait.load(std::memory_order_relaxed)) {
                    if (spins < 256u) {
                        ++spins;
                        sched_yield();
                    } else {
                        if (MonoNowUs() >= deadline_us) break;
                        struct timespec nap{0, 50000L}; /* 50us: zero CPU starvation, zero HB edge */
                        nanosleep(&nap, nullptr);
                    }
                }
            }
        };
        struct ScopedHfrHookReset {
            ~ScopedHfrHookReset()
            {
                Os4AidlHalBackend::SetHostHfrEarlyExitHookForTest(nullptr, nullptr);
            }
        };

        const size_t nv12_sz = 1920u * 1080u * 3u / 2u;
        int vfd = make_memfd_sized("t2h_hfr_tsan", nv12_sz);
        TCHECK(vfd >= 0, "T2H memfd created");
        struct dijun_cam_settings set{};
        set.operation_mode = 6u;
        set.fps_min = 120;
        set.fps_max = 120;
        uint32_t raced_iters = 0u;
        constexpr uint32_t kT2hIters = 40u;
        for (uint32_t iter = 0u; iter < kT2hIters; ++iter) {
            const bool flip_false_to_true = ((iter & 1u) == 0u);
            R3MockProvider mock;
            mock.enable_hbm = true;
            if (flip_false_to_true) {
                mock.invalidate_session_after_first_proc_req = true;
            } else {
                mock.set_dead_after_first_proc_req = true;
            }
            Os4AidlHalBackend b;
            init_backend(b, mock, truth_conf);
            if (b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 0u, 0u, 6u, false,
                                   nullptr, 0u, nullptr, false, 120, 120) != 0) {
                b.Shutdown();
                continue;
            }
            HfrEarlyExitRaceCtx rctx{};
            ScopedHfrHookReset hook_reset{};
            Os4AidlHalBackend::SetHostHfrEarlyExitHookForTest(&HfrEarlyExitRaceCtx::Hook, &rctx);

            std::thread killer([&]() {
                uint32_t kspins = 0u;
                while (!rctx.start_killer.load(std::memory_order_relaxed) &&
                       !rctx.abort_wait.load(std::memory_order_relaxed)) {
                    if (kspins < 256u) {
                        ++kspins;
                        sched_yield();
                    } else {
                        struct timespec nap{0, 50000L};
                        nanosleep(&nap, nullptr);
                    }
                }
                if (!rctx.abort_wait.load(std::memory_order_relaxed)) {
                    b.SetTransportDeadForTest(flip_false_to_true);
                    rctx.killer_done.store(true, std::memory_order_relaxed);
                }
            });

            uint32_t np = 0u;
            int rc = b.SubmitConstrainedHighSpeedFrame(
                10u + iter, DIJUN_AIDL_STREAM_VIDEO, vfd,
                1920u, 1080u, 1920u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                120u, &set, &np, 100u, /*allow_pipeline_overlap=*/true);
            rctx.abort_wait.store(true, std::memory_order_relaxed);
            killer.join();
            Os4AidlHalBackend::SetHostHfrEarlyExitHookForTest(nullptr, nullptr);

            const bool hit_window =
                (rctx.entered.load(std::memory_order_relaxed) == 1u) &&
                rctx.killer_done.load(std::memory_order_relaxed);
            const bool rc_ok = flip_false_to_true ? (rc == 0) : (rc == -EPIPE);
            const bool dead_flipped = (b.IsTransportDeadFast() == flip_false_to_true);
            if (hit_window && rc_ok && dead_flipped) {
                ++raced_iters;
            }
            b.Shutdown();
        }
        close(vfd);
        TCHECK(raced_iters == kT2hIters,
               "T2H P1-1 deterministic post-unlock transport_dead_ race window hit & snapshot-safe (40/40, TSAN_RC=0)");
    }
}

/* ==================== T3: P0-C SuperNight (NIGHT, mode=4) ==================== */

void run_t3_supernight_recovery(const std::string &truth_conf, const std::string &scratch_dir)
{
    printf("=== [T3] P0-C SuperNight Timeout Hierarchy + Darkroom Stall Flush + Force Reclaim + Clean 0x9002 Fallback ===\n");

    /* T3A: 5-stage timeout hierarchy invariant (Stage-1 + Flush + Reclaim + Reconnect + Stage-2)
     * + mutation counter-proofs against old inverted 12000 > 10500 bug and unbounded reconnect */
    TCHECK(Os4AidlHalBackend::ValidateNightTimeoutHierarchy(
               DIJUN_AIDL_NIGHT_SUPERNIGHT_STAGE_TIMEOUT_MS,
               DIJUN_AIDL_NIGHT_FLUSH_TIMEOUT_MS,
               DIJUN_AIDL_NIGHT_FALLBACK_STILL_TIMEOUT_MS,
               14500u,
               DIJUN_AIDL_NIGHT_RECLAIM_BUDGET_MS,
               DIJUN_AIDL_NIGHT_RECONNECT_BUDGET_MS),
           "T3A NIGHT 5-stage hierarchy 5000+1500+250+2000+3250=12000 <= 12000 < 14500 client RPC");
    TCHECK(!Os4AidlHalBackend::ValidateNightTimeoutHierarchy(12000u, 1500u, 3250u, 10500u),
           "T3A mutation counter-proof rejects old inverted 12000ms > 10500ms client RPC");
    TCHECK(!Os4AidlHalBackend::ValidateNightTimeoutHierarchy(
               DIJUN_AIDL_NIGHT_SUPERNIGHT_STAGE_TIMEOUT_MS,
               DIJUN_AIDL_NIGHT_FLUSH_TIMEOUT_MS,
               DIJUN_AIDL_NIGHT_FALLBACK_STILL_TIMEOUT_MS,
               14500u,
               0u,
               DIJUN_AIDL_NIGHT_RECONNECT_BUDGET_MS),
           "T3A mutation counter-proof rejects zero reclaim budget");
    TCHECK(!Os4AidlHalBackend::ValidateNightTimeoutHierarchy(
               DIJUN_AIDL_NIGHT_SUPERNIGHT_STAGE_TIMEOUT_MS,
               DIJUN_AIDL_NIGHT_FLUSH_TIMEOUT_MS,
               DIJUN_AIDL_NIGHT_FALLBACK_STILL_TIMEOUT_MS,
               14500u,
               DIJUN_AIDL_NIGHT_RECLAIM_BUDGET_MS,
               0u),
           "T3A mutation counter-proof rejects zero reconnect budget");
    TCHECK(!Os4AidlHalBackend::ValidateNightTimeoutHierarchy(
               DIJUN_AIDL_NIGHT_SUPERNIGHT_STAGE_TIMEOUT_MS,
               DIJUN_AIDL_NIGHT_FLUSH_TIMEOUT_MS,
               DIJUN_AIDL_NIGHT_FALLBACK_STILL_TIMEOUT_MS,
               14500u,
               DIJUN_AIDL_NIGHT_RECLAIM_BUDGET_MS,
               DIJUN_AIDL_NIGHT_RECONNECT_BUDGET_MS + 1u),
           "T3A mutation counter-proof rejects oversized reconnect budget exceeding 12000ms");

    /* T3B: SuperNight mode=2 Darkroom stall -> FLUSH -> clean 0x9002 (mode=0, enabled=0) JPEG (Direct & HBM) */
    for (bool hbm : {false, true}) {
        R3MockProvider mock;
        mock.enable_hbm = hbm;
        mock.stall_supernight_mode2 = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf, true, false, /*night_stage_ms=*/60u);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3B NIGHT mode=4 ConfigureStreams ok");

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3b_night", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 50u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{};
        set.operation_mode = 4u; /* NIGHT */
        size_t jpg_len = 0u;

        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        uint32_t sof_w = 0u, sof_h = 0u;
        const bool t3b_ok = (rc == 0 && jpg_len >= 64u &&
                             dijun_jpeg_extract_blob_payload(mp, jpg_len, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                             sof_w == 4096u && sof_h == 3072u);
        if (!t3b_ok) {
            struct dijun_aidl_backend_diag ed{}; b.GetDiag(&ed);
            fprintf(stderr, "  [DIAG T3B hbm=%d] rc=%d jpg_len=%zu sof=%ux%u stage=%s reason=%s flushes=%u reqs=%zu\n",
                    hbm ? 1 : 0, rc, jpg_len, sof_w, sof_h, dijun_aidl_stage_name(ed.fail_stage), ed.reason,
                    mock.flush_count.load(), mock.all_reqs.size());
        }
        TCHECK(t3b_ok,
               hbm ? "T3B(HBM) SuperNight Darkroom stall recovered via FLUSH + clean 0x9002 JPEG"
                   : "T3B(Direct) SuperNight Darkroom stall recovered via FLUSH + clean 0x9002 JPEG");

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(mock.flush_count.load() >= 1u &&
                   d.night_still_flush_count == 1u &&
                   d.night_still_timeout_fallback_count == 1u &&
                   d.fail_stage == DIJUN_AIDL_STAGE_NONE &&
                   b.GetActiveInflightCountForTest() == 0u &&
                   b.GetCheckedOutHbmCountForTest(0) == 0u,
               "T3B exact 1 flush + 1 night fallback, fail_stage cleared, 0 inflight/HBM leaks");

        /* Inspect wire metadata of Stage-1 (SuperNight mode=2) AND Stage-2 (clean mode=0, enabled=0, PHOTO 0xA3) */
        TCHECK(mock.all_reqs.size() == 2u &&
                   mock.all_reqs[0].has_sn_mode && mock.all_reqs[0].sn_mode == 2u &&
                   mock.all_reqs[0].has_sn_en && mock.all_reqs[0].sn_en == 1u &&
                   mock.all_reqs[1].has_sn_mode && mock.all_reqs[1].sn_mode == 0u &&
                   mock.all_reqs[1].has_sn_en && mock.all_reqs[1].sn_en == 0u &&
                   mock.all_reqs[1].has_app_mod && mock.all_reqs[1].app_mod == DIJUN_XIAOMI_APP_MODULE_PHOTO,
               "T3B wire audit: req[0] sent SuperNight(2,1), req[1] explicitly cleared SuperNight(0,0) + PHOTO(0xA3)");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
    }

    /* T3C: Flush returns -EPIPE -> Reconnect + Reconfigure 0x9002 + Clean retry succeeds! */
    {
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.stall_supernight_mode2 = true;
        mock.fail_flush_with_epipe = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf, true, false, /*night_stage_ms=*/60u);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3C ConfigureStreams NIGHT ok");
        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3c_night", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 60u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 4u;
        size_t jpg_len = 0u;
        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(rc == 0 && jpg_len >= 64u && d.reconnect_attempts >= 1u &&
                   d.night_still_timeout_fallback_count == 1u,
               "T3C flush -EPIPE recovered via Reconnect + clean 0x9002 retry");
        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
    }

    /* T3D: Double stall (Stage-1 AND Stage-2 both hang) -> bounded error return, zero hang, zero leaks */
    {
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.stall_all_stills = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf, true, false, /*night_stage_ms=*/50u);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3D ConfigureStreams ok");
        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3d_night", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 70u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 4u;
        size_t jpg_len = 0u;
        const uint64_t t0 = R3MockProvider::MockNowUs(nullptr);
        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        const uint64_t dt_ms = (R3MockProvider::MockNowUs(nullptr) - t0) / 1000ULL;
        TCHECK(rc == -ETIMEDOUT && dt_ms < 800ULL &&
                   b.GetActiveInflightCountForTest() == 0u &&
                   b.GetCheckedOutHbmCountForTest(0) == 0u,
               "T3D double stall returns -ETIMEDOUT promptly (never hangs forever), 0 slot leaks");
        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
    }

    /* T3E: NIGHT Stage-1 -EPIPE crash -> direct Reconnect + clean 0x9002 retry (0 spurious flush),
     *      valid JPEG returned, fault cleared! */
    {
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.crash_supernight_epipe = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf, true, false, /*night_stage_ms=*/60u);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3E ConfigureStreams NIGHT ok");
        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3e_night_epipe", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 80u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 4u;
        size_t jpg_len = 0u;
        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(rc == 0 && jpg_len >= 64u &&
                   mock.flush_count.load() == 0u &&
                   d.reconnect_attempts >= 1u &&
                   d.night_still_timeout_fallback_count == 1u &&
                   d.night_still_force_reclaim_count == 1u &&
                   d.fail_stage == DIJUN_AIDL_STAGE_NONE &&
                   d.last_errno == 0 &&
                   b.GetActiveInflightCountForTest() == 0u &&
                   b.GetCheckedOutHbmCountForTest(0) == 0u,
               "T3E NIGHT Stage-1 -EPIPE recovered via direct force-reclaim + Reconnect + clean 0x9002 JPEG");
        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
    }

    /* T3F (Review Fix #1): Real local SOCK_SEQPACKET control socket verification!
     * Proves that when FlushActiveSessionForRecoveryCoreIo times out (-ETIMEDOUT) on a hung
     * alive XrCamProvider (no SIGABRT), production Os4AidlHalBackend (NO custom_lease_ops_)
     * sends RELEASE -> RECLAIM FORCE (polling OK STOPPING -> OK IDLE) -> ACQUIRE so the hung
     * provider is actually killed & respawned, skipping redundant blocking SESS_CLOSE RPCs. */
    {
        /* T3F-1: Flush timeout on hung provider -> RELEASE -> RECLAIM FORCE -> ACQUIRE -> clean 0x9002 JPEG */
        R3SeqPacketCtrlServer ctrl;
        ctrl.stopping_replies_remaining = 1u; /* 1st RECLAIM FORCE -> OK STOPPING, 2nd -> OK IDLE */
        const std::string spath = scratch_dir + "/r3p1.v1";
        TCHECK(ctrl.Start(spath), "T3F-1 SOCK_SEQPACKET control server started");

        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.stall_supernight_mode2 = true;
        mock.fail_flush_with_etimedout = true;
        mock.external_wedged_flag = &ctrl.provider_wedged;

        Os4AidlHalBackend b;
        mock.backend = &b;
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        b.SetTransportOps(&bops, &mock);
        /* Intentionally do NOT call b.SetLeaseOps() -> exercises real SOCK_SEQPACKET ReclaimProviderStackIo! */

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", spath.c_str());
        snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
        snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_conf.c_str());
        cfg.night_supernight_stage_timeout_ms = 60u;
        TCHECK(b.Init(&cfg) == 0, "T3F-1 production SOCK_SEQPACKET Init ok");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3F-1 ConfigureStreams NIGHT ok");

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3f1_night_reclaim", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 91u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 4u;
        size_t jpg_len = 0u;

        const uint64_t t0 = R3MockProvider::MockNowUs(nullptr);
        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        const uint64_t dt_ms = (R3MockProvider::MockNowUs(nullptr) - t0) / 1000ULL;

        uint32_t sof_w = 0u, sof_h = 0u;
        const bool jpg_ok = (rc == 0 && jpg_len >= 64u &&
                             dijun_jpeg_extract_blob_payload(mp, jpg_len, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                             sof_w == 4096u && sof_h == 3072u);
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        char sum[4096]{};
        b.FormatDiagSummary(sum, sizeof(sum));

        TCHECK(jpg_ok && dt_ms < 1000ULL,
               "T3F-1 hung NIGHT provider un-wedged ONLY via RECLAIM FORCE and returned valid 4096x3072 JPEG promptly");
        TCHECK(mock.flush_count.load() == 1u &&
                   mock.sess_close_while_wedged.load() == 0u &&
                   d.night_still_flush_count == 1u &&
                   d.night_still_force_reclaim_count == 1u &&
                   d.night_still_timeout_fallback_count == 1u &&
                   d.provider_lease_id == 2ULL &&
                   strstr(sum, "night_reclaim:1") != nullptr,
               "T3F-1 skipped blocking SESS_CLOSE while wedged, issued 1 force-reclaim, respawned fresh lease=2");

        /* Verify exact wire command order on real SOCK_SEQPACKET control socket:
         * ACQUIRE (lease 1) -> RELEASE 1 -> RECLAIM FORCE (STOPPING) -> RECLAIM FORCE (IDLE) -> ACQUIRE (lease 2) */
        std::vector<std::string> cmds;
        uint32_t rf_cnt = 0u;
        {
            std::lock_guard<std::mutex> lk(ctrl.mu);
            cmds = ctrl.cmd_log;
            rf_cnt = ctrl.reclaim_force_count;
        }
        int idx_acq1 = -1, idx_rel1 = -1, idx_rf1 = -1, idx_rf2 = -1, idx_acq2 = -1;
        for (size_t i = 0u; i < cmds.size(); ++i) {
            if (idx_acq1 < 0 && strncmp(cmds[i].c_str(), "ACQUIRE", 7u) == 0) idx_acq1 = static_cast<int>(i);
            else if (idx_acq1 >= 0 && idx_rel1 < 0 && cmds[i] == "RELEASE 1") idx_rel1 = static_cast<int>(i);
            else if (idx_rel1 >= 0 && idx_rf1 < 0 && cmds[i] == "RECLAIM FORCE") idx_rf1 = static_cast<int>(i);
            else if (idx_rf1 >= 0 && idx_rf2 < 0 && cmds[i] == "RECLAIM FORCE") idx_rf2 = static_cast<int>(i);
            else if (idx_rf2 >= 0 && idx_acq2 < 0 && strncmp(cmds[i].c_str(), "ACQUIRE", 7u) == 0) idx_acq2 = static_cast<int>(i);
        }
        TCHECK(rf_cnt == 2u && idx_acq1 >= 0 && idx_rel1 > idx_acq1 &&
                   idx_rf1 > idx_rel1 && idx_rf2 > idx_rf1 && idx_acq2 > idx_rf2,
               "T3F-1 SOCK_SEQPACKET wire order strictly ACQUIRE -> RELEASE 1 -> 2x RECLAIM FORCE -> ACQUIRE");

        /* Verify Stage-2 clean retry explicitly cleared supernight tags after respawn */
        TCHECK(mock.all_reqs.size() == 2u &&
                   mock.all_reqs[1].has_sn_mode && mock.all_reqs[1].sn_mode == 0u &&
                   mock.all_reqs[1].has_sn_en && mock.all_reqs[1].sn_en == 0u &&
                   mock.all_reqs[1].has_app_mod && mock.all_reqs[1].app_mod == DIJUN_XIAOMI_APP_MODULE_PHOTO,
               "T3F-1 post-reclaim Stage-2 retry explicitly sent supernight(0,0) + PHOTO(0xA3)");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
        ctrl.Stop();
    }

    {
        /* T3F-2: Healthy FLUSH succeeds (rc == 0) -> MUST NOT send unnecessary RECLAIM FORCE */
        R3SeqPacketCtrlServer ctrl;
        const std::string spath = scratch_dir + "/r3p2.v1";
        TCHECK(ctrl.Start(spath), "T3F-2 SOCK_SEQPACKET control server started");

        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.stall_supernight_mode2 = true;

        Os4AidlHalBackend b;
        mock.backend = &b;
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        b.SetTransportOps(&bops, &mock);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", spath.c_str());
        snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
        snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_conf.c_str());
        cfg.night_supernight_stage_timeout_ms = 60u;
        TCHECK(b.Init(&cfg) == 0, "T3F-2 Init ok");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3F-2 ConfigureStreams ok");

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3f2_night_okflush", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 92u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 4u;
        size_t jpg_len = 0u;

        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        uint32_t rf_cnt = 0u;
        {
            std::lock_guard<std::mutex> lk(ctrl.mu);
            rf_cnt = ctrl.reclaim_force_count;
        }
        TCHECK(rc == 0 && jpg_len >= 64u && rf_cnt == 0u &&
                   d.night_still_flush_count == 1u &&
                   d.night_still_force_reclaim_count == 0u &&
                   d.provider_lease_id == 1ULL,
               "T3F-2 when FLUSH succeeds, 0 RECLAIM FORCE sent and lease=1 stays intact");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
        ctrl.Stop();
    }

    {
        /* T3F-3: Persistent OK STOPPING on RECLAIM FORCE exits within DIJUN_AIDL_NIGHT_RECLAIM_BUDGET_MS
         * AND tolerates transient ERR -11 STOPPING on ACQUIRE before recovering cleanly! */
        R3SeqPacketCtrlServer ctrl;
        ctrl.always_stopping = true;
        ctrl.acquire_err11_stopping_remaining = 2u; /* realistic STOPPING tail on ACQUIRE */
        const std::string spath = scratch_dir + "/r3p3.v1";
        TCHECK(ctrl.Start(spath), "T3F-3 SOCK_SEQPACKET control server started");

        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.stall_supernight_mode2 = true;
        mock.fail_flush_with_etimedout = true;
        mock.external_wedged_flag = &ctrl.provider_wedged;

        Os4AidlHalBackend b;
        mock.backend = &b;
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        b.SetTransportOps(&bops, &mock);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", spath.c_str());
        snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
        snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_conf.c_str());
        cfg.night_supernight_stage_timeout_ms = 60u;
        cfg.night_reconnect_budget_ms = 400u;
        TCHECK(b.Init(&cfg) == 0, "T3F-3 Init ok");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3F-3 ConfigureStreams ok");

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3f3_night_bounded", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 93u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 4u;
        size_t jpg_len = 0u;

        const uint64_t t0 = R3MockProvider::MockNowUs(nullptr);
        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        const uint64_t dt_ms = (R3MockProvider::MockNowUs(nullptr) - t0) / 1000ULL;
        uint32_t rf_cnt = 0u, acq_cnt = 0u;
        {
            std::lock_guard<std::mutex> lk(ctrl.mu);
            rf_cnt = ctrl.reclaim_force_count;
            acq_cnt = ctrl.acquire_attempts;
        }
        TCHECK(rc == 0 && jpg_len >= 64u && rf_cnt >= 2u && acq_cnt >= 4u && dt_ms < 1200ULL,
               "T3F-3 stuck OK STOPPING + 2x ERR -11 STOPPING exits cleanly within budget and recovers");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
        ctrl.Stop();
    }

    {
        /* T3F-4a: Adversarial forever ERR -11 STOPPING on ACQUIRE MUST stay bounded by
         * night_reconnect_budget_ms (NOT spin 3000ms kLeaseRetryBudgetMs)! */
        R3SeqPacketCtrlServer ctrl;
        ctrl.always_stopping = true;
        ctrl.acquire_always_err11_stopping = false;
        const std::string spath = scratch_dir + "/r3p4a.v1";
        TCHECK(ctrl.Start(spath), "T3F-4a SOCK_SEQPACKET server started");

        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.stall_supernight_mode2 = true;
        mock.fail_flush_with_etimedout = true;
        mock.external_wedged_flag = &ctrl.provider_wedged;

        Os4AidlHalBackend b;
        mock.backend = &b;
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        b.SetTransportOps(&bops, &mock);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", spath.c_str());
        snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
        snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_conf.c_str());
        cfg.night_supernight_stage_timeout_ms = 60u;
        cfg.night_reconnect_budget_ms = 200u;
        TCHECK(b.Init(&cfg) == 0, "T3F-4a Init ok");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3F-4a ConfigureStreams ok");
        {
            std::lock_guard<std::mutex> lk(ctrl.mu);
            ctrl.acquire_always_err11_stopping = true;
        }

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3f4a_night_stop", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 94u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 4u;
        size_t jpg_len = 0u;

        const uint64_t t0 = R3MockProvider::MockNowUs(nullptr);
        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        const uint64_t dt_ms = (R3MockProvider::MockNowUs(nullptr) - t0) / 1000ULL;
        TCHECK(rc == -ETIMEDOUT && dt_ms < 1000ULL &&
                   b.GetActiveInflightCountForTest() == 0u &&
                   b.GetCheckedOutHbmCountForTest(0) == 0u,
               "T3F-4a persistent ERR -11 STOPPING exits cleanly in <1s (bounded by night_reconnect_budget_ms, not 3s)");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
        ctrl.Stop();
    }

    {
        /* T3F-4b: Adversarial stalled ACQUIRE (1500ms server delay) MUST timeout within
         * night_reconnect_budget_ms=200ms (NOT block 13000ms cfg_.lease_timeout_ms)! */
        R3SeqPacketCtrlServer ctrl;
        ctrl.acquire_stall_ms_after_first = 1500u;
        const std::string spath = scratch_dir + "/r3p4b.v1";
        TCHECK(ctrl.Start(spath), "T3F-4b SOCK_SEQPACKET server started");

        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.stall_supernight_mode2 = true;
        mock.fail_flush_with_etimedout = true;
        mock.external_wedged_flag = &ctrl.provider_wedged;

        Os4AidlHalBackend b;
        mock.backend = &b;
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        b.SetTransportOps(&bops, &mock);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", spath.c_str());
        snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
        snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_conf.c_str());
        cfg.lease_timeout_ms = 13000u;
        cfg.night_supernight_stage_timeout_ms = 60u;
        cfg.night_reconnect_budget_ms = 200u;
        TCHECK(b.Init(&cfg) == 0, "T3F-4b Init ok");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3F-4b ConfigureStreams ok");

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3f4b_night_stall", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 95u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 4u;
        size_t jpg_len = 0u;

        const uint64_t t0 = R3MockProvider::MockNowUs(nullptr);
        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        const uint64_t dt_ms = (R3MockProvider::MockNowUs(nullptr) - t0) / 1000ULL;
        TCHECK(rc == -ETIMEDOUT && dt_ms < 800ULL &&
                   b.GetActiveInflightCountForTest() == 0u &&
                   b.GetCheckedOutHbmCountForTest(0) == 0u,
               "T3F-4b stalled ACQUIRE (1.5s delay, lease_timeout=13s) aborted within night_reconnect_budget_ms=200ms");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
        ctrl.Stop();
    }

    /* T3G (P1-2): SuperNight failure latch (night_supernight_latched_off_) + :10998 PHOTO op_mode
     * preservation! Shot 1 fails Stage-1 -> latches off, survives ReconnectCoreIo, keeps
     * last_stream_cfg_.ohos_op_mode == 1u (PHOTO, not corrupted back to 4u), Shot 2 & post-reconnect
     * Shot 3 skip Stage-1 directly (clean 0x9002 with mode=0, enabled=0, app.module=PHOTO, 0 flush/reclaim),
     * and ReleaseIdleLease() / Shutdown() clear the latch! */
    {
        TCHECK(Os4AidlHalBackend::ShouldEmitSuperNightVtags(true, DIJUN_OS4_OPMODE_SAT_MULTI_CAM, true, 0u, false),
               "T3G pure ShouldEmitSuperNightVtags true when unlatched");
        TCHECK(!Os4AidlHalBackend::ShouldEmitSuperNightVtags(true, DIJUN_OS4_OPMODE_SAT_MULTI_CAM, true, 0u, true),
               "T3G pure ShouldEmitSuperNightVtags false when night_supernight_latched_off");

        R3SeqPacketCtrlServer ctrl;
        ctrl.stopping_replies_remaining = 1u;
        const std::string spath = scratch_dir + "/t3g_latch.v1";
        TCHECK(ctrl.Start(spath), "T3G SOCK_SEQPACKET control server started");

        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.stall_supernight_mode2 = true;
        mock.fail_flush_with_etimedout = true;
        mock.external_wedged_flag = &ctrl.provider_wedged;

        Os4AidlHalBackend b;
        mock.backend = &b;
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        b.SetTransportOps(&bops, &mock);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", spath.c_str());
        snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
        snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_conf.c_str());
        cfg.night_supernight_stage_timeout_ms = 60u;
        TCHECK(b.Init(&cfg) == 0, "T3G Init ok");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3G ConfigureStreams NIGHT ok");

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3g_night", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 100u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 4u;
        size_t jpg_len = 0u;

        /* Shot 1: Stage-1 stalls -> force-reclaim -> ReconnectCoreIo -> PHOTO reconfig -> Stage-2 OK */
        int rc1 = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                 nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        char sum[4096]{};
        b.FormatDiagSummary(sum, sizeof(sum));
        TCHECK(rc1 == 0 && jpg_len >= 64u &&
                   d.night_supernight_latched_off &&
                   b.GetLastStreamCfgOpModeForTest() == 1u &&
                   d.night_still_timeout_fallback_count == 1u &&
                   d.night_still_force_reclaim_count == 1u &&
                   strstr(sum, "night_sn_off:1") != nullptr,
               "T3G Shot 1 latches night_supernight_latched_off across ReconnectCoreIo & keeps PHOTO op_mode=1");

        /* Preview frames submitted between Shot 1 and Shot 2 via SubmitStreamRequestAsyncCoreIo
         * while caller still passes NIGHT operation_mode=4 MUST emit app.module=PHOTO (0xA3),
         * NEVER re-poisoning the clean 0x9002 session back to NIGHT (0xAD)! */
        {
            const size_t p_sz = 1920u * 1440u * 3u / 2u;
            int pfd = make_memfd_sized("t3g_prev_latched", p_sz);
            uint32_t p_np = 0u;
            const size_t reqs_before_prev = mock.all_reqs.size();
            int prc = b.SubmitCaptureRequestEx(
                100u, DIJUN_AIDL_STREAM_PREVIEW, pfd, 1920u, 1440u, 1920u,
                DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, &set, 200u, &p_np, nullptr,
                /*allow_async_pipe=*/true);
            bool all_prev_photo = (mock.all_reqs.size() > reqs_before_prev);
            for (size_t ri = reqs_before_prev; ri < mock.all_reqs.size(); ++ri) {
                if (!mock.all_reqs[ri].has_app_mod ||
                    mock.all_reqs[ri].app_mod != DIJUN_XIAOMI_APP_MODULE_PHOTO) {
                    all_prev_photo = false;
                }
            }
            TCHECK(prc == 0 && all_prev_photo,
                   "T3G async preview frames while latched emit app.module=PHOTO (zero NIGHT re-poisoning)");
            (void)b.DrainPreviewPipeline(100u);
            close(pfd);
        }

        /* Shot 2: MUST bypass Stage-1 directly (1 single clean 0x9002 PHOTO request, 0 flush, 0 reclaim!) */
        p.frame_number = 101u;
        jpg_len = 0u;
        const size_t reqs_before_s2 = mock.all_reqs.size();
        const uint64_t t0_s2 = R3MockProvider::MockNowUs(nullptr);
        int rc2 = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                 nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        const uint64_t dt_s2_ms = (R3MockProvider::MockNowUs(nullptr) - t0_s2) / 1000ULL;
        b.GetDiag(&d);
        TCHECK(rc2 == 0 && jpg_len >= 64u && dt_s2_ms < 50ULL &&
                   mock.all_reqs.size() == reqs_before_s2 + 1u &&
                   mock.all_reqs.back().has_sn_mode && mock.all_reqs.back().sn_mode == 0u &&
                   mock.all_reqs.back().has_sn_en && mock.all_reqs.back().sn_en == 0u &&
                   mock.all_reqs.back().has_app_mod &&
                   mock.all_reqs.back().app_mod == DIJUN_XIAOMI_APP_MODULE_PHOTO &&
                   d.night_still_timeout_fallback_count == 1u &&
                   d.night_still_flush_count == 1u &&
                   d.night_still_force_reclaim_count == 1u,
               "T3G Shot 2 bypassed Stage-1 cleanly (mode=0, enabled=0, app.module=PHOTO, 0 extra flush/reclaim/stall)");

        /* Simulate reconnect via EnsureReady() -> latch MUST survive ReconnectCoreIo! */
        b.SetTransportDeadForTest(true);
        TCHECK(b.EnsureReady() == 0, "T3G EnsureReady reconnect ok");
        b.GetDiag(&d);
        TCHECK(d.night_supernight_latched_off, "T3G night_supernight_latched_off persisted across EnsureReady/ReconnectCoreIo");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0 &&
                   b.GetLastStreamCfgOpModeForTest() == 1u &&
                   mock.last_sess_app_mod == DIJUN_XIAOMI_APP_MODULE_PHOTO,
               "T3G post-reconnect ConfigureStreams(NIGHT) stays clean PHOTO session while latched");

        p.frame_number = 102u;
        jpg_len = 0u;
        const size_t reqs_before_s3 = mock.all_reqs.size();
        int rc3 = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                 nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        TCHECK(rc3 == 0 && jpg_len >= 64u && mock.all_reqs.size() == reqs_before_s3 + 1u &&
                   mock.all_reqs.back().has_sn_mode && mock.all_reqs.back().sn_mode == 0u,
               "T3G Shot 3 after reconnect still bypasses Stage-1 cleanly");

        /* ReleaseIdleLease MUST clear night_supernight_latched_off_ */
        TCHECK(b.ReleaseIdleLease() == 0, "T3G ReleaseIdleLease ok");
        b.GetDiag(&d);
        TCHECK(!d.night_supernight_latched_off, "T3G ReleaseIdleLease cleared night_supernight_latched_off");

        /* Next NIGHT shot after ReleaseIdleLease re-attempts Stage-1 (and Shutdown clears latch too) */
        mock.fail_flush_with_etimedout = true;
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3G post-idle ConfigureStreams NIGHT ok");
        p.frame_number = 103u;
        jpg_len = 0u;
        const size_t reqs_before_s4 = mock.all_reqs.size();
        int rc4 = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                 nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        b.GetDiag(&d);
        TCHECK(rc4 == 0 && jpg_len >= 64u &&
                   mock.all_reqs.size() == reqs_before_s4 + 2u &&
                   mock.all_reqs[reqs_before_s4].has_sn_mode && mock.all_reqs[reqs_before_s4].sn_mode == 2u &&
                   d.night_supernight_latched_off,
               "T3G Shot 4 after ReleaseIdleLease re-attempted Stage-1 SuperNight(mode=2) and re-latched");
        b.Shutdown();
        b.GetDiag(&d);
        TCHECK(!d.night_supernight_latched_off, "T3G Shutdown cleared night_supernight_latched_off");

        munmap(mp, cap_sz);
        close(mfd);
        ctrl.Stop();
    }

    /* T3H (P1-3): Unified absolute monotonic deadline + InitCoreIo TOCTOU / split-RPC / :10855 tests */
    {
        /* T3H-1a: InitCoreIo exact boundary expiry after AcquireProviderLeaseIo -> CheckProviderServiceIo
         * NEVER called, 0u override NEVER passed (eliminates double-sample TOCTOU)! */
        R3MockProvider mock;
        mock.use_fake_clock = true;
        mock.fake_clock_us.store(10000000ULL);
        mock.record_init_tx_overrides = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);
        b.SetTransportDeadForTest(true);
        mock.check_provider_svc_calls.store(0u);
        mock.zero_override_violations.store(0u);
        mock.fake_lease_advance_us = 200000ULL; /* consumes 100% of 200ms budget during ACQUIRE */
        int erc = b.EnsureReady(200u);
        TCHECK(erc == -ETIMEDOUT &&
                   mock.check_provider_svc_calls.load() == 0u &&
                   mock.zero_override_violations.load() == 0u,
               "T3H-1a InitCoreIo budget exhausted at ACQUIRE aborts before CheckProviderServiceIo (0 TOCTOU)");
        b.Shutdown();
    }

    {
        /* T3H-1b: InitCoreIo split RegisterBgServiceCallbackIo vs ProbePostProcServiceIo ->
         * when clock expires during RegisterBgServiceCallbackIo, ProbePostProcServiceIo is NEVER called! */
        R3MockProvider mock;
        mock.use_fake_clock = true;
        mock.fake_clock_us.store(20000000ULL);
        mock.record_init_tx_overrides = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);
        b.SetTransportDeadForTest(true);
        mock.probe_postproc_svc_calls.store(0u);
        mock.zero_override_violations.store(0u);
        mock.init_tx_observed.store(0u);
        mock.fake_bg_svc_advance_us = 300000ULL; /* exhausts 300ms budget inside RegisterBgServiceCallbackIo */
        int erc = b.EnsureReady(300u);
        TCHECK(erc == -ETIMEDOUT &&
                   mock.probe_postproc_svc_calls.load() == 0u &&
                   mock.init_tx_observed.load() >= 3u &&
                   mock.zero_override_violations.load() == 0u,
               "T3H-1b InitCoreIo splits RegisterBgServiceCallbackIo & ProbePostProcServiceIo with 0 zero-override");
        b.Shutdown();
    }

    {
        /* T3H-1c: Healthy budgeted InitCoreIo with cfg.transact_timeout_ms=150u and budget=500u ->
         * EVERY RPC sees 0 < override <= min(rem, 150u) (NEVER 0u, NEVER > orig_timeout_ms)! */
        R3MockProvider mock;
        mock.use_fake_clock = true;
        mock.fake_clock_us.store(30000000ULL);
        mock.record_init_tx_overrides = true;
        Os4AidlHalBackend b;
        mock.backend = &b;
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        struct dijun_aidl_lease_ops lops{};
        lops.request = &R3MockProvider::MockLeaseReq;
        b.SetTransportOps(&bops, &mock);
        b.SetLeaseOps(&lops, &mock);
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
        snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_conf.c_str());
        cfg.transact_timeout_ms = 150u;
        TCHECK(b.Init(&cfg) == 0, "T3H-1c Init ok");
        b.SetTransportDeadForTest(true);
        {
            std::lock_guard<std::mutex> lk(mock.mu);
            mock.observed_init_overrides.clear();
        }
        mock.zero_override_violations.store(0u);
        mock.fake_lease_advance_us = 100000ULL; /* 400ms remaining, orig=150ms -> expect <=150ms */
        TCHECK(b.EnsureReady(500u) == 0, "T3H-1c budgeted EnsureReady(500ms) ok");
        bool all_clamped = !mock.observed_init_overrides.empty();
        for (uint32_t ov : mock.observed_init_overrides) {
            if (ov == 0u || ov > 150u) all_clamped = false;
        }
        TCHECK(all_clamped && mock.zero_override_violations.load() == 0u,
               "T3H-1c every InitCoreIo RPC received 0 < override <= min(rem, orig_timeout_ms=150ms)");
        b.Shutdown();
    }

    {
        /* T3H-2a & T3H-2b: SubmitCaptureRequestEx shares ONE monotonic deadline across
         * transact + WaitForFrameCompletion + release_fence_fd (no 2x wait, no +500ms fence stall)! */
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.use_fake_clock = true;
        mock.fake_clock_us.store(40000000ULL);
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 1u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3H-2 ConfigureStreams ok");

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3h2_still", cap_sz);
        struct dijun_cam_settings set{}; set.operation_mode = 1u;

        /* 2a: transact eats 80ms of 100ms budget + stall -> WaitForFrameCompletion consumes ONLY 20ms */
        mock.stall_all_stills = true;
        mock.fake_proc_req_advance_us = 80000ULL;
        const uint64_t t0_a = mock.fake_clock_us.load();
        uint32_t np = 0u;
        size_t blen = 0u;
        int rc_a = b.SubmitCaptureRequestEx(
            201u, DIJUN_AIDL_STREAM_STILL, mfd, 4096u, 3072u, 4096u,
            DIJUN_HAL_PIXEL_FMT_BLOB, &set, 100u, &np, &blen);
        const uint64_t dt_a_ms = (mock.fake_clock_us.load() - t0_a) / 1000ULL;
        TCHECK(rc_a == -ETIMEDOUT && dt_a_ms == 100ULL,
               "T3H-2a transact(80ms)+Wait(20ms) shared single 100ms deadline exactly (no 180ms stacking)");

        /* 2b: transact eats 100ms of 100ms budget + delivers unsignaled release_fence_fd ->
         * fence check uses 0ms non-blocking poll (NEVER stalls 500ms wall-clock)! */
        mock.stall_all_stills = false;
        mock.deliver_unsignaled_release_fence = true;
        mock.fake_proc_req_advance_us = 100000ULL;
        struct timespec w0{}, w1{};
        clock_gettime(CLOCK_MONOTONIC, &w0);
        int rc_b = b.SubmitCaptureRequestEx(
            202u, DIJUN_AIDL_STREAM_STILL, mfd, 4096u, 3072u, 4096u,
            DIJUN_HAL_PIXEL_FMT_BLOB, &set, 100u, &np, &blen);
        clock_gettime(CLOCK_MONOTONIC, &w1);
        const uint64_t wall_ms =
            static_cast<uint64_t>((w1.tv_sec - w0.tv_sec) * 1000LL + (w1.tv_nsec - w0.tv_nsec) / 1000000L);
        TCHECK(rc_b == -ETIMEDOUT && wall_ms < 150ULL &&
                   b.GetActiveInflightCountForTest() == 0u &&
                   b.GetCheckedOutHbmCountForTest(0) == 0u,
               "T3H-2b exhausted deadline skips 500ms release_fence_fd stall (instant -ETIMEDOUT, 0 leaks)");

        close(mfd);
        b.Shutdown();
    }

    {
        /* T3H-3 (Fix :10855): 50MP -EPIPE recovery MUST NOT grant +250ms extension to
         * ConfigureStreamsCoreIo when night_reconnect_budget_ms is exhausted during ReconnectCoreIo! */
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.use_fake_clock = true;
        mock.fake_clock_us.store(50000000ULL);
        mock.crash_normal_50mp_epipe = true;
        Os4AidlHalBackend b;
        mock.backend = &b;
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        struct dijun_aidl_lease_ops lops{};
        lops.request = &R3MockProvider::MockLeaseReq;
        b.SetTransportOps(&bops, &mock);
        b.SetLeaseOps(&lops, &mock);
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
        snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_conf.c_str());
        cfg.highres_gpm_upscale_supported = true;
        cfg.night_reconnect_budget_ms = 200u;
        TCHECK(b.Init(&cfg) == 0, "T3H-3 Init ok");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3H-3 ConfigureStreams 8192x6144 ok");
        const uint32_t cfg_before = mock.cfg_count.load();
        /* Last camera GET_CHARS consumes 100% of the 200ms reconnect budget -> ReconnectCoreIo
         * returns 0 with 0ms left for reconfig, strictly gating :10855 with zero +250ms extension! */
        mock.fake_last_cam_chars_advance_us = 200000ULL;

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3h3_50mp_no250", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 210u; p.width = 8192u; p.height = 6144u; p.stride = 8192u;
        struct dijun_cam_settings set{}; set.operation_mode = 14u;
        size_t jpg_len = 0u;

        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        TCHECK(rc == -ETIMEDOUT && mock.cfg_count.load() == cfg_before,
               "T3H-3 (:10855 fix) exhausted reconnect budget aborts with -ETIMEDOUT without +250ms ConfigureStreams");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
    }

    {
        /* T3H-4: Full worst-case NIGHT CaptureStill with unified 12000ms monotonic deadline across
         * Stage-1 (transact+Wait) + Flush + Reconnect + Reconfig + Stage-2 (transact+Wait) MUST
         * finish strictly <= 12000ms (never ~17500ms blowout)! */
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.use_fake_clock = true;
        mock.fake_clock_us.store(60000000ULL);
        mock.stall_all_stills = true;
        mock.fail_flush_with_etimedout = true;
        mock.enforce_fake_tx_timeout = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf); /* default 5000 / 1500 / 250 / 2000 / 3250 = 12000ms */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3H-4 ConfigureStreams NIGHT ok");

        /* Simulate heavy worst-case delays in EVERY phase */
        mock.fake_proc_req_advance_us = 4500000ULL; /* Stage-1 transact takes 4.5s (Wait gets only 0.5s!) */
        mock.fake_flush_advance_us    = 1500000ULL; /* Flush takes 1.5s */
        mock.fake_lease_advance_us    = 1500000ULL; /* Reconnect ACQUIRE takes 1.5s */
        mock.fake_reconfig_advance_us =  500000ULL; /* Reconfig takes 0.5s (reconn total 2.0s) */

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3h4_night_12s", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 220u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 4u;
        size_t jpg_len = 0u;

        const uint64_t t0 = mock.fake_clock_us.load();
        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &jpg_len);
        const uint64_t total_virtual_ms = (mock.fake_clock_us.load() - t0) / 1000ULL;
        TCHECK(rc == -ETIMEDOUT && total_virtual_ms <= DIJUN_AIDL_DEFAULT_NIGHT_STILL_TIMEOUT_MS,
               "T3H-4 worst-case 5-stage NIGHT CaptureStill strictly bounded <= 12000ms monotonic deadline");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
    }

    {
        /* T3H-5 (Cross-thread LIFO deadline isolation under TSan): Thread A stalled in
         * CaptureStill::WaitForFrameCompletion (io_mu_ unlocked) vs concurrent Thread B in
         * EnsureReady(500u) where Thread A exits FIRST MUST NEVER corrupt or leak an expired
         * deadline into active_transact_deadline_us_! */
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.stall_all_stills = true;
        std::atomic<bool> block_pump{true};
        std::atomic<bool> in_pump{false};
        std::atomic<bool> block_prov{false};
        std::atomic<bool> entered_prov{false};
        std::atomic<bool> release_prov{false};
        mock.block_pump_flag = &block_pump;
        mock.in_pump_flag = &in_pump;
        mock.block_check_prov_flag = &block_prov;
        mock.entered_check_prov_flag = &entered_prov;
        mock.release_check_prov_flag = &release_prov;

        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 1u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3H-5 ConfigureStreams ok");

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3h5_lifo", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 230u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 1u;

        std::thread ta([&]() {
            (void)b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &p, mfd, mp, cap_sz, 0u, &set,
                                 nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        });
        for (int i = 0; i < 400 && !in_pump.load(std::memory_order_acquire); ++i) usleep(1000u);
        TCHECK(in_pump.load(std::memory_order_acquire), "T3H-5 Thread A entered WaitForFrameCompletion");
        TCHECK(b.GetActiveTransactDeadlineUsForTest() == 0ULL,
               "T3H-5 CaptureStill WaitForFrameCompletion holds zero shared active_transact_deadline_us_");

        block_prov.store(true, std::memory_order_release);
        b.SetTransportDeadForTest(true);
        std::thread tb([&]() {
            (void)b.EnsureReady(500u);
        });
        for (int i = 0; i < 400 && !entered_prov.load(std::memory_order_acquire); ++i) usleep(1000u);
        TCHECK(entered_prov.load(std::memory_order_acquire), "T3H-5 Thread B entered EnsureReady");

        /* Thread A exits FIRST while Thread B is still inside EnsureReady(500u) */
        block_pump.store(false, std::memory_order_release);
        ta.join();
        release_prov.store(true, std::memory_order_release);
        tb.join();

        TCHECK(b.GetActiveTransactDeadlineUsForTest() == 0ULL &&
                   b.GetActiveTransactTimeoutOverrideMsForTest() == 0u,
               "T3H-5 zero LIFO deadline/override leak after out-of-order concurrent thread exits");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 1u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3H-5 subsequent ConfigureStreams succeeds cleanly (backend not bricked)");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
    }

    {
        /* T3H-6a: DiscoverCamerasIo multi-RPC loop aborts immediately with -ETIMEDOUT after
         * GET_CAM_IDS consumes 100% of InitCoreIo budget (0 GET_CAM_DEV calls)! */
        R3MockProvider mock;
        mock.use_fake_clock = true;
        mock.fake_clock_us.store(70000000ULL);
        mock.record_init_tx_overrides = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);
        b.SetTransportDeadForTest(true);
        mock.get_cam_dev_calls.store(0u);
        mock.zero_override_violations.store(0u);
        mock.fake_discover_advance_us = 200000ULL;
        int erc = b.EnsureReady(200u);
        TCHECK(erc == -ETIMEDOUT &&
                   mock.get_cam_dev_calls.load() == 0u &&
                   mock.zero_override_violations.load() == 0u,
               "T3H-6a DiscoverCamerasIo multi-RPC loop aborts before GET_CAM_DEV on budget exhaustion");
        b.Shutdown();
    }

    {
        /* T3H-6b: ClosePostProcServiceIo skips DIJUN_POSTPROC_TX_CLOSE transact (0 calls, 0 zero-override)
         * when InitCoreIo budget expires inside ProbePostProcServiceIo! */
        R3MockProvider mock;
        mock.use_fake_clock = true;
        mock.fake_clock_us.store(75000000ULL);
        mock.provide_postproc_svc = true;
        mock.record_init_tx_overrides = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);
        b.SetTransportDeadForTest(true);
        mock.postproc_close_calls.store(0u);
        mock.zero_override_violations.store(0u);
        mock.fake_postproc_iface_advance_us = 200000ULL;
        int erc = b.EnsureReady(200u);
        TCHECK(erc == -ETIMEDOUT &&
                   mock.postproc_close_calls.load() == 0u &&
                   mock.zero_override_violations.load() == 0u,
               "T3H-6b ClosePostProcServiceIo skips blocking close transact after deadline expiry");
        b.Shutdown();
    }

    {
        /* T3H-6c: SubmitCaptureRequestEx bounds lazy AllocateGrallocSlotIo under req_deadline_us
         * and aborts immediately with -ETIMEDOUT when allocation times out! */
        R3MockProvider mock;
        mock.use_fake_clock = true;
        mock.fake_clock_us.store(80000000ULL);
        mock.skip_initial_pool_alloc_for_still = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 1u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3H-6c ConfigureStreams ok");
        mock.skip_initial_pool_alloc_for_still = false;
        mock.fail_alloc_with_etimedout = true;
        mock.alloc_still_calls.store(0u);
        mock.alloc_seen_deadline_us.store(0ULL);
        mock.alloc_seen_override_ms.store(0u);

        int mfd = make_memfd_sized("t3h6c_alloc", 2u * 1024u * 1024u);
        struct dijun_cam_settings set{}; set.operation_mode = 1u;
        uint32_t np = 0u;
        size_t blen = 0u;
        int rc = b.SubmitCaptureRequestEx(
            240u, DIJUN_AIDL_STREAM_STILL, mfd, 4096u, 3072u, 4096u,
            DIJUN_HAL_PIXEL_FMT_BLOB, &set, 120u, &np, &blen);
        TCHECK(rc == -ETIMEDOUT &&
                   mock.alloc_still_calls.load() == 1u &&
                   mock.alloc_seen_deadline_us.load() == 80120000ULL &&
                   mock.alloc_seen_override_ms.load() == 120u &&
                   b.GetActiveTransactDeadlineUsForTest() == 0ULL,
               "T3H-6c SubmitCaptureRequestEx bounds lazy AllocateGrallocSlotIo under req_deadline_us");
        close(mfd);
        b.Shutdown();
    }

    {
        /* T3H-6d: ReleaseProviderLeaseIo skips 500ms blocking RELEASE IPC and closes SOCK_SEQPACKET
         * FD immediately when CaptureStill(NIGHT) deadline is already expired against a 450ms-stalling
         * RELEASE control server! */
        R3SeqPacketCtrlServer ctrl;
        ctrl.release_stall_ms = 450u;
        const std::string spath = scratch_dir + "/t3h6d_rel.v1";
        TCHECK(ctrl.Start(spath), "T3H-6d SOCK_SEQPACKET control server started");

        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.use_fake_clock = true;
        mock.fake_clock_us.store(85000000ULL);
        mock.stall_all_stills = true;
        mock.fail_flush_with_etimedout = true;
        mock.fake_proc_req_advance_us = 12000000ULL; /* Stage-1 consumes 100% of 12000ms budget */

        Os4AidlHalBackend b;
        mock.backend = &b;
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &R3MockProvider::MockOpen;
        bops.close_binder = &R3MockProvider::MockClose;
        bops.transact = &R3MockProvider::MockTransact;
        bops.acquire_handle = &R3MockProvider::MockAcquire;
        bops.release_handle = &R3MockProvider::MockRelease;
        bops.pump_callbacks = &R3MockProvider::MockPump;
        bops.now_us = &R3MockProvider::MockNowUs;
        b.SetTransportOps(&bops, &mock);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", spath.c_str());
        snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
        snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_conf.c_str());
        TCHECK(b.Init(&cfg) == 0, "T3H-6d Init ok");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3H-6d ConfigureStreams NIGHT ok");

        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3h6d_night", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 245u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 4u;

        struct timespec w0{}, w1{};
        clock_gettime(CLOCK_MONOTONIC, &w0);
        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        clock_gettime(CLOCK_MONOTONIC, &w1);
        const uint64_t wall_ms =
            static_cast<uint64_t>((w1.tv_sec - w0.tv_sec) * 1000LL + (w1.tv_nsec - w0.tv_nsec) / 1000000L);
        TCHECK(rc == -ETIMEDOUT && wall_ms < 200ULL,
               "T3H-6d expired deadline skips 450ms blocking RELEASE IPC (closes lease fd in <200ms)");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
        ctrl.Stop();
    }

    {
        /* T3H-6e: ConfigureStreamsCoreIo clamps DrainPreviewPipelineCoreIo to remaining deadline
         * when CaptureStill triggers need_reconfig=true with queued stalled preview frames! */
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.use_fake_clock = true;
        mock.fake_clock_us.store(90000000ULL);
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);
        /* Configure with 1280x720 still -> CaptureStill 4096x3072 forces need_reconfig=true */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 1280u, 720u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3H-6e initial ConfigureStreams ok");
        /* Queue a stalled preview frame into preview_pipe_ */
        mock.stall_preview_frames = true;
        struct dijun_cam_settings pset{}; pset.operation_mode = 4u;
        uint32_t pnp = 0u;
        TCHECK(b.SubmitPreviewRequestAsync(1u, 1920u, 1440u, 1920u,
                                           DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, &pset, &pnp) == 0,
               "T3H-6e queued stalled preview frame ok");

        /* Simulate EnsureReady consuming 11970ms (only 30ms left in 12000ms NIGHT budget) */
        b.SetTransportDeadForTest(true);
        /* Note: Transport dead fast-fails CaptureStill; instead keep alive & force reconfig under
         * a tight deadline directly via EnsureReady(0, ...) or re-open session cleanly:
         * Here fake_clock_us advances by 11980ms during ConfigureStreams? No, test ConfigureStreamsCoreIo
         * drain clamping directly via ReconnectCoreIo(restore_streams=true) or CaptureStill where
         * EnsureReady (from STANDBY_IDLE) eats 11980ms of the 12000ms NIGHT deadline! */
        b.SetTransportDeadForTest(false);
        TCHECK(b.ReleaseIdleLease() == 0, "T3H-6e ReleaseIdleLease to STANDBY_IDLE ok");
        /* Re-init and verify ConfigureStreamsCoreIo drain clamp when only 20ms left on 12000ms budget */
        mock.fake_lease_advance_us = 11980000ULL;
        const size_t cap_sz = 2u * 1024u * 1024u;
        int mfd = make_memfd_sized("t3h6e_drain", cap_sz);
        uint8_t *mp = static_cast<uint8_t *>(mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
        struct dijun_isp_render_params p{};
        p.sensor_id = 0u; p.frame_number = 250u; p.width = 4096u; p.height = 3072u; p.stride = 4096u;
        struct dijun_cam_settings set{}; set.operation_mode = 4u;
        mock.fake_reconfig_advance_us = 50000ULL; /* reconfig exceeds remaining 20ms */
        const uint64_t t0 = mock.fake_clock_us.load();
        int rc = b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &p, mfd, mp, cap_sz, 0u, &set,
                                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        const uint64_t dt_ms = (mock.fake_clock_us.load() - t0) / 1000ULL;
        TCHECK(rc == -ETIMEDOUT && dt_ms <= 12050ULL && b.GetActiveTransactDeadlineUsForTest() == 0ULL,
               "T3H-6e NIGHT CaptureStill from STANDBY_IDLE + need_reconfig=true with 20ms remaining aborts cleanly");

        munmap(mp, cap_sz);
        close(mfd);
        b.Shutdown();
    }

    {
        /* T3H-7 (Direct DefaultTransact + RunIsolatedSyncTransact + active_transact_deadline_us_
         * under real HostBinderIoctlHook — closes Shallow Verification gap):
         *  - 7a: Expired abs_deadline_us returns -ETIMEDOUT immediately (0 ioctl calls, 0 workers,
         *        calling TID stays clean, diag_.transact_timeouts incremented);
         *  - 7b: Tight 30ms abs_deadline_us on DIJUN_AIDL_TX_SESS_FLUSH (forces RunIsolatedSyncTransact)
         *        with cfg.transact_timeout_ms=5000u and stalling EAGAIN ioctl aborts in <250ms,
         *        joins isolated worker cleanly (0 active workers), and clears active_transact_deadline_us_! */
        struct DeadlineIoctlCtx {
            std::atomic<uint32_t> ioctl_calls{0u};
            static int Hook(int, unsigned long, void *, void *vctx)
            {
                auto *c = static_cast<DeadlineIoctlCtx *>(vctx);
                c->ioctl_calls.fetch_add(1u, std::memory_order_acq_rel);
                errno = EAGAIN;
                return -1;
            }
        };
        DeadlineIoctlCtx ictx{};
        Os4AidlHalBackend::SetHostBinderIoctlHook(&DeadlineIoctlCtx::Hook, &ictx);

        int sv[2] = {-1, -1};
        TCHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sv) == 0,
               "T3H-7 socketpair created");
        Os4AidlHalBackend b;
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        cfg.transact_timeout_ms = 5000u;
        TCHECK(b.ConfigureStandby(&cfg) == 0, "T3H-7 ConfigureStandby ok");
        TCHECK(b.AttachHostBinderFdForTest(sv[0], false) == 0, "T3H-7 AttachHostBinderFd ok");

        uint8_t req_b[64]{}, rep_b[64]{};
        struct dijun_aidl_parcel_buf preq{}, prep{};
        dijun_aidl_parcel_init(&preq, req_b, sizeof(req_b));
        dijun_aidl_parcel_init(&prep, rep_b, sizeof(rep_b));
        dijun_aidl_parcel_write_interface_token(&preq, DIJUN_AIDL_SESSION_DESCRIPTOR);

        struct timespec now_ts{};
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        const uint64_t now_us = static_cast<uint64_t>(now_ts.tv_sec) * 1000000ULL +
                                static_cast<uint64_t>(now_ts.tv_nsec / 1000L);
        const int cur_tid = static_cast<int>(syscall(SYS_gettid));

        /* 7a: Expired deadline (1ms in the past) on FLUSH & PROC_REQ -> instant -ETIMEDOUT, 0 ioctls */
        const int rc_7a_flush = b.InvokeDefaultTransactWithDeadlineForTest(
            1u, DIJUN_AIDL_TX_SESS_FLUSH, 0u, &preq, &prep, now_us - 1000ULL);
        const int rc_7a_proc = b.InvokeDefaultTransactWithDeadlineForTest(
            1u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0u, &preq, &prep, now_us - 1000ULL);
        struct dijun_aidl_backend_diag d7{};
        b.GetDiag(&d7);
        TCHECK(rc_7a_flush == -ETIMEDOUT && rc_7a_proc == -ETIMEDOUT &&
                   ictx.ioctl_calls.load() == 0u &&
                   b.GetActiveIsolatedWorkersForTest() == 0u &&
                   !b.IsTidDirtyForTest(cur_tid) &&
                   d7.transact_timeouts == 2u &&
                   b.GetActiveTransactDeadlineUsForTest() == 0ULL,
               "T3H-7a expired active_transact_deadline_us_ short-circuits DefaultTransact (0 ioctls, 0 workers, clean TID)");

        /* 7b: Tight 30ms deadline on FLUSH -> RunIsolatedSyncTransact clamps 5000ms -> 30ms and joins worker */
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        const uint64_t t0_us = static_cast<uint64_t>(now_ts.tv_sec) * 1000000ULL +
                               static_cast<uint64_t>(now_ts.tv_nsec / 1000L);
        const int rc_7b = b.InvokeDefaultTransactWithDeadlineForTest(
            1u, DIJUN_AIDL_TX_SESS_FLUSH, 0u, &preq, &prep, t0_us + 30000ULL);
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        const uint64_t t1_us = static_cast<uint64_t>(now_ts.tv_sec) * 1000000ULL +
                               static_cast<uint64_t>(now_ts.tv_nsec / 1000L);
        const uint64_t dt_7b_ms = (t1_us >= t0_us) ? ((t1_us - t0_us) / 1000ULL) : 0ULL;
        TCHECK(rc_7b == -ETIMEDOUT &&
                   ictx.ioctl_calls.load() >= 1u &&
                   dt_7b_ms >= 20ULL && dt_7b_ms < 250ULL &&
                   b.GetActiveIsolatedWorkersForTest() == 0u &&
                   !b.IsTidDirtyForTest(cur_tid) &&
                   b.GetActiveTransactDeadlineUsForTest() == 0ULL,
               "T3H-7b RunIsolatedSyncTransact honors tight 30ms active_transact_deadline_us_ (not 5000ms) with clean worker join");

        b.InvokeDefaultCloseBinderForTest();
        Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
        close(sv[1]);
        b.Shutdown();
    }

    {
        /* T3H-8 (Direct FlushActiveSessionForRecoveryCoreIo expired-deadline early-exit & clamp gate):
         *  - 8a: Past deadlines (now - 1ms, now - 1us) & exact boundary deadline (now) MUST
         *        immediately return -ETIMEDOUT WITHOUT issuing any DIJUN_AIDL_TX_SESS_FLUSH transact
         *        (flush_count==0) and without bumping night_still_flush_count or poisoning transport_dead_;
         *  - 8b: Unexpired tight deadline (now + 25ms) & sub-ms positive deadline (now + 1us -> ceil 1ms)
         *        MUST issue SESS_FLUSH clamped to 25ms / 1ms respectively (no false truncation);
         *  - 8c: Loose deadline (now + 5000ms > timeout_ms=1500ms) MUST NOT loosen eff_to beyond 1500ms,
         *        and abs_deadline_us==0 MUST honor timeout_ms cleanly;
         *  - 8d: Custom cfg.transact_timeout_ms=400ms < dl_rem=900ms < timeout_ms=1500ms MUST stay
         *        clamped to 400ms, while dl_rem=200ms < 400ms tightens to 200ms and expired returns -ETIMEDOUT. */
        R3MockProvider mock;
        mock.enable_hbm = true;
        mock.use_fake_clock = true;
        mock.fake_clock_us.store(95000000ULL);
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3H-8 ConfigureStreams NIGHT ok");

        const uint64_t now_us = mock.fake_clock_us.load(std::memory_order_acquire);
        const int rc_past_ms = b.InvokeFlushActiveSessionForRecoveryWithDeadlineForTest(1500u, now_us - 1000ULL);
        const int rc_past_us = b.InvokeFlushActiveSessionForRecoveryWithDeadlineForTest(1500u, now_us - 1ULL);
        const int rc_exact = b.InvokeFlushActiveSessionForRecoveryWithDeadlineForTest(1500u, now_us);
        struct dijun_aidl_backend_diag d8{};
        b.GetDiag(&d8);
        TCHECK(rc_past_ms == -ETIMEDOUT && rc_past_us == -ETIMEDOUT && rc_exact == -ETIMEDOUT &&
                   mock.flush_count.load() == 0u &&
                   d8.night_still_flush_count == 0u &&
                   !b.IsTransportDeadFast() &&
                   b.GetActiveTransactDeadlineUsForTest() == 0ULL &&
                   b.GetActiveTransactTimeoutOverrideMsForTest() == 0u,
               "T3H-8a expired/sub-ms-past/boundary deadline short-circuits FlushActiveSessionForRecoveryCoreIo (0 SESS_FLUSH txns)");

        mock.last_flush_seen_override_ms.store(0u, std::memory_order_release);
        const int rc_tight = b.InvokeFlushActiveSessionForRecoveryWithDeadlineForTest(1500u, now_us + 25000ULL);
        const uint32_t ov_tight = mock.last_flush_seen_override_ms.load(std::memory_order_acquire);
        mock.last_flush_seen_override_ms.store(0u, std::memory_order_release);
        const int rc_subms = b.InvokeFlushActiveSessionForRecoveryWithDeadlineForTest(1500u, now_us + 1ULL);
        const uint32_t ov_subms = mock.last_flush_seen_override_ms.load(std::memory_order_acquire);
        b.GetDiag(&d8);
        TCHECK(rc_tight == 0 && ov_tight == 25u &&
                   rc_subms == 0 && ov_subms == 1u &&
                   mock.flush_count.load() == 2u &&
                   d8.night_still_flush_count == 2u &&
                   !b.IsTransportDeadFast() &&
                   b.GetActiveTransactDeadlineUsForTest() == 0ULL &&
                   b.GetActiveTransactTimeoutOverrideMsForTest() == 0u,
               "T3H-8b tight 25ms and sub-ms +1us deadlines clamp SESS_FLUSH override to 25ms / 1ms");

        mock.last_flush_seen_override_ms.store(0u, std::memory_order_release);
        const int rc_loose = b.InvokeFlushActiveSessionForRecoveryWithDeadlineForTest(1500u, now_us + 5000000ULL);
        const uint32_t ov_loose = mock.last_flush_seen_override_ms.load(std::memory_order_acquire);
        mock.last_flush_seen_override_ms.store(0u, std::memory_order_release);
        const int rc_nodl = b.InvokeFlushActiveSessionForRecoveryWithDeadlineForTest(1200u, 0ULL);
        const uint32_t ov_nodl = mock.last_flush_seen_override_ms.load(std::memory_order_acquire);
        b.GetDiag(&d8);
        TCHECK(rc_loose == 0 && ov_loose == 1500u &&
                   rc_nodl == 0 && ov_nodl == 1200u &&
                   mock.flush_count.load() == 4u &&
                   d8.night_still_flush_count == 4u &&
                   b.GetActiveTransactDeadlineUsForTest() == 0ULL &&
                   b.GetActiveTransactTimeoutOverrideMsForTest() == 0u,
               "T3H-8c loose 5000ms deadline never loosens 1500ms timeout_ms and abs_deadline_us==0 honors 1200ms");

        b.Shutdown();

        /* T3H-8d: cfg.transact_timeout_ms=400ms < dl_rem=900ms < timeout_ms=1500ms precedence */
        R3MockProvider mock_cfg;
        mock_cfg.enable_hbm = true;
        mock_cfg.use_fake_clock = true;
        mock_cfg.fake_clock_us.store(96000000ULL);
        Os4AidlHalBackend b_cfg;
        mock_cfg.backend = &b_cfg;
        struct dijun_aidl_binder_ops bops_cfg{};
        bops_cfg.open_binder = &R3MockProvider::MockOpen;
        bops_cfg.close_binder = &R3MockProvider::MockClose;
        bops_cfg.transact = &R3MockProvider::MockTransact;
        bops_cfg.acquire_handle = &R3MockProvider::MockAcquire;
        bops_cfg.release_handle = &R3MockProvider::MockRelease;
        bops_cfg.pump_callbacks = &R3MockProvider::MockPump;
        bops_cfg.now_us = &R3MockProvider::MockNowUs;
        struct dijun_aidl_lease_ops lops_cfg{};
        lops_cfg.request = &R3MockProvider::MockLeaseReq;
        b_cfg.SetTransportOps(&bops_cfg, &mock_cfg);
        b_cfg.SetLeaseOps(&lops_cfg, &mock_cfg);
        struct dijun_aidl_backend_cfg cfg8{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg8);
        snprintf(cfg8.truth_dict_path, sizeof(cfg8.truth_dict_path), "%s", truth_conf.c_str());
        snprintf(cfg8.truth_dict_override_path, sizeof(cfg8.truth_dict_override_path), "%s", truth_conf.c_str());
        cfg8.transact_timeout_ms = 400u;
        TCHECK(b_cfg.Init(&cfg8) == 0 &&
                   b_cfg.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 4u, false,
                                          nullptr, 0u, nullptr) == 0,
               "T3H-8d custom cfg.transact_timeout_ms=400ms Init+ConfigureStreams ok");
        const uint64_t now8d = mock_cfg.fake_clock_us.load(std::memory_order_acquire);
        mock_cfg.last_flush_seen_override_ms.store(0u, std::memory_order_release);
        const int rc_cfg_win = b_cfg.InvokeFlushActiveSessionForRecoveryWithDeadlineForTest(1500u, now8d + 900000ULL);
        const uint32_t ov_cfg_win = mock_cfg.last_flush_seen_override_ms.load(std::memory_order_acquire);
        mock_cfg.last_flush_seen_override_ms.store(0u, std::memory_order_release);
        const int rc_dl_win = b_cfg.InvokeFlushActiveSessionForRecoveryWithDeadlineForTest(1500u, now8d + 200000ULL);
        const uint32_t ov_dl_win = mock_cfg.last_flush_seen_override_ms.load(std::memory_order_acquire);
        const int rc_cfg_exp = b_cfg.InvokeFlushActiveSessionForRecoveryWithDeadlineForTest(1500u, now8d);
        TCHECK(rc_cfg_win == 0 && ov_cfg_win == 400u &&
                   rc_dl_win == 0 && ov_dl_win == 200u &&
                   rc_cfg_exp == -ETIMEDOUT &&
                   mock_cfg.flush_count.load() == 2u &&
                   b_cfg.GetActiveTransactDeadlineUsForTest() == 0ULL &&
                   b_cfg.GetActiveTransactTimeoutOverrideMsForTest() == 0u,
               "T3H-8d cfg_to=400ms wins over dl_rem=900ms, dl_rem=200ms tightens below 400ms, expired returns -ETIMEDOUT");
        b_cfg.Shutdown();
    }
}

/* ==================== T4: P1-D + Zero-Regression Guards ==================== */

void run_t4_p1d_and_regression_guards(const std::string &truth_conf)
{
    printf("=== [T4] P1-D 0x8004 8-Slot Video Pool + Regular/Macro/Front/A10 Idle Teardown Guards ===\n");

    R3MockProvider mock;
    mock.enable_hbm = true;
    Os4AidlHalBackend b;
    init_backend(b, mock, truth_conf);

    /* 1080p60 & 4K60 0x8004 video: 8 VIDEO slots + pipe_target == 4 */
    TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 3840u, 2160u, 24, 4096u, 2304u, 2u, false,
                              nullptr, 0u, nullptr, false, 60, 60) == 0,
           "T4 4K60 0x8004 ConfigureStreams ok");
    struct dijun_aidl_backend_diag d{};
    b.GetDiag(&d);
    /* Preview(6) + Video(8) + Still(2) = 16 slots */
    TCHECK(mock.active_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD &&
               d.alloc_buffers_active == 16u,
           "T4 4K60 0x8004 allocates Preview(6)+Video(8)+Still(2)=16 slots for 60fps jitter headroom");

    const size_t v_sz = 3840u * 2160u * 3u / 2u;
    int vfd = make_memfd_sized("t4_4k60", v_sz);
    struct dijun_cam_settings vset{}; vset.operation_mode = 2u; vset.fps_min = 60; vset.fps_max = 60;
    for (uint32_t f = 1u; f <= 6u; ++f) {
        uint32_t np = 0u;
        TCHECK(b.SubmitCaptureRequestEx(
                   f, DIJUN_AIDL_STREAM_VIDEO, vfd, 3840u, 2160u, 3840u,
                   DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, &vset, 500u, &np) == 0,
               "T4 4K60 async-pipelined frame ok");
    }
    b.GetDiag(&d);
    TCHECK(d.preview_pipeline_depth == 4u && d.preview_inflight_peak >= 4u,
           "T4 4K60 sustains preview_pipeline_depth==4 over 8-slot VIDEO pool");
    close(vfd);

    /* 5x Macro (mode=8) -> physical tele sensor 3 */
    TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 8u, false,
                              nullptr, 0u, nullptr) == 0,
           "T4 5x macro mode=8 ConfigureStreams ok");
    b.GetDiag(&d);
    TCHECK(d.active_ohos_sensor_id == 3u && d.macro_physical_tele_routes >= 1u,
           "T4 5x macro routes to physical tele sensor 3");

    /* Front camera (sid=1) */
    TCHECK(b.ConfigureStreams(1u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 1u, false,
                              nullptr, 0u, nullptr) == 0,
           "T4 front camera ConfigureStreams ok");
    b.GetDiag(&d);
    TCHECK(d.active_ohos_sensor_id == 1u && mock.active_op_mode == DIJUN_OS4_OPMODE_NORMAL,
           "T4 front camera runs 0x0000 NORMAL cleanly");

    /* A10 Zero-Resident Teardown (ReleaseIdleLease) */
    TCHECK(b.ReleaseIdleLease() == 0, "T4 A10 ReleaseIdleLease ok");
    b.GetDiag(&d);
    TCHECK(d.state == DIJUN_AIDL_STATE_STANDBY_IDLE &&
               d.active_session_handle == 0u &&
               d.alloc_buffers_active == 0u &&
               mock.lease_releases.load() >= 1u,
           "T4 A10 zero-resident teardown verified (STANDBY_IDLE, session=0, alloc=0, lease released)");

    b.Shutdown();

    /* T4B (P2-2): HBM callback reply buffer cb_rep_storage[16384] handles full MAX_HBM_POOL=24
     * requestStreamBuffers reply (>8192 B, 48 FD offsets) cleanly with zero truncation & zero FD leak! */
    {
        struct Hbm24WireCap {
            std::vector<uint8_t> reply_bytes;
            size_t reply_offsets = 0u;
            uint32_t replies = 0u;
            uint32_t status_replies = 0u;
            static int SendReply(const struct dijun_aidl_parcel_buf *rep, void *ctx)
            {
                auto *c = static_cast<Hbm24WireCap *>(ctx);
                ++c->replies;
                if (rep && rep->data && rep->size > 0u) {
                    c->reply_bytes.assign(rep->data, rep->data + rep->size);
                    c->reply_offsets = rep->offset_count;
                }
                return 0;
            }
            static int SendStatus(int32_t, void *ctx)
            {
                ++static_cast<Hbm24WireCap *>(ctx)->status_replies;
                return 0;
            }
            static int WriteCmd(const void *, size_t, void *) { return 0; }
            static int FreeBuf(uint64_t, void *) { return 0; }
            static int AcqH(uint32_t, void *) { return 0; }
        };
        struct LocalBinderTxnData24 {
            uint64_t target_ptr;
            uint64_t cookie;
            uint32_t code;
            uint32_t flags;
            int32_t  sender_pid;
            uint32_t sender_euid;
            uint64_t data_size;
            uint64_t offsets_size;
            uint64_t data_buffer;
            uint64_t data_offsets;
        };

        Os4AidlHalBackend hb;
        R3MockProvider hmock;
        init_backend(hb, hmock, truth_conf);
        std::vector<int> reg_fds;
        for (uint32_t i = 0u; i < DIJUN_AIDL_MAX_HBM_POOL; ++i) {
            int mfd = make_memfd_sized("t4b_hbm24", 4096u);
            TCHECK(mfd >= 0, "T4B memfd created");
            reg_fds.push_back(mfd);
            TCHECK(hb.RegisterHbmBuffer(
                       DIJUN_AIDL_STREAM_VIDEO, static_cast<int64_t>(1000u + i), mfd,
                       64u, 32u, 64u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 4096u) == 0,
                   "T4B RegisterHbmBuffer slot ok");
        }

        uint8_t req_buf[256]{};
        struct dijun_aidl_parcel_buf preq{};
        dijun_aidl_parcel_init(&preq, req_buf, sizeof(req_buf));
        dijun_aidl_parcel_write_interface_token(&preq, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&preq, 1); /* 1 BufferRequest */
        dijun_aidl_parcel_write_i32(&preq, 1);
        size_t sp = 0u;
        dijun_aidl_parcel_begin_parcelable(&preq, &sp);
        dijun_aidl_parcel_write_i32(&preq, DIJUN_AIDL_STREAM_VIDEO);
        dijun_aidl_parcel_write_i32(&preq, static_cast<int32_t>(DIJUN_AIDL_MAX_HBM_POOL));
        dijun_aidl_parcel_end_parcelable(&preq, sp);
        dijun_aidl_parcel_write_i32(&preq, 0);

        uint8_t rstream[68]{};
        const uint32_t br = 0x80407202u; /* BR_TRANSACTION */
        memcpy(rstream, &br, 4u);
        LocalBinderTxnData24 tr{};
        tr.target_ptr = DIJUN_AIDL_LOCAL_DEV_CB_PTR;
        tr.code = DIJUN_AIDL_TX_CB_REQ_BUFFERS;
        tr.data_size = preq.size;
        tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(preq.data));
        memcpy(rstream + 4u, &tr, sizeof(tr));

        Hbm24WireCap cap{};
        struct dijun_aidl_binder_wire_ops wops{
            &Hbm24WireCap::WriteCmd, &Hbm24WireCap::SendReply,
            &Hbm24WireCap::FreeBuf, &Hbm24WireCap::AcqH, &cap, &Hbm24WireCap::SendStatus
        };
        const int fd_before = count_open_fds();
        const int prc = hb.ProcessBinderReadStream(rstream, sizeof(rstream), nullptr, nullptr, &wops, false);
        const int fd_after = count_open_fds();

        int32_t exc = -1, bst = -1, rcnt = -1, nn = -1, sid = -1, vnn = -1, vtag = -1, bcnt = -1;
        size_t rend = 0u;
        bool wire_ok = false;
        if (!cap.reply_bytes.empty()) {
            struct dijun_aidl_parcel_buf rp{};
            rp.data = cap.reply_bytes.data();
            rp.size = cap.reply_bytes.size();
            rp.cap = rp.size;
            wire_ok = dijun_aidl_parcel_read_i32(&rp, &exc) && exc == 0 &&
                      dijun_aidl_parcel_read_i32(&rp, &bst) && bst == 0 &&
                      dijun_aidl_parcel_read_i32(&rp, &rcnt) && rcnt == 1 &&
                      dijun_aidl_parcel_read_i32(&rp, &nn) && nn == 1 &&
                      dijun_aidl_parcel_begin_read_parcelable(&rp, &rend) &&
                      dijun_aidl_parcel_read_i32(&rp, &sid) && sid == DIJUN_AIDL_STREAM_VIDEO &&
                      dijun_aidl_parcel_read_i32(&rp, &vnn) && vnn == 1 &&
                      dijun_aidl_parcel_read_i32(&rp, &vtag) && vtag == 1 &&
                      dijun_aidl_parcel_read_i32(&rp, &bcnt) &&
                      bcnt == static_cast<int32_t>(DIJUN_AIDL_MAX_HBM_POOL) &&
                      rend == rp.size;
        }
        TCHECK(prc == 0 && fd_before == fd_after &&
                   cap.replies == 1u && cap.status_replies == 0u &&
                   cap.reply_bytes.size() > 7000u && cap.reply_bytes.size() <= 16384u &&
                   cap.reply_offsets == DIJUN_AIDL_MAX_HBM_POOL * 2u && wire_ok,
               "T4B P2-2 24-buffer HBM reply (7620B, 48 FD offsets) succeeded cleanly in cb_rep_storage[16384] with 0 FD leak");

        hb.Shutdown();
        for (int fd : reg_fds) close(fd);
    }
}

} // namespace

int main(int argc, char **argv)
{
    const std::string scratch = (argc >= 2 && argv[1][0]) ? std::string(argv[1]) : ".";
    const std::string truth_conf = scratch + "/r3_truth.conf";
    write_truth_conf(truth_conf);

    const int fd_start = count_open_fds();

    run_t1_highres_50mp(truth_conf, scratch);
    run_t2_slowmo_hfr(truth_conf, scratch);
    run_t3_supernight_recovery(truth_conf, scratch);
    run_t4_p1d_and_regression_guards(truth_conf);

    unlink(truth_conf.c_str());
    const std::string pconf = scratch + "/t2c_provider.conf";
    unlink(pconf.c_str());

    const int fd_end = count_open_fds();
    const int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : -99;
    TCHECK(fd_delta == 0, "GLOBAL FD leak gate: fd_delta == 0");

    printf("TEST_B000046_R3_CAM_4FIXES: pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
