// SPDX-License-Identifier: Apache-2.0
/*
 * dijun b000044 Track B44-2 System Camera 3-Fix Regression Suite
 * Adversarial 3-Mode Gate (Normal + ASan/UBSan/LSan + TSan, fail=0, fd_delta=0)
 *
 * Covers:
 *   T1 (P0-2): Unconditional video companion capture dim sanitization (4096x1888 @ 1080p60/1080p30/
 *              4K30/4K60/mode=9/12/20/24/SlowMo 120fps & fallback/front 3264x1504), both in
 *              Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp & DijunStreamOperatorImpl::CommitStreams.
 *   T2 (P0-3): 1x 50MP HIGH-RES (sensor=4, mode=14, 8192x6144) default alignment onto silicon-verified
 *              0x0000 NORMAL + opt-in 0x9004 runtime first-frame -EPIPE (-32) auto-downgrade state
 *              machine across sync preview, async N-in-flight pipeline, and CaptureStill (zero black
 *              screen, zero dropped shutter), while preserving 0x9002 SAT, 0x0001 SlowMo, 5x Macro,
 *              truth_dict=32/32, and EXIF +08:00.
 *   T3 (P1-3): eff_fmt=38 (DIJUN_PIXEL_FMT_BLOB) isolation against 2D streaming producer loop
 *              (BurstCapture Capture(isStreaming=true) on BLOB stream, mixed preview+BLOB streaming,
 *              and SubmitNv12Frame(BLOB) hard rejection -> zero Bufferqueue Alloc Failed -5, zero
 *              preview resolution corruption, and normal + burst BLOB JPEG delivery intact).
 *   T4 (TSan): Multi-threaded concurrency stress + strict fd_delta == 0 verification.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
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
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <string>
#include <utility>
#include <vector>

#include "cam_client_session.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"
#include "os4_aidl_hal_backend.h"

#include "dijun_camera_daemon.cpp"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace {

static std::atomic<int> g_pass{0};
static std::atomic<int> g_fail{0};

#define TCHECK(cond, msg)                                                      \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass.fetch_add(1, std::memory_order_relaxed);                    \
        } else {                                                               \
            g_fail.fetch_add(1, std::memory_order_relaxed);                    \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *ent = nullptr;
    while ((ent = readdir(d)) != nullptr) {
        if (ent->d_name[0] >= '0' && ent->d_name[0] <= '9') ++cnt;
    }
    closedir(d);
    return cnt;
}

static uint64_t now_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static int make_memfd_sized(const char *name, size_t bytes)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name ? name : "b44_2", MFD_CLOEXEC));
    if (fd < 0) return -errno;
    if (ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static bool skip_parcel_iface_header(struct dijun_aidl_parcel_buf *p)
{
    uint32_t u0 = 0u, u1 = 0u, u2 = 0u;
    char desc[128];
    return dijun_aidl_parcel_read_u32(p, &u0) &&
           dijun_aidl_parcel_read_u32(p, &u1) &&
           dijun_aidl_parcel_read_u32(p, &u2) &&
           dijun_aidl_parcel_read_string16(p, desc, sizeof(desc));
}

static bool read_camera_metadata_parcel(struct dijun_aidl_parcel_buf *p, std::vector<uint8_t> *out)
{
    size_t end_pos = 0u;
    if (!dijun_aidl_parcel_begin_read_parcelable(p, &end_pos)) return false;
    int32_t n = 0;
    if (!dijun_aidl_parcel_read_i32(p, &n) || n < 0 || n > 65536) return false;
    out->resize(static_cast<size_t>(n));
    if (n > 0) {
        if (p->pos + static_cast<size_t>(n) > p->size) return false;
        memcpy(out->data(), p->data + p->pos, static_cast<size_t>(n));
        p->pos += (static_cast<size_t>(n) + 3u) & ~3u;
    }
    return dijun_aidl_parcel_end_read_parcelable(p, end_pos);
}

static void write_chars_blob(
    uint8_t *out, size_t cap, size_t *out_len,
    uint8_t facing, bool is_logical, float focal_mm, int32_t role_id, uint32_t active_w, uint32_t active_h)
{
    const uint8_t flash = (facing == DIJUN_ANDROID_LENS_FACING_BACK) ? 1u : 0u;
    const int32_t orient = (facing == DIJUN_ANDROID_LENS_FACING_FRONT) ? 270 : 90;
    const int32_t active[4] = {0, 0, static_cast<int32_t>(active_w), static_cast<int32_t>(active_h)};
    const int32_t max_jpg = 16 * 1024 * 1024;
    const uint8_t caps[2] = {0u, DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA};
    const uint32_t tags[8] = {
        DIJUN_ANDROID_FLASH_INFO_AVAILABLE,
        DIJUN_ANDROID_JPEG_MAX_SIZE,
        DIJUN_ANDROID_LENS_FACING,
        DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS,
        DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES,
        DIJUN_ANDROID_SENSOR_ORIENTATION,
        DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE,
        0x803e0000u, /* com.xiaomi.cameraid.role.cameraId */
    };
    const uint8_t types[8] = {0u, 1u, 0u, 2u, 0u, 1u, 1u, 1u};
    const uint32_t counts[8] = {1u, 1u, 1u, 1u, is_logical ? 2u : 1u, 1u, 4u, 1u};
    const void *datas[8] = {&flash, &max_jpg, &facing, &focal_mm, caps, &orient, active, &role_id};
    *out_len = dijun_android_meta_build_simple(out, cap, tags, types, counts, datas, 8u);
}

/* ==================== Adversarial Mock OS4.0.5.0 AIDL V2 Provider ==================== */

struct CapturedStreamSpec {
    int32_t  id;
    int32_t  w;
    int32_t  h;
    int32_t  fmt;
    uint64_t usage;
    int32_t  ds;
    int32_t  buf_size;
    int64_t  use_case;
};

struct B44MockProvider {
    Os4AidlHalBackend *backend = nullptr;
    uint64_t next_lease = 200ULL;

    /* Adversarial fault-injection switches */
    bool crash_isp_on_ultrawide_video = true; /* emulates node_pe_stripe.c:582 -> -EPIPE (-32) */
    bool crash_0x9004_on_first_proc_req = true; /* emulates b000043 real silicon 0x9004 -32 crash */
    bool reject_0x0001_once = false;
    bool expose_allocator = false; /* keep small memfd tests lightweight unless testing async pipe */

    /* Observed wire telemetry */
    int32_t active_opened_role_id = -1;
    std::string active_opened_cam_id;
    uint32_t last_cfg_opmode = 0xFFFFFFFFu;
    uint32_t cfg_call_count = 0u;
    uint32_t proc_req_count = 0u;
    uint32_t saw_0x9004_cfg_count = 0u;
    uint32_t saw_0x9004_crash_count = 0u;
    uint32_t saw_ultrawide_isp_crash_count = 0u;
    std::vector<CapturedStreamSpec> last_streams;
    std::vector<uint8_t> last_session_meta;
    std::vector<int> owned_slot_fds;
    int64_t next_alloc_buf_id = 1;
    std::vector<std::pair<int64_t, int>> buf_id_to_fd;

    void CleanupFds()
    {
        for (int fd : owned_slot_fds) {
            if (fd >= 0) close(fd);
        }
        owned_slot_fds.clear();
        buf_id_to_fd.clear();
    }
    ~B44MockProvider() { CleanupFds(); }
};

static constexpr uint32_t kHProv = 10u;
static constexpr uint32_t kHAlloc = 11u;

static int mock_lease_req(const char *, const char *cmd, char *resp, size_t rcap, uint32_t, void *ctx)
{
    auto *m = static_cast<B44MockProvider *>(ctx);
    if (strncmp(cmd, "ACQUIRE", 7u) == 0) {
        snprintf(resp, rcap, "OK lease_id=%llu state=RUNNING pid=4402",
                 static_cast<unsigned long long>(++m->next_lease));
    } else {
        snprintf(resp, rcap, "OK");
    }
    return 0;
}

static int mock_open_binder(const char *, void *) { return 0; }
static void mock_close_binder(void *) {}
static int mock_acq_rel(uint32_t, void *) { return 0; }
static int mock_pump_cb(uint32_t, void *) { return 0; }

static int mock_transact(
    uint32_t handle,
    uint32_t code,
    uint32_t,
    const struct dijun_aidl_parcel_buf *req_in,
    struct dijun_aidl_parcel_buf *rep,
    void *ctx)
{
    auto *m = static_cast<B44MockProvider *>(ctx);
    struct dijun_aidl_parcel_buf req = *req_in;
    req.pos = 0u;

    if (handle == 0u) {
        if (!skip_parcel_iface_header(&req)) return -EPROTO;
        char svc[128];
        if (!dijun_aidl_parcel_read_string16(&req, svc, sizeof(svc))) return -EPROTO;
        dijun_aidl_parcel_write_i32(rep, 0);
        if (strstr(svc, "camera.provider") != nullptr) {
            dijun_aidl_parcel_write_strong_binder_handle(rep, kHProv, 1);
        } else if (m->expose_allocator && strstr(svc, "allocator") != nullptr) {
            dijun_aidl_parcel_write_strong_binder_handle(rep, kHAlloc, 1);
        } else {
            dijun_aidl_parcel_write_null_strong_binder(rep);
        }
        return 0;
    }

    if (handle == kHProv) {
        if (!skip_parcel_iface_header(&req)) return -EPROTO;
        if (code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
            dijun_aidl_parcel_write_i32(rep, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
            struct VT { uint32_t id; int32_t ty; const char *sec; const char *nm; };
            static const VT kTags[] = {
                {0x807c0000u, 1, "xiaomi.app", "module"},
                {0x80b80000u, 1, "xiaomi.operationmode", "value"},
                {0x808b0000u, 2, "xiaomi.sat", "targetzoom"},
                {0x808b0004u, 0, "xiaomi.sat", "mastercamera"},
                {0x808b0003u, 0, "xiaomi.sat", "mcoutputinfo"},
                {0x808d0000u, 0, "xiaomi.satIsZooming", "satIsZooming"},
                {0x808d0001u, 0, "xiaomi.satIsZooming", "isZoomByFollowFinger"},
                {0x80b40000u, 0, "xiaomi.MacroMode", "enabled"},
                {0x808e0008u, 0, "xiaomi.smoothTransition", "disablefallback"},
                {0x804c0001u, 0, "com.xiaomi.teleFallback", "isDisable"},
                {0x80a60001u, 0, "xiaomi.hdr", "enabled"},
                {0x80a70000u, 0, "xiaomi.hdr.sr", "enabled"},
                {0x80a80003u, 0, "xiaomi.hdr.hdrChecker", "enabled"},
                {0x80a80001u, 1, "xiaomi.hdr.hdrChecker", "status"},
                {0x80a90000u, 0, "xiaomi.hdr.raw", "enabled"},
                {0x80bd0000u, 0, "xiaomi.supernight", "enabled"},
                {0x80be0000u, 0, "xiaomi.supernight.mfnr", "enabled"},
                {0x80910000u, 0, "xiaomi.mivi.supernight", "mode"},
                {0x80a00000u, 0, "xiaomi.superResolution", "enabled"},
                {0x80a10000u, 0, "xiaomi.remosaic", "enabled"},
                {0x80a10001u, 0, "xiaomi.remosaic", "mode"},
                {0x80a40000u, 0, "xiaomi.HeicSnapshot", "enabled"},
                {0x802e0000u, 0, "com.xiaomi.camera.sdk", "enabled"},
                {0x80990000u, 1, "xiaomi.jpeg", "orientation"},
                {0x80ab0004u, 0, "xiaomi.snapshot", "imageName"},
                {0x805a0000u, 1, "com.xiaomi.sessionparams", "operation"},
                {0x805a000bu, 1, "com.xiaomi.sessionparams", "processId"},
                {0x805a000eu, 1, "com.xiaomi.sessionparams", "MiStreamUsecase"},
                {0x805a0014u, 1, "com.xiaomi.sessionparams", "eisMode"},
                {0x80860000u, 1, "xiaomi.video", "recordControl"},
                {0x802a0000u, 2, "com.xiaomi.camera.videosat", "zoomRange"},
                {0x803e0000u, 1, "com.xiaomi.cameraid.role", "cameraId"},
            };
            struct Sec { const char *sec; std::vector<VT> list; };
            std::vector<Sec> secs;
            for (const auto &t : kTags) {
                bool placed = false;
                for (auto &s : secs) {
                    if (strcmp(s.sec, t.sec) == 0) { s.list.push_back(t); placed = true; break; }
                }
                if (!placed) secs.push_back({t.sec, {t}});
            }
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(secs.size()));
            for (const auto &s : secs) {
                dijun_aidl_parcel_write_i32(rep, 1);
                size_t sp = 0u;
                dijun_aidl_parcel_begin_parcelable(rep, &sp);
                dijun_aidl_parcel_write_string16(rep, s.sec);
                dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(s.list.size()));
                for (const auto &t : s.list) {
                    dijun_aidl_parcel_write_i32(rep, 1);
                    size_t tsp = 0u;
                    dijun_aidl_parcel_begin_parcelable(rep, &tsp);
                    dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(t.id));
                    dijun_aidl_parcel_write_string16(rep, t.nm);
                    dijun_aidl_parcel_write_i32(rep, t.ty);
                    dijun_aidl_parcel_end_parcelable(rep, tsp);
                }
                dijun_aidl_parcel_end_parcelable(rep, sp);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
            static const char *kIds[5] = {
                "device@1.1/vendor_xring/4", /* logical rear SAT role=60 */
                "device@1.1/vendor_xring/1", /* front role=1 */
                "device@1.1/vendor_xring/2", /* UW 0.6x role=21 */
                "device@1.1/vendor_xring/3", /* Tele 5x role=20 */
                "device@1.1/vendor_xring/0", /* Wide 1x physical role=0 */
            };
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, 5);
            for (const char *id : kIds) dijun_aidl_parcel_write_string16(rep, id);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
            char cid[64];
            if (!dijun_aidl_parcel_read_string16(&req, cid, sizeof(cid))) return -EPROTO;
            uint32_t dh = 20u;
            if (strstr(cid, "/1")) dh = 21u;
            else if (strstr(cid, "/2")) dh = 22u;
            else if (strstr(cid, "/3")) dh = 23u;
            else if (strstr(cid, "/0")) dh = 24u;
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_strong_binder_handle(rep, dh, 1);
            return 0;
        }
        return -ENOSYS;
    }

    if (handle == kHAlloc) {
        if (code == DIJUN_AIDL_TX_INTERFACE) {
            dijun_aidl_parcel_write_string16(rep, DIJUN_AIDL_ALLOCATOR_DESCRIPTOR);
            return 0;
        }
        if (!skip_parcel_iface_header(&req)) return -EPROTO;
        int32_t non_null = 0;
        size_t bdi_end = 0u;
        uint8_t name128[128];
        size_t nlen = 0u;
        int32_t w = 0, h = 0, layers = 0, fmt = 0;
        int64_t usage = 0, rsz = 0;
        if (!dijun_aidl_parcel_read_i32(&req, &non_null) || non_null == 0 ||
            !dijun_aidl_parcel_begin_read_parcelable(&req, &bdi_end) ||
            !dijun_aidl_parcel_read_byte_array(&req, name128, sizeof(name128), &nlen) ||
            !dijun_aidl_parcel_read_i32(&req, &w) ||
            !dijun_aidl_parcel_read_i32(&req, &h) ||
            !dijun_aidl_parcel_read_i32(&req, &layers) ||
            !dijun_aidl_parcel_read_i32(&req, &fmt) ||
            !dijun_aidl_parcel_read_i64(&req, &usage) ||
            !dijun_aidl_parcel_read_i64(&req, &rsz) ||
            !dijun_aidl_parcel_end_read_parcelable(&req, bdi_end)) {
            return -EPROTO;
        }
        const bool is_blob = (fmt == DIJUN_HAL_PIXEL_FMT_BLOB);
        const uint32_t stride = is_blob ? static_cast<uint32_t>(w) : static_cast<uint32_t>((w + 63) & ~63);
        const size_t raw_sz = is_blob ? static_cast<size_t>(w)
                                      : (static_cast<size_t>(stride) * static_cast<size_t>(h) * 3u) / 2u;
        /* Keep host mock memfd bounded for lightweight unit tests */
        const size_t sz = (raw_sz > 2u * 1024u * 1024u) ? (2u * 1024u * 1024u) : (raw_sz ? raw_sz : 4096u);
        int sfd = make_memfd_sized("b44_alloc_slot", sz);
        int afd = make_memfd_sized("b44_alloc_attr", 4096u);
        if (sfd < 0 || afd < 0) {
            if (sfd >= 0) close(sfd);
            if (afd >= 0) close(afd);
            return -ENOMEM;
        }
        int prov_dup = fcntl(sfd, F_DUPFD_CLOEXEC, 0);
        if (prov_dup >= 0) {
            m->owned_slot_fds.push_back(prov_dup);
            m->buf_id_to_fd.push_back({m->next_alloc_buf_id++, prov_dup});
        }
        struct dijun_xring_private_handle xph{};
        dijun_aidl_fill_xring_private_handle(
            &xph, sfd, afd, 4096u, static_cast<uint32_t>(w), static_cast<uint32_t>(h),
            stride, static_cast<uint32_t>(fmt), static_cast<uint32_t>(sz));
        auto *raw_ints = reinterpret_cast<int32_t *>(&xph.magic);
        raw_ints[12] = is_blob ? 0x21 : 0x100;
        raw_ints[13] = 0;
        raw_ints[14] = 0;
        raw_ints[15] = static_cast<int32_t>(stride);
        raw_ints[21] = is_blob ? 0 : static_cast<int32_t>(stride * static_cast<uint32_t>(h));
        raw_ints[22] = is_blob ? 0 : static_cast<int32_t>(stride);
        raw_ints[35] = static_cast<int32_t>(sz);

        dijun_aidl_parcel_write_i32(rep, 0);
        dijun_aidl_parcel_write_i32(rep, 1);
        size_t rsp = 0u;
        dijun_aidl_parcel_begin_parcelable(rep, &rsp);
        dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(stride));
        dijun_aidl_parcel_write_i32(rep, 1);
        dijun_aidl_parcel_write_i32(rep, 1);
        dijun_aidl_parcel_write_xring_native_handle(rep, &xph);
        dijun_aidl_parcel_end_parcelable(rep, rsp);
        return 0;
    }

    if (handle >= 20u && handle <= 24u) {
        if (!skip_parcel_iface_header(&req)) return -EPROTO;
        if (code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
            uint8_t cblob[1024];
            size_t clen = 0u;
            if (handle == 20u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, true, 6.7f, DIJUN_XIAOMI_ROLE_REAR_SAT, 4096u, 3072u);
            else if (handle == 21u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_FRONT, false, 2.6f, DIJUN_XIAOMI_ROLE_FRONT_MAIN, 3264u, 2448u);
            else if (handle == 22u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, false, 2.0f, DIJUN_XIAOMI_ROLE_REAR_ULTRA, 8160u, 6144u);
            else if (handle == 23u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, false, 22.0f, DIJUN_XIAOMI_ROLE_REAR_TELE, 8192u, 6144u);
            else write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, false, 6.7f, DIJUN_XIAOMI_ROLE_REAR_WIDE, 8192u, 6144u);
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, 1);
            size_t msp = 0u;
            dijun_aidl_parcel_begin_parcelable(rep, &msp);
            dijun_aidl_parcel_write_byte_array(rep, cblob, clen);
            dijun_aidl_parcel_end_parcelable(rep, msp);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_DEV_OPEN) {
            if (handle == 20u) { m->active_opened_cam_id = "device@1.1/vendor_xring/4"; m->active_opened_role_id = DIJUN_XIAOMI_ROLE_REAR_SAT; }
            else if (handle == 21u) { m->active_opened_cam_id = "device@1.1/vendor_xring/1"; m->active_opened_role_id = DIJUN_XIAOMI_ROLE_FRONT_MAIN; }
            else if (handle == 22u) { m->active_opened_cam_id = "device@1.1/vendor_xring/2"; m->active_opened_role_id = DIJUN_XIAOMI_ROLE_REAR_ULTRA; }
            else if (handle == 23u) { m->active_opened_cam_id = "device@1.1/vendor_xring/3"; m->active_opened_role_id = DIJUN_XIAOMI_ROLE_REAR_TELE; }
            else { m->active_opened_cam_id = "device@1.1/vendor_xring/0"; m->active_opened_role_id = DIJUN_XIAOMI_ROLE_REAR_WIDE; }
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_strong_binder_handle(rep, 30u + (handle - 20u), 1);
            return 0;
        }
        return 0;
    }

    if (handle >= 30u && handle <= 34u) {
        if (!skip_parcel_iface_header(&req)) return -EPROTO;
        if (code == DIJUN_AIDL_TX_SESS_CLOSE || code == DIJUN_AIDL_TX_SESS_FLUSH) {
            dijun_aidl_parcel_write_i32(rep, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_CONFIGURE) {
            ++m->cfg_call_count;
            int32_t non_null = 0;
            size_t cfg_end = 0u;
            int32_t scnt = 0;
            if (!dijun_aidl_parcel_read_i32(&req, &non_null) || non_null == 0 ||
                !dijun_aidl_parcel_begin_read_parcelable(&req, &cfg_end) ||
                !dijun_aidl_parcel_read_i32(&req, &scnt) || scnt < 0 || scnt > 8) {
                return -EPROTO;
            }
            m->last_streams.clear();
            for (int32_t i = 0; i < scnt; ++i) {
                int32_t pres = 0;
                size_t se = 0u;
                dijun_aidl_parcel_read_i32(&req, &pres);
                if (!pres) continue;
                dijun_aidl_parcel_begin_read_parcelable(&req, &se);
                CapturedStreamSpec cs{};
                int32_t stype = 0, rot = 0, grp = 0;
                char phys[32];
                int64_t drp = 0;
                dijun_aidl_parcel_read_i32(&req, &cs.id);
                dijun_aidl_parcel_read_i32(&req, &stype);
                dijun_aidl_parcel_read_i32(&req, &cs.w);
                dijun_aidl_parcel_read_i32(&req, &cs.h);
                dijun_aidl_parcel_read_i32(&req, &cs.fmt);
                int64_t us = 0;
                dijun_aidl_parcel_read_i64(&req, &us);
                cs.usage = static_cast<uint64_t>(us);
                dijun_aidl_parcel_read_i32(&req, &cs.ds);
                dijun_aidl_parcel_read_i32(&req, &rot);
                dijun_aidl_parcel_read_string16(&req, phys, sizeof(phys));
                dijun_aidl_parcel_read_i32(&req, &cs.buf_size);
                dijun_aidl_parcel_read_i32(&req, &grp);
                int32_t spm[4]; size_t spm_n = 0u;
                dijun_aidl_parcel_read_i32_array(&req, spm, 4u, &spm_n);
                dijun_aidl_parcel_read_i64(&req, &drp);
                dijun_aidl_parcel_read_i64(&req, &cs.use_case);
                dijun_aidl_parcel_end_read_parcelable(&req, se);
                m->last_streams.push_back(cs);
            }
            int32_t opmode = 0, sm_pres = 0;
            dijun_aidl_parcel_read_i32(&req, &opmode);
            dijun_aidl_parcel_read_i32(&req, &sm_pres);
            m->last_session_meta.clear();
            if (sm_pres) {
                read_camera_metadata_parcel(&req, &m->last_session_meta);
            }
            dijun_aidl_parcel_end_read_parcelable(&req, cfg_end);

            m->last_cfg_opmode = static_cast<uint32_t>(opmode);
            if (m->last_cfg_opmode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) {
                ++m->saw_0x9004_cfg_count;
            }
            if (m->reject_0x0001_once && m->last_cfg_opmode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
                m->reject_0x0001_once = false;
                dijun_aidl_parcel_write_i32(rep, -8);
                dijun_aidl_parcel_write_string16(rep, "sim_hfr_reject");
                return 0;
            }
            /* Emulate real XRING ISP FW node_pe_stripe.c:582 pe_strps_calc_crop() crash (-EPIPE / -32) */
            if (m->crash_isp_on_ultrawide_video &&
                (m->last_cfg_opmode == DIJUN_OS4_OPMODE_VIDEO_STD ||
                 m->last_cfg_opmode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED)) {
                for (const auto &cs : m->last_streams) {
                    if (cs.w > 0 && cs.h > 0 &&
                        (static_cast<uint64_t>(cs.w) * 9ULL > static_cast<uint64_t>(cs.h) * 17ULL)) {
                        ++m->saw_ultrawide_isp_crash_count;
                        return -EPIPE;
                    }
                }
            }

            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(m->last_streams.size()));
            for (const auto &cs : m->last_streams) {
                dijun_aidl_parcel_write_i32(rep, 1);
                size_t hsp = 0u;
                dijun_aidl_parcel_begin_parcelable(rep, &hsp);
                dijun_aidl_parcel_write_i32(rep, cs.id);
                dijun_aidl_parcel_write_i32(rep, cs.fmt);
                dijun_aidl_parcel_write_i64(rep, static_cast<int64_t>(cs.usage));
                dijun_aidl_parcel_write_i64(rep, 0LL);
                dijun_aidl_parcel_write_i32(rep, 6);
                dijun_aidl_parcel_write_i32(rep, cs.ds);
                dijun_aidl_parcel_write_string16(rep, "");
                dijun_aidl_parcel_write_bool(rep, false);
                dijun_aidl_parcel_end_parcelable(rep, hsp);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_PROC_REQ) {
            ++m->proc_req_count;
            /* Emulate real b000043 silicon crash: configureStreams(0x9004) returned 0,
             * then first processCaptureRequest crashes vendor AIDL HAL -> -EPIPE (-32)! */
            if (m->crash_0x9004_on_first_proc_req &&
                m->last_cfg_opmode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) {
                ++m->saw_0x9004_crash_count;
                return -EPIPE;
            }
            int32_t rcnt = 0, rpres = 0;
            size_t r_end = 0u;
            int32_t fnum = 0;
            int64_t fmq_sz = 0;
            int32_t m_pres = 0;
            dijun_aidl_parcel_read_i32(&req, &rcnt);
            dijun_aidl_parcel_read_i32(&req, &rpres);
            dijun_aidl_parcel_begin_read_parcelable(&req, &r_end);
            dijun_aidl_parcel_read_i32(&req, &fnum);
            dijun_aidl_parcel_read_i64(&req, &fmq_sz);
            dijun_aidl_parcel_read_i32(&req, &m_pres);
            std::vector<uint8_t> tmp_meta;
            if (m_pres) read_camera_metadata_parcel(&req, &tmp_meta);
            int32_t in_pres = 0;
            dijun_aidl_parcel_read_i32(&req, &in_pres);
            if (in_pres) {
                size_t in_end = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&req, &in_end);
                dijun_aidl_parcel_end_read_parcelable(&req, in_end);
            }
            int32_t iw = 0, ih = 0, ob_cnt = 0, ob_pres = 0;
            dijun_aidl_parcel_read_i32(&req, &iw);
            dijun_aidl_parcel_read_i32(&req, &ih);
            dijun_aidl_parcel_read_i32(&req, &ob_cnt);
            int32_t out_sid = 1;
            int64_t out_bid = 1;
            if (ob_cnt >= 1) {
                dijun_aidl_parcel_read_i32(&req, &ob_pres);
                if (ob_pres) {
                    size_t ob_end = 0u;
                    dijun_aidl_parcel_begin_read_parcelable(&req, &ob_end);
                    dijun_aidl_parcel_read_i32(&req, &out_sid);
                    dijun_aidl_parcel_read_i64(&req, &out_bid);
                    dijun_aidl_parcel_end_read_parcelable(&req, ob_end);
                }
            }
            dijun_aidl_parcel_end_read_parcelable(&req, r_end);

            /* Write non-zero textured NV12 into target buffer fd if allocator slot exists */
            int target_fd = -1;
            for (const auto &kv : m->buf_id_to_fd) {
                if (kv.first == out_bid) { target_fd = kv.second; break; }
            }
            if (target_fd < 0 && req.fd_count > 0u && req.fds[0] >= 0) {
                target_fd = req.fds[0];
            }
            if (target_fd >= 0) {
                struct stat st{};
                if (fstat(target_fd, &st) == 0 && st.st_size >= 64) {
                    const size_t msz = static_cast<size_t>(st.st_size);
                    void *mp = mmap(nullptr, msz, PROT_READ | PROT_WRITE, MAP_SHARED, target_fd, 0);
                    if (mp != MAP_FAILED) {
                        auto *bp = static_cast<uint8_t *>(mp);
                        /* Fill distinct non-periodic pattern so stride-integrity check passes cleanly */
                        for (size_t k = 0u; k < msz; k += 17u) {
                            bp[k] = static_cast<uint8_t>(0x40u + ((k * 13u + static_cast<size_t>(fnum)) & 0x7Fu));
                        }
                        if (msz > 0u) bp[0] = 0x7Au;
                        munmap(mp, msz);
                    }
                }
            }

            if (m->backend) {
                uint8_t cb_buf[1024];
                struct dijun_aidl_parcel_buf cbp{};
                dijun_aidl_parcel_init(&cbp, cb_buf, sizeof(cb_buf));
                dijun_aidl_parcel_write_interface_token(&cbp, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
                dijun_aidl_parcel_write_i32(&cbp, 1);
                dijun_aidl_parcel_write_i32(&cbp, 1);
                size_t crsp = 0u;
                dijun_aidl_parcel_begin_parcelable(&cbp, &crsp);
                dijun_aidl_parcel_write_i32(&cbp, fnum);
                dijun_aidl_parcel_write_i64(&cbp, 0LL);
                dijun_aidl_parcel_write_i32(&cbp, 1);
                size_t rmsp = 0u;
                dijun_aidl_parcel_begin_parcelable(&cbp, &rmsp);
                dijun_aidl_parcel_write_byte_array(&cbp, nullptr, 0u);
                dijun_aidl_parcel_end_parcelable(&cbp, rmsp);
                dijun_aidl_parcel_write_i32(&cbp, 1);
                dijun_aidl_parcel_write_i32(&cbp, 1);
                size_t obsp = 0u;
                dijun_aidl_parcel_begin_parcelable(&cbp, &obsp);
                dijun_aidl_parcel_write_i32(&cbp, out_sid);
                dijun_aidl_parcel_write_i64(&cbp, out_bid);
                dijun_aidl_parcel_write_i32(&cbp, 0);
                dijun_aidl_parcel_write_i32(&cbp, 0);
                dijun_aidl_parcel_write_i32(&cbp, 0);
                dijun_aidl_parcel_write_i32(&cbp, 0);
                dijun_aidl_parcel_end_parcelable(&cbp, obsp);
                dijun_aidl_parcel_write_i32(&cbp, 0);
                dijun_aidl_parcel_write_i32(&cbp, 1);
                dijun_aidl_parcel_write_i32(&cbp, 0);
                dijun_aidl_parcel_end_parcelable(&cbp, crsp);

                uint8_t cbrep_b[64];
                struct dijun_aidl_parcel_buf cbrep{};
                dijun_aidl_parcel_init(&cbrep, cbrep_b, sizeof(cbrep_b));
                (void)m->backend->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &cbp, &cbrep);
            }

            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, 1);
            return 0;
        }
    }
    return -ENOSYS;
}

static void init_backend_with_mock(
    Os4AidlHalBackend &b,
    B44MockProvider &mock,
    const std::string &truth_path,
    bool allow_super_hd_0x9004 = false,
    uint32_t pipe_depth = 1u,
    bool highres_gpm_upscale_supported = false)
{
    mock.backend = &b;
    struct dijun_aidl_binder_ops bops{
        &mock_open_binder, &mock_close_binder, &mock_transact,
        &mock_acq_rel, &mock_acq_rel, &mock_pump_cb, nullptr
    };
    struct dijun_aidl_lease_ops lops{&mock_lease_req};
    b.SetTransportOps(&bops, &mock);
    b.SetLeaseOps(&lops, &mock);

    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);
    snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_path.c_str());
    snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s.nonexistent", truth_path.c_str());
    cfg.allow_super_hd_0x9004 = allow_super_hd_0x9004;
    cfg.highres_gpm_upscale_supported = highres_gpm_upscale_supported;
    cfg.preview_pipeline_depth = pipe_depth;
    TCHECK(b.Init(&cfg) == 0, "Os4AidlHalBackend::Init ok");
}

/* ==================== Mock BufferProducer + Wire Server for Daemon P0-2 & P1-3 ==================== */

struct B44Parcel {
    std::vector<uint8_t> buf;
    size_t rpos = 0u;
    std::vector<int> fds;
    size_t fd_rpos = 0u;
    ~B44Parcel()
    {
        for (int f : fds) if (f >= 0) close(f);
    }
};

static void *bp_new(void *) { return new B44Parcel(); }
static void bp_del(void *, void *p) { delete static_cast<B44Parcel *>(p); }
static bool bp_wtok(void *p, const char16_t *, size_t)
{
    auto *mp = static_cast<B44Parcel *>(p);
    uint32_t m = 0x544F4B4Eu;
    const auto *b = reinterpret_cast<const uint8_t *>(&m);
    mp->buf.insert(mp->buf.end(), b, b + 4u);
    return true;
}
static bool bp_wi32(void *p, int32_t v)
{
    auto *mp = static_cast<B44Parcel *>(p);
    const auto *b = reinterpret_cast<const uint8_t *>(&v);
    mp->buf.insert(mp->buf.end(), b, b + 4u);
    return true;
}
static bool bp_wu32(void *p, uint32_t v) { return bp_wi32(p, static_cast<int32_t>(v)); }
static bool bp_wi64(void *p, int64_t v)
{
    auto *mp = static_cast<B44Parcel *>(p);
    const auto *b = reinterpret_cast<const uint8_t *>(&v);
    mp->buf.insert(mp->buf.end(), b, b + 8u);
    return true;
}
static bool bp_wu64(void *p, uint64_t v) { return bp_wi64(p, static_cast<int64_t>(v)); }
static bool bp_wbool(void *p, bool v) { return bp_wi32(p, v ? 1 : 0); }
static bool bp_wstr(void *p, const char *s)
{
    uint32_t n = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    bp_wu32(p, n);
    if (n > 0u) {
        auto *mp = static_cast<B44Parcel *>(p);
        mp->buf.insert(mp->buf.end(), reinterpret_cast<const uint8_t *>(s), reinterpret_cast<const uint8_t *>(s) + n);
    }
    return true;
}
static bool bp_wfd(void *p, int fd)
{
    auto *mp = static_cast<B44Parcel *>(p);
    int dupfd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    mp->fds.push_back(dupfd);
    return true;
}
static bool bp_ri32(void *p, int32_t *out)
{
    auto *mp = static_cast<B44Parcel *>(p);
    if (mp->rpos + 4u > mp->buf.size()) return false;
    memcpy(out, mp->buf.data() + mp->rpos, 4u);
    mp->rpos += 4u;
    return true;
}
static bool bp_ru32(void *p, uint32_t *out)
{
    int32_t v = 0;
    if (!bp_ri32(p, &v)) return false;
    *out = static_cast<uint32_t>(v);
    return true;
}
static bool bp_ri64(void *p, int64_t *out)
{
    auto *mp = static_cast<B44Parcel *>(p);
    if (mp->rpos + 8u > mp->buf.size()) return false;
    memcpy(out, mp->buf.data() + mp->rpos, 8u);
    mp->rpos += 8u;
    return true;
}
static bool bp_ru64(void *p, uint64_t *out)
{
    int64_t v = 0;
    if (!bp_ri64(p, &v)) return false;
    *out = static_cast<uint64_t>(v);
    return true;
}
static bool bp_rdbl(void *p, double *out)
{
    int64_t v = 0;
    if (!bp_ri64(p, &v)) return false;
    memcpy(out, &v, 8u);
    return true;
}
static bool bp_rbool(void *p, bool *out)
{
    int32_t v = 0;
    if (!bp_ri32(p, &v)) return false;
    *out = (v != 0);
    return true;
}
static bool bp_rstr(void *p, std::string *out)
{
    uint32_t n = 0u;
    if (!bp_ru32(p, &n)) return false;
    auto *mp = static_cast<B44Parcel *>(p);
    if (mp->rpos + n > mp->buf.size()) return false;
    if (out) out->assign(reinterpret_cast<const char *>(mp->buf.data() + mp->rpos), n);
    mp->rpos += n;
    return true;
}
static int bp_rfd(void *p)
{
    auto *mp = static_cast<B44Parcel *>(p);
    if (mp->fd_rpos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_rpos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
static bool bp_ru32vec(void *, std::vector<uint32_t> *out)
{
    if (out) out->clear();
    return true;
}

struct B44SurfaceSink {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int next_seq = 1;
    int active_fd = -1;
    size_t active_sz = 0u;
    int flush_count = 0;
    int blob_1d_flush_count = 0;
    int alloc_fail_minus5_hits = 0;
    int32_t max_req_w = 0;
    int32_t max_req_h = 0;
    int32_t last_req_w = 0;
    int32_t last_req_h = 0;
    int32_t last_req_align = 0;
    int32_t last_req_fmt = 0;
    uint8_t last_soi[2] = {0u, 0u};

    ~B44SurfaceSink()
    {
        if (active_fd >= 0) {
            close(active_fd);
            active_fd = -1;
        }
    }
};

static int32_t b44_sink_send(void *, void *tok, uint32_t code, const void *dp, void *rp, bool, int32_t)
{
    auto *sink = static_cast<B44SurfaceSink *>(tok);
    auto *req = const_cast<B44Parcel *>(static_cast<const B44Parcel *>(dp));
    auto *rep = static_cast<B44Parcel *>(rp);
    uint32_t magic = 0u;
    (void)bp_ru32(req, &magic);

    if (code == OHOS::Camera::DIJUN_BP_DISCONNECT) {
        bp_wi32(rep, 0);
        bp_wu32(rep, 0u);
        return 0;
    }
    pthread_mutex_lock(&sink->mu);
    if (code == OHOS::Camera::DIJUN_BP_CONNECT) {
        bp_wi32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == OHOS::Camera::DIJUN_BP_REQUEST_BUFFER) {
        int32_t w = 0, h = 0, align = 0, fmt = 0;
        (void)bp_ri32(req, &w);
        (void)bp_ri32(req, &h);
        (void)bp_ri32(req, &align);
        (void)bp_ri32(req, &fmt);
        sink->last_req_w = w;
        sink->last_req_h = h;
        sink->last_req_align = align;
        sink->last_req_fmt = fmt;

        const bool is_blob = (fmt == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB);
        /* Emulate real OHOS IAllocator/BufferQueue: 2D PIXEL_FMT_BLOB (h != 1) fails with -5 -> 50002000! */
        if (is_blob && h != 1) {
            ++sink->alloc_fail_minus5_hits;
            bp_wi32(rep, 50002000);
            pthread_mutex_unlock(&sink->mu);
            return 0;
        }
        if (!is_blob) {
            if (w > sink->max_req_w) sink->max_req_w = w;
            if (h > sink->max_req_h) sink->max_req_h = h;
        }
        const int32_t row_bytes = is_blob ? w : static_cast<int32_t>(dijun_cam_align256(static_cast<uint32_t>(w)));
        const size_t raw_sz = is_blob ? static_cast<size_t>(w)
                                      : (static_cast<size_t>(row_bytes) * static_cast<size_t>(h) * 3u) / 2u;
        const size_t tot_sz = ((raw_sz + 4095u) & ~4095u) + 4096u;
        if (sink->active_fd >= 0) close(sink->active_fd);
        sink->active_fd = make_memfd_sized("b44_surf", tot_sz);
        sink->active_sz = tot_sz;

        int32_t seq = sink->next_seq++;
        bp_wi32(rep, 0);
        bp_wu32(rep, static_cast<uint32_t>(seq));
        bp_wbool(rep, true);
        bp_wu32(rep, 0u);
        bp_wu32(rep, 0u);
        bp_wi32(rep, w);
        bp_wi32(rep, row_bytes);
        bp_wi32(rep, h);
        bp_wi32(rep, static_cast<int32_t>(tot_sz));
        bp_wi32(rep, fmt);
        bp_wu64(rep, 0xbULL);
        bp_wu64(rep, 0ULL);
        bp_wbool(rep, true);
        bp_wfd(rep, sink->active_fd);
        bp_wbool(rep, false);
        bp_wi32(rep, 0);
        bp_wi32(rep, 0);
        bp_wi32(rep, w);
        bp_wi32(rep, h);
        bp_wu64(rep, 0xbULL);
        bp_wi32(rep, fmt);
        bp_wi32(rep, -1);
        bp_wu32(rep, 0u);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == OHOS::Camera::DIJUN_BP_FLUSH_BUFFER) {
        if (sink->active_fd >= 0 && sink->active_sz >= 64u) {
            void *mp = mmap(nullptr, 64u, PROT_READ, MAP_SHARED, sink->active_fd, 0);
            if (mp != MAP_FAILED) {
                const auto *b = static_cast<const uint8_t *>(mp);
                sink->last_soi[0] = b[0];
                sink->last_soi[1] = b[1];
                munmap(mp, 64u);
            }
            close(sink->active_fd);
            sink->active_fd = -1;
        }
        ++sink->flush_count;
        if (sink->last_req_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB && sink->last_req_h == 1) {
            ++sink->blob_1d_flush_count;
        }
        bp_wi32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    bp_wi32(rep, 0);
    pthread_mutex_unlock(&sink->mu);
    return 0;
}

static const OHOS::Camera::DijunParcelOps g_b44_bp_ops = {
    nullptr, b44_sink_send, bp_new, bp_del, bp_wtok,
    bp_wi32, bp_wu32, bp_wi64, bp_wu64, bp_wbool, bp_wstr, bp_wfd,
    bp_ri32, bp_ru32, bp_ri64, bp_ru64, bp_rdbl, bp_rbool, bp_rstr,
    bp_rfd, bp_ru32vec,
};

struct B44TinyWireServer {
    std::string sock_path;
    volatile int stop = 0;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uint32_t last_cfg_prev_w = 0u;
    uint32_t last_cfg_prev_h = 0u;
    uint32_t last_cfg_cap_w = 0u;
    uint32_t last_cfg_cap_h = 0u;
    uint32_t cfg_count = 0u;
    uint32_t max_qframe_w = 0u;
    uint32_t max_qframe_h = 0u;
    uint32_t still_req_count = 0u;
};

static void *b44_wire_server_main(void *arg)
{
    auto *s = static_cast<B44TinyWireServer *>(arg);
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (lfd < 0) return nullptr;
    (void)unlink(s->sock_path.c_str());
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", s->sock_path.c_str());
    if (bind(lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0 || listen(lfd, 4) != 0) {
        close(lfd);
        return nullptr;
    }

    int cfd = -1;
    uint64_t next_sid = 0x4400ULL;
    uint8_t rx_buf[4096];
    while (__atomic_load_n(&s->stop, __ATOMIC_ACQUIRE) == 0) {
        struct pollfd pfds[2]{};
        int nfds = 1;
        pfds[0].fd = lfd;
        pfds[0].events = POLLIN;
        if (cfd >= 0) {
            pfds[1].fd = cfd;
            pfds[1].events = POLLIN;
            nfds = 2;
        }
        int pr = poll(pfds, static_cast<nfds_t>(nfds), 10);
        if (pr <= 0) continue;
        if (pfds[0].revents & POLLIN) {
            int nfd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
            if (nfd >= 0) {
                if (cfd >= 0) close(cfd);
                cfd = nfd;
            }
        }
        if (cfd >= 0 && nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            struct dijun_sc_hdr40 hdr{};
            int fds[DIJUN_SC_MAX_FDS];
            for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) fds[i] = -1;
            int was_ext = 0;
            int rrc = dijun_sc_recv(cfd, &hdr, rx_buf, sizeof(rx_buf), fds, &was_ext);
            if (rrc != 0) {
                dijun_close_fds(fds, DIJUN_SC_MAX_FDS);
                close(cfd);
                cfd = -1;
                continue;
            }
            struct dijun_sc_hdr40 rh{};
            rh.subsys = DIJUN_SC_SUBSYS_CAM;
            rh.opcode = hdr.opcode;
            rh.flags = DIJUN_SC_FLAG_RESP;
            rh.seq_id = hdr.seq_id;
            rh.status = 0;
            rh.session_handle = hdr.session_handle;

            if (hdr.opcode == DIJUN_CAM_OP_ENUM_CAMERAS) {
                struct dijun_cam_enum_resp er{};
                er.count = 1u;
                er.hal_backend = DIJUN_CAM_BACKEND_OS4_HW;
                er.sensors[0].sensor_id = 0u;
                er.sensors[0].facing = DIJUN_CAM_FACING_BACK;
                er.sensors[0].online = 1u;
                er.sensors[0].active_width = 4096u;
                er.sensors[0].active_height = 3072u;
                er.sensors[0].preview_width = 1920u;
                er.sensors[0].preview_height = 1080u;
                er.sensors[0].orientation = 90;
                er.sensors[0].hal_backend = DIJUN_CAM_BACKEND_OS4_HW;
                snprintf(er.sensors[0].camera_id, sizeof(er.sensors[0].camera_id), "device/0");
                snprintf(er.sensors[0].sensor_name, sizeof(er.sensors[0].sensor_name), "ovx9100");
                rh.payload_len = sizeof(er);
                (void)dijun_sc_send(cfd, &rh, &er, nullptr, 0);
            } else if (hdr.opcode == DIJUN_CAM_OP_ACQUIRE_SESSION) {
                struct dijun_cam_acquire_resp orsp{};
                orsp.session_id = ++next_sid;
                orsp.granted_route = DIJUN_CAM_ROUTE_HMOS_A;
                orsp.sensor_mask = 0x1Fu;
                orsp.isp_hw_version = 0x00010100u;
                rh.session_handle = orsp.session_id;
                rh.payload_len = sizeof(orsp);
                (void)dijun_sc_send(cfd, &rh, &orsp, nullptr, 0);
            } else if (hdr.opcode == DIJUN_CAM_OP_CONFIGURE_STREAMS &&
                       hdr.payload_len >= sizeof(struct dijun_cam_stream_cfg_req)) {
                struct dijun_cam_stream_cfg_req creq{};
                memcpy(&creq, rx_buf, sizeof(creq));
                pthread_mutex_lock(&s->mu);
                s->last_cfg_prev_w = creq.preview_width;
                s->last_cfg_prev_h = creq.preview_height;
                s->last_cfg_cap_w = creq.capture_width;
                s->last_cfg_cap_h = creq.capture_height;
                ++s->cfg_count;
                pthread_mutex_unlock(&s->mu);
                rh.payload_len = 0u;
                (void)dijun_sc_send(cfd, &rh, nullptr, nullptr, 0);
            } else if (hdr.opcode == DIJUN_CAM_OP_QUEUE_FRAME &&
                       hdr.payload_len >= sizeof(struct dijun_cam_frame_req)) {
                struct dijun_cam_frame_req qreq{};
                memcpy(&qreq, rx_buf, sizeof(qreq));
                pthread_mutex_lock(&s->mu);
                if (qreq.width > s->max_qframe_w) s->max_qframe_w = qreq.width;
                if (qreq.height > s->max_qframe_h) s->max_qframe_h = qreq.height;
                pthread_mutex_unlock(&s->mu);
                int out_dmabuf = (hdr.fd_count > 0u && fds[0] >= 0) ? fcntl(fds[0], F_DUPFD_CLOEXEC, 0) : -1;
                if (out_dmabuf >= 0 && qreq.byte_size > 0u) {
                    void *mp = mmap(nullptr, qreq.byte_size, PROT_READ | PROT_WRITE, MAP_SHARED, out_dmabuf, 0);
                    if (mp != MAP_FAILED) {
                        memset(mp, 0x60, qreq.byte_size);
                        munmap(mp, qreq.byte_size);
                    }
                }
                int out_fence = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
                struct dijun_cam_frame_meta meta{};
                meta.session_id = qreq.session_id;
                meta.stream_id = qreq.stream_id;
                meta.frame_number = qreq.frame_number;
                meta.sensor_timestamp_ns = OHOS::HDI::Camera::daemon_monotonic_ns();
                meta.byte_size = qreq.byte_size;
                meta.hal_backend = DIJUN_CAM_BACKEND_OS4_HW;
                rh.opcode = DIJUN_CAM_EVT_FRAME_READY;
                rh.payload_len = sizeof(meta);
                rh.fd_count = 2;
                rh.fd_roles[0] = DIJUN_SC_FD_DMABUF;
                rh.fd_roles[1] = DIJUN_SC_FD_REL_FENCE;
                int ofds[2] = {out_dmabuf, out_fence};
                (void)dijun_sc_send(cfd, &rh, &meta, ofds, 1);
                if (out_dmabuf >= 0) close(out_dmabuf);
                if (out_fence >= 0) close(out_fence);
            } else if (hdr.opcode == DIJUN_CAM_OP_CAPTURE_STILL &&
                       hdr.payload_len >= sizeof(struct dijun_cam_still_req)) {
                struct dijun_cam_still_req sreq{};
                memcpy(&sreq, rx_buf, sizeof(sreq));
                pthread_mutex_lock(&s->mu);
                ++s->still_req_count;
                pthread_mutex_unlock(&s->mu);
                const uint32_t jw = 64u, jh = 48u;
                std::vector<uint8_t> nv12(jw * jh * 3u / 2u, 0x7Cu);
                std::vector<uint8_t> jpg(32768u, 0u);
                size_t jlen = 0u;
                struct dijun_jpeg_exif_info ei{};
                ei.orientation_deg = 90;
                ei.sensor_id = 0u;
                (void)dijun_nv12_encode_jpeg_with_exif(nv12.data(), jw, jh, jw, 85u, &ei, jpg.data(), jpg.size(), &jlen);
                int jfd = make_memfd_sized("b44_still_jpg", jlen ? jlen : 64u);
                if (jfd >= 0 && jlen > 0u) {
                    void *jp = mmap(nullptr, jlen, PROT_READ | PROT_WRITE, MAP_SHARED, jfd, 0);
                    if (jp != MAP_FAILED) {
                        memcpy(jp, jpg.data(), jlen);
                        munmap(jp, jlen);
                    }
                }
                struct dijun_cam_still_resp sr{};
                sr.session_id = sreq.session_id;
                sr.capture_seq = sreq.capture_seq;
                sr.width = sreq.width ? sreq.width : 640u;
                sr.height = sreq.height ? sreq.height : 480u;
                sr.jpeg_bytes = static_cast<uint32_t>(jlen);
                sr.hal_backend = DIJUN_CAM_BACKEND_OS4_HW;
                rh.payload_len = sizeof(sr);
                rh.fd_count = 1;
                rh.fd_roles[0] = DIJUN_SC_FD_SEALED_MEMFD;
                int ofds[1] = {jfd};
                (void)dijun_sc_send(cfd, &rh, &sr, ofds, 1);
                if (jfd >= 0) close(jfd);
            } else {
                rh.payload_len = 0u;
                (void)dijun_sc_send(cfd, &rh, nullptr, nullptr, 0);
            }
            dijun_close_fds(fds, DIJUN_SC_MAX_FDS);
        }
    }
    if (cfd >= 0) close(cfd);
    close(lfd);
    (void)unlink(s->sock_path.c_str());
    return nullptr;
}

struct TsanCtx {
    Os4AidlHalBackend *b;
    std::atomic<int> *errs;
};

static void *tsan_worker_fn(void *arg)
{
    auto *ctx = static_cast<TsanCtx *>(arg);
    for (int i = 0; i < 64; ++i) {
        uint32_t ow = 0u, oh = 0u;
        if (!Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(4096u, 1888u, false, &ow, &oh) ||
            ow != 4096u || oh != 2304u) {
            ctx->errs->fetch_add(1);
        }
        if (Os4AidlHalBackend::ResolveHalOpMode(false, 4u, 14u, true, 8192u, 6144u, false, false) !=
            DIJUN_OS4_OPMODE_NORMAL) {
            ctx->errs->fetch_add(1);
        }
        char sum[2048];
        if (ctx->b->FormatDiagSummary(sum, sizeof(sum)) == 0u) {
            ctx->errs->fetch_add(1);
        }
        OHOS::Camera::DijunBufferProducerClient bp;
        OHOS::Camera::DijunSurfaceRequestCfg cfg{};
        cfg.width = 4096;
        cfg.height = 3072;
        cfg.format = OHOS::Camera::DIJUN_PIXEL_FMT_BLOB;
        uint8_t dummy[16] = {0};
        if (bp.SubmitNv12Frame(cfg, dummy, 16u, 16u, 16u, 1LL, nullptr) != -EINVAL) {
            ctx->errs->fetch_add(1);
        }
    }
    return nullptr;
}

} // namespace

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const std::string truth_conf =
        (argc >= 2 && argv[1] && argv[1][0])
            ? std::string(argv[1])
            : std::string("bsp/camera-daemon/configs/camera_vendor_tags_truth.conf");
    const char *env_tmp = getenv("TMPDIR");
    const std::string scratch_dir =
        (argc >= 3 && argv[2] && argv[2][0])
            ? std::string(argv[2])
            : std::string((env_tmp && env_tmp[0]) ? env_tmp : "/tmp");
    (void)mkdir(scratch_dir.c_str(), 0755);

    const int fd_start = count_open_fds();

    /* === T1 (P0-2): Unconditional video capture dim sanitization across all fps/mode combos === */
    {
        uint32_t ow = 0u, oh = 0u;
        /* Core b000043 bug: 1920x1080 preview/video -> video_dims_sanitized == false, yet cap=4096x1888 MUST sanitize! */
        TCHECK(Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(4096u, 1888u, false, &ow, &oh) &&
                   ow == 4096u && oh == 2304u && (ow % 64u) == 0u && (oh % 64u) == 0u,
               "T1 SanitizeVideoCaptureDimsForXringIsp(4096x1888, sanitized=false) -> 4096x2304");
        TCHECK(Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(4096u, 1888u, true, &ow, &oh) &&
                   ow == 4096u && oh == 2304u,
               "T1 SanitizeVideoCaptureDimsForXringIsp(4096x1888, sanitized=true) -> 4096x2304");
        TCHECK(Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(4160u, 1928u, false, &ow, &oh) &&
                   ow == 4096u && oh == 2304u,
               "T1 SanitizeVideoCaptureDimsForXringIsp(4160x1928, sanitized=false) -> 4096x2304");
        /* Smaller front/UW ultrawide sensors must not upscale beyond active width */
        TCHECK(Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(3264u, 1504u, false, &ow, &oh) &&
                   ow == 3264u && oh == 1856u && (ow % 64u) == 0u && (oh % 64u) == 0u &&
                   (static_cast<uint64_t>(ow) * 9ULL <= static_cast<uint64_t>(oh) * 17ULL),
               "T1 front 3264x1504 -> 3264x1856 (64-aligned safe <=16:9 without upscale)");
        TCHECK(Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(4080u, 1872u, false, &ow, &oh) &&
                   ow == 4032u && oh == 2304u && (ow % 64u) == 0u && (oh % 64u) == 0u,
               "T1 UW 4080x1872 -> 4032x2304 (64-aligned safe <=16:9)");
        /* Standard <=16:9 and 4:3 dims stay completely untouched */
        for (const auto &ok_dim : std::vector<std::pair<uint32_t, uint32_t>>{
                 {4096u, 2304u}, {4096u, 3072u}, {3840u, 2160u}, {1920u, 1080u}, {8192u, 6144u}, {1280u, 720u}}) {
            TCHECK(!Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(ok_dim.first, ok_dim.second, false, &ow, &oh) &&
                       ow == ok_dim.first && oh == ok_dim.second,
                   "T1 standard 16:9/4:3 capture dims preserved untouched");
        }

        /* End-to-end backend ConfigureStreams with ISP stripe crash detector enabled */
        B44MockProvider mock;
        mock.crash_isp_on_ultrawide_video = true;
        Os4AidlHalBackend b;
        init_backend_with_mock(b, mock, truth_conf);

        struct VideoCase {
            const char *name;
            uint32_t sid;
            uint32_t pw, ph, vw, vh, cw, ch;
            uint32_t opmode;
            int32_t fmin, fmax;
            uint32_t exp_cw, exp_ch;
            uint32_t exp_hal_op;
            bool expect_still_stream;
        };
        const VideoCase cases[] = {
            {"1080p60+4096x1888", 0u, 1920u, 1080u, 1920u, 1080u, 4096u, 1888u, 2u, 60, 60, 4096u, 2304u, DIJUN_OS4_OPMODE_VIDEO_STD, true},
            {"1080p30+4096x1888", 0u, 1920u, 1080u, 1920u, 1080u, 4096u, 1888u, 2u, 30, 30, 4096u, 2304u, DIJUN_OS4_OPMODE_VIDEO_STD, true},
            {"4K30+4096x1888",    0u, 1920u, 1080u, 3840u, 2160u, 4096u, 1888u, 2u, 30, 30, 4096u, 2304u, DIJUN_OS4_OPMODE_VIDEO_STD, true},
            {"4K60+4096x1888",    0u, 1920u, 1080u, 3840u, 2160u, 4096u, 1888u, 2u, 60, 60, 4096u, 2304u, DIJUN_OS4_OPMODE_VIDEO_STD, true},
            {"mode9+4096x1888",   0u, 1920u, 1080u, 1920u, 1080u, 4096u, 1888u, 9u, 30, 30, 4096u, 2304u, DIJUN_OS4_OPMODE_VIDEO_STD, true},
            {"mode12+4096x1888",  0u, 1920u, 1080u, 3840u, 2160u, 4096u, 1888u, 12u, 60, 60, 4096u, 2304u, DIJUN_OS4_OPMODE_VIDEO_STD, true},
            {"mode20+4096x1888",  0u, 1920u, 1080u, 1920u, 1080u, 4096u, 1888u, 20u, 30, 30, 4096u, 2304u, DIJUN_OS4_OPMODE_VIDEO_STD, true},
            {"mode24+4096x1888",  0u, 1920u, 1080u, 1920u, 1080u, 4096u, 1888u, 24u, 30, 30, 4096u, 2304u, DIJUN_OS4_OPMODE_VIDEO_STD, true},
            {"slowmo120+4096x1888", 0u, 1920u, 1080u, 1920u, 1080u, 4096u, 1888u, 13u, 120, 120, 4096u, 2304u, DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED, false},
            {"front1080p30+3264x1504", 1u, 1920u, 1080u, 1920u, 1080u, 3264u, 1504u, 2u, 30, 30, 3264u, 1856u, DIJUN_OS4_OPMODE_VIDEO_STD, true},
        };
        for (const auto &vc : cases) {
            int crc = b.ConfigureStreams(
                vc.sid, vc.pw, vc.ph, 24, vc.vw, vc.vh, 24, vc.cw, vc.ch,
                vc.opmode, false, nullptr, 0u, nullptr, false, vc.fmin, vc.fmax);
            TCHECK(crc == 0, vc.name);
            TCHECK(mock.last_cfg_opmode == vc.exp_hal_op, "T1 hal_op_mode preserved");
            if (vc.expect_still_stream) {
                bool found_still = false;
                for (const auto &cs : mock.last_streams) {
                    if (cs.id == DIJUN_AIDL_STREAM_STILL) {
                        found_still = true;
                        TCHECK(cs.w == static_cast<int32_t>(vc.exp_cw) && cs.h == static_cast<int32_t>(vc.exp_ch),
                               "T1 video still stream sanitized to safe 16:9 on wire");
                    }
                }
                TCHECK(found_still, "T1 video companion still stream present");
            } else {
                TCHECK(mock.last_streams.size() == 2u, "T1 0x0001 slowmo still keeps 2-stream pruning");
            }
        }
        /* SlowMo 0x0001 reject -> fallback to 0x8004@60fps must ALSO have sanitized still stream! */
        mock.reject_0x0001_once = true;
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 4096u, 1888u,
                                  13u, false, nullptr, 0u, nullptr, false, 120, 120) == 0 &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_VIDEO_STD &&
                   mock.last_streams.size() == 3u &&
                   mock.last_streams[2].w == 4096 && mock.last_streams[2].h == 2304,
               "T1 slowmo 0x0001->0x8004@60fps fallback keeps sanitized 4096x2304 still stream");
        TCHECK(mock.saw_ultrawide_isp_crash_count == 0u, "T1 zero XRING ISP ultrawide stripe crashes");

        /* Confirm 1080p60 delivers actual frames after sanitization */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 4096u, 1888u,
                                  2u, false, nullptr, 0u, nullptr, false, 60, 60) == 0,
               "T1 1080p60 reconfigure ok");
        int vfd = make_memfd_sized("t1_1080p60", 160u * 120u * 3u / 2u);
        uint32_t nproc = 0u;
        TCHECK(vfd >= 0 && b.SubmitCaptureRequestEx(1u, DIJUN_AIDL_STREAM_VIDEO, vfd, 160u, 120u, 160u,
                                                    DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 500u, &nproc, nullptr, false) == 0,
               "T1 1080p60 video frame delivered cleanly without -32");
        if (vfd >= 0) close(vfd);

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.video_cap_dims_sanitized_count >= 10u, "T1 diag.video_cap_dims_sanitized_count incremented");
        char sum[4096];
        TCHECK(b.FormatDiagSummary(sum, sizeof(sum)) > 0u && strstr(sum, "b44_2=vid_cap_san:") != nullptr,
               "T1 FormatDiagSummary exposes b44_2 telemetry line");
        b.Shutdown();
    }

    /* === T2 (P0-3): 1x 50MP HIGH-RES default 0x0000 NORMAL + runtime -32 downgrade state machine === */
    {
        /* T2a: Opt-in GPM upscale with allow_super_hd_0x9004 == false: sensor=0/4/2/3 HIGH-RES use 0x0000 NORMAL */
        B44MockProvider mock;
        mock.crash_0x9004_on_first_proc_req = true;
        Os4AidlHalBackend b;
        init_backend_with_mock(b, mock, truth_conf, /*allow_super_hd_0x9004=*/false, 1u, /*highres_gpm_upscale_supported=*/true);

        struct dijun_aidl_backend_diag d0{};
        b.GetDiag(&d0);
        TCHECK(d0.truth_dict_loaded_count >= 32u && d0.truth_dict_matched_count == 32u,
               "T2a truth_dict baseline 32/32 preserved (>=32 loaded in Wave C1)");

        /* sensor=0 mode=14 -> routes to physical 50MP wide camId=0 (role=0) + 0x0000 NORMAL */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T2a sensor=0 mode=14 8192x6144 ConfigureStreams ok");
        TCHECK(mock.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_WIDE &&
                   mock.active_opened_cam_id == "device@1.1/vendor_xring/0" &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL &&
                   mock.saw_0x9004_cfg_count == 0u,
               "T2a sensor=0->4 mode=14 defaults to silicon-verified 0x0000 NORMAL (never enters broken 0x9004)");
        TCHECK(mock.last_streams.size() == 2u &&
                   mock.last_streams[0].fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED &&
                   mock.last_streams[1].fmt == DIJUN_HAL_PIXEL_FMT_BLOB &&
                   mock.last_streams[1].ds == DIJUN_HAL_DATASPACE_JFIF &&
                   mock.last_streams[1].buf_size == 75669504 &&
                   mock.last_streams[1].w == 8192 && mock.last_streams[1].h == 6144,
               "T2a 1x 50MP configures 0x22 preview (RciStreamIntentPreview) + 0x21 BLOB (75,669,504 B OS4 JPEG floor) still");

        /* Direct sensor=4, sensor=2 (UW 8160x6144), sensor=3 (Tele 8192x6144), and mode=0 8192x6144 */
        TCHECK(b.ConfigureStreams(4u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                  nullptr, 0u, nullptr) == 0 &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL,
               "T2a direct sensor=4 mode=14 uses 0x0000 NORMAL");
        TCHECK(b.ConfigureStreams(2u, 1920u, 1440u, 24, 0u, 0u, 0, 8160u, 6144u, 14u, false,
                                  nullptr, 0u, nullptr) == 0 &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL,
               "T2a sensor=2 UW 8160x6144 uses 0x0000 NORMAL");
        TCHECK(b.ConfigureStreams(3u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                  nullptr, 0u, nullptr) == 0 &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL,
               "T2a sensor=3 Tele 8192x6144 uses 0x0000 NORMAL");

        /* First preview frame + 50MP still capture succeed with 0 crashes on sensor=4 */
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, 24, 0u, 0u, 0, 320u, 240u, 14u, false,
                                  nullptr, 0u, nullptr) == 0 &&
                   mock.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_WIDE &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL,
               "T2a sensor=4 mode=14 preview+still config ok");
        int pfd = make_memfd_sized("t2a_prev", 160u * 120u * 3u / 2u);
        uint32_t np = 0u;
        TCHECK(pfd >= 0 && b.SubmitCaptureRequestEx(1u, DIJUN_AIDL_STREAM_PREVIEW, pfd, 160u, 120u, 160u,
                                                    DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 500u, &np, nullptr, false) == 0,
               "T2a sensor=4 mode=14 first preview frame delivered cleanly");
        if (pfd >= 0) close(pfd);

        const size_t ssz = 320u * 240u * 3u / 2u;
        int sfd = make_memfd_sized("t2a_still", ssz);
        void *smap = mmap(nullptr, ssz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 4u; srp.frame_number = 2u; srp.width = 320u; srp.height = 240u; srp.stride = 320u;
        struct dijun_cam_settings hset{};
        hset.operation_mode = 14u;
        size_t blen = 0u;
        TCHECK(sfd >= 0 && smap != MAP_FAILED &&
                   b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, sfd, static_cast<uint8_t *>(smap),
                                  ssz, 0u, &hset, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == 0 &&
                   blen == 0u,
               "T2a sensor=4 mode=14 still capture succeeds over 0x0000 NORMAL NV12 path");
        if (smap != MAP_FAILED) munmap(smap, ssz);
        if (sfd >= 0) close(sfd);

        /* Verify normal 0x9002 SAT photo, 0x0001 SlowMo, and 5x Macro are completely unaffected */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 1u, false,
                                  nullptr, 0u, nullptr) == 0 &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
                   mock.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_SAT,
               "T2a rear normal photo strictly preserves 0x9002 SAT");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 4096u, 3072u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0 &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED &&
                   mock.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_WIDE,
               "T2a rear slowmo strictly preserves 0x0001 on physical wide");
        TCHECK(b.ConfigureStreams(0u, 1440u, 1080u, 24, 0u, 0u, 0, 4096u, 3072u, 8u, false,
                                  nullptr, 0u, nullptr) == 0 &&
                   mock.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_TELE,
               "T2a rear macro strictly preserves physical 5x tele");
        TCHECK(mock.saw_0x9004_crash_count == 0u, "T2a zero 0x9004 crashes in default production mode");
        b.Shutdown();

        /* T2b: Opt-in 0x9004 runtime first-frame -32 crash (sync preview) -> auto-downgrade & recover to 0x0000 */
        {
            B44MockProvider mock_rt;
            mock_rt.crash_0x9004_on_first_proc_req = true;
            Os4AidlHalBackend b_rt;
            /* Opt-in GPM upscale so 0x9004->0x0000 8192x6144 fallback target is exercised directly */
            init_backend_with_mock(b_rt, mock_rt, truth_conf, /*allow_super_hd_0x9004=*/true, 1u, /*highres_gpm_upscale_supported=*/true);

            TCHECK(b_rt.ConfigureStreams(0u, 160u, 120u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                         nullptr, 0u, nullptr) == 0 &&
                       mock_rt.last_cfg_opmode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC,
                   "T2b opt-in configureStreams succeeds on 0x9004 (matching real silicon)");
            int fd1 = make_memfd_sized("t2b_prev", 160u * 120u * 3u / 2u);
            uint32_t np1 = 0u;
            /* First preview request hits -EPIPE (-32) on 0x9004 -> MUST auto-reconnect, reconfig 0x0000, and return 0! */
            TCHECK(fd1 >= 0 && b_rt.SubmitCaptureRequestEx(1u, DIJUN_AIDL_STREAM_PREVIEW, fd1, 160u, 120u, 160u,
                                                           DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 500u, &np1, nullptr, false) == 0,
                   "T2b sync preview auto-recovers from 0x9004 first-frame -32 onto 0x0000 NORMAL (zero black screen)");
            if (fd1 >= 0) close(fd1);

            struct dijun_aidl_backend_diag drt{};
            b_rt.GetDiag(&drt);
            TCHECK(mock_rt.saw_0x9004_crash_count == 1u &&
                       mock_rt.last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL &&
                       drt.active_op_mode == DIJUN_OS4_OPMODE_NORMAL &&
                       drt.super_hd_runtime_fallback_normal_count == 1u,
                   "T2b latched off 0x9004 after single crash and settled on 0x0000 NORMAL");

            /* Subsequent ConfigureStreams(mode=14) MUST stay latched on 0x0000 NORMAL without re-crashing */
            TCHECK(b_rt.ConfigureStreams(0u, 160u, 120u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                         nullptr, 0u, nullptr) == 0 &&
                       mock_rt.last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL &&
                       mock_rt.saw_0x9004_crash_count == 1u,
                   "T2b subsequent mode=14 reconfigure stays safely latched on 0x0000 NORMAL");
            b_rt.Shutdown();
        }

        /* T2c: Opt-in 0x9004 runtime first-frame -32 crash under async N-in-flight pipeline (depth=3) */
        {
            B44MockProvider mock_ap;
            mock_ap.crash_0x9004_on_first_proc_req = true;
            mock_ap.expose_allocator = true;
            Os4AidlHalBackend b_ap;
            init_backend_with_mock(b_ap, mock_ap, truth_conf, /*allow_super_hd_0x9004=*/true, 3u);

            TCHECK(b_ap.ConfigureStreams(0u, 160u, 120u, 24, 0u, 0u, 0, 320u, 240u, 14u, false,
                                         nullptr, 0u, nullptr) == 0 &&
                       mock_ap.last_cfg_opmode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC,
                   "T2c async pipeline opt-in configured on 0x9004");
            int fd2 = make_memfd_sized("t2c_prev", 160u * 120u * 3u / 2u);
            uint32_t np2 = 0u;
            TCHECK(fd2 >= 0 && b_ap.SubmitCaptureRequestEx(1u, DIJUN_AIDL_STREAM_PREVIEW, fd2, 160u, 120u, 160u,
                                                           DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 500u, &np2, nullptr, true) == 0,
                   "T2c async N-in-flight preview auto-recovers 0x9004 first-frame -32 -> 0x0000 NORMAL");
            if (fd2 >= 0) close(fd2);
            struct dijun_aidl_backend_diag dap{};
            b_ap.GetDiag(&dap);
            TCHECK(mock_ap.saw_0x9004_crash_count == 1u &&
                       dap.active_op_mode == DIJUN_OS4_OPMODE_NORMAL &&
                       dap.super_hd_runtime_fallback_normal_count == 1u,
                   "T2c async pipeline settled cleanly on 0x0000 NORMAL");
            b_ap.Shutdown();
        }

        /* T2d: Opt-in 0x9004 runtime -32 crash directly on CaptureStill shutter -> auto-downgrade, zero dropped shot */
        {
            B44MockProvider mock_st;
            mock_st.crash_0x9004_on_first_proc_req = true;
            Os4AidlHalBackend b_st;
            init_backend_with_mock(b_st, mock_st, truth_conf, /*allow_super_hd_0x9004=*/true, 1u);

            TCHECK(b_st.ConfigureStreams(0u, 160u, 120u, 24, 0u, 0u, 0, 320u, 240u, 14u, false,
                                         nullptr, 0u, nullptr) == 0 &&
                       mock_st.last_cfg_opmode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC,
                   "T2d opt-in 0x9004 configured before shutter");
            const size_t st_sz = 320u * 240u * 3u / 2u;
            int st_fd = make_memfd_sized("t2d_still", st_sz);
            void *st_map = mmap(nullptr, st_sz, PROT_READ | PROT_WRITE, MAP_SHARED, st_fd, 0);
            struct dijun_isp_render_params srp{};
            srp.sensor_id = 4u; srp.frame_number = 5u; srp.width = 320u; srp.height = 240u; srp.stride = 320u;
            struct dijun_cam_settings hset{};
            hset.operation_mode = 14u;
            size_t blen = 0u;
            TCHECK(st_fd >= 0 && st_map != MAP_FAILED &&
                       b_st.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, st_fd, static_cast<uint8_t *>(st_map),
                                         st_sz, 0u, &hset, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == 0,
                   "T2d CaptureStill auto-recovers 0x9004 -32 -> 0x0000 NORMAL without dropping shutter");
            if (st_map != MAP_FAILED) munmap(st_map, st_sz);
            if (st_fd >= 0) close(st_fd);

            struct dijun_aidl_backend_diag dst{};
            b_st.GetDiag(&dst);
            TCHECK(mock_st.saw_0x9004_crash_count == 1u &&
                       dst.active_op_mode == DIJUN_OS4_OPMODE_NORMAL &&
                       dst.super_hd_runtime_fallback_normal_count == 1u &&
                       dst.still_captures_ok == 1u,
                   "T2d CaptureStill settled on 0x0000 NORMAL with still_captures_ok == 1");
            b_st.Shutdown();
        }
    }

    /* === T3 (P1-3 + P0-2 Daemon): eff_fmt=38 isolation & BurstCapture + Daemon CommitStreams 4096x1888 === */
    {
        /* T3a: Direct SubmitNv12Frame(BLOB=38) hard rejection (0 AllocMem -5 IPC attempts) */
        {
            B44SurfaceSink trap_sink;
            OHOS::Camera::DijunBufferProducerClient bp;
            bp.AttachCustomTransport(&trap_sink, &g_b44_bp_ops);
            OHOS::Camera::DijunSurfaceRequestCfg cfg{};
            cfg.width = 4096;
            cfg.height = 3072;
            cfg.format = OHOS::Camera::DIJUN_PIXEL_FMT_BLOB;
            uint8_t dummy[64] = {0};
            TCHECK(bp.SubmitNv12Frame(cfg, dummy, 64u, 48u, 64u, 1000LL, nullptr) == -EINVAL &&
                       trap_sink.alloc_fail_minus5_hits == 0,
                   "T3a SubmitNv12Frame rejects DIJUN_PIXEL_FMT_BLOB(38) fail-closed with zero 2D RequestBuffer");
            bp.Reset();
        }

        /* T3b: Full daemon BurstCapture / mode-switch eff_fmt=38 + CommitStreams 1080p60 4096x1888 */
        B44TinyWireServer srv;
        srv.sock_path = scratch_dir + "/b44_2_wire.sock";
        if (srv.sock_path.size() >= 96u) {
            char short_sock[96];
            snprintf(short_sock, sizeof(short_sock), "/tmp/dijun_b44_2_%d.sock", static_cast<int>(getpid()));
            srv.sock_path = short_sock;
        }
        pthread_t stid = 0;
        TCHECK(pthread_create(&stid, nullptr, b44_wire_server_main, &srv) == 0, "T3b wire server started");
        for (int w = 0; w < 100; ++w) {
            struct stat st{};
            if (stat(srv.sock_path.c_str(), &st) == 0) break;
            usleep(5000);
        }

        using namespace OHOS::HDI::Camera;
        using OHOS::Camera::DIJUN_PIXEL_FMT_BLOB;
        DijunCamClientSession cli;
        TCHECK(cli.Connect(srv.sock_path.c_str()) == 0, "T3b client connected");
        OHOS::sptr<DijunCameraHostImpl> host(new DijunCameraHostImpl(&cli));
        OHOS::sptr<OHOS::HDI::HdiBase> dev_hdi;
        TCHECK(host->OpenCamera("device/0", nullptr, dev_hdi) == 0 && dev_hdi != nullptr, "T3b OpenCamera ok");
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_hdi.GetRefPtr());
        OHOS::sptr<OHOS::HDI::HdiBase> op_hdi;
        TCHECK(dev->GetStreamOperator(nullptr, op_hdi) == 0 && op_hdi != nullptr, "T3b GetStreamOperator ok");
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_hdi.GetRefPtr());

        /* Daemon-level P0-2 check: 1080p60 + 4096x1888 still MUST sanitize capture dims to 4096x2304 at CommitStreams */
        {
            StreamInfoLite sp{}, sv{}, sc{};
            sp.streamId_ = 10; sp.width_ = 1920; sp.height_ = 1080; sp.format_ = 25; sp.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
            sv.streamId_ = 11; sv.width_ = 1920; sv.height_ = 1080; sv.format_ = 25; sv.intent_ = DIJUN_STREAM_INTENT_VIDEO;
            sc.streamId_ = 12; sc.width_ = 4096; sc.height_ = 1888; sc.format_ = DIJUN_PIXEL_FMT_BLOB; sc.encodeType_ = 3; sc.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
            TCHECK(op->CreateStreams({sp, sv, sc}) == 0 && op->CommitStreams(2, {}) == 0,
                   "T3b daemon CommitStreams mode=2 1920x1080+4096x1888 ok");
            pthread_mutex_lock(&srv.mu);
            const uint32_t cap_w = srv.last_cfg_cap_w;
            const uint32_t cap_h = srv.last_cfg_cap_h;
            const uint32_t prev_w = srv.last_cfg_prev_w;
            const uint32_t prev_h = srv.last_cfg_prev_h;
            pthread_mutex_unlock(&srv.mu);
            TCHECK(prev_w == 1920u && prev_h == 1080u && cap_w == 4096u && cap_h == 2304u,
                   "T3b daemon CommitStreams unconditionally sanitized 4096x1888 -> 4096x2304 when video is 1920x1080");
            TCHECK(op->ReleaseStreams({10, 11, 12}) == 0, "T3b release video streams ok");
        }

        /* Daemon-level P1-3 check: Preview 320x240 + Still BLOB 640x480 (eff_fmt=38) */
        StreamInfoLite s_prev{}, s_blob{};
        s_prev.streamId_ = 2; s_prev.width_ = 320; s_prev.height_ = 240; s_prev.format_ = 25; s_prev.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        s_blob.streamId_ = 3; s_blob.width_ = 640; s_blob.height_ = 480; s_blob.format_ = DIJUN_PIXEL_FMT_BLOB; s_blob.encodeType_ = 3; s_blob.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
        TCHECK(op->CreateStreams({s_prev, s_blob}) == 0, "T3b photo streams created");

        B44SurfaceSink prev_sink, blob_sink;
        TCHECK(op->AttachCustomStreamProducersForTest(2, &prev_sink, &g_b44_bp_ops, nullptr, nullptr), "T3b attach prev sink");
        TCHECK(op->AttachCustomStreamProducersForTest(3, &blob_sink, &g_b44_bp_ops, nullptr, nullptr), "T3b attach blob sink");
        TCHECK(op->CommitStreams(1, {}) == 0, "T3b photo CommitStreams ok");

        /* Start preview (cap=102) */
        CaptureInfoLite cap_prev{};
        cap_prev.streamIds_ = {2};
        TCHECK(op->Capture(102, cap_prev, true) == 0, "T3b start preview cap=102 ok");
        uint64_t t0 = now_ms();
        while (now_ms() - t0 < 3000ULL) {
            pthread_mutex_lock(&prev_sink.mu);
            int fc = prev_sink.flush_count;
            pthread_mutex_unlock(&prev_sink.mu);
            if (fc >= 2) break;
            usleep(5000);
        }

        /* Normal single still capture (cap=105, isStreaming=false) -> must stay zero regression */
        CaptureInfoLite cap_still{};
        cap_still.streamIds_ = {3};
        TCHECK(op->Capture(105, cap_still, false) == 0, "T3b normal BLOB still cap=105 ok");
        t0 = now_ms();
        while (now_ms() - t0 < 3000ULL) {
            pthread_mutex_lock(&blob_sink.mu);
            int bc = blob_sink.blob_1d_flush_count;
            pthread_mutex_unlock(&blob_sink.mu);
            if (bc >= 1) break;
            usleep(5000);
        }

        /* Adversarial BurstCapture reproduction (cap=106, cap=107 with isStreaming=true on stream=3 eff_fmt=38!) */
        TCHECK(op->Capture(106, cap_still, true) == 0, "T3b BurstCapture cap=106 (isStreaming=true on BLOB) accepted cleanly");
        TCHECK(op->Capture(107, cap_still, true) == 0, "T3b BurstCapture cap=107 (isStreaming=true on BLOB) accepted cleanly");
        t0 = now_ms();
        while (now_ms() - t0 < 4000ULL) {
            pthread_mutex_lock(&blob_sink.mu);
            int bc = blob_sink.blob_1d_flush_count;
            pthread_mutex_unlock(&blob_sink.mu);
            if (bc >= 3) break;
            usleep(5000);
        }
        TCHECK(op->CancelCapture(106) == 0 && op->CancelCapture(107) == 0, "T3b CancelCapture on redirected burst ok");

        /* Adversarial mixed streaming capture (cap=108 with {2=preview, 3=BLOB}, isStreaming=true) */
        CaptureInfoLite cap_mix{};
        cap_mix.streamIds_ = {2, 3};
        TCHECK(op->Capture(108, cap_mix, true) == 0, "T3b mixed streaming {preview, BLOB} isolates BLOB cleanly");
        pthread_mutex_lock(&prev_sink.mu);
        const int prev_before_mix = prev_sink.flush_count;
        pthread_mutex_unlock(&prev_sink.mu);
        t0 = now_ms();
        while (now_ms() - t0 < 3000ULL) {
            pthread_mutex_lock(&prev_sink.mu);
            int fc = prev_sink.flush_count;
            pthread_mutex_unlock(&prev_sink.mu);
            if (fc >= prev_before_mix + 2) break;
            usleep(5000);
        }
        TCHECK(op->CancelCapture(108) == 0 && op->CancelCapture(102) == 0, "T3b CancelCapture preview/mix ok");

        /* Assert ZERO Bufferqueue Alloc Failed -5, ZERO preview dim pollution, 3 valid 1D BLOB JPEGs */
        pthread_mutex_lock(&blob_sink.mu);
        const int blob_alloc_fails = blob_sink.alloc_fail_minus5_hits;
        const int blob_1d_ok = blob_sink.blob_1d_flush_count;
        const uint8_t soi0 = blob_sink.last_soi[0], soi1 = blob_sink.last_soi[1];
        pthread_mutex_unlock(&blob_sink.mu);

        pthread_mutex_lock(&prev_sink.mu);
        const int prev_alloc_fails = prev_sink.alloc_fail_minus5_hits;
        const int prev_ok = prev_sink.flush_count;
        const int32_t prev_max_w = prev_sink.max_req_w;
        const int32_t prev_max_h = prev_sink.max_req_h;
        pthread_mutex_unlock(&prev_sink.mu);

        pthread_mutex_lock(&srv.mu);
        const uint32_t qf_max_w = srv.max_qframe_w;
        const uint32_t qf_max_h = srv.max_qframe_h;
        const uint32_t still_reqs = srv.still_req_count;
        pthread_mutex_unlock(&srv.mu);

        TCHECK(blob_alloc_fails == 0 && prev_alloc_fails == 0,
               "T3b ZERO Bufferqueue Alloc Failed -5 across single, BurstCapture, and mixed streaming");
        TCHECK(blob_1d_ok == 3 && still_reqs == 3u && soi0 == 0xFFu && soi1 == 0xD8u,
               "T3b normal BLOB (1) + redirected BurstCapture (2) all delivered valid 1D JPEG BLOBs");
        TCHECK(prev_ok >= 4 && prev_max_w == 320 && prev_max_h == 240 && qf_max_w == 320u && qf_max_h == 240u,
               "T3b preview producer never inflated to 640x480 by eff_fmt=38 stream");

        TCHECK(op->ReleaseStreams({2, 3}) == 0, "T3b ReleaseStreams ok");
        TCHECK(dev->Close() == 0, "T3b Close ok");
        op_hdi = nullptr;
        dev_hdi = nullptr;
        host = nullptr;
        cli.Disconnect();
        __atomic_store_n(&srv.stop, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
    }

    /* === T4: Multi-threaded TSan concurrency stress === */
    {
        B44MockProvider mock;
        Os4AidlHalBackend b;
        init_backend_with_mock(b, mock, truth_conf);
        std::atomic<int> errs{0};
        TsanCtx tctx{&b, &errs};
        pthread_t th[4];
        for (int i = 0; i < 4; ++i) {
            TCHECK(pthread_create(&th[i], nullptr, tsan_worker_fn, &tctx) == 0, "T4 worker created");
        }
        for (int i = 0; i < 4; ++i) {
            pthread_join(th[i], nullptr);
        }
        TCHECK(errs.load() == 0, "T4 4-thread concurrency stress zero errors");
        b.Shutdown();
    }

    const int fd_end = count_open_fds();
    const int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : -1;
    TCHECK(fd_delta == 0, "GLOBAL zero FD leak (fd_delta == 0)");

    const int p = g_pass.load();
    const int f = g_fail.load();
    printf("TEST_B000044_B44_2_CAMERA_3FIXES: pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
