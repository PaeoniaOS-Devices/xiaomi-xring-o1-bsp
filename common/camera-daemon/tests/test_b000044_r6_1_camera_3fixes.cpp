// SPDX-License-Identifier: Apache-2.0
/*
 * dijun b000044 Track R6-1 System Camera 3-Fix Root-Cause Regression Suite
 * Adversarial 3-Mode Gate (Normal + ASan/UBSan/LSan + TSan, fail=0, fd_delta=0)
 *
 * Covers:
 *   T1 (P0-2): 1080p60 & 4K60 video stabilization routing (fps_max >= 60 -> sess_stab=0,
 *              no com.xiaomi.sessionparams.eisMode, vid_sat=0 -> avoids OS4 RciVideoMode=4
 *              SAT+EIS2 -32 freeze) while preserving 1080p30 & 4K30 SAT+EIS2 (sess_stab=2,
 *              eisMode=1, vid_sat incremented, zoom lens switching intact).
 *   T2 (P0-3 Defense A1): Rear 50MP (sensor=4/2/3, 0x0000 NORMAL, 8192x6144 / 8160x6144)
 *              routed over HAL_PIXEL_FORMAT_BLOB (0x21) with 32..48 MiB buffer_size,
 *              xiaomi.HeicSnapshot.enabled=0, no false MIVI sdk_sync flag, end-to-end
 *              CaptureStill JPEG delivery + +08:00 EXIF blob_tz_patch, while keeping
 *              <8000x6000 0x0000 NORMAL, front, and RAW16 untouched.
 *   T3 (P0-3 Defense A2): copy_gralloc_slot_to_caller_fd explicit -EMSGSIZE rejection and
 *              src_map_sz/dst_map_sz/fd_bytes diag telemetry on exact 72 MiB -> 64 MiB
 *              truncation (never silently leaves zeroed UV tail), plus end-to-end short
 *              IAllocator DMA-BUF rejection and counter preservation across Init() reconnect.
 *   T4 (P0-3 Defense B): dijun_nv12_check_stride_integrity() UV tail all-zero & tail-collapse
 *              detection including exact 8192x6144 72 MiB NV12 truncated at 64.000 MiB
 *              (y_uv=2048..3071 zeroed -> -EBADMSG), subtle 16-row tail drop, all-zero UV,
 *              near-total tail collapse, and positive checks (valid 50MP, color, grayscale 0x80).
 *   T5 (TSan): Multi-threaded concurrency stress + strict fd_delta == 0 verification.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <string>
#include <utility>
#include <vector>

#include "jpeg_encoder.h"
#include "os4_aidl_hal_backend.h"
#include "cam_hal_types.h"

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

static int make_memfd_sized(const char *name, size_t bytes)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name ? name : "r6_1", MFD_CLOEXEC));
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
    size_t end_off = 0u;
    if (!dijun_aidl_parcel_begin_read_parcelable(p, &end_off)) return false;
    uint8_t tmp[4096];
    size_t n = 0u;
    if (!dijun_aidl_parcel_read_byte_array(p, tmp, sizeof(tmp), &n)) return false;
    if (out) out->assign(tmp, tmp + n);
    return dijun_aidl_parcel_end_read_parcelable(p, end_off);
}

/* Build a genuine baseline JPEG with custom SOF0 dims (e.g. 8192x6144) and EXIF APP1
 * deliberately lacking OffsetTime (0x9010/0x9011/0x9012) so blob_tz_patch is exercised live. */
static std::vector<uint8_t> build_test_jpeg_no_tz(uint16_t sof_w, uint16_t sof_h)
{
    std::vector<uint8_t> nv12(64u * 72u, 128u);
    for (uint32_t y = 0u; y < 48u; ++y) {
        for (uint32_t x = 0u; x < 64u; ++x) {
            nv12[y * 64u + x] = static_cast<uint8_t>(40u + ((x * 3u + y * 5u) & 0x7Fu));
        }
    }
    std::vector<uint8_t> raw(32768u, 0u);
    size_t raw_len = 0u;
    if (dijun_nv12_encode_baseline_jpeg(nv12.data(), 64u, 48u, 64u, 85u, raw.data(), raw.size(), &raw_len) != 0 ||
        raw_len < 32u) {
        return {};
    }
    raw.resize(raw_len);
    /* Patch SOF0 (0xFFC0) height & width to requested dimensions */
    for (size_t i = 2u; i + 9u < raw.size(); ) {
        if (raw[i] != 0xFFu) break;
        uint8_t mk = raw[i + 1u];
        if (mk == 0xDAu) break;
        uint16_t sl = static_cast<uint16_t>((raw[i + 2u] << 8) | raw[i + 3u]);
        if (mk == 0xC0u && i + 9u <= raw.size()) {
            raw[i + 5u] = static_cast<uint8_t>((sof_h >> 8) & 0xFFu);
            raw[i + 6u] = static_cast<uint8_t>(sof_h & 0xFFu);
            raw[i + 7u] = static_cast<uint8_t>((sof_w >> 8) & 0xFFu);
            raw[i + 8u] = static_cast<uint8_t>(sof_w & 0xFFu);
            break;
        }
        i += 2u + sl;
    }

    /* Build minimal valid TIFF/Exif APP1 (little-endian II) with Orientation + ExifIFD (DateTimeOriginal)
     * and NO 0x9010/0x9011/0x9012 OffsetTime tags. */
    std::vector<uint8_t> tiff;
    auto push_u16 = [&](uint16_t v) {
        tiff.push_back(static_cast<uint8_t>(v & 0xFFu));
        tiff.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    };
    auto push_u32 = [&](uint32_t v) {
        tiff.push_back(static_cast<uint8_t>(v & 0xFFu));
        tiff.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
        tiff.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
        tiff.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    };
    tiff.push_back('I'); tiff.push_back('I');
    push_u16(42u);
    push_u32(8u);
    /* IFD0 at offset 8: 2 entries (0x0112 Orientation, 0x8769 ExifIFDPtr) -> 2 + 24 + 4 = 30 -> ExifIFD at 38 */
    push_u16(2u);
    push_u16(0x0112u); push_u16(3u); push_u32(1u); push_u32(6u);
    push_u16(0x8769u); push_u16(4u); push_u32(1u); push_u32(38u);
    push_u32(0u);
    /* ExifIFD at offset 38: 1 entry (0x9003 DateTimeOriginal, 20 bytes) -> 2 + 12 + 4 = 18 -> data at 56 */
    push_u16(1u);
    push_u16(0x9003u); push_u16(2u); push_u32(20u); push_u32(56u);
    push_u32(0u);
    const char dt[20] = "2026:12:25 13:06:48";
    tiff.insert(tiff.end(), reinterpret_cast<const uint8_t *>(dt), reinterpret_cast<const uint8_t *>(dt) + 20u);

    std::vector<uint8_t> out;
    out.push_back(0xFFu); out.push_back(0xD8u);
    const uint16_t app1_len = static_cast<uint16_t>(2u + 6u + tiff.size());
    out.push_back(0xFFu); out.push_back(0xE1u);
    out.push_back(static_cast<uint8_t>((app1_len >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(app1_len & 0xFFu));
    const uint8_t exif_hdr[6] = {'E', 'x', 'i', 'f', 0, 0};
    out.insert(out.end(), exif_hdr, exif_hdr + 6u);
    out.insert(out.end(), tiff.begin(), tiff.end());
    /* Append rest of raw JPEG (skip SOI and any original APP1) */
    size_t sp = 2u;
    while (sp + 4u <= raw.size() && raw[sp] == 0xFFu) {
        uint8_t mk = raw[sp + 1u];
        if (mk == 0xDAu) {
            out.insert(out.end(), raw.begin() + static_cast<ptrdiff_t>(sp), raw.end());
            break;
        }
        uint16_t sl = static_cast<uint16_t>((raw[sp + 2u] << 8) | raw[sp + 3u]);
        if (mk != 0xE1u) {
            out.insert(out.end(), raw.begin() + static_cast<ptrdiff_t>(sp),
                       raw.begin() + static_cast<ptrdiff_t>(sp + 2u + sl));
        }
        sp += 2u + sl;
    }
    return out;
}

static void write_chars_blob(
    uint8_t *buf, size_t cap, size_t *out_len,
    uint8_t facing, bool logical, float fl, int32_t role_id,
    uint32_t active_w, uint32_t active_h, int32_t max_jpeg_size)
{
    uint32_t tags[8];
    uint8_t types[8];
    uint32_t counts[8];
    const void *datas[8];
    size_t n = 0u;
    uint8_t flash = (facing == DIJUN_ANDROID_LENS_FACING_BACK) ? 1u : 0u;
    int32_t orient = (facing == DIJUN_ANDROID_LENS_FACING_FRONT) ? 270 : 90;
    int32_t active[4] = {0, 0, static_cast<int32_t>(active_w), static_cast<int32_t>(active_h)};
    uint8_t caps[2] = {0u, DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA};

    auto add = [&](uint32_t t, uint8_t ty, uint32_t c, const void *d) {
        tags[n] = t; types[n] = ty; counts[n] = c; datas[n] = d; ++n;
    };
    add(DIJUN_ANDROID_FLASH_INFO_AVAILABLE, 0u, 1u, &flash);
    add(DIJUN_ANDROID_JPEG_MAX_SIZE, 1u, 1u, &max_jpeg_size);
    add(DIJUN_ANDROID_LENS_FACING, 0u, 1u, &facing);
    add(DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS, 2u, 1u, &fl);
    add(DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES, 0u, logical ? 2u : 1u, caps);
    add(DIJUN_ANDROID_SENSOR_ORIENTATION, 1u, 1u, &orient);
    add(DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE, 1u, 4u, active);
    add(0x803e0000u, 1u, 1u, &role_id);
    *out_len = dijun_android_meta_build_simple(buf, cap, tags, types, counts, datas, n);
}

struct CapturedStreamSpec {
    int32_t id = 0;
    int32_t w = 0;
    int32_t h = 0;
    int32_t fmt = 0;
    uint64_t usage = 0ULL;
    int32_t ds = 0;
    int32_t buf_size = 0;
    int64_t use_case = 0LL;
};

struct R6MockProvider {
    static constexpr uint32_t kHProv = 10u;
    static constexpr uint32_t kHAlloc = 12u;

    Os4AidlHalBackend *backend = nullptr;
    bool expose_allocator = false;
    bool crash_video_sat_at_60fps = false;
    bool alloc_short_yuv_fd = false;
    int32_t wide_max_jpeg_size = 16 * 1024 * 1024;
    uint16_t blob_sof_w = 8192u;
    uint16_t blob_sof_h = 6144u;

    std::string active_opened_cam_id;
    int32_t active_opened_role_id = -1;
    uint32_t last_cfg_opmode = 0u;
    std::vector<CapturedStreamSpec> last_streams;
    std::vector<uint8_t> last_session_meta;
    std::vector<uint8_t> last_req_meta;
    uint32_t saw_60fps_sat_crash_count = 0u;
    uint32_t cfg_call_count = 0u;
    uint32_t proc_req_count = 0u;
    std::vector<int> owned_slot_fds;
    std::vector<std::pair<int64_t, int>> buf_id_to_fd;
    int64_t next_alloc_buf_id = 1LL;

    ~R6MockProvider()
    {
        for (int fd : owned_slot_fds) {
            if (fd >= 0) close(fd);
        }
        owned_slot_fds.clear();
    }
};

static int r6_mock_open(const char *, void *) { return 0; }
static void r6_mock_close(void *) {}
static int r6_mock_pump(uint32_t, void *) { return 0; }
static int r6_mock_rel(uint32_t, void *) { return 0; }
static int r6_mock_lease(const char *, const char *cmd, char *resp, size_t cap, uint32_t, void *)
{
    if (cmd && strstr(cmd, "ACQUIRE")) snprintf(resp, cap, "OK 101");
    else snprintf(resp, cap, "OK");
    return 0;
}

static int r6_mock_transact(
    uint32_t handle, uint32_t code, uint32_t,
    const struct dijun_aidl_parcel_buf *req_in,
    struct dijun_aidl_parcel_buf *rep, void *ctx)
{
    auto *m = static_cast<R6MockProvider *>(ctx);
    struct dijun_aidl_parcel_buf req = *req_in;
    req.pos = 0u;

    if (handle == 0u) {
        if (!skip_parcel_iface_header(&req)) return -EPROTO;
        char svc[128];
        if (!dijun_aidl_parcel_read_string16(&req, svc, sizeof(svc))) return -EPROTO;
        dijun_aidl_parcel_write_i32(rep, 0);
        if (strstr(svc, "camera.provider") != nullptr) {
            dijun_aidl_parcel_write_strong_binder_handle(rep, R6MockProvider::kHProv, 1);
        } else if (m->expose_allocator && strstr(svc, "allocator") != nullptr) {
            dijun_aidl_parcel_write_strong_binder_handle(rep, R6MockProvider::kHAlloc, 1);
        } else {
            dijun_aidl_parcel_write_null_strong_binder(rep);
        }
        return 0;
    }

    if (handle == R6MockProvider::kHProv) {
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
                "device@1.1/vendor_xring/4",
                "device@1.1/vendor_xring/1",
                "device@1.1/vendor_xring/2",
                "device@1.1/vendor_xring/3",
                "device@1.1/vendor_xring/0",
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

    if (handle == R6MockProvider::kHAlloc) {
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
        size_t sz = (raw_sz > 2u * 1024u * 1024u) ? (2u * 1024u * 1024u) : (raw_sz ? raw_sz : 4096u);
        if (!is_blob && m->alloc_short_yuv_fd && sz > 4096u) {
            /* Deliberately short-allocate by ~1/9 (mimicking 64 MiB vs 72 MiB NV12 UV cut) */
            sz = (sz * 8u) / 9u;
        }
        int sfd = make_memfd_sized("r6_alloc_slot", sz);
        int afd = make_memfd_sized("r6_alloc_attr", 4096u);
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
            if (handle == 20u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, true, 6.7f, DIJUN_XIAOMI_ROLE_REAR_SAT, 4096u, 3072u, 16 * 1024 * 1024);
            else if (handle == 21u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_FRONT, false, 2.6f, DIJUN_XIAOMI_ROLE_FRONT_MAIN, 3264u, 2448u, 12 * 1024 * 1024);
            else if (handle == 22u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, false, 2.0f, DIJUN_XIAOMI_ROLE_REAR_ULTRA, 8160u, 6144u, 16 * 1024 * 1024);
            else if (handle == 23u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, false, 22.0f, DIJUN_XIAOMI_ROLE_REAR_TELE, 8192u, 6144u, 16 * 1024 * 1024);
            else write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, false, 6.7f, DIJUN_XIAOMI_ROLE_REAR_WIDE, 8192u, 6144u, m->wide_max_jpeg_size);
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
            if (sm_pres) read_camera_metadata_parcel(&req, &m->last_session_meta);
            dijun_aidl_parcel_end_read_parcelable(&req, cfg_end);
            m->last_cfg_opmode = static_cast<uint32_t>(opmode);

            /* Emulate real R5 OS4 RciVideoMode=4 SAT+EIS2 crash (-EPIPE / -32) at >=60fps */
            if (m->crash_video_sat_at_60fps &&
                m->last_cfg_opmode == DIJUN_OS4_OPMODE_VIDEO_STD &&
                m->active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_SAT) {
                int32_t fps2[2] = {0, 0};
                uint8_t stab = 0u;
                int32_t eis = 0;
                const bool has_fps = dijun_android_meta_find_i32(
                    m->last_session_meta.data(), m->last_session_meta.size(),
                    DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE, fps2, 2u, nullptr);
                (void)dijun_android_meta_find_u8(
                    m->last_session_meta.data(), m->last_session_meta.size(),
                    DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &stab, 1u, nullptr);
                const bool has_eis = dijun_android_meta_find_i32(
                    m->last_session_meta.data(), m->last_session_meta.size(),
                    0x805a0014u, &eis, 1u, nullptr);
                if (has_fps && fps2[1] >= 60 && (stab == 2u || (has_eis && eis != 0))) {
                    ++m->saw_60fps_sat_crash_count;
                    return -EPIPE;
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
                dijun_aidl_parcel_write_i32(rep, 2);
                dijun_aidl_parcel_write_i32(rep, cs.ds);
                dijun_aidl_parcel_write_string16(rep, "");
                dijun_aidl_parcel_write_bool(rep, false);
                dijun_aidl_parcel_end_parcelable(rep, hsp);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_PROC_REQ) {
            ++m->proc_req_count;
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
            m->last_req_meta.clear();
            if (m_pres) read_camera_metadata_parcel(&req, &m->last_req_meta);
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

            bool stream_is_blob = false;
            for (const auto &cs : m->last_streams) {
                if (cs.id == out_sid && cs.fmt == DIJUN_HAL_PIXEL_FMT_BLOB) {
                    stream_is_blob = true;
                    break;
                }
            }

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
                        if (stream_is_blob) {
                            auto jpg = build_test_jpeg_no_tz(m->blob_sof_w, m->blob_sof_h);
                            if (!jpg.empty() && jpg.size() + 8u <= msz) {
                                memset(bp, 0, msz);
                                memcpy(bp, jpg.data(), jpg.size());
                                /* Append Android camera3_jpeg_blob_t trailer at end of buffer */
                                const uint16_t bid = DIJUN_CAMERA3_JPEG_BLOB_ID;
                                const uint32_t jsz = static_cast<uint32_t>(jpg.size());
                                bp[msz - 8u] = static_cast<uint8_t>(bid & 0xFFu);
                                bp[msz - 7u] = static_cast<uint8_t>((bid >> 8) & 0xFFu);
                                bp[msz - 6u] = 0u;
                                bp[msz - 5u] = 0u;
                                memcpy(bp + msz - 4u, &jsz, 4u);
                            }
                        } else {
                            /* Fill textured Y and valid chroma 0x80 */
                            memset(bp, 0x80, msz);
                            for (size_t k = 0u; k < msz; k += 17u) {
                                bp[k] = static_cast<uint8_t>(0x40u + ((k * 13u + static_cast<size_t>(fnum)) & 0x7Fu));
                            }
                        }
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
                struct dijun_aidl_parcel_buf cbrep{};
                uint8_t cbrep_buf[128];
                dijun_aidl_parcel_init(&cbrep, cbrep_buf, sizeof(cbrep_buf));
                (void)m->backend->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &cbp, &cbrep);
            }

            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, 1);
            return 0;
        }
        return 0;
    }
    return -ENOSYS;
}

static void init_backend(
    Os4AidlHalBackend &b,
    R6MockProvider &m,
    const std::string &truth_conf,
    bool highres_gpm_upscale_supported = false)
{
    m.backend = &b;
    struct dijun_aidl_binder_ops bops{
        &r6_mock_open, &r6_mock_close, &r6_mock_transact,
        &r6_mock_rel, &r6_mock_rel, &r6_mock_pump, nullptr
    };
    struct dijun_aidl_lease_ops lops{&r6_mock_lease};
    b.SetTransportOps(&bops, &m);
    b.SetLeaseOps(&lops, &m);
    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);
    cfg.highres_gpm_upscale_supported = highres_gpm_upscale_supported;
    cfg.preview_pipeline_depth = 1u;
    snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
    snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s.nonexistent", truth_conf.c_str());
    TCHECK(b.Init(&cfg) == 0, "R6 mock backend Init() ok");
}

struct TsanWorkerCtx {
    Os4AidlHalBackend *b = nullptr;
    std::atomic<int> *errs = nullptr;
};

static void *tsan_worker(void *arg)
{
    auto *ctx = static_cast<TsanWorkerCtx *>(arg);
    std::vector<uint8_t> good_nv12(320u * 360u, 0x80u);
    std::vector<uint8_t> bad_nv12(320u * 360u, 0x80u);
    memset(bad_nv12.data() + 320u * 240u + 320u * 80u, 0, 320u * 40u);
    for (int i = 0; i < 64; ++i) {
        if (Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 60) != 0u) {
            ctx->errs->fetch_add(1);
        }
        if (Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 30) != 2u) {
            ctx->errs->fetch_add(1);
        }
        if (!Os4AidlHalBackend::IsRearSatStillBlobOpMode(false, 4u, 14u, true, 8192u, 6144u, false, false)) {
            ctx->errs->fetch_add(1);
        }
        if (Os4AidlHalBackend::ResolveBlobStillBufferSizeBytes(16u * 1024u * 1024u, 8192u, 6144u) != 75669504u) {
            ctx->errs->fetch_add(1);
        }
        if (dijun_nv12_check_stride_integrity(good_nv12.data(), good_nv12.size(), 320u, 240u, 320u, 160u, 120u) != 0) {
            ctx->errs->fetch_add(1);
        }
        if (dijun_nv12_check_stride_integrity(bad_nv12.data(), bad_nv12.size(), 320u, 240u, 320u, 160u, 120u) != -EBADMSG) {
            ctx->errs->fetch_add(1);
        }
        char sum[4096];
        if (ctx->b->FormatDiagSummary(sum, sizeof(sum)) == 0u) {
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

    const std::string diag_log_path = scratch_dir + "/r6_1_diag.log";
    setenv("DIJUN_CAM_DIAG_LOG", diag_log_path.c_str(), 1);
    (void)unlink(diag_log_path.c_str());

    const int fd_start = count_open_fds();

    /* === T1 (P0-2): 1080p60 & 4K60 -> sess_stab=0 (no SAT+EIS2 -32), 1080p30 & 4K30 -> SAT preserved === */
    {
        /* Pure helper matrix */
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 60) == 0u,
               "T1 1080p60 -> sess_stab=0 (SingleVideoNoEIS)");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 3840u, 2160u, 60) == 0u,
               "T1 4K60 -> sess_stab=0 (SingleVideoNoEIS)");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1280u, 720u, 60) == 0u,
               "T1 720p60 -> sess_stab=0");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 120) == 0u,
               "T1 1080p120 -> sess_stab=0");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 30) == 2u,
               "T1 1080p30 -> sess_stab=2 (SAT+EIS2 preserved)");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 3840u, 2160u, 30) == 2u,
               "T1 4K30 -> sess_stab=2 (SAT+EIS2 preserved)");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 24) == 2u,
               "T1 1080p24 -> sess_stab=2 (SAT+EIS2 preserved)");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(true, 1u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 30) == 0u,
               "T1 front 1080p30 -> sess_stab=0");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(false, 4u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 30) == 0u,
               "T1 physical wide sid=4 1080p30 -> sess_stab=0");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(false, 0u, DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED, 1920u, 1080u, 120) == 0u,
               "T1 0x0001 HFR -> sess_stab=0");

        /* End-to-end wire mock with R5 RciVideoMode=4 60fps crash detector armed */
        R6MockProvider mock;
        mock.crash_video_sat_at_60fps = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);

        /* 1080p60: must NOT crash -32, must NOT set stab=2 or eisMode, vid_sat must remain 0 */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 4096u, 1888u,
                                  2u, false, nullptr, 0u, nullptr, false, 60, 60) == 0,
               "T1 E2E 1080p60 ConfigureStreams succeeds with zero -32");
        uint8_t stab_v = 99u;
        int32_t eis_m = -1;
        int32_t fps2[2] = {0, 0};
        TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                          DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &stab_v, 1u, nullptr) &&
                   stab_v == 0u,
               "T1 E2E 1080p60 wire VIDEO_STABILIZATION_MODE == 0");
        TCHECK(!dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                            0x805a0014u, &eis_m, 1u, nullptr),
               "T1 E2E 1080p60 wire omits com.xiaomi.sessionparams.eisMode");
        TCHECK(dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                           DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE, fps2, 2u, nullptr) &&
                   fps2[0] == 60 && fps2[1] == 60,
               "T1 E2E 1080p60 wire keeps fps=[60,60]");

        /* 4K60: also stab=0, no eisMode */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 3840u, 2160u, 24, 4096u, 2304u,
                                  2u, false, nullptr, 0u, nullptr, false, 60, 60) == 0,
               "T1 E2E 4K60 ConfigureStreams succeeds with zero -32");
        stab_v = 99u;
        TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                          DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &stab_v, 1u, nullptr) &&
                   stab_v == 0u &&
                   !dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                                0x805a0014u, &eis_m, 1u, nullptr),
               "T1 E2E 4K60 wire stab=0 and omits eisMode");

        struct dijun_aidl_backend_diag d60{};
        b.GetDiag(&d60);
        TCHECK(d60.video_sat_sessions_configured == 0u && mock.saw_60fps_sat_crash_count == 0u,
               "T1 E2E neither 1080p60 nor 4K60 increments vid_sat or triggers 60fps SAT crash");

        /* 1080p30: MUST preserve stab=2 + eisMode=1 + vid_sat=1 + SAT zoom tracking */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 4096u, 2304u,
                                  2u, false, nullptr, 0u, nullptr, false, 30, 30) == 0,
               "T1 E2E 1080p30 ConfigureStreams ok");
        stab_v = 99u; eis_m = -1;
        TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                          DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &stab_v, 1u, nullptr) &&
                   stab_v == 2u &&
                   dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                               0x805a0014u, &eis_m, 1u, nullptr) &&
                   eis_m == 1,
               "T1 E2E 1080p30 preserves VIDEO_STABILIZATION_MODE=2 + eisMode=1 (SAT)");

        int vfd = make_memfd_sized("t1_1080p30", 160u * 120u * 3u / 2u);
        uint32_t phys = 0u, rel = 0u, np = 0u;
        TCHECK(b.RouteZoomForSensor(0u, 500u, 2u, &phys, &rel) == 0 && vfd >= 0 &&
                   b.SubmitCaptureRequestEx(1u, DIJUN_AIDL_STREAM_VIDEO, vfd, 160u, 120u, 160u,
                                            DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 500u, &np, nullptr, false) == 0,
               "T1 E2E 1080p30 SAT zoom 5.0x request ok");
        float tz = 0.0f;
        TCHECK(dijun_android_meta_find_f32(mock.last_req_meta.data(), mock.last_req_meta.size(),
                                           0x808b0000u, &tz, 1u, nullptr) && fabsf(tz - 5.0f) < 0.02f,
               "T1 E2E 1080p30 SAT zoom switching live xiaomi.sat.targetzoom == 5.0");
        if (vfd >= 0) close(vfd);

        /* 4K30: MUST also preserve stab=2 + eisMode=1 + vid_sat=2 */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 3840u, 2160u, 24, 4096u, 2304u,
                                  2u, false, nullptr, 0u, nullptr, false, 30, 30) == 0,
               "T1 E2E 4K30 ConfigureStreams ok");
        stab_v = 99u; eis_m = -1;
        TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                          DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &stab_v, 1u, nullptr) &&
                   stab_v == 2u &&
                   dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                               0x805a0014u, &eis_m, 1u, nullptr) &&
                   eis_m == 1,
               "T1 E2E 4K30 preserves VIDEO_STABILIZATION_MODE=2 + eisMode=1 (SAT)");

        struct dijun_aidl_backend_diag d30{};
        b.GetDiag(&d30);
        TCHECK(d30.video_sat_sessions_configured == 2u, "T1 E2E vid_sat incremented only for 1080p30 & 4K30 (==2)");
        b.Shutdown();
    }

    /* === T2 (P0-3 Defense A1): Rear 50MP 0x0000 NORMAL -> HAL_PIXEL_FORMAT_BLOB (0x21) + EXIF +08:00 === */
    {
        /* Pure helper checks */
        TCHECK(Os4AidlHalBackend::IsRearSatStillBlobOpMode(false, 4u, 14u, true, 8192u, 6144u, false, false),
               "T2 sensor=4 mode=14 8192x6144 0x0000 -> BLOB true");
        TCHECK(Os4AidlHalBackend::IsRearSatStillBlobOpMode(false, 4u, 0u, true, 8192u, 6144u, false, false),
               "T2 sensor=4 mode=0 8192x6144 0x0000 -> BLOB true");
        TCHECK(Os4AidlHalBackend::IsRearSatStillBlobOpMode(false, 2u, 14u, true, 8160u, 6144u, false, false),
               "T2 sensor=2 UW 8160x6144 0x0000 -> BLOB true");
        TCHECK(Os4AidlHalBackend::IsRearSatStillBlobOpMode(false, 3u, 14u, true, 8192u, 6144u, false, false),
               "T2 sensor=3 Tele 8192x6144 0x0000 -> BLOB true");
        TCHECK(!Os4AidlHalBackend::IsRearSatStillBlobOpMode(false, 4u, 14u, true, 4096u, 3072u, false, false),
               "T2 sensor=4 4096x3072 0x0000 stays NV12 (BLOB false)");
        TCHECK(!Os4AidlHalBackend::IsRearSatStillBlobOpMode(false, 4u, 14u, true, 8192u, 6144u, true, false),
               "T2 sensor=4 8192x6144 RAW16 stays non-BLOB");
        TCHECK(!Os4AidlHalBackend::IsRearSatStillBlobOpMode(true, 1u, 14u, true, 8192u, 6144u, false, false),
               "T2 front camera stays non-BLOB");
        TCHECK(Os4AidlHalBackend::ResolveBlobStillBufferSizeBytes(16u * 1024u * 1024u, 4096u, 3072u) == 16u * 1024u * 1024u,
               "T2 12MP BLOB buffer_size keeps 16 MiB");
        TCHECK(Os4AidlHalBackend::ResolveBlobStillBufferSizeBytes(16u * 1024u * 1024u, 8192u, 6144u) == 75669504u,
               "T2 50MP BLOB buffer_size meets OS4 GetJpegBlobPlaneSize / calcBufferSize floor (75,669,504 B)");
        TCHECK(Os4AidlHalBackend::ResolveBlobStillBufferSizeBytes(96u * 1024u * 1024u, 8192u, 6144u) == 80u * 1024u * 1024u,
               "T2 50MP BLOB buffer_size capped at 80 MiB ceiling");

        /* End-to-end 50MP BLOB ConfigureStreams + CaptureStill + +08:00 EXIF patch (opt-in GPM upscale path) */
        R6MockProvider mock;
        mock.wide_max_jpeg_size = 16 * 1024 * 1024;
        mock.blob_sof_w = 8192u;
        mock.blob_sof_h = 6144u;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf, /*highres_gpm_upscale_supported=*/true);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T2 E2E 50MP ConfigureStreams ok");
        TCHECK(mock.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_WIDE &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL &&
                   mock.last_streams.size() == 2u &&
                   mock.last_streams[0].fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED &&
                   mock.last_streams[1].fmt == DIJUN_HAL_PIXEL_FMT_BLOB &&
                   mock.last_streams[1].ds == DIJUN_HAL_DATASPACE_JFIF &&
                   mock.last_streams[1].buf_size == 75669504 &&
                   mock.last_streams[1].w == 8192 && mock.last_streams[1].h == 6144,
               "T2 E2E 50MP configures physical wide 0x0000 + Preview 0x22 (RciStreamIntentPreview) + Still 0x21 BLOB (75,669,504 B)");

        uint8_t heic_v = 99u, sdk_v = 99u;
        TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                          0x80a40000u, &heic_v, 1u, nullptr) && heic_v == 0u,
               "T2 E2E 50MP sessionParams enforces xiaomi.HeicSnapshot.enabled == 0");
        TCHECK(!dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                           0x802e0000u, &sdk_v, 1u, nullptr),
               "T2 E2E 50MP 0x0000 NORMAL omits MIVI com.xiaomi.camera.sdk.enabled");

        const size_t cap_sz = 512u * 1024u;
        int sfd = make_memfd_sized("t2_50mp_blob", cap_sz);
        void *smap = mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u; srp.frame_number = 7u; srp.width = 8192u; srp.height = 6144u; srp.stride = 8192u;
        struct dijun_cam_settings hset{};
        hset.operation_mode = 14u;
        size_t blen = 0u;
        TCHECK(sfd >= 0 && smap != MAP_FAILED &&
                   b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, sfd, static_cast<uint8_t *>(smap),
                                  cap_sz, 0u, &hset, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == 0 &&
                   blen >= 128u,
               "T2 E2E 50MP CaptureStill succeeds over 0x21 BLOB path");

        uint8_t h0 = 0u, h1 = 0u, h2 = 0u;
        uint32_t sof_w = 0u, sof_h = 0u;
        TCHECK(dijun_jpeg_extract_blob_payload(static_cast<const uint8_t *>(smap), blen, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                   sof_w == 8192u && sof_h == 6144u,
               "T2 E2E 50MP BLOB JPEG verifies SOF0 == 8192x6144");
        TCHECK(dijun_jpeg_inspect_exif_offset_time(static_cast<const uint8_t *>(smap), blen, &h0, &h1, &h2) == 0 &&
                   h0 == 1u && h1 == 1u && h2 == 1u,
               "T2 E2E 50MP BLOB JPEG auto-patched with +08:00 EXIF OffsetTime (0x9010/0x9011/0x9012)");
        uint8_t req_heic = 99u;
        TCHECK(dijun_android_meta_find_u8(mock.last_req_meta.data(), mock.last_req_meta.size(),
                                          0x80a40000u, &req_heic, 1u, nullptr) && req_heic == 0u,
               "T2 E2E 50MP BLOB request carries xiaomi.HeicSnapshot.enabled == 0");

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.still_blob_captures_ok == 1u &&
                   d.rear_blob_exif_tz_patched == 1u &&
                   d.highres_blob_sessions_configured == 1u &&
                   !d.sdk_sync_snapshot_enabled,
               "T2 E2E diag counters track still_blob=1, blob_tz_patch=1, highres_blob=1, sdk_sync=0");
        char sum[4096];
        TCHECK(b.FormatDiagSummary(sum, sizeof(sum)) > 0u &&
                   strstr(sum, "r6_1=trunc_err:0,highres_blob:1") != nullptr,
               "T2 E2E FormatDiagSummary exposes r6_1 telemetry");

        if (smap != MAP_FAILED) munmap(smap, cap_sz);
        if (sfd >= 0) close(sfd);
        b.Shutdown();
    }

    /* === T3 (P0-3 Defense A2): copy_gralloc_slot_to_caller_fd 64 MiB truncation rejection + diag === */
    {
        /* Exact R5 50MP 72.000 MiB NV12 vs 64.000 MiB truncated src_fd */
        constexpr size_t k64MiB = 64u * 1024u * 1024u;
        constexpr size_t k72MiB = 72u * 1024u * 1024u;
        int src64 = make_memfd_sized("t3_src64m", k64MiB);
        int dst72 = make_memfd_sized("t3_dst72m", k72MiB);
        TCHECK(src64 >= 0 && dst72 >= 0, "T3 64MiB/72MiB memfds created");
        int trc = Os4AidlHalBackend::CopyGrallocSlotToCallerFdForTest(
            src64, nullptr, 0u, static_cast<uint32_t>(k64MiB),
            0u, 8192u, 48u * 1024u * 1024u, 8192u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
            dst72, 8192u, 6144u, 8192u, static_cast<uint32_t>(k72MiB),
            DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr);
        TCHECK(trc == -EMSGSIZE,
               "T3 exact 8192x6144 64 MiB src vs 72 MiB dst MUST reject with -EMSGSIZE (never silent zero tail)");
        close(src64);

        /* Verify diagnostic log recorded src_map_sz / dst_map_sz / fd_bytes */
        FILE *dfp = fopen(diag_log_path.c_str(), "rb");
        std::string dtxt;
        if (dfp) {
            char chunk[4096];
            size_t nr = 0u;
            while ((nr = fread(chunk, 1u, sizeof(chunk), dfp)) > 0u) dtxt.append(chunk, nr);
            fclose(dfp);
        }
        TCHECK(dtxt.find("copy_gralloc_slot_truncated:") != std::string::npos &&
                   dtxt.find("src_map_sz=67108864") != std::string::npos &&
                   dtxt.find("dst_map_sz=75497472") != std::string::npos &&
                   dtxt.find("src_fd_bytes=67108864") != std::string::npos &&
                   dtxt.find("dst_fd_bytes=75497472") != std::string::npos,
               "T3 truncation diag line emits exact src_map_sz/dst_map_sz/src_fd_bytes/dst_fd_bytes");

        /* Full 72.000 MiB src -> 72.000 MiB dst succeeds cleanly with zero truncation */
        int src72 = make_memfd_sized("t3_src72m", k72MiB);
        TCHECK(src72 >= 0, "T3 72MiB src memfd created");
        void *s72_map = mmap(nullptr, k72MiB, PROT_READ | PROT_WRITE, MAP_SHARED, src72, 0);
        if (s72_map != MAP_FAILED) {
            auto *p = static_cast<uint8_t *>(s72_map);
            /* Mark Y start, UV start, and final UV row */
            memset(p, 0x64, 48u * 1024u * 1024u);
            memset(p + 48u * 1024u * 1024u, 0x80, 24u * 1024u * 1024u);
            p[k72MiB - 1u] = 0x9Au;
            munmap(s72_map, k72MiB);
        }
        int okrc = Os4AidlHalBackend::CopyGrallocSlotToCallerFdForTest(
            src72, nullptr, 0u, static_cast<uint32_t>(k72MiB),
            0u, 8192u, 48u * 1024u * 1024u, 8192u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
            dst72, 8192u, 6144u, 8192u, static_cast<uint32_t>(k72MiB),
            DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr);
        TCHECK(okrc == 0, "T3 full 72 MiB -> 72 MiB NV12 copy succeeds cleanly");
        void *d72_map = mmap(nullptr, k72MiB, PROT_READ, MAP_SHARED, dst72, 0);
        TCHECK(d72_map != MAP_FAILED && static_cast<const uint8_t *>(d72_map)[k72MiB - 1u] == 0x9Au,
               "T3 full 72 MiB copy preserves exact final UV tail byte");
        if (d72_map != MAP_FAILED) munmap(d72_map, k72MiB);
        close(src72);
        close(dst72);

        /* Short dst_fd must ALSO reject with -EMSGSIZE */
        const size_t full_320 = 320u * 240u * 3u / 2u;
        int s_ok = make_memfd_sized("t3_s320", full_320);
        int d_short = make_memfd_sized("t3_d320_short", full_320 - 320u);
        TCHECK(Os4AidlHalBackend::CopyGrallocSlotToCallerFdForTest(
                   s_ok, nullptr, 0u, static_cast<uint32_t>(full_320),
                   0u, 320u, 320u * 240u, 320u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                   d_short, 320u, 240u, 320u, static_cast<uint32_t>(full_320),
                   DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr) == -EMSGSIZE,
               "T3 short dst_fd rejected with -EMSGSIZE");
        close(s_ok);
        close(d_short);

        /* End-to-end backend: mock IAllocator returns short YUV DMA-BUF -> -EMSGSIZE + diag counter */
        R6MockProvider mock_tr;
        mock_tr.expose_allocator = true;
        mock_tr.alloc_short_yuv_fd = true;
        Os4AidlHalBackend b_tr;
        init_backend(b_tr, mock_tr, truth_conf);
        TCHECK(b_tr.ConfigureStreams(1u, 160u, 120u, 24, 0u, 0u, 0, 320u, 240u, 0u, false,
                                     nullptr, 0u, nullptr) == 0,
               "T3 E2E short-alloc front ConfigureStreams ok");
        int cfd = make_memfd_sized("t3_e2e_dst", full_320);
        uint32_t nproc = 0u;
        int erc = b_tr.SubmitCaptureRequestEx(
            1u, DIJUN_AIDL_STREAM_STILL, cfd, 320u, 240u, 320u,
            DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 500u, &nproc, nullptr, false);
        close(cfd);
        struct dijun_aidl_backend_diag dtr{};
        b_tr.GetDiag(&dtr);
        TCHECK(erc == -EMSGSIZE && dtr.gralloc_copy_truncation_errors >= 1u,
               "T3 E2E short IAllocator slot fails closed with -EMSGSIZE & increments gralloc_copy_truncation_errors");
        /* Reconnect Init() must preserve gralloc_copy_truncation_errors */
        struct dijun_aidl_backend_cfg rcfg{};
        Os4AidlHalBackend::InitDefaultConfig(&rcfg);
        snprintf(rcfg.truth_dict_path, sizeof(rcfg.truth_dict_path), "%s", truth_conf.c_str());
        snprintf(rcfg.truth_dict_override_path, sizeof(rcfg.truth_dict_override_path), "%s.nonexistent", truth_conf.c_str());
        TCHECK(b_tr.Init(&rcfg) == 0, "T3 E2E reconnect Init() ok");
        struct dijun_aidl_backend_diag dtr2{};
        b_tr.GetDiag(&dtr2);
        TCHECK(dtr2.gralloc_copy_truncation_errors == dtr.gralloc_copy_truncation_errors,
               "T3 E2E gralloc_copy_truncation_errors preserved across Init() reconnect");
        b_tr.Shutdown();
    }

    /* === T4 (P0-3 Defense B): dijun_nv12_check_stride_integrity() UV tail truncation gate === */
    {
        /* Exact 8192x6144 72 MiB NV12 truncated at exact 64.000 MiB (y_uv=2048..3071 all zero) */
        constexpr uint32_t kW = 8192u, kH = 6144u;
        constexpr size_t kY = static_cast<size_t>(kW) * kH;               /* 48.000 MiB */
        constexpr size_t kUv = static_cast<size_t>(kW) * (kH / 2u);       /* 24.000 MiB */
        constexpr size_t kTotal = kY + kUv;                               /* 72.000 MiB */
        constexpr size_t kCut64 = 64u * 1024u * 1024u;                    /* 64.000 MiB */
        void *buf72 = mmap(nullptr, kTotal, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        TCHECK(buf72 != MAP_FAILED, "T4 72 MiB test buffer mmap ok");
        if (buf72 != MAP_FAILED) {
            auto *p = static_cast<uint8_t *>(buf72);
            /* Fill normal textured Y (48 MiB) + first 16 MiB UV (up to exact 64 MiB); tail 8 MiB stays 0x00 */
            memset(p, 0x6E, kY);
            memset(p + kY, 0x7E, kCut64 - kY);
            TCHECK(dijun_nv12_check_stride_integrity(p, kTotal, kW, kH, kW, 1920u, 1440u) == -EBADMSG,
                   "T4 exact 8192x6144 72 MiB NV12 truncated at 64.000 MiB REJECTED (-EBADMSG)");
            TCHECK(dijun_nv12_check_stride_integrity(p, kCut64, kW, kH, kW, 1920u, 1440u) == -EBADMSG,
                   "T4 short buf_bytes (64 MiB for 8192x6144) REJECTED (-EBADMSG)");

            /* Restore tail 8 MiB UV to valid neutral chroma -> MUST PASS */
            memset(p + kCut64, 0x80, kTotal - kCut64);
            TCHECK(dijun_nv12_check_stride_integrity(p, kTotal, kW, kH, kW, 1920u, 1440u) == 0,
                   "T4 intact 8192x6144 72 MiB NV12 PASSES cleanly");

            /* Subtle tail truncation: only final 16 UV rows zeroed -> MUST REJECT */
            memset(p + kY + static_cast<size_t>(kW) * (3072u - 16u), 0, static_cast<size_t>(kW) * 16u);
            TCHECK(dijun_nv12_check_stride_integrity(p, kTotal, kW, kH, kW, 1920u, 1440u) == -EBADMSG,
                   "T4 subtle final-16-UV-rows truncation REJECTED (-EBADMSG)");

            /* Near-total tail collapse: bottom 1/8 UV zeroed except 1 stray byte in last row -> MUST REJECT */
            memset(p + kY + static_cast<size_t>(kW) * (3072u - 384u), 0, static_cast<size_t>(kW) * 384u);
            p[kTotal - 1u] = 0x01u;
            TCHECK(dijun_nv12_check_stride_integrity(p, kTotal, kW, kH, kW, 1920u, 1440u) == -EBADMSG,
                   "T4 >99.5% UV tail collapse with 1 stray byte REJECTED (-EBADMSG)");

            munmap(buf72, kTotal);
        }

        /* Legitimate grayscale / dark / bright NV12 frames (U=128, V=128) MUST PASS */
        {
            const uint32_t w = 640u, h = 480u;
            const size_t ysz = static_cast<size_t>(w) * h;
            const size_t uvsz = ysz / 2u;
            std::vector<uint8_t> gray(ysz + uvsz, 0x80u);
            memset(gray.data(), 0x10, ysz); /* dark grayscale */
            TCHECK(dijun_nv12_check_stride_integrity(gray.data(), gray.size(), w, h, w, 320u, 240u) == 0,
                   "T4 dark grayscale NV12 (U=128,V=128) PASSES");
            memset(gray.data(), 0xEB, ysz); /* bright white */
            TCHECK(dijun_nv12_check_stride_integrity(gray.data(), gray.size(), w, h, w, 320u, 240u) == 0,
                   "T4 bright monochrome NV12 (U=128,V=128) PASSES");
            /* Entire UV plane zeroed -> MUST REJECT */
            memset(gray.data() + ysz, 0x00, uvsz);
            TCHECK(dijun_nv12_check_stride_integrity(gray.data(), gray.size(), w, h, w, 320u, 240u) == -EBADMSG,
                   "T4 all-zero UV plane REJECTED (-EBADMSG)");
        }
    }

    /* === T5 (TSan): 4-thread concurrency stress + strict fd_delta == 0 === */
    {
        R6MockProvider mock;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);
        std::atomic<int> errs{0};
        TsanWorkerCtx ctx{&b, &errs};
        pthread_t th[4];
        for (int i = 0; i < 4; ++i) {
            TCHECK(pthread_create(&th[i], nullptr, tsan_worker, &ctx) == 0, "T5 TSan thread spawned");
        }
        for (int i = 0; i < 4; ++i) pthread_join(th[i], nullptr);
        TCHECK(errs.load() == 0, "T5 4-thread TSan concurrency zero errors");
        b.Shutdown();
    }

    (void)unlink(diag_log_path.c_str());
    const int fd_end = count_open_fds();
    const int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : -999;
    TCHECK(fd_delta == 0, "R6-1 strict fd_delta == 0");

    printf("TEST_B000044_R6_1_CAMERA_3FIXES: pass=%d fail=%d fd_delta=%d\n",
           g_pass.load(), g_fail.load(), fd_delta);
    return (g_fail.load() == 0 && fd_delta == 0) ? 0 : 1;
}
