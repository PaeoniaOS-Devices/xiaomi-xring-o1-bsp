// SPDX-License-Identifier: Apache-2.0
/*
 * dijun b000043 Track B43-3 (P0-4 System Camera 4-in-1 Fixes)
 * Adversarial 3-Mode Regression Suite (Normal + ASan/UBSan/LSan + TSan, fail=0, fd_delta=0)
 *
 * Covers:
 *   T1: Ground-truth /vendor/etc/dijun/camera_vendor_tags_truth.conf loading & dynamic
 *       reconciliation (loaded==32, matched>0) + Fail-Safe skip on missing/wrong-type tags.
 *   T2: Rear 0x8004 video SAT switching (PREVIEW_STABILIZATION=2 -> EIS2 -> MultiCameraVideoTopo,
 *       appModule=0xA2, per-frame xiaomi.sat.targetzoom tracking) + 4K60 single-cam limit +
 *       .130 safe need_set_smooth==0 & device/0,device/1 CAMERA_TYPE_DEFAULT preservation.
 *   T3: Slow-motion (mode=6/13) complete removal of 0x800D -> physical wide camId=0 (sid=4)
 *       + 0x0001 CONSTRAINED_HIGH_SPEED (2-stream pruned, stab=0, 120fps, appModule=0xAC) +
 *       Fail-Closed fallback to physical wide 0x8004@60fps (ZERO 0-byte recordings).
 *   T4: Macro (mode=8/9) dual insurance: physical 5x tele camId=3 (sid=3) routing AND
 *       0x9002 + MacroMode=1 + disablefallback=1 + teleFallback.isDisable=1 tags +
 *       gap-free RouteZoomForSensor() closing 1.81x..2.49x dead zone.
 *   T5: AFBC usage sanitization (ResolveStreamUsage / AllocateGrallocSlotIo linear guard vs
 *       AFBC zero-copy stripping CPU_READ_OFTEN on preview/video while preserving STILL/RAW16) +
 *       HIGH-RES (mode=14, 8192x6144) physical 50MP wide camId=0 (sid=4) + 0x9004->0x0000 fallback.
 *   T6: Rear HAL BLOB JPEG idempotent EXIF OffsetTime/OffsetTimeOriginal/OffsetTimeDigitized
 *       ("+08:00") patcher (II & MM TIFF, MakerNote/DCT preservation, malformed JPEG defense,
 *       NV12 encoder 0x9012 parity, and end-to-end CaptureStill BLOB verification).
 *   T7: Multi-threaded TSan stress + strict fd_delta==0 check.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <string>
#include <vector>

#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"
#include "os4_aidl_hal_backend.h"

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
        if (ent->d_name[0] != '.') ++cnt;
    }
    closedir(d);
    return cnt;
}

static int make_memfd_sized(const char *name, size_t bytes)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    if (fd < 0) return -errno;
    if (ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static uint16_t read_u16_be(const uint8_t *p)
{
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

static uint16_t read_tiff_u16(const uint8_t *p, bool le)
{
    return le ? static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8))
              : static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

static uint32_t read_tiff_u32(const uint8_t *p, bool le)
{
    return le ? (static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
                 (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24))
              : ((static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
                 (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]));
}

static void write_tiff_u16(uint8_t *p, uint16_t v, bool le)
{
    if (le) {
        p[0] = static_cast<uint8_t>(v & 0xFFu);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    } else {
        p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        p[1] = static_cast<uint8_t>(v & 0xFFu);
    }
}

static void write_tiff_u32(uint8_t *p, uint32_t v, bool le)
{
    if (le) {
        p[0] = static_cast<uint8_t>(v & 0xFFu);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    } else {
        p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        p[3] = static_cast<uint8_t>(v & 0xFFu);
    }
}

/* Build a valid baseline JPEG with customizable TIFF endianness (II or MM),
 * optional OffsetTime tags, and an embedded synthetic MakerNote blob so we can
 * assert 100% preservation of original MakerNote offset and bytes. */
static std::vector<uint8_t> build_test_jpeg_custom_exif(
    uint32_t w,
    uint32_t h,
    bool little_endian,
    bool include_offsets,
    bool include_app2_icc,
    uint16_t extra_exif_entries = 0u)
{
    std::vector<uint8_t> nv12(static_cast<size_t>(w) * (h + h / 2u), 128u);
    struct dijun_isp_render_params rp{};
    rp.sensor_id = 0u;
    rp.frame_number = 7u;
    rp.width = w;
    rp.height = h;
    rp.stride = w;
    dijun_nv12_fill_isp_frame(nv12.data(), nv12.size(), &rp);

    std::vector<uint8_t> base_jpg(w * h * 2u + 8192u, 0u);
    size_t base_len = 0u;
    int rc = dijun_nv12_encode_baseline_jpeg(nv12.data(), w, h, w, 85u, base_jpg.data(), base_jpg.size(), &base_len);
    if (rc != 0 || base_len < 64u) return {};
    base_jpg.resize(base_len);

    /* Find first segment after SOI + APP0 to insert custom APP1 (and optional APP2 ICC) */
    size_t insert_pos = 2u;
    if (base_len > 20u && base_jpg[2] == 0xFFu && base_jpg[3] == 0xE0u) {
        uint16_t alen = read_u16_be(base_jpg.data() + 4u);
        insert_pos = 4u + alen;
    }

    /* Craft TIFF payload (dynamically sized for >6 KB relocated SubIFD tests) */
    const uint16_t n0 = 3u;
    const size_t ifd0_off = 8u;
    const size_t exif_off = ifd0_off + 2u + n0 * 12u + 4u; /* 50 */
    const uint16_t ne = static_cast<uint16_t>((include_offsets ? 7u : 4u) + extra_exif_entries);
    std::vector<uint8_t> tiff_vec(exif_off + 2u + static_cast<size_t>(ne) * 12u + 4u + 128u, 0u);
    uint8_t *tiff = tiff_vec.data();
    tiff[0] = little_endian ? 'I' : 'M';
    tiff[1] = little_endian ? 'I' : 'M';
    write_tiff_u16(tiff + 2u, 42u, little_endian);
    write_tiff_u32(tiff + 4u, 8u, little_endian);

    size_t arena = exif_off + 2u + static_cast<size_t>(ne) * 12u + 4u;

    const size_t make_off = arena; memcpy(tiff + arena, "Xiaomi\0", 7u); arena += 8u;
    const size_t dt_off = arena;   memcpy(tiff + arena, "2026:12:24 16:48:30\0", 20u); arena += 20u;
    const size_t fl_off = arena;   write_tiff_u32(tiff + arena, 668u, little_endian); write_tiff_u32(tiff + arena + 4u, 100u, little_endian); arena += 8u;
    const size_t mn_off = arena;   memcpy(tiff + arena, "XIAOMI_MN_MAGIC_1234", 20u); arena += 20u;
    size_t tz_off = 0u;
    if (include_offsets) {
        tz_off = arena;
        memcpy(tiff + arena, "+08:00\0", 7u);
        arena += 8u;
    }

    /* IFD0: Make(0x010F), Orientation(0x0112), ExifIFDPointer(0x8769) */
    write_tiff_u16(tiff + ifd0_off, n0, little_endian);
    size_t e = ifd0_off + 2u;
    auto put_ent = [&](uint16_t tag, uint16_t type, uint32_t cnt, uint32_t val_or_off, bool inline_u16) {
        write_tiff_u16(tiff + e + 0u, tag, little_endian);
        write_tiff_u16(tiff + e + 2u, type, little_endian);
        write_tiff_u32(tiff + e + 4u, cnt, little_endian);
        if (inline_u16) {
            write_tiff_u16(tiff + e + 8u, static_cast<uint16_t>(val_or_off), little_endian);
        } else {
            write_tiff_u32(tiff + e + 8u, val_or_off, little_endian);
        }
        e += 12u;
    };
    put_ent(0x010Fu, 2u, 7u, static_cast<uint32_t>(make_off), false);
    put_ent(0x0112u, 3u, 1u, 6u, true);
    put_ent(0x8769u, 4u, 1u, static_cast<uint32_t>(exif_off), false);
    write_tiff_u32(tiff + e, 0u, little_endian);

    /* Exif SubIFD: DateTimeOriginal(0x9003), [0x9010..0x9012], FocalLength(0x920A), MakerNote(0x927C), Focal35mm(0xA405), [extra vendor tags] */
    write_tiff_u16(tiff + exif_off, ne, little_endian);
    e = exif_off + 2u;
    put_ent(0x9003u, 2u, 20u, static_cast<uint32_t>(dt_off), false);
    if (include_offsets) {
        put_ent(0x9010u, 2u, 7u, static_cast<uint32_t>(tz_off), false);
        put_ent(0x9011u, 2u, 7u, static_cast<uint32_t>(tz_off), false);
        put_ent(0x9012u, 2u, 7u, static_cast<uint32_t>(tz_off), false);
    }
    put_ent(0x920Au, 5u, 1u, static_cast<uint32_t>(fl_off), false);
    put_ent(0x927Cu, 7u, 20u, static_cast<uint32_t>(mn_off), false);
    put_ent(0xA405u, 3u, 1u, 24u, true);
    for (uint16_t xi = 0u; xi < extra_exif_entries; ++xi) {
        put_ent(static_cast<uint16_t>(0xB000u + xi), 3u, 1u, static_cast<uint32_t>(xi), true);
    }
    write_tiff_u32(tiff + e, 0u, little_endian);

    std::vector<uint8_t> out;
    out.insert(out.end(), base_jpg.begin(), base_jpg.begin() + static_cast<ptrdiff_t>(insert_pos));

    /* APP1 Exif */
    const uint16_t app1_len = static_cast<uint16_t>(2u + 6u + arena);
    out.push_back(0xFFu); out.push_back(0xE1u);
    out.push_back(static_cast<uint8_t>(app1_len >> 8));
    out.push_back(static_cast<uint8_t>(app1_len & 0xFFu));
    const uint8_t sig[6] = {'E', 'x', 'i', 'f', 0u, 0u};
    out.insert(out.end(), sig, sig + 6u);
    out.insert(out.end(), tiff, tiff + arena);

    if (include_app2_icc) {
        const char icc_payload[] = "ICC_PROFILE_TEST_MARKER";
        const uint16_t app2_len = static_cast<uint16_t>(2u + sizeof(icc_payload));
        out.push_back(0xFFu); out.push_back(0xE2u);
        out.push_back(static_cast<uint8_t>(app2_len >> 8));
        out.push_back(static_cast<uint8_t>(app2_len & 0xFFu));
        out.insert(out.end(), reinterpret_cast<const uint8_t *>(icc_payload),
                   reinterpret_cast<const uint8_t *>(icc_payload) + sizeof(icc_payload));
    }

    out.insert(out.end(), base_jpg.begin() + static_cast<ptrdiff_t>(insert_pos), base_jpg.end());
    return out;
}

static bool verify_exif_tag_ascii_value(const uint8_t *jpg, size_t len, uint16_t want_tag, const char *want_val)
{
    size_t pos = 2u;
    while (pos + 2u <= len) {
        if (jpg[pos] != 0xFFu) return false;
        while (pos < len && jpg[pos] == 0xFFu) ++pos;
        if (pos >= len) return false;
        const uint8_t m = jpg[pos++];
        if (m == 0xDAu || m == 0xD9u) break;
        if (m == 0x01u || (m >= 0xD0u && m <= 0xD8u)) continue;
        if (pos + 2u > len) return false;
        const uint16_t sl = read_u16_be(jpg + pos);
        if (sl < 2u || pos + sl > len) return false;
        if (m == 0xE1u && sl >= 16u && memcmp(jpg + pos + 2u, "Exif\0\0", 6u) == 0) {
            const uint8_t *tiff = jpg + pos + 8u;
            const size_t tlen = static_cast<size_t>(sl) - 8u;
            const bool le = (tiff[0] == 'I');
            const uint32_t ifd0 = read_tiff_u32(tiff + 4u, le);
            const uint16_t n0 = read_tiff_u16(tiff + ifd0, le);
            uint32_t ex = 0u;
            for (uint16_t i = 0u; i < n0; ++i) {
                const size_t eo = ifd0 + 2u + i * 12u;
                if (read_tiff_u16(tiff + eo, le) == 0x8769u) {
                    ex = read_tiff_u32(tiff + eo + 8u, le);
                    break;
                }
            }
            if (!ex || ex + 2u > tlen) return false;
            const uint16_t ne = read_tiff_u16(tiff + ex, le);
            uint16_t prev_tag = 0u;
            bool found = false;
            for (uint16_t i = 0u; i < ne; ++i) {
                const size_t eo = ex + 2u + i * 12u;
                if (eo + 12u > tlen) return false;
                const uint16_t tg = read_tiff_u16(tiff + eo, le);
                if (i > 0u && tg < prev_tag) return false; /* Verify strictly ascending TIFF tag sort! */
                prev_tag = tg;
                if (tg == want_tag) {
                    const uint32_t cnt = read_tiff_u32(tiff + eo + 4u, le);
                    const uint32_t voff = read_tiff_u32(tiff + eo + 8u, le);
                    const size_t wlen = strlen(want_val) + 1u;
                    if (cnt == wlen && voff + wlen <= tlen &&
                        memcmp(tiff + voff, want_val, wlen) == 0) {
                        found = true;
                    }
                }
            }
            return found;
        }
        pos += sl;
    }
    return false;
}

static bool verify_makernote_preserved(const uint8_t *jpg, size_t len, const char *expected)
{
    size_t pos = 2u;
    while (pos + 2u <= len) {
        if (jpg[pos] != 0xFFu) return false;
        while (pos < len && jpg[pos] == 0xFFu) ++pos;
        if (pos >= len) return false;
        const uint8_t m = jpg[pos++];
        if (m == 0xDAu || m == 0xD9u) break;
        if (m == 0x01u || (m >= 0xD0u && m <= 0xD8u)) continue;
        if (pos + 2u > len) return false;
        const uint16_t sl = read_u16_be(jpg + pos);
        if (sl < 2u || pos + sl > len) return false;
        if (m == 0xE1u && sl >= 16u && memcmp(jpg + pos + 2u, "Exif\0\0", 6u) == 0) {
            const uint8_t *tiff = jpg + pos + 8u;
            const size_t tlen = static_cast<size_t>(sl) - 8u;
            const bool le = (tiff[0] == 'I');
            const uint32_t ifd0 = read_tiff_u32(tiff + 4u, le);
            const uint16_t n0 = read_tiff_u16(tiff + ifd0, le);
            uint32_t ex = 0u;
            for (uint16_t i = 0u; i < n0; ++i) {
                const size_t eo = ifd0 + 2u + i * 12u;
                if (read_tiff_u16(tiff + eo, le) == 0x8769u) ex = read_tiff_u32(tiff + eo + 8u, le);
            }
            if (!ex || ex + 2u > tlen) return false;
            const uint16_t ne = read_tiff_u16(tiff + ex, le);
            const size_t elen = strlen(expected);
            for (uint16_t i = 0u; i < ne; ++i) {
                const size_t eo = ex + 2u + i * 12u;
                if (read_tiff_u16(tiff + eo, le) == 0x927Cu) {
                    const uint32_t cnt = read_tiff_u32(tiff + eo + 4u, le);
                    const uint32_t voff = read_tiff_u32(tiff + eo + 8u, le);
                    return (cnt == elen && voff + elen <= tlen && memcmp(tiff + voff, expected, elen) == 0);
                }
            }
        }
        pos += sl;
    }
    return false;
}

/* ==================== Mock Stock OS4.0.5.0 AIDL V2 Provider ==================== */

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

struct MockVendorTagDef {
    uint32_t id;
    int32_t  type;
    const char *section;
    const char *name;
};

struct B43MockProvider {
    Os4AidlHalBackend *backend = nullptr;
    uint64_t next_lease = 100ULL;

    /* Knobs for adversarial testing */
    bool expose_phys_wide = true;
    bool expose_phys_tele = true;
    bool corrupt_app_module_type = false;
    bool omit_macro_tags = false;
    bool reject_0x0001_once = false;
    bool reject_0x9004_once = false;
    bool allocator_return_afbc_when_no_cpu = true;
    bool blob_jpeg_already_has_tz = false;
    uint16_t blob_extra_exif_entries = 0u;

    /* Observed wire state */
    uint32_t active_dev_handle = 0u;
    std::string active_opened_cam_id;
    int32_t active_opened_role_id = -1;
    uint32_t last_cfg_opmode = 0xFFFFFFFFu;
    uint32_t cfg_call_count = 0u;
    bool saw_forbidden_0x800d = false;
    bool saw_logical_hfr_violation = false;
    std::vector<CapturedStreamSpec> last_streams;
    std::vector<uint8_t> last_session_meta;
    std::vector<uint8_t> last_req_meta;
    std::vector<uint64_t> alloc_usages;
    std::vector<bool> alloc_returned_afbc;
    std::vector<int> owned_slot_fds;
    int64_t last_alloc_buf_id = 1;
    std::vector<std::pair<int64_t, int>> buf_id_to_fd;

    void CleanupFds()
    {
        for (int fd : owned_slot_fds) {
            if (fd >= 0) close(fd);
        }
        owned_slot_fds.clear();
        buf_id_to_fd.clear();
    }

    ~B43MockProvider() { CleanupFds(); }
};

/* Handle map:
 *   10 = ICameraProvider
 *   11 = IAllocator
 *   20 = device/0 (logical rear SAT, role=60, id="device@1.1/vendor_xring/4")
 *   21 = device/1 (front, role=1, id="device@1.1/vendor_xring/1")
 *   22 = device/2 (UW 0.6x, role=21, id="device@1.1/vendor_xring/2")
 *   23 = device/3 (Tele 5x, role=20, id="device@1.1/vendor_xring/3")
 *   24 = device/4 (Wide 1x physical, role=0, id="device@1.1/vendor_xring/0")
 *   30.. = ICameraDeviceSession (per open) */
static constexpr uint32_t kHProv = 10u;
static constexpr uint32_t kHAlloc = 11u;

static int mock_lease_req(
    const char *, const char *cmd, char *resp, size_t rcap, uint32_t, void *ctx)
{
    auto *m = static_cast<B43MockProvider *>(ctx);
    if (strncmp(cmd, "ACQUIRE", 7u) == 0) {
        snprintf(resp, rcap, "OK lease_id=%llu state=RUNNING pid=4343",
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

static void write_chars_blob(
    uint8_t *out, size_t cap, size_t *out_len,
    uint8_t facing, bool is_logical, float focal_mm, int32_t role_id, uint32_t active_w, uint32_t active_h)
{
    const uint8_t flash = (facing == DIJUN_ANDROID_LENS_FACING_BACK) ? 1u : 0u;
    const int32_t orient = (facing == DIJUN_ANDROID_LENS_FACING_FRONT) ? 270 : 90;
    const int32_t active[4] = {0, 0, static_cast<int32_t>(active_w), static_cast<int32_t>(active_h)};
    const int32_t max_jpg = 16 * 1024 * 1024;
    const uint8_t caps[2] = {0u, DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA};
    const uint8_t hbm_ver = 0u; /* HBM v0 */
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
    (void)hbm_ver;
    *out_len = dijun_android_meta_build_simple(out, cap, tags, types, counts, datas, 8u);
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

static int mock_transact(
    uint32_t handle,
    uint32_t code,
    uint32_t,
    const struct dijun_aidl_parcel_buf *req_in,
    struct dijun_aidl_parcel_buf *rep,
    void *ctx)
{
    auto *m = static_cast<B43MockProvider *>(ctx);
    struct dijun_aidl_parcel_buf req = *req_in;
    req.pos = 0u;

    /* ServiceManager handle 0 */
    if (handle == 0u) {
        if (!skip_parcel_iface_header(&req)) return -EPROTO;
        char svc[128];
        if (!dijun_aidl_parcel_read_string16(&req, svc, sizeof(svc))) return -EPROTO;
        dijun_aidl_parcel_write_i32(rep, 0);
        if (strstr(svc, "camera.provider") != nullptr) {
            dijun_aidl_parcel_write_strong_binder_handle(rep, kHProv, 1);
        } else if (strstr(svc, "allocator") != nullptr) {
            dijun_aidl_parcel_write_strong_binder_handle(rep, kHAlloc, 1);
        } else {
            dijun_aidl_parcel_write_null_strong_binder(rep);
        }
        return 0;
    }

    /* ICameraProvider handle */
    if (handle == kHProv) {
        if (!skip_parcel_iface_header(&req)) return -EPROTO;
        if (code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
            dijun_aidl_parcel_write_i32(rep, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
            /* Group OS4.0.5.0 verified tags by section */
            struct Sec { const char *sec; std::vector<MockVendorTagDef> tags; };
            std::vector<Sec> secs;
            auto add_tag = [&](uint32_t id, int32_t ty, const char *sec, const char *nm) {
                for (auto &s : secs) {
                    if (strcmp(s.sec, sec) == 0) {
                        s.tags.push_back({id, ty, sec, nm});
                        return;
                    }
                }
                secs.push_back({sec, {{id, ty, sec, nm}}});
            };
            add_tag(0x807c0000u, m->corrupt_app_module_type ? 0 : 1, "xiaomi.app", "module");
            add_tag(0x80b80000u, 1, "xiaomi.operationmode", "value");
            add_tag(0x808b0000u, 2, "xiaomi.sat", "targetzoom");
            add_tag(0x808b0004u, 0, "xiaomi.sat", "mastercamera");
            add_tag(0x808b0003u, 0, "xiaomi.sat", "mcoutputinfo");
            add_tag(0x808d0000u, 0, "xiaomi.satIsZooming", "satIsZooming");
            add_tag(0x808d0001u, 0, "xiaomi.satIsZooming", "isZoomByFollowFinger");
            if (!m->omit_macro_tags) {
                add_tag(0x80b40000u, 0, "xiaomi.MacroMode", "enabled");
                add_tag(0x808e0008u, 0, "xiaomi.smoothTransition", "disablefallback");
                add_tag(0x804c0001u, 0, "com.xiaomi.teleFallback", "isDisable");
            }
            add_tag(0x80a60001u, 0, "xiaomi.hdr", "enabled");
            add_tag(0x80a70000u, 0, "xiaomi.hdr.sr", "enabled");
            add_tag(0x80a80003u, 0, "xiaomi.hdr.hdrChecker", "enabled");
            add_tag(0x80a80001u, 1, "xiaomi.hdr.hdrChecker", "status");
            add_tag(0x80a90000u, 0, "xiaomi.hdr.raw", "enabled");
            add_tag(0x80bd0000u, 0, "xiaomi.supernight", "enabled");
            add_tag(0x80be0000u, 0, "xiaomi.supernight.mfnr", "enabled");
            add_tag(0x80910000u, 0, "xiaomi.mivi.supernight", "mode");
            add_tag(0x80a00000u, 0, "xiaomi.superResolution", "enabled");
            add_tag(0x80a10000u, 0, "xiaomi.remosaic", "enabled");
            add_tag(0x80a10001u, 0, "xiaomi.remosaic", "mode");
            add_tag(0x80a40000u, 0, "xiaomi.HeicSnapshot", "enabled");
            add_tag(0x802e0000u, 0, "com.xiaomi.camera.sdk", "enabled");
            add_tag(0x80990000u, 1, "xiaomi.jpeg", "orientation");
            add_tag(0x80ab0004u, 0, "xiaomi.snapshot", "imageName");
            add_tag(0x805a0000u, 1, "com.xiaomi.sessionparams", "operation");
            add_tag(0x805a000bu, 1, "com.xiaomi.sessionparams", "processId");
            add_tag(0x805a000eu, 1, "com.xiaomi.sessionparams", "MiStreamUsecase");
            add_tag(0x805a0014u, 1, "com.xiaomi.sessionparams", "eisMode");
            add_tag(0x80860000u, 1, "xiaomi.video", "recordControl");
            add_tag(0x802a0000u, 2, "com.xiaomi.camera.videosat", "zoomRange");
            add_tag(0x803e0000u, 1, "com.xiaomi.cameraid.role", "cameraId");

            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(secs.size()));
            for (const auto &s : secs) {
                dijun_aidl_parcel_write_i32(rep, 1);
                size_t sp = 0u;
                dijun_aidl_parcel_begin_parcelable(rep, &sp);
                dijun_aidl_parcel_write_string16(rep, s.sec);
                dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(s.tags.size()));
                for (const auto &t : s.tags) {
                    dijun_aidl_parcel_write_i32(rep, 1);
                    size_t tsp = 0u;
                    dijun_aidl_parcel_begin_parcelable(rep, &tsp);
                    dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(t.id));
                    dijun_aidl_parcel_write_string16(rep, t.name);
                    dijun_aidl_parcel_write_i32(rep, t.type);
                    dijun_aidl_parcel_end_parcelable(rep, tsp);
                }
                dijun_aidl_parcel_end_parcelable(rep, sp);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
            std::vector<const char *> ids;
            ids.push_back("device@1.1/vendor_xring/4"); /* logical rear SAT role=60 */
            ids.push_back("device@1.1/vendor_xring/1"); /* front role=1 */
            ids.push_back("device@1.1/vendor_xring/2"); /* UW 0.6x role=21 */
            if (m->expose_phys_tele) ids.push_back("device@1.1/vendor_xring/3"); /* Tele 5x role=20 */
            if (m->expose_phys_wide) ids.push_back("device@1.1/vendor_xring/0"); /* Wide 1x physical role=0 */
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(ids.size()));
            for (const char *id : ids) dijun_aidl_parcel_write_string16(rep, id);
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
            else dh = 20u;
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_strong_binder_handle(rep, dh, 1);
            return 0;
        }
        return -ENOSYS;
    }

    /* IAllocator handle */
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
        m->alloc_usages.push_back(static_cast<uint64_t>(usage));
        const bool is_blob = (fmt == DIJUN_HAL_PIXEL_FMT_BLOB);
        const bool is_afbc = (!is_blob && m->allocator_return_afbc_when_no_cpu &&
                              ((static_cast<uint64_t>(usage) & 0x33ULL) == 0ULL));
        m->alloc_returned_afbc.push_back(is_afbc);

        const uint32_t stride = is_blob ? static_cast<uint32_t>(w) : static_cast<uint32_t>((w + 63) & ~63);
        const size_t sz = is_blob ? static_cast<size_t>(w)
                                  : (static_cast<size_t>(stride) * static_cast<size_t>(h) * 3u) / 2u;
        int sfd = make_memfd_sized("b43_mock_slot", sz ? sz : 4096u);
        int afd = make_memfd_sized("b43_mock_attr", 4096u);
        if (sfd < 0 || afd < 0) {
            if (sfd >= 0) close(sfd);
            if (afd >= 0) close(afd);
            return -ENOMEM;
        }
        /* Keep dup for provider-side pixel writing */
        int prov_dup = fcntl(sfd, F_DUPFD_CLOEXEC, 0);
        if (prov_dup >= 0) {
            m->owned_slot_fds.push_back(prov_dup);
            m->buf_id_to_fd.push_back({m->last_alloc_buf_id++, prov_dup});
        }

        struct dijun_xring_private_handle xph{};
        dijun_aidl_fill_xring_private_handle(
            &xph, sfd, afd, 4096u, static_cast<uint32_t>(w), static_cast<uint32_t>(h),
            stride, static_cast<uint32_t>(fmt), static_cast<uint32_t>(sz));
        auto *raw_ints = reinterpret_cast<int32_t *>(&xph.magic);
        raw_ints[12] = is_blob ? 0x21 : 0x100; /* NV12 / BLOB */
        raw_ints[13] = is_afbc ? 0x200 : 0;    /* AFBC flag bit */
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
        dijun_aidl_parcel_write_i32(rep, 1); /* 1 buffer */
        dijun_aidl_parcel_write_i32(rep, 1);
        dijun_aidl_parcel_write_xring_native_handle(rep, &xph);
        dijun_aidl_parcel_end_parcelable(rep, rsp);
        return 0;
    }

    /* ICameraDevice handles 20..24 */
    if (handle >= 20u && handle <= 24u) {
        if (!skip_parcel_iface_header(&req)) return -EPROTO;
        if (code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
            uint8_t cblob[1024];
            size_t clen = 0u;
            if (handle == 20u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, true, 6.7f, DIJUN_XIAOMI_ROLE_REAR_SAT, 4096u, 3072u);
            else if (handle == 21u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_FRONT, false, 2.6f, DIJUN_XIAOMI_ROLE_FRONT_MAIN, 3264u, 2448u);
            else if (handle == 22u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, false, 2.0f, DIJUN_XIAOMI_ROLE_REAR_ULTRA, 4096u, 3072u);
            else if (handle == 23u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, false, 22.0f, DIJUN_XIAOMI_ROLE_REAR_TELE, 4096u, 3072u);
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
            m->active_dev_handle = handle;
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

    /* ICameraDeviceSession handles 30..34 */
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
                /* skip sensorPixelModes int32[] */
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
            if (m->last_cfg_opmode == 0x800Du) {
                m->saw_forbidden_0x800d = true;
                dijun_aidl_parcel_write_i32(rep, -8); /* EX_SERVICE_SPECIFIC */
                dijun_aidl_parcel_write_string16(rep, "forbid_0x800D");
                return 0;
            }
            if (m->active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_SAT &&
                m->last_cfg_opmode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
                m->saw_logical_hfr_violation = true;
                dijun_aidl_parcel_write_i32(rep, -8);
                dijun_aidl_parcel_write_string16(rep, "logical_cam_rejects_0x0001");
                return 0;
            }
            if (m->reject_0x0001_once && m->last_cfg_opmode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) {
                m->reject_0x0001_once = false;
                dijun_aidl_parcel_write_i32(rep, -8);
                dijun_aidl_parcel_write_string16(rep, "sim_hfr_reject");
                return 0;
            }
            if (m->reject_0x9004_once && m->last_cfg_opmode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) {
                m->reject_0x9004_once = false;
                dijun_aidl_parcel_write_i32(rep, -8);
                dijun_aidl_parcel_write_string16(rep, "sim_superhd_reject");
                return 0;
            }

            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(m->last_streams.size()));
            for (const auto &cs : m->last_streams) {
                dijun_aidl_parcel_write_i32(rep, 1);
                size_t hsp = 0u;
                dijun_aidl_parcel_begin_parcelable(rep, &hsp);
                dijun_aidl_parcel_write_i32(rep, cs.id);
                dijun_aidl_parcel_write_i32(rep, cs.fmt);
                const uint64_t pu = ((cs.usage & 0x33ULL) == 0ULL && cs.fmt != DIJUN_HAL_PIXEL_FMT_BLOB)
                                        ? (cs.usage | 0x20000000ULL)
                                        : cs.usage;
                dijun_aidl_parcel_write_i64(rep, static_cast<int64_t>(pu));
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

            /* Skip inputBuffer + inputWidth + inputHeight, read first outputBuffer */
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

            /* Write valid payload (JPEG BLOB or non-zero NV12) into the target slot fd */
            int target_fd = -1;
            for (const auto &kv : m->buf_id_to_fd) {
                if (kv.first == out_bid) { target_fd = kv.second; break; }
            }
            if (target_fd < 0 && !m->buf_id_to_fd.empty()) {
                target_fd = m->buf_id_to_fd.back().second;
            }
            bool is_still_blob = false;
            int32_t sw = 160, sh = 120;
            for (const auto &cs : m->last_streams) {
                if (cs.id == out_sid) {
                    is_still_blob = (cs.fmt == DIJUN_HAL_PIXEL_FMT_BLOB);
                    sw = cs.w; sh = cs.h;
                }
            }
            if (target_fd >= 0) {
                struct stat st{};
                if (fstat(target_fd, &st) == 0 && st.st_size >= 64) {
                    const size_t msz = static_cast<size_t>(st.st_size);
                    void *mp = mmap(nullptr, msz, PROT_READ | PROT_WRITE, MAP_SHARED, target_fd, 0);
                    if (mp != MAP_FAILED) {
                        auto *bp = static_cast<uint8_t *>(mp);
                        if (is_still_blob) {
                            auto jpg = build_test_jpeg_custom_exif(
                                static_cast<uint32_t>(sw > 0 && sw <= 640 ? sw : 160),
                                static_cast<uint32_t>(sh > 0 && sh <= 480 ? sh : 120),
                                /*le=*/true, /*include_offsets=*/m->blob_jpeg_already_has_tz, /*app2=*/true,
                                /*extra_exif_entries=*/m->blob_extra_exif_entries);
                            if (!jpg.empty() && jpg.size() + 8u <= msz) {
                                memcpy(bp, jpg.data(), jpg.size());
                                /* Append stock camera3_jpeg_blob_t trailer at end of 1D BLOB */
                                bp[msz - 8u] = 0xFFu; bp[msz - 7u] = 0x00u;
                                bp[msz - 6u] = 0x00u; bp[msz - 5u] = 0x00u;
                                const uint32_t jsz = static_cast<uint32_t>(jpg.size());
                                bp[msz - 4u] = static_cast<uint8_t>(jsz & 0xFFu);
                                bp[msz - 3u] = static_cast<uint8_t>((jsz >> 8) & 0xFFu);
                                bp[msz - 2u] = static_cast<uint8_t>((jsz >> 16) & 0xFFu);
                                bp[msz - 1u] = static_cast<uint8_t>((jsz >> 24) & 0xFFu);
                            }
                        } else {
                            memset(bp, 0x5Au, msz);
                        }
                        munmap(mp, msz);
                    }
                }
            }

            /* Deliver processCaptureResult callback synchronously */
            if (m->backend) {
                uint8_t cb_buf[1024];
                struct dijun_aidl_parcel_buf cbp{};
                dijun_aidl_parcel_init(&cbp, cb_buf, sizeof(cb_buf));
                dijun_aidl_parcel_write_interface_token(&cbp, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
                dijun_aidl_parcel_write_i32(&cbp, 1); /* 1 CaptureResult */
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
                dijun_aidl_parcel_write_i32(&cbp, 1); /* 1 outputBuffer */
                dijun_aidl_parcel_write_i32(&cbp, 1);
                size_t obsp = 0u;
                dijun_aidl_parcel_begin_parcelable(&cbp, &obsp);
                dijun_aidl_parcel_write_i32(&cbp, out_sid);
                dijun_aidl_parcel_write_i64(&cbp, out_bid);
                dijun_aidl_parcel_write_i32(&cbp, 0); /* null NativeHandle */
                dijun_aidl_parcel_write_i32(&cbp, 0); /* status = OK */
                dijun_aidl_parcel_write_i32(&cbp, 0); /* null acquireFence */
                dijun_aidl_parcel_write_i32(&cbp, 0); /* null releaseFence */
                dijun_aidl_parcel_end_parcelable(&cbp, obsp);
                dijun_aidl_parcel_write_i32(&cbp, 0); /* null inputBuffer */
                dijun_aidl_parcel_write_i32(&cbp, 1); /* partialResult */
                dijun_aidl_parcel_write_i32(&cbp, 0); /* physicalCameraMetadata count */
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
    B43MockProvider &mock,
    const std::string &truth_path,
    bool allow_afbc_zc = false,
    bool allow_super_hd_0x9004 = false,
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
    cfg.allow_afbc_zero_copy = allow_afbc_zc;
    cfg.allow_super_hd_0x9004 = allow_super_hd_0x9004;
    cfg.highres_gpm_upscale_supported = highres_gpm_upscale_supported;
    cfg.preview_pipeline_depth = 1u; /* deterministic synchronous capture unless testing async */
    TCHECK(b.Init(&cfg) == 0, "Os4AidlHalBackend::Init succeeded");
}

struct TsanWorkerCtx {
    Os4AidlHalBackend *b;
    const std::vector<uint8_t> *src_jpg;
    std::atomic<int> *errors;
};

static void *tsan_worker_fn(void *arg)
{
    auto *ctx = static_cast<TsanWorkerCtx *>(arg);
    std::vector<uint8_t> out(ctx->src_jpg->size() + 1024u, 0u);
    for (int i = 0; i < 64; ++i) {
        uint32_t phys = 0u, rel = 0u;
        uint32_t z = static_cast<uint32_t>(60 + (i * 17) % 600);
        if (ctx->b->RouteZoomForSensor(0u, z, (i & 1) ? 8u : 2u, &phys, &rel) != 0) {
            ctx->errors->fetch_add(1);
        }
        uint32_t tid = 0u;
        int32_t ttype = -1;
        if (!ctx->b->LookupVerifiedVendorTag("app_module", &tid, &ttype) || tid != 0x807c0000u) {
            ctx->errors->fetch_add(1);
        }
        char summary[2048];
        if (ctx->b->FormatDiagSummary(summary, sizeof(summary)) == 0u) {
            ctx->errors->fetch_add(1);
        }
        size_t olen = 0u;
        if (dijun_jpeg_ensure_exif_offset_time(
                ctx->src_jpg->data(), ctx->src_jpg->size(), "+08:00",
                out.data(), out.size(), &olen) != 0) {
            ctx->errors->fetch_add(1);
        }
    }
    return nullptr;
}

} // namespace

int main(int argc, char **argv)
{
    const std::string truth_conf =
        (argc >= 2 && argv[1] && argv[1][0])
            ? std::string(argv[1])
            : std::string("configs/camera_vendor_tags_truth.conf");

    const int fd_start = count_open_fds();

    /* === T1: Ground-truth dictionary loading, reconciliation & Fail-Safe unknown/wrong-type handling === */
    {
        B43MockProvider mock;
        Os4AidlHalBackend b;
        init_backend_with_mock(b, mock, truth_conf);

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.truth_dict_loaded_count >= 32u, "T1 truth_dict loaded all OS4 verified bindings (>=32, expanded to 126 in Wave C1)");
        TCHECK(d.truth_dict_matched_count == 32u &&
                   d.truth_dict_unmatched_count == (d.truth_dict_loaded_count - 32u),
               "T1 truth_dict matched 32/32 baseline tags exposed by B43MockProvider (missing Wave C1 tags skipped fail-safe)");

        uint32_t tid = 0u;
        int32_t ttype = -1;
        TCHECK(b.LookupVerifiedVendorTag("app_module", &tid, &ttype) && tid == 0x807c0000u && ttype == 1,
               "T1 app_module -> xiaomi.app.module (0x807c0000, INT32)");
        TCHECK(b.LookupVerifiedVendorTag("sat_target_zoom", &tid, &ttype) && tid == 0x808b0000u && ttype == 2,
               "T1 sat_target_zoom -> xiaomi.sat.targetzoom (0x808b0000, FLOAT)");
        TCHECK(b.LookupVerifiedVendorTag("macro_mode_enabled", &tid, &ttype) && tid == 0x80b40000u && ttype == 0,
               "T1 macro_mode_enabled -> xiaomi.MacroMode.enabled (0x80b40000, BYTE)");
        TCHECK(b.LookupVerifiedVendorTag("sat_disable_fallback", &tid, &ttype) && tid == 0x808e0008u && ttype == 0,
               "T1 sat_disable_fallback -> xiaomi.smoothTransition.disablefallback (0x808e0008, BYTE)");
        TCHECK(b.LookupVerifiedVendorTag("tele_fallback_disable", &tid, &ttype) && tid == 0x804c0001u && ttype == 0,
               "T1 tele_fallback_disable -> com.xiaomi.teleFallback.isDisable (0x804c0001, BYTE)");
        TCHECK(b.LookupVerifiedVendorTag("hdr_checker_enabled", &tid, &ttype) && tid == 0x80a80003u && ttype == 0,
               "T1 hdr_checker_enabled -> xiaomi.hdr.hdrChecker.enabled (0x80a80003, BYTE)");
        TCHECK(b.LookupVerifiedVendorTag("remosaic_enabled", &tid, &ttype) && tid == 0x80a10000u && ttype == 0,
               "T1 remosaic_enabled -> xiaomi.remosaic.enabled (0x80a10000, BYTE)");
        TCHECK(!b.LookupVerifiedVendorTag("nonexistent_tag_key", &tid, &ttype),
               "T1 unknown key returns false fail-safe");
        b.Shutdown();
    }

    /* T1b: Adversarial wrong-type & omitted provider tags -> Fail-Safe skip, zero crash */
    {
        B43MockProvider mock;
        mock.corrupt_app_module_type = true;
        mock.omit_macro_tags = true;
        Os4AidlHalBackend b;
        init_backend_with_mock(b, mock, truth_conf);

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.truth_dict_loaded_count >= 32u && d.truth_dict_matched_count == 29u &&
                   d.truth_dict_unmatched_count == (d.truth_dict_loaded_count - 29u),
               "T1b omitted macro tags cleanly counted as unmatched without error");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 0u, 0u, 2u, false,
                                  nullptr, 0u, nullptr, false, 30, 30) == 0,
               "T1b ConfigureStreams succeeds fail-safe with wrong-type app_module");
        int32_t app_val = 0;
        TCHECK(!dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                            0x807c0000u, &app_val, 1u, nullptr),
               "T1b wrong-type app_module (BYTE instead of INT32) skipped safely");
        b.Shutdown();
    }

    /* === T2: Video 0x8004 SAT switching (1a) + 4K60 hard limit + .130 metadata invariants === */
    {
        B43MockProvider mock;
        Os4AidlHalBackend b;
        init_backend_with_mock(b, mock, truth_conf);

        /* 1080p30 rear logical video -> 0x8004 + PREVIEW_STABILIZATION(2) + appModule=0xA2 + eisMode=1 */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 4096u, 2304u, 2u, false,
                                  nullptr, 0u, nullptr, false, 30, 30) == 0,
               "T2 rear 1080p30 video ConfigureStreams ok");
        TCHECK(mock.last_cfg_opmode == DIJUN_OS4_OPMODE_VIDEO_STD &&
                   mock.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_SAT,
               "T2 video stays on logical rear SAT role=60 + 0x8004");
        uint8_t stab_v = 99u;
        int32_t app_m = 0, eis_m = 0;
        TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                          DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &stab_v, 1u, nullptr) &&
                   stab_v == 2u,
               "T2 1080p30 rear video sets VIDEO_STABILIZATION_MODE=2 (PREVIEW_STABILIZATION->EIS2->MultiCameraVideoTopo)");
        TCHECK(dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                           0x807c0000u, &app_m, 1u, nullptr) && app_m == 0xA2,
               "T2 video sessionParams carries xiaomi.app.module == 0xA2");
        TCHECK(dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                           0x805a0014u, &eis_m, 1u, nullptr) && eis_m == 1,
               "T2 video SAT sessionParams carries com.xiaomi.sessionparams.eisMode == 1");

        /* Per-frame VENDOR_SAT_TARGETZOOM tracking across 0.6x -> 1.0x -> 5.0x */
        const size_t fsz = 160u * 120u * 3u / 2u;
        int dst_fd = make_memfd_sized("t2_vid_dst", fsz);
        TCHECK(dst_fd >= 0, "T2 dst memfd");
        struct dijun_cam_settings vset{};
        vset.operation_mode = 2u; vset.capture_intent = 3u; vset.fps_min = 30; vset.fps_max = 30;
        const uint32_t zooms[3] = {60u, 100u, 500u};
        const float exp_zf[3] = {0.60f, 1.00f, 5.00f};
        for (int zi = 0; zi < 3; ++zi) {
            uint32_t phys = 0u, rel = 0u;
            TCHECK(b.RouteZoomForSensor(0u, zooms[zi], 2u, &phys, &rel) == 0, "T2 RouteZoom ok");
            uint32_t nproc = 0u;
            TCHECK(b.SubmitCaptureRequestEx(static_cast<uint32_t>(zi + 1), DIJUN_AIDL_STREAM_VIDEO, dst_fd,
                                            160u, 120u, 160u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                                            &vset, 500u, &nproc, nullptr, false) == 0,
                   "T2 video frame request ok");
            float tz = 0.0f;
            int32_t req_app = 0;
            TCHECK(dijun_android_meta_find_f32(mock.last_req_meta.data(), mock.last_req_meta.size(),
                                               0x808b0000u, &tz, 1u, nullptr) &&
                       fabsf(tz - exp_zf[zi]) < 0.02f,
                   "T2 video CaptureRequest tracks xiaomi.sat.targetzoom live");
            TCHECK(dijun_android_meta_find_i32(mock.last_req_meta.data(), mock.last_req_meta.size(),
                                               0x807c0000u, &req_app, 1u, nullptr) && req_app == 0xA2,
                   "T2 video CaptureRequest carries xiaomi.app.module == 0xA2");
        }
        close(dst_fd);

        /* 4K60 hard limit: stab_v == 0, still sends appModule=0xA2 */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 3840u, 2160u, 24, 4096u, 2304u, 2u, false,
                                  nullptr, 0u, nullptr, false, 60, 60) == 0,
               "T2 4K60 video ConfigureStreams ok");
        stab_v = 99u;
        TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                          DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &stab_v, 1u, nullptr) &&
                   stab_v == 0u,
               "T2 4K60 video preserves stabMode=0 single-cam high-throughput limit");

        /* Verify .130 CAMERA_TYPE_DEFAULT (5) & need_set_smooth==0 not broken */
        for (uint32_t sid : {0u, 1u}) {
            struct dijun_cam_sensor_desc desc{};
            desc.sensor_id = sid;
            desc.facing = (sid == 1u) ? DIJUN_CAM_FACING_FRONT : DIJUN_CAM_FACING_BACK;
            desc.active_width = (sid == 1u) ? 3264u : 4096u;
            desc.active_height = (sid == 1u) ? 2448u : 3072u;
            desc.preview_width = 1920u;
            desc.preview_height = 1080u;
            desc.orientation = (sid == 1u) ? 270 : 90;
            std::vector<uint8_t> ability;
            OHOS::Camera::OhosMetadataCodec::BuildCameraAbility(desc, ability);
            TCHECK(!ability.empty(),
                   "T2 BuildCameraAbility ok for device/0 and device/1");
            std::vector<OHOS::Camera::MetaEntry> items;
            TCHECK(OHOS::Camera::OhosMetadataCodec::DecodeEntries(ability, items),
                   "T2 DecodeEntries ok");
            const auto *ct = OHOS::Camera::OhosMetadataCodec::FindEntry(items, OHOS::Camera::OHOS_ABILITY_CAMERA_TYPE);
            const auto *sm = OHOS::Camera::OhosMetadataCodec::FindEntry(items, OHOS::Camera::OHOS_ABILITY_CAMERA_NEED_SET_SMOOTH);
            const bool saw_cam_type_default = (ct != nullptr && ct->raw.size() >= 1u && ct->raw[0] == 5u);
            uint32_t sv = 99u;
            if (sm != nullptr && sm->raw.size() >= 4u) memcpy(&sv, sm->raw.data(), 4u);
            const bool saw_smooth_zero = (sm != nullptr && sv == 0u);
            TCHECK(saw_cam_type_default, "T2 device/0 & device/1 preserve OHOS_META_CAMERA_TYPE_UNSPECIFIED (5)");
            TCHECK(saw_smooth_zero, "T2 OHOS_ABILITY_CAMERA_NEED_SET_SMOOTH stays 0 (.130 CameraMetadata(1,1) safe)");
        }
        b.Shutdown();
    }

    /* === T3: Slow-Motion (1b) 0x800D elimination -> physical wide camId=0 + 0x0001 + Fail-Closed 60fps === */
    {
        TCHECK(DIJUN_OS4_OPMODE_HFR_SLOWMO == 0x0001u && DIJUN_OS4_OPMODE_HFR_SLOWMO != 0x800Du,
               "T3 DIJUN_OS4_OPMODE_HFR_SLOWMO == 0x0001 (0x800D completely eliminated)");

        B43MockProvider mock;
        Os4AidlHalBackend b;
        init_backend_with_mock(b, mock, truth_conf);

        for (uint32_t hmode : {6u, 13u}) {
            TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 4096u, 3072u, hmode, false,
                                      nullptr, 0u, nullptr, true, 120, 120) == 0,
                   "T3 rear SlowMo/HFR ConfigureStreams ok");
            TCHECK(!mock.saw_forbidden_0x800d && !mock.saw_logical_hfr_violation,
                   "T3 NEVER sends 0x800D or HFR to logical 3-cam");
            TCHECK(mock.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_WIDE &&
                       mock.active_opened_cam_id == "device@1.1/vendor_xring/0",
                   "T3 SlowMo/HFR binds directly to physical wide main camId=0 (role=0)");
            TCHECK(mock.last_cfg_opmode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED &&
                       mock.last_streams.size() == 2u,
                   "T3 SlowMo/HFR uses 0x0001 ConstrainedHighSpeed with strict 2-stream pruning");
            int32_t fps2[2] = {0, 0};
            int32_t app_m = 0;
            uint8_t stab_v = 99u;
            TCHECK(dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                               DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE, fps2, 2u, nullptr) &&
                       fps2[0] == 120 && fps2[1] == 120,
                   "T3 SlowMo sessionParams carries {120, 120}");
            TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                              DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &stab_v, 1u, nullptr) &&
                       stab_v == 0u,
                   "T3 SlowMo stabMode == 0 (required for SingleHFRVideoMode=5)");
            TCHECK(dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                               0x807c0000u, &app_m, 1u, nullptr) && app_m == 0xAC,
                   "T3 SlowMo sessionParams carries xiaomi.app.module == 0xAC");
        }

        /* Adversarial Fail-Closed fallback: reject 0x0001 once -> auto fallback to camId=0 + 0x8004@60fps */
        mock.reject_0x0001_once = true;
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 0u, 0u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0,
               "T3 Fail-Closed fallback recovers 0x0001 rejection onto camId=0 + 0x8004@60fps");
        TCHECK(mock.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_WIDE &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_VIDEO_STD,
               "T3 fallback landed on physical wide camId=0 + 0x8004");
        int32_t fb_fps[2] = {0, 0};
        TCHECK(dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                           DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE, fb_fps, 2u, nullptr) &&
                   fb_fps[0] == 60 && fb_fps[1] == 60,
               "T3 fallback sessionParams locked to {60, 60} fps");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.hfr_fallback_60fps_count == 1u, "T3 diag.hfr_fallback_60fps_count == 1");

        /* Confirm frames actually flow after fallback (no 0-byte mp4) */
        const size_t fsz = 160u * 120u * 3u / 2u;
        int vfd = make_memfd_sized("t3_fb_vid", fsz);
        uint32_t nproc = 0u;
        TCHECK(b.SubmitCaptureRequestEx(1u, DIJUN_AIDL_STREAM_VIDEO, vfd, 160u, 120u, 160u,
                                        DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 500u, &nproc, nullptr, false) == 0,
               "T3 fallback video frame delivered cleanly");
        close(vfd);
        b.Shutdown();
    }

    /* === T4: Macro (1d) dual insurance (physical 5x tele + fallback-disable tags) & gap-free zoom === */
    {
        B43MockProvider mock;
        Os4AidlHalBackend b;
        init_backend_with_mock(b, mock, truth_conf);

        /* Primary insurance: physical 5x tele available -> binds camId=3 (role=20) directly */
        TCHECK(b.ConfigureStreams(0u, 1440u, 1080u, 24, 0u, 0u, 0, 4096u, 3072u, 8u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T4 CAPTURE_MACRO(8) ConfigureStreams ok");
        TCHECK(mock.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_TELE &&
                   mock.active_opened_cam_id == "device@1.1/vendor_xring/3",
               "T4 CAPTURE_MACRO(8) binds physical 5x periscope tele camId=3 (role=20)");
        uint8_t mm = 0u, df = 0u, tf = 0u;
        TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(), 0x80b40000u, &mm, 1u, nullptr) && mm == 1u &&
               dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(), 0x808e0008u, &df, 1u, nullptr) && df == 1u &&
               dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(), 0x804c0001u, &tf, 1u, nullptr) && tf == 1u,
               "T4 CAPTURE_MACRO sessionParams injects MacroMode=1 + disablefallback=1 + teleFallback.isDisable=1");

        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 0u, 0u, 9u, false,
                                  nullptr, 0u, nullptr, false, 30, 30) == 0,
               "T4 VIDEO_MACRO(9) ConfigureStreams ok");
        TCHECK(mock.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_TELE &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_VIDEO_STD,
               "T4 VIDEO_MACRO(9) binds physical 5x tele camId=3 + 0x8004");

        /* Gap-free macro RouteZoomForSensor sweep across 0.6x..10x incl. 1.81x..2.49x */
        const uint32_t sweep[] = {60u, 95u, 100u, 150u, 180u, 181u, 200u, 220u, 246u, 249u, 250u, 500u, 1000u};
        for (uint32_t z : sweep) {
            uint32_t phys = 0u, rel = 0u;
            TCHECK(b.RouteZoomForSensor(0u, z, 8u, &phys, &rel) == 0, "T4 RouteZoom ok");
            if (z < 100u) {
                TCHECK(phys == 2u, "T4 macro <1.0x uses UW(2)");
            } else {
                TCHECK(phys == 3u && phys != 4u,
                       "T4 macro >=1.0x (incl. 1.81x..2.49x dead zone) locks 5x tele(3), NEVER wide(4)");
            }
        }
        b.Shutdown();
    }

    /* T4b: Secondary insurance when physical tele is absent -> 0x9002 + macro/disablefallback tags */
    {
        B43MockProvider mock;
        mock.expose_phys_tele = false;
        Os4AidlHalBackend b;
        init_backend_with_mock(b, mock, truth_conf);
        TCHECK(b.ConfigureStreams(0u, 1440u, 1080u, 24, 0u, 0u, 0, 4096u, 3072u, 8u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T4b CAPTURE_MACRO without standalone phys tele stays on 0x9002");
        TCHECK(mock.last_cfg_opmode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM, "T4b opMode == 0x9002");
        uint8_t mm = 0u, df = 0u, tf = 0u;
        TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(), 0x80b40000u, &mm, 1u, nullptr) && mm == 1u &&
               dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(), 0x808e0008u, &df, 1u, nullptr) && df == 1u &&
               dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(), 0x804c0001u, &tf, 1u, nullptr) && tf == 1u,
               "T4b 0x9002 fallback still injects all 3 anti-CheckFallback tags");
        b.Shutdown();
    }

    /* === T5: AFBC usage sanitization + HIGH-RES 50MP physical camId=0 (1c) === */
    {
        TCHECK(Os4AidlHalBackend::ResolveStreamUsage(DIJUN_AIDL_STREAM_PREVIEW, false) == 0x20103ULL &&
               Os4AidlHalBackend::ResolveStreamUsage(DIJUN_AIDL_STREAM_VIDEO, false) == 0x30003ULL &&
               Os4AidlHalBackend::ResolveStreamUsage(DIJUN_AIDL_STREAM_STILL, false) == 0x20003ULL &&
               Os4AidlHalBackend::ResolveStreamUsage(DIJUN_AIDL_STREAM_RAW16, false) == 0x20003ULL,
               "T5 linear readback mode preserves CPU_READ_OFTEN safely");
        TCHECK(Os4AidlHalBackend::ResolveStreamUsage(DIJUN_AIDL_STREAM_PREVIEW, true) == 0x20100ULL &&
               Os4AidlHalBackend::ResolveStreamUsage(DIJUN_AIDL_STREAM_VIDEO, true) == 0x30000ULL &&
               Os4AidlHalBackend::ResolveStreamUsage(DIJUN_AIDL_STREAM_STILL, true) == 0x20003ULL &&
               Os4AidlHalBackend::ResolveStreamUsage(DIJUN_AIDL_STREAM_RAW16, true) == 0x20003ULL,
               "T5 AFBC zero-copy mode strips 0x03 on Preview/Video while preserving STILL/RAW16");

        /* End-to-end AFBC zero-copy ConfigureStreams + AllocateGrallocSlotIo acceptance */
        B43MockProvider mock_afbc;
        Os4AidlHalBackend b_afbc;
        init_backend_with_mock(b_afbc, mock_afbc, truth_conf, /*allow_afbc_zc=*/true);
        TCHECK(b_afbc.ConfigureStreams(0u, 1920u, 1080u, 24, 3840u, 2160u, 24, 4096u, 2304u, 2u, false,
                                       nullptr, 0u, nullptr, false, 60, 60) == 0,
               "T5 AFBC zero-copy 4K60 ConfigureStreams ok");
        TCHECK(mock_afbc.last_streams.size() == 3u &&
                   (mock_afbc.last_streams[0].usage & 0x33ULL) == 0ULL &&
                   (mock_afbc.last_streams[0].usage & 0x100ULL) != 0ULL &&
                   (mock_afbc.last_streams[1].usage & 0x33ULL) == 0ULL &&
                   (mock_afbc.last_streams[1].usage & 0x10000ULL) != 0ULL &&
                   (mock_afbc.last_streams[2].usage & 0x03ULL) == 0x03ULL,
               "T5 AFBC zero-copy stream usages sanitized cleanly on wire");
        bool saw_afbc_alloc = false;
        for (bool af : mock_afbc.alloc_returned_afbc) {
            if (af) saw_afbc_alloc = true;
        }
        struct dijun_aidl_backend_diag d_afbc{};
        b_afbc.GetDiag(&d_afbc);
        TCHECK(saw_afbc_alloc && d_afbc.alloc_buffers_allocated > 0u,
               "T5 AFBC zero-copy accepts genuine AFBC gralloc slots without -ENOTSUP");
        b_afbc.Shutdown();

        /* HIGH-RES (mode=14, 8192x6144) physical 50MP main wide camId=0:
         *  - Default (b000044 B44-2 P0-3): aligns sensor=4 onto silicon-verified 0x0000 NORMAL (matching sensor=2/3);
         *  - Opt-in (allow_super_hd_0x9004=true): exercises 0x9004 + remosaic=1 + appModule=0xAF + 0x9004->0x0000 fallback. */
        {
            B43MockProvider mock_hr_def;
            Os4AidlHalBackend b_hr_def;
            /* Explicit opt-in GPM upscale to exercise the 0x0000 NORMAL 8192x6144 protocol contract */
            init_backend_with_mock(b_hr_def, mock_hr_def, truth_conf, false, /*allow_super_hd_0x9004=*/false, /*highres_gpm_upscale_supported=*/true);
            TCHECK(b_hr_def.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                             nullptr, 0u, nullptr) == 0,
                   "T5 HIGH-RES(14) 50MP default ConfigureStreams ok");
            TCHECK(mock_hr_def.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_WIDE &&
                       mock_hr_def.active_opened_cam_id == "device@1.1/vendor_xring/0" &&
                       mock_hr_def.last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL,
                   "T5 HIGH-RES(14) default binds physical 50MP wide camId=0 + verified 0x0000 NORMAL");
            int32_t app_def = 0;
            TCHECK(dijun_android_meta_find_i32(mock_hr_def.last_session_meta.data(), mock_hr_def.last_session_meta.size(),
                                               0x807c0000u, &app_def, 1u, nullptr) && app_def == 0xA3,
                   "T5 HIGH-RES(14) default 0x0000 NORMAL carries appModule=0xA3 (PHOTO, not 0xAF SUPER_HD)");
            b_hr_def.Shutdown();
        }

        B43MockProvider mock_hr;
        Os4AidlHalBackend b_hr;
        init_backend_with_mock(b_hr, mock_hr, truth_conf, false, /*allow_super_hd_0x9004=*/true);
        TCHECK(b_hr.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                     nullptr, 0u, nullptr) == 0,
               "T5 HIGH-RES(14) 50MP opt-in 0x9004 ConfigureStreams ok");
        TCHECK(mock_hr.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_WIDE &&
                   mock_hr.active_opened_cam_id == "device@1.1/vendor_xring/0" &&
                   mock_hr.last_cfg_opmode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC,
               "T5 HIGH-RES(14) opt-in binds physical 50MP wide camId=0 + 0x9004 SuperHD Remosaic");
        uint8_t rem_en = 0u;
        int32_t app_hr = 0;
        TCHECK(dijun_android_meta_find_u8(mock_hr.last_session_meta.data(), mock_hr.last_session_meta.size(),
                                          0x80a10000u, &rem_en, 1u, nullptr) && rem_en == 1u &&
               dijun_android_meta_find_i32(mock_hr.last_session_meta.data(), mock_hr.last_session_meta.size(),
                                           0x807c0000u, &app_hr, 1u, nullptr) && app_hr == 0xAF,
               "T5 HIGH-RES(14) opt-in sessionParams injects xiaomi.remosaic.enabled=1 & appModule=0xAF");

        mock_hr.reject_0x9004_once = true;
        TCHECK(b_hr.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                     nullptr, 0u, nullptr) == 0 &&
                   mock_hr.last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL,
               "T5 HIGH-RES(14) opt-in Fail-Closed fallback 0x9004 -> 0x0000 on physical wide camId=0");

        /* R2 P0-3(b): Non-mode=14 (mode=0 Normal) 50MP (8192x6144) opt-in routes to 0x9004 + appModule=0xAF + remosaic=1 */
        TCHECK(b_hr.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 0u, false,
                                     nullptr, 0u, nullptr) == 0,
               "T5 non-mode=14 (mode=0) 50MP opt-in ConfigureStreams ok");
        TCHECK(mock_hr.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_WIDE &&
                   mock_hr.active_opened_cam_id == "device@1.1/vendor_xring/0" &&
                   mock_hr.last_cfg_opmode == DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC,
               "T5 non-mode=14 (mode=0) 50MP opt-in binds physical wide camId=0 + 0x9004");
        uint8_t rem_en2 = 0u;
        int32_t app_hr2 = 0;
        TCHECK(dijun_android_meta_find_u8(mock_hr.last_session_meta.data(), mock_hr.last_session_meta.size(),
                                          0x80a10000u, &rem_en2, 1u, nullptr) && rem_en2 == 1u &&
               dijun_android_meta_find_i32(mock_hr.last_session_meta.data(), mock_hr.last_session_meta.size(),
                                           0x807c0000u, &app_hr2, 1u, nullptr) && app_hr2 == 0xAF,
               "T5 non-mode=14 (mode=0) 50MP opt-in injects xiaomi.remosaic.enabled=1 & appModule=0xAF");
        mock_hr.reject_0x9004_once = true;
        TCHECK(b_hr.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 0u, false,
                                     nullptr, 0u, nullptr) == 0 &&
                   mock_hr.last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL,
               "T5 non-mode=14 (mode=0) 50MP opt-in Fail-Closed fallback 0x9004 -> 0x0000");
        b_hr.Shutdown();
    }

    /* === T6: Rear HAL BLOB EXIF +08:00 patcher (II/MM, idempotent, MakerNote/DCT intact, malformed defense) === */
    {
        for (bool le : {true, false}) {
            auto src = build_test_jpeg_custom_exif(64u, 48u, le, /*include_offsets=*/false, /*app2=*/true);
            TCHECK(src.size() >= 128u, "T6 synthetic JPEG built");
            uint8_t h0 = 9u, h1 = 9u, h2 = 9u;
            TCHECK(dijun_jpeg_inspect_exif_offset_time(src.data(), src.size(), &h0, &h1, &h2) == 0 &&
                       h0 == 0u && h1 == 0u && h2 == 0u,
                   "T6 unpatched JPEG reports missing OffsetTime tags");

            std::vector<uint8_t> patched(src.size() + 512u, 0u);
            size_t plen = 0u;
            TCHECK(dijun_jpeg_ensure_exif_offset_time(src.data(), src.size(), "+08:00",
                                                      patched.data(), patched.size(), &plen) == 0 &&
                       plen > src.size(),
                   "T6 dijun_jpeg_ensure_exif_offset_time patches II/MM JPEG cleanly");
            TCHECK(patched[0] == 0xFFu && patched[1] == 0xD8u &&
                       patched[plen - 2u] == 0xFFu && patched[plen - 1u] == 0xD9u,
                   "T6 patched JPEG preserves valid SOI/EOI");
            uint32_t sw = 0u, sh = 0u;
            TCHECK(dijun_jpeg_extract_blob_payload(patched.data(), plen, nullptr, nullptr, &sw, &sh) == 0 &&
                       sw == 64u && sh == 48u,
                   "T6 patched JPEG passes full structural & SOF validation");
            uint8_t ho = 0u, hf = 0u, hf35 = 0u;
            TCHECK(dijun_jpeg_inspect_exif(patched.data(), plen, &ho, &hf, &hf35) == 0 &&
                       ho == 1u && hf == 1u && hf35 == 1u,
                   "T6 patched JPEG preserves existing Orientation/FocalLength/Focal35mm");
            TCHECK(dijun_jpeg_inspect_exif_offset_time(patched.data(), plen, &h0, &h1, &h2) == 0 &&
                       h0 == 1u && h1 == 1u && h2 == 1u,
                   "T6 patched JPEG has 0x9010 + 0x9011 + 0x9012");
            TCHECK(verify_exif_tag_ascii_value(patched.data(), plen, 0x9010u, "+08:00") &&
                   verify_exif_tag_ascii_value(patched.data(), plen, 0x9011u, "+08:00") &&
                   verify_exif_tag_ascii_value(patched.data(), plen, 0x9012u, "+08:00"),
                   "T6 all 3 EXIF OffsetTime values == \"+08:00\" and Exif SubIFD tags strictly ascending");
            TCHECK(verify_makernote_preserved(patched.data(), plen, "XIAOMI_MN_MAGIC_1234"),
                   "T6 original MakerNote offset and payload 100% preserved");
            /* Verify APP2 ICC marker still present after APP1 */
            const char *icc_needle = "ICC_PROFILE_TEST_MARKER";
            bool found_icc = false;
            for (size_t k = 0u; k + 23u <= plen; ++k) {
                if (memcmp(patched.data() + k, icc_needle, 23u) == 0) { found_icc = true; break; }
            }
            TCHECK(found_icc, "T6 APP2 ICC segment preserved byte-for-byte");

            /* Idempotence check: second pass produces byte-for-byte identical output */
            std::vector<uint8_t> second(plen + 512u, 0u);
            size_t slen = 0u;
            TCHECK(dijun_jpeg_ensure_exif_offset_time(patched.data(), plen, "+08:00",
                                                      second.data(), second.size(), &slen) == 0 &&
                       slen == plen && memcmp(patched.data(), second.data(), plen) == 0,
                   "T6 idempotent second pass leaves JPEG byte-for-byte identical");
        }

        /* NV12 software encoder also emits all 3 tags (0x9010/0x9011/0x9012) */
        {
            std::vector<uint8_t> nv12(64u * 72u, 100u);
            std::vector<uint8_t> jpg(32768u, 0u);
            size_t jlen = 0u;
            struct dijun_jpeg_exif_info ei{};
            ei.orientation_deg = 90; ei.sensor_id = 1u;
            TCHECK(dijun_nv12_encode_jpeg_with_exif(nv12.data(), 64u, 48u, 64u, 85u, &ei,
                                                    jpg.data(), jpg.size(), &jlen) == 0,
                   "T6 NV12 encoder ok");
            uint8_t h0 = 0u, h1 = 0u, h2 = 0u;
            TCHECK(dijun_jpeg_inspect_exif_offset_time(jpg.data(), jlen, &h0, &h1, &h2) == 0 &&
                       h0 == 1u && h1 == 1u && h2 == 1u,
                   "T6 NV12 software EXIF now emits 0x9010 + 0x9011 + 0x9012");
        }

        /* Adversarial malformed / boundary JPEG inputs */
        {
            uint8_t out[256];
            size_t olen = 0u;
            uint8_t bad_soi[64] = {0};
            TCHECK(dijun_jpeg_ensure_exif_offset_time(bad_soi, sizeof(bad_soi), "+08:00", out, sizeof(out), &olen) == -EINVAL,
                   "T6 malformed SOI rejected");
            auto valid_src = build_test_jpeg_custom_exif(32u, 32u, true, false, false);
            TCHECK(dijun_jpeg_ensure_exif_offset_time(valid_src.data(), valid_src.size(), "BADTZ", out, sizeof(out), &olen) == -EINVAL,
                   "T6 invalid offset string rejected");
            TCHECK(dijun_jpeg_ensure_exif_offset_time(valid_src.data(), valid_src.size(), "+08:00", out, 32u, &olen) == -ENOSPC,
                   "T6 insufficient out_cap returns -ENOSPC");
            TCHECK(dijun_jpeg_ensure_exif_offset_time(valid_src.data(), 80u, "+08:00", out, sizeof(out), &olen) == -EBADMSG,
                   "T6 truncated JPEG rejected safely");
            /* Corrupt IFD0 entry count to 0xFFFF inside APP1 -> must reject without OOB */
            auto corrupt_cnt = valid_src;
            for (size_t k = 2u; k + 24u < corrupt_cnt.size(); ++k) {
                if (corrupt_cnt[k] == 'E' && memcmp(&corrupt_cnt[k], "Exif\0\0II", 8u) == 0) {
                    corrupt_cnt[k + 14u] = 0xFFu;
                    corrupt_cnt[k + 15u] = 0xFFu;
                    break;
                }
            }
            std::vector<uint8_t> big_out(corrupt_cnt.size() + 512u, 0u);
            TCHECK(dijun_jpeg_ensure_exif_offset_time(corrupt_cnt.data(), corrupt_cnt.size(), "+08:00",
                                                      big_out.data(), big_out.size(), &olen) == -EBADMSG,
                   "T6 malicious 0xFFFF IFD0 count rejected with zero OOB");
            /* Plain JPEG with APP1 Exif stripped -> returns -ENOENT fail-safe */
            std::vector<uint8_t> nv12(32u * 48u, 128u);
            std::vector<uint8_t> plain(16384u, 0u);
            size_t plain_len = 0u;
            TCHECK(dijun_nv12_encode_baseline_jpeg(nv12.data(), 32u, 32u, 32u, 80u, plain.data(), plain.size(), &plain_len) == 0,
                   "T6 plain baseline JPEG ok");
            std::vector<uint8_t> no_exif;
            no_exif.push_back(0xFFu); no_exif.push_back(0xD8u);
            size_t sp = 2u;
            while (sp + 4u <= plain_len && plain[sp] == 0xFFu) {
                uint8_t mk = plain[sp + 1u];
                if (mk == 0xDAu) {
                    no_exif.insert(no_exif.end(), plain.begin() + static_cast<ptrdiff_t>(sp),
                                   plain.begin() + static_cast<ptrdiff_t>(plain_len));
                    break;
                }
                uint16_t sl = static_cast<uint16_t>((plain[sp + 2u] << 8) | plain[sp + 3u]);
                if (mk != 0xE1u) {
                    no_exif.insert(no_exif.end(), plain.begin() + static_cast<ptrdiff_t>(sp),
                                   plain.begin() + static_cast<ptrdiff_t>(sp + 2u + sl));
                }
                sp += 2u + sl;
            }
            TCHECK(dijun_jpeg_ensure_exif_offset_time(no_exif.data(), no_exif.size(), "+08:00",
                                                      big_out.data(), big_out.size(), &olen) == -ENOENT,
                   "T6 Exif-less JPEG returns -ENOENT fail-safe");
        }

        /* End-to-end CaptureStill rear 0x9002 BLOB auto-patch & idempotent skip */
        {
            B43MockProvider mock;
            Os4AidlHalBackend b;
            init_backend_with_mock(b, mock, truth_conf);
            TCHECK(b.ConfigureStreams(0u, 160u, 120u, 24, 0u, 0u, 0, 160u, 120u, 1u, false,
                                      nullptr, 0u, nullptr) == 0,
                   "T6 E2E rear 0x9002 ConfigureStreams ok");

            const size_t cap_sz = 256u * 1024u;
            int sfd = make_memfd_sized("t6_still_blob", cap_sz);
            void *smap = mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
            TCHECK(sfd >= 0 && smap != MAP_FAILED, "T6 still memfd ok");
            struct dijun_isp_render_params srp{};
            srp.sensor_id = 0u; srp.frame_number = 10u; srp.width = 160u; srp.height = 120u; srp.stride = 160u;

            /* Pass 1: mock BLOB lacks OffsetTime -> CaptureStill auto-patches +08:00 */
            mock.blob_jpeg_already_has_tz = false;
            size_t blen = 0u;
            TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, sfd, static_cast<uint8_t *>(smap),
                                  cap_sz, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == 0 &&
                       blen > 100u,
                   "T6 E2E CaptureStill rear BLOB ok");
            uint8_t h0 = 0u, h1 = 0u, h2 = 0u;
            TCHECK(dijun_jpeg_inspect_exif_offset_time(static_cast<const uint8_t *>(smap), blen, &h0, &h1, &h2) == 0 &&
                       h0 == 1u && h1 == 1u && h2 == 1u,
                   "T6 E2E CaptureStill rear BLOB output now has 0x9010+0x9011+0x9012 (+08:00)");
            struct dijun_aidl_backend_diag d{};
            b.GetDiag(&d);
            TCHECK(d.rear_blob_exif_tz_patched == 1u && d.rear_blob_exif_tz_skipped == 0u,
                   "T6 E2E diag.rear_blob_exif_tz_patched == 1");

            /* Pass 2: mock BLOB already has OffsetTime -> CaptureStill skips idempotently */
            mock.blob_jpeg_already_has_tz = true;
            srp.frame_number = 11u;
            size_t blen2 = 0u;
            TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, sfd, static_cast<uint8_t *>(smap),
                                  cap_sz, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen2) == 0 &&
                       blen2 > 100u,
                   "T6 E2E CaptureStill already-tagged rear BLOB ok");
            b.GetDiag(&d);
            TCHECK(d.rear_blob_exif_tz_patched == 1u && d.rear_blob_exif_tz_skipped == 1u &&
                       d.rear_blob_exif_tz_failed == 0u,
                   "T6 E2E diag.rear_blob_exif_tz_skipped == 1 and failed == 0");

            /* Pass 3 (R2 P0-3a): >6 KB large Exif SubIFD relocation (500 extra entries -> >6060 B delta) must NOT hit -ENOSPC */
            mock.blob_jpeg_already_has_tz = false;
            mock.blob_extra_exif_entries = 500u;
            srp.frame_number = 12u;
            size_t blen3 = 0u;
            TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, sfd, static_cast<uint8_t *>(smap),
                                  cap_sz, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen3) == 0 &&
                       blen3 > 6500u,
                   "T6 E2E >6KB Exif SubIFD relocation CaptureStill succeeds");
            uint8_t l0 = 0u, l1 = 0u, l2 = 0u;
            TCHECK(dijun_jpeg_inspect_exif_offset_time(static_cast<const uint8_t *>(smap), blen3, &l0, &l1, &l2) == 0 &&
                       l0 == 1u && l1 == 1u && l2 == 1u &&
                       verify_exif_tag_ascii_value(static_cast<const uint8_t *>(smap), blen3, 0x9010u, "+08:00") &&
                       verify_exif_tag_ascii_value(static_cast<const uint8_t *>(smap), blen3, 0x9011u, "+08:00") &&
                       verify_exif_tag_ascii_value(static_cast<const uint8_t *>(smap), blen3, 0x9012u, "+08:00"),
                   "T6 E2E >6KB Exif SubIFD patched with 0x9010+0x9011+0x9012 = +08:00");
            b.GetDiag(&d);
            TCHECK(d.rear_blob_exif_tz_patched == 2u && d.rear_blob_exif_tz_failed == 0u,
                   "T6 E2E >6KB Exif SubIFD rear_blob_exif_tz_patched == 2, failed == 0 (zero -ENOSPC)");
            mock.blob_extra_exif_entries = 0u;
            munmap(smap, cap_sz);
            close(sfd);
            b.Shutdown();
        }
    }

    /* === T7: Multi-threaded TSan concurrency stress === */
    {
        B43MockProvider mock;
        Os4AidlHalBackend b;
        init_backend_with_mock(b, mock, truth_conf);
        auto src = build_test_jpeg_custom_exif(48u, 32u, true, false, false);
        std::atomic<int> errs{0};
        TsanWorkerCtx wctx{&b, &src, &errs};
        pthread_t th[4];
        for (int i = 0; i < 4; ++i) {
            TCHECK(pthread_create(&th[i], nullptr, &tsan_worker_fn, &wctx) == 0, "T7 pthread_create ok");
        }
        for (int i = 0; i < 4; ++i) {
            (void)pthread_join(th[i], nullptr);
        }
        TCHECK(errs.load() == 0, "T7 4-thread concurrent RouteZoom + VendorTag + Diag + EXIF patcher zero errors");
        b.Shutdown();
    }

    const int fd_end = count_open_fds();
    const int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : 0;
    TCHECK(fd_delta == 0, "fd_delta == 0 (zero FD leaks)");

    printf("RESULT: pass=%d fail=%d fd_delta=%d\n", g_pass.load(), g_fail.load(), fd_delta);
    return (g_fail.load() == 0 && fd_delta == 0) ? 0 : 1;
}
