/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * b000044 R7-1 Camera P0-2 + P0-3 Byte-Level Root-Cause Regression Suite
 *
 * Verifies deterministic fixes for both b000044 R6 live-silicon P0 crashes
 * while preserving zero regression on R6-verified 1080p60, 12MP 0x9002 BLOB,
 * b000043 4K30/1080p30 SAT, and +08:00 EXIF OffsetTime:
 *
 *   T1 (P0-2 Helpers): SanitizeVideoStreamDimsForXringIsp (2400x1352 -> 1920x1080,
 *                      unaligned dims, ultrawide, standard sizes preserved),
 *                      SanitizeVideoCaptureDimsForXringIsp (4096x3072 -> 4096x2304
 *                      when video_dims_sanitized=true, preserved when false),
 *                      ResolveVideoStabilizationSessionMode (mode=24 / sanitized /
 *                      non-std dims / >=60fps -> 0; mode=2 std 1080p30/4K30 -> 2).
 *   T2 (P0-2 E2E):     Exact R6 live trigger (mode=24, fps=[30,30], prev=2400x1352,
 *                      vid=2400x1352, cap=4096x3072) with adversarial AuxThreadPool_6
 *                      SIGSEGV trap + zero regression on 1080p60 & mode=2 4K30 SAT.
 *   T3 (P0-3 Helpers): ResolveBlobStillBufferSizeBytes (8192x6144 -> 75,669,504 B,
 *                      8160x6144 -> 75,374,592 B, 12MP -> 16 MiB, ceiling 80 MiB),
 *                      ResolveXiaomiAppModule (mode=14 + 0x0000 -> PHOTO 0xA3;
 *                      0x9004 -> SUPER_HD 0xAF), ShouldAttachCompanionPreviewForStill.
 *   T4 (P0-3 E2E):     Exact R6 live trigger (mode=14, 8192x6144, 0x0000 NORMAL) with
 *                      3 OS4 binary traps (appModule=175 trap, ImageEncSdk::encodeCommon
 *                      75,497,472 B / GetJpegBlobPlaneSize 75,665,440 B floor + system
 *                      heap non-CPA check, SingleCameraJpegTopo OnSelfCheckOutput
 *                      dual-output [STILL, PREVIEW] trap), exercised in BOTH non-HBM
 *                      and HBM requestStreamBuffers modes across 6 consecutive 50MP
 *                      shutters (proving zero HBM slot leak & zero FD leak) + 12MP
 *                      0x9002 SAT zero regression.
 *   T5 (TSan Stress):  4-thread concurrent helper + FormatDiagSummary stress + fd_delta=0.
 * ============================================================================ */

#include "os4_aidl_hal_backend.h"
#include "jpeg_encoder.h"

#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>
#include <vector>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001u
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
    int n = 0;
    while (struct dirent *de = readdir(d)) {
        if (de->d_name[0] == '.') continue;
        ++n;
    }
    closedir(d);
    return n;
}

int make_memfd_sized(const char *name, size_t sz)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    if (fd < 0) return -1;
    if (ftruncate(fd, static_cast<off_t>(sz)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool skip_parcel_iface_header(struct dijun_aidl_parcel_buf *p)
{
    int32_t sp = 0, wu = 0, hdr = 0;
    char desc[128];
    return dijun_aidl_parcel_read_i32(p, &sp) &&
           dijun_aidl_parcel_read_i32(p, &wu) &&
           dijun_aidl_parcel_read_i32(p, &hdr) &&
           dijun_aidl_parcel_read_string16(p, desc, sizeof(desc));
}

static bool read_camera_metadata_parcel(struct dijun_aidl_parcel_buf *p, std::vector<uint8_t> *out)
{
    size_t end_pos = 0u;
    if (!dijun_aidl_parcel_begin_read_parcelable(p, &end_pos)) return false;
    uint8_t tmp[4096];
    size_t n = 0u;
    bool ok = dijun_aidl_parcel_read_byte_array(p, tmp, sizeof(tmp), &n);
    if (!dijun_aidl_parcel_end_read_parcelable(p, end_pos) || !ok) return false;
    if (out) out->assign(tmp, tmp + n);
    return true;
}

static void write_chars_blob(
    uint8_t *out,
    size_t cap,
    size_t *out_len,
    uint8_t facing,
    bool is_logical,
    bool hbm_supported,
    float focal_mm,
    int32_t role_id,
    uint32_t act_w,
    uint32_t act_h,
    int32_t max_jpg)
{
    const int32_t orient = (facing == DIJUN_ANDROID_LENS_FACING_FRONT) ? 270 : 90;
    const uint8_t flash = (facing == DIJUN_ANDROID_LENS_FACING_BACK) ? 1u : 0u;
    const int32_t active[4] = {0, 0, static_cast<int32_t>(act_w), static_cast<int32_t>(act_h)};
    const uint8_t caps_logic[2] = {0u, DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA};
    const uint8_t caps_phys[1] = {0u};
    const uint8_t phys_ids[] = {'0', '\0', '2', '\0', '3', '\0'};
    const uint8_t hbm_ver = hbm_supported ? 0u : 1u;

    uint32_t tags[10] = {
        DIJUN_ANDROID_FLASH_INFO_AVAILABLE,
        DIJUN_ANDROID_JPEG_MAX_SIZE,
        DIJUN_ANDROID_LENS_FACING,
        DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS,
        DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES,
        DIJUN_ANDROID_SENSOR_ORIENTATION,
        DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE,
        DIJUN_ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION,
        DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS,
        0x80030000u, /* com.xiaomi.cameraid.role.cameraId */
    };
    uint8_t types[10] = {0u, 1u, 0u, 2u, 0u, 1u, 1u, 0u, 0u, 1u};
    uint32_t counts[10] = {1u, 1u, 1u, 1u, is_logical ? 2u : 1u, 1u, 4u, 1u, is_logical ? 6u : 0u, 1u};
    const void *datas[10] = {
        &flash, &max_jpg, &facing, &focal_mm,
        is_logical ? caps_logic : caps_phys,
        &orient, active, &hbm_ver, phys_ids, &role_id
    };
    if (!is_logical) {
        tags[8] = tags[9];
        types[8] = types[9];
        counts[8] = counts[9];
        datas[8] = datas[9];
    }
    *out_len = dijun_android_meta_build_simple(out, cap, tags, types, counts, datas, is_logical ? 10u : 9u);
}

static std::vector<uint8_t> build_test_jpeg_no_tz(uint32_t sof_w, uint32_t sof_h)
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
    for (size_t i = 2u; i + 9u < raw.size(); ) {
        if (raw[i] != 0xFFu) break;
        const uint8_t mk = raw[i + 1u];
        if (mk == 0xDAu) break;
        const uint16_t sl = static_cast<uint16_t>((static_cast<uint16_t>(raw[i + 2u]) << 8) | raw[i + 3u]);
        if (mk == 0xC0u && i + 9u <= raw.size()) {
            raw[i + 5u] = static_cast<uint8_t>((sof_h >> 8) & 0xFFu);
            raw[i + 6u] = static_cast<uint8_t>(sof_h & 0xFFu);
            raw[i + 7u] = static_cast<uint8_t>((sof_w >> 8) & 0xFFu);
            raw[i + 8u] = static_cast<uint8_t>(sof_w & 0xFFu);
            break;
        }
        i += 2u + sl;
    }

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
    push_u16(2u);
    push_u16(0x0112u); push_u16(3u); push_u32(1u); push_u32(6u);
    push_u16(0x8769u); push_u16(4u); push_u32(1u); push_u32(38u);
    push_u32(0u);
    push_u16(1u);
    push_u16(0x9003u); push_u16(2u); push_u32(20u); push_u32(56u);
    push_u32(0u);
    const char dt[20] = "2026:12:25 16:26:53";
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
    size_t sp = 2u;
    while (sp + 4u <= raw.size() && raw[sp] == 0xFFu) {
        const uint8_t mk = raw[sp + 1u];
        if (mk == 0xDAu) {
            out.insert(out.end(), raw.begin() + static_cast<ptrdiff_t>(sp), raw.end());
            break;
        }
        const uint16_t sl = static_cast<uint16_t>((static_cast<uint16_t>(raw[sp + 2u]) << 8) | raw[sp + 3u]);
        if (mk != 0xE1u) {
            out.insert(out.end(), raw.begin() + static_cast<ptrdiff_t>(sp),
                       raw.begin() + static_cast<ptrdiff_t>(sp + 2u + sl));
        }
        sp += 2u + sl;
    }
    return out;
}

struct CapturedStreamSpec {
    int32_t  id = 0;
    int32_t  w = 0;
    int32_t  h = 0;
    int32_t  fmt = 0;
    uint64_t usage = 0ULL;
    int32_t  ds = 0;
    int32_t  buf_size = 0;
    int64_t  use_case = 0LL;
};

struct CapturedAllocReq {
    int32_t  w = 0;
    int32_t  h = 0;
    int32_t  fmt = 0;
    uint64_t usage = 0ULL;
};

struct CapturedOutBuf {
    int32_t stream_id = 0;
    int64_t buffer_id = 0;
};

struct R7MockProvider {
    Os4AidlHalBackend *backend = nullptr;
    bool enable_hbm = false;
    bool arm_p02_aux_sigsegv_trap = false;
    bool arm_p03_edr_sigabrt_trap = false;
    int32_t wide_max_jpeg_size = 16 * 1024 * 1024;
    uint32_t blob_sof_w = 8192u;
    uint32_t blob_sof_h = 6144u;

    uint32_t saw_p02_trap_count = 0u;
    uint32_t saw_p03_trap_count = 0u;
    std::string p02_trap_reason;
    std::string p03_trap_reason;

    std::string active_opened_cam_id;
    int32_t active_opened_role_id = -1;
    uint32_t last_cfg_opmode = 0xFFFFu;
    std::vector<CapturedStreamSpec> last_streams;
    std::vector<uint8_t> last_session_meta;
    std::vector<uint8_t> last_req_meta;
    std::vector<CapturedAllocReq> alloc_reqs;
    std::vector<CapturedOutBuf> last_req_out_bufs;

    int64_t next_alloc_buf_id = 1LL;
    std::vector<int> owned_slot_fds;
    std::vector<std::pair<int64_t, int>> buf_id_to_fd;

    ~R7MockProvider()
    {
        for (int fd : owned_slot_fds) {
            if (fd >= 0) close(fd);
        }
    }
};

static int r7_mock_open(const char *, void *) { return 0; }
static void r7_mock_close(void *) {}
static int r7_mock_rel(uint32_t, void *) { return 0; }
static int r7_mock_pump(uint32_t, void *) { return 0; }

static int r7_mock_lease(const char *, const char *cmd, char *resp, size_t cap, uint32_t, void *)
{
    if (strncmp(cmd, "ACQUIRE", 7u) == 0) {
        snprintf(resp, cap, "OK lease_id=7771 provider_pid=55551\n");
    } else if (strncmp(cmd, "HEARTBEAT", 9u) == 0) {
        snprintf(resp, cap, "OK alive=1\n");
    } else {
        snprintf(resp, cap, "OK released=1\n");
    }
    return 0;
}

static bool write_hbm_request_parcel(
    struct dijun_aidl_parcel_buf *p,
    const std::vector<int32_t> &stream_ids)
{
    if (!dijun_aidl_parcel_write_interface_token(p, DIJUN_AIDL_DEV_CB_DESCRIPTOR)) return false;
    if (!dijun_aidl_parcel_write_i32(p, static_cast<int32_t>(stream_ids.size()))) return false;
    for (int32_t sid : stream_ids) {
        if (!dijun_aidl_parcel_write_i32(p, 1)) return false;
        size_t sp = 0u;
        if (!dijun_aidl_parcel_begin_parcelable(p, &sp) ||
            !dijun_aidl_parcel_write_i32(p, sid) ||
            !dijun_aidl_parcel_write_i32(p, 1) ||
            !dijun_aidl_parcel_end_parcelable(p, sp)) {
            return false;
        }
    }
    return dijun_aidl_parcel_write_i32(p, static_cast<int32_t>(stream_ids.size()));
}

static bool parse_hbm_reply_bids(
    struct dijun_aidl_parcel_buf *rep,
    std::vector<std::pair<int32_t, int64_t>> *out_sid_bids)
{
    rep->pos = 0u;
    int32_t exc = 0, serr = 0, req_status = -1, cnt = 0;
    if (!dijun_aidl_parcel_read_status_header(rep, &exc, &serr) || exc != 0) return false;
    if (!dijun_aidl_parcel_read_i32(rep, &req_status) || req_status != 0) return false;
    if (!dijun_aidl_parcel_read_i32(rep, &cnt) || cnt < 0 || cnt > 16) return false;
    for (int32_t i = 0; i < cnt; ++i) {
        int32_t pres = 0;
        if (!dijun_aidl_parcel_read_i32(rep, &pres) || !pres) return false;
        size_t sbr_end = 0u;
        int32_t sid = -1, union_pres = 0, union_tag = -1, sb_cnt = 0;
        if (!dijun_aidl_parcel_begin_read_parcelable(rep, &sbr_end) ||
            !dijun_aidl_parcel_read_i32(rep, &sid) ||
            !dijun_aidl_parcel_read_i32(rep, &union_pres) || union_pres == 0 ||
            !dijun_aidl_parcel_read_i32(rep, &union_tag) || union_tag != 1 ||
            !dijun_aidl_parcel_read_i32(rep, &sb_cnt) || sb_cnt < 1) {
            return false;
        }
        int32_t sb_pres = 0;
        size_t sb_end = 0u;
        int32_t b_sid = -1;
        int64_t b_id = 0LL;
        if (!dijun_aidl_parcel_read_i32(rep, &sb_pres) || !sb_pres ||
            !dijun_aidl_parcel_begin_read_parcelable(rep, &sb_end) ||
            !dijun_aidl_parcel_read_i32(rep, &b_sid) ||
            !dijun_aidl_parcel_read_i64(rep, &b_id) ||
            !dijun_aidl_parcel_end_read_parcelable(rep, sb_end) ||
            !dijun_aidl_parcel_end_read_parcelable(rep, sbr_end)) {
            return false;
        }
        out_sid_bids->push_back({b_sid, b_id});
    }
    return true;
}

static int r7_mock_transact(
    uint32_t handle,
    uint32_t code,
    uint32_t,
    const struct dijun_aidl_parcel_buf *req_in,
    struct dijun_aidl_parcel_buf *rep,
    void *ctx)
{
    auto *m = static_cast<R7MockProvider *>(ctx);
    struct dijun_aidl_parcel_buf req = *req_in;
    req.pos = 0u;

    if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
        if (!skip_parcel_iface_header(&req)) return -EPROTO;
        char svc[128];
        if (!dijun_aidl_parcel_read_string16(&req, svc, sizeof(svc))) return -EPROTO;
        dijun_aidl_parcel_write_i32(rep, 0);
        if (strstr(svc, "IAllocator")) {
            dijun_aidl_parcel_write_strong_binder_handle(rep, 11u, 1);
        } else if (strstr(svc, "IBGService")) {
            dijun_aidl_parcel_write_null_strong_binder(rep);
        } else {
            dijun_aidl_parcel_write_strong_binder_handle(rep, 10u, 1);
        }
        return 0;
    }

    if (handle == 10u) {
        if (!skip_parcel_iface_header(&req)) return -EPROTO;
        if (code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
            dijun_aidl_parcel_write_i32(rep, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
            struct Vt { uint32_t id; int32_t ty; const char *sec; const char *nm; };
            static const Vt kVts[] = {
                {0x80030000u, 1, "com.xiaomi.cameraid.role", "cameraId"},
                {0x802e0000u, 0, "com.xiaomi.camera.sdk", "enabled"},
                {0x805a0004u, 1, "com.xiaomi.sessionparams", "operation"},
                {0x805a0014u, 1, "com.xiaomi.sessionparams", "eisMode"},
                {0x807c0000u, 1, "xiaomi.app", "module"},
                {0x808b0000u, 2, "xiaomi.sat", "targetzoom"},
                {0x80a10000u, 0, "xiaomi.remosaic", "enabled"},
                {0x80a40000u, 0, "xiaomi.HeicSnapshot", "enabled"},
            };
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(sizeof(kVts) / sizeof(kVts[0])));
            for (const auto &v : kVts) {
                dijun_aidl_parcel_write_i32(rep, 1);
                size_t ssp = 0u;
                dijun_aidl_parcel_begin_parcelable(rep, &ssp);
                dijun_aidl_parcel_write_string16(rep, v.sec);
                dijun_aidl_parcel_write_i32(rep, 1);
                dijun_aidl_parcel_write_i32(rep, 1);
                size_t tsp = 0u;
                dijun_aidl_parcel_begin_parcelable(rep, &tsp);
                dijun_aidl_parcel_write_i32(rep, static_cast<int32_t>(v.id));
                dijun_aidl_parcel_write_string16(rep, v.nm);
                dijun_aidl_parcel_write_i32(rep, v.ty);
                dijun_aidl_parcel_end_parcelable(rep, tsp);
                dijun_aidl_parcel_end_parcelable(rep, ssp);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
            static const char *kIds[] = {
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
        return 0;
    }

    if (handle == 11u) {
        if (code == DIJUN_AIDL_TX_INTERFACE) {
            dijun_aidl_parcel_write_string16(rep, DIJUN_AIDL_ALLOCATOR_DESCRIPTOR);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_GET_IFACE_VERSION) {
            dijun_aidl_parcel_write_i32(rep, 0);
            dijun_aidl_parcel_write_i32(rep, 2);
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
        m->alloc_reqs.push_back({w, h, fmt, static_cast<uint64_t>(usage)});

        /* Emulate OS4 allocator-V2-xring.so contract: BLOB must have height==1 and non-protected
         * system heap usage (bit 14 / 0x4000 clear so xring_cpa 64 MiB cap is bypassed). */
        const bool is_blob = (fmt == DIJUN_HAL_PIXEL_FMT_BLOB);
        if (is_blob && (h != 1 || ((static_cast<uint64_t>(usage) & 0x4000ULL) != 0ULL))) {
            return -EINVAL;
        }
        const uint32_t stride = is_blob ? static_cast<uint32_t>(w) : static_cast<uint32_t>((w + 63) & ~63);
        const size_t raw_sz = is_blob ? static_cast<size_t>(w)
                                      : (static_cast<size_t>(stride) * static_cast<size_t>(h) * 3u) / 2u;
        const size_t cap_sz = is_blob ? (2u * 1024u * 1024u) : (4u * 1024u * 1024u);
        const size_t sz = (raw_sz > cap_sz) ? cap_sz : (raw_sz ? raw_sz : 4096u);
        int sfd = make_memfd_sized("r7_alloc_slot", sz);
        int afd = make_memfd_sized("r7_alloc_attr", 4096u);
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
            if (handle == 20u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, true, m->enable_hbm, 6.7f, DIJUN_XIAOMI_ROLE_REAR_SAT, 4096u, 3072u, 16 * 1024 * 1024);
            else if (handle == 21u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_FRONT, false, m->enable_hbm, 2.6f, DIJUN_XIAOMI_ROLE_FRONT_MAIN, 3264u, 2448u, 12 * 1024 * 1024);
            else if (handle == 22u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, false, m->enable_hbm, 2.0f, DIJUN_XIAOMI_ROLE_REAR_ULTRA, 8160u, 6144u, 16 * 1024 * 1024);
            else if (handle == 23u) write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, false, m->enable_hbm, 22.0f, DIJUN_XIAOMI_ROLE_REAR_TELE, 8192u, 6144u, 16 * 1024 * 1024);
            else write_chars_blob(cblob, sizeof(cblob), &clen, DIJUN_ANDROID_LENS_FACING_BACK, false, m->enable_hbm, 6.7f, DIJUN_XIAOMI_ROLE_REAR_WIDE, 8192u, 6144u, m->wide_max_jpeg_size);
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

            /* Adversarial P0-2 trap: mirror R6 XrCamProvider AuxThreadPool_6 SIGSEGV (-EPIPE)
             * whenever 0x8004 video carries unaligned 2400x1352, or enters RciVideoMode=4
             * SAT+EIS2 on non-standard / >=60fps streams, or pairs 4:3 still cap with cinema. */
            if (m->arm_p02_aux_sigsegv_trap && m->last_cfg_opmode == DIJUN_OS4_OPMODE_VIDEO_STD) {
                uint8_t stab = 0u;
                int32_t eis = 0;
                int32_t fps2[2] = {0, 0};
                (void)dijun_android_meta_find_u8(m->last_session_meta.data(), m->last_session_meta.size(),
                                                 DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &stab, 1u, nullptr);
                const bool has_eis = dijun_android_meta_find_i32(m->last_session_meta.data(), m->last_session_meta.size(),
                                                                 0x805a0014u, &eis, 1u, nullptr);
                const bool has_fps = dijun_android_meta_find_i32(m->last_session_meta.data(), m->last_session_meta.size(),
                                                                 DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE, fps2, 2u, nullptr);
                for (const auto &cs : m->last_streams) {
                    if (cs.id == DIJUN_AIDL_STREAM_PREVIEW || cs.id == DIJUN_AIDL_STREAM_VIDEO) {
                        if ((cs.w % 64) != 0 || ((cs.h % 16) != 0 && cs.h != 1080 && cs.h != 2160 && cs.h != 4320)) {
                            ++m->saw_p02_trap_count;
                            m->p02_trap_reason = "unaligned_video_stream";
                            return -EPIPE;
                        }
                        if ((stab == 2u || (has_eis && eis != 0)) &&
                            ((has_fps && fps2[1] >= 60) ||
                             !((cs.w == 1920 && cs.h == 1080) || (cs.w == 3840 && cs.h == 2160) || (cs.w == 1280 && cs.h == 720)))) {
                            ++m->saw_p02_trap_count;
                            m->p02_trap_reason = "sat_eis2_invalid_mode_or_fps";
                            return -EPIPE;
                        }
                    }
                }
            }

            /* Adversarial P0-3 configure-time traps:
             *   1) 0x0000 NORMAL must NEVER inject xiaomi.app.module = SUPER_HD (175);
             *   2) 8192x6144 BLOB bufferSize must be >= 75,665,440 B (GetJpegBlobPlaneSize)
             *      and >= 75,497,472 B (ImageSdk::calcBufferSize). */
            if (m->arm_p03_edr_sigabrt_trap && m->last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL) {
                int32_t app_mod = 0;
                if (dijun_android_meta_find_i32(m->last_session_meta.data(), m->last_session_meta.size(),
                                                0x807c0000u, &app_mod, 1u, nullptr) &&
                    app_mod == DIJUN_XIAOMI_APP_MODULE_SUPER_HD) {
                    ++m->saw_p03_trap_count;
                    m->p03_trap_reason = "super_hd_175_on_0x0000_normal_session";
                    return -EPIPE;
                }
                for (const auto &cs : m->last_streams) {
                    if (cs.id == DIJUN_AIDL_STREAM_STILL && cs.fmt == DIJUN_HAL_PIXEL_FMT_BLOB &&
                        cs.w >= 8000 && cs.h >= 6000) {
                        const int64_t calc_floor =
                            (static_cast<int64_t>(cs.w) * static_cast<int64_t>(cs.h) * 3LL) / 2LL + 8LL + 65536LL + 102400LL;
                        if (static_cast<int64_t>(cs.buf_size) < calc_floor) {
                            ++m->saw_p03_trap_count;
                            m->p03_trap_reason = "blob_bufsize_below_os4_jpeg_floor";
                            return -EPIPE;
                        }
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
                dijun_aidl_parcel_write_i32(rep, 2);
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
            int32_t in_pres = 0;
            dijun_aidl_parcel_read_i32(&req, &in_pres);
            if (in_pres) {
                size_t in_end = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&req, &in_end);
                dijun_aidl_parcel_end_read_parcelable(&req, in_end);
            }
            int32_t iw = 0, ih = 0, ob_cnt = 0;
            dijun_aidl_parcel_read_i32(&req, &iw);
            dijun_aidl_parcel_read_i32(&req, &ih);
            dijun_aidl_parcel_read_i32(&req, &ob_cnt);
            m->last_req_out_bufs.clear();
            for (int32_t bi = 0; bi < ob_cnt && bi < 8; ++bi) {
                int32_t ob_pres = 0;
                dijun_aidl_parcel_read_i32(&req, &ob_pres);
                if (!ob_pres) continue;
                size_t ob_end = 0u;
                int32_t sid = -1;
                int64_t bid = 0LL;
                dijun_aidl_parcel_begin_read_parcelable(&req, &ob_end);
                dijun_aidl_parcel_read_i32(&req, &sid);
                dijun_aidl_parcel_read_i64(&req, &bid);
                dijun_aidl_parcel_end_read_parcelable(&req, ob_end);
                m->last_req_out_bufs.push_back({sid, bid});
            }
            dijun_aidl_parcel_end_read_parcelable(&req, r_end);

            /* Adversarial P0-3 request-time traps:
             *   1) 0x0000 NORMAL request must NEVER carry xiaomi.app.module == 175;
             *   2) SingleCameraJpegTopo (0x0000 NORMAL + 0x21 BLOB STILL) MUST include
             *      Stream 1 PREVIEW alongside Stream 3 STILL so RciRealtimeSuite::OnSelfCheckOutput
             *      finds port 0 (PREVIEW) instead of stalling 3.4s -> EDR -> SIGABRT! */
            bool has_still_blob = false;
            bool has_preview_out = false;
            for (const auto &ob : m->last_req_out_bufs) {
                if (ob.stream_id == DIJUN_AIDL_STREAM_PREVIEW) has_preview_out = true;
                if (ob.stream_id == DIJUN_AIDL_STREAM_STILL) {
                    for (const auto &cs : m->last_streams) {
                        if (cs.id == DIJUN_AIDL_STREAM_STILL && cs.fmt == DIJUN_HAL_PIXEL_FMT_BLOB) {
                            has_still_blob = true;
                        }
                    }
                }
            }
            if (m->arm_p03_edr_sigabrt_trap && m->last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL) {
                int32_t req_app = 0;
                if (dijun_android_meta_find_i32(m->last_req_meta.data(), m->last_req_meta.size(),
                                                0x807c0000u, &req_app, 1u, nullptr) &&
                    req_app == DIJUN_XIAOMI_APP_MODULE_SUPER_HD) {
                    ++m->saw_p03_trap_count;
                    m->p03_trap_reason = "super_hd_175_on_0x0000_normal_request";
                    return -EPIPE;
                }
                if (has_still_blob && !has_preview_out) {
                    ++m->saw_p03_trap_count;
                    m->p03_trap_reason = "single_cam_jpeg_topo_missing_preview_in_still_request";
                    return -EPIPE;
                }
            }

            /* Resolve output buffer IDs (via HBM requestStreamBuffers when bufferId == 0) */
            std::vector<CapturedOutBuf> delivered = m->last_req_out_bufs;
            std::vector<int32_t> need_hbm_sids;
            for (const auto &ob : delivered) {
                if (ob.buffer_id == 0LL) need_hbm_sids.push_back(ob.stream_id);
            }
            if (!need_hbm_sids.empty() && m->backend) {
                uint8_t hreq_buf[1024];
                uint8_t hrep_buf[2048];
                struct dijun_aidl_parcel_buf hreq{}, hrep{};
                dijun_aidl_parcel_init(&hreq, hreq_buf, sizeof(hreq_buf));
                dijun_aidl_parcel_init(&hrep, hrep_buf, sizeof(hrep_buf));
                if (!write_hbm_request_parcel(&hreq, need_hbm_sids) ||
                    m->backend->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_REQ_BUFFERS, &hreq, &hrep) != 0) {
                    return -EIO;
                }
                std::vector<std::pair<int32_t, int64_t>> granted;
                if (!parse_hbm_reply_bids(&hrep, &granted)) {
                    return -ENOSPC;
                }
                for (auto &ob : delivered) {
                    if (ob.buffer_id == 0LL) {
                        for (const auto &g : granted) {
                            if (g.first == ob.stream_id) {
                                ob.buffer_id = g.second;
                                break;
                            }
                        }
                    }
                }
            }

            /* Fill each delivered buffer (JPEG + camera3_jpeg_blob_t for BLOB, textured NV12 for YUV) */
            for (const auto &ob : delivered) {
                bool is_blob_stream = false;
                for (const auto &cs : m->last_streams) {
                    if (cs.id == ob.stream_id && cs.fmt == DIJUN_HAL_PIXEL_FMT_BLOB) {
                        is_blob_stream = true;
                        break;
                    }
                }
                int target_fd = -1;
                for (const auto &kv : m->buf_id_to_fd) {
                    if (kv.first == ob.buffer_id) { target_fd = kv.second; break; }
                }
                if (target_fd >= 0) {
                    struct stat st{};
                    if (fstat(target_fd, &st) == 0 && st.st_size >= 64) {
                        const size_t msz = static_cast<size_t>(st.st_size);
                        void *mp = mmap(nullptr, msz, PROT_READ | PROT_WRITE, MAP_SHARED, target_fd, 0);
                        if (mp != MAP_FAILED) {
                            auto *bp = static_cast<uint8_t *>(mp);
                            if (is_blob_stream) {
                                auto jpg = build_test_jpeg_no_tz(m->blob_sof_w, m->blob_sof_h);
                                if (!jpg.empty() && jpg.size() + 8u <= msz) {
                                    memset(bp, 0, msz);
                                    memcpy(bp, jpg.data(), jpg.size());
                                    const uint16_t bid = DIJUN_CAMERA3_JPEG_BLOB_ID;
                                    const uint32_t jsz = static_cast<uint32_t>(jpg.size());
                                    bp[msz - 8u] = static_cast<uint8_t>(bid & 0xFFu);
                                    bp[msz - 7u] = static_cast<uint8_t>((bid >> 8) & 0xFFu);
                                    bp[msz - 6u] = 0u;
                                    bp[msz - 5u] = 0u;
                                    memcpy(bp + msz - 4u, &jsz, 4u);
                                }
                            } else {
                                memset(bp, 0x80, msz);
                                for (size_t k = 0u; k < msz; k += 19u) {
                                    bp[k] = static_cast<uint8_t>(0x38u + ((k + static_cast<size_t>(fnum)) & 0x7Fu));
                                }
                            }
                            munmap(mp, msz);
                        }
                    }
                }
            }

            /* Deliver processCaptureResult containing ALL requested output buffers */
            if (m->backend) {
                uint8_t cb_buf[2048];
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
                dijun_aidl_parcel_write_i32(&cbp, static_cast<int32_t>(delivered.size()));
                for (const auto &ob : delivered) {
                    dijun_aidl_parcel_write_i32(&cbp, 1);
                    size_t obsp = 0u;
                    dijun_aidl_parcel_begin_parcelable(&cbp, &obsp);
                    dijun_aidl_parcel_write_i32(&cbp, ob.stream_id);
                    dijun_aidl_parcel_write_i64(&cbp, ob.buffer_id);
                    dijun_aidl_parcel_write_i32(&cbp, 0); /* OK */
                    dijun_aidl_parcel_write_i32(&cbp, 0); /* null acquireFence */
                    dijun_aidl_parcel_write_i32(&cbp, 0); /* null releaseFence */
                    dijun_aidl_parcel_write_i32(&cbp, 0); /* null buffer */
                    dijun_aidl_parcel_end_parcelable(&cbp, obsp);
                }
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
    R7MockProvider &m,
    const std::string &truth_conf,
    bool highres_gpm_upscale_supported = false)
{
    m.backend = &b;
    struct dijun_aidl_binder_ops bops{
        &r7_mock_open, &r7_mock_close, &r7_mock_transact,
        &r7_mock_rel, &r7_mock_rel, &r7_mock_pump, nullptr
    };
    struct dijun_aidl_lease_ops lops{&r7_mock_lease};
    b.SetTransportOps(&bops, &m);
    b.SetLeaseOps(&lops, &m);
    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);
    cfg.highres_gpm_upscale_supported = highres_gpm_upscale_supported;
    cfg.preview_pipeline_depth = 1u;
    snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
    snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s.nonexistent", truth_conf.c_str());
    TCHECK(b.Init(&cfg) == 0, "R7 mock backend Init() ok");
}

struct TsanCtx {
    Os4AidlHalBackend *b = nullptr;
    std::atomic<int> *errs = nullptr;
};

static void *tsan_worker(void *arg)
{
    auto *ctx = static_cast<TsanCtx *>(arg);
    for (int i = 0; i < 64; ++i) {
        uint32_t ow = 0u, oh = 0u;
        if (!Os4AidlHalBackend::SanitizeVideoStreamDimsForXringIsp(2400u, 1352u, &ow, &oh) ||
            ow != 1920u || oh != 1080u) {
            ctx->errs->fetch_add(1);
        }
        if (!Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(4096u, 3072u, true, &ow, &oh) ||
            ow != 4096u || oh != 2304u) {
            ctx->errs->fetch_add(1);
        }
        if (Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(
                false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 30, 24u, false) != 0u) {
            ctx->errs->fetch_add(1);
        }
        if (Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(
                false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 30, 2u, false) != 2u) {
            ctx->errs->fetch_add(1);
        }
        if (Os4AidlHalBackend::ResolveBlobStillBufferSizeBytes(16u * 1024u * 1024u, 8192u, 6144u) != 75669504u) {
            ctx->errs->fetch_add(1);
        }
        if (Os4AidlHalBackend::ResolveXiaomiAppModule(14u, DIJUN_OS4_OPMODE_NORMAL) != DIJUN_XIAOMI_APP_MODULE_PHOTO) {
            ctx->errs->fetch_add(1);
        }
        if (!Os4AidlHalBackend::ShouldAttachCompanionPreviewForStill(
                DIJUN_OS4_OPMODE_NORMAL, DIJUN_AIDL_STREAM_STILL, true, true)) {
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

    const std::string diag_log_path = scratch_dir + "/r7_1_diag.log";
    setenv("DIJUN_CAM_DIAG_LOG", diag_log_path.c_str(), 1);
    (void)unlink(diag_log_path.c_str());

    const int fd_start = count_open_fds();

    /* === T1 (P0-2 Pure Helpers): Video/Capture Dim Sanitization & SAT Routing Matrix === */
    {
        uint32_t ow = 0u, oh = 0u;
        TCHECK(Os4AidlHalBackend::SanitizeVideoStreamDimsForXringIsp(2400u, 1352u, &ow, &oh) &&
                   ow == 1920u && oh == 1080u,
               "T1 exact R6 mode=24 prev=2400x1352 sanitized -> 1920x1080");
        TCHECK(Os4AidlHalBackend::SanitizeVideoStreamDimsForXringIsp(2336u, 1080u, &ow, &oh) &&
                   ow == 1920u && oh == 1080u,
               "T1 ultrawide 2336x1080 sanitized -> 1920x1080");
        TCHECK(Os4AidlHalBackend::SanitizeVideoStreamDimsForXringIsp(2400u, 1080u, &ow, &oh) &&
                   ow == 1920u && oh == 1080u,
               "T1 ultrawide 2400x1080 sanitized -> 1920x1080");
        TCHECK(Os4AidlHalBackend::SanitizeVideoStreamDimsForXringIsp(1928u, 1084u, &ow, &oh) &&
                   ow == 1920u && oh == 1080u,
               "T1 unaligned 1928x1084 sanitized -> 1920x1080");
        TCHECK(!Os4AidlHalBackend::SanitizeVideoStreamDimsForXringIsp(0u, 0u, &ow, &oh) &&
                   ow == 0u && oh == 0u,
               "T1 zero dims safely untouched");

        const std::pair<uint32_t, uint32_t> kStdVideo[] = {
            {7680u, 4320u}, {3840u, 2160u}, {2720u, 1536u}, {1920u, 1080u},
            {1280u, 720u},  {1920u, 1440u}, {1440u, 1080u}, {1280u, 960u}, {640u, 480u},
        };
        for (const auto &d : kStdVideo) {
            TCHECK(!Os4AidlHalBackend::SanitizeVideoStreamDimsForXringIsp(d.first, d.second, &ow, &oh) &&
                       ow == d.first && oh == d.second,
                   "T1 standard video dim preserved untouched");
        }

        TCHECK(Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(4096u, 3072u, true, &ow, &oh) &&
                   ow == 4096u && oh == 2304u,
               "T1 4:3 cap=4096x3072 sanitized -> 4096x2304 when video_dims_sanitized=true");
        TCHECK(!Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(4096u, 3072u, false, &ow, &oh) &&
                   ow == 4096u && oh == 3072u,
               "T1 4:3 cap=4096x3072 preserved when video_dims_sanitized=false (B44-2 compat)");
        TCHECK(Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(3264u, 2448u, true, &ow, &oh) &&
                   ow == 3264u && oh == 1856u,
               "T1 smaller sensor 4:3 cap=3264x2448 sanitized -> 3264x1856 when sanitized=true");
        TCHECK(Os4AidlHalBackend::SanitizeVideoCaptureDimsForXringIsp(4096u, 1888u, false, &ow, &oh) &&
                   ow == 4096u && oh == 2304u,
               "T1 ultrawide cap=4096x1888 unconditionally sanitized -> 4096x2304");

        /* Video stabilization / SAT routing matrix */
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(
                   false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 30, 24u, false) == 0u,
               "T1 mode=24 CINEMA_VIDEO 1080p30 -> sess_stab=0 (no RciVideoMode=4 crash)");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(
                   false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 2400u, 1352u, 30, 24u, true) == 0u,
               "T1 mode=24 2400x1352@30 -> sess_stab=0");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(
                   false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 2400u, 1352u, 30, 2u, false) == 0u,
               "T1 non-standard 2400x1352 even under mode=2 -> sess_stab=0");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(
                   false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 30, 2u, true) == 0u,
               "T1 sanitized video stream under mode=2 -> sess_stab=0");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(
                   false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 60, 2u, false) == 0u,
               "T1 1080p60 -> sess_stab=0 (R6 2/2 PASS preserved)");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(
                   false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 3840u, 2160u, 60, 2u, false) == 0u,
               "T1 4K60 -> sess_stab=0");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(
                   false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 30, 2u, false) == 2u,
               "T1 standard mode=2 1080p30 -> sess_stab=2 (SAT preserved)");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(
                   false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 3840u, 2160u, 30, 2u, false) == 2u,
               "T1 standard mode=2 4K30 -> sess_stab=2 (b000043 5x tele SAT preserved)");
        TCHECK(Os4AidlHalBackend::ResolveVideoStabilizationSessionMode(
                   false, 0u, DIJUN_OS4_OPMODE_VIDEO_STD, 1920u, 1080u, 24, 2u, false) == 2u,
               "T1 standard mode=2 1080p24 -> sess_stab=2");
    }

    /* === T2 (P0-2 E2E): Exact R6 mode=24 trigger with AuxThreadPool_6 SIGSEGV trap === */
    {
        R7MockProvider mock;
        mock.arm_p02_aux_sigsegv_trap = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);

        /* Exact R6 hilog.281:19505 combo: sensor=0, mode=24, prev=2400x1352, vid=2400x1352, cap=4096x3072, fps=[30,30] */
        TCHECK(b.ConfigureStreams(0u, 2400u, 1352u, 24, 2400u, 1352u, 24, 4096u, 3072u,
                                  24u, false, nullptr, 0u, nullptr, false, 30, 30) == 0,
               "T2 E2E R6 mode=24 3-stream ConfigureStreams succeeds with zero AuxThreadPool_6 trap");
        TCHECK(mock.saw_p02_trap_count == 0u, "T2 E2E P0-2 SIGSEGV trap never fired");
        TCHECK(mock.last_streams.size() == 3u &&
                   mock.last_streams[0].id == DIJUN_AIDL_STREAM_PREVIEW &&
                   mock.last_streams[0].w == 1920 && mock.last_streams[0].h == 1080 &&
                   mock.last_streams[1].id == DIJUN_AIDL_STREAM_VIDEO &&
                   mock.last_streams[1].w == 1920 && mock.last_streams[1].h == 1080 &&
                   mock.last_streams[2].id == DIJUN_AIDL_STREAM_STILL &&
                   mock.last_streams[2].w == 4096 && mock.last_streams[2].h == 2304,
               "T2 E2E mode=24 wire streams sanitized to prev=1920x1080, vid=1920x1080, cap=4096x2304");

        uint8_t stab_v = 99u;
        int32_t eis_m = -1;
        int32_t fps2[2] = {0, 0};
        TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                          DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &stab_v, 1u, nullptr) &&
                   stab_v == 0u,
               "T2 E2E mode=24 wire VIDEO_STABILIZATION_MODE == 0");
        TCHECK(!dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                            0x805a0014u, &eis_m, 1u, nullptr),
               "T2 E2E mode=24 wire omits com.xiaomi.sessionparams.eisMode");
        TCHECK(dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                           DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE, fps2, 2u, nullptr) &&
                   fps2[0] == 30 && fps2[1] == 30,
               "T2 E2E mode=24 preserves fps=[30,30]");

        /* Verify frame delivery works cleanly (zero -32 / no Photo/161 black screen) */
        int vfd = make_memfd_sized("t2_mode24_vid", 1920u * 1080u * 3u / 2u);
        uint32_t np = 0u;
        TCHECK(vfd >= 0 &&
                   b.SubmitCaptureRequestEx(1u, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
                                            DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 500u, &np, nullptr, false) == 0,
               "T2 E2E mode=24 video frame capture succeeds with rc=0");
        if (vfd >= 0) close(vfd);

        /* Also test 2-stream mode=24 (preview + still only, daemon pre-sanitized prev=1920x1080) */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 0u, 0u, 0, 4096u, 3072u,
                                  24u, false, nullptr, 0u, nullptr, false, 30, 30) == 0,
               "T2 E2E mode=24 pre-sanitized 2-stream ConfigureStreams ok");
        stab_v = 99u;
        TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                          DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &stab_v, 1u, nullptr) &&
                   stab_v == 0u &&
                   mock.last_streams.size() == 2u &&
                   mock.last_streams[1].w == 4096 && mock.last_streams[1].h == 2304,
               "T2 E2E mode=24 2-stream stays stab=0 and sanitizes cap=4096x3072 -> 4096x2304");

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.video_sat_sessions_configured == 0u &&
                   d.video_cap_dims_sanitized_count == 2u &&
                   d.video_cinema_sat_bypass_count == 2u,
               "T2 E2E diag tracks vid_sat=0, vid_cap_san=2, cinema_no_sat=2");

        /* Zero regression: 1080p60 still passes with stab=0, and standard mode=2 4K30 preserves stab=2 SAT */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 4096u, 1888u,
                                  2u, false, nullptr, 0u, nullptr, false, 60, 60) == 0 &&
                   mock.saw_p02_trap_count == 0u,
               "T2 E2E 1080p60 zero regression (stab=0, cap->4096x2304)");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 3840u, 2160u, 24, 4096u, 2304u,
                                  2u, false, nullptr, 0u, nullptr, false, 30, 30) == 0 &&
                   mock.saw_p02_trap_count == 0u,
               "T2 E2E mode=2 4K30 SAT preserved with zero trap");
        stab_v = 99u; eis_m = -1;
        TCHECK(dijun_android_meta_find_u8(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                          DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &stab_v, 1u, nullptr) &&
                   stab_v == 2u &&
                   dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                               0x805a0014u, &eis_m, 1u, nullptr) && eis_m == 1,
               "T2 E2E mode=2 4K30 retains stab=2 + eisMode=1");

        char sum[4096];
        TCHECK(b.FormatDiagSummary(sum, sizeof(sum)) > 0u &&
                   strstr(sum, "r7_1=cinema_no_sat:2,highres_dual_out:0") != nullptr,
               "T2 E2E FormatDiagSummary reports r7_1=cinema_no_sat:2");
        b.Shutdown();
    }

    /* === T3 (P0-3 Pure Helpers): BLOB Floor, AppModule, SingleCameraJpegTopo Dual-Output === */
    {
        constexpr uint32_t kCalc8192x6144 = (8192u * 6144u * 3u) / 2u; /* 75,497,472 B */
        constexpr uint32_t kPlane8192x6144 = kCalc8192x6144 + 8u + 65536u + 102400u; /* 75,665,416 B */
        const uint32_t b50 = Os4AidlHalBackend::ResolveBlobStillBufferSizeBytes(16u * 1024u * 1024u, 8192u, 6144u);
        TCHECK(b50 == 75669504u && b50 >= kCalc8192x6144 && b50 >= kPlane8192x6144 && (b50 % 4096u) == 0u,
               "T3 8192x6144 BLOB size == 75,669,504 B (>= calcBufferSize & GetJpegBlobPlaneSize, 4K aligned)");
        const uint32_t b50_uw = Os4AidlHalBackend::ResolveBlobStillBufferSizeBytes(16u * 1024u * 1024u, 8160u, 6144u);
        TCHECK(b50_uw == 75374592u && (b50_uw % 4096u) == 0u,
               "T3 8160x6144 UW 50MP BLOB size == 75,374,592 B");
        TCHECK(Os4AidlHalBackend::ResolveBlobStillBufferSizeBytes(96u * 1024u * 1024u, 8192u, 6144u) == 80u * 1024u * 1024u,
               "T3 50MP BLOB ceiling clamped to 80 MiB");
        TCHECK(Os4AidlHalBackend::ResolveBlobStillBufferSizeBytes(16u * 1024u * 1024u, 4096u, 3072u) == 16u * 1024u * 1024u,
               "T3 12MP 4096x3072 BLOB keeps 16 MiB");

        TCHECK(Os4AidlHalBackend::ResolveXiaomiAppModule(14u, DIJUN_OS4_OPMODE_NORMAL) == DIJUN_XIAOMI_APP_MODULE_PHOTO,
               "T3 mode=14 on 0x0000 NORMAL resolves to PHOTO (0xA3 / 163), NOT SUPER_HD (175)");
        TCHECK(Os4AidlHalBackend::ResolveXiaomiAppModule(14u, DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) == DIJUN_XIAOMI_APP_MODULE_SUPER_HD,
               "T3 mode=14 on opt-in 0x9004 resolves to SUPER_HD (0xAF / 175)");
        TCHECK(Os4AidlHalBackend::ResolveXiaomiAppModule(0u, DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC) == DIJUN_XIAOMI_APP_MODULE_SUPER_HD,
               "T3 mode=0 on opt-in 0x9004 resolves to SUPER_HD (0xAF / 175)");

        TCHECK(Os4AidlHalBackend::ShouldAttachCompanionPreviewForStill(
                   DIJUN_OS4_OPMODE_NORMAL, DIJUN_AIDL_STREAM_STILL, true, true),
               "T3 SingleCameraJpegTopo (0x0000 + STILL BLOB + preview) attaches companion preview");
        TCHECK(!Os4AidlHalBackend::ShouldAttachCompanionPreviewForStill(
                   DIJUN_OS4_OPMODE_SAT_MULTI_CAM, DIJUN_AIDL_STREAM_STILL, true, true),
               "T3 0x9002 SAT 12MP BLOB does NOT alter outputBuffers (stays single-output)");
        TCHECK(!Os4AidlHalBackend::ShouldAttachCompanionPreviewForStill(
                   DIJUN_OS4_OPMODE_SUPER_HD_REMOSAIC, DIJUN_AIDL_STREAM_STILL, true, true),
               "T3 0x9004 opt-in SuperHD does NOT attach companion preview");
        TCHECK(!Os4AidlHalBackend::ShouldAttachCompanionPreviewForStill(
                   DIJUN_OS4_OPMODE_NORMAL, DIJUN_AIDL_STREAM_STILL, false, true),
               "T3 0x0000 + 0x23 YUV (SingleCameraYuvTopo) does NOT attach companion preview");
        TCHECK(!Os4AidlHalBackend::ShouldAttachCompanionPreviewForStill(
                   DIJUN_OS4_OPMODE_NORMAL, DIJUN_AIDL_STREAM_PREVIEW, false, true),
               "T3 preview request never attaches companion preview");
        TCHECK(!Os4AidlHalBackend::ShouldAttachCompanionPreviewForStill(
                   DIJUN_OS4_OPMODE_NORMAL, DIJUN_AIDL_STREAM_STILL, true, false),
               "T3 no configured preview stream -> no companion preview");
    }

    /* === T4 (P0-3 E2E): Exact R6 mode=14 50MP 0x0000 BLOB under 3 OS4 Traps (Non-HBM + HBM) === */
    for (bool hbm_mode : {false, true}) {
        R7MockProvider mock;
        mock.enable_hbm = hbm_mode;
        mock.arm_p03_edr_sigabrt_trap = true;
        mock.wide_max_jpeg_size = 16 * 1024 * 1024;
        mock.blob_sof_w = 8192u;
        mock.blob_sof_h = 6144u;
        Os4AidlHalBackend b;
        /* Opt-in GPM upscale to exercise the 0x0000 8192x6144 dual-output BLOB contract */
        init_backend(b, mock, truth_conf, /*highres_gpm_upscale_supported=*/true);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                  nullptr, 0u, nullptr) == 0,
               hbm_mode ? "T4B(HBM) 50MP ConfigureStreams ok" : "T4A(Direct) 50MP ConfigureStreams ok");
        TCHECK(mock.saw_p03_trap_count == 0u &&
                   mock.active_opened_role_id == DIJUN_XIAOMI_ROLE_REAR_WIDE &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_NORMAL &&
                   mock.last_streams.size() == 2u &&
                   mock.last_streams[1].fmt == DIJUN_HAL_PIXEL_FMT_BLOB &&
                   mock.last_streams[1].buf_size == 75669504,
               "T4 50MP wire configures wide 0x0000 + BLOB 75,669,504 B with zero P0-3 trap");

        int32_t sess_app = -1;
        TCHECK(dijun_android_meta_find_i32(mock.last_session_meta.data(), mock.last_session_meta.size(),
                                           0x807c0000u, &sess_app, 1u, nullptr) &&
                   sess_app == DIJUN_XIAOMI_APP_MODULE_PHOTO,
               "T4 50MP 0x0000 NORMAL sessionParams carries appModule=0xA3 (PHOTO, not 0xAF)");

        bool saw_72m_blob_alloc = false;
        for (const auto &ar : mock.alloc_reqs) {
            if (ar.fmt == DIJUN_HAL_PIXEL_FMT_BLOB && ar.w == 75669504 && ar.h == 1 &&
                (ar.usage & 0x4000ULL) == 0ULL) {
                saw_72m_blob_alloc = true;
                break;
            }
        }
        TCHECK(saw_72m_blob_alloc,
               "T4 IAllocator::allocate2 requested 75,669,504x1 BLOB on system heap (non-CPA)");

        /* Fire 6 consecutive 50MP shutters (> preview pool capacity) to prove zero EDR trap & zero HBM slot leak! */
        const size_t cap_sz = 512u * 1024u;
        int sfd = make_memfd_sized("t4_50mp_out", cap_sz);
        void *smap = (sfd >= 0) ? mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0) : MAP_FAILED;
        TCHECK(sfd >= 0 && smap != MAP_FAILED, "T4 50MP output memfd ready");

        const int n_shots = hbm_mode ? 6 : 2;
        for (int shot = 0; shot < n_shots; ++shot) {
            struct dijun_isp_render_params srp{};
            srp.sensor_id = 0u;
            srp.frame_number = static_cast<uint32_t>(10 + shot);
            srp.width = 8192u;
            srp.height = 6144u;
            srp.stride = 8192u;
            struct dijun_cam_settings hset{};
            hset.operation_mode = 14u;
            size_t blen = 0u;
            int crc = b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, sfd, static_cast<uint8_t *>(smap),
                                     cap_sz, 0u, &hset, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen);
            TCHECK(crc == 0 && blen >= 128u, "T4 50MP CaptureStill succeeds with valid JPEG bytes");
            TCHECK(mock.last_req_out_bufs.size() == 2u &&
                       mock.last_req_out_bufs[0].stream_id == DIJUN_AIDL_STREAM_STILL &&
                       mock.last_req_out_bufs[1].stream_id == DIJUN_AIDL_STREAM_PREVIEW,
                   "T4 50MP SingleCameraJpegTopo request carries dual outputs [STILL(3), PREVIEW(1)]");
            uint32_t sof_w = 0u, sof_h = 0u;
            uint8_t h0 = 0u, h1 = 0u, h2 = 0u;
            TCHECK(dijun_jpeg_extract_blob_payload(static_cast<const uint8_t *>(smap), blen, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                       sof_w == 8192u && sof_h == 6144u,
                   "T4 50MP JPEG verifies genuine SOF0 == 8192x6144");
            TCHECK(dijun_jpeg_inspect_exif_offset_time(static_cast<const uint8_t *>(smap), blen, &h0, &h1, &h2) == 0 &&
                       h0 == 1u && h1 == 1u && h2 == 1u,
                   "T4 50MP JPEG patched with +08:00 EXIF OffsetTime");
        }
        TCHECK(mock.saw_p03_trap_count == 0u, "T4 zero P0-3 EDR/SIGABRT traps fired across consecutive 50MP shots");

        /* Zero regression on 12MP 0x9002 SAT BLOB: single output [STILL(3)], 16 MiB buffer, +08:00 EXIF */
        mock.blob_sof_w = 4096u;
        mock.blob_sof_h = 3072u;
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 1u, false,
                                  nullptr, 0u, nullptr) == 0 &&
                   mock.last_cfg_opmode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
                   mock.last_streams.size() == 2u &&
                   mock.last_streams[1].buf_size == 16 * 1024 * 1024,
               "T4 12MP 0x9002 SAT ConfigureStreams keeps 16 MiB BLOB");
        struct dijun_isp_render_params srp12{};
        srp12.sensor_id = 0u; srp12.frame_number = 50u; srp12.width = 4096u; srp12.height = 3072u; srp12.stride = 4096u;
        struct dijun_cam_settings set12{};
        set12.operation_mode = 1u;
        size_t blen12 = 0u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp12, sfd, static_cast<uint8_t *>(smap),
                              cap_sz, 0u, &set12, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen12) == 0 &&
                   blen12 >= 128u &&
                   mock.last_req_out_bufs.size() == 1u &&
                   mock.last_req_out_bufs[0].stream_id == DIJUN_AIDL_STREAM_STILL,
               "T4 12MP 0x9002 SAT CaptureStill stays single-output [STILL(3)] with zero regression");

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.highres_blob_sessions_configured == 1u &&
                   d.highres_dual_out_requests == static_cast<uint32_t>(n_shots) &&
                   d.still_blob_captures_ok == static_cast<uint32_t>(n_shots + 1) &&
                   d.rear_blob_exif_tz_patched == static_cast<uint32_t>(n_shots + 1),
               "T4 diag counters match exact 50MP dual-out + 12MP single-out shots");
        char sum[4096];
        char expect_tag[96];
        snprintf(expect_tag, sizeof(expect_tag), "r7_1=cinema_no_sat:0,highres_dual_out:%d", n_shots);
        TCHECK(b.FormatDiagSummary(sum, sizeof(sum)) > 0u && strstr(sum, expect_tag) != nullptr,
               "T4 FormatDiagSummary reports exact r7_1 telemetry");

        if (smap != MAP_FAILED) munmap(smap, cap_sz);
        if (sfd >= 0) close(sfd);
        b.Shutdown();
    }

    /* === T5 (TSan 4-Thread Stress + Zero FD Leak) === */
    {
        R7MockProvider mock;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);
        std::atomic<int> errs{0};
        TsanCtx ctx{&b, &errs};
        pthread_t th[4];
        for (int i = 0; i < 4; ++i) {
            TCHECK(pthread_create(&th[i], nullptr, &tsan_worker, &ctx) == 0, "T5 pthread_create ok");
        }
        for (int i = 0; i < 4; ++i) {
            pthread_join(th[i], nullptr);
        }
        TCHECK(errs.load() == 0, "T5 4-thread R7-1 helper + diag stress zero errors");
        b.Shutdown();
    }

    const int fd_end = count_open_fds();
    const int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : -99;
    TCHECK(fd_delta == 0, "FD leak gate: fd_delta == 0");

    printf("SUMMARY pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
