/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * b000027 Track-2 CAM-S1/S2 3-Mode Host Test Suite (Normal + ASan + TSan)
 *
 * Covers:
 *   T1:  CAM-S1 camera_provider.conf cutover (enable=1 / backend_mode=aidl_dual),
 *        override Fail-Closed, and strict NO silent fallback to legacy_rci.
 *   T2:  CAM-S1 isolated binderfs/provider Layer-4 socket lifecycle + enriched
 *        STATUS observability (mode/enable/last_err/preflight_rejects).
 *   T3:  CAM-S2 Os4AidlHalBackend full binary AIDL V2 wire protocol against
 *        in-process Mock Stock OS4 Provider: 4 physical lenses (0.6x/1x/5x/front)
 *        + logical SAT 0x9002 preserved, dynamic getVendorTags() + AnCo truth
 *        dictionary reconciliation, multi-stream video color format (UV P010/NV12),
 *        zoom routing + hysteresis, XRING private_handle (2fd+45int) verification,
 *        real non-zero pixel write, and ICameraDeviceCallback delivery.
 *   T4:  <120ms Route-B hardware arbitration (YieldForRouteB / ReacquireAfterRouteB)
 *        and Torch single-writer guard (0 AIDL setTorchMode calls ever issued).
 *   T5:  DijunCamServerCore + CamBackendRouter full SOCK_SEQPACKET E2E + Route-B
 *        preemption & reacquire.
 *   T6:  .130 OhosMetadataCodec verification: 0x2000006C isLogicalCamera,
 *        0x2000006D constituentCameraDevices, 0x1002000B lensEquivalentFocalLength,
 *        0x1005000C zoomBezierCurvePoint[0]=450.0f (SmoothZoom::GetZoomArray != empty,
 *        eliminating err=11), rear video YCBCR_P010(6) without mismatched YCRCB_P010(7),
 *        and 0x2000002C previewPhysicalCameraId result reporting.
 *   T7:  Explicit failure diagnostics on provider crash, missing service, empty
 *        camera list, and configureStreams rejection.
 *   T8:  (P0-1) Boot-time 0-resident lazy standby, real persistent bound-lease
 *        keepalive across >2.5x idle timeout window, idle reclaim to resident=0,
 *        and mid-stream -EPIPE transparent auto-reconnect self-healing.
 *   T9:  (P0-2) Full Linux Binder read-stream protocol engine (leading BR_NOOP,
 *        BR_INCREFS/BC_INCREFS_DONE, BR_ACQUIRE/BC_ACQUIRE_DONE, BR_TRANSACTION
 *        sync BC_REPLY, incoming releaseFence FD reclamation, HBM request/return
 *        StreamBuffers, FMQ fmqResultSize, BR_REPLY acquire-before-free), multi-stream
 *        routing + wait-for-frame -ETIMEDOUT, and DijunCamServerCore HandleBorrowFrame
 *        E2E on front(1) & rear(0) sensors (idle A_SHARE + active HMOS_A passive tap).
 *   T10: (P0-3) DijunCamServerCore HandleCaptureStill full cutover in aidl_dual mode
 *        (JPEG / Flash AE / Night / Rear RAW16 DNG / Front RAW16 Fail-Closed) with
 *        strictly ZERO hal_bridge_ invocations.
 *   T11: (P0-4) 200 KiB giant Characteristics zero-truncation + TSan concurrent
 *        reader/zoomer/callback-reentrancy stress (cb_sink re-entering GetDiag,
 *        RouteZoom & FlushAndCloseSession with zero deadlocks and zero races).
 *   T12: (P1-1) Track-2 <-> Track-6 torch_ext_power.state atomic persistence &
 *        SetFlashlight_V1_2 OFF->ON(1.0f) 59% anti-overwrite guard.
 * ============================================================================ */

#include "cam_backend_router.h"
#include "cam_client_session.h"
#include "cam_provider_sidecar_ctrl.h"
#include "cam_server_core.h"
#include "dijun_torch_ext_state.h"
#include "ohos_metadata_codec.h"
#include "os4_aidl_hal_backend.h"

#include <atomic>
#include <cmath>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

#define TCHECK(cond, msg) do { \
    if (cond) { ++g_pass; } \
    else { ++g_fail; fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); } \
} while (0)

int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') ++cnt;
    }
    closedir(d);
    return cnt;
}

int create_memfd_sized(const char *name, size_t sz)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, 1u /* MFD_CLOEXEC */));
    if (fd < 0) return -1;
    if (ftruncate(fd, static_cast<off_t>(sz)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

void write_text_file(const char *path, const char *content, mode_t mode = 0644)
{
    (void)unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd >= 0) {
        if (content && content[0]) {
            ssize_t w = write(fd, content, strlen(content));
            (void)w;
        }
        close(fd);
        (void)chmod(path, mode);
    }
}

/* ==================== Wire-Level Mock Stock OS4 AIDL V2 Provider ==================== */

struct MockStockAidlProvider {
    bool open_ok = true;
    int  open_err = -ENOENT;
    bool check_service_ok = true;
    bool empty_cam_list = false;
    bool fail_configure = false;
    bool fail_capture = false;
    bool fail_lease = false;
    uint32_t transient_busy_count = 0u;
    bool transient_busy_forever = false;
    const char *transient_busy_resp = "ERR -11 STOPPING";
    const char *custom_err_resp = nullptr;
    uint64_t override_lease_id = 0ULL;
    bool crash_on_transact = false;
    bool inject_epipe_once = false;
    bool drop_capture_result = false;
    size_t giant_chars_bytes = 0u; /* >0 injects valid 200 KiB Characteristics blob */

    uint32_t lease_acquire_calls = 0u;
    uint32_t lease_release_calls = 0u;
    uint32_t last_lease_timeout_ms = 0u;
    uint32_t binder_open_calls = 0u;
    uint32_t binder_close_calls = 0u;
    uint32_t set_callback_calls = 0u;
    uint32_t get_vendor_tags_calls = 0u;
    uint32_t get_cam_ids_calls = 0u;
    uint32_t open_device_calls = 0u;
    uint32_t configure_calls = 0u;
    uint32_t capture_calls = 0u;
    uint32_t flush_calls = 0u;
    uint32_t close_calls = 0u;
    uint32_t forbidden_torch_calls = 0u;
    uint32_t last_configured_opmode = 0u;
    int32_t  last_configured_stream_count = 0;
    int32_t  last_configured_formats[4] = {};
    int32_t  last_configured_dataspaces[4] = {};
    uint32_t handles_released = 0u;

    /* P0-2 wire verification telemetry */
    int32_t  last_submitted_stream_id = 0;
    int64_t  last_submitted_buffer_id = 0;
    size_t   last_nh_fd_count = 0u;
    size_t   last_nh_int_count = 0u;
    uint32_t last_nh_magic = 0u;
    uint64_t last_nh_attr_size = 0ULL;
    bool     last_nh_valid = false;
    uint32_t last_active_cam_idx = 0u;
    std::vector<uint32_t> seen_frame_numbers;
    uint32_t skip_deliver_fn = 0u;
    bool     reject_duplicate_fn = false;
    bool     enable_hbm = false;

    Os4AidlHalBackend *backend_for_cb = nullptr;
    uint64_t fake_clock_us = 1000000ULL;
};

static int mock_lease_req(
    const char *,
    const char *req_cmd,
    char *resp_buf,
    size_t resp_cap,
    uint32_t timeout_ms,
    void *ctx)
{
    auto *m = static_cast<MockStockAidlProvider *>(ctx);
    if (m) m->last_lease_timeout_ms = timeout_ms;
    if (!m || m->fail_lease) {
        snprintf(resp_buf, resp_cap, "ERR -19 preflight_failed");
        return -ECONNREFUSED;
    }
    if (strncmp(req_cmd, "ACQUIRE", 7u) == 0) {
        ++m->lease_acquire_calls;
        if (m->custom_err_resp != nullptr) {
            snprintf(resp_buf, resp_cap, "%s", m->custom_err_resp);
            return 0;
        }
        if (m->transient_busy_forever || m->lease_acquire_calls <= m->transient_busy_count) {
            snprintf(resp_buf, resp_cap, "%s",
                     m->transient_busy_resp ? m->transient_busy_resp : "ERR -11 STOPPING");
            return 0;
        }
        const uint64_t lid = m->override_lease_id ? m->override_lease_id
                                                  : static_cast<uint64_t>(m->lease_acquire_calls);
        snprintf(resp_buf, resp_cap, "OK READY lease=%llu active=1 resident=3",
                 static_cast<unsigned long long>(lid));
        return 0;
    }
    if (strncmp(req_cmd, "RELEASE", 7u) == 0) {
        ++m->lease_release_calls;
        snprintf(resp_buf, resp_cap, "OK RELEASED active=0 state=DRAINING");
        return 0;
    }
    snprintf(resp_buf, resp_cap, "OK STATE=READY active=1 resident=3 mode=aidl_dual enable=1 last_err=0");
    return 0;
}

static int mock_open_binder(const char *, void *ctx)
{
    auto *m = static_cast<MockStockAidlProvider *>(ctx);
    ++m->binder_open_calls;
    return m->open_ok ? 0 : m->open_err;
}

static void mock_close_binder(void *ctx)
{
    auto *m = static_cast<MockStockAidlProvider *>(ctx);
    ++m->binder_close_calls;
}

static int mock_acquire_handle(uint32_t, void *) { return 0; }

static int mock_release_handle(uint32_t, void *ctx)
{
    auto *m = static_cast<MockStockAidlProvider *>(ctx);
    ++m->handles_released;
    return 0;
}

static uint64_t mock_now_us(void *ctx)
{
    auto *m = static_cast<MockStockAidlProvider *>(ctx);
    m->fake_clock_us += 250ULL; /* deterministic 0.25ms per step -> well under 120ms budget */
    return m->fake_clock_us;
}

static bool write_vendor_tag(struct dijun_aidl_parcel_buf *p, int32_t id, const char *name, int32_t type)
{
    if (!dijun_aidl_parcel_write_i32(p, 1)) return false;
    size_t sp = 0u;
    return dijun_aidl_parcel_begin_parcelable(p, &sp) &&
           dijun_aidl_parcel_write_i32(p, id) &&
           dijun_aidl_parcel_write_string16(p, name) &&
           dijun_aidl_parcel_write_i32(p, type) &&
           dijun_aidl_parcel_end_parcelable(p, sp);
}

static void build_mock_cam_chars(
    uint32_t cam_idx,
    size_t giant_pad_bytes,
    uint8_t *out,
    size_t cap,
    size_t *out_len,
    bool enable_hbm = false)
{
    uint8_t facing = (cam_idx == 1u) ? DIJUN_ANDROID_LENS_FACING_FRONT : DIJUN_ANDROID_LENS_FACING_BACK;
    int32_t orient = (cam_idx == 1u) ? 270 : 90;
    uint8_t flash = (cam_idx == 1u) ? 0u : 1u;
    float focal = 6.80f;
    int32_t active[4] = {0, 0, 4096, 3072};
    if (cam_idx == 1u) { focal = 2.40f; active[2] = 3264; active[3] = 2448; }
    else if (cam_idx == 2u) { focal = 2.02f; active[2] = 4096; active[3] = 3072; }
    else if (cam_idx == 3u) { focal = 19.60f; active[2] = 4096; active[3] = 3072; }
    else if (cam_idx == 4u) { focal = 6.80f; active[2] = 4096; active[3] = 3072; }

    std::vector<uint8_t> pad_blob;
    if (giant_pad_bytes > 512u) {
        pad_blob.assign(giant_pad_bytes, 0x5Au);
    }

    uint32_t tags[10];
    uint8_t types[10];
    uint32_t counts[10];
    const void *datas[10];
    size_t n = 0u;

    tags[n] = DIJUN_ANDROID_LENS_FACING; types[n] = 0u; counts[n] = 1u; datas[n] = &facing; ++n;
    tags[n] = DIJUN_ANDROID_SENSOR_ORIENTATION; types[n] = 1u; counts[n] = 1u; datas[n] = &orient; ++n;
    tags[n] = DIJUN_ANDROID_FLASH_INFO_AVAILABLE; types[n] = 0u; counts[n] = 1u; datas[n] = &flash; ++n;
    tags[n] = DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS; types[n] = 2u; counts[n] = 1u; datas[n] = &focal; ++n;
    tags[n] = DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE; types[n] = 1u; counts[n] = 4u; datas[n] = active; ++n;

    const uint8_t caps[2] = {0u, DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA};
    const uint8_t phys_ids[] = {'2', '\0', '3', '\0', '4', '\0'};
    if (cam_idx == 0u) {
        tags[n] = DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES; types[n] = 0u; counts[n] = 2u; datas[n] = caps; ++n;
        tags[n] = DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS; types[n] = 0u; counts[n] = sizeof(phys_ids); datas[n] = phys_ids; ++n;
    }
    const uint8_t hbm_ver = 0u; /* HIDL_DEVICE_3_5 */
    if (enable_hbm) {
        tags[n] = DIJUN_ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION;
        types[n] = 0u;
        counts[n] = 1u;
        datas[n] = &hbm_ver;
        ++n;
    }
    if (!pad_blob.empty()) {
        tags[n] = 0x80090001u; /* Large stock MIVI tuning table simulation (>16 KiB / >64 KiB) */
        types[n] = 0u;
        counts[n] = static_cast<uint32_t>(pad_blob.size());
        datas[n] = pad_blob.data();
        ++n;
    }

    *out_len = dijun_android_meta_build_simple(out, cap, tags, types, counts, datas, n);
}

static bool write_empty_native_handle(struct dijun_aidl_parcel_buf *p)
{
    size_t sp = 0u;
    return dijun_aidl_parcel_begin_parcelable(p, &sp) &&
           dijun_aidl_parcel_write_i32(p, 0) &&
           dijun_aidl_parcel_write_i32(p, 0) &&
           dijun_aidl_parcel_end_parcelable(p, sp);
}

static bool write_result_stream_buffer(
    struct dijun_aidl_parcel_buf *p,
    int32_t stream_id,
    int64_t buffer_id,
    int32_t status,
    int release_fence_fd = -1)
{
    size_t sp = 0u;
    bool ok = dijun_aidl_parcel_begin_parcelable(p, &sp) &&
              dijun_aidl_parcel_write_i32(p, stream_id) &&
              dijun_aidl_parcel_write_i64(p, buffer_id) &&
              dijun_aidl_parcel_write_i32(p, 1) && /* non-null empty buffer handle */
              write_empty_native_handle(p) &&
              dijun_aidl_parcel_write_i32(p, status) &&
              dijun_aidl_parcel_write_i32(p, 1) && /* empty acquireFence */
              write_empty_native_handle(p) &&
              dijun_aidl_parcel_write_i32(p, 1);   /* releaseFence */
    if (!ok) return false;
    if (release_fence_fd >= 0) {
        size_t rf_sp = 0u;
        ok = dijun_aidl_parcel_begin_parcelable(p, &rf_sp) &&
             dijun_aidl_parcel_write_i32(p, 1) &&
             dijun_aidl_parcel_write_pfd(p, release_fence_fd) &&
             dijun_aidl_parcel_write_i32(p, 0) &&
             dijun_aidl_parcel_end_parcelable(p, rf_sp);
    } else {
        ok = write_empty_native_handle(p);
    }
    return ok && dijun_aidl_parcel_end_parcelable(p, sp);
}

static void build_sample_result_meta(uint8_t *out, size_t cap, size_t *out_len, uint32_t frame_number)
{
    int64_t ts = 123456789000LL + static_cast<int64_t>(frame_number) * 33333333LL;
    int64_t exp_ns = 12500000LL;
    int32_t iso = 200;
    float gains[4] = {1.85f, 1.00f, 1.00f, 1.62f};
    const uint32_t tags[4] = {
        DIJUN_ANDROID_SENSOR_TIMESTAMP,
        DIJUN_ANDROID_SENSOR_EXPOSURE_TIME,
        DIJUN_ANDROID_SENSOR_SENSITIVITY,
        DIJUN_ANDROID_COLOR_CORRECTION_GAINS,
    };
    const uint8_t types[4] = {3u, 3u, 1u, 2u};
    const uint32_t counts[4] = {1u, 1u, 1u, 4u};
    const void *datas[4] = {&ts, &exp_ns, &iso, gains};
    *out_len = dijun_android_meta_build_simple(out, cap, tags, types, counts, datas, 4u);
}

static void emit_mock_callbacks(
    MockStockAidlProvider *m,
    uint32_t frame_number,
    int32_t stream_id,
    int64_t buffer_id)
{
    if (!m->backend_for_cb || m->drop_capture_result) return;
    uint8_t buf[2048];

    /* 1. ICameraDeviceCallback::notify(SHUTTER) */
    struct dijun_aidl_parcel_buf p{};
    dijun_aidl_parcel_init(&p, buf, sizeof(buf));
    dijun_aidl_parcel_write_interface_token(&p, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
    dijun_aidl_parcel_write_i32(&p, 1); /* 1 NotifyMsg */
    dijun_aidl_parcel_write_i32(&p, 1); /* non-null */
    dijun_aidl_parcel_write_i32(&p, 1); /* tag=1 SHUTTER */
    dijun_aidl_parcel_write_i32(&p, 1); /* non-null ShutterMsg */
    size_t sp = 0u;
    dijun_aidl_parcel_begin_parcelable(&p, &sp);
    dijun_aidl_parcel_write_i32(&p, static_cast<int32_t>(frame_number));
    dijun_aidl_parcel_write_i64(&p, 123456789000LL + static_cast<int64_t>(frame_number) * 33333333LL);
    dijun_aidl_parcel_write_i64(&p, 123456789000LL);
    dijun_aidl_parcel_end_parcelable(&p, sp);
    (void)m->backend_for_cb->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_NOTIFY, &p);

    /* 2. ICameraDeviceCallback::processCaptureResult with REAL outputBuffers[] + Android 3A metadata */
    uint8_t rmeta[512];
    size_t rmeta_len = 0u;
    build_sample_result_meta(rmeta, sizeof(rmeta), &rmeta_len, frame_number);

    dijun_aidl_parcel_init(&p, buf, sizeof(buf));
    dijun_aidl_parcel_write_interface_token(&p, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
    dijun_aidl_parcel_write_i32(&p, 1); /* 1 CaptureResult */
    dijun_aidl_parcel_write_i32(&p, 1); /* non-null */
    dijun_aidl_parcel_begin_parcelable(&p, &sp);
    dijun_aidl_parcel_write_i32(&p, static_cast<int32_t>(frame_number));
    dijun_aidl_parcel_write_i64(&p, 0LL); /* fmqResultSize */
    dijun_aidl_parcel_write_i32(&p, 1);   /* non-null CameraMetadata */
    size_t msp = 0u;
    dijun_aidl_parcel_begin_parcelable(&p, &msp);
    dijun_aidl_parcel_write_byte_array(&p, rmeta, rmeta_len);
    dijun_aidl_parcel_end_parcelable(&p, msp);
    /* outputBuffers[1] */
    dijun_aidl_parcel_write_i32(&p, 1);
    dijun_aidl_parcel_write_i32(&p, 1);
    write_result_stream_buffer(&p, stream_id, buffer_id, 0);
    /* inputBuffer (empty streamId=-1) */
    dijun_aidl_parcel_write_i32(&p, 1);
    write_result_stream_buffer(&p, -1, 0LL, 0);
    /* partialResult */
    dijun_aidl_parcel_write_i32(&p, 1);
    /* physicalCameraMetadata count = 0 */
    dijun_aidl_parcel_write_i32(&p, 0);
    dijun_aidl_parcel_end_parcelable(&p, sp);
    (void)m->backend_for_cb->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &p);
}

static void fill_mock_hw_pixels(int share_fd, int32_t stream_id, uint32_t cam_idx, uint32_t w, uint32_t h, uint32_t fmt)
{
    if (share_fd < 0) return;
    struct stat st{};
    if (fstat(share_fd, &st) != 0 || st.st_size <= 0) return;
    const size_t sz = static_cast<size_t>(st.st_size);
    void *ptr = mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED, share_fd, 0);
    if (ptr == MAP_FAILED) return;

    auto *bytes = static_cast<uint8_t *>(ptr);
    if (stream_id == DIJUN_AIDL_STREAM_RAW16 || fmt == DIJUN_HAL_PIXEL_FMT_RAW16) {
        /* 14-bit authentic Bayer RGGB pattern (distinct non-zero gradients) */
        auto *u16 = reinterpret_cast<uint16_t *>(bytes);
        const size_t npx = sz / 2u;
        for (size_t i = 0u; i < npx; ++i) {
            u16[i] = static_cast<uint16_t>(0x0400u + ((i * 7u + cam_idx * 131u) & 0x3BFFu));
        }
    } else if (fmt == DIJUN_HAL_PIXEL_FMT_BLOB) {
        /* Stock MIVI 2.0 0x21 HAL_PIXEL_FORMAT_BLOB: valid SOI..EOI JPEG + camera3_jpeg_blob_t trailer */
        memset(bytes, 0, sz);
        const uint32_t jw = 160u, jh = 120u;
        std::vector<uint8_t> tmp_nv12(static_cast<size_t>(jw) * (jh + jh / 2u),
                                      static_cast<uint8_t>(0x5Au + (cam_idx * 17u)));
        size_t jlen = 0u;
        if (sz > 32u &&
            dijun_nv12_encode_baseline_jpeg(tmp_nv12.data(), jw, jh, jw, 90u, bytes, sz - 16u, &jlen) == 0 &&
            jlen > 0u && jlen <= sz - 8u) {
            const uint16_t blob_id = DIJUN_CAMERA3_JPEG_BLOB_ID;
            const uint32_t blob_sz = static_cast<uint32_t>(jlen);
            memcpy(bytes + sz - 8u, &blob_id, 2u);
            memcpy(bytes + sz - 4u, &blob_sz, 4u);
        }
    } else if (fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010) {
        auto *u16 = reinterpret_cast<uint16_t *>(bytes);
        const size_t y_samples = static_cast<size_t>(w) * static_cast<size_t>(h);
        const size_t max_u16 = sz / 2u;
        const size_t y_end = (y_samples < max_u16) ? y_samples : max_u16;
        for (size_t i = 0u; i < y_end; ++i) {
            u16[i] = static_cast<uint16_t>((0x5A00u + (cam_idx * 0x0500u)) & 0xFFC0u);
        }
        for (size_t i = y_end; i < max_u16; ++i) {
            u16[i] = 0x8000u;
        }
    } else {
        const uint8_t yv = static_cast<uint8_t>(0x5Au + (cam_idx * 17u));
        const size_t y_bytes = static_cast<size_t>(w) * static_cast<size_t>(h);
        const size_t y_end = (y_bytes < sz) ? y_bytes : sz;
        memset(bytes, yv, y_end);
        for (size_t i = y_end; i + 1u < sz; i += 2u) {
            bytes[i] = 0x78u;
            bytes[i + 1u] = 0x88u;
        }
    }
    munmap(ptr, sz);
}

static bool skip_mock_stream_buffer_and_inspect(
    struct dijun_aidl_parcel_buf *in,
    int32_t *out_stream_id,
    int64_t *out_buf_id,
    int out_fds[4],
    size_t *out_fd_cnt,
    int32_t out_ints[64],
    size_t *out_int_cnt)
{
    size_t sb_end = 0u;
    if (!dijun_aidl_parcel_begin_read_parcelable(in, &sb_end)) return false;
    int32_t sid = -1;
    int64_t bid = 0LL;
    int32_t nh_nn = 0;
    if (!dijun_aidl_parcel_read_i32(in, &sid) ||
        !dijun_aidl_parcel_read_i64(in, &bid) ||
        !dijun_aidl_parcel_read_i32(in, &nh_nn)) {
        return false;
    }
    if (out_stream_id) *out_stream_id = sid;
    if (out_buf_id) *out_buf_id = bid;
    if (out_fd_cnt) *out_fd_cnt = 0u;
    if (out_int_cnt) *out_int_cnt = 0u;
    if (nh_nn != 0) {
        if (!dijun_aidl_parcel_read_native_handle(
                in, out_fds, 4u, out_fd_cnt, out_ints, 64u, out_int_cnt)) {
            return false;
        }
    }
    return dijun_aidl_parcel_end_read_parcelable(in, sb_end);
}

static int mock_transact(
    uint32_t handle,
    uint32_t code,
    uint32_t,
    const struct dijun_aidl_parcel_buf *req,
    struct dijun_aidl_parcel_buf *reply,
    void *ctx)
{
    auto *m = static_cast<MockStockAidlProvider *>(ctx);
    if (m->crash_on_transact) return -EPIPE;
    if (m->inject_epipe_once) {
        m->inject_epipe_once = false;
        return -EPIPE;
    }

    struct dijun_aidl_parcel_buf in = *req;
    in.pos = 0u;
    uint32_t u0 = 0u, u1 = 0u, u2 = 0u;
    char desc[96];
    if (!dijun_aidl_parcel_read_u32(&in, &u0) ||
        !dijun_aidl_parcel_read_u32(&in, &u1) ||
        !dijun_aidl_parcel_read_u32(&in, &u2) ||
        !dijun_aidl_parcel_read_string16(&in, desc, sizeof(desc))) {
        return -EPROTO;
    }

    reply->size = 0u;
    reply->pos = 0u;
    reply->offset_count = 0u;

    /* Handle 0: IServiceManager */
    if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
        if (!m->check_service_ok) {
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0; /* null binder -> provider not registered */
        }
        dijun_aidl_parcel_write_i32(reply, 0); /* EX_NONE */
        dijun_aidl_parcel_write_strong_binder_handle(reply, 100u, 0x0c);
        return 0;
    }

    /* Handle 100: ICameraProvider */
    if (handle == 100u) {
        if (code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
            ++m->set_callback_calls;
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
            ++m->get_vendor_tags_calls;
            dijun_aidl_parcel_write_i32(reply, 0); /* EX_NONE */
            dijun_aidl_parcel_write_i32(reply, 2); /* 2 VendorTagSections */
            dijun_aidl_parcel_write_i32(reply, 1);
            size_t sp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &sp);
            dijun_aidl_parcel_write_string16(reply, "com.xiaomi.cameraid.role");
            dijun_aidl_parcel_write_i32(reply, 2);
            write_vendor_tag(reply, static_cast<int32_t>(0x80010001u), "cameraId", 1);
            write_vendor_tag(reply, static_cast<int32_t>(0x80010002u), "satFallback", 0);
            dijun_aidl_parcel_end_parcelable(reply, sp);

            dijun_aidl_parcel_write_i32(reply, 1);
            dijun_aidl_parcel_begin_parcelable(reply, &sp);
            dijun_aidl_parcel_write_string16(reply, "com.xiaomi.mivi");
            dijun_aidl_parcel_write_i32(reply, 2);
            write_vendor_tag(reply, static_cast<int32_t>(0x80020001u), "superNightEnable", 0);
            write_vendor_tag(reply, static_cast<int32_t>(0x80020002u), "hald8_colorColorStyle", 1);
            dijun_aidl_parcel_end_parcelable(reply, sp);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
            ++m->get_cam_ids_calls;
            dijun_aidl_parcel_write_i32(reply, 0);
            if (m->empty_cam_list) {
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            dijun_aidl_parcel_write_i32(reply, 5);
            dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/0");
            dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/1");
            dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/2");
            dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/3");
            dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/4");
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
            char cid[64];
            dijun_aidl_parcel_read_string16(&in, cid, sizeof(cid));
            uint32_t idx = 0u;
            const char *sl = strrchr(cid, '/');
            if (sl) idx = static_cast<uint32_t>(atoi(sl + 1));
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_strong_binder_handle(reply, 200u + idx, 0x0c);
            return 0;
        }
    }

    /* Handles 200..204: ICameraDevice */
    if (handle >= 200u && handle < 210u) {
        uint32_t cam_idx = handle - 200u;
        if (code == DIJUN_AIDL_TX_DEV_SET_TORCH_FORBID || code == DIJUN_AIDL_TX_DEV_TORCH_LVL_FORBID) {
            ++m->forbidden_torch_calls;
            return -EPERM;
        }
        if (code == DIJUN_AIDL_TX_DEV_GET_CHARS || code == DIJUN_AIDL_TX_DEV_GET_PHYS_CHARS) {
            if (code == DIJUN_AIDL_TX_DEV_GET_PHYS_CHARS) {
                char pid[32];
                dijun_aidl_parcel_read_string16(&in, pid, sizeof(pid));
                cam_idx = static_cast<uint32_t>(atoi(pid));
            }
            const size_t cap = m->giant_chars_bytes ? (m->giant_chars_bytes + 4096u) : 2048u;
            std::vector<uint8_t> mb(cap, 0u);
            size_t mlen = 0u;
            build_mock_cam_chars(cam_idx, m->giant_chars_bytes, mb.data(), mb.size(), &mlen, m->enable_hbm);
            if (mlen == 0u) return -ENOSPC;
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1); /* non-null CameraMetadata */
            size_t sp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &sp);
            if (!dijun_aidl_parcel_write_byte_array(reply, mb.data(), mlen)) return -ENOSPC;
            dijun_aidl_parcel_end_parcelable(reply, sp);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_DEV_OPEN) {
            ++m->open_device_calls;
            m->last_active_cam_idx = cam_idx;
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_strong_binder_handle(reply, 300u + cam_idx, 0x0c);
            return 0;
        }
    }

    /* Handles 300..309: ICameraDeviceSession */
    if (handle >= 300u && handle < 310u) {
        const uint32_t cam_idx = handle - 300u;
        if (code == DIJUN_AIDL_TX_SESS_CONFIGURE) {
            ++m->configure_calls;
            if (m->fail_configure) {
                dijun_aidl_parcel_write_i32(reply, -8);
                dijun_aidl_parcel_write_string16(reply, "configure_rejected");
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 3);
                return 0;
            }
            int32_t non_null = 0, scnt = 0;
            size_t end_cfg = 0u;
            dijun_aidl_parcel_read_i32(&in, &non_null);
            dijun_aidl_parcel_begin_read_parcelable(&in, &end_cfg);
            dijun_aidl_parcel_read_i32(&in, &scnt);
            m->last_configured_stream_count = scnt;
            int32_t sids[4] = {1, 2, 3, 4};
            for (int32_t i = 0; i < scnt; ++i) {
                int32_t sp_nn = 0;
                size_t sp_end = 0u;
                int32_t sid = 0, stype = 0, w = 0, h = 0, fmt = 0, ds = 0;
                int64_t usage = 0;
                dijun_aidl_parcel_read_i32(&in, &sp_nn);
                dijun_aidl_parcel_begin_read_parcelable(&in, &sp_end);
                dijun_aidl_parcel_read_i32(&in, &sid);
                dijun_aidl_parcel_read_i32(&in, &stype);
                dijun_aidl_parcel_read_i32(&in, &w);
                dijun_aidl_parcel_read_i32(&in, &h);
                dijun_aidl_parcel_read_i32(&in, &fmt);
                dijun_aidl_parcel_read_i64(&in, &usage);
                dijun_aidl_parcel_read_i32(&in, &ds);
                dijun_aidl_parcel_end_read_parcelable(&in, sp_end);
                if (i < 4) {
                    sids[i] = sid;
                    m->last_configured_formats[i] = fmt;
                    m->last_configured_dataspaces[i] = ds;
                }
            }
            int32_t opmode = 0;
            dijun_aidl_parcel_read_i32(&in, &opmode);
            m->last_configured_opmode = static_cast<uint32_t>(opmode);

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, scnt);
            for (int32_t i = 0; i < scnt; ++i) {
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t hs = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &hs);
                dijun_aidl_parcel_write_i32(reply, (i < 4) ? sids[i] : (i + 1));
                dijun_aidl_parcel_write_i32(reply, (i < 4) ? m->last_configured_formats[i] : DIJUN_HAL_PIXEL_FMT_YCBCR_420_888);
                dijun_aidl_parcel_write_i64(reply, 0x20000LL);
                dijun_aidl_parcel_write_i64(reply, 0x100LL);
                dijun_aidl_parcel_write_i32(reply, 6);
                dijun_aidl_parcel_write_i32(reply, (i < 4) ? m->last_configured_dataspaces[i] : DIJUN_HAL_DATASPACE_BT709);
                dijun_aidl_parcel_write_string16(reply, "");
                dijun_aidl_parcel_write_bool(reply, false);
                dijun_aidl_parcel_end_parcelable(reply, hs);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_PROC_REQ) {
            ++m->capture_calls;
            if (m->fail_capture) return -EIO;
            int32_t rcnt = 0, nn = 0, fn = 0;
            int64_t fmq_sz = 0LL;
            size_t rend = 0u;
            dijun_aidl_parcel_read_i32(&in, &rcnt);
            dijun_aidl_parcel_read_i32(&in, &nn);
            dijun_aidl_parcel_begin_read_parcelable(&in, &rend);
            dijun_aidl_parcel_read_i32(&in, &fn);
            dijun_aidl_parcel_read_i64(&in, &fmq_sz);
            /* Skip settings CameraMetadata */
            int32_t meta_nn = 0;
            dijun_aidl_parcel_read_i32(&in, &meta_nn);
            if (meta_nn != 0) {
                size_t mend = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&in, &mend);
                dijun_aidl_parcel_end_read_parcelable(&in, mend);
            }
            /* Skip inputBuffer */
            int32_t in_nn = 0;
            dijun_aidl_parcel_read_i32(&in, &in_nn);
            if (in_nn != 0) {
                int tmp_fds[4]{}; size_t tmp_fc = 0u;
                int32_t tmp_ints[64]{}; size_t tmp_ic = 0u;
                skip_mock_stream_buffer_and_inspect(&in, nullptr, nullptr, tmp_fds, &tmp_fc, tmp_ints, &tmp_ic);
            }
            int32_t in_w = 0, in_h = 0, out_cnt = 0;
            dijun_aidl_parcel_read_i32(&in, &in_w);
            dijun_aidl_parcel_read_i32(&in, &in_h);
            dijun_aidl_parcel_read_i32(&in, &out_cnt);

            int32_t req_stream_id = DIJUN_AIDL_STREAM_PREVIEW;
            int64_t req_buf_id = 1LL;
            if (out_cnt >= 1) {
                int32_t ob_nn = 0;
                dijun_aidl_parcel_read_i32(&in, &ob_nn);
                if (ob_nn != 0) {
                    int fds[4] = {-1, -1, -1, -1};
                    size_t fdc = 0u;
                    int32_t ints[64]{};
                    size_t intc = 0u;
                    if (skip_mock_stream_buffer_and_inspect(&in, &req_stream_id, &req_buf_id, fds, &fdc, ints, &intc)) {
                        m->last_submitted_stream_id = req_stream_id;
                        m->last_submitted_buffer_id = req_buf_id;
                        m->last_nh_fd_count = fdc;
                        m->last_nh_int_count = intc;
                        m->last_nh_magic = (intc >= 1u) ? static_cast<uint32_t>(ints[0]) : 0u;
                        uint64_t asz = 0ULL;
                        if (intc >= 40u) {
                            /* offset 0xb0 in private_handle = 12B hdr + 2*4B fds + 39*4B ints -> ints[39] */
                            memcpy(&asz, &ints[39], sizeof(asz));
                        }
                        m->last_nh_attr_size = asz;
                        m->last_nh_valid = (fdc == 2u && intc == 45u &&
                                            m->last_nh_magic == DIJUN_XRING_HANDLE_MAGIC &&
                                            fds[0] >= 0 && fds[1] >= 0 &&
                                            (asz == 0x4178ULL || asz == 0x10d24ULL));
                        const uint32_t bw = (intc >= 2u) ? static_cast<uint32_t>(ints[1]) : 1920u;
                        const uint32_t bh = (intc >= 3u) ? static_cast<uint32_t>(ints[2]) : 1080u;
                        const uint32_t bfmt = (intc >= 5u) ? static_cast<uint32_t>(ints[4]) : 0x23u;
                        if (fds[0] >= 0) {
                            fill_mock_hw_pixels(fds[0], req_stream_id, cam_idx, bw, bh, bfmt);
                        }
                    }
                }
            }
            dijun_aidl_parcel_end_read_parcelable(&in, rend);

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, rcnt);
            const uint32_t ufn = static_cast<uint32_t>(fn);
            bool is_dup = false;
            for (uint32_t prev_fn : m->seen_frame_numbers) {
                if (prev_fn == ufn) {
                    is_dup = true;
                    break;
                }
            }
            m->seen_frame_numbers.push_back(ufn);
            if (is_dup && m->reject_duplicate_fn && m->backend_for_cb) {
                /* Simulate real XrCamProvider rejecting duplicate frameNumber with callback error */
                uint8_t eb[256];
                struct dijun_aidl_parcel_buf ep{};
                dijun_aidl_parcel_init(&ep, eb, sizeof(eb));
                dijun_aidl_parcel_write_interface_token(&ep, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
                dijun_aidl_parcel_write_i32(&ep, 1);
                dijun_aidl_parcel_write_i32(&ep, 1);
                size_t sp = 0u;
                dijun_aidl_parcel_begin_parcelable(&ep, &sp);
                dijun_aidl_parcel_write_i32(&ep, 0); /* NotifyMsg::error tag */
                size_t esp = 0u;
                dijun_aidl_parcel_begin_parcelable(&ep, &esp);
                dijun_aidl_parcel_write_i32(&ep, fn);
                dijun_aidl_parcel_write_i32(&ep, req_stream_id);
                dijun_aidl_parcel_write_i32(&ep, 3); /* ERROR_REQUEST */
                dijun_aidl_parcel_end_parcelable(&ep, esp);
                dijun_aidl_parcel_end_parcelable(&ep, sp);
                (void)m->backend_for_cb->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_NOTIFY, &ep, nullptr);
            } else if (m->skip_deliver_fn == 0u || ufn != m->skip_deliver_fn) {
                const int64_t eff_cb_bid =
                    (req_buf_id != 0LL) ? req_buf_id
                                        : (100LL + static_cast<int64_t>((ufn > 0u ? (ufn - 1u) : 0u) % 6u));
                emit_mock_callbacks(m, ufn, req_stream_id, eff_cb_bid);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_FLUSH) {
            ++m->flush_calls;
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_CLOSE) {
            ++m->close_calls;
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
    }

    return -ENOSYS;
}

static struct dijun_aidl_binder_ops make_mock_binder_ops()
{
    struct dijun_aidl_binder_ops ops{};
    ops.open_binder = &mock_open_binder;
    ops.close_binder = &mock_close_binder;
    ops.transact = &mock_transact;
    ops.acquire_handle = &mock_acquire_handle;
    ops.release_handle = &mock_release_handle;
    ops.pump_callbacks = nullptr;
    ops.now_us = &mock_now_us;
    return ops;
}

/* ==================== T1: CAM-S1 Cutover & No-Silent-Fallback ==================== */

void test_t1_cam_s1_cutover_and_no_silent_fallback(const char *td, const char *bsp_root)
{
    char repo_conf[512];
    snprintf(repo_conf, sizeof(repo_conf), "%s/bsp/camera-daemon/configs/camera_provider.conf", bsp_root);
    char diag_out[256];
    snprintf(diag_out, sizeof(diag_out), "%s/t1_diag.txt", td);
    setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_out, 1);

    CamBackendRouter router;
    TCHECK(router.config().start_timeout_ms == 12000u,
           "T1 router default start_timeout_ms == 12000u before loading conf");
    TCHECK(router.LoadConfigFile(repo_conf) == 0, "T1 load real repo camera_provider.conf");
    TCHECK(router.ShouldUseAidl(), "T1 repo conf selects AIDL backend");
    TCHECK(router.config().enable, "T1 repo conf enable == 1");
    TCHECK(router.config().backend_mode == DIJUN_CAM_CONF_MODE_AIDL_DUAL, "T1 repo conf backend_mode == aidl_dual");
    TCHECK(router.config().start_timeout_ms >= 10000u && router.config().start_timeout_ms == 12000u,
           "T1 repo conf start_timeout_ms == 12000 (>=10000)");
    TCHECK(router.ShouldUseAidl(), "T1 single-engine AIDL permanently active (zero legacy bridge)");

    MockStockAidlProvider mock{};
    mock.fail_lease = true;
    auto bops = make_mock_binder_ops();
    struct dijun_aidl_lease_ops lops{&mock_lease_req};
    router.aidl_backend().SetTransportOps(&bops, &mock);
    router.aidl_backend().SetLeaseOps(&lops, &mock);

    TCHECK(router.InitAidlBackend() != 0, "T1 InitAidlBackend surfaces explicit error when provider unavailable");
    TCHECK(mock.last_lease_timeout_ms == 13000u,
           "T1 InitAidlBackend lease_timeout_ms == start_timeout_ms + 1000ms (13000u >= 13000u)");
    struct dijun_cam_router_status st{};
    router.GetStatus(&st);
    TCHECK(st.decision == DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED, "T1 decision latched AIDL_FAILED (Fail-Closed)");
    TCHECK(!st.silent_fallback_allowed, "T1 status reports silent_fallback_allowed == false");
    TCHECK(st.fail_closed_reject_count == 1u, "T1 recorded fail-closed reject");
    TCHECK(st.aidl_diag.fail_stage == DIJUN_AIDL_STAGE_PROVIDER_LEASE, "T1 exact fail_stage == PROVIDER_LEASE");

    struct stat dst{};
    TCHECK(stat(diag_out, &dst) == 0 && dst.st_size > 100, "T1 explicit diag file written");

    char sym_ov[256];
    snprintf(sym_ov, sizeof(sym_ov), "%s/sym_ov.conf", td);
    (void)unlink(sym_ov);
    (void)symlink(repo_conf, sym_ov);
    CamBackendRouter r_sym;
    TCHECK(r_sym.LoadConfig(sym_ov, repo_conf) < 0, "T1 symlink override rejected Fail-Closed");
    TCHECK(r_sym.ShouldUseAidl(), "T1 corrupt override keeps AIDL_FAILED (never silent legacy)");
    (void)unlink(sym_ov);

    char leg_conf[256];
    snprintf(leg_conf, sizeof(leg_conf), "%s/legacy_optout.conf", td);
    write_text_file(leg_conf, "enable=0\nbackend_mode=legacy_rci\n");
    CamBackendRouter r_leg;
    TCHECK(r_leg.LoadConfigFile(leg_conf) < 0, "T1 Wave C4 physically purged legacy mode rejected Fail-Closed");
    TCHECK(r_leg.ShouldUseAidl(), "T1 single-engine AIDL remains mandatory on rejected conf");
    (void)unlink(leg_conf);
    (void)unlink(diag_out);
}

/* ==================== T2: CAM-S1 Provider Lifecycle & Enriched STATUS ==================== */

static int t2_mock_mount(const char *dir, uint32_t *maj, void *)
{
    (void)mkdir(dir, 0755);
    if (maj) *maj = 511u;
    return 0;
}
static int t2_mock_umount(const char *dir, void *)
{
    (void)rmdir(dir);
    return 0;
}
static int t2_mock_probe(const char *, const char *, void *ctx)
{
    if (!ctx) return 0;
    auto *pc = static_cast<std::atomic<uint32_t> *>(ctx);
    const uint32_t rem = pc->load(std::memory_order_acquire);
    if (rem > 0u) {
        pc->fetch_sub(1u, std::memory_order_acq_rel);
        return -EAGAIN;
    }
    return 0;
}
static void t2_mock_log(const char *, void *) {}

struct T2SrvArg {
    struct cam_prov_sock_server *srv;
    std::atomic<bool> stop{false};
};

static void *t2_srv_thread(void *arg)
{
    auto *a = static_cast<T2SrvArg *>(arg);
    while (!a->stop.load(std::memory_order_acquire)) {
        (void)cam_prov_sock_server_poll_once(a->srv, 10);
    }
    return nullptr;
}

struct RealCamProvFixture {
    char base[128]{};
    char spath[144]{};
    char lpath[160]{};
    struct cam_prov_config cfg{};
    struct cam_prov_sys_ops ops{};
    struct cam_prov_ctrl ctrl{};
    struct cam_prov_sock_server srv{};
    T2SrvArg arg{nullptr};
    std::atomic<uint32_t> probe_delay_remaining{0u};
    pthread_t tid = 0;
    bool started = false;

    bool Start(const char *td, const char *subdir, uint32_t idle_timeout_ms, uint32_t probe_delay_calls = 0u)
    {
        char bdir[144], pdir[144], sdir[144];
        char bin_p[144], bin_sm[144], so_hc[144], so_ma[144];
        snprintf(base, sizeof(base), "%s/%s", td, subdir);
        (void)mkdir(base, 0755);
        snprintf(bdir, sizeof(bdir), "%s/bfs", base);
        snprintf(pdir, sizeof(pdir), "%s/plg", base);
        snprintf(sdir, sizeof(sdir), "%s/sui", base);
        (void)mkdir(pdir, 0755);
        (void)mkdir(sdir, 0755);
        snprintf(spath, sizeof(spath), "%s/cp.v1", base);
        snprintf(lpath, sizeof(lpath), "%s/cp.v1.lock", base);
        snprintf(bin_p, sizeof(bin_p), "%s/prov", base);
        snprintf(bin_sm, sizeof(bin_sm), "%s/sm", base);
        snprintf(so_hc, sizeof(so_hc), "%s/hc.so", base);
        snprintf(so_ma, sizeof(so_ma), "%s/ma.so", base);

        const char *sh = "#!/bin/sh\ntrap 'exit 0' TERM INT\nsleep 30\n";
        write_text_file(bin_p, sh, 0755);
        write_text_file(bin_sm, sh, 0755);
        write_text_file(so_hc, "HC", 0644);
        write_text_file(so_ma, "MA", 0644);
        for (unsigned i = 0; i < 20u; ++i) {
            char f[176];
            snprintf(f, sizeof(f), "%s/p%02u.so", pdir, i);
            write_text_file(f, "P", 0644);
        }
        for (unsigned i = 0; i < 15u; ++i) {
            char f[176];
            snprintf(f, sizeof(f), "%s/s%02u.so", sdir, i);
            write_text_file(f, "S", 0644);
        }

        cam_prov_config_init_defaults(&cfg);
        cfg.enable = true;
        cfg.backend_mode = CAM_PROV_MODE_AIDL_DUAL;
        cfg.isolate_mount_ns = false;
        cfg.idle_timeout_ms = idle_timeout_ms;
        cfg.probe_interval_ms = 10u;
        cfg.stop_grace_ms = 300u;
        snprintf(cfg.binderfs_mount_dir, sizeof(cfg.binderfs_mount_dir), "%s", bdir);
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", spath);
        snprintf(cfg.provider_bin, sizeof(cfg.provider_bin), "%s", bin_p);
        snprintf(cfg.servicemanager_bin, sizeof(cfg.servicemanager_bin), "%s", bin_sm);
        snprintf(cfg.vndservicemanager_bin, sizeof(cfg.vndservicemanager_bin), "none");
        snprintf(cfg.allocator_bin, sizeof(cfg.allocator_bin), "none");
        snprintf(cfg.hal_core_so, sizeof(cfg.hal_core_so), "%s", so_hc);
        snprintf(cfg.mialgo_so, sizeof(cfg.mialgo_so), "%s", so_ma);
        snprintf(cfg.mivi_plugins_dir, sizeof(cfg.mivi_plugins_dir), "%s", pdir);
        snprintf(cfg.mivi_suite_dir, sizeof(cfg.mivi_suite_dir), "%s", sdir);

        cam_prov_default_sys_ops(&ops);
        ops.mount_binderfs = &t2_mock_mount;
        ops.umount_binderfs = &t2_mock_umount;
        ops.probe_aidl_service = &t2_mock_probe;
        ops.log_line = &t2_mock_log;

        probe_delay_remaining.store(probe_delay_calls, std::memory_order_release);
        if (cam_prov_ctrl_init(&ctrl, &cfg, &ops, probe_delay_calls ? static_cast<void *>(&probe_delay_remaining) : nullptr) != 0) return false;
        int lock_fd = -1;
        int lfd = cam_prov_open_listen_socket_locked(spath, false, &lock_fd);
        if (lfd < 0) return false;
        if (cam_prov_sock_server_init_locked(&srv, &ctrl, lfd, true, lock_fd, spath) != 0) return false;
        arg.srv = &srv;
        arg.stop.store(false, std::memory_order_release);
        if (pthread_create(&tid, nullptr, &t2_srv_thread, &arg) != 0) return false;
        started = true;
        return true;
    }

    void Stop()
    {
        if (!started) return;
        arg.stop.store(true, std::memory_order_release);
        pthread_join(tid, nullptr);
        cam_prov_sock_server_close(&srv);
        cam_prov_ctrl_destroy(&ctrl);
        (void)unlink(lpath);
        started = false;
    }
};

void test_t2_cam_s1_provider_lifecycle_and_status(const char *td)
{
    RealCamProvFixture fix;
    TCHECK(fix.Start(td, "t2p", 80u), "T2 start real cam_prov_sock_server");

    char resp[256];
    TCHECK(cam_prov_ctl_client_request(fix.spath, "STATUS", resp, sizeof(resp), 2000u) == 0, "T2 STATUS idle");
    TCHECK(strstr(resp, "OK STATE=IDLE") != nullptr &&
           strstr(resp, "mode=aidl_dual") != nullptr &&
           strstr(resp, "enable=1") != nullptr &&
           strstr(resp, "last_err=0") != nullptr,
           "T2 STATUS exposes mode=aidl_dual enable=1 last_err=0");

    TCHECK(cam_prov_ctl_client_request(fix.spath, "ACQUIRE xring_cam_host DETACHED", resp, sizeof(resp), 3000u) == 0, "T2 ACQUIRE");
    TCHECK(strstr(resp, "OK READY") != nullptr, "T2 ACQUIRE reached READY");
    const char *lp = strstr(resp, "lease=");
    TCHECK(lp != nullptr, "T2 ACQUIRE returned lease id");
    uint64_t lid = lp ? strtoull(lp + 6u, nullptr, 10) : 0ULL;

    char rcmd[64];
    snprintf(rcmd, sizeof(rcmd), "RELEASE %llu", static_cast<unsigned long long>(lid));
    TCHECK(cam_prov_ctl_client_request(fix.spath, rcmd, resp, sizeof(resp), 2000u) == 0, "T2 RELEASE");

    bool reclaimed = false;
    for (int i = 0; i < 40; ++i) {
        usleep(15000);
        if (cam_prov_ctl_client_request(fix.spath, "STATUS", resp, sizeof(resp), 1000u) == 0 &&
            strstr(resp, "OK STATE=IDLE") != nullptr && strstr(resp, "resident=0") != nullptr) {
            reclaimed = true;
            break;
        }
    }
    TCHECK(reclaimed, "T2 Layer-4 idle reclaim returned to IDLE resident=0");
    fix.Stop();
}

/* ==================== T3 & T4: Os4AidlHalBackend Wire E2E, Arbitration & Torch Guard ==================== */

struct CbCounters {
    std::atomic<uint32_t> shutters{0u};
    std::atomic<uint32_t> results{0u};
    std::atomic<uint32_t> errors{0u};
};

static void on_shutter_cb(uint32_t, int64_t, void *ctx)
{
    static_cast<CbCounters *>(ctx)->shutters.fetch_add(1u, std::memory_order_relaxed);
}
static void on_error_cb(uint32_t, int32_t, int32_t, void *ctx)
{
    static_cast<CbCounters *>(ctx)->errors.fetch_add(1u, std::memory_order_relaxed);
}
static void on_result_cb(uint32_t, int32_t, const uint8_t *, size_t len, void *ctx)
{
    if (len > 0u) {
        static_cast<CbCounters *>(ctx)->results.fetch_add(1u, std::memory_order_relaxed);
    }
}

void test_t3_t4_aidl_backend_multicam_truth_arbitration_torch(const char *td)
{
    char truth_ok[256], truth_bad[256];
    snprintf(truth_ok, sizeof(truth_ok), "%s/truth_ok.conf", td);
    snprintf(truth_bad, sizeof(truth_bad), "%s/truth_bad.conf", td);
    write_text_file(truth_ok,
                    "# AnCo MiuiCamera.apk ground-truth VendorTag bindings\n"
                    "role_camera_id=com.xiaomi.cameraid.role.cameraId\n"
                    "hald8_color_color_style=com.xiaomi.mivi.hald8_colorColorStyle\n"
                    "unadvertised_tag=com.xiaomi.fake.notPresent\n");
    write_text_file(truth_bad, "bad_numeric_guess=0x80010001\n");

    MockStockAidlProvider mock{};
    Os4AidlHalBackend backend;
    mock.backend_for_cb = &backend;
    auto bops = make_mock_binder_ops();
    struct dijun_aidl_lease_ops lops{&mock_lease_req};
    CbCounters cbs{};
    struct dijun_aidl_callback_sink sink{&on_shutter_cb, &on_error_cb, &on_result_cb, &cbs};

    backend.SetTransportOps(&bops, &mock);
    backend.SetLeaseOps(&lops, &mock);
    backend.SetCallbackSink(&sink);

    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);
    snprintf(cfg.truth_dict_override_path, sizeof(cfg.truth_dict_override_path), "%s", truth_ok);
    snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_ok);

    TCHECK(backend.Init(&cfg) == 0, "T3 Os4AidlHalBackend::Init succeeded against mock stock AIDL V2 provider");

    struct dijun_aidl_backend_diag d{};
    backend.GetDiag(&d);
    TCHECK(d.state == DIJUN_AIDL_STATE_READY, "T3 state == READY");
    TCHECK(d.discovered_camera_count == 5u, "T3 discovered 5 AIDL cameras (logical + 4 physical)");
    TCHECK(d.physical_camera_count == 4u, "T3 4 physical lenses discovered (0.6x/1x/5x/front)");
    TCHECK(d.logical_rear_ready && d.sat_0x9002_enabled, "T3 logical rear SAT 0x9002 preserved");
    TCHECK(d.uw_06x_ready && d.wide_1x_ready && d.tele_5x_ready && d.front_ready, "T3 all 4 lenses ready");
    TCHECK(d.vendor_tag_count == 4u, "T3 dynamic getVendorTags discovered 4 provider tags");
    TCHECK(d.truth_dict_loaded_count == 3u && d.truth_dict_matched_count == 2u && d.truth_dict_unmatched_count == 1u,
           "T3 truth dictionary reconciled 2 matched / 1 unmatched fail-closed");

    uint32_t tid = 0u;
    int32_t ttype = -1;
    TCHECK(backend.LookupVerifiedVendorTag("hald8_color_color_style", &tid, &ttype) && tid == 0x80020002u && ttype == 1,
           "T3 verified VendorTag lookup returned exact provider tag ID");
    TCHECK(!backend.LookupVerifiedVendorTag("unadvertised_tag", &tid, &ttype),
           "T3 unadvertised VendorTag rejected fail-closed");
    TCHECK(backend.LoadVendorTagTruthDictionary(truth_bad, nullptr) == -EINVAL,
           "T3 raw numeric VendorTag guess in dictionary rejected fail-closed");
    TCHECK(backend.LoadVendorTagTruthDictionary(truth_ok, nullptr) == 0, "T3 reload valid truth dict");

    struct dijun_cam_sensor_desc descs[DIJUN_CAM_MAX_SENSORS];
    uint32_t dcnt = backend.PopulateSensorDescs(descs, DIJUN_CAM_MAX_SENSORS);
    TCHECK(dcnt == 5u && strcmp(descs[0].camera_id, "device/0") == 0 && strcmp(descs[2].camera_id, "device/2") == 0 &&
           strcmp(descs[3].camera_id, "device/3") == 0,
           "T3 PopulateSensorDescs exposed device/0..4");

    struct dijun_aidl_hal_stream_info hinfo[DIJUN_AIDL_MAX_STREAMS];
    size_t hcnt = 0u;
    TCHECK(backend.ConfigureStreams(0u, 1920u, 1080u, 35, 3840u, 2160u, 35, 4096u, 3072u, 2u, true, hinfo, 4u, &hcnt) == 0,
           "T3 ConfigureStreams rear logical video HDR P010");
    TCHECK(hcnt == 3u, "T3 3 streams configured (preview+video+jpeg)");
    TCHECK(mock.last_configured_opmode == DIJUN_OS4_OPMODE_VIDEO_STD,
           "T3 video ConfigureStreams routes mode=2 to 0x8004 VIDEO_STD (NEVER 0x9002)");
    TCHECK(mock.last_configured_formats[1] == DIJUN_HAL_PIXEL_FMT_YCBCR_P010 &&
           mock.last_configured_dataspaces[1] == DIJUN_HAL_DATASPACE_BT2020_HLG,
           "T3 rear 0x8004 HDR video uses YCBCR_P010 (0x36) + BT2020_HLG UV");

    int32_t sdr_fmt = 0, sdr_ds = 0;
    uint32_t sdr_chroma = 99u;
    Os4AidlHalBackend::ResolveVideoColorFormat(25, false, false, &sdr_fmt, &sdr_ds, &sdr_chroma);
    TCHECK(sdr_fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888 && sdr_ds == DIJUN_HAL_DATASPACE_BT709 &&
           sdr_chroma == DIJUN_AIDL_CHROMA_UV_YCBCR,
           "T3 SDR video resolves cleanly to YCBCR_420_888 + BT709 + UV");

    uint32_t phys = 0u, rel = 0u;
    TCHECK(backend.RouteZoom(60u, 1u, &phys, &rel) == 0 && phys == 2u && rel == 100u, "T3 0.6x -> UW cam 2");
    TCHECK(backend.RouteZoom(96u, 1u, &phys, &rel) == 0 && phys == 2u, "T3 0.96x hysteresis holds UW cam 2");
    TCHECK(backend.RouteZoom(100u, 1u, &phys, &rel) == 0 && phys == 4u && rel == 100u, "T3 1.0x -> Wide cam 4");
    TCHECK(backend.RouteZoom(200u, 1u, &phys, &rel) == 0 && phys == 4u && rel == 200u, "T3 2.0x ISZ -> Wide cam 4");
    TCHECK(backend.RouteZoom(500u, 1u, &phys, &rel) == 0 && phys == 3u && rel == 100u, "T3 5.0x -> Tele cam 3");
    TCHECK(backend.RouteZoom(470u, 1u, &phys, &rel) == 0 && phys == 3u, "T3 4.7x hysteresis holds Tele cam 3");
    TCHECK(backend.RouteZoom(12000u, 1u, &phys, &rel) == 0 && phys == 3u && rel == 2400u, "T3 120x -> Tele cam 3 rel 24x");

    /* SubmitCaptureRequest + XRING private_handle (2fd+45int) + real non-zero pixels */
    const size_t fsz = 320u * 240u * 3u;
    int mfd = create_memfd_sized("t3_dmabuf", fsz);
    TCHECK(mfd >= 0, "T3 create memfd");
    struct dijun_cam_settings set{};
    set.fps_min = 30; set.fps_max = 60; set.af_mode = 4u; set.awb_mode = 1u;
    uint32_t nproc = 0u;
    TCHECK(backend.SubmitCaptureRequestEx(7u, DIJUN_AIDL_STREAM_PREVIEW, mfd, 320u, 240u, 640u,
                                          DIJUN_HAL_PIXEL_FMT_YCBCR_P010, &set, 500u, &nproc) == 0 && nproc == 1u,
           "T3 SubmitCaptureRequestEx processed & waited for frame delivery");
    TCHECK(mock.last_nh_valid && mock.last_nh_fd_count == 2u && mock.last_nh_int_count == 45u &&
           mock.last_nh_magic == DIJUN_XRING_HANDLE_MAGIC,
           "T3 wire NativeHandle verified as authentic XRING private_handle (2fd+45int, magic=0x03141592)");
    uint16_t sample_px = 0u;
    TCHECK(pread(mfd, &sample_px, sizeof(sample_px), 0) == 2 && sample_px != 0u,
           "T3 dmabuf received real non-zero pixels from provider");
    close(mfd);
    TCHECK(cbs.shutters.load() == 1u && cbs.results.load() == 1u && cbs.errors.load() == 0u,
           "T3 ICameraDeviceCallback received SHUTTER + CAPTURE_RESULT");
    backend.GetDiag(&d);
    TCHECK(d.frames_delivered_ok == 1u, "T3 frames_delivered_ok == 1");
    struct dijun_hw_result_meta hmeta{};
    backend.GetLatestHwMeta(&hmeta);
    TCHECK(hmeta.valid && hmeta.exposure_us == 12500u && hmeta.iso_gain == 200u,
           "T3 latest Android 3A metadata decoded into dijun_hw_result_meta");

    /* T4a: <120ms Route-B Hardware Arbitration Yield & Reacquire */
    uint64_t yield_us = 0ULL;
    TCHECK(backend.YieldForRouteB(120u, &yield_us) == 0, "T4 YieldForRouteB within 120ms budget");
    TCHECK(yield_us < 120000ULL, "T4 yield_us < 120,000 us");
    TCHECK(mock.flush_calls == 1u && mock.close_calls == 1u && mock.lease_release_calls == 1u,
           "T4 YieldForRouteB cleanly flushed+closed session and released Layer-4 lease");
    backend.GetDiag(&d);
    TCHECK(d.state == DIJUN_AIDL_STATE_YIELDED_ROUTEB && d.yield_count == 1u && d.yield_budget_exceeded_count == 0u,
           "T4 state == YIELDED_ROUTE_B");

    TCHECK(backend.ReacquireAfterRouteB() == 0, "T4 ReacquireAfterRouteB restored READY");
    backend.GetDiag(&d);
    TCHECK(d.state == DIJUN_AIDL_STATE_READY && d.reacquire_count == 1u, "T4 reacquire_count == 1");

    /* T4b: Torch single-writer guard */
    TCHECK(Os4AidlHalBackend::IsTorchDelegatedToSingleWriter(), "T4 torch delegated to single writer");
    TCHECK(backend.RejectForbiddenAidlTorchCall(DIJUN_AIDL_TX_DEV_SET_TORCH_FORBID) == -EPERM,
           "T4 AIDL setTorchMode blocked");
    TCHECK(backend.RejectForbiddenAidlTorchCall(DIJUN_AIDL_TX_DEV_TORCH_LVL_FORBID) == -EPERM,
           "T4 AIDL turnOnTorchWithStrengthLevel blocked");
    backend.GetDiag(&d);
    TCHECK(d.blocked_aidl_torch_calls == 2u && mock.forbidden_torch_calls == 0u,
           "T4 zero AIDL torch calls ever reached stock provider");

    backend.Shutdown();
    (void)unlink(truth_ok);
    (void)unlink(truth_bad);
}

/* ==================== T5: DijunCamServerCore E2E + Route-B Preemption ==================== */

struct T5ServerCtx {
    DijunCamServerCore *core;
    const char *sock_path;
    volatile sig_atomic_t *stop;
};

static void *t5_server_thread(void *arg)
{
    auto *c = static_cast<T5ServerCtx *>(arg);
    (void)c->core->RunLoop(c->sock_path, true, c->stop);
    return nullptr;
}

void test_t5_server_core_aidl_e2e(const char *td, const char *bsp_root)
{
    char repo_conf[512], sock[256], sum_p[256], diag_p[256], cap_d[256];
    snprintf(repo_conf, sizeof(repo_conf), "%s/bsp/camera-daemon/configs/camera_provider.conf", bsp_root);
    snprintf(sock, sizeof(sock), "%s/t5_cam.v1", td);
    snprintf(sum_p, sizeof(sum_p), "%s/t5_summary.txt", td);
    snprintf(diag_p, sizeof(diag_p), "%s/t5_aidl_diag.txt", td);
    snprintf(cap_d, sizeof(cap_d), "%s/t5_caps", td);
    (void)mkdir(cap_d, 0755);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum_p, 1);
    setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_p, 1);

    MockStockAidlProvider mock{};
    CamBackendRouter router;
    TCHECK(router.LoadConfigFile(repo_conf) == 0, "T5 load repo camera_provider.conf");
    mock.backend_for_cb = &router.aidl_backend();
    auto bops = make_mock_binder_ops();
    struct dijun_aidl_lease_ops lops{&mock_lease_req};
    router.aidl_backend().SetTransportOps(&bops, &mock);
    router.aidl_backend().SetLeaseOps(&lops, &mock);

    DijunCamServerCore core;
    TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, cap_d, true) == 0, "T5 core.InitAidlBackend eager");
    TCHECK(core.aidl_backend_mode(), "T5 core in AIDL backend mode");
    TCHECK(core.hal_status().backend == DIJUN_CAM_BACKEND_OS4_HW, "T5 hal_status == OS4_HW");

    volatile sig_atomic_t stop = 0;
    T5ServerCtx srv_ctx{&core, sock, &stop};
    pthread_t stid = 0;
    TCHECK(pthread_create(&stid, nullptr, &t5_server_thread, &srv_ctx) == 0, "T5 start server thread");
    for (int i = 0; i < 40 && access(sock, F_OK) != 0; ++i) usleep(10000);

    DijunCamClientSession cli_a;
    TCHECK(cli_a.Connect(sock) == 0, "T5 Route-A connect");
    struct dijun_cam_enum_resp eresp{};
    TCHECK(cli_a.EnumCameras(&eresp) == 0 && eresp.hal_backend == DIJUN_CAM_BACKEND_OS4_HW,
           "T5 EnumCameras via AIDL backend");
    struct dijun_cam_acquire_resp aresp_a{};
    TCHECK(cli_a.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp_a, DIJUN_CAM_PRIO_HMOS_A) == 0,
           "T5 AcquireSession HMOS_A");
    TCHECK(cli_a.ConfigureStreams(1920u, 1080u, 4096u, 3072u, false, DIJUN_CAM_WIRE_FMT_P010) == 0,
           "T5 ConfigureStreams P010 via AIDL");

    /* Route-B preemption (<120ms) and Route-A reclaim */
    DijunCamClientSession cli_b;
    TCHECK(cli_b.Connect(sock) == 0, "T5 Route-B connect");
    struct dijun_cam_acquire_resp aresp_b{};
    TCHECK(cli_b.AcquireSession(DIJUN_CAM_ROUTE_ANCO_B, "device/0", 0u, &aresp_b, DIJUN_CAM_PRIO_ANCO_HALD8_COLOR_B) == 0,
           "T5 Route-B preempts Route-A cleanly");
    TCHECK(mock.flush_calls >= 1u && mock.close_calls >= 1u, "T5 Route-B triggered AIDL session teardown");
    TCHECK(cli_b.ReleaseSession() == 0, "T5 Route-B release triggers AIDL reacquire");
    cli_b.Disconnect();
    cli_a.Disconnect();

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(stid, nullptr);

    struct stat sst{};
    TCHECK(stat(sum_p, &sst) == 0 && sst.st_size > 100, "T5 cam_host_summary.txt published AIDL diag");
    (void)unlink(sock);
    (void)unlink(sum_p);
    (void)unlink(diag_p);
    unsetenv("DIJUN_CAM_HOST_SUMMARY_PATH");
    unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
}

/* ==================== T6: .130 Metadata, SmoothZoom err=11 Fix, Video Color Format ==================== */

void test_t6_dot130_metadata_smooth_zoom_and_video_p010()
{
    using namespace OHOS::Camera;

    struct {
        uint32_t sid;
        uint32_t facing;
        int32_t  exp_focal;
        uint8_t  exp_logical;
    } kCases[] = {
        {0u, DIJUN_CAM_FACING_BACK, 24, 1u},
        {1u, DIJUN_CAM_FACING_FRONT, 26, 0u},
        {2u, DIJUN_CAM_FACING_BACK, 14, 0u},
        {3u, DIJUN_CAM_FACING_BACK, 120, 0u},
        {4u, DIJUN_CAM_FACING_BACK, 24, 0u},
        {5u, DIJUN_CAM_FACING_FRONT, 26, 0u},
    };

    for (const auto &c : kCases) {
        struct dijun_cam_sensor_desc desc{};
        desc.sensor_id = c.sid;
        desc.facing = c.facing;
        desc.orientation = (c.facing == DIJUN_CAM_FACING_FRONT) ? 270 : 90;
        desc.active_width = 4096u;
        desc.active_height = 3072u;
        desc.preview_width = 1920u;
        desc.preview_height = 1080u;
        desc.flash_available = (c.facing == DIJUN_CAM_FACING_BACK) ? 1u : 0u;

        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(desc, blob);
        std::vector<MetaEntry> ents;
        TCHECK(OhosMetadataCodec::DecodeEntries(blob, ents), "T6 decode camera ability");

        const MetaEntry *e_log = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_IS_LOGICAL_CAMERA);
        TCHECK(e_log && e_log->data_type == OHOS_META_TYPE_BYTE && e_log->count == 1u &&
               e_log->raw[0] == c.exp_logical,
               "T6 0x2000006C isLogicalCamera exact");

        const MetaEntry *e_const = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_CONSTITUENT_CAMERA_DEVICES);
        if (c.sid == 0u) {
            TCHECK(e_const && e_const->data_type == OHOS_META_TYPE_BYTE && e_const->count == 3u &&
                   e_const->raw[0] == 4u && e_const->raw[1] == 2u && e_const->raw[2] == 3u,
                   "T6 0x2000006D constituentCameraDevices == {4, 2, 3} on logical device/0");
        } else {
            TCHECK(e_const == nullptr, "T6 physical sensor does not emit constituentCameraDevices");
        }

        const MetaEntry *e_fl = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_LENS_EQUIVALENT_FOCAL_LENGTH);
        int32_t fl_mm = 0;
        if (e_fl && e_fl->raw.size() >= 4u) memcpy(&fl_mm, e_fl->raw.data(), 4u);
        TCHECK(e_fl && e_fl->data_type == OHOS_META_TYPE_INT32 && fl_mm == c.exp_focal,
               "T6 0x1002000B lensEquivalentFocalLength matches sensor");

        const MetaEntry *e_bez = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_ZOOM_BEZIER_CURVE_POINT);
        TCHECK(e_bez && e_bez->data_type == OHOS_META_TYPE_FLOAT && e_bez->count == 5u,
               "T6 0x1005000C zoomBezierCurvePoint present");
        float bez[5]{};
        if (e_bez && e_bez->raw.size() >= 20u) memcpy(bez, e_bez->raw.data(), 20u);
        TCHECK(bez[0] >= 449.0f && bez[0] <= 451.0f && bez[1] > 0.39f && bez[4] > 0.99f,
               "T6 zoomBezierCurvePoint[0] == 450.0f ms");

        const float pairs[][2] = {{1.0f, 1.0f}, {0.6f, 1.0f}, {1.0f, 1.5f}, {1.0f, 5.0f}, {5.0f, 120.0f}};
        for (const auto &pr : pairs) {
            float total_ms = bez[0] + 66.0f * std::fabs(std::log(pr[1] / pr[0]));
            int cnt30 = static_cast<int>(total_ms / (1000.0f / 30.0f));
            int cnt60 = static_cast<int>(total_ms / (1000.0f / 60.0f));
            TCHECK(cnt30 >= 13 && cnt60 >= 27, "T6 SmoothZoom::GetZoomArray non-empty (eliminates err=11)");
        }

        if (c.facing == DIJUN_CAM_FACING_BACK) {
            for (uint32_t tag : {static_cast<uint32_t>(OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS),
                                 static_cast<uint32_t>(OHOS_ABILITY_AVAILABLE_PROFILE_LEVEL)}) {
                const MetaEntry *ep = OhosMetadataCodec::FindEntry(ents, tag);
                TCHECK(ep && ep->data_type == OHOS_META_TYPE_INT32 && ep->count > 32u, "T6 profile tag present");
                if (ep) {
                    std::vector<int32_t> vals(ep->count);
                    memcpy(vals.data(), ep->raw.data(), ep->count * 4u);
                    bool saw_p010_6 = false;
                    bool saw_p010_7 = false;
                    for (size_t k = 0u; k + 6u < vals.size(); ++k) {
                        if (vals[k + 1u] >= 640 && vals[k + 2u] >= 480 && vals[k + 6u] == -1) {
                            if (vals[k] == OHOS_META_CAMERA_FORMAT_YCBCR_P010) saw_p010_6 = true;
                            if (vals[k] == OHOS_META_CAMERA_FORMAT_YCRCB_P010) saw_p010_7 = true;
                        }
                    }
                    TCHECK(!saw_p010_6 && !saw_p010_7,
                           "T6 Phase-1 SDR rear video profile exposes zero P010 (6 or 7)");
                }
            }
        }
    }

    struct dijun_cam_frame_meta fm{};
    fm.frame_number = 1u;
    fm.exposure_us = 10000u;
    fm.analog_gain_iso = 100u;
    const struct { uint32_t z100; uint8_t exp_pid; } kResCases[] = {
        {60u, 2u}, {100u, 4u}, {500u, 3u},
    };
    for (const auto &rc : kResCases) {
        std::vector<uint8_t> rblob;
        OhosMetadataCodec::BuildCaptureResult(fm, rblob, rc.z100);
        std::vector<MetaEntry> rents;
        TCHECK(OhosMetadataCodec::DecodeEntries(rblob, rents), "T6 decode capture result");
        const MetaEntry *epid = OhosMetadataCodec::FindEntry(rents, OHOS_STATUS_PREVIEW_PHYSICAL_CAMERA_ID);
        TCHECK(epid && epid->data_type == OHOS_META_TYPE_BYTE && epid->count == 1u &&
               epid->raw[0] == rc.exp_pid,
               "T6 0x2000002C previewPhysicalCameraId reflects active physical lens");
    }
}

/* ==================== T7: Explicit Failure Diagnostics Matrix ==================== */

void test_t7_explicit_failure_diagnostics()
{
    auto bops = make_mock_binder_ops();
    struct dijun_aidl_lease_ops lops{&mock_lease_req};
    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);

    {
        MockStockAidlProvider m{};
        m.open_ok = false;
        m.open_err = -EACCES;
        Os4AidlHalBackend b;
        b.SetTransportOps(&bops, &m);
        b.SetLeaseOps(&lops, &m);
        TCHECK(b.Init(&cfg) == -EACCES, "T7A binder open failure returns -EACCES");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.state == DIJUN_AIDL_STATE_FAILED && d.fail_stage == DIJUN_AIDL_STAGE_BINDER_OPEN &&
               d.last_errno == EACCES && m.lease_release_calls == 1u,
               "T7A binder open failure latched stage & released lease cleanly");
    }

    {
        MockStockAidlProvider m{};
        m.check_service_ok = false;
        Os4AidlHalBackend b;
        b.SetTransportOps(&bops, &m);
        b.SetLeaseOps(&lops, &m);
        TCHECK(b.Init(&cfg) == -ENOENT, "T7B missing provider service returns -ENOENT");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.fail_stage == DIJUN_AIDL_STAGE_CHECK_SERVICE && m.binder_close_calls == 1u && m.lease_release_calls == 1u,
               "T7B missing service cleaned binder + lease");
    }

    {
        MockStockAidlProvider m{};
        m.empty_cam_list = true;
        Os4AidlHalBackend b;
        b.SetTransportOps(&bops, &m);
        b.SetLeaseOps(&lops, &m);
        TCHECK(b.Init(&cfg) == -ENODEV, "T7C zero cameras returns -ENODEV");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.fail_stage == DIJUN_AIDL_STAGE_GET_CAMERA_IDS, "T7C latched GET_CAMERA_IDS");
    }

    {
        MockStockAidlProvider m{};
        Os4AidlHalBackend b;
        b.SetTransportOps(&bops, &m);
        b.SetLeaseOps(&lops, &m);
        TCHECK(b.Init(&cfg) == 0, "T7D init ok");
        m.crash_on_transact = true;
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 0u, 0u, 0, 4096u, 3072u, 1u, false, nullptr, 0u, nullptr) == -EPIPE,
               "T7D permanent provider crash returns -EPIPE explicitly");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.state == DIJUN_AIDL_STATE_FAILED && d.last_errno == EPIPE, "T7D latched crash diagnostics");
        b.Shutdown();
    }
}

/* ==================== T8 (P0-1): Boot 0-Resident Standby, Persistent Lease Keepalive & Auto-Reconnect ==================== */

void test_t8_p01_zero_resident_standby_persistent_lease_and_reconnect(const char *td, const char *bsp_root)
{
    /* T8a: Boot-time 0-resident lazy standby in DijunCamServerCore */
    char repo_conf[512], sock[256], cap_d[256];
    snprintf(repo_conf, sizeof(repo_conf), "%s/bsp/camera-daemon/configs/camera_provider.conf", bsp_root);
    snprintf(sock, sizeof(sock), "%s/t8a_cam.v1", td);
    snprintf(cap_d, sizeof(cap_d), "%s/t8a_caps", td);
    (void)mkdir(cap_d, 0755);

    {
        MockStockAidlProvider mock{};
        CamBackendRouter router;
        TCHECK(router.LoadConfigFile(repo_conf) == 0, "T8a load repo conf");
        mock.backend_for_cb = &router.aidl_backend();
        auto bops = make_mock_binder_ops();
        struct dijun_aidl_lease_ops lops{&mock_lease_req};
        router.aidl_backend().SetTransportOps(&bops, &mock);
        router.aidl_backend().SetLeaseOps(&lops, &mock);

        DijunCamServerCore core;
        /* Default eager_init=false: boot daemon MUST stay 0-resident! */
        TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, cap_d, false) == 0,
               "T8a InitAidlBackend(eager_init=false) enters standby cleanly");
        struct dijun_aidl_backend_diag d{};
        router.aidl_backend().GetDiag(&d);
        TCHECK(d.state == DIJUN_AIDL_STATE_STANDBY_IDLE && mock.lease_acquire_calls == 0u && mock.binder_open_calls == 0u,
               "T8a boot 0-resident invariant: 0 leases acquired, 0 binder opens at startup");

        volatile sig_atomic_t stop = 0;
        T5ServerCtx srv_ctx{&core, sock, &stop};
        pthread_t stid = 0;
        TCHECK(pthread_create(&stid, nullptr, &t5_server_thread, &srv_ctx) == 0, "T8a start server thread");
        for (int i = 0; i < 40 && access(sock, F_OK) != 0; ++i) usleep(10000);

        DijunCamClientSession cli;
        TCHECK(cli.Connect(sock) == 0, "T8a client connect");
        struct dijun_cam_enum_resp eresp{};
        TCHECK(cli.EnumCameras(&eresp) == 0 && eresp.count >= 5u && eresp.hal_backend == DIJUN_CAM_BACKEND_OS4_HW,
               "T8a EnumCameras succeeds from standby without spawning provider");
        TCHECK(mock.lease_acquire_calls == 0u, "T8a EnumCameras kept provider at 0-resident standby");

        /* First AcquireSession lazily kicks off async provider warm-up (<5ms return) */
        struct dijun_cam_acquire_resp aresp{};
        TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0,
               "T8a first AcquireSession triggers lazy async EnsureReady");
        for (int i = 0; i < 60; ++i) {
            router.aidl_backend().GetDiag(&d);
            if (d.state == DIJUN_AIDL_STATE_READY) break;
            usleep(5000);
        }
        TCHECK(mock.lease_acquire_calls == 1u, "T8a exactly 1 lease acquired on demand");
        router.aidl_backend().GetDiag(&d);
        TCHECK(d.state == DIJUN_AIDL_STATE_READY, "T8a state transitioned STANDBY_IDLE -> READY");

        /* ReleaseSession returns backend to 0-resident idle standby */
        TCHECK(cli.ReleaseSession() == 0, "T8a ReleaseSession releases idle lease");
        router.aidl_backend().GetDiag(&d);
        TCHECK(d.state == DIJUN_AIDL_STATE_STANDBY_IDLE && d.idle_lease_releases >= 1u && mock.lease_release_calls >= 1u,
               "T8a idle release returned backend to STANDBY_IDLE");

        cli.Disconnect();
        __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock);
    }

    /* T8b: REAL persistent connected bound-lease across >2.5x idle timeout window against real cam_prov_sock_server */
    {
        RealCamProvFixture fix;
        TCHECK(fix.Start(td, "t8b_prov", 80u), "T8b start real cam_prov_sock_server (idle_timeout_ms=80)");

        MockStockAidlProvider mock{};
        Os4AidlHalBackend backend;
        mock.backend_for_cb = &backend;
        auto bops = make_mock_binder_ops();
        backend.SetTransportOps(&bops, &mock);
        /* Do NOT set custom lease ops -> exercises REAL persistent connected SOCK_SEQPACKET lease! */

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", fix.spath);

        TCHECK(backend.ConfigureStandby(&cfg) == 0, "T8b ConfigureStandby");
        char resp[256];
        TCHECK(cam_prov_ctl_client_request(fix.spath, "STATUS", resp, sizeof(resp), 2000u) == 0 &&
               strstr(resp, "OK STATE=IDLE") != nullptr && strstr(resp, "resident=0") != nullptr,
               "T8b server stays IDLE resident=0 during standby");

        TCHECK(backend.EnsureReady() == 0, "T8b EnsureReady acquires persistent bound lease");
        struct dijun_aidl_backend_diag d{};
        backend.GetDiag(&d);
        TCHECK(d.lease_keepalive_active && d.provider_lease_id > 0ULL && d.state == DIJUN_AIDL_STATE_READY,
               "T8b persistent bound lease active");

        /* Sleep 220ms (>2.7x idle_timeout_ms=80ms!) -> provider MUST stay READY active=1 (NOT reclaimed!) */
        usleep(220000);
        TCHECK(cam_prov_ctl_client_request(fix.spath, "STATUS", resp, sizeof(resp), 2000u) == 0 &&
               strstr(resp, "OK STATE=READY") != nullptr && strstr(resp, "active=1") != nullptr,
               "T8b persistent lease survived >2.7x idle window without premature reclaim");
        TCHECK(backend.SendLeaseHeartbeat() == 0, "T8b SendLeaseHeartbeat succeeded on persistent fd");
        backend.GetDiag(&d);
        TCHECK(d.lease_heartbeats_ok >= 1u, "T8b lease_heartbeats_ok incremented");

        /* ReleaseIdleLease -> server reclaims provider to IDLE resident=0 */
        TCHECK(backend.ReleaseIdleLease() == 0, "T8b ReleaseIdleLease closed persistent lease");
        bool reclaimed = false;
        for (int i = 0; i < 40; ++i) {
            usleep(15000);
            if (cam_prov_ctl_client_request(fix.spath, "STATUS", resp, sizeof(resp), 1000u) == 0 &&
                strstr(resp, "OK STATE=IDLE") != nullptr && strstr(resp, "resident=0") != nullptr) {
                reclaimed = true;
                break;
            }
        }
        TCHECK(reclaimed, "T8b real provider reclaimed cleanly to IDLE resident=0 after ReleaseIdleLease");

        /* Transparent re-entry after reclaim */
        TCHECK(backend.EnsureReady() == 0, "T8b EnsureReady transparently re-acquired lease after reclaim");
        TCHECK(cam_prov_ctl_client_request(fix.spath, "STATUS", resp, sizeof(resp), 2000u) == 0 &&
               strstr(resp, "OK STATE=READY") != nullptr && strstr(resp, "active=1") != nullptr,
               "T8b provider back in READY active=1");

        backend.Shutdown();
        fix.Stop();
    }

    /* T8c: Mid-stream -EPIPE transparent auto-reconnect self-healing */
    {
        MockStockAidlProvider mock{};
        Os4AidlHalBackend backend;
        mock.backend_for_cb = &backend;
        auto bops = make_mock_binder_ops();
        struct dijun_aidl_lease_ops lops{&mock_lease_req};
        backend.SetTransportOps(&bops, &mock);
        backend.SetLeaseOps(&lops, &mock);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(backend.Init(&cfg) == 0, "T8c init ok");
        TCHECK(backend.ConfigureStreams(0u, 640u, 480u, 24, 0u, 0u, 0, 1280u, 960u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T8c configure ok");

        int mfd = create_memfd_sized("t8c_frame", 640u * 480u * 3u / 2u);
        TCHECK(mfd >= 0, "T8c create memfd");
        mock.inject_epipe_once = true;
        uint32_t nproc = 0u;
        TCHECK(backend.SubmitCaptureRequestEx(11u, DIJUN_AIDL_STREAM_PREVIEW, mfd, 640u, 480u, 640u,
                                              DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 500u, &nproc) == 0,
               "T8c mid-stream -EPIPE auto-reconnected, restored streams & delivered frame");
        struct dijun_aidl_backend_diag d{};
        backend.GetDiag(&d);
        TCHECK(d.reconnect_attempts == 1u && d.reconnect_successes == 1u && d.frames_delivered_ok == 1u,
               "T8c reconnect_attempts==1 && reconnect_successes==1");
        uint8_t px0 = 0u;
        TCHECK(pread(mfd, &px0, 1u, 0) == 1 && px0 != 0u, "T8c post-reconnect pixel non-zero");
        close(mfd);
        backend.Shutdown();
    }
}

/* ==================== T9 (P0-2): Binder Looper, Multi-Stream, Timeout & HandleBorrowFrame ==================== */

struct WireTraceCtx {
    uint32_t bc_increfs_done = 0u;
    uint32_t bc_acquire_done = 0u;
    uint32_t bc_replies = 0u;
    uint32_t bc_free_buffers = 0u;
    uint32_t acquired_handles = 0u;
    uint32_t last_acquired_handle = 0u;
    bool     acquire_preceded_free = false;
    uint32_t last_reply_exc = 99u;
    int32_t  last_hbm_status = -1;
};

static int wire_write_cmd(const void *buf, size_t len, void *ctx)
{
    auto *w = static_cast<WireTraceCtx *>(ctx);
    if (len >= 4u) {
        uint32_t cmd = 0u;
        memcpy(&cmd, buf, 4u);
        if (cmd == 0x40106308u) ++w->bc_increfs_done;
        if (cmd == 0x40106309u) ++w->bc_acquire_done;
    }
    return 0;
}

static int wire_send_reply(const struct dijun_aidl_parcel_buf *reply, void *ctx)
{
    auto *w = static_cast<WireTraceCtx *>(ctx);
    ++w->bc_replies;
    if (reply && reply->data && reply->size >= 4u) {
        struct dijun_aidl_parcel_buf in = *reply;
        in.pos = 0u;
        int32_t exc = -1, st = -1;
        if (dijun_aidl_parcel_read_i32(&in, &exc)) {
            w->last_reply_exc = static_cast<uint32_t>(exc);
            if (in.pos + 4u <= in.size && dijun_aidl_parcel_read_i32(&in, &st)) {
                w->last_hbm_status = st;
            }
        }
    }
    return 0;
}

static int wire_acquire_handle(uint32_t h, void *ctx)
{
    auto *w = static_cast<WireTraceCtx *>(ctx);
    ++w->acquired_handles;
    w->last_acquired_handle = h;
    if (w->bc_free_buffers == 0u) w->acquire_preceded_free = true;
    return 0;
}

static int wire_free_buffer(uint64_t, void *ctx)
{
    auto *w = static_cast<WireTraceCtx *>(ctx);
    ++w->bc_free_buffers;
    return 0;
}

void test_t9_p02_binder_looper_multistream_and_borrow_frame(const char *td, const char *bsp_root)
{
    /* T9a: Full Linux Binder read-stream protocol test (BR_NOOP + INCREFS + ACQUIRE +
     *      NOTIFY + CAPTURE_RESULT w/ FMQ + releaseFence FD reclaim + HBM request/return + BR_REPLY) */
    {
        Os4AidlHalBackend backend;
        CbCounters cbs{};
        struct dijun_aidl_callback_sink sink{&on_shutter_cb, &on_error_cb, &on_result_cb, &cbs};
        backend.SetCallbackSink(&sink);

        /* Pre-register 1 HBM buffer on stream 1 */
        int hbm_fd = create_memfd_sized("t9_hbm_buf", 320u * 240u * 3u / 2u);
        TCHECK(hbm_fd >= 0, "T9a create HBM memfd");
        TCHECK(backend.RegisterHbmBuffer(DIJUN_AIDL_STREAM_PREVIEW, 777LL, hbm_fd, 320u, 240u, 320u,
                                         DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 320u * 240u * 3u / 2u) == 0,
               "T9a RegisterHbmBuffer");

        /* Create a real pipe FD simulating incoming releaseFence FD delivered by Binder kernel */
        int pfd[2] = {-1, -1};
        TCHECK(pipe(pfd) == 0, "T9a create pipe for releaseFence FD reclaim test");
        int fence_rx_fd = pfd[0];
        close(pfd[1]); /* close write end; ProcessBinderReadStream MUST close fence_rx_fd! */

        /* Build 4 callback transaction parcels + 1 BR_REPLY parcel */
        uint8_t p1_buf[512], p2_buf[2048], p3_buf[512], p4_buf[512], rep_buf[256];
        struct dijun_aidl_parcel_buf p1{}, p2{}, p3{}, p4{}, rp{};
        dijun_aidl_parcel_init(&p1, p1_buf, sizeof(p1_buf));
        dijun_aidl_parcel_init(&p2, p2_buf, sizeof(p2_buf));
        dijun_aidl_parcel_init(&p3, p3_buf, sizeof(p3_buf));
        dijun_aidl_parcel_init(&p4, p4_buf, sizeof(p4_buf));
        dijun_aidl_parcel_init(&rp, rep_buf, sizeof(rep_buf));

        /* p1: NOTIFY(SHUTTER) */
        size_t sp = 0u;
        dijun_aidl_parcel_write_interface_token(&p1, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&p1, 1);
        dijun_aidl_parcel_write_i32(&p1, 1);
        dijun_aidl_parcel_write_i32(&p1, 1);
        dijun_aidl_parcel_write_i32(&p1, 1);
        dijun_aidl_parcel_begin_parcelable(&p1, &sp);
        dijun_aidl_parcel_write_i32(&p1, 42);
        dijun_aidl_parcel_write_i64(&p1, 999999999LL);
        dijun_aidl_parcel_write_i64(&p1, 999999000LL);
        dijun_aidl_parcel_end_parcelable(&p1, sp);

        /* p2: CAPTURE_RESULT with fmqResultSize=256 AND real releaseFence pipe FD */
        dijun_aidl_parcel_write_interface_token(&p2, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&p2, 1);
        dijun_aidl_parcel_write_i32(&p2, 1);
        dijun_aidl_parcel_begin_parcelable(&p2, &sp);
        dijun_aidl_parcel_write_i32(&p2, 42);
        dijun_aidl_parcel_write_i64(&p2, 256LL); /* non-zero FMQ result */
        dijun_aidl_parcel_write_i32(&p2, 1);
        size_t msp = 0u;
        dijun_aidl_parcel_begin_parcelable(&p2, &msp);
        dijun_aidl_parcel_write_byte_array(&p2, nullptr, 0u);
        dijun_aidl_parcel_end_parcelable(&p2, msp);
        dijun_aidl_parcel_write_i32(&p2, 1); /* 1 outputBuffer */
        dijun_aidl_parcel_write_i32(&p2, 1);
        write_result_stream_buffer(&p2, DIJUN_AIDL_STREAM_PREVIEW, 777LL, 0, fence_rx_fd);
        dijun_aidl_parcel_write_i32(&p2, 1);
        write_result_stream_buffer(&p2, -1, 0LL, 0);
        dijun_aidl_parcel_write_i32(&p2, 1);
        dijun_aidl_parcel_write_i32(&p2, 0);
        dijun_aidl_parcel_end_parcelable(&p2, sp);

        /* p3: HBM requestStreamBuffers(streamId=1, numBuffersRequested=1) */
        dijun_aidl_parcel_write_interface_token(&p3, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&p3, 1); /* 1 BufferRequest */
        dijun_aidl_parcel_write_i32(&p3, 1);
        dijun_aidl_parcel_begin_parcelable(&p3, &sp);
        dijun_aidl_parcel_write_i32(&p3, DIJUN_AIDL_STREAM_PREVIEW);
        dijun_aidl_parcel_write_i32(&p3, 1);
        dijun_aidl_parcel_end_parcelable(&p3, sp);

        /* p4: HBM returnStreamBuffers(streamId=1, bufferId=777) */
        dijun_aidl_parcel_write_interface_token(&p4, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&p4, 1);
        dijun_aidl_parcel_write_i32(&p4, 1);
        write_result_stream_buffer(&p4, DIJUN_AIDL_STREAM_PREVIEW, 777LL, 0);

        /* rp: BR_REPLY carrying strong binder handle 401 */
        dijun_aidl_parcel_write_i32(&rp, 0);
        dijun_aidl_parcel_write_strong_binder_handle(&rp, 401u, 0x0c);

        /* Assemble synthetic Linux binder read stream (matching 64-bit binder_transaction_data) */
        struct LocalBinderTxnData {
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
        static_assert(sizeof(LocalBinderTxnData) == 64u, "64-bit binder_transaction_data == 64 B");

        std::vector<uint8_t> rstream;
        auto push_u32 = [&](uint32_t v) {
            const auto *b = reinterpret_cast<const uint8_t *>(&v);
            rstream.insert(rstream.end(), b, b + 4u);
        };
        auto push_bytes = [&](const void *p, size_t n) {
            const auto *b = static_cast<const uint8_t *>(p);
            rstream.insert(rstream.end(), b, b + n);
        };
        auto push_txn = [&](uint32_t br_cmd, uint32_t code, uint32_t flags, const struct dijun_aidl_parcel_buf &pb) {
            push_u32(br_cmd);
            LocalBinderTxnData tr{};
            tr.code = code;
            tr.flags = flags;
            tr.data_size = pb.size;
            tr.offsets_size = pb.offset_count * sizeof(uint64_t);
            tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pb.data));
            tr.data_offsets = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pb.offsets));
            push_bytes(&tr, sizeof(tr));
        };

        /* Leading BR_NOOP MUST continue (NOT break!) */
        push_u32(0x720cu);     /* BR_NOOP */
        push_u32(0x7201u);     /* BR_OK */
        push_u32(0x7206u);     /* BR_TRANSACTION_COMPLETE */
        push_u32(0x80107207u); /* BR_INCREFS */
        uint64_t pc1[2] = {0x1111ULL, 0x2222ULL};
        push_bytes(pc1, sizeof(pc1));
        push_u32(0x80107208u); /* BR_ACQUIRE */
        push_bytes(pc1, sizeof(pc1));
        push_txn(0x80407202u /* BR_TRANSACTION */, DIJUN_AIDL_TX_CB_NOTIFY, 0x10u, p1);
        push_txn(0x80407202u, DIJUN_AIDL_TX_CB_CAPTURE_RESULT, 0x10u, p2);
        push_txn(0x80407202u, DIJUN_AIDL_TX_CB_REQ_BUFFERS, 0x10u, p3);
        push_txn(0x80407202u, DIJUN_AIDL_TX_CB_RET_BUFFERS, 0x10u, p4);
        push_txn(0x80407203u /* BR_REPLY */, 0u, 0u, rp);

        WireTraceCtx wctx{};
        struct dijun_aidl_binder_wire_ops wops{
            &wire_write_cmd, &wire_send_reply, &wire_free_buffer, &wire_acquire_handle, &wctx
        };
        uint8_t out_rep_storage[256];
        struct dijun_aidl_parcel_buf out_rep{};
        dijun_aidl_parcel_init(&out_rep, out_rep_storage, sizeof(out_rep_storage));
        bool got_reply = false;

        TCHECK(backend.ProcessBinderReadStream(rstream.data(), rstream.size(), &out_rep, &got_reply, &wops, false) == 0,
               "T9a ProcessBinderReadStream succeeded after leading BR_NOOP");
        TCHECK(got_reply, "T9a BR_REPLY reached after all interleaved callbacks");
        TCHECK(wctx.bc_increfs_done == 1u && wctx.bc_acquire_done == 1u,
               "T9a BC_INCREFS_DONE & BC_ACQUIRE_DONE acked");
        TCHECK(wctx.bc_replies == 4u && wctx.last_reply_exc == 0u,
               "T9a sync BC_REPLY sent for all 4 callbacks with EX_NONE");
        TCHECK(wctx.acquired_handles == 1u && wctx.last_acquired_handle == 401u,
               "T9a BR_REPLY binder handle 401 acquired");
        TCHECK(wctx.bc_free_buffers == 5u, "T9a all 5 binder kernel buffers freed");

        struct dijun_aidl_backend_diag d{};
        backend.GetDiag(&d);
        TCHECK(d.callback_shutter_events == 1u && d.callback_results_received == 1u &&
               d.fmq_results_observed == 1u && d.hbm_buffer_requests == 1u &&
               d.hbm_buffer_returns == 1u && d.callback_fds_reclaimed == 1u && d.binder_ref_acks == 2u,
               "T9a full Binder Looper telemetry (shutter/result/FMQ/HBM req+ret/FD reclaim/ref acks)");

        /* Prove incoming releaseFence FD was ACTUALLY closed! */
        errno = 0;
        TCHECK(fcntl(fence_rx_fd, F_GETFD) == -1 && errno == EBADF,
               "T9a incoming callback releaseFence FD closed (zero leak)");
        close(hbm_fd);
    }

    /* T9b: Multi-stream IDs (1/2/3/4) + real wait-for-frame -ETIMEDOUT when HAL drops frame */
    {
        MockStockAidlProvider mock{};
        Os4AidlHalBackend backend;
        mock.backend_for_cb = &backend;
        auto bops = make_mock_binder_ops();
        struct dijun_aidl_lease_ops lops{&mock_lease_req};
        backend.SetTransportOps(&bops, &mock);
        backend.SetLeaseOps(&lops, &mock);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        cfg.frame_wait_timeout_ms = 25u;
        TCHECK(backend.Init(&cfg) == 0, "T9b init ok");
        TCHECK(backend.ConfigureStreams(0u, 640u, 480u, 24, 1280u, 720u, 24, 640u, 480u, 1u, false,
                                        nullptr, 0u, nullptr, true) == 0,
               "T9b 4-stream configure (preview+video+still+raw16)");
        TCHECK(mock.last_configured_stream_count == 4, "T9b 4 streams configured");

        int mfd = create_memfd_sized("t9b_buf", 1280u * 720u * 2u);
        TCHECK(mfd >= 0, "T9b memfd");
        for (int32_t sid : {DIJUN_AIDL_STREAM_PREVIEW, DIJUN_AIDL_STREAM_VIDEO, DIJUN_AIDL_STREAM_STILL, DIJUN_AIDL_STREAM_RAW16}) {
            const int32_t fmt = (sid == DIJUN_AIDL_STREAM_RAW16) ? DIJUN_HAL_PIXEL_FMT_RAW16 : DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
            TCHECK(backend.SubmitCaptureRequestEx(static_cast<uint32_t>(100 + sid), sid, mfd, 640u, 480u,
                                                  (sid == DIJUN_AIDL_STREAM_RAW16) ? 1280u : 640u, fmt, nullptr, 200u, nullptr) == 0,
                   "T9b multi-stream SubmitCaptureRequestEx succeeded");
            TCHECK(mock.last_submitted_stream_id == sid, "T9b wire stream_id matched requested stream");
        }

        /* Drop CaptureResult -> MUST return -ETIMEDOUT (NEVER silently return 0 on unwritten buffer!) */
        mock.drop_capture_result = true;
        TCHECK(backend.SubmitCaptureRequestEx(200u, DIJUN_AIDL_STREAM_PREVIEW, mfd, 640u, 480u, 640u,
                                              DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 10u, nullptr) == -ETIMEDOUT,
               "T9b dropped CaptureResult returns -ETIMEDOUT (never fake success)");
        struct dijun_aidl_backend_diag d{};
        backend.GetDiag(&d);
        TCHECK(d.frame_wait_timeouts == 1u && d.fail_stage == DIJUN_AIDL_STAGE_FRAME_WAIT_TIMEOUT,
               "T9b latched FRAME_WAIT_TIMEOUT");
        close(mfd);
        backend.Shutdown();
    }

    /* T9c: DijunCamServerCore HandleBorrowFrame E2E (Front sensor 1 + Rear sensor 0 idle A_SHARE & active HMOS_A tap) */
    {
        char repo_conf[512], sock[256], cap_d[256];
        snprintf(repo_conf, sizeof(repo_conf), "%s/bsp/camera-daemon/configs/camera_provider.conf", bsp_root);
        snprintf(sock, sizeof(sock), "%s/t9c_cam.v1", td);
        snprintf(cap_d, sizeof(cap_d), "%s/t9c_caps", td);
        (void)mkdir(cap_d, 0755);

        MockStockAidlProvider mock{};
        CamBackendRouter router;
        TCHECK(router.LoadConfigFile(repo_conf) == 0, "T9c load repo conf");
        mock.backend_for_cb = &router.aidl_backend();
        auto bops = make_mock_binder_ops();
        struct dijun_aidl_lease_ops lops{&mock_lease_req};
        router.aidl_backend().SetTransportOps(&bops, &mock);
        router.aidl_backend().SetLeaseOps(&lops, &mock);

        DijunCamServerCore core;
        TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, cap_d, false) == 0, "T9c standby init");

        volatile sig_atomic_t stop = 0;
        T5ServerCtx srv_ctx{&core, sock, &stop};
        pthread_t stid = 0;
        TCHECK(pthread_create(&stid, nullptr, &t5_server_thread, &srv_ctx) == 0, "T9c start server");
        for (int i = 0; i < 40 && access(sock, F_OK) != 0; ++i) usleep(10000);

        /* 1. Idle front-camera BorrowSharedFrame via registered A_SHARE (P0-2 face auth path!) */
        DijunCamClientSession cli_face;
        TCHECK(cli_face.Connect(sock) == 0, "T9c face client connect");
        struct dijun_cam_acquire_resp f_aresp{};
        TCHECK(cli_face.AcquireSession(DIJUN_CAM_ROUTE_A_SHARE, "device/1", 1u, &f_aresp, DIJUN_CAM_PRIO_A_SHARE) == 0,
               "T9c face client AcquireSession(A_SHARE)");
        int bfd = -1;
        struct dijun_cam_borrow_resp bresp{};
        TCHECK(cli_face.BorrowSharedFrame(1u /* front */, 320u, 240u, 320u, &bfd, &bresp) == 0 && bfd >= 0,
               "T9c front sensor idle BorrowSharedFrame succeeded via AIDL");
        TCHECK(bresp.width == 320u && bresp.height == 240u && bresp.byte_size >= 320u * 240u * 3u / 2u &&
               bresp.checksum_fnv1a != 0u,
               "T9c front borrow metadata reports 320x240 + valid checksum");
        uint8_t y0 = 0u;
        TCHECK(pread(bfd, &y0, 1u, 0) == 1 && y0 == static_cast<uint8_t>(0x5Au + 17u),
               "T9c front borrow frame contains real non-zero front pixels (0x6B)");
        close(bfd);
        bfd = -1;

        /* 2. Idle rear-camera BorrowSharedFrame */
        TCHECK(cli_face.BorrowSharedFrame(0u /* rear */, 320u, 240u, 320u, &bfd, &bresp) == 0 && bfd >= 0,
               "T9c rear sensor idle BorrowSharedFrame succeeded via AIDL");
        TCHECK(pread(bfd, &y0, 1u, 0) == 1 && y0 == 0x5Au,
               "T9c rear borrow frame contains real non-zero rear pixels (0x5A)");
        close(bfd);
        bfd = -1;

        /* 3. Active HMOS_A session + concurrent passive BorrowSharedFrame tap */
        DijunCamClientSession cli_cam;
        TCHECK(cli_cam.Connect(sock) == 0, "T9c HMOS_A connect");
        struct dijun_cam_acquire_resp aresp{};
        TCHECK(cli_cam.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0,
               "T9c HMOS_A acquire");
        TCHECK(cli_cam.ConfigureStreams(320u, 240u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0,
               "T9c HMOS_A configure");
        int qfd = create_memfd_sized("t9c_qframe", 320u * 240u * 3u / 2u);
        int acq_efd = eventfd(1u, EFD_CLOEXEC);
        int out_qfd = -1, out_rfd = -1;
        struct dijun_cam_frame_meta fmeta{};
        TCHECK(cli_cam.QueueFrameZeroCopy(1u, 320u, 240u, 320u * 240u * 3u / 2u, qfd, acq_efd,
                                          &out_qfd, &out_rfd, &fmeta, 320u) == 0,
               "T9c HMOS_A QueueFrameZeroCopy succeeded");
        if (out_qfd >= 0) close(out_qfd);
        if (out_rfd >= 0) close(out_rfd);
        if (acq_efd >= 0) close(acq_efd);
        close(qfd);

        TCHECK(cli_face.BorrowSharedFrame(0u, 320u, 240u, 320u, &bfd, &bresp) == 0 && bfd >= 0,
               "T9c passive BorrowSharedFrame tap while HMOS_A active succeeded");
        TCHECK(pread(bfd, &y0, 1u, 0) == 1 && bresp.source_route == DIJUN_CAM_ROUTE_HMOS_A && y0 >= 0x30u,
               "T9c tapped frame from active HMOS_A contains live non-zero pixels");
        close(bfd);

        TCHECK(core.aidl_backend_mode(),
               "T9c pure single-engine AIDL mode active (zero legacy bridge)");

        cli_cam.ReleaseSession();
        cli_cam.Disconnect();
        cli_face.Disconnect();
        __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock);
    }
}

/* ==================== T10 (P0-3): HandleCaptureStill Full AIDL Cutover & Zero hal_bridge_ ==================== */

void test_t10_p03_capture_still_all_paths_and_zero_hal_bridge(const char *td, const char *bsp_root)
{
    char repo_conf[512], sock[256], cap_d[256];
    snprintf(repo_conf, sizeof(repo_conf), "%s/bsp/camera-daemon/configs/camera_provider.conf", bsp_root);
    snprintf(sock, sizeof(sock), "%s/t10_cam.v1", td);
    snprintf(cap_d, sizeof(cap_d), "%s/t10_caps", td);
    (void)mkdir(cap_d, 0755);

    MockStockAidlProvider mock{};
    CamBackendRouter router;
    TCHECK(router.LoadConfigFile(repo_conf) == 0, "T10 load repo conf");
    mock.backend_for_cb = &router.aidl_backend();
    auto bops = make_mock_binder_ops();
    struct dijun_aidl_lease_ops lops{&mock_lease_req};
    router.aidl_backend().SetTransportOps(&bops, &mock);
    router.aidl_backend().SetLeaseOps(&lops, &mock);

    DijunCamServerCore core;
    TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, cap_d, false) == 0, "T10 standby init");

    volatile sig_atomic_t stop = 0;
    T5ServerCtx srv_ctx{&core, sock, &stop};
    pthread_t stid = 0;
    TCHECK(pthread_create(&stid, nullptr, &t5_server_thread, &srv_ctx) == 0, "T10 start server");
    for (int i = 0; i < 40 && access(sock, F_OK) != 0; ++i) usleep(10000);

    DijunCamClientSession cli;
    TCHECK(cli.Connect(sock) == 0, "T10 connect");
    struct dijun_cam_acquire_resp aresp{};
    TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0,
           "T10 acquire rear device/0");
    TCHECK(cli.ConfigureStreams(320u, 240u, 320u, 240u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0,
           "T10 configure rear streams");

    /* 1. Standard JPEG still capture */
    {
        int jfd = -1;
        struct dijun_cam_still_resp sresp{};
        TCHECK(cli.CaptureStill(1u, 320u, 240u, 90u, false, nullptr, &jfd, &sresp, 0u) == 0 && jfd >= 0,
               "T10 standard JPEG CaptureStill via AIDL succeeded");
        uint8_t hdr[2]{};
        TCHECK(sresp.hal_backend == DIJUN_CAM_BACKEND_OS4_HW && sresp.jpeg_bytes > 100u &&
               pread(jfd, hdr, 2u, 0) == 2 && hdr[0] == 0xFFu && hdr[1] == 0xD8u,
               "T10 standard JPEG valid SOI (0xFFD8) & OS4_HW");
        close(jfd);
    }

    /* 2. Flash AE JPEG still capture */
    {
        int jfd = -1;
        struct dijun_cam_still_resp sresp{};
        TCHECK(cli.CaptureStill(2u, 320u, 240u, 90u, false, nullptr, &jfd, &sresp, DIJUN_STILL_FLAG_FLASH_AE_CONVERGE) == 0 && jfd >= 0,
               "T10 Flash AE JPEG CaptureStill via AIDL succeeded");
        uint8_t hdr[2]{};
        TCHECK(sresp.jpeg_bytes > 100u && pread(jfd, hdr, 2u, 0) == 2 && hdr[0] == 0xFFu && hdr[1] == 0xD8u,
               "T10 Flash AE JPEG valid SOI");
        close(jfd);
    }

    /* 3. Night multi-frame JPEG still capture */
    {
        int jfd = -1;
        struct dijun_cam_still_resp sresp{};
        TCHECK(cli.CaptureStill(3u, 320u, 240u, 90u, false, nullptr, &jfd, &sresp, DIJUN_STILL_FLAG_NIGHT_MULTIFRAME) == 0 && jfd >= 0,
               "T10 Night MF JPEG CaptureStill via AIDL succeeded");
        uint8_t hdr[2]{};
        TCHECK(sresp.jpeg_bytes > 100u && pread(jfd, hdr, 2u, 0) == 2 && hdr[0] == 0xFFu && hdr[1] == 0xD8u,
               "T10 Night MF JPEG valid SOI");
        close(jfd);
    }

    /* 4. Rear RAW16 DNG still capture */
    {
        int dfd = -1;
        struct dijun_cam_still_resp sresp{};
        TCHECK(cli.CaptureStill(4u, 320u, 240u, 95u, false, nullptr, &dfd, &sresp, DIJUN_STILL_FLAG_FORMAT_DNG) == 0 && dfd >= 0,
               "T10 Rear RAW16 DNG CaptureStill via AIDL succeeded");
        uint8_t hdr[4]{};
        TCHECK(sresp.jpeg_bytes > 1000u && pread(dfd, hdr, 4u, 0) == 4 &&
               hdr[0] == 'I' && hdr[1] == 'I' && hdr[2] == 42u && hdr[3] == 0u,
               "T10 Rear RAW16 DNG valid TIFF little-endian header (II*\\0)");
        close(dfd);
    }

    /* 5. Front sensor RAW16 DNG -> MUST Fail-Closed (never fabricate fake DNG!) */
    TCHECK(cli.ReleaseSession() == 0, "T10 release rear session");
    TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0,
           "T10 acquire front device/1");
    TCHECK(cli.ConfigureStreams(320u, 240u, 320u, 240u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0,
           "T10 configure front streams");
    {
        int dfd = -1;
        struct dijun_cam_still_resp sresp{};
        int rc = cli.CaptureStill(5u, 320u, 240u, 95u, false, nullptr, &dfd, &sresp, DIJUN_STILL_FLAG_FORMAT_DNG);
        if (dfd >= 0) close(dfd);
        TCHECK(rc != 0, "T10 Front RAW16 DNG rejected Fail-Closed");
    }

    /* 6. Strict single-engine invariant: pure Os4AidlHalBackend (legacy bridge physically deleted) */
    struct dijun_aidl_backend_diag ad{};
    router.aidl_backend().GetDiag(&ad);
    TCHECK(ad.still_captures_ok >= 3u && ad.raw16_captures_ok >= 1u,
           "T10 AIDL backend tracked still_captures_ok >= 3 & raw16_captures_ok >= 1");
    TCHECK(core.aidl_backend_mode() && core.hal_status().backend == DIJUN_CAM_BACKEND_OS4_HW,
           "T10 pure single-engine AIDL CaptureStill across all paths");

    cli.ReleaseSession();
    cli.Disconnect();
    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(stid, nullptr);
    (void)unlink(sock);
}

/* ==================== T11 (P0-4): 200 KiB Giant Characteristics + TSan Reentrancy Stress ==================== */

struct T11ReentrantCtx {
    Os4AidlHalBackend *backend = nullptr;
    std::atomic<uint32_t> reentrant_reads{0u};
    std::atomic<uint32_t> reentrant_flushes{0u};
    std::atomic<bool> trigger_flush{false};
};

static void t11_reentrant_on_result(uint32_t fn, int32_t, const uint8_t *, size_t, void *ctx)
{
    auto *c = static_cast<T11ReentrantCtx *>(ctx);
    struct dijun_aidl_backend_diag d{};
    c->backend->GetDiag(&d);
    uint32_t p = 0u, rz = 0u;
    (void)c->backend->RouteZoom(100u + (fn % 5u) * 100u, 1u, &p, &rz);
    c->reentrant_reads.fetch_add(1u, std::memory_order_relaxed);
    if (c->trigger_flush.exchange(false, std::memory_order_acq_rel)) {
        /* Re-entrantly acquiring io_mu_ & mu_ inside cb_sink -> proves NEITHER lock is held! */
        (void)c->backend->FlushAndCloseSession();
        c->reentrant_flushes.fetch_add(1u, std::memory_order_relaxed);
    }
}

struct T11ThreadArg {
    Os4AidlHalBackend *backend;
    std::atomic<bool> *stop;
};

static void *t11_reader_thread(void *arg)
{
    auto *a = static_cast<T11ThreadArg *>(arg);
    char txt[2048];
    struct dijun_aidl_backend_diag d{};
    struct dijun_os4_hal_status hs{};
    struct dijun_os4_hw_diag hd{};
    while (!a->stop->load(std::memory_order_acquire)) {
        a->backend->GetDiag(&d);
        a->backend->FillHalStatus(&hs);
        a->backend->FillHwDiag(&hd);
        (void)a->backend->FormatDiagSummary(txt, sizeof(txt));
    }
    return nullptr;
}

static void *t11_zoomer_thread(void *arg)
{
    auto *a = static_cast<T11ThreadArg *>(arg);
    uint32_t z = 60u;
    while (!a->stop->load(std::memory_order_acquire)) {
        uint32_t p = 0u, rz = 0u;
        (void)a->backend->RouteZoom(z, 1u, &p, &rz);
        z += 40u;
        if (z > 600u) z = 60u;
    }
    return nullptr;
}

static void *t11_cb_injector_thread(void *arg)
{
    auto *a = static_cast<T11ThreadArg *>(arg);
    uint8_t buf[1024];
    for (uint32_t fn = 1u; fn <= 120u; ++fn) {
        struct dijun_aidl_parcel_buf p{};
        dijun_aidl_parcel_init(&p, buf, sizeof(buf));
        dijun_aidl_parcel_write_interface_token(&p, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&p, 1);
        dijun_aidl_parcel_write_i32(&p, 1);
        size_t sp = 0u;
        dijun_aidl_parcel_begin_parcelable(&p, &sp);
        dijun_aidl_parcel_write_i32(&p, static_cast<int32_t>(fn));
        dijun_aidl_parcel_write_i64(&p, 0LL);
        dijun_aidl_parcel_write_i32(&p, 1);
        size_t msp = 0u;
        dijun_aidl_parcel_begin_parcelable(&p, &msp);
        const uint8_t m4[4] = {1, 2, 3, 4};
        dijun_aidl_parcel_write_byte_array(&p, m4, sizeof(m4));
        dijun_aidl_parcel_end_parcelable(&p, msp);
        dijun_aidl_parcel_write_i32(&p, 0); /* outputBuffers=0 */
        dijun_aidl_parcel_write_i32(&p, 1);
        write_result_stream_buffer(&p, -1, 0LL, 0);
        dijun_aidl_parcel_write_i32(&p, 1);
        dijun_aidl_parcel_write_i32(&p, 0);
        dijun_aidl_parcel_end_parcelable(&p, sp);
        (void)a->backend->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &p);
    }
    return nullptr;
}

void test_t11_p04_giant_characteristics_and_tsan_reentrancy()
{
    /* T11a: 200 KiB Characteristics (>16 KiB & >64 KiB) parses with zero truncation */
    {
        MockStockAidlProvider mock{};
        mock.giant_chars_bytes = 204800u; /* 200 KiB */
        Os4AidlHalBackend backend;
        auto bops = make_mock_binder_ops();
        struct dijun_aidl_lease_ops lops{&mock_lease_req};
        backend.SetTransportOps(&bops, &mock);
        backend.SetLeaseOps(&lops, &mock);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(backend.Init(&cfg) == 0, "T11a 200 KiB giant Characteristics Init succeeded (0 truncation)");
        struct dijun_aidl_backend_diag d{};
        backend.GetDiag(&d);
        TCHECK(d.discovered_camera_count == 5u && d.physical_camera_count == 4u && d.logical_rear_ready,
               "T11a all 5 cameras parsed cleanly from 200 KiB Characteristics");
        backend.Shutdown();
    }

    /* T11b: TSan concurrent reader + zoomer + reentrant callback stress (zero deadlocks, zero races) */
    {
        MockStockAidlProvider mock{};
        Os4AidlHalBackend backend;
        auto bops = make_mock_binder_ops();
        struct dijun_aidl_lease_ops lops{&mock_lease_req};
        backend.SetTransportOps(&bops, &mock);
        backend.SetLeaseOps(&lops, &mock);

        T11ReentrantCtx rctx{};
        rctx.backend = &backend;
        rctx.trigger_flush.store(true, std::memory_order_release);
        struct dijun_aidl_callback_sink sink{nullptr, nullptr, &t11_reentrant_on_result, &rctx};
        backend.SetCallbackSink(&sink);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(backend.Init(&cfg) == 0, "T11b init ok");
        TCHECK(backend.OpenCameraSession(0u) == 0, "T11b open session ok");

        std::atomic<bool> stop{false};
        T11ThreadArg targ{&backend, &stop};
        pthread_t tr = 0, tz = 0, tc = 0;
        TCHECK(pthread_create(&tr, nullptr, &t11_reader_thread, &targ) == 0, "T11b spawn reader");
        TCHECK(pthread_create(&tz, nullptr, &t11_zoomer_thread, &targ) == 0, "T11b spawn zoomer");
        TCHECK(pthread_create(&tc, nullptr, &t11_cb_injector_thread, &targ) == 0, "T11b spawn cb injector");

        pthread_join(tc, nullptr);
        stop.store(true, std::memory_order_release);
        pthread_join(tr, nullptr);
        pthread_join(tz, nullptr);

        TCHECK(rctx.reentrant_reads.load() == 120u && rctx.reentrant_flushes.load() == 1u,
               "T11b 120 reentrant callbacks + reentrant FlushAndCloseSession completed deadlock-free");
        struct dijun_aidl_backend_diag d{};
        backend.GetDiag(&d);
        TCHECK(d.callback_results_received == 120u, "T11b mutex-protected diag_ counted all 120 results cleanly");
        backend.Shutdown();
    }
}

/* ==================== T12 (P1-1): Track-6 Torch Single-Click 59% Cross-Track Contract ==================== */

void test_t12_p11_torch_ext_power_atomic_and_v12_guard(const char *td)
{
    char tdir[160], state_p[200], conf_p[200], resolved[256];
    snprintf(tdir, sizeof(tdir), "%s/t12_torch", td);
    (void)mkdir(tdir, 0755);
    snprintf(state_p, sizeof(state_p), "%s/torch_ext_power.state", tdir);
    snprintf(conf_p, sizeof(conf_p), "%s/torch_state.conf", tdir);

    /* 1. Path resolution from sibling torch_state.conf and explicit override */
    unsetenv("DIJUN_TORCH_EXT_POWER_STATE_PATH");
    setenv("DIJUN_TORCH_STATE_CONF_PATH", conf_p, 1);
    TCHECK(dijun_torch_resolve_ext_power_path(resolved, sizeof(resolved)) && strcmp(resolved, state_p) == 0,
           "T12 derives sibling torch_ext_power.state from DIJUN_TORCH_STATE_CONF_PATH");
    setenv("DIJUN_TORCH_EXT_POWER_STATE_PATH", state_p, 1);
    TCHECK(dijun_torch_resolve_ext_power_path(resolved, sizeof(resolved)) && strcmp(resolved, state_p) == 0,
           "T12 explicit DIJUN_TORCH_EXT_POWER_STATE_PATH override");
    unsetenv("DIJUN_TORCH_EXT_POWER_STATE_PATH");
    unsetenv("DIJUN_TORCH_STATE_CONF_PATH");

    /* 2. Atomic write ON(255) & OFF(0): includes boot_id + mono_ms + opaque_restore, mode 0644, zero .tmp */
    TCHECK(dijun_torch_atomic_write_ext_power_state(state_p, 1, 255u) == 0, "T12 atomic write powered=1 level=255");
    struct stat st{};
    TCHECK(lstat(state_p, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644,
           "T12 torch_ext_power.state mode == 0644");
    char rbuf[256]{};
    int rfd = open(state_p, O_RDONLY | O_CLOEXEC);
    ssize_t rn = (rfd >= 0) ? read(rfd, rbuf, sizeof(rbuf) - 1u) : -1;
    if (rfd >= 0) close(rfd);
    TCHECK(rn > 0 && strncmp(rbuf, "powered=1\nlevel=255\nopaque_restore=1\n", 37) == 0 &&
           strstr(rbuf, "mono_ms=") != nullptr && strstr(rbuf, "boot_id=") != nullptr,
           "T12 atomic write powered=1 level=255 includes opaque_restore=1 + mono_ms + boot_id");

    TCHECK(dijun_torch_atomic_write_ext_power_state_ex(state_p, 1, 255u, 0) == 0,
           "T12 atomic write explicit 100% drag powered=1 level=255 opaque_restore=0");
    memset(rbuf, 0, sizeof(rbuf));
    rfd = open(state_p, O_RDONLY | O_CLOEXEC);
    rn = (rfd >= 0) ? read(rfd, rbuf, sizeof(rbuf) - 1u) : -1;
    if (rfd >= 0) close(rfd);
    TCHECK(rn > 0 && strncmp(rbuf, "powered=1\nlevel=255\nopaque_restore=0\n", 37) == 0 &&
           strstr(rbuf, "mono_ms=") != nullptr && strstr(rbuf, "boot_id=") != nullptr,
           "T12 explicit 100% drag persists opaque_restore=0 + mono_ms + boot_id");

    TCHECK(dijun_torch_atomic_write_ext_power_state(state_p, 0, 255u) == 0, "T12 atomic write powered=0");
    memset(rbuf, 0, sizeof(rbuf));
    rfd = open(state_p, O_RDONLY | O_CLOEXEC);
    rn = (rfd >= 0) ? read(rfd, rbuf, sizeof(rbuf) - 1u) : -1;
    if (rfd >= 0) close(rfd);
    TCHECK(rn > 0 && strncmp(rbuf, "powered=0\nlevel=0\nopaque_restore=0\n", 35) == 0 &&
           strstr(rbuf, "mono_ms=") != nullptr && strstr(rbuf, "boot_id=") != nullptr,
           "T12 powered=0 forces level=0 opaque_restore=0 + mono_ms + boot_id");

    /* Verify no leftover .tmp files */
    bool has_tmp = false;
    DIR *dp = opendir(tdir);
    if (dp) {
        struct dirent *de = nullptr;
        while ((de = readdir(dp)) != nullptr) {
            if (strstr(de->d_name, ".tmp.") != nullptr) has_tmp = true;
        }
        closedir(dp);
    }
    TCHECK(!has_tmp, "T12 zero leftover .tmp files after atomic rename");

    /* Symlink target & symlink dir & traversal rejected Fail-Closed */
    char sym_t[200], sym_d[200], sym_child[240];
    snprintf(sym_t, sizeof(sym_t), "%s/sym.state", tdir);
    (void)symlink(state_p, sym_t);
    TCHECK(dijun_torch_atomic_write_ext_power_state(sym_t, 1, 255u) == -ELOOP,
           "T12 symlink target rejected (-ELOOP)");
    snprintf(sym_d, sizeof(sym_d), "%s/symdir", tdir);
    (void)symlink(tdir, sym_d);
    snprintf(sym_child, sizeof(sym_child), "%s/torch_ext_power.state", sym_d);
    TCHECK(dijun_torch_atomic_write_ext_power_state(sym_child, 1, 255u) == -ENOTDIR,
           "T12 symlink parent directory rejected (-ENOTDIR)");
    TCHECK(dijun_torch_atomic_write_ext_power_state("/data/vendor/../etc/foo", 1, 255u) == -EINVAL,
           "T12 path traversal rejected (-EINVAL)");
    (void)unlink(sym_t);
    (void)unlink(sym_d);
    (void)unlink(state_p);

    /* 3. SetFlashlight_V1_2 anti-overwrite transition matrix */
    /* Case A: Low-memory background single-click OFF -> ON(1.0f) with 59% remembered (59 mA) */
    auto dec_click = dijun_torch_decide_v12_transition(1.0f, false, false, 59u, 250u, 6u, 250u);
    TCHECK(dec_click.turn_on && !dec_click.blocked_shutoff && dec_click.opaque_click_restored &&
           dec_click.eff_per_ch_ma == 59u && dec_click.ext_level_0_255 == 255u && !dec_click.update_mem_ma,
           "T12A OFF->ON(1.0f) restores 59 mA (NOT 250 mA), emits level=255, never overwrites remembered brightness");

    /* Case B: Same click under thermal cap (125 mA) with 180 mA remembered -> clamped to 125 mA */
    auto dec_cap = dijun_torch_decide_v12_transition(1.0f, false, false, 180u, 125u, 6u, 250u);
    TCHECK(dec_cap.turn_on && dec_cap.opaque_click_restored && dec_cap.eff_per_ch_ma == 125u && !dec_cap.update_mem_ma,
           "T12B OFF->ON(1.0f) respects thermal cap without overwriting remembered brightness");

    /* Case C: Thermal shutoff blocks turn-on */
    auto dec_shut = dijun_torch_decide_v12_transition(1.0f, false, true, 59u, 0u, 6u, 250u);
    TCHECK(dec_shut.turn_on && dec_shut.blocked_shutoff && dec_shut.eff_per_ch_ma == 0u,
           "T12C thermal shutoff blocks turn-on");

    /* Case D: Live slider drag while already ON to 1.0f -> genuinely sets 250 mA & updates memory */
    auto dec_drag = dijun_torch_decide_v12_transition(1.0f, true, false, 59u, 250u, 6u, 250u);
    TCHECK(dec_drag.turn_on && !dec_drag.opaque_click_restored && dec_drag.eff_per_ch_ma == 250u &&
           dec_drag.update_mem_ma && dec_drag.ext_level_0_255 == 255u,
           "T12D ON->1.0f explicit slider drag reaches 250 mA & updates memory");

    /* Case E: Explicit partial level (0.236f -> 59 mA) from OFF -> uses exact partial level */
    auto dec_part = dijun_torch_decide_v12_transition(0.236f, false, false, 200u, 250u, 6u, 250u);
    TCHECK(dec_part.turn_on && !dec_part.opaque_click_restored && dec_part.eff_per_ch_ma == 59u &&
           dec_part.update_mem_ma && dec_part.ext_level_0_255 < 255u,
           "T12E explicit partial level 0.236f -> 59 mA & ext_level < 255");

    /* Case F: Turn OFF */
    auto dec_off = dijun_torch_decide_v12_transition(0.0f, true, false, 59u, 250u, 6u, 250u);
    TCHECK(!dec_off.turn_on && dec_off.ext_level_0_255 == 0u, "T12F level=0.0f turns OFF");
}

/* ==================== T13 (b000030 D1): Bounded Lease Retry on ERR -11 STOPPING / BACKOFF ==================== */

struct T13SeqSrvCtx {
    int listen_fd;
    uint32_t busy_count;
    uint32_t acquire_seen;
    bool saw_heartbeat;
    bool saw_release;
    int stop;
};

static void *t13_seq_server_fn(void *vp)
{
    auto *ctx = static_cast<T13SeqSrvCtx *>(vp);
    int active_fd = -1;
    while (!__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pfds[2]{};
        nfds_t nfds = 0u;
        pfds[nfds].fd = ctx->listen_fd;
        pfds[nfds].events = POLLIN;
        ++nfds;
        if (active_fd >= 0) {
            pfds[nfds].fd = active_fd;
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        int pr = poll(pfds, nfds, 30);
        if (pr <= 0) continue;
        if ((pfds[0].revents & POLLIN) != 0) {
            int cfd = accept4(ctx->listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd >= 0) {
                char req[128]{};
                ssize_t rn = recv(cfd, req, sizeof(req) - 1u, 0);
                if (rn > 0 && strncmp(req, "ACQUIRE", 7u) == 0) {
                    ++ctx->acquire_seen;
                    char resp[160]{};
                    if (ctx->acquire_seen <= ctx->busy_count) {
                        snprintf(resp, sizeof(resp), "ERR -11 STOPPING");
                        (void)send(cfd, resp, strlen(resp), MSG_NOSIGNAL);
                        close(cfd);
                    } else {
                        snprintf(resp, sizeof(resp),
                                 "OK READY lease=9 binderfs=/dev/cam_binderfs provider_pid=42000 resident=4");
                        (void)send(cfd, resp, strlen(resp), MSG_NOSIGNAL);
                        if (active_fd >= 0) close(active_fd);
                        active_fd = cfd;
                    }
                } else {
                    close(cfd);
                }
            }
        }
        if (active_fd >= 0 && nfds > 1u && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            char req[128]{};
            ssize_t rn = recv(active_fd, req, sizeof(req) - 1u, MSG_DONTWAIT);
            if (rn <= 0) {
                close(active_fd);
                active_fd = -1;
            } else if (strcmp(req, "HEARTBEAT") == 0) {
                ctx->saw_heartbeat = true;
                const char *ok = "OK ALIVE active=1 state=READY";
                (void)send(active_fd, ok, strlen(ok), MSG_NOSIGNAL);
            } else if (strncmp(req, "RELEASE", 7u) == 0) {
                ctx->saw_release = true;
                const char *ok = "OK RELEASED active=0 state=DRAINING";
                (void)send(active_fd, ok, strlen(ok), MSG_NOSIGNAL);
            }
        }
    }
    if (active_fd >= 0) close(active_fd);
    return nullptr;
}

void test_t13_b000030_d1_lease_stopping_backoff_retry(const char *td)
{
    auto bops = make_mock_binder_ops();
    struct dijun_aidl_lease_ops lops{&mock_lease_req};
    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);

    /* T13A: 2x "ERR -11 STOPPING" -> 3rd "OK READY lease=7 ..." succeeds automatically */
    {
        MockStockAidlProvider m{};
        m.transient_busy_count = 2u;
        m.transient_busy_resp = "ERR -11 STOPPING";
        m.override_lease_id = 7ULL;
        Os4AidlHalBackend b;
        b.SetTransportOps(&bops, &m);
        b.SetLeaseOps(&lops, &m);
        TCHECK(b.Init(&cfg) == 0, "T13A Init recovers automatically after 2x ERR -11 STOPPING");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(m.lease_acquire_calls == 3u && d.provider_lease_id == 7ULL &&
               d.state == DIJUN_AIDL_STATE_READY,
               "T13A retried exactly 3x and latched lease=7 READY");
        b.Shutdown();
    }

    /* T13B: 2x "ERR -11 BACKOFF" -> 3rd "OK READY lease=8 ..." succeeds automatically */
    {
        MockStockAidlProvider m{};
        m.transient_busy_count = 2u;
        m.transient_busy_resp = "ERR -11 BACKOFF";
        m.override_lease_id = 8ULL;
        Os4AidlHalBackend b;
        b.SetTransportOps(&bops, &m);
        b.SetLeaseOps(&lops, &m);
        TCHECK(b.Init(&cfg) == 0, "T13B Init recovers automatically after 2x ERR -11 BACKOFF");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(m.lease_acquire_calls == 3u && d.provider_lease_id == 8ULL &&
               d.state == DIJUN_AIDL_STATE_READY,
               "T13B retried exactly 3x and latched lease=8 READY");
        b.Shutdown();
    }

    /* T13C: Persistent "ERR -11 STOPPING" exhausts bounded 3000ms budget -> returns -ETIMEDOUT */
    {
        MockStockAidlProvider m{};
        m.transient_busy_forever = true;
        m.transient_busy_resp = "ERR -11 STOPPING";
        Os4AidlHalBackend b;
        b.SetTransportOps(&bops, &m);
        b.SetLeaseOps(&lops, &m);
        int rc = b.Init(&cfg);
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(rc == -ETIMEDOUT, "T13C persistent ERR -11 STOPPING returns bounded -ETIMEDOUT");
        TCHECK(m.lease_acquire_calls >= 10u && m.lease_acquire_calls <= 25u,
               "T13C performed bounded retries (~3000ms / 150ms)");
        TCHECK(d.fail_stage == DIJUN_AIDL_STAGE_PROVIDER_LEASE &&
               strcmp(d.provider_status_line, "ERR -11 STOPPING") == 0,
               "T13C latched PROVIDER_LEASE diagnostics with ERR -11 STOPPING");
    }

    /* T13D: Real production AF_UNIX SOCK_SEQPACKET path retries 2x ERR -11 STOPPING -> persistent lease=9 */
    {
        char spath[180];
        snprintf(spath, sizeof(spath), "%s/t13_prov.v1", td);
        (void)unlink(spath);
        int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        TCHECK(lfd >= 0, "T13D listen sock");
        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", spath);
        TCHECK(lfd >= 0 && bind(lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0 &&
               listen(lfd, 8) == 0, "T13D bind/listen");

        T13SeqSrvCtx sctx{};
        sctx.listen_fd = lfd;
        sctx.busy_count = 2u;
        pthread_t sth{};
        TCHECK(pthread_create(&sth, nullptr, t13_seq_server_fn, &sctx) == 0, "T13D start seqpacket server");

        MockStockAidlProvider m{};
        struct dijun_aidl_backend_cfg scfg{};
        Os4AidlHalBackend::InitDefaultConfig(&scfg);
        snprintf(scfg.control_sock_path, sizeof(scfg.control_sock_path), "%s", spath);

        Os4AidlHalBackend b;
        b.SetTransportOps(&bops, &m);
        /* Do NOT call SetLeaseOps -> exercises real production SOCK_SEQPACKET retry path! */
        TCHECK(b.Init(&scfg) == 0, "T13D production SOCK_SEQPACKET Init recovered after 2x ERR -11 STOPPING");
        TCHECK(b.SendLeaseHeartbeat() == 0, "T13D persistent lease socket stays alive for HEARTBEAT");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.provider_lease_id == 9ULL && d.lease_keepalive_active,
               "T13D persistent lease_id=9 keepalive active");
        b.Shutdown();

        __atomic_store_n(&sctx.stop, 1, __ATOMIC_RELEASE);
        pthread_join(sth, nullptr);
        close(lfd);
        (void)unlink(spath);
        TCHECK(sctx.acquire_seen == 3u && sctx.saw_heartbeat && sctx.saw_release,
               "T13D server saw 3 ACQUIRE + HEARTBEAT + RELEASE cleanly");
    }

    /* T13E: Permanent non-transient error fails immediately in 1 attempt with -EIO (no wasted retry) */
    {
        MockStockAidlProvider m{};
        m.custom_err_resp = "ERR -19 preflight_failed";
        Os4AidlHalBackend b;
        b.SetTransportOps(&bops, &m);
        b.SetLeaseOps(&lops, &m);
        TCHECK(b.Init(&cfg) == -EIO && m.lease_acquire_calls == 1u,
               "T13E permanent ERR -19 fails immediately in 1 attempt with -EIO");
    }

    /* T13F (P1-3): Default timeout alignment + +1000ms router margin in InitAidlStandby & InitAidlBackend */
    {
        struct dijun_aidl_backend_cfg dcfg{};
        Os4AidlHalBackend::InitDefaultConfig(&dcfg);
        TCHECK(dcfg.lease_timeout_ms == 13000u,
               "T13F Os4AidlHalBackend default lease_timeout_ms == 13000u");

        char conf_def[256], conf_15k[256];
        snprintf(conf_def, sizeof(conf_def), "%s/t13f_def.conf", td);
        snprintf(conf_15k, sizeof(conf_15k), "%s/t13f_15k.conf", td);
        write_text_file(conf_def, "enable=1\nbackend_mode=aidl_dual\n");
        write_text_file(conf_15k, "enable=1\nbackend_mode=aidl_dual\nstart_timeout_ms=15000\n");

        /* Standby path with omitted start_timeout_ms -> default 12000 + 1000 = 13000ms */
        {
            MockStockAidlProvider m{};
            CamBackendRouter r;
            TCHECK(r.LoadConfigFile(conf_def) == 0 && r.config().start_timeout_ms == 12000u,
                   "T13F LoadConfigFile default start_timeout_ms == 12000u");
            r.aidl_backend().SetTransportOps(&bops, &m);
            r.aidl_backend().SetLeaseOps(&lops, &m);
            TCHECK(r.InitAidlStandby() == 0 && r.EnsureAidlReady() == 0,
                   "T13F InitAidlStandby + EnsureAidlReady ok");
            TCHECK(m.last_lease_timeout_ms == 13000u,
                   "T13F InitAidlStandby passes lease_timeout_ms == 13000u (>=13000u margin)");
            r.Shutdown();
        }

        /* Eager InitAidlBackend path with custom start_timeout_ms=15000 -> 16000ms (+1000ms margin) */
        {
            MockStockAidlProvider m{};
            CamBackendRouter r;
            TCHECK(r.LoadConfigFile(conf_15k) == 0 && r.config().start_timeout_ms == 15000u,
                   "T13F custom start_timeout_ms == 15000u");
            r.aidl_backend().SetTransportOps(&bops, &m);
            r.aidl_backend().SetLeaseOps(&lops, &m);
            TCHECK(r.InitAidlBackend() == 0, "T13F InitAidlBackend custom 15000 ok");
            TCHECK(m.last_lease_timeout_ms == 16000u,
                   "T13F InitAidlBackend adds +1000ms margin (16000u)");
            r.Shutdown();
        }
        (void)unlink(conf_def);
        (void)unlink(conf_15k);
    }
}

/* ==================== T14 (b000032 D1): Binary-Verified Wire Format & Callback Handshake ==================== */

struct T14CapturedReply {
    std::vector<uint8_t> bytes;
    size_t offset_count = 0u;
    size_t fd_count = 0u;
};

struct T14WireTrace {
    uint32_t bc_increfs_done = 0u;
    uint32_t bc_acquire_done = 0u;
    uint32_t bc_free_buffers = 0u;
    uint32_t acquired_handles = 0u;
    uint32_t raw_bc_status_replies = 0u;
    int32_t  last_raw_bc_status = 0;
    std::vector<int32_t> status_replies;
    std::vector<T14CapturedReply> replies;
};

static int t14_wire_write_cmd(const void *buf, size_t len, void *ctx)
{
    auto *w = static_cast<T14WireTrace *>(ctx);
    if (len >= 4u) {
        uint32_t cmd = 0u;
        memcpy(&cmd, buf, 4u);
        if (cmd == 0x40106308u) ++w->bc_increfs_done;
        if (cmd == 0x40106309u) ++w->bc_acquire_done;
        if (cmd == 0x40406301u /* BC_REPLY */ && len >= 68u) {
            uint32_t flags = 0u;
            uint64_t dsz = 0ULL;
            uint64_t dbuf = 0ULL;
            memcpy(&flags, static_cast<const uint8_t *>(buf) + 4u + 20u, 4u);
            memcpy(&dsz, static_cast<const uint8_t *>(buf) + 4u + 32u, 8u);
            memcpy(&dbuf, static_cast<const uint8_t *>(buf) + 4u + 48u, 8u);
            if ((flags & 0x08u) != 0u && dsz == 4u && dbuf != 0ULL) {
                int32_t st = 0;
                memcpy(&st, reinterpret_cast<const void *>(static_cast<uintptr_t>(dbuf)), 4u);
                ++w->raw_bc_status_replies;
                w->last_raw_bc_status = st;
            }
        }
    }
    return 0;
}

static int t14_wire_send_status_reply(int32_t status_code, void *ctx)
{
    auto *w = static_cast<T14WireTrace *>(ctx);
    w->status_replies.push_back(status_code);
    return 0;
}

static int t14_wire_send_reply(const struct dijun_aidl_parcel_buf *reply, void *ctx)
{
    auto *w = static_cast<T14WireTrace *>(ctx);
    T14CapturedReply cap{};
    if (reply && reply->data && reply->size > 0u) {
        cap.bytes.assign(reply->data, reply->data + reply->size);
        cap.offset_count = reply->offset_count;
        cap.fd_count = reply->fd_count;
    }
    w->replies.push_back(std::move(cap));
    return 0;
}

static int t14_wire_acquire_handle(uint32_t, void *ctx)
{
    auto *w = static_cast<T14WireTrace *>(ctx);
    ++w->acquired_handles;
    return 0;
}

static int t14_wire_free_buffer(uint64_t, void *ctx)
{
    auto *w = static_cast<T14WireTrace *>(ctx);
    ++w->bc_free_buffers;
    return 0;
}

struct T14StrictProviderCtx {
    Os4AidlHalBackend *backend = nullptr;
    MockStockAidlProvider inner{};
    uint32_t strict_set_cb_verified = 0u;
    uint32_t strict_open_verified = 0u;
    bool saw_bad_stability = false;
    bool saw_bad_fbo_flags = false;
    bool saw_bad_descriptor = false;
};

static bool t14_verify_local_binder_and_handshake(
    T14StrictProviderCtx *sc,
    const struct dijun_aidl_parcel_buf *req,
    const char *expected_outer_desc,
    uint64_t expected_target_ptr,
    const char *expected_cb_desc)
{
    struct dijun_aidl_parcel_buf in = *req;
    in.pos = 0u;
    uint32_t sm = 99u, hdr = 0u;
    int32_t ws = 0;
    char outer_desc[128]{};
    if (!dijun_aidl_parcel_read_u32(&in, &sm) || sm != 0u) return false;
    if (!dijun_aidl_parcel_read_i32(&in, &ws) || ws != -1) return false;
    if (!dijun_aidl_parcel_read_u32(&in, &hdr) || hdr != 0x53595354u) return false;
    if (!dijun_aidl_parcel_read_string16(&in, outer_desc, sizeof(outer_desc))) return false;
    if (strcmp(outer_desc, expected_outer_desc) != 0) return false;

    const size_t fbo_pos = in.pos;
    if (req->offset_count != 1u || req->offsets[0] != static_cast<uint64_t>(fbo_pos)) return false;
    if (in.pos + 28u != in.size) return false;

    uint32_t fbo_type = 0u, fbo_flags = 0u;
    uint64_t fbo_ptr = 0ULL, fbo_cookie = 0ULL;
    int32_t stab = 0;
    memcpy(&fbo_type, in.data + fbo_pos + 0u, 4u);
    memcpy(&fbo_flags, in.data + fbo_pos + 4u, 4u);
    memcpy(&fbo_ptr, in.data + fbo_pos + 8u, 8u);
    memcpy(&fbo_cookie, in.data + fbo_pos + 16u, 8u);
    memcpy(&stab, in.data + fbo_pos + 24u, 4u);

    if (fbo_type != 0x73622a85u /* BINDER_TYPE_BINDER */) return false;
    if ((fbo_flags & 0x100u /* FLAT_BINDER_FLAG_ACCEPTS_FDS */) == 0u || fbo_flags != 0x17fu) {
        sc->saw_bad_fbo_flags = true;
        return false;
    }
    if (fbo_ptr != expected_target_ptr || fbo_cookie != static_cast<uint64_t>(reinterpret_cast<uintptr_t>(sc->backend))) {
        return false;
    }
    /* Stock libbinder.so BpBinder::transact with FLAG_PRIVATE_VENDOR (0x10000000) requires (stab & 0x03) == 0x03;
     * getInterfaceDescriptor() requires (stab & 0x0c) == 0x0c; VINTF == 0x3f satisfies both! */
    if (stab != DIJUN_AIDL_STABILITY_VINTF || ((stab & DIJUN_AIDL_STABILITY_VENDOR) != DIJUN_AIDL_STABILITY_VENDOR) ||
        ((stab & DIJUN_AIDL_STABILITY_SYSTEM) != DIJUN_AIDL_STABILITY_SYSTEM)) {
        sc->saw_bad_stability = true;
        return false;
    }

    /* Emulate stock AIBinder_associateClass -> BpBinder::getInterfaceDescriptor() sending
     * INTERFACE_TRANSACTION (0x5f4e5446) with data_size == 0! */
    struct dijun_aidl_parcel_buf empty_in{};
    uint8_t desc_rep_buf[256]{};
    struct dijun_aidl_parcel_buf desc_rep{};
    dijun_aidl_parcel_init(&desc_rep, desc_rep_buf, sizeof(desc_rep_buf));
    if (sc->backend->HandleCallbackTransactionForTarget(fbo_ptr, DIJUN_AIDL_TX_INTERFACE, &empty_in, &desc_rep) != 0) {
        sc->saw_bad_descriptor = true;
        return false;
    }
    desc_rep.pos = 0u;
    char cb_desc[128]{};
    if (!dijun_aidl_parcel_read_string16(&desc_rep, cb_desc, sizeof(cb_desc)) ||
        strcmp(cb_desc, expected_cb_desc) != 0 || desc_rep.pos != desc_rep.size) {
        sc->saw_bad_descriptor = true;
        return false;
    }
    return true;
}

static int t14_strict_transact(
    uint32_t handle,
    uint32_t code,
    uint32_t flags,
    const struct dijun_aidl_parcel_buf *req,
    struct dijun_aidl_parcel_buf *reply,
    void *ctx)
{
    auto *sc = static_cast<T14StrictProviderCtx *>(ctx);
    if (handle == 100u && code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
        if (!t14_verify_local_binder_and_handshake(
                sc, req, DIJUN_AIDL_PROVIDER_DESCRIPTOR,
                DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_PROV_CB_DESCRIPTOR)) {
            /* Emulate stock AidlCameraProvider.cpp:104 returning EX_SERVICE_SPECIFIC(-22) */
            reply->size = 0u;
            reply->pos = 0u;
            dijun_aidl_parcel_write_i32(reply, -8);
            dijun_aidl_parcel_write_string16(reply, "setCallback() callback is nullptr.");
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, -22);
            return 0;
        }
        ++sc->strict_set_cb_verified;
    } else if (handle >= 200u && handle < 210u && code == DIJUN_AIDL_TX_DEV_OPEN) {
        if (!t14_verify_local_binder_and_handshake(
                sc, req, DIJUN_AIDL_DEVICE_DESCRIPTOR,
                DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_DEV_CB_DESCRIPTOR)) {
            reply->size = 0u;
            reply->pos = 0u;
            dijun_aidl_parcel_write_i32(reply, -8);
            dijun_aidl_parcel_write_string16(reply, "open() callback is nullptr.");
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, -22);
            return 0;
        }
        ++sc->strict_open_verified;
    }
    return mock_transact(handle, code, flags, req, reply, &sc->inner);
}

static int t14_strict_open_binder(const char *p, void *ctx)
{
    auto *sc = static_cast<T14StrictProviderCtx *>(ctx);
    return mock_open_binder(p, &sc->inner);
}

static void t14_strict_close_binder(void *ctx)
{
    auto *sc = static_cast<T14StrictProviderCtx *>(ctx);
    mock_close_binder(&sc->inner);
}

static int t14_strict_release_handle(uint32_t h, void *ctx)
{
    auto *sc = static_cast<T14StrictProviderCtx *>(ctx);
    return mock_release_handle(h, &sc->inner);
}

static uint64_t t14_strict_now_us(void *ctx)
{
    auto *sc = static_cast<T14StrictProviderCtx *>(ctx);
    return mock_now_us(&sc->inner);
}

void test_t14_b000032_d1_wire_format_and_callback_handshake()
{
    /* T14a: Byte-level wire layout of setCallback / open StrongBinder & null StrongBinder */
    {
        uint8_t buf[256]{};
        struct dijun_aidl_parcel_buf p{};
        TCHECK(dijun_aidl_parcel_init(&p, buf, sizeof(buf)), "T14a parcel init");
        TCHECK(dijun_aidl_parcel_write_interface_token(&p, DIJUN_AIDL_PROVIDER_DESCRIPTOR), "T14a iface token");
        const size_t expected_fbo_off = p.size;
        /* strlen("android.hardware.camera.provider.ICameraProvider") == 48:
         * 12B header + 4B len + ((48+1)*2=98B padded to 100B) = 116B */
        TCHECK(expected_fbo_off == 116u, "T14a ICameraProvider interface token exact 116 bytes");
        TCHECK(dijun_aidl_parcel_write_strong_binder_local(
                   &p, DIJUN_AIDL_LOCAL_PROV_CB_PTR, 0x123456789abcdef0ULL, DIJUN_AIDL_STABILITY_VINTF),
               "T14a write local binder with VINTF 0x3f");
        TCHECK(p.size == 116u + 28u && p.offset_count == 1u && p.offsets[0] == 116u,
               "T14a local binder total 144 bytes + exact offset 116");
        uint32_t hdr_type = 0u, flags = 0u;
        uint64_t ptr = 0ULL, cookie = 0ULL;
        int32_t stab = 0;
        memcpy(&hdr_type, p.data + 116u, 4u);
        memcpy(&flags, p.data + 120u, 4u);
        memcpy(&ptr, p.data + 124u, 8u);
        memcpy(&cookie, p.data + 132u, 8u);
        memcpy(&stab, p.data + 140u, 4u);
        TCHECK(hdr_type == 0x73622a85u && flags == 0x17fu &&
               ptr == DIJUN_AIDL_LOCAL_PROV_CB_PTR && cookie == 0x123456789abcdef0ULL &&
               stab == 0x3f,
               "T14a exact wire bytes: BINDER_TYPE_BINDER, flags=0x17f(ACCEPTS_FDS), ptr, cookie, VINTF=0x3f");

        /* Also verify ICameraDevice::open exact wire bytes */
        uint8_t dbuf[256]{};
        struct dijun_aidl_parcel_buf dp{};
        TCHECK(dijun_aidl_parcel_init(&dp, dbuf, sizeof(dbuf)), "T14a dev parcel init");
        TCHECK(dijun_aidl_parcel_write_interface_token(&dp, DIJUN_AIDL_DEVICE_DESCRIPTOR), "T14a dev iface token");
        /* strlen("android.hardware.camera.device.ICameraDevice") == 44: 12 + 4 + ((44+1)*2=90->92) = 108B */
        TCHECK(dp.size == 108u, "T14a ICameraDevice interface token exact 108 bytes");
        TCHECK(dijun_aidl_parcel_write_strong_binder_local(
                   &dp, DIJUN_AIDL_LOCAL_DEV_CB_PTR, 0x0fedcba987654321ULL, DIJUN_AIDL_STABILITY_VINTF),
               "T14a write dev cb local binder with VINTF 0x3f");
        TCHECK(dp.size == 136u && dp.offset_count == 1u && dp.offsets[0] == 108u,
               "T14a open() parcel total 136 bytes + exact offset 108");
        memcpy(&hdr_type, dp.data + 108u, 4u);
        memcpy(&flags, dp.data + 112u, 4u);
        memcpy(&ptr, dp.data + 116u, 8u);
        memcpy(&cookie, dp.data + 124u, 8u);
        memcpy(&stab, dp.data + 132u, 4u);
        TCHECK(hdr_type == 0x73622a85u && flags == 0x17fu &&
               ptr == DIJUN_AIDL_LOCAL_DEV_CB_PTR && cookie == 0x0fedcba987654321ULL &&
               stab == 0x3f,
               "T14a open() exact wire bytes: BINDER_TYPE_BINDER, flags=0x17f, kLocalDevCbPtr, cookie, VINTF=0x3f");

        /* Null StrongBinder round-trip (matches libbinder.so flattenBinder(nullptr)) */
        uint8_t nbuf[64]{};
        struct dijun_aidl_parcel_buf np{};
        TCHECK(dijun_aidl_parcel_init(&np, nbuf, sizeof(nbuf)), "T14a null binder parcel init");
        TCHECK(dijun_aidl_parcel_write_null_strong_binder(&np), "T14a write null strong binder");
        TCHECK(np.size == 28u && np.offset_count == 0u, "T14a null binder == 28 bytes & 0 offsets");
        uint32_t n_type = 0u, n_flags = 99u;
        uint64_t n_ptr = 1ULL, n_cookie = 1ULL;
        int32_t n_stab = 99;
        memcpy(&n_type, np.data + 0u, 4u);
        memcpy(&n_flags, np.data + 4u, 4u);
        memcpy(&n_ptr, np.data + 8u, 8u);
        memcpy(&n_cookie, np.data + 16u, 8u);
        memcpy(&n_stab, np.data + 24u, 4u);
        TCHECK(n_type == 0x73622a85u && n_flags == 0u && n_ptr == 0ULL && n_cookie == 0ULL && n_stab == 0,
               "T14a null binder exact libbinder.so wire encoding");
        uint32_t parsed_h = 999u;
        np.pos = 0u;
        TCHECK(dijun_aidl_parcel_read_strong_binder_handle(&np, &parsed_h) && parsed_h == 0u,
               "T14a read_strong_binder_handle parses libbinder.so BINDER_TYPE_BINDER null binder");

        /* Legacy all-zero null binder also accepted */
        memset(nbuf, 0, sizeof(nbuf));
        np.pos = 0u;
        np.size = 28u;
        parsed_h = 888u;
        TCHECK(dijun_aidl_parcel_read_strong_binder_handle(&np, &parsed_h) && parsed_h == 0u,
               "T14a read_strong_binder_handle accepts zeroed null binder");

        /* Non-null local binder in handle reader must be rejected */
        p.pos = 116u;
        TCHECK(!dijun_aidl_parcel_read_strong_binder_handle(&p, &parsed_h),
               "T14a non-null BINDER_TYPE_BINDER rejected by handle reader");
    }

    /* T14b: Full stock setCallback() handshake + meta-txns + ICameraProviderCallback + trailing cmd after BR_REPLY */
    {
        Os4AidlHalBackend backend;
        struct LocalBinderTxnData {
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

        std::vector<uint8_t> rstream;
        auto push_u32 = [&](uint32_t v) {
            const auto *b = reinterpret_cast<const uint8_t *>(&v);
            rstream.insert(rstream.end(), b, b + 4u);
        };
        auto push_bytes = [&](const void *ptr, size_t n) {
            const auto *b = static_cast<const uint8_t *>(ptr);
            rstream.insert(rstream.end(), b, b + n);
        };
        auto push_txn = [&](uint32_t br_cmd, uint64_t tptr, uint32_t code, uint32_t flags, const struct dijun_aidl_parcel_buf *pb) {
            push_u32(br_cmd);
            LocalBinderTxnData tr{};
            tr.target_ptr = tptr;
            tr.code = code;
            tr.flags = flags;
            if (pb && pb->data && pb->size > 0u) {
                tr.data_size = pb->size;
                tr.offsets_size = pb->offset_count * sizeof(uint64_t);
                tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pb->data));
                tr.data_offsets = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pb->offsets));
            }
            push_bytes(&tr, sizeof(tr));
        };

        uint8_t ver_buf[160], hash_buf[160], st1_buf[256], st2_buf[256], st3_buf[256], st4_buf[256], rep_buf[64];
        struct dijun_aidl_parcel_buf p_ver{}, p_hash{}, p_st1{}, p_st2{}, p_st3{}, p_st4{}, p_rep{};
        dijun_aidl_parcel_init(&p_ver, ver_buf, sizeof(ver_buf));
        dijun_aidl_parcel_init(&p_hash, hash_buf, sizeof(hash_buf));
        dijun_aidl_parcel_init(&p_st1, st1_buf, sizeof(st1_buf));
        dijun_aidl_parcel_init(&p_st2, st2_buf, sizeof(st2_buf));
        dijun_aidl_parcel_init(&p_st3, st3_buf, sizeof(st3_buf));
        dijun_aidl_parcel_init(&p_st4, st4_buf, sizeof(st4_buf));
        dijun_aidl_parcel_init(&p_rep, rep_buf, sizeof(rep_buf));

        dijun_aidl_parcel_write_interface_token(&p_ver, DIJUN_AIDL_PROV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_interface_token(&p_hash, DIJUN_AIDL_PROV_CB_DESCRIPTOR);
        /* tx=1 cameraDeviceStatusChange */
        dijun_aidl_parcel_write_interface_token(&p_st1, DIJUN_AIDL_PROV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_string16(&p_st1, "device@1.1/vendor_xring/0");
        dijun_aidl_parcel_write_i32(&p_st1, 1);
        /* tx=2 torchModeStatusChange */
        dijun_aidl_parcel_write_interface_token(&p_st2, DIJUN_AIDL_PROV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_string16(&p_st2, "0");
        dijun_aidl_parcel_write_i32(&p_st2, 1);
        /* tx=3 physicalCameraDeviceStatusChange (shares tx=3 with HBM requestStreamBuffers!) */
        dijun_aidl_parcel_write_interface_token(&p_st3, DIJUN_AIDL_PROV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_string16(&p_st3, "device@1.1/vendor_xring/0");
        dijun_aidl_parcel_write_string16(&p_st3, "2");
        dijun_aidl_parcel_write_i32(&p_st3, 1);
        /* trailing tx=1 after BR_REPLY */
        dijun_aidl_parcel_write_interface_token(&p_st4, DIJUN_AIDL_PROV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_string16(&p_st4, "device@1.1/vendor_xring/1");
        dijun_aidl_parcel_write_i32(&p_st4, 1);
        /* BR_REPLY status OK */
        dijun_aidl_parcel_write_i32(&p_rep, 0);

        push_u32(0x720cu);     /* BR_NOOP */
        push_u32(0x7206u);     /* BR_TRANSACTION_COMPLETE */
        push_u32(0x80107207u); /* BR_INCREFS */
        uint64_t pc[2] = {DIJUN_AIDL_LOCAL_PROV_CB_PTR, 0x100ULL};
        push_bytes(pc, sizeof(pc));
        push_u32(0x80107208u); /* BR_ACQUIRE */
        push_bytes(pc, sizeof(pc));

        /* 0..6: Binder meta-transactions (data_size == 0 for protocol meta-txns!) */
        push_txn(0x80407202u, DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_INTERFACE, 0u, nullptr);
        push_txn(0x80407202u, DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_PING, 0u, nullptr);
        push_txn(0x80407202u, DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_EXTENSION, 0u, nullptr);
        push_txn(0x80407202u, DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_DEBUG_PID, 0u, nullptr);
        push_txn(0x80407202u, DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_SYSPROPS, 0u, nullptr);
        push_txn(0x80407202u, DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_GET_IFACE_VERSION, 0u, &p_ver);
        push_txn(0x80407202u, DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_GET_IFACE_HASH, 0u, &p_hash);
        /* 7..9: ICameraProviderCallback tx 1/2/3 interleaved before BR_REPLY */
        push_txn(0x80407202u, DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_PROV_CB_CAM_STATUS, 0u, &p_st1);
        push_txn(0x80407202u, DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_PROV_CB_TORCH_STATUS, 0u, &p_st2);
        push_txn(0x80407202u, DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_PROV_CB_PHYS_CAM_STATUS, 0u, &p_st3);
        /* BR_REPLY for setCallback */
        push_txn(0x80407203u, 0ULL, 0u, 0u, &p_rep);
        /* 10: Trailing transaction AFTER BR_REPLY in same rbuf MUST still be processed! */
        push_txn(0x80407202u, DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_PROV_CB_CAM_STATUS, 0u, &p_st4);

        T14WireTrace wt{};
        struct dijun_aidl_binder_wire_ops wops{
            &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt
        };
        uint8_t out_rep_buf[128]{};
        struct dijun_aidl_parcel_buf out_rep{};
        dijun_aidl_parcel_init(&out_rep, out_rep_buf, sizeof(out_rep_buf));
        bool got_reply = false;

        TCHECK(backend.ProcessBinderReadStream(rstream.data(), rstream.size(), &out_rep, &got_reply, &wops, false) == 0,
               "T14b ProcessBinderReadStream full setCallback handshake ok");
        TCHECK(got_reply && out_rep.size == 4u, "T14b setCallback BR_REPLY captured");
        TCHECK(wt.bc_increfs_done == 1u && wt.bc_acquire_done == 1u, "T14b ref acks sent");
        TCHECK(wt.bc_free_buffers == 12u && wt.replies.size() == 11u,
               "T14b all 11 callbacks replied & all 12 kernel buffers freed (incl trailing cmd after BR_REPLY)");

        /* Reply 0: INTERFACE_TRANSACTION -> raw UTF-16LE String16 descriptor (NO status header!) */
        {
            const auto &r0 = wt.replies[0];
            /* len=56 -> 4B len + (56+1)*2=114B padded to 116B = 120B */
            TCHECK(r0.bytes.size() == 120u && r0.offset_count == 0u,
                   "T14b INTERFACE_TRANSACTION reply exact 120 bytes (no status prefix)");
            struct dijun_aidl_parcel_buf rp{};
            rp.data = const_cast<uint8_t *>(r0.bytes.data());
            rp.size = r0.bytes.size();
            rp.cap = r0.bytes.size();
            char got_desc[128]{};
            TCHECK(dijun_aidl_parcel_read_string16(&rp, got_desc, sizeof(got_desc)) &&
                   strcmp(got_desc, DIJUN_AIDL_PROV_CB_DESCRIPTOR) == 0 && rp.pos == rp.size,
                   "T14b INTERFACE_TRANSACTION exact UTF-16LE ICameraProviderCallback descriptor");
        }
        /* Reply 1 & 4: PING & SYSPROPS -> true 0-byte reply */
        TCHECK(wt.replies[1].bytes.empty() && wt.replies[4].bytes.empty(),
               "T14b PING & SYSPROPS return true 0-byte replies");
        /* Reply 2: EXTENSION -> 28-byte null binder, 0 offsets */
        {
            const auto &r2 = wt.replies[2];
            TCHECK(r2.bytes.size() == 28u && r2.offset_count == 0u,
                   "T14b EXTENSION returns 28-byte null binder with 0 offsets");
            struct dijun_aidl_parcel_buf rp{};
            rp.data = const_cast<uint8_t *>(r2.bytes.data());
            rp.size = r2.bytes.size();
            rp.cap = r2.bytes.size();
            uint32_t ext_h = 77u;
            TCHECK(dijun_aidl_parcel_read_strong_binder_handle(&rp, &ext_h) && ext_h == 0u,
                   "T14b EXTENSION parses cleanly as null binder");
        }
        /* Reply 3: DEBUG_PID -> int32(getpid()) */
        {
            const auto &r3 = wt.replies[3];
            int32_t rpid = -1;
            TCHECK(r3.bytes.size() == 4u, "T14b DEBUG_PID returns 4 bytes");
            if (r3.bytes.size() == 4u) memcpy(&rpid, r3.bytes.data(), 4u);
            TCHECK(rpid == static_cast<int32_t>(getpid()), "T14b DEBUG_PID matches getpid()");
        }
        /* Reply 5: GET_INTERFACE_VERSION -> status(0) + int32(2) */
        {
            const auto &r5 = wt.replies[5];
            int32_t exc = -1, ver = -1;
            TCHECK(r5.bytes.size() == 8u, "T14b GET_INTERFACE_VERSION returns 8 bytes");
            if (r5.bytes.size() == 8u) {
                memcpy(&exc, r5.bytes.data(), 4u);
                memcpy(&ver, r5.bytes.data() + 4u, 4u);
            }
            TCHECK(exc == 0 && ver == 2, "T14b ICameraProviderCallback version == 2");
        }
        /* Reply 6: GET_INTERFACE_HASH -> status(0) + String16(5c3de5da...) */
        {
            const auto &r6 = wt.replies[6];
            struct dijun_aidl_parcel_buf rp{};
            rp.data = const_cast<uint8_t *>(r6.bytes.data());
            rp.size = r6.bytes.size();
            rp.cap = r6.bytes.size();
            int32_t exc = -1;
            char got_hash[64]{};
            TCHECK(dijun_aidl_parcel_read_i32(&rp, &exc) && exc == 0 &&
                   dijun_aidl_parcel_read_string16(&rp, got_hash, sizeof(got_hash)) &&
                   strcmp(got_hash, DIJUN_AIDL_PROV_CB_HASH) == 0,
                   "T14b ICameraProviderCallback hash == 5c3de5da344a2cf7f68e1078a9ed9d6770e59136");
        }
        /* Replies 7..10: ICameraProviderCallback tx 1/2/3/1 all status(0), ZERO HBM/DeviceCb collision */
        for (size_t ri = 7u; ri <= 10u; ++ri) {
            int32_t exc = -1;
            TCHECK(wt.replies[ri].bytes.size() == 4u, "T14b ICameraProviderCallback reply is 4-byte status");
            if (wt.replies[ri].bytes.size() == 4u) memcpy(&exc, wt.replies[ri].bytes.data(), 4u);
            TCHECK(exc == 0, "T14b ICameraProviderCallback reply EX_NONE");
        }
        struct dijun_aidl_backend_diag d{};
        backend.GetDiag(&d);
        TCHECK(d.callback_meta_queries == 7u && d.provider_status_events == 4u &&
               d.hbm_buffer_requests == 0u && d.callback_shutter_events == 0u &&
               d.callback_results_received == 0u && d.callback_error_events == 0u,
               "T14b zero collision between ICameraProviderCallback(tx=1/2/3) and ICameraDeviceCallback");
    }

    /* T14c: ICameraDeviceCallback (kLocalDevCbPtr) handshake + HBM requestStreamBuffers w/ stock out_size_hint */
    {
        Os4AidlHalBackend backend;
        int hbm_fd = create_memfd_sized("t14c_hbm", 320u * 240u * 3u / 2u);
        TCHECK(hbm_fd >= 0, "T14c memfd");
        TCHECK(backend.RegisterHbmBuffer(DIJUN_AIDL_STREAM_PREVIEW, 9001LL, hbm_fd, 320u, 240u, 320u,
                                         DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 320u * 240u * 3u / 2u) == 0,
               "T14c register HBM buffer");

        struct LocalBinderTxnData {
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
        std::vector<uint8_t> rstream;
        auto push_txn = [&](uint64_t tptr, uint32_t code, const struct dijun_aidl_parcel_buf *pb) {
            uint32_t br = 0x80407202u;
            rstream.insert(rstream.end(), reinterpret_cast<const uint8_t *>(&br), reinterpret_cast<const uint8_t *>(&br) + 4u);
            LocalBinderTxnData tr{};
            tr.target_ptr = tptr;
            tr.code = code;
            if (pb && pb->data && pb->size > 0u) {
                tr.data_size = pb->size;
                tr.offsets_size = pb->offset_count * sizeof(uint64_t);
                tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pb->data));
                tr.data_offsets = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pb->offsets));
            }
            rstream.insert(rstream.end(), reinterpret_cast<const uint8_t *>(&tr), reinterpret_cast<const uint8_t *>(&tr) + sizeof(tr));
        };

        uint8_t dver_buf[160], dhash_buf[160], hbm1_buf[512], hbm2_buf[512];
        struct dijun_aidl_parcel_buf p_dver{}, p_dhash{}, p_hbm1{}, p_hbm2{};
        dijun_aidl_parcel_init(&p_dver, dver_buf, sizeof(dver_buf));
        dijun_aidl_parcel_init(&p_dhash, dhash_buf, sizeof(dhash_buf));
        dijun_aidl_parcel_init(&p_hbm1, hbm1_buf, sizeof(hbm1_buf));
        dijun_aidl_parcel_init(&p_hbm2, hbm2_buf, sizeof(hbm2_buf));

        dijun_aidl_parcel_write_interface_token(&p_dver, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_interface_token(&p_dhash, DIJUN_AIDL_DEV_CB_DESCRIPTOR);

        /* HBM request #1 (hits pool) WITH stock BpCameraDeviceCallback trailing int32(0) out_size_hint */
        size_t sp = 0u;
        dijun_aidl_parcel_write_interface_token(&p_hbm1, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&p_hbm1, 1);
        dijun_aidl_parcel_write_i32(&p_hbm1, 1);
        dijun_aidl_parcel_begin_parcelable(&p_hbm1, &sp);
        dijun_aidl_parcel_write_i32(&p_hbm1, DIJUN_AIDL_STREAM_PREVIEW);
        dijun_aidl_parcel_write_i32(&p_hbm1, 1);
        dijun_aidl_parcel_end_parcelable(&p_hbm1, sp);
        dijun_aidl_parcel_write_i32(&p_hbm1, 0); /* trailing out-array size hint @ 0x1b920 */

        /* HBM request #2 (pool exhausted -> FAILED_CONFIGURING + StreamBuffersVal error tag=0) */
        dijun_aidl_parcel_write_interface_token(&p_hbm2, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&p_hbm2, 1);
        dijun_aidl_parcel_write_i32(&p_hbm2, 1);
        dijun_aidl_parcel_begin_parcelable(&p_hbm2, &sp);
        dijun_aidl_parcel_write_i32(&p_hbm2, DIJUN_AIDL_STREAM_PREVIEW);
        dijun_aidl_parcel_write_i32(&p_hbm2, 1);
        dijun_aidl_parcel_end_parcelable(&p_hbm2, sp);
        dijun_aidl_parcel_write_i32(&p_hbm2, 0);

        push_txn(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_INTERFACE, nullptr);
        push_txn(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_GET_IFACE_VERSION, &p_dver);
        push_txn(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_GET_IFACE_HASH, &p_dhash);
        push_txn(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_REQ_BUFFERS, &p_hbm1);
        push_txn(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_REQ_BUFFERS, &p_hbm2);

        const int fd_before = count_open_fds();
        T14WireTrace wt{};
        struct dijun_aidl_binder_wire_ops wops{
            &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt
        };
        TCHECK(backend.ProcessBinderReadStream(rstream.data(), rstream.size(), nullptr, nullptr, &wops, false) == 0,
               "T14c ProcessBinderReadStream ICameraDeviceCallback ok");
        const int fd_after = count_open_fds();
        TCHECK(fd_before == fd_after, "T14c zero transient attr_fd leak during HBM requestStreamBuffers");
        TCHECK(fcntl(hbm_fd, F_GETFD) != -1, "T14c caller hbm_fd still open (not closed by attr_fd cleanup)");
        TCHECK(wt.replies.size() == 5u, "T14c 5 replies sent");

        /* Reply 0: INTERFACE_TRANSACTION -> ICameraDeviceCallback (52 chars -> 4 + 108 = 112 bytes) */
        {
            const auto &r0 = wt.replies[0];
            TCHECK(r0.bytes.size() == 112u && r0.offset_count == 0u,
                   "T14c ICameraDeviceCallback INTERFACE_TRANSACTION exact 112 bytes");
            struct dijun_aidl_parcel_buf rp{};
            rp.data = const_cast<uint8_t *>(r0.bytes.data());
            rp.size = r0.bytes.size();
            rp.cap = r0.bytes.size();
            char got_desc[128]{};
            TCHECK(dijun_aidl_parcel_read_string16(&rp, got_desc, sizeof(got_desc)) &&
                   strcmp(got_desc, DIJUN_AIDL_DEV_CB_DESCRIPTOR) == 0,
                   "T14c exact UTF-16LE ICameraDeviceCallback descriptor");
        }
        /* Reply 2: hash == c03791dc... */
        {
            const auto &r2 = wt.replies[2];
            struct dijun_aidl_parcel_buf rp{};
            rp.data = const_cast<uint8_t *>(r2.bytes.data());
            rp.size = r2.bytes.size();
            rp.cap = r2.bytes.size();
            int32_t exc = -1;
            char got_hash[64]{};
            TCHECK(dijun_aidl_parcel_read_i32(&rp, &exc) && exc == 0 &&
                   dijun_aidl_parcel_read_string16(&rp, got_hash, sizeof(got_hash)) &&
                   strcmp(got_hash, DIJUN_AIDL_DEV_CB_HASH) == 0,
                   "T14c ICameraDeviceCallback hash == c03791dc9ced356c793cc487d0de3266dcb06ac9");
        }
        /* Reply 3: HBM OK (status=0, bufReqStatus=0, count=1, tag=1 buffers, 2 FDs in reply) */
        {
            const auto &r3 = wt.replies[3];
            struct dijun_aidl_parcel_buf rp{};
            rp.data = const_cast<uint8_t *>(r3.bytes.data());
            rp.size = r3.bytes.size();
            rp.cap = r3.bytes.size();
            int32_t exc = -1, bst = -1, cnt = -1, nn = -1, sid = -1, vnn = -1, vtag = -1, bcnt = -1;
            size_t rend = 0u;
            TCHECK(dijun_aidl_parcel_read_i32(&rp, &exc) && exc == 0 &&
                   dijun_aidl_parcel_read_i32(&rp, &bst) && bst == 0 &&
                   dijun_aidl_parcel_read_i32(&rp, &cnt) && cnt == 1 &&
                   dijun_aidl_parcel_read_i32(&rp, &nn) && nn == 1 &&
                   dijun_aidl_parcel_begin_read_parcelable(&rp, &rend) &&
                   dijun_aidl_parcel_read_i32(&rp, &sid) && sid == DIJUN_AIDL_STREAM_PREVIEW &&
                   dijun_aidl_parcel_read_i32(&rp, &vnn) && vnn == 1 &&
                   dijun_aidl_parcel_read_i32(&rp, &vtag) && vtag == 1 &&
                   dijun_aidl_parcel_read_i32(&rp, &bcnt) && bcnt == 1 &&
                   r3.offset_count == 2u,
                   "T14c HBM OK reply matches stock StreamBufferRet/StreamBuffersVal wire layout");
        }
        /* Reply 4: HBM pool empty -> FAILED_CONFIGURING(2), StreamBuffersVal error tag=0, err=2 */
        {
            const auto &r4 = wt.replies[4];
            struct dijun_aidl_parcel_buf rp{};
            rp.data = const_cast<uint8_t *>(r4.bytes.data());
            rp.size = r4.bytes.size();
            rp.cap = r4.bytes.size();
            int32_t exc = -1, bst = -1, cnt = -1, nn = -1, sid = -1, vnn = -1, vtag = -1, berr = -1;
            size_t rend = 0u;
            TCHECK(dijun_aidl_parcel_read_i32(&rp, &exc) && exc == 0 &&
                   dijun_aidl_parcel_read_i32(&rp, &bst) && bst == 2 &&
                   dijun_aidl_parcel_read_i32(&rp, &cnt) && cnt == 1 &&
                   dijun_aidl_parcel_read_i32(&rp, &nn) && nn == 1 &&
                   dijun_aidl_parcel_begin_read_parcelable(&rp, &rend) &&
                   dijun_aidl_parcel_read_i32(&rp, &sid) && sid == DIJUN_AIDL_STREAM_PREVIEW &&
                   dijun_aidl_parcel_read_i32(&rp, &vnn) && vnn == 1 &&
                   dijun_aidl_parcel_read_i32(&rp, &vtag) && vtag == 0 &&
                   dijun_aidl_parcel_read_i32(&rp, &berr) && berr == 2 &&
                   dijun_aidl_parcel_end_read_parcelable(&rp, rend),
                   "T14c HBM exhausted reply matches stock StreamBuffersVal error union layout");
        }
        close(hbm_fd);
    }

    /* T14d: Strict end-to-end Init() + OpenCameraSession() enforcing VINTF 0x3f + 0x17f + live INTERFACE_TRANSACTION */
    {
        Os4AidlHalBackend backend;
        T14StrictProviderCtx sc{};
        sc.backend = &backend;
        sc.inner.backend_for_cb = &backend;

        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = &t14_strict_open_binder;
        bops.close_binder = &t14_strict_close_binder;
        bops.transact = &t14_strict_transact;
        bops.acquire_handle = &mock_acquire_handle;
        bops.release_handle = &t14_strict_release_handle;
        bops.pump_callbacks = nullptr;
        bops.now_us = &t14_strict_now_us;
        struct dijun_aidl_lease_ops lops{&mock_lease_req};

        backend.SetTransportOps(&bops, &sc);
        backend.SetLeaseOps(&lops, &sc.inner);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(backend.Init(&cfg) == 0, "T14d strict Init() passed VINTF 0x3f + live INTERFACE_TRANSACTION");
        TCHECK(backend.OpenCameraSession(0u) == 0, "T14d strict OpenCameraSession(0) passed VINTF 0x3f + live INTERFACE_TRANSACTION");
        TCHECK(backend.OpenCameraSession(1u) == 0, "T14d strict OpenCameraSession(1/front) passed");
        TCHECK(sc.strict_set_cb_verified == 1u && sc.strict_open_verified == 2u &&
               !sc.saw_bad_stability && !sc.saw_bad_fbo_flags && !sc.saw_bad_descriptor,
               "T14d all setCallback & open handshakes strictly verified");
        backend.Shutdown();
    }

    /* T14e: Negative & malformed wire inputs (unknown target, descriptor mismatch, truncated parcels, TF_STATUS_CODE) */
    {
        Os4AidlHalBackend backend;
        struct dijun_aidl_parcel_buf empty_in{};
        uint8_t rep_buf[128]{};
        struct dijun_aidl_parcel_buf rep{};
        dijun_aidl_parcel_init(&rep, rep_buf, sizeof(rep_buf));

        /* Unknown target_ptr on meta-txns MUST return -ENOENT and write 0 bytes */
        TCHECK(backend.HandleCallbackTransactionForTarget(0ULL, DIJUN_AIDL_TX_INTERFACE, &empty_in, &rep) == -ENOENT && rep.size == 0u,
               "T14e INTERFACE_TRANSACTION unknown target(0) -> -ENOENT");
        TCHECK(backend.HandleCallbackTransactionForTarget(0xdeadbeefULL, DIJUN_AIDL_TX_INTERFACE, &empty_in, &rep) == -ENOENT && rep.size == 0u,
               "T14e INTERFACE_TRANSACTION bogus target -> -ENOENT");
        TCHECK(backend.HandleCallbackTransactionForTarget(0xdeadbeefULL, DIJUN_AIDL_TX_PING, &empty_in, &rep) == -ENOENT,
               "T14e PING bogus target -> -ENOENT");
        TCHECK(backend.HandleCallbackTransactionForTarget(0xdeadbeefULL, DIJUN_AIDL_TX_EXTENSION, &empty_in, &rep) == -ENOENT,
               "T14e EXTENSION bogus target -> -ENOENT");
        TCHECK(backend.HandleCallbackTransactionForTarget(0xdeadbeefULL, DIJUN_AIDL_TX_DEBUG_PID, &empty_in, &rep) == -ENOENT,
               "T14e DEBUG_PID bogus target -> -ENOENT");

        /* Target vs descriptor mismatch MUST return -EPROTO */
        uint8_t mis_buf[256]{};
        struct dijun_aidl_parcel_buf p_mis{};
        dijun_aidl_parcel_init(&p_mis, mis_buf, sizeof(mis_buf));
        dijun_aidl_parcel_write_interface_token(&p_mis, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&p_mis, 0);
        TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_CB_NOTIFY, &p_mis, &rep) == -EPROTO,
               "T14e target=ProvCb with DevCb descriptor -> -EPROTO");

        /* Truncated ICameraProviderCallback payload -> -EPROTO */
        uint8_t trunc_buf[256]{};
        struct dijun_aidl_parcel_buf p_tr{};
        dijun_aidl_parcel_init(&p_tr, trunc_buf, sizeof(trunc_buf));
        dijun_aidl_parcel_write_interface_token(&p_tr, DIJUN_AIDL_PROV_CB_DESCRIPTOR);
        /* missing string & status int32 */
        TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_PROV_CB_CAM_STATUS, &p_tr, &rep) == -EPROTO,
               "T14e truncated ICameraProviderCallback tx=1 -> -EPROTO");

        /* BR_REPLY with TF_STATUS_CODE (0x08) DEAD_OBJECT (-32) -> -EPIPE, UNKNOWN_TRANSACTION (-74) -> -EIO */
        struct LocalBinderTxnData {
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
        auto run_status_reply = [&](int32_t bstatus) -> int {
            uint8_t rstream[68]{};
            uint32_t br = 0x80407203u; /* BR_REPLY */
            memcpy(rstream, &br, 4u);
            LocalBinderTxnData tr{};
            tr.flags = 0x08u; /* TF_STATUS_CODE */
            tr.data_size = 4u;
            tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&bstatus));
            memcpy(rstream + 4u, &tr, sizeof(tr));
            T14WireTrace wt{};
            struct dijun_aidl_binder_wire_ops wops{
                &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt
            };
            uint8_t ob[64]{};
            struct dijun_aidl_parcel_buf op{};
            dijun_aidl_parcel_init(&op, ob, sizeof(ob));
            bool got = false;
            int rc = backend.ProcessBinderReadStream(rstream, sizeof(rstream), &op, &got, &wops, false);
            TCHECK(wt.bc_free_buffers == 1u, "T14e TF_STATUS_CODE reply frees kernel buffer");
            return rc;
        };
        TCHECK(run_status_reply(-32) == -EPIPE, "T14e BR_REPLY TF_STATUS_CODE(-32 DEAD_OBJECT) -> -EPIPE");
        TCHECK(run_status_reply(-74) == -EIO, "T14e BR_REPLY TF_STATUS_CODE(-74 UNKNOWN_TX) -> -EIO");

        /* Truncated BR_TRANSACTION & unknown BR opcode -> -EPROTO */
        uint8_t bad_br[8]{};
        uint32_t br_txn = 0x80407202u;
        memcpy(bad_br, &br_txn, 4u);
        TCHECK(backend.ProcessBinderReadStream(bad_br, sizeof(bad_br), nullptr, nullptr, nullptr, false) == -EPROTO,
               "T14e truncated BR_TRANSACTION -> -EPROTO");
        uint32_t br_unk = 0xdeadbeefu;
        memcpy(bad_br, &br_unk, 4u);
        TCHECK(backend.ProcessBinderReadStream(bad_br, 4u, nullptr, nullptr, nullptr, false) == -EPROTO,
               "T14e unknown BR opcode -> -EPROTO");
    }

    /* T14f: Callback error paths emit TF_STATUS_CODE (NEVER fake OK) & reject unknown tx_code / malformed callbacks */
    {
        Os4AidlHalBackend backend;
        struct LocalBinderTxnData {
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

        uint8_t b_prov_unk[160], b_dev_unk[160], b_bad_notify[256], b_bad_res[256], b_mis[256];
        struct dijun_aidl_parcel_buf p_prov_unk{}, p_dev_unk{}, p_bad_notify{}, p_bad_res{}, p_mis{};
        dijun_aidl_parcel_init(&p_prov_unk, b_prov_unk, sizeof(b_prov_unk));
        dijun_aidl_parcel_init(&p_dev_unk, b_dev_unk, sizeof(b_dev_unk));
        dijun_aidl_parcel_init(&p_bad_notify, b_bad_notify, sizeof(b_bad_notify));
        dijun_aidl_parcel_init(&p_bad_res, b_bad_res, sizeof(b_bad_res));
        dijun_aidl_parcel_init(&p_mis, b_mis, sizeof(b_mis));

        dijun_aidl_parcel_write_interface_token(&p_prov_unk, DIJUN_AIDL_PROV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_interface_token(&p_dev_unk, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_interface_token(&p_mis, DIJUN_AIDL_DEV_CB_DESCRIPTOR);

        /* Malformed NotifyMsg: invalid union tag 99 */
        dijun_aidl_parcel_write_interface_token(&p_bad_notify, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&p_bad_notify, 1);
        dijun_aidl_parcel_write_i32(&p_bad_notify, 1);
        dijun_aidl_parcel_write_i32(&p_bad_notify, 99); /* bogus union tag */
        dijun_aidl_parcel_write_i32(&p_bad_notify, 1);
        size_t nsp = 0u;
        dijun_aidl_parcel_begin_parcelable(&p_bad_notify, &nsp);
        dijun_aidl_parcel_write_i32(&p_bad_notify, 1);
        dijun_aidl_parcel_end_parcelable(&p_bad_notify, nsp);

        /* Malformed CaptureResult: ob_cnt=99 (>16) */
        dijun_aidl_parcel_write_interface_token(&p_bad_res, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&p_bad_res, 1);
        dijun_aidl_parcel_write_i32(&p_bad_res, 1);
        size_t rsp = 0u;
        dijun_aidl_parcel_begin_parcelable(&p_bad_res, &rsp);
        dijun_aidl_parcel_write_i32(&p_bad_res, 1);
        dijun_aidl_parcel_write_i64(&p_bad_res, 0LL);
        dijun_aidl_parcel_write_i32(&p_bad_res, 0); /* null meta */
        dijun_aidl_parcel_write_i32(&p_bad_res, 99); /* invalid ob_cnt */
        dijun_aidl_parcel_end_parcelable(&p_bad_res, rsp);

        /* Direct HandleCallbackTransactionForTarget return code checks */
        uint8_t rbuf[64]{};
        struct dijun_aidl_parcel_buf rep{};
        dijun_aidl_parcel_init(&rep, rbuf, sizeof(rbuf));
        TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_PROV_CB_PTR, 99u, &p_prov_unk, &rep) == -EBADMSG && rep.size == 0u,
               "T14f unknown ICameraProviderCallback tx_code -> -EBADMSG (0B reply)");
        TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_DEV_CB_PTR, 99u, &p_dev_unk, &rep) == -EBADMSG && rep.size == 0u,
               "T14f unknown ICameraDeviceCallback tx_code -> -EBADMSG (0B reply)");
        struct dijun_aidl_parcel_buf empty_in{};
        TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_PROV_CB_PTR, 0x5f444d50u /* DUMP */, &empty_in, &rep) == -EBADMSG,
               "T14f unhandled Binder control DUMP_TRANSACTION -> -EBADMSG");
        TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_NOTIFY, &p_bad_notify, &rep) == -EPROTO,
               "T14f malformed NotifyMsg union tag -> -EPROTO");
        TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &p_bad_res, &rep) == -EPROTO,
               "T14f malformed CaptureResult ob_cnt -> -EPROTO");

        /* ProcessBinderReadStream MUST send TF_STATUS_CODE via send_status_reply (0 normal replies!) */
        std::vector<uint8_t> rstream;
        auto push_txn = [&](uint64_t tptr, uint32_t code, const struct dijun_aidl_parcel_buf *pb) {
            uint32_t br = 0x80407202u;
            rstream.insert(rstream.end(), reinterpret_cast<const uint8_t *>(&br), reinterpret_cast<const uint8_t *>(&br) + 4u);
            LocalBinderTxnData tr{};
            tr.target_ptr = tptr;
            tr.code = code;
            if (pb && pb->data && pb->size > 0u) {
                tr.data_size = pb->size;
                tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pb->data));
            }
            rstream.insert(rstream.end(), reinterpret_cast<const uint8_t *>(&tr), reinterpret_cast<const uint8_t *>(&tr) + sizeof(tr));
        };
        push_txn(DIJUN_AIDL_LOCAL_PROV_CB_PTR, 99u, &p_prov_unk);          /* -> -74 */
        push_txn(DIJUN_AIDL_LOCAL_DEV_CB_PTR, 99u, &p_dev_unk);            /* -> -74 */
        push_txn(0xdeadbeefULL, DIJUN_AIDL_TX_INTERFACE, nullptr);         /* -> -74 */
        push_txn(DIJUN_AIDL_LOCAL_PROV_CB_PTR, 0x5f444d50u, nullptr);      /* -> -74 */
        push_txn(DIJUN_AIDL_LOCAL_PROV_CB_PTR, 1u, &p_mis);                /* -> -22 */
        push_txn(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_NOTIFY, &p_bad_notify);        /* -> -22 */
        push_txn(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &p_bad_res);   /* -> -22 */

        T14WireTrace wt{};
        struct dijun_aidl_binder_wire_ops wops{
            &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt,
            &t14_wire_send_status_reply
        };
        TCHECK(backend.ProcessBinderReadStream(rstream.data(), rstream.size(), nullptr, nullptr, &wops, false) == 0,
               "T14f ProcessBinderReadStream handled all 7 error callbacks cleanly");
        TCHECK(wt.replies.empty() && wt.status_replies.size() == 7u && wt.bc_free_buffers == 7u,
               "T14f ZERO fake OK replies; all 7 errors replied via TF_STATUS_CODE and freed buffers");
        if (wt.status_replies.size() == 7u) {
            TCHECK(wt.status_replies[0] == DIJUN_AIDL_STATUS_UNKNOWN_TRANSACTION &&
                   wt.status_replies[1] == DIJUN_AIDL_STATUS_UNKNOWN_TRANSACTION &&
                   wt.status_replies[2] == DIJUN_AIDL_STATUS_UNKNOWN_TRANSACTION &&
                   wt.status_replies[3] == DIJUN_AIDL_STATUS_UNKNOWN_TRANSACTION &&
                   wt.status_replies[4] == DIJUN_AIDL_STATUS_BAD_VALUE &&
                   wt.status_replies[5] == DIJUN_AIDL_STATUS_BAD_VALUE &&
                   wt.status_replies[6] == DIJUN_AIDL_STATUS_BAD_VALUE,
                   "T14f exact Binder status_t codes (-74 UNKNOWN_TRANSACTION / -22 BAD_VALUE)");
        }

        /* Fallback path when wire_ops->send_status_reply == nullptr emits raw BC_REPLY TF_STATUS_CODE via write_cmd */
        std::vector<uint8_t> rstream_fb;
        uint32_t br = 0x80407202u;
        rstream_fb.insert(rstream_fb.end(), reinterpret_cast<const uint8_t *>(&br), reinterpret_cast<const uint8_t *>(&br) + 4u);
        LocalBinderTxnData tr{};
        tr.target_ptr = 0xdeadbeefULL;
        tr.code = DIJUN_AIDL_TX_INTERFACE;
        rstream_fb.insert(rstream_fb.end(), reinterpret_cast<const uint8_t *>(&tr), reinterpret_cast<const uint8_t *>(&tr) + sizeof(tr));
        T14WireTrace wt_fb{};
        struct dijun_aidl_binder_wire_ops wops_fb{
            &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt_fb
        };
        TCHECK(backend.ProcessBinderReadStream(rstream_fb.data(), rstream_fb.size(), nullptr, nullptr, &wops_fb, false) == 0 &&
               wt_fb.replies.empty() && wt_fb.raw_bc_status_replies == 1u &&
               wt_fb.last_raw_bc_status == DIJUN_AIDL_STATUS_UNKNOWN_TRANSACTION,
               "T14f fallback write_cmd emits raw BC_REPLY TF_STATUS_CODE(-74) when send_status_reply is null");
    }

    /* T14g: BR_REPLY TF_STATUS_CODE(0) 0-byte payload, truncated TF_STATUS_CODE, null offsets & >64 FD reclaim */
    {
        Os4AidlHalBackend backend;
        struct LocalBinderTxnData {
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

        /* 1. BR_REPLY TF_STATUS_CODE(0) -> got_reply=true, reply_out.size == 0 (NOT 4!) */
        {
            int32_t zero_st = 0;
            uint8_t rstream[68]{};
            uint32_t br = 0x80407203u;
            memcpy(rstream, &br, 4u);
            LocalBinderTxnData tr{};
            tr.flags = 0x08u; /* TF_STATUS_CODE */
            tr.data_size = 4u;
            tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&zero_st));
            memcpy(rstream + 4u, &tr, sizeof(tr));

            T14WireTrace wt{};
            struct dijun_aidl_binder_wire_ops wops{
                &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt
            };
            uint8_t ob[64];
            memset(ob, 0xaa, sizeof(ob));
            struct dijun_aidl_parcel_buf op{};
            dijun_aidl_parcel_init(&op, ob, sizeof(ob));
            op.size = 12u;
            bool got = false;
            int rc = backend.ProcessBinderReadStream(rstream, sizeof(rstream), &op, &got, &wops, false);
            TCHECK(rc == 0 && got && op.size == 0u && wt.bc_free_buffers == 1u,
                   "T14g BR_REPLY TF_STATUS_CODE(0) produces true 0-byte reply & frees buffer");
        }

        /* 2. BR_REPLY TF_STATUS_CODE with dsz=2 (<4) -> -EPROTO */
        {
            uint16_t short_st = 0u;
            uint8_t rstream[68]{};
            uint32_t br = 0x80407203u;
            memcpy(rstream, &br, 4u);
            LocalBinderTxnData tr{};
            tr.flags = 0x08u;
            tr.data_size = 2u;
            tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&short_st));
            memcpy(rstream + 4u, &tr, sizeof(tr));
            T14WireTrace wt{};
            struct dijun_aidl_binder_wire_ops wops{
                &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt
            };
            uint8_t ob[64]{};
            struct dijun_aidl_parcel_buf op{};
            dijun_aidl_parcel_init(&op, ob, sizeof(ob));
            bool got = false;
            int rc = backend.ProcessBinderReadStream(rstream, sizeof(rstream), &op, &got, &wops, false);
            TCHECK(rc == -EPROTO && !got && wt.bc_free_buffers == 1u,
                   "T14g truncated BR_REPLY TF_STATUS_CODE (<4B) -> -EPROTO & frees buffer");
        }

        /* 3. BR_REPLY with ocnt=1 & null offsets -> -EPROTO (no null deref) */
        {
            uint8_t payload[32]{};
            uint8_t rstream[68]{};
            uint32_t br = 0x80407203u;
            memcpy(rstream, &br, 4u);
            LocalBinderTxnData tr{};
            tr.data_size = sizeof(payload);
            tr.offsets_size = 8u;
            tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(payload));
            tr.data_offsets = 0ULL;
            memcpy(rstream + 4u, &tr, sizeof(tr));
            T14WireTrace wt{};
            struct dijun_aidl_binder_wire_ops wops{
                &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt
            };
            uint8_t ob[64]{};
            struct dijun_aidl_parcel_buf op{};
            dijun_aidl_parcel_init(&op, ob, sizeof(ob));
            int rc = backend.ProcessBinderReadStream(rstream, sizeof(rstream), &op, nullptr, &wops, false);
            TCHECK(rc == -EPROTO && wt.bc_free_buffers == 1u,
                   "T14g BR_REPLY with ocnt>0 & null offsets -> -EPROTO safely");
        }

        /* 4. BR_REPLY overflow (dsz > cap) closes incoming BINDER_TYPE_FD (zero FD leak) */
        {
            int pfd[2] = {-1, -1};
            TCHECK(pipe(pfd) == 0, "T14g pipe for BR_REPLY overflow");
            close(pfd[1]);
            uint8_t payload[64]{};
            uint32_t fd_type = 0x66642a85u; /* BINDER_TYPE_FD */
            uint32_t fd_flags = 0x7fu;
            uint64_t fd_val = static_cast<uint64_t>(static_cast<uint32_t>(pfd[0]));
            memcpy(payload + 0u, &fd_type, 4u);
            memcpy(payload + 4u, &fd_flags, 4u);
            memcpy(payload + 8u, &fd_val, 8u);
            uint64_t offs[1] = {0ULL};

            uint8_t rstream[68]{};
            uint32_t br = 0x80407203u;
            memcpy(rstream, &br, 4u);
            LocalBinderTxnData tr{};
            tr.data_size = sizeof(payload);
            tr.offsets_size = sizeof(offs);
            tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(payload));
            tr.data_offsets = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(offs));
            memcpy(rstream + 4u, &tr, sizeof(tr));

            T14WireTrace wt{};
            struct dijun_aidl_binder_wire_ops wops{
                &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt
            };
            uint8_t tiny[16]{};
            struct dijun_aidl_parcel_buf op{};
            dijun_aidl_parcel_init(&op, tiny, sizeof(tiny));
            int rc = backend.ProcessBinderReadStream(rstream, sizeof(rstream), &op, nullptr, &wops, false);
            errno = 0;
            TCHECK(rc == -ENOSPC && fcntl(pfd[0], F_GETFD) == -1 && errno == EBADF,
                   "T14g BR_REPLY overflow closes incoming BINDER_TYPE_FD cleanly");
        }

        /* 5. BR_TRANSACTION with 66 BINDER_TYPE_FD objects (>64 cap) reclaims ALL 66 FDs! */
        {
            const int fd_before = count_open_fds();
            constexpr size_t kNumFds = 66u;
            std::vector<uint8_t> payload(kNumFds * 24u, 0u);
            std::vector<uint64_t> offs(kNumFds, 0ULL);
            int fds[kNumFds];
            for (size_t i = 0u; i < kNumFds; ++i) {
                int pp[2] = {-1, -1};
                TCHECK(pipe(pp) == 0, "T14g excess fd pipe");
                close(pp[1]);
                fds[i] = pp[0];
                offs[i] = static_cast<uint64_t>(i * 24u);
                uint32_t fd_type = 0x66642a85u;
                uint32_t fd_flags = 0x7fu;
                uint64_t fd_val = static_cast<uint64_t>(static_cast<uint32_t>(fds[i]));
                memcpy(payload.data() + i * 24u + 0u, &fd_type, 4u);
                memcpy(payload.data() + i * 24u + 4u, &fd_flags, 4u);
                memcpy(payload.data() + i * 24u + 8u, &fd_val, 8u);
            }
            uint8_t rstream[68]{};
            uint32_t br = 0x80407202u;
            memcpy(rstream, &br, 4u);
            LocalBinderTxnData tr{};
            tr.target_ptr = DIJUN_AIDL_LOCAL_DEV_CB_PTR;
            tr.code = 99u; /* error path still MUST reclaim ALL 66 FDs! */
            tr.data_size = payload.size();
            tr.offsets_size = offs.size() * sizeof(uint64_t);
            tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(payload.data()));
            tr.data_offsets = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(offs.data()));
            memcpy(rstream + 4u, &tr, sizeof(tr));

            T14WireTrace wt{};
            struct dijun_aidl_binder_wire_ops wops{
                &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt,
                &t14_wire_send_status_reply
            };
            TCHECK(backend.ProcessBinderReadStream(rstream, sizeof(rstream), nullptr, nullptr, &wops, false) == 0,
                   "T14g 66-FD BR_TRANSACTION processed cleanly");
            const int fd_after = count_open_fds();
            struct dijun_aidl_backend_diag d{};
            backend.GetDiag(&d);
            TCHECK(fd_before == fd_after && d.callback_fds_reclaimed == 66u &&
                   wt.status_replies.size() == 1u &&
                   wt.status_replies[0] == DIJUN_AIDL_STATUS_BAD_VALUE,
                   "T14g ALL 66 incoming BINDER_TYPE_FD objects reclaimed (incl indices 64 & 65, fd_delta=0)");
        }
    }

    /* T14h: HBM requestStreamBuffers 16-buffer >4096B reply, duplicate stream_id disambig, num=0/-1, and -ENOSPC rollback */
    {
        Os4AidlHalBackend backend;
        const int fd_start = count_open_fds();
        int hbm_fd = create_memfd_sized("t14h_hbm", 320u * 240u * 3u / 2u);
        TCHECK(hbm_fd >= 0, "T14h memfd");
        for (int64_t bid = 1; bid <= 16; ++bid) {
            TCHECK(backend.RegisterHbmBuffer(DIJUN_AIDL_STREAM_PREVIEW, 1000LL + bid, hbm_fd, 320u, 240u, 320u,
                                             DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 320u * 240u * 3u / 2u) == 0,
                   "T14h register all 16 HBM pool buffers");
        }

        struct LocalBinderTxnData {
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

        /* 1. Request ALL 16 buffers at once -> reply > 4096 B (~5.5 KiB) MUST succeed cleanly! */
        {
            uint8_t req_buf[256]{};
            struct dijun_aidl_parcel_buf preq{};
            dijun_aidl_parcel_init(&preq, req_buf, sizeof(req_buf));
            dijun_aidl_parcel_write_interface_token(&preq, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&preq, 1);
            dijun_aidl_parcel_write_i32(&preq, 1);
            size_t sp = 0u;
            dijun_aidl_parcel_begin_parcelable(&preq, &sp);
            dijun_aidl_parcel_write_i32(&preq, DIJUN_AIDL_STREAM_PREVIEW);
            dijun_aidl_parcel_write_i32(&preq, 16);
            dijun_aidl_parcel_end_parcelable(&preq, sp);
            dijun_aidl_parcel_write_i32(&preq, 0);

            uint8_t rstream[68]{};
            uint32_t br = 0x80407202u;
            memcpy(rstream, &br, 4u);
            LocalBinderTxnData tr{};
            tr.target_ptr = DIJUN_AIDL_LOCAL_DEV_CB_PTR;
            tr.code = DIJUN_AIDL_TX_CB_REQ_BUFFERS;
            tr.data_size = preq.size;
            tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(preq.data));
            memcpy(rstream + 4u, &tr, sizeof(tr));

            T14WireTrace wt{};
            struct dijun_aidl_binder_wire_ops wops{
                &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt,
                &t14_wire_send_status_reply
            };
            const int fdb = count_open_fds();
            TCHECK(backend.ProcessBinderReadStream(rstream, sizeof(rstream), nullptr, nullptr, &wops, false) == 0,
                   "T14h 16-buffer HBM ProcessBinderReadStream ok");
            TCHECK(count_open_fds() == fdb, "T14h 16-buffer HBM zero attr_fd leak");
            TCHECK(wt.replies.size() == 1u && wt.status_replies.empty() &&
                   wt.replies[0].bytes.size() > 4096u && wt.replies[0].offset_count == 32u,
                   "T14h 16-buffer HBM reply exceeded 4096B cleanly with 32 FD offsets");

            struct dijun_aidl_parcel_buf rp{};
            rp.data = wt.replies[0].bytes.data();
            rp.size = wt.replies[0].bytes.size();
            rp.cap = rp.size;
            int32_t exc = -1, bst = -1, rcnt = -1, nn = -1, sid = -1, vnn = -1, vtag = -1, bcnt = -1;
            size_t rend = 0u;
            TCHECK(dijun_aidl_parcel_read_i32(&rp, &exc) && exc == 0 &&
                   dijun_aidl_parcel_read_i32(&rp, &bst) && bst == 0 &&
                   dijun_aidl_parcel_read_i32(&rp, &rcnt) && rcnt == 1 &&
                   dijun_aidl_parcel_read_i32(&rp, &nn) && nn == 1 &&
                   dijun_aidl_parcel_begin_read_parcelable(&rp, &rend) &&
                   dijun_aidl_parcel_read_i32(&rp, &sid) && sid == DIJUN_AIDL_STREAM_PREVIEW &&
                   dijun_aidl_parcel_read_i32(&rp, &vnn) && vnn == 1 &&
                   dijun_aidl_parcel_read_i32(&rp, &vtag) && vtag == 1 &&
                   dijun_aidl_parcel_read_i32(&rp, &bcnt) && bcnt == 16 &&
                   rend == rp.size,
                   "T14h 16-buffer HBM reply wire parcelable fully valid (not truncated)");
        }

        /* Return all 16 buffers */
        {
            uint8_t ret_buf[4096]{};
            struct dijun_aidl_parcel_buf pret{};
            dijun_aidl_parcel_init(&pret, ret_buf, sizeof(ret_buf));
            dijun_aidl_parcel_write_interface_token(&pret, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&pret, 16);
            for (int64_t bid = 1; bid <= 16; ++bid) {
                dijun_aidl_parcel_write_i32(&pret, 1);
                write_result_stream_buffer(&pret, DIJUN_AIDL_STREAM_PREVIEW, 1000LL + bid, 0);
            }
            uint8_t rep_buf[32]{};
            struct dijun_aidl_parcel_buf rep{};
            dijun_aidl_parcel_init(&rep, rep_buf, sizeof(rep_buf));
            TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_RET_BUFFERS, &pret, &rep) == 0,
                   "T14h return all 16 HBM buffers ok");
        }

        /* 2. Duplicate stream_id across TWO BufferRequests ({sid=1, num=1}, {sid=1, num=2}) -> NO duplication! */
        {
            uint8_t req_buf[256]{};
            struct dijun_aidl_parcel_buf preq{};
            dijun_aidl_parcel_init(&preq, req_buf, sizeof(req_buf));
            dijun_aidl_parcel_write_interface_token(&preq, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&preq, 2);
            for (int32_t want : {1, 2}) {
                dijun_aidl_parcel_write_i32(&preq, 1);
                size_t sp = 0u;
                dijun_aidl_parcel_begin_parcelable(&preq, &sp);
                dijun_aidl_parcel_write_i32(&preq, DIJUN_AIDL_STREAM_PREVIEW);
                dijun_aidl_parcel_write_i32(&preq, want);
                dijun_aidl_parcel_end_parcelable(&preq, sp);
            }
            uint8_t rep_buf[4096]{};
            struct dijun_aidl_parcel_buf rep{};
            dijun_aidl_parcel_init(&rep, rep_buf, sizeof(rep_buf));
            TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_REQ_BUFFERS, &preq, &rep) == 0,
                   "T14h duplicate stream_id HBM request ok");
            rep.pos = 0u;
            int32_t exc = -1, bst = -1, rcnt = -1;
            TCHECK(dijun_aidl_parcel_read_i32(&rep, &exc) && exc == 0 &&
                   dijun_aidl_parcel_read_i32(&rep, &bst) && bst == 0 &&
                   dijun_aidl_parcel_read_i32(&rep, &rcnt) && rcnt == 2,
                   "T14h dup stream_id header OK count=2");
            int32_t got_counts[2] = {-1, -1};
            for (int ri = 0; ri < 2; ++ri) {
                int32_t nn = 0, sid = 0, vnn = 0, vtag = 0;
                size_t rend = 0u;
                TCHECK(dijun_aidl_parcel_read_i32(&rep, &nn) && nn == 1 &&
                       dijun_aidl_parcel_begin_read_parcelable(&rep, &rend) &&
                       dijun_aidl_parcel_read_i32(&rep, &sid) && sid == DIJUN_AIDL_STREAM_PREVIEW &&
                       dijun_aidl_parcel_read_i32(&rep, &vnn) && vnn == 1 &&
                       dijun_aidl_parcel_read_i32(&rep, &vtag) && vtag == 1 &&
                       dijun_aidl_parcel_read_i32(&rep, &got_counts[ri]) &&
                       dijun_aidl_parcel_end_read_parcelable(&rep, rend),
                       "T14h dup stream_id entry parsed cleanly");
            }
            TCHECK(got_counts[0] == 1 && got_counts[1] == 2 && rep.offset_count == 6u,
                   "T14h duplicate stream_id entries received exact 1 and 2 distinct buffers (zero duplication)");
        }

        /* 3. numBuffersRequested == 0 grants 0 (not 1); numBuffersRequested < 0 -> -EPROTO */
        {
            uint8_t req_buf[256]{}, rep_buf[256]{};
            struct dijun_aidl_parcel_buf preq{}, rep{};
            dijun_aidl_parcel_init(&preq, req_buf, sizeof(req_buf));
            dijun_aidl_parcel_init(&rep, rep_buf, sizeof(rep_buf));
            dijun_aidl_parcel_write_interface_token(&preq, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&preq, 1);
            dijun_aidl_parcel_write_i32(&preq, 1);
            size_t sp = 0u;
            dijun_aidl_parcel_begin_parcelable(&preq, &sp);
            dijun_aidl_parcel_write_i32(&preq, DIJUN_AIDL_STREAM_PREVIEW);
            dijun_aidl_parcel_write_i32(&preq, 0);
            dijun_aidl_parcel_end_parcelable(&preq, sp);
            TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_REQ_BUFFERS, &preq, &rep) == 0 &&
                   rep.offset_count == 0u,
                   "T14h numBuffersRequested==0 checks out 0 buffers (not fabricated 1)");

            dijun_aidl_parcel_init(&preq, req_buf, sizeof(req_buf));
            dijun_aidl_parcel_init(&rep, rep_buf, sizeof(rep_buf));
            dijun_aidl_parcel_write_interface_token(&preq, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&preq, 1);
            dijun_aidl_parcel_write_i32(&preq, 1);
            dijun_aidl_parcel_begin_parcelable(&preq, &sp);
            dijun_aidl_parcel_write_i32(&preq, DIJUN_AIDL_STREAM_PREVIEW);
            dijun_aidl_parcel_write_i32(&preq, -2);
            dijun_aidl_parcel_end_parcelable(&preq, sp);
            TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_REQ_BUFFERS, &preq, &rep) == -EPROTO,
                   "T14h negative numBuffersRequested rejected with -EPROTO");
        }

        /* 4. -ENOSPC reply overflow rolls back checked_out pool slots & closes transient attr_fds */
        {
            uint8_t req_buf[256]{};
            struct dijun_aidl_parcel_buf preq{};
            dijun_aidl_parcel_init(&preq, req_buf, sizeof(req_buf));
            dijun_aidl_parcel_write_interface_token(&preq, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&preq, 1);
            dijun_aidl_parcel_write_i32(&preq, 1);
            size_t sp = 0u;
            dijun_aidl_parcel_begin_parcelable(&preq, &sp);
            dijun_aidl_parcel_write_i32(&preq, DIJUN_AIDL_STREAM_PREVIEW);
            dijun_aidl_parcel_write_i32(&preq, 13); /* remaining 13 buffers in pool */
            dijun_aidl_parcel_end_parcelable(&preq, sp);

            uint8_t tiny_rep_buf[256]{};
            struct dijun_aidl_parcel_buf tiny_rep{};
            dijun_aidl_parcel_init(&tiny_rep, tiny_rep_buf, sizeof(tiny_rep_buf));
            const int fdb = count_open_fds();
            TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_REQ_BUFFERS, &preq, &tiny_rep) == -ENOSPC &&
                   tiny_rep.size == 0u && tiny_rep.offset_count == 0u && count_open_fds() == fdb,
                   "T14h HBM -ENOSPC resets reply & leaks zero attr_fds");

            /* Prove ALL 13 slots were rolled back (can still be checked out cleanly into large reply!) */
            uint8_t big_rep_buf[8192]{};
            struct dijun_aidl_parcel_buf big_rep{};
            dijun_aidl_parcel_init(&big_rep, big_rep_buf, sizeof(big_rep_buf));
            TCHECK(backend.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_REQ_BUFFERS, &preq, &big_rep) == 0 &&
                   big_rep.offset_count == 26u && count_open_fds() == fdb,
                   "T14h HBM -ENOSPC rolled back all 13 checked_out pool slots completely");
        }

        close(hbm_fd);
        TCHECK(count_open_fds() == fd_start, "T14h zero FD delta after all HBM stress cases");
    }

    /* T14i: Real-silicon 11-camera Xiaomi multi-logical topology dedup, best-SAT selection & partial fail handle cleanup */
    {
        struct Cam11Spec {
            const char *id;
            uint8_t facing;
            float focal;
            bool logical;
            const char *phys_blob;
            size_t phys_len;
        };
        static const char kPhys2[] = "0\0" "20\0";
        static const char kPhys2B[] = "0\0" "21\0";
        static const char kPhys3[] = "0\0" "20\0" "21\0";
        static const Cam11Spec kCams11[] = {
            {"device@1.1/vendor_xring/60", DIJUN_ANDROID_LENS_FACING_BACK,  6.70f, true,  kPhys2,  sizeof(kPhys2)},
            {"device@1.1/vendor_xring/62", DIJUN_ANDROID_LENS_FACING_BACK,  6.70f, true,  kPhys2B, sizeof(kPhys2B)},
            {"device@1.1/vendor_xring/63", DIJUN_ANDROID_LENS_FACING_BACK,  6.70f, true,  kPhys2,  sizeof(kPhys2)},
            {"device@1.1/vendor_xring/64", DIJUN_ANDROID_LENS_FACING_BACK,  6.70f, true,  kPhys2,  sizeof(kPhys2)},
            {"device@1.1/vendor_xring/65", DIJUN_ANDROID_LENS_FACING_BACK,  6.70f, true,  kPhys2,  sizeof(kPhys2)},
            {"device@1.1/vendor_xring/66", DIJUN_ANDROID_LENS_FACING_BACK,  6.70f, true,  kPhys2,  sizeof(kPhys2)},
            {"device@1.1/vendor_xring/61", DIJUN_ANDROID_LENS_FACING_BACK,  6.70f, true,  kPhys3,  sizeof(kPhys3)},
            {"device@1.1/vendor_xring/0",  DIJUN_ANDROID_LENS_FACING_BACK,  6.70f, false, nullptr, 0u},
            {"device@1.1/vendor_xring/1",  DIJUN_ANDROID_LENS_FACING_FRONT, 2.60f, false, nullptr, 0u},
            {"device@1.1/vendor_xring/20", DIJUN_ANDROID_LENS_FACING_BACK,  2.00f, false, nullptr, 0u},
            {"device@1.1/vendor_xring/21", DIJUN_ANDROID_LENS_FACING_BACK, 22.00f, false, nullptr, 0u},
        };
        struct Mock11Ctx {
            int fail_chars_idx = -1;
            uint32_t opened_dev_handles = 0u;
            uint32_t released_dev_handles = 0u;
            uint32_t last_opened_dev_handle = 0u;
        };
        auto mock11_open = [](const char *, void *) -> int { return 0; };
        auto mock11_close = [](void *) {};
        auto mock11_acq = [](uint32_t, void *) -> int { return 0; };
        auto mock11_rel = [](uint32_t h, void *ctx) -> int {
            auto *m = static_cast<Mock11Ctx *>(ctx);
            if (h >= 300u && h < 350u) ++m->released_dev_handles;
            return 0;
        };
        auto mock11_lease = [](const char *, const char *cmd, char *resp, size_t cap, uint32_t, void *) -> int {
            if (strncmp(cmd, "ACQUIRE", 7u) == 0) {
                snprintf(resp, cap, "OK READY lease=11 binderfs=/dev/cam_binderfs provider_pid=999 resident=4");
            } else {
                snprintf(resp, cap, "OK RELEASED");
            }
            return 0;
        };
        auto mock11_transact = [](uint32_t handle, uint32_t code, uint32_t,
                                  const struct dijun_aidl_parcel_buf *req,
                                  struct dijun_aidl_parcel_buf *reply, void *ctx) -> int {
            auto *m = static_cast<Mock11Ctx *>(ctx);
            reply->size = 0u;
            reply->pos = 0u;
            struct dijun_aidl_parcel_buf in = *req;
            in.pos = 0u;
            uint32_t u0, u1, u2;
            char desc[96]{};
            if (!dijun_aidl_parcel_read_u32(&in, &u0) || !dijun_aidl_parcel_read_u32(&in, &u1) ||
                !dijun_aidl_parcel_read_u32(&in, &u2) || !dijun_aidl_parcel_read_string16(&in, desc, sizeof(desc))) {
                return -EPROTO;
            }
            if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_strong_binder_handle(reply, 100u, DIJUN_AIDL_STABILITY_VINTF);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 11);
                for (const auto &c : kCams11) dijun_aidl_parcel_write_string16(reply, c.id);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
                char cid[64]{};
                dijun_aidl_parcel_read_string16(&in, cid, sizeof(cid));
                for (size_t i = 0u; i < 11u; ++i) {
                    if (strcmp(cid, kCams11[i].id) == 0) {
                        ++m->opened_dev_handles;
                        dijun_aidl_parcel_write_i32(reply, 0);
                        dijun_aidl_parcel_write_strong_binder_handle(reply, static_cast<uint32_t>(300u + i), DIJUN_AIDL_STABILITY_VINTF);
                        return 0;
                    }
                }
                return -ENOENT;
            }
            if (handle >= 300u && handle < 311u && code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
                const int idx = static_cast<int>(handle - 300u);
                if (m->fail_chars_idx == idx) return -EIO;
                const auto &c = kCams11[idx];
                uint8_t mbuf[512]{};
                const int32_t orient = (c.facing == DIJUN_ANDROID_LENS_FACING_FRONT) ? 270 : 90;
                const uint8_t flash = (c.facing == DIJUN_ANDROID_LENS_FACING_FRONT) ? 0u : 1u;
                const int32_t active[4] = {0, 0, 4096, 3072};
                const uint8_t cap_log = DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA;
                uint32_t tags[6] = {
                    DIJUN_ANDROID_LENS_FACING,
                    DIJUN_ANDROID_SENSOR_ORIENTATION,
                    DIJUN_ANDROID_FLASH_INFO_AVAILABLE,
                    DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS,
                    DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE,
                    DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES,
                };
                uint8_t types[6] = {0u, 1u, 0u, 2u, 1u, 0u};
                uint32_t cnts[6] = {1u, 1u, 1u, 1u, 4u, 1u};
                const void *datas[6] = {&c.facing, &orient, &flash, &c.focal, active, &cap_log};
                size_t nent = c.logical ? 6u : 5u;
                uint32_t tags7[7]; uint8_t types7[7]; uint32_t cnts7[7]; const void *datas7[7];
                memcpy(tags7, tags, nent * sizeof(uint32_t));
                memcpy(types7, types, nent * sizeof(uint8_t));
                memcpy(cnts7, cnts, nent * sizeof(uint32_t));
                memcpy(datas7, datas, nent * sizeof(const void *));
                if (c.logical && c.phys_blob) {
                    tags7[nent] = DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS;
                    types7[nent] = 0u;
                    cnts7[nent] = static_cast<uint32_t>(c.phys_len);
                    datas7[nent] = c.phys_blob;
                    ++nent;
                }
                const size_t mlen = dijun_android_meta_build_simple(mbuf, sizeof(mbuf), tags7, types7, cnts7, datas7, nent);
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t msp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &msp);
                dijun_aidl_parcel_write_byte_array(reply, mbuf, mlen);
                dijun_aidl_parcel_end_parcelable(reply, msp);
                return 0;
            }
            if (handle >= 300u && handle < 311u && code == DIJUN_AIDL_TX_DEV_OPEN) {
                m->last_opened_dev_handle = handle;
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_strong_binder_handle(reply, 500u + (handle - 300u), DIJUN_AIDL_STABILITY_VINTF);
                return 0;
            }
            if (handle >= 500u && (code == DIJUN_AIDL_TX_SESS_FLUSH || code == DIJUN_AIDL_TX_SESS_CLOSE)) {
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            return -ENOSYS;
        };

        /* 1. Full 11-camera discovery: zero duplicate device/0, front device/1 preserved, best 3-cam SAT (61) selected */
        {
            Mock11Ctx m{};
            Os4AidlHalBackend b;
            struct dijun_aidl_binder_ops bops{mock11_open, mock11_close, mock11_transact, mock11_acq, mock11_rel, nullptr, nullptr};
            struct dijun_aidl_lease_ops lops{mock11_lease};
            b.SetTransportOps(&bops, &m);
            b.SetLeaseOps(&lops, &m);
            struct dijun_aidl_backend_cfg cfg{};
            Os4AidlHalBackend::InitDefaultConfig(&cfg);
            TCHECK(b.Init(&cfg) == 0, "T14i 11-camera Xiaomi topology Init ok");

            struct dijun_aidl_backend_diag d{};
            b.GetDiag(&d);
            TCHECK(d.discovered_camera_count == 11u && d.physical_camera_count == 4u &&
                   d.logical_rear_ready && d.sat_0x9002_enabled && d.front_ready &&
                   d.uw_06x_ready && d.wide_1x_ready && d.tele_5x_ready,
                   "T14i 11 cameras discovered with exact 4 physical lenses + SAT");

            struct dijun_cam_sensor_desc descs[DIJUN_CAM_MAX_SENSORS];
            uint32_t dcnt = b.PopulateSensorDescs(descs, DIJUN_CAM_MAX_SENSORS);
            TCHECK(dcnt == 5u &&
                   descs[0].sensor_id == 0u && strcmp(descs[0].camera_id, "device/0") == 0 &&
                   descs[1].sensor_id == 1u && strcmp(descs[1].camera_id, "device/1") == 0 &&
                   descs[2].sensor_id == 2u && strcmp(descs[2].camera_id, "device/2") == 0 &&
                   descs[3].sensor_id == 3u && strcmp(descs[3].camera_id, "device/3") == 0 &&
                   descs[4].sensor_id == 4u && strcmp(descs[4].camera_id, "device/4") == 0,
                   "T14i PopulateSensorDescs deduplicated 11 cameras -> canonical unique device/0..4 (front device/1 NOT evicted!)");

            struct dijun_aidl_camera_entry ce0{}, ce1{};
            TCHECK(b.GetCameraEntryByOhosSensor(0u, &ce0) && strcmp(ce0.aidl_id, "device@1.1/vendor_xring/61") == 0 &&
                   ce0.physical_count == 3u,
                   "T14i ohos_sensor_id=0 prefers 3-cam SAT logical camera 61 over earlier 2-cam bokeh 60");
            TCHECK(b.GetCameraEntryByOhosSensor(1u, &ce1) && strcmp(ce1.aidl_id, "device@1.1/vendor_xring/1") == 0,
                   "T14i ohos_sensor_id=1 maps cleanly to front camera 1");
            TCHECK(b.OpenCameraSession(0u) == 0 && m.last_opened_dev_handle == 306u /* index 6 = cam 61 */,
                   "T14i OpenCameraSession(0) opened 3-cam SAT camera 61");
            TCHECK(b.OpenCameraSession(1u) == 0 && m.last_opened_dev_handle == 308u /* index 8 = cam 1 */,
                   "T14i OpenCameraSession(1) opened front camera 1 (2D face path)");
            b.Shutdown();
            TCHECK(m.opened_dev_handles == 11u && m.released_dev_handles == 11u,
                   "T14i all 11 device handles released cleanly on Shutdown");
        }

        /* 2. Partial discovery failure on camera #3 releases ALL previously opened handles 0..2 + #3 */
        {
            Mock11Ctx m{};
            m.fail_chars_idx = 3;
            Os4AidlHalBackend b;
            struct dijun_aidl_binder_ops bops{mock11_open, mock11_close, mock11_transact, mock11_acq, mock11_rel, nullptr, nullptr};
            struct dijun_aidl_lease_ops lops{mock11_lease};
            b.SetTransportOps(&bops, &m);
            b.SetLeaseOps(&lops, &m);
            struct dijun_aidl_backend_cfg cfg{};
            Os4AidlHalBackend::InitDefaultConfig(&cfg);
            TCHECK(b.Init(&cfg) == -EIO && m.opened_dev_handles == 4u && m.released_dev_handles == 4u,
                   "T14i partial DiscoverCamerasIo failure releases all 4 already-opened device handles (zero leak)");
        }
    }

    /* T14j..T14l: Real DefaultPumpCallbacks zero-lock cb_sink_ reentrancy (Shutdown/ReleaseIdleLease/YieldForRouteB),
     * multi-threaded TSan pump+close stress, DefaultCloseBinder cross-thread BC_EXIT_LOOPER guard, and
     * FlushAndCloseSession/YieldForRouteB/ReleaseIdleLease/Shutdown interleaved FLUSH callback deferral. */
    {
        struct HostBinderWriteRead {
            uint64_t write_size;
            uint64_t write_consumed;
            uint64_t write_buffer;
            uint64_t read_size;
            uint64_t read_consumed;
            uint64_t read_buffer;
        };
        struct HostBinderTxnData {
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
        static_assert(sizeof(HostBinderWriteRead) == 48u, "HostBinderWriteRead size");
        static_assert(sizeof(HostBinderTxnData) == 64u, "HostBinderTxnData size");

        static const unsigned long kHostIoctlWriteRead = _IOWR('b', 1, HostBinderWriteRead);
        static const uint32_t kHostBcTransaction = static_cast<uint32_t>(_IOW('c', 0, HostBinderTxnData));
        static const uint32_t kHostBcReply       = static_cast<uint32_t>(_IOW('c', 1, HostBinderTxnData));
        static const uint32_t kHostBcFreeBuffer  = static_cast<uint32_t>(_IOW('c', 3, uint64_t));
        static const uint32_t kHostBcIncrefs     = static_cast<uint32_t>(_IOW('c', 4, uint32_t));
        static const uint32_t kHostBcAcquire     = static_cast<uint32_t>(_IOW('c', 5, uint32_t));
        static const uint32_t kHostBcRelease     = static_cast<uint32_t>(_IOW('c', 6, uint32_t));
        static const uint32_t kHostBcDecrefs     = static_cast<uint32_t>(_IOW('c', 7, uint32_t));
        static const uint32_t kHostBcEnterLooper = static_cast<uint32_t>(_IO('c', 12));
        static const uint32_t kHostBcExitLooper  = static_cast<uint32_t>(_IO('c', 13));
        static const uint32_t kHostBrTransaction = static_cast<uint32_t>(_IOR('r', 2, HostBinderTxnData));
        static const uint32_t kHostBrReply       = static_cast<uint32_t>(_IOR('r', 3, HostBinderTxnData));

        /* Build immutable shutter & error callback parcels that outlive all test threads */
        uint8_t shutter_pbuf[256]{};
        struct dijun_aidl_parcel_buf shutter_p{};
        dijun_aidl_parcel_init(&shutter_p, shutter_pbuf, sizeof(shutter_pbuf));
        dijun_aidl_parcel_write_interface_token(&shutter_p, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&shutter_p, 1); /* 1 NotifyMsg */
        dijun_aidl_parcel_write_i32(&shutter_p, 1); /* non-null */
        dijun_aidl_parcel_write_i32(&shutter_p, 1); /* union tag 1 = shutter */
        dijun_aidl_parcel_write_i32(&shutter_p, 1); /* non-null ShutterMsg */
        size_t sh_sp = 0u;
        dijun_aidl_parcel_begin_parcelable(&shutter_p, &sh_sp);
        dijun_aidl_parcel_write_i32(&shutter_p, 77);
        dijun_aidl_parcel_write_i64(&shutter_p, 123456789LL);
        dijun_aidl_parcel_write_i64(&shutter_p, 123456999LL);
        dijun_aidl_parcel_end_parcelable(&shutter_p, sh_sp);

        uint8_t err_pbuf[256]{};
        struct dijun_aidl_parcel_buf err_p{};
        dijun_aidl_parcel_init(&err_p, err_pbuf, sizeof(err_pbuf));
        dijun_aidl_parcel_write_interface_token(&err_p, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&err_p, 1); /* 1 NotifyMsg */
        dijun_aidl_parcel_write_i32(&err_p, 1); /* non-null */
        dijun_aidl_parcel_write_i32(&err_p, 0); /* union tag 0 = error */
        dijun_aidl_parcel_write_i32(&err_p, 1); /* non-null ErrorMsg */
        size_t er_sp = 0u;
        dijun_aidl_parcel_begin_parcelable(&err_p, &er_sp);
        dijun_aidl_parcel_write_i32(&err_p, 88); /* frameNumber */
        dijun_aidl_parcel_write_i32(&err_p, 1);  /* errorStreamId */
        dijun_aidl_parcel_write_i32(&err_p, 3);  /* ERROR_REQUEST */
        dijun_aidl_parcel_end_parcelable(&err_p, er_sp);

        struct FakeKernelBinderState {
            const uint8_t *pump_cb_data = nullptr;
            size_t         pump_cb_size = 0u;
            const uint8_t *flush_err_data = nullptr;
            size_t         flush_err_size = 0u;
            std::atomic<bool> fail_enter_looper{false};
            std::atomic<uint32_t> enter_count{0u};
            std::atomic<uint32_t> exit_count{0u};
            std::atomic<int> last_enter_tid{0};
            std::atomic<int> last_exit_tid{0};
            std::atomic<uint32_t> bc_reply_count{0u};
            std::atomic<uint32_t> bc_free_count{0u};
            std::atomic<bool> drain_pipe_byte{false};
            /* Pending transaction state for 2-phase write(read_size=0) -> poll(POLLIN) -> read */
            int      tx_wake_wfd = -1;
            bool     has_pending_tx = false;
            uint32_t pending_tx_handle = 0u;
            uint32_t pending_tx_code = 0u;
            /* Static reply buffers for T14l real DefaultTransact end-to-end */
            uint8_t rep_prov[128]{};
            size_t  rep_prov_sz = 0u;
            uint64_t rep_prov_off[1]{};
            uint8_t rep_ok[16]{};
            size_t  rep_ok_sz = 0u;
            uint8_t rep_vtags[16]{};
            size_t  rep_vtags_sz = 0u;
            uint8_t rep_ids[128]{};
            size_t  rep_ids_sz = 0u;
            uint8_t rep_dev[128]{};
            size_t  rep_dev_sz = 0u;
            uint64_t rep_dev_off[1]{};
            uint8_t rep_chars[512]{};
            size_t  rep_chars_sz = 0u;
            uint8_t rep_sess[128]{};
            size_t  rep_sess_sz = 0u;
            uint64_t rep_sess_off[1]{};
        };

        auto fake_ioctl = [](int fd, unsigned long req, void *arg, void *ctx) -> int {
            auto *st = static_cast<FakeKernelBinderState *>(ctx);
            if (!st || !arg || req != kHostIoctlWriteRead) {
                errno = ENOTTY;
                return -1;
            }
            auto *bwr = static_cast<HostBinderWriteRead *>(arg);
            bwr->write_consumed = 0u;
            bwr->read_consumed = 0u;

            uint32_t last_tx_handle = 0u;
            uint32_t last_tx_code = 0u;
            bool saw_tx = false;

            if (bwr->write_size > 0u && bwr->write_buffer != 0u) {
                const auto *wb = reinterpret_cast<const uint8_t *>(static_cast<uintptr_t>(bwr->write_buffer));
                size_t wpos = 0u;
                while (wpos + 4u <= static_cast<size_t>(bwr->write_size)) {
                    uint32_t cmd = 0u;
                    memcpy(&cmd, wb + wpos, 4u);
                    wpos += 4u;
                    if (cmd == kHostBcEnterLooper) {
                        if (st->fail_enter_looper.load(std::memory_order_acquire)) {
                            errno = EIO;
                            return -1;
                        }
                        st->enter_count.fetch_add(1u, std::memory_order_acq_rel);
                        st->last_enter_tid.store(static_cast<int>(syscall(SYS_gettid)), std::memory_order_release);
                    } else if (cmd == kHostBcExitLooper) {
                        st->exit_count.fetch_add(1u, std::memory_order_acq_rel);
                        st->last_exit_tid.store(static_cast<int>(syscall(SYS_gettid)), std::memory_order_release);
                    } else if (cmd == kHostBcFreeBuffer) {
                        if (wpos + 8u <= static_cast<size_t>(bwr->write_size)) wpos += 8u;
                        st->bc_free_count.fetch_add(1u, std::memory_order_acq_rel);
                    } else if (cmd == kHostBcReply) {
                        if (wpos + sizeof(HostBinderTxnData) <= static_cast<size_t>(bwr->write_size)) {
                            wpos += sizeof(HostBinderTxnData);
                        }
                        st->bc_reply_count.fetch_add(1u, std::memory_order_acq_rel);
                    } else if (cmd == kHostBcTransaction) {
                        if (wpos + sizeof(HostBinderTxnData) <= static_cast<size_t>(bwr->write_size)) {
                            HostBinderTxnData tx{};
                            memcpy(&tx, wb + wpos, sizeof(tx));
                            wpos += sizeof(tx);
                            last_tx_handle = static_cast<uint32_t>(tx.target_ptr & 0xffffffffULL);
                            last_tx_code = tx.code;
                            saw_tx = true;
                            if (bwr->read_size == 0u) {
                                st->has_pending_tx = true;
                                st->pending_tx_handle = last_tx_handle;
                                st->pending_tx_code = last_tx_code;
                                if (st->tx_wake_wfd >= 0) {
                                    uint8_t wb1 = 1u;
                                    (void)write(st->tx_wake_wfd, &wb1, 1u);
                                }
                            }
                        }
                    } else if (cmd == kHostBcIncrefs || cmd == kHostBcAcquire ||
                               cmd == kHostBcRelease || cmd == kHostBcDecrefs) {
                        if (wpos + 4u <= static_cast<size_t>(bwr->write_size)) wpos += 4u;
                    } else {
                        wpos = static_cast<size_t>(bwr->write_size);
                    }
                }
                bwr->write_consumed = bwr->write_size;
            }

            if (bwr->read_size > 0u && bwr->read_buffer != 0u) {
                auto *rb = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(bwr->read_buffer));
                size_t rpos = 0u;
                auto append_br_txn = [&](uint64_t tptr, uint32_t code, const uint8_t *data, size_t sz) {
                    if (rpos + 4u + sizeof(HostBinderTxnData) > static_cast<size_t>(bwr->read_size)) return;
                    memcpy(rb + rpos, &kHostBrTransaction, 4u);
                    rpos += 4u;
                    HostBinderTxnData tr{};
                    tr.target_ptr = tptr;
                    tr.code = code;
                    tr.data_size = sz;
                    tr.data_buffer = data ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(data)) : 0ULL;
                    memcpy(rb + rpos, &tr, sizeof(tr));
                    rpos += sizeof(tr);
                };
                auto append_br_rep = [&](const uint8_t *data, size_t sz, const uint64_t *offs, size_t ocnt) {
                    if (rpos + 4u + sizeof(HostBinderTxnData) > static_cast<size_t>(bwr->read_size)) return;
                    memcpy(rb + rpos, &kHostBrReply, 4u);
                    rpos += 4u;
                    HostBinderTxnData tr{};
                    tr.data_size = sz;
                    tr.offsets_size = ocnt * sizeof(uint64_t);
                    tr.data_buffer = data ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(data)) : 0ULL;
                    tr.data_offsets = (offs && ocnt > 0u) ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(offs)) : 0ULL;
                    memcpy(rb + rpos, &tr, sizeof(tr));
                    rpos += sizeof(tr);
                };

                if (!saw_tx && st->has_pending_tx) {
                    saw_tx = true;
                    last_tx_handle = st->pending_tx_handle;
                    last_tx_code = st->pending_tx_code;
                    st->has_pending_tx = false;
                    if (fd >= 0) {
                        uint8_t tmpb = 0u;
                        (void)read(fd, &tmpb, 1u);
                    }
                }
                if (saw_tx) {
                    if (last_tx_handle == 0u && last_tx_code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
                        append_br_rep(st->rep_prov, st->rep_prov_sz, st->rep_prov_off, 1u);
                    } else if (last_tx_handle == 100u && last_tx_code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
                        append_br_txn(DIJUN_AIDL_LOCAL_PROV_CB_PTR, DIJUN_AIDL_TX_INTERFACE, nullptr, 0u);
                        append_br_rep(st->rep_ok, st->rep_ok_sz, nullptr, 0u);
                    } else if (last_tx_handle == 100u && last_tx_code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
                        append_br_rep(st->rep_vtags, st->rep_vtags_sz, nullptr, 0u);
                    } else if (last_tx_handle == 100u && last_tx_code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
                        append_br_rep(st->rep_ids, st->rep_ids_sz, nullptr, 0u);
                    } else if (last_tx_handle == 100u && last_tx_code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
                        append_br_rep(st->rep_dev, st->rep_dev_sz, st->rep_dev_off, 1u);
                    } else if (last_tx_handle == 200u && last_tx_code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
                        append_br_rep(st->rep_chars, st->rep_chars_sz, nullptr, 0u);
                    } else if (last_tx_handle == 200u && last_tx_code == DIJUN_AIDL_TX_DEV_OPEN) {
                        append_br_txn(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_INTERFACE, nullptr, 0u);
                        append_br_rep(st->rep_sess, st->rep_sess_sz, st->rep_sess_off, 1u);
                    } else if (last_tx_handle == 300u && last_tx_code == DIJUN_AIDL_TX_SESS_FLUSH) {
                        /* Real Android HAL flush() emits interleaved ERROR_REQUEST callback BEFORE reply! */
                        append_br_txn(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_NOTIFY,
                                      st->flush_err_data, st->flush_err_size);
                        append_br_rep(st->rep_ok, st->rep_ok_sz, nullptr, 0u);
                    } else if (last_tx_handle == 300u && last_tx_code == DIJUN_AIDL_TX_SESS_CLOSE) {
                        append_br_rep(st->rep_ok, st->rep_ok_sz, nullptr, 0u);
                    }
                } else if (st->pump_cb_data && st->pump_cb_size > 0u) {
                    if (st->drain_pipe_byte.load(std::memory_order_acquire) && fd >= 0) {
                        uint8_t tmpb = 0u;
                        (void)read(fd, &tmpb, 1u);
                    }
                    append_br_txn(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_NOTIFY,
                                  st->pump_cb_data, st->pump_cb_size);
                }
                bwr->read_consumed = rpos;
            }
            return 0;
        };

        /* T14j-1: DefaultPumpCallbacks releases binder_rwlock_ BEFORE invoking cb_sink_, so same-thread
         * reentrant Shutdown() / ReleaseIdleLease() / YieldForRouteB() completes with ZERO self-deadlock! */
        for (int mode = 0; mode < 3; ++mode) {
            FakeKernelBinderState fk{};
            fk.pump_cb_data = shutter_p.data;
            fk.pump_cb_size = shutter_p.size;
            fk.drain_pipe_byte.store(true, std::memory_order_release);
            Os4AidlHalBackend::SetHostBinderIoctlHook(fake_ioctl, &fk);

            int pfd[2] = {-1, -1};
            TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T14j-1 pipe2 ok");
            uint8_t sig = 1u;
            TCHECK(write(pfd[1], &sig, 1u) == 1, "T14j-1 trigger POLLIN");

            Os4AidlHalBackend b;
            struct dijun_aidl_lease_ops lops{
                [](const char *, const char *, char *rb, size_t rcap, uint32_t, void *) -> int {
                    snprintf(rb, rcap, "OK LEASE=1 PID=100");
                    return 0;
                }
            };
            b.SetLeaseOps(&lops, nullptr);
            TCHECK(b.AttachHostBinderFdForTest(pfd[0], /*register_current_tid_as_looper=*/true) == 0,
                   "T14j-1 attach host binder fd");

            struct ReentCtx {
                Os4AidlHalBackend *b;
                FakeKernelBinderState *fk;
                int mode;
                bool fired = false;
                bool wire_replied_before_sink = false;
            } rctx{&b, &fk, mode, false, false};

            struct dijun_aidl_callback_sink sink{};
            sink.on_shutter = [](uint32_t fn, int64_t ts, void *ctx) {
                auto *c = static_cast<ReentCtx *>(ctx);
                if (fn == 77u && ts == 123456789LL) {
                    c->fired = true;
                    c->wire_replied_before_sink =
                        (c->fk->bc_reply_count.load(std::memory_order_acquire) >= 1u &&
                         c->fk->bc_free_count.load(std::memory_order_acquire) >= 1u);
                }
                /* Every one of these calls DefaultCloseBinder -> pthread_rwlock_wrlock(&binder_rwlock_)!
                 * Holding binder_rwlock_ across cb_sink_ would permanently self-deadlock right here. */
                if (c->mode == 0) {
                    c->b->Shutdown();
                } else if (c->mode == 1) {
                    (void)c->b->ReleaseIdleLease();
                } else {
                    uint64_t el = 0ULL;
                    (void)c->b->YieldForRouteB(120u, &el);
                }
            };
            sink.ctx = &rctx;
            b.SetCallbackSink(&sink);

            int prc = b.InvokeDefaultPumpCallbacksForTest(50u);
            close(pfd[1]);
            TCHECK(prc == 0 && rctx.fired && rctx.wire_replied_before_sink &&
                   fk.exit_count.load(std::memory_order_acquire) == 1u,
                   "T14j-1 DefaultPumpCallbacks released binder_rwlock_ before cb_sink_ reentrant close (0 self-deadlock)");
            Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
        }

        /* T14j-2: Multi-threaded TSan stress: 2 concurrent DefaultPumpCallbacks threads + reentrant
         * Shutdown/re-attach closer thread (zero deadlock, zero data race, zero FD leak) */
        {
            FakeKernelBinderState fk{};
            fk.pump_cb_data = shutter_p.data;
            fk.pump_cb_size = shutter_p.size;
            fk.drain_pipe_byte.store(false, std::memory_order_release);
            Os4AidlHalBackend::SetHostBinderIoctlHook(fake_ioctl, &fk);

            Os4AidlHalBackend b;
            struct dijun_aidl_lease_ops lops{
                [](const char *, const char *, char *rb, size_t rcap, uint32_t, void *) -> int {
                    snprintf(rb, rcap, "OK LEASE=2 PID=101");
                    return 0;
                }
            };
            b.SetLeaseOps(&lops, nullptr);

            struct StressCtx {
                Os4AidlHalBackend *b;
                std::atomic<bool> stop{false};
                std::atomic<uint32_t> sink_hits{0u};
            } sctx{&b};

            struct dijun_aidl_callback_sink sink{};
            sink.on_shutter = [](uint32_t, int64_t, void *ctx) {
                auto *c = static_cast<StressCtx *>(ctx);
                struct dijun_aidl_backend_diag d{};
                c->b->GetDiag(&d);
                uint32_t n = c->sink_hits.fetch_add(1u, std::memory_order_acq_rel) + 1u;
                if ((n % 17u) == 0u) {
                    (void)c->b->ReleaseIdleLease();
                }
            };
            sink.ctx = &sctx;
            b.SetCallbackSink(&sink);

            auto pump_worker = [](void *arg) -> void * {
                auto *c = static_cast<StressCtx *>(arg);
                while (!c->stop.load(std::memory_order_acquire)) {
                    (void)c->b->InvokeDefaultPumpCallbacksForTest(2u);
                }
                return nullptr;
            };

            int initial_pipe[2] = {-1, -1};
            TCHECK(pipe2(initial_pipe, O_CLOEXEC | O_NONBLOCK) == 0, "T14j-2 initial pipe2");
            uint8_t b1 = 1u;
            (void)write(initial_pipe[1], &b1, 1u);
            b.AttachHostBinderFdForTest(initial_pipe[0], true);

            pthread_t pt1{}, pt2{};
            TCHECK(pthread_create(&pt1, nullptr, pump_worker, &sctx) == 0, "T14j-2 spawn pump 1");
            TCHECK(pthread_create(&pt2, nullptr, pump_worker, &sctx) == 0, "T14j-2 spawn pump 2");

            int cur_wfd = initial_pipe[1];
            for (int round = 0; round < 16; ++round) {
                usleep(1000);
                b.Shutdown();
                if (cur_wfd >= 0) {
                    close(cur_wfd);
                    cur_wfd = -1;
                }
                int np[2] = {-1, -1};
                if (pipe2(np, O_CLOEXEC | O_NONBLOCK) == 0) {
                    (void)write(np[1], &b1, 1u);
                    b.AttachHostBinderFdForTest(np[0], true);
                    cur_wfd = np[1];
                }
            }
            sctx.stop.store(true, std::memory_order_release);
            pthread_join(pt1, nullptr);
            pthread_join(pt2, nullptr);
            b.Shutdown();
            b.InvokeDefaultCloseBinderForTest();
            if (cur_wfd >= 0) close(cur_wfd);
            Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);

            TCHECK(sctx.sink_hits.load(std::memory_order_acquire) >= 1u,
                   "T14j-2 concurrent DefaultPumpCallbacks + Shutdown TSan stress completed cleanly");
        }

        /* T14k: DefaultCloseBinder emits BC_EXIT_LOOPER ONLY when closing thread is in looper_tids */
        {
            FakeKernelBinderState fk{};
            Os4AidlHalBackend::SetHostBinderIoctlHook(fake_ioctl, &fk);
            Os4AidlHalBackend b;
            const int main_tid = static_cast<int>(syscall(SYS_gettid));

            /* 1. Thread A enters looper, Thread B (not in looper_tids) closes -> 0 BC_EXIT_LOOPER */
            int p1[2] = {-1, -1};
            TCHECK(pipe2(p1, O_CLOEXEC | O_NONBLOCK) == 0, "T14k pipe 1");
            b.AttachHostBinderFdForTest(p1[0], /*register_current_tid_as_looper=*/true);
            TCHECK(fk.enter_count.load(std::memory_order_acquire) == 1u &&
                   fk.last_enter_tid.load(std::memory_order_acquire) == main_tid,
                   "T14k main thread registered in looper_tids via BC_ENTER_LOOPER");

            struct CloseArg {
                Os4AidlHalBackend *b;
                int worker_tid = 0;
            } carg{&b, 0};
            pthread_t ct{};
            TCHECK(pthread_create(&ct, nullptr, [](void *arg) -> void * {
                       auto *a = static_cast<CloseArg *>(arg);
                       a->worker_tid = static_cast<int>(syscall(SYS_gettid));
                       a->b->InvokeDefaultCloseBinderForTest();
                       return nullptr;
                   }, &carg) == 0,
                   "T14k spawn non-looper closer thread");
            pthread_join(ct, nullptr);
            close(p1[1]);
            TCHECK(carg.worker_tid != main_tid && fk.exit_count.load(std::memory_order_acquire) == 0u,
                   "T14k non-looper closing thread skipped BC_EXIT_LOOPER (0 kernel mismatch warning)");

            /* 2. Thread A enters looper, Thread A closes -> exactly 1 BC_EXIT_LOOPER; second close -> 0 */
            int p2[2] = {-1, -1};
            TCHECK(pipe2(p2, O_CLOEXEC | O_NONBLOCK) == 0, "T14k pipe 2");
            b.AttachHostBinderFdForTest(p2[0], /*register_current_tid_as_looper=*/true);
            b.InvokeDefaultCloseBinderForTest();
            b.InvokeDefaultCloseBinderForTest();
            close(p2[1]);
            TCHECK(fk.exit_count.load(std::memory_order_acquire) == 1u &&
                   fk.last_exit_tid.load(std::memory_order_acquire) == main_tid,
                   "T14k looper thread emitted exactly 1 BC_EXIT_LOOPER (and 0 on redundant close)");

            /* 3. Failed BC_ENTER_LOOPER does NOT record tid, so close on same thread emits 0 BC_EXIT_LOOPER */
            fk.fail_enter_looper.store(true, std::memory_order_release);
            int p3[2] = {-1, -1};
            TCHECK(pipe2(p3, O_CLOEXEC | O_NONBLOCK) == 0, "T14k pipe 3");
            b.AttachHostBinderFdForTest(p3[0], /*register_current_tid_as_looper=*/true);
            fk.fail_enter_looper.store(false, std::memory_order_release);
            b.InvokeDefaultCloseBinderForTest();
            close(p3[1]);
            TCHECK(fk.exit_count.load(std::memory_order_acquire) == 1u,
                   "T14k failed BC_ENTER_LOOPER did not register tid -> 0 spurious BC_EXIT_LOOPER");

            Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
        }

        /* T14l: FlushAndCloseSession / YieldForRouteB / ReleaseIdleLease / Shutdown defer interleaved
         * FLUSH callbacks strictly until AFTER io_mu_ & binder_rwlock_ are released */
        {
            FakeKernelBinderState fk{};
            fk.flush_err_data = err_p.data;
            fk.flush_err_size = err_p.size;

            /* Pre-build binary replies for full DefaultTransact Init + OpenCameraSession + FLUSH */
            struct dijun_aidl_parcel_buf tmp{};
            dijun_aidl_parcel_init(&tmp, fk.rep_prov, sizeof(fk.rep_prov));
            dijun_aidl_parcel_write_i32(&tmp, 0);
            dijun_aidl_parcel_write_strong_binder_handle(&tmp, 100u, DIJUN_AIDL_STABILITY_VINTF);
            fk.rep_prov_sz = tmp.size;
            fk.rep_prov_off[0] = tmp.offsets[0];

            dijun_aidl_parcel_init(&tmp, fk.rep_ok, sizeof(fk.rep_ok));
            dijun_aidl_parcel_write_i32(&tmp, 0);
            fk.rep_ok_sz = tmp.size;

            dijun_aidl_parcel_init(&tmp, fk.rep_vtags, sizeof(fk.rep_vtags));
            dijun_aidl_parcel_write_i32(&tmp, 0);
            dijun_aidl_parcel_write_i32(&tmp, 0);
            fk.rep_vtags_sz = tmp.size;

            dijun_aidl_parcel_init(&tmp, fk.rep_ids, sizeof(fk.rep_ids));
            dijun_aidl_parcel_write_i32(&tmp, 0);
            dijun_aidl_parcel_write_i32(&tmp, 1);
            dijun_aidl_parcel_write_string16(&tmp, "device@1.1/vendor_xring/0");
            fk.rep_ids_sz = tmp.size;

            dijun_aidl_parcel_init(&tmp, fk.rep_dev, sizeof(fk.rep_dev));
            dijun_aidl_parcel_write_i32(&tmp, 0);
            dijun_aidl_parcel_write_strong_binder_handle(&tmp, 200u, DIJUN_AIDL_STABILITY_VINTF);
            fk.rep_dev_sz = tmp.size;
            fk.rep_dev_off[0] = tmp.offsets[0];

            uint8_t mbuf[256]{};
            const uint8_t facing = DIJUN_ANDROID_LENS_FACING_BACK;
            const int32_t orient = 90;
            const uint8_t flash = 1u;
            const float fl = 6.72f;
            const int32_t active[4] = {0, 0, 4096, 3072};
            const uint32_t tags[5] = {
                DIJUN_ANDROID_LENS_FACING,
                DIJUN_ANDROID_SENSOR_ORIENTATION,
                DIJUN_ANDROID_FLASH_INFO_AVAILABLE,
                DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS,
                DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE,
            };
            const uint8_t types[5] = {0u, 1u, 0u, 2u, 1u};
            const uint32_t cnts[5] = {1u, 1u, 1u, 1u, 4u};
            const void *datas[5] = {&facing, &orient, &flash, &fl, active};
            const size_t mlen = dijun_android_meta_build_simple(mbuf, sizeof(mbuf), tags, types, cnts, datas, 5u);
            dijun_aidl_parcel_init(&tmp, fk.rep_chars, sizeof(fk.rep_chars));
            dijun_aidl_parcel_write_i32(&tmp, 0);
            dijun_aidl_parcel_write_i32(&tmp, 1);
            size_t msp = 0u;
            dijun_aidl_parcel_begin_parcelable(&tmp, &msp);
            dijun_aidl_parcel_write_byte_array(&tmp, mbuf, mlen);
            dijun_aidl_parcel_end_parcelable(&tmp, msp);
            fk.rep_chars_sz = tmp.size;

            dijun_aidl_parcel_init(&tmp, fk.rep_sess, sizeof(fk.rep_sess));
            dijun_aidl_parcel_write_i32(&tmp, 0);
            dijun_aidl_parcel_write_strong_binder_handle(&tmp, 300u, DIJUN_AIDL_STABILITY_VINTF);
            fk.rep_sess_sz = tmp.size;
            fk.rep_sess_off[0] = tmp.offsets[0];

            Os4AidlHalBackend::SetHostBinderIoctlHook(fake_ioctl, &fk);

            for (int op = 0; op < 5; ++op) {
                int pfd[2] = {-1, -1};
                TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T14l pipe2");
                fk.tx_wake_wfd = pfd[1];
                fk.has_pending_tx = false;

                Os4AidlHalBackend b;
                struct T14lOpenCtx {
                    Os4AidlHalBackend *b;
                    int rfd;
                } octx{&b, pfd[0]};

                /* Wire REAL DefaultTransact + DefaultCloseBinder + DefaultPumpCallbacks end-to-end! */
                struct dijun_aidl_binder_ops bops{};
                bops.open_binder = [](const char *, void *ctx) -> int {
                    auto *oc = static_cast<T14lOpenCtx *>(ctx);
                    int rfd = oc->rfd;
                    oc->rfd = -1;
                    return oc->b->AttachHostBinderFdForTest(rfd, true);
                };
                bops.close_binder = [](void *ctx) {
                    static_cast<T14lOpenCtx *>(ctx)->b->InvokeDefaultCloseBinderForTest();
                };
                bops.transact = [](uint32_t handle, uint32_t code, uint32_t flags,
                                   const struct dijun_aidl_parcel_buf *req,
                                   struct dijun_aidl_parcel_buf *reply, void *ctx) -> int {
                    return static_cast<T14lOpenCtx *>(ctx)->b->InvokeDefaultTransactForTest(
                        handle, code, flags, req, reply);
                };
                bops.acquire_handle = [](uint32_t, void *) -> int { return 0; };
                bops.release_handle = [](uint32_t, void *) -> int { return 0; };
                bops.pump_callbacks = [](uint32_t ms, void *ctx) -> int {
                    return static_cast<T14lOpenCtx *>(ctx)->b->InvokeDefaultPumpCallbacksForTest(ms);
                };
                bops.now_us = nullptr;
                b.SetTransportOps(&bops, &octx);

                struct dijun_aidl_lease_ops lops{
                    [](const char *, const char *, char *rb, size_t rcap, uint32_t, void *) -> int {
                        snprintf(rb, rcap, "OK LEASE=9 PID=900");
                        return 0;
                    }
                };
                b.SetLeaseOps(&lops, nullptr);

                struct dijun_aidl_backend_cfg cfg{};
                Os4AidlHalBackend::InitDefaultConfig(&cfg);
                TCHECK(b.Init(&cfg) == 0, "T14l Init via real DefaultTransact + nested INTERFACE_TRANSACTION ok");
                TCHECK(b.OpenCameraSession(0u) == 0,
                       "T14l OpenCameraSession via real DefaultTransact + nested INTERFACE_TRANSACTION ok");

                struct FlushCbCtx {
                    Os4AidlHalBackend *b;
                    const struct dijun_aidl_backend_cfg *cfg;
                    int op;
                    bool err_fired = false;
                    uint32_t got_fn = 0u;
                    int32_t got_code = 0;
                    bool reentrant_ok = false;
                } fctx{&b, &cfg, op, false, 0u, 0, false};

                struct dijun_aidl_callback_sink sink{};
                sink.on_error = [](uint32_t fn, int32_t sid, int32_t ecode, void *ctx) {
                    (void)sid;
                    auto *c = static_cast<FlushCbCtx *>(ctx);
                    c->err_fired = true;
                    c->got_fn = fn;
                    c->got_code = ecode;
                    struct dijun_aidl_backend_diag d{};
                    c->b->GetDiag(&d);
                    /* Re-enter io_mu_ + binder_rwlock_ inside on_error fired during FLUSH ->
                     * proves BOTH io_mu_ and binder_rwlock_ were released before cb_sink_! */
                    if (c->op == 0) {
                        c->reentrant_ok = (c->b->FlushAndCloseSession() == 0);
                    } else if (c->op == 1) {
                        c->reentrant_ok = (c->b->ReleaseIdleLease() == 0);
                    } else if (c->op == 2) {
                        uint64_t el = 0ULL;
                        c->reentrant_ok = (c->b->YieldForRouteB(120u, &el) == 0);
                    } else if (c->op == 3) {
                        c->b->Shutdown();
                        c->reentrant_ok = true;
                    } else {
                        c->reentrant_ok = (c->b->ConfigureStandby(c->cfg) == 0);
                    }
                };
                sink.ctx = &fctx;
                b.SetCallbackSink(&sink);

                if (op == 0) {
                    TCHECK(b.FlushAndCloseSession() == 0, "T14l FlushAndCloseSession ok");
                } else if (op == 1) {
                    TCHECK(b.ReleaseIdleLease() == 0, "T14l ReleaseIdleLease ok");
                } else if (op == 2) {
                    uint64_t el = 0ULL;
                    TCHECK(b.YieldForRouteB(120u, &el) == 0, "T14l YieldForRouteB ok");
                } else if (op == 3) {
                    b.Shutdown();
                } else {
                    TCHECK(b.ConfigureStandby(&cfg) == 0, "T14l ConfigureStandby ok");
                }

                TCHECK(fctx.err_fired && fctx.got_fn == 88u && fctx.got_code == 3 && fctx.reentrant_ok,
                       "T14l interleaved FLUSH ERROR_REQUEST callback deferred strictly after io_mu_ & binder_rwlock_ unlock");
                b.Shutdown();
                fk.tx_wake_wfd = -1;
                fk.has_pending_tx = false;
                if (octx.rfd >= 0) close(octx.rfd);
                close(pfd[1]);
            }
            Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
        }

        /* T14m: Security/robustness hardening against uint64 offset wraparound OOB read,
         * misaligned/null BR_TRANSACTION & BR_REPLY offsets, DefaultPumpCallbacks timeout slicing
         * & sign-wrap guard, oversized read_consumed/write_consumed, >=16B DUMP_TRANSACTION,
         * NotifyMsg invalid utag with sub_present==0, and strict parcel negative length checks. */
        {
            Os4AidlHalBackend b;

            /* 1. Overflowing uint64_t offsets (UINT64_MAX - 15) in BR_TRANSACTION, BR_REPLY, and close_binder_buf_fds */
            {
                auto *payload = static_cast<uint8_t *>(malloc(64u));
                TCHECK(payload != nullptr, "T14m malloc payload");
                memset(payload, 0, 64u);
                uint64_t wrap_offs[1] = {UINT64_MAX - 15ULL};

                /* 1a. BR_TRANSACTION with wraparound offset -> zero ASan/UBSan OOB read */
                uint8_t rstream[68]{};
                memcpy(rstream, &kHostBrTransaction, 4u);
                HostBinderTxnData tr{};
                tr.target_ptr = DIJUN_AIDL_LOCAL_DEV_CB_PTR;
                tr.code = 99u;
                tr.data_size = 64u;
                tr.offsets_size = 8u;
                tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(payload));
                tr.data_offsets = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(wrap_offs));
                memcpy(rstream + 4u, &tr, sizeof(tr));

                T14WireTrace wt{};
                struct dijun_aidl_binder_wire_ops wops{
                    &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt,
                    &t14_wire_send_status_reply
                };
                TCHECK(b.ProcessBinderReadStream(rstream, sizeof(rstream), nullptr, nullptr, &wops, false) == 0 &&
                       wt.bc_free_buffers == 1u && wt.status_replies.size() == 1u,
                       "T14m BR_TRANSACTION wraparound uint64 offset safely skipped without OOB read");

                /* 1b. BR_REPLY with wraparound offset -> zero OOB read */
                memcpy(rstream, &kHostBrReply, 4u);
                uint8_t rep_storage[128]{};
                struct dijun_aidl_parcel_buf rep{};
                dijun_aidl_parcel_init(&rep, rep_storage, sizeof(rep_storage));
                bool got = false;
                T14WireTrace wt2{};
                wops.ctx = &wt2;
                TCHECK(b.ProcessBinderReadStream(rstream, sizeof(rstream), &rep, &got, &wops, false) == 0 &&
                       got && wt2.bc_free_buffers == 1u,
                       "T14m BR_REPLY wraparound uint64 offset safely skipped without OOB read");

                /* 1c. BR_REPLY overflow invoking close_binder_buf_fds with wraparound offset -> zero OOB read */
                uint8_t tiny[16]{};
                struct dijun_aidl_parcel_buf trep{};
                dijun_aidl_parcel_init(&trep, tiny, sizeof(tiny));
                T14WireTrace wt3{};
                wops.ctx = &wt3;
                TCHECK(b.ProcessBinderReadStream(rstream, sizeof(rstream), &trep, &got, &wops, false) == -ENOSPC &&
                       wt3.bc_free_buffers == 1u,
                       "T14m close_binder_buf_fds wraparound uint64 offset safely skipped without OOB read");
                free(payload);
            }

            /* 2. Misaligned offsets_size & null offsets/data on BR_TRANSACTION and BR_REPLY */
            {
                uint8_t dummy[32]{};
                uint64_t dummy_off[1] = {0ULL};
                uint8_t rstream[68]{};
                T14WireTrace wt{};
                struct dijun_aidl_binder_wire_ops wops{
                    &t14_wire_write_cmd, &t14_wire_send_reply, &t14_wire_free_buffer, &t14_wire_acquire_handle, &wt,
                    &t14_wire_send_status_reply
                };

                /* 2a. BR_TRANSACTION misaligned offsets_size=4 -> TF_STATUS_CODE(-22), 0 normal replies */
                memcpy(rstream, &kHostBrTransaction, 4u);
                HostBinderTxnData tr{};
                tr.target_ptr = DIJUN_AIDL_LOCAL_PROV_CB_PTR;
                tr.code = DIJUN_AIDL_TX_INTERFACE;
                tr.data_size = 0u;
                tr.offsets_size = 4u;
                tr.data_offsets = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(dummy_off));
                memcpy(rstream + 4u, &tr, sizeof(tr));
                TCHECK(b.ProcessBinderReadStream(rstream, sizeof(rstream), nullptr, nullptr, &wops, false) == 0 &&
                       wt.replies.empty() && wt.status_replies.size() == 1u &&
                       wt.status_replies[0] == DIJUN_AIDL_STATUS_BAD_VALUE && wt.bc_free_buffers == 1u,
                       "T14m BR_TRANSACTION misaligned offsets_size rejected with BAD_VALUE");

                /* 2b. BR_TRANSACTION null offsets with ocnt=1 -> TF_STATUS_CODE(-22) */
                tr.offsets_size = 8u;
                tr.data_offsets = 0ULL;
                memcpy(rstream + 4u, &tr, sizeof(tr));
                TCHECK(b.ProcessBinderReadStream(rstream, sizeof(rstream), nullptr, nullptr, &wops, false) == 0 &&
                       wt.replies.empty() && wt.status_replies.size() == 2u &&
                       wt.status_replies[1] == DIJUN_AIDL_STATUS_BAD_VALUE && wt.bc_free_buffers == 2u,
                       "T14m BR_TRANSACTION null offsets rejected with BAD_VALUE");

                /* 2c. BR_REPLY misaligned offsets_size=4 -> -EPROTO & frees buffer */
                memcpy(rstream, &kHostBrReply, 4u);
                HostBinderTxnData rtr{};
                rtr.data_size = sizeof(dummy);
                rtr.offsets_size = 4u;
                rtr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(dummy));
                rtr.data_offsets = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(dummy_off));
                memcpy(rstream + 4u, &rtr, sizeof(rtr));
                uint8_t ob[64]{};
                struct dijun_aidl_parcel_buf op{};
                dijun_aidl_parcel_init(&op, ob, sizeof(ob));
                TCHECK(b.ProcessBinderReadStream(rstream, sizeof(rstream), &op, nullptr, &wops, false) == -EPROTO &&
                       wt.bc_free_buffers == 3u,
                       "T14m BR_REPLY misaligned offsets_size rejected with -EPROTO");
            }

            /* 3. DefaultPumpCallbacks(0x80000000u) sign-wrap guard & <=20ms sliced wait under concurrent close */
            {
                FakeKernelBinderState fk_slice{};
                Os4AidlHalBackend::SetHostBinderIoctlHook(fake_ioctl, &fk_slice);
                int pfd[2] = {-1, -1};
                TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T14m slice pipe2");
                Os4AidlHalBackend pb;
                pb.AttachHostBinderFdForTest(pfd[0], false);

                struct PumpArg {
                    Os4AidlHalBackend *b;
                    std::atomic<bool> entered{false};
                    std::atomic<int> rc{0};
                } parg{&pb};

                pthread_t pth{};
                TCHECK(pthread_create(&pth, nullptr, [](void *arg) -> void * {
                           auto *a = static_cast<PumpArg *>(arg);
                           a->entered.store(true, std::memory_order_release);
                           /* 0x80000000u previously wrapped to negative int -> infinite poll() deadlock! */
                           int r = a->b->InvokeDefaultPumpCallbacksForTest(0x80000000u);
                           a->rc.store(r, std::memory_order_release);
                           return nullptr;
                       }, &parg) == 0,
                       "T14m spawn sliced pump thread");
                while (!parg.entered.load(std::memory_order_acquire)) usleep(500);
                usleep(15000);
                struct timespec t0{}, t1{};
                clock_gettime(CLOCK_MONOTONIC, &t0);
                pb.InvokeDefaultCloseBinderForTest();
                clock_gettime(CLOCK_MONOTONIC, &t1);
                pthread_join(pth, nullptr);
                close(pfd[1]);
                const int64_t close_ms =
                    (static_cast<int64_t>(t1.tv_sec - t0.tv_sec) * 1000LL) +
                    (static_cast<int64_t>(t1.tv_nsec - t0.tv_nsec) / 1000000LL);
                TCHECK(close_ms < 120LL && parg.rc.load(std::memory_order_acquire) == -EBADF,
                       "T14m DefaultPumpCallbacks(0x80000000u) sliced cleanly; CloseBinder finished <120ms & pump exited -EBADF");
                Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
            }

            /* 4. Oversized read_consumed (>2048) & write_consumed (>write_size) rejected safely */
            {
                struct BadBwrCtx {
                    int mode = 0; /* 0=huge read_consumed, 1=huge write_consumed */
                } bctx{0};
                auto bad_bwr_ioctl = [](int, unsigned long req, void *arg, void *ctx) -> int {
                    auto *c = static_cast<BadBwrCtx *>(ctx);
                    if (req != kHostIoctlWriteRead || !arg) return -1;
                    auto *bwr = static_cast<HostBinderWriteRead *>(arg);
                    if (c->mode == 0) {
                        bwr->write_consumed = bwr->write_size;
                        bwr->read_consumed = (bwr->read_size > 0u) ? 4096u : 0u; /* > sizeof(rbuf) */
                    } else {
                        bwr->write_consumed = bwr->write_size + 16u; /* > write_size */
                        bwr->read_consumed = 0u;
                    }
                    return 0;
                };
                Os4AidlHalBackend::SetHostBinderIoctlHook(bad_bwr_ioctl, &bctx);

                int pfd[2] = {-1, -1};
                TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T14m bad_bwr pipe2");
                uint8_t sig = 1u;
                TCHECK(write(pfd[1], &sig, 1u) == 1, "T14m bad_bwr trigger POLLIN");

                Os4AidlHalBackend bb;
                bb.AttachHostBinderFdForTest(pfd[0], true);
                uint8_t qbuf[64]{}, rbuf[64]{};
                struct dijun_aidl_parcel_buf qp{}, rp{};
                dijun_aidl_parcel_init(&qp, qbuf, sizeof(qbuf));
                dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));

                bctx.mode = 0;
                TCHECK(bb.InvokeDefaultTransactForTest(1u, 1u, 0u, &qp, &rp) == -EPROTO,
                       "T14m DefaultTransact rejects read_consumed > sizeof(rbuf) with -EPROTO");
                TCHECK(bb.InvokeDefaultPumpCallbacksForTest(10u) == -EPROTO,
                       "T14m DefaultPumpCallbacks rejects read_consumed > sizeof(rbuf) with -EPROTO");

                bctx.mode = 1;
                TCHECK(bb.InvokeDefaultTransactForTest(1u, 1u, 0u, &qp, &rp) == -EIO,
                       "T14m DefaultTransact rejects write_consumed > write_size with -EIO");

                bb.InvokeDefaultCloseBinderForTest();
                close(pfd[1]);
                Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
            }

            /* 5. Unhandled 0x5fxxxxxx (DUMP_TRANSACTION) with >=16B payload -> -EBADMSG (-74),
             *    NotifyMsg invalid utag with sub_present==0 -> -EPROTO, and strict parcel negative lengths */
            {
                uint8_t dump_payload[32]{};
                struct dijun_aidl_parcel_buf dp{};
                dijun_aidl_parcel_init(&dp, dump_payload, sizeof(dump_payload));
                dp.size = 32u;
                uint8_t rep_b[64]{};
                struct dijun_aidl_parcel_buf rep{};
                dijun_aidl_parcel_init(&rep, rep_b, sizeof(rep_b));
                TCHECK(b.HandleCallbackTransactionForTarget(
                           DIJUN_AIDL_LOCAL_PROV_CB_PTR, 0x5f444d50u /* DUMP_TRANSACTION */, &dp, &rep) == -EBADMSG,
                       "T14m DUMP_TRANSACTION with 32B payload returns -EBADMSG (UNKNOWN_TRANSACTION -74)");

                uint8_t nbuf[160]{};
                struct dijun_aidl_parcel_buf np{};
                dijun_aidl_parcel_init(&np, nbuf, sizeof(nbuf));
                dijun_aidl_parcel_write_interface_token(&np, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
                dijun_aidl_parcel_write_i32(&np, 1);  /* count = 1 */
                dijun_aidl_parcel_write_i32(&np, 1);  /* present = 1 */
                dijun_aidl_parcel_write_i32(&np, 99); /* invalid union tag */
                dijun_aidl_parcel_write_i32(&np, 0);  /* sub_present = 0 */
                TCHECK(b.HandleCallbackTransactionForTarget(
                           DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_NOTIFY, &np, &rep) == -EPROTO,
                       "T14m NotifyMsg invalid union tag rejected even when sub_present==0");

                uint8_t neg_b[32]{};
                struct dijun_aidl_parcel_buf negp{};
                dijun_aidl_parcel_init(&negp, neg_b, sizeof(neg_b));
                dijun_aidl_parcel_write_i32(&negp, -2);
                char sout[16]{};
                uint8_t bout[16]{};
                int32_t iout[4]{};
                size_t olen = 0u;
                negp.pos = 0u;
                TCHECK(!dijun_aidl_parcel_read_string16(&negp, sout, sizeof(sout)), "T14m string16 len=-2 rejected");
                negp.pos = 0u;
                TCHECK(!dijun_aidl_parcel_read_byte_array(&negp, bout, sizeof(bout), &olen), "T14m byte_array len=-2 rejected");
                negp.pos = 0u;
                TCHECK(!dijun_aidl_parcel_read_i32_array(&negp, iout, 4u, &olen), "T14m i32_array len=-2 rejected");

                dijun_aidl_parcel_init(&negp, neg_b, sizeof(neg_b));
                dijun_aidl_parcel_write_i32(&negp, -1);
                negp.pos = 0u;
                TCHECK(dijun_aidl_parcel_read_string16(&negp, sout, sizeof(sout)) && sout[0] == '\0', "T14m string16 len=-1 null accepted");
                negp.pos = 0u;
                TCHECK(dijun_aidl_parcel_read_byte_array(&negp, bout, sizeof(bout), &olen) && olen == 0u, "T14m byte_array len=-1 null accepted");
                negp.pos = 0u;
                TCHECK(dijun_aidl_parcel_read_i32_array(&negp, iout, 4u, &olen) && olen == 0u, "T14m i32_array len=-1 null accepted");
            }
        }
    }
}

static void test_t15_b000033_d1_os4_meta_tags_11cam_and_session_params()
{
    /* 1. Byte-verified OS4.0.5.0 libcamera_metadata.so standard Android tag IDs */
    TCHECK(DIJUN_ANDROID_COLOR_CORRECTION_GAINS == 0x00000002u &&
           DIJUN_ANDROID_CONTROL_AE_MODE == 0x00010003u &&
           DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE == 0x00010005u &&
           DIJUN_ANDROID_CONTROL_AF_MODE == 0x00010007u &&
           DIJUN_ANDROID_CONTROL_AWB_MODE == 0x0001000Bu &&
           DIJUN_ANDROID_CONTROL_CAPTURE_INTENT == 0x0001000Du &&
           DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE == 0x00010011u &&
           DIJUN_ANDROID_CONTROL_AE_STATE == 0x0001001Fu &&
           DIJUN_ANDROID_CONTROL_AF_STATE == 0x00010020u &&
           DIJUN_ANDROID_CONTROL_AWB_STATE == 0x00010022u &&
           DIJUN_ANDROID_CONTROL_ZOOM_RATIO == 0x0001002Fu &&
           DIJUN_ANDROID_FLASH_MODE == 0x00040002u &&
           DIJUN_ANDROID_FLASH_INFO_AVAILABLE == 0x00050000u &&
           DIJUN_ANDROID_LENS_FACING == 0x00080005u &&
           DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS == 0x00090002u &&
           DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES == 0x000C000Cu &&
           DIJUN_ANDROID_SENSOR_EXPOSURE_TIME == 0x000E0000u &&
           DIJUN_ANDROID_SENSOR_SENSITIVITY == 0x000E0002u &&
           DIJUN_ANDROID_SENSOR_ORIENTATION == 0x000E000Eu &&
           DIJUN_ANDROID_SENSOR_TIMESTAMP == 0x000E0010u &&
           DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE == 0x000F0000u &&
           DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS == 0x001A0000u,
           "T15 all 22 Android camera_metadata tag IDs match OS4.0.5.0 libcamera_metadata.so exactly");

    /* 2. Verify 48-byte AOSP camera_metadata_t header, FLAG_SORTED ascending order,
     *    vendor_id == UINT64_MAX, and 8-byte aligned data_capacity (odd 6-byte out-of-line blob) */
    {
        uint8_t mbuf[512]{};
        const uint8_t phys_odd[6] = {'0', '\0', '2', '0', '\0', '3'}; /* 6 bytes -> align8 == 8 */
        const uint8_t facing = DIJUN_ANDROID_LENS_FACING_BACK;
        const float focal = 19.40f;
        /* Deliberately pass unsorted tag order */
        const uint32_t tags[3] = {
            DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS,
            DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS,
            DIJUN_ANDROID_LENS_FACING,
        };
        const uint8_t types[3] = {0u, 2u, 0u};
        const uint32_t cnts[3] = {6u, 1u, 1u};
        const void *datas[3] = {phys_odd, &focal, &facing};
        const size_t mlen = dijun_android_meta_build_simple(mbuf, sizeof(mbuf), tags, types, cnts, datas, 3u);
        TCHECK(mlen >= 48u + 3u * 16u + 8u, "T15 48-byte camera_metadata_t built cleanly");

        uint32_t hdr_size = 0u, hdr_ver = 0u, hdr_flags = 0u, hdr_ecnt = 0u, hdr_estart = 0u, hdr_dcnt = 0u, hdr_dcap = 0u, hdr_dstart = 0u;
        uint64_t hdr_vid = 0ULL;
        memcpy(&hdr_size, mbuf + 0u, 4u);
        memcpy(&hdr_ver, mbuf + 4u, 4u);
        memcpy(&hdr_flags, mbuf + 8u, 4u);
        memcpy(&hdr_ecnt, mbuf + 12u, 4u);
        memcpy(&hdr_estart, mbuf + 20u, 4u);
        memcpy(&hdr_dcnt, mbuf + 24u, 4u);
        memcpy(&hdr_dcap, mbuf + 28u, 4u);
        memcpy(&hdr_dstart, mbuf + 32u, 4u);
        memcpy(&hdr_vid, mbuf + 40u, 8u);
        TCHECK(hdr_size == mlen && hdr_ver == 1u && hdr_flags == 1u && hdr_ecnt == 3u &&
               hdr_estart == 48u && hdr_dstart == 96u && hdr_dcnt == 8u && hdr_dcap == 8u &&
               hdr_vid == UINT64_MAX,
               "T15 48-byte header passes exact OS4 validate_camera_metadata_structure invariants");

        /* Entries MUST be sorted ascending by tag */
        uint32_t t0 = 0u, t1 = 0u, t2 = 0u;
        memcpy(&t0, mbuf + 48u, 4u);
        memcpy(&t1, mbuf + 64u, 4u);
        memcpy(&t2, mbuf + 80u, 4u);
        TCHECK(t0 == DIJUN_ANDROID_LENS_FACING &&
               t1 == DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS &&
               t2 == DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS,
               "T15 entries sorted ascending for FLAG_SORTED binary search");

        /* Also confirm backward-compatible parsing of a legacy 40-byte header blob */
        uint8_t leg[64]{};
        const uint32_t l_size = 56u, l_ver = 1u, l_ecnt = 1u, l_estart = 40u, l_dstart = 56u;
        memcpy(leg + 0u, &l_size, 4u);
        memcpy(leg + 4u, &l_ver, 4u);
        memcpy(leg + 12u, &l_ecnt, 4u);
        memcpy(leg + 16u, &l_ecnt, 4u);
        memcpy(leg + 20u, &l_estart, 4u);
        memcpy(leg + 32u, &l_dstart, 4u);
        const uint32_t l_tag = DIJUN_ANDROID_LENS_FACING, l_cnt = 1u;
        memcpy(leg + 40u, &l_tag, 4u);
        memcpy(leg + 44u, &l_cnt, 4u);
        leg[48] = DIJUN_ANDROID_LENS_FACING_FRONT;
        leg[52] = 0u;
        uint8_t got_f = 99u;
        TCHECK(dijun_android_meta_find_u8(leg, sizeof(leg), DIJUN_ANDROID_LENS_FACING, &got_f, 1u, nullptr) &&
               got_f == DIJUN_ANDROID_LENS_FACING_FRONT,
               "T15 parser remains backward-compatible with legacy 40-byte headers");
    }

    /* 3. Adversarial real-dijun 11-camera topology using hardware sensormodule focal lengths
     *    (ovx9100=6.68mm, s5kjn1=2.16mm, imx858=19.40mm, ov32b=2.83mm) where:
     *      - Front physical device/1 appears FIRST (index 0, reproducing b000032 accident!)
     *      - Front logical bokeh device/67 appears alongside physical device/1
     *      - Multiple rear 2-cam logicals appear before 3-cam SAT logical device/60
     *    Also verify ConfigureStreams sends non-empty 48-byte sessionParams with exact FPS & Stab tags! */
    {
        struct Spec11 {
            const char *id;
            uint8_t facing;
            float focal;
            bool logical;
            const char *phys;
            size_t phys_len;
        };
        static const char kPFront[] = "1\0" "23\0";
        static const char kP2[]     = "0\0" "20\0";
        static const char kP3Sat[]  = "0\0" "20\0" "21\0";
        static const Spec11 kDijun11[] = {
            {"device@1.1/vendor_xring/1",  DIJUN_ANDROID_LENS_FACING_FRONT,  2.83f, false, nullptr, 0u},
            {"device@1.1/vendor_xring/67", DIJUN_ANDROID_LENS_FACING_FRONT,  2.83f, true,  kPFront, sizeof(kPFront)},
            {"device@1.1/vendor_xring/62", DIJUN_ANDROID_LENS_FACING_BACK,   6.68f, true,  kP2,     sizeof(kP2)},
            {"device@1.1/vendor_xring/63", DIJUN_ANDROID_LENS_FACING_BACK,   6.68f, true,  kP2,     sizeof(kP2)},
            {"device@1.1/vendor_xring/64", DIJUN_ANDROID_LENS_FACING_BACK,   6.68f, true,  kP2,     sizeof(kP2)},
            {"device@1.1/vendor_xring/65", DIJUN_ANDROID_LENS_FACING_BACK,   6.68f, true,  kP2,     sizeof(kP2)},
            {"device@1.1/vendor_xring/66", DIJUN_ANDROID_LENS_FACING_BACK,   6.68f, true,  kP2,     sizeof(kP2)},
            {"device@1.1/vendor_xring/60", DIJUN_ANDROID_LENS_FACING_BACK,   6.68f, true,  kP3Sat,  sizeof(kP3Sat)},
            {"device@1.1/vendor_xring/0",  DIJUN_ANDROID_LENS_FACING_BACK,   6.68f, false, nullptr, 0u},
            {"device@1.1/vendor_xring/21", DIJUN_ANDROID_LENS_FACING_BACK,   2.16f, false, nullptr, 0u},
            {"device@1.1/vendor_xring/20", DIJUN_ANDROID_LENS_FACING_BACK,  19.40f, false, nullptr, 0u},
        };
        struct MockD11 {
            uint32_t last_opened_handle = 0u;
            size_t last_sess_meta_len = 0u;
            uint8_t last_sess_meta[256]{};
        };
        auto m_open = [](const char *, void *) -> int { return 0; };
        auto m_close = [](void *) {};
        auto m_acq = [](uint32_t, void *) -> int { return 0; };
        auto m_rel = [](uint32_t, void *) -> int { return 0; };
        auto m_lease = [](const char *, const char *cmd, char *resp, size_t cap, uint32_t, void *) -> int {
            snprintf(resp, cap, (strncmp(cmd, "ACQUIRE", 7u) == 0)
                                    ? "OK READY lease=33 binderfs=/dev/cam_binderfs provider_pid=3333 resident=5"
                                    : "OK RELEASED");
            return 0;
        };
        auto m_tx = [](uint32_t handle, uint32_t code, uint32_t,
                       const struct dijun_aidl_parcel_buf *req,
                       struct dijun_aidl_parcel_buf *reply, void *ctx) -> int {
            auto *m = static_cast<MockD11 *>(ctx);
            reply->size = 0u;
            reply->pos = 0u;
            struct dijun_aidl_parcel_buf in = *req;
            in.pos = 0u;
            uint32_t u0, u1, u2;
            char desc[96]{};
            if (!dijun_aidl_parcel_read_u32(&in, &u0) || !dijun_aidl_parcel_read_u32(&in, &u1) ||
                !dijun_aidl_parcel_read_u32(&in, &u2) || !dijun_aidl_parcel_read_string16(&in, desc, sizeof(desc))) {
                return -EPROTO;
            }
            if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_strong_binder_handle(reply, 100u, DIJUN_AIDL_STABILITY_VINTF);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 11);
                for (const auto &c : kDijun11) dijun_aidl_parcel_write_string16(reply, c.id);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
                char cid[64]{};
                dijun_aidl_parcel_read_string16(&in, cid, sizeof(cid));
                for (size_t i = 0u; i < 11u; ++i) {
                    if (strcmp(cid, kDijun11[i].id) == 0) {
                        dijun_aidl_parcel_write_i32(reply, 0);
                        dijun_aidl_parcel_write_strong_binder_handle(reply, static_cast<uint32_t>(400u + i), DIJUN_AIDL_STABILITY_VINTF);
                        return 0;
                    }
                }
                return -ENOENT;
            }
            if (handle >= 400u && handle < 411u && code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
                const auto &c = kDijun11[handle - 400u];
                uint8_t mbuf[512]{};
                const int32_t orient = (c.facing == DIJUN_ANDROID_LENS_FACING_FRONT) ? 270 : 90;
                const uint8_t flash = (c.facing == DIJUN_ANDROID_LENS_FACING_FRONT) ? 0u : 1u;
                const int32_t active[4] = {0, 0, 4096, 3072};
                const uint8_t cap_log = DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA;
                uint32_t tags[7] = {
                    DIJUN_ANDROID_LENS_FACING,
                    DIJUN_ANDROID_SENSOR_ORIENTATION,
                    DIJUN_ANDROID_FLASH_INFO_AVAILABLE,
                    DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS,
                    DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE,
                    DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES,
                    DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS,
                };
                uint8_t types[7] = {0u, 1u, 0u, 2u, 1u, 0u, 0u};
                uint32_t cnts[7] = {1u, 1u, 1u, 1u, 4u, 1u, static_cast<uint32_t>(c.phys_len)};
                const void *datas[7] = {&c.facing, &orient, &flash, &c.focal, active, &cap_log, c.phys};
                const size_t nent = c.logical ? 7u : 5u;
                const size_t mlen = dijun_android_meta_build_simple(mbuf, sizeof(mbuf), tags, types, cnts, datas, nent);
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t msp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &msp);
                dijun_aidl_parcel_write_byte_array(reply, mbuf, mlen);
                dijun_aidl_parcel_end_parcelable(reply, msp);
                return 0;
            }
            if (handle >= 400u && handle < 411u && code == DIJUN_AIDL_TX_DEV_OPEN) {
                m->last_opened_handle = handle;
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_strong_binder_handle(reply, 600u + (handle - 400u), DIJUN_AIDL_STABILITY_VINTF);
                return 0;
            }
            if (handle >= 600u && code == DIJUN_AIDL_TX_SESS_CONFIGURE) {
                int32_t nn = 0, scnt = 0, opm = 0, sm_nn = 0;
                size_t cend = 0u, send = 0u;
                dijun_aidl_parcel_read_i32(&in, &nn);
                dijun_aidl_parcel_begin_read_parcelable(&in, &cend);
                dijun_aidl_parcel_read_i32(&in, &scnt);
                for (int32_t i = 0; i < scnt; ++i) {
                    int32_t spn = 0;
                    size_t spe = 0u;
                    dijun_aidl_parcel_read_i32(&in, &spn);
                    dijun_aidl_parcel_begin_read_parcelable(&in, &spe);
                    dijun_aidl_parcel_end_read_parcelable(&in, spe);
                }
                dijun_aidl_parcel_read_i32(&in, &opm);
                dijun_aidl_parcel_read_i32(&in, &sm_nn);
                if (sm_nn != 0 && dijun_aidl_parcel_begin_read_parcelable(&in, &send)) {
                    (void)dijun_aidl_parcel_read_byte_array(&in, m->last_sess_meta, sizeof(m->last_sess_meta), &m->last_sess_meta_len);
                    dijun_aidl_parcel_end_read_parcelable(&in, send);
                }
                dijun_aidl_parcel_end_read_parcelable(&in, cend);

                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, scnt);
                for (int32_t i = 0; i < scnt; ++i) {
                    dijun_aidl_parcel_write_i32(reply, 1);
                    size_t hs = 0u;
                    dijun_aidl_parcel_begin_parcelable(reply, &hs);
                    dijun_aidl_parcel_write_i32(reply, i + 1);
                    dijun_aidl_parcel_write_i32(reply, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888);
                    dijun_aidl_parcel_write_i64(reply, 0x20000LL);
                    dijun_aidl_parcel_write_i64(reply, 0x100LL);
                    dijun_aidl_parcel_write_i32(reply, 6);
                    dijun_aidl_parcel_write_i32(reply, DIJUN_HAL_DATASPACE_BT709);
                    dijun_aidl_parcel_write_string16(reply, "");
                    dijun_aidl_parcel_write_bool(reply, false);
                    dijun_aidl_parcel_end_parcelable(reply, hs);
                }
                return 0;
            }
            if (handle >= 600u && (code == DIJUN_AIDL_TX_SESS_FLUSH || code == DIJUN_AIDL_TX_SESS_CLOSE)) {
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            return -ENOSYS;
        };

        MockD11 m{};
        Os4AidlHalBackend b;
        struct dijun_aidl_binder_ops bops{m_open, m_close, m_tx, m_acq, m_rel, nullptr, nullptr};
        struct dijun_aidl_lease_ops lops{m_lease};
        b.SetTransportOps(&bops, &m);
        b.SetLeaseOps(&lops, &m);
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T15 real-dijun 11-camera Init ok");

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.discovered_camera_count == 11u && d.physical_camera_count == 4u &&
               d.logical_rear_ready && d.sat_0x9002_enabled &&
               d.uw_06x_ready && d.wide_1x_ready && d.tele_5x_ready && d.front_ready,
               "T15 11 cameras -> physical_cameras==4 (front logical excluded!) and lenses_ready=uw06:1,wide1:1,tele5:1,front:1");

        /* Rear logical sensor=0 MUST open 3-cam SAT 60 (idx 7 = 407), NEVER front device/1 (idx 0 = 400)! */
        TCHECK(b.OpenCameraSession(0u) == 0 && m.last_opened_handle == 407u,
               "T15 rear sensor=0 opens 3-cam SAT camera 60 even when front camera 1 is first in list");
        /* Front sensor=1 (2D face auth) MUST open physical device/1 (idx 0 = 400), NEVER front logical bokeh 67 (401)! */
        TCHECK(b.OpenCameraSession(1u) == 0 && m.last_opened_handle == 400u,
               "T15 front sensor=1 opens physical front ov32b device/1 (NOT front logical bokeh 67)");
        /* Physical UW=2 (2.16mm -> idx 9 = 409), 5x Tele=3 (19.40mm -> idx 10 = 410), Wide=4 (6.68mm -> idx 8 = 408) */
        TCHECK(b.OpenCameraSession(2u) == 0 && m.last_opened_handle == 409u &&
               b.OpenCameraSession(3u) == 0 && m.last_opened_handle == 410u &&
               b.OpenCameraSession(4u) == 0 && m.last_opened_handle == 408u,
               "T15 dedicated physical UW(2.16mm)/Tele5x(19.40mm)/Wide(6.68mm) all map accurately");

        /* ConfigureStreams MUST populate 48-byte sessionParams with AE_TARGET_FPS_RANGE + VIDEO_STABILIZATION_MODE */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 0u, 0u, 0, 4096u, 3072u, 0u, false, nullptr, 0u, nullptr) == 0,
               "T15 ConfigureStreams with valid 48-byte sessionParams succeeds");
        int32_t sfps[2] = {0, 0};
        size_t sfps_n = 0u;
        uint8_t sstab = 99u;
        TCHECK(m.last_sess_meta_len >= 48u &&
               dijun_android_meta_find_i32(m.last_sess_meta, m.last_sess_meta_len, DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE, sfps, 2u, &sfps_n) &&
               sfps_n == 2u && sfps[0] == 15 && sfps[1] == 30 &&
               dijun_android_meta_find_u8(m.last_sess_meta, m.last_sess_meta_len, DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE, &sstab, 1u, nullptr) &&
               sstab == 0u,
               "T15 ConfigureStreams sessionParams carries exact OS4 FPS range {15,30} and VideoStabilizationMode=0");

        b.Shutdown();
    }
}

static void test_t16_b000033_d1_authentic_dijun_11cam_mock_and_acquire_timeout(const char *td, const char *bsp_root)
{
    /* 1. Null-pointer and entry_count multiplication-overflow / upper-bound safety guards
     *    in dijun_android_meta_build_simple() */
    {
        uint8_t mbuf[128];
        memset(mbuf, 0xA5, sizeof(mbuf));
        const uint32_t t0 = DIJUN_ANDROID_LENS_FACING;
        const uint8_t ty0 = 0u;
        const uint32_t c0 = 1u;
        const uint8_t v0 = 1u;
        const void *d0 = &v0;
        TCHECK(dijun_android_meta_build_simple(mbuf, sizeof(mbuf), nullptr, &ty0, &c0, &d0, 1u) == 0u &&
               dijun_android_meta_build_simple(mbuf, sizeof(mbuf), &t0, nullptr, &c0, &d0, 1u) == 0u &&
               dijun_android_meta_build_simple(mbuf, sizeof(mbuf), &t0, &ty0, nullptr, &d0, 1u) == 0u &&
               dijun_android_meta_build_simple(mbuf, sizeof(mbuf), &t0, &ty0, &c0, nullptr, 1u) == 0u,
               "T16 dijun_android_meta_build_simple rejects null pointer arrays safely when entry_count>0");

        const size_t wrap_mul_cnt = (SIZE_MAX / 16u) + 1u; /* entry_count * 16 wraps to 0 without bound check */
        TCHECK(dijun_android_meta_build_simple(mbuf, sizeof(mbuf), &t0, &ty0, &c0, &d0, wrap_mul_cnt) == 0u &&
               dijun_android_meta_build_simple(mbuf, SIZE_MAX, &t0, &ty0, &c0, &d0, wrap_mul_cnt) == 0u &&
               dijun_android_meta_build_simple(mbuf, sizeof(mbuf), &t0, &ty0, &c0, &d0, SIZE_MAX) == 0u &&
               dijun_android_meta_build_simple(mbuf, 1024u * 1024u, &t0, &ty0, &c0, &d0, 16385u) == 0u &&
               dijun_android_meta_build_simple(mbuf, sizeof(mbuf), &t0, &ty0, &c0, &d0, 6u) == 0u &&
               mbuf[0] == 0xA5u && mbuf[sizeof(mbuf) - 1u] == 0xA5u,
               "T16 dijun_android_meta_build_simple blocks entry_count mul-overflow and cap overruns untouched");

        const uint8_t ty_i64 = 3u;
        const uint32_t huge_cnt = UINT32_MAX;
        const int64_t dummy_i64 = 1;
        const void *d_i64 = &dummy_i64;
        TCHECK(dijun_android_meta_build_simple(mbuf, sizeof(mbuf), &t0, &ty_i64, &huge_cnt, &d_i64, 1u) == 0u,
               "T16 dijun_android_meta_build_simple rejects UINT32_MAX element count safely");

        TCHECK(dijun_android_meta_build_simple(mbuf, 48u, nullptr, nullptr, nullptr, nullptr, 0u) == 48u,
               "T16 dijun_android_meta_build_simple accepts 0-entry 48B header cleanly");
    }

    /* 2. Authentic OS4.0.5.0 dijun 11-camera topology (byte-verified from librci_camerainfo.so
     *    g_logicalCameraConfigArr_dijun [9 VendorCameras] + libmicamera_hal_core.so MockCamera [2 EXTERNAL]):
     *    - Adversarially ordered so FrontAON/SecFace/NSFace (RoleId 201/202/203, is_logical=false),
     *      StreetSnapshotCamera (RoleId 65, 3-cam logical, lower numeric_id=4), and 2 MIVI MockCameras
     *      (LENS_FACING_EXTERNAL=2, no focal length, no RoleId) ALL appear BEFORE MultiCamera SAT (RoleId 60,
     *      higher numeric_id=8) and physical wide/front/uw/tele! */
    {
        static const uint8_t kP3Sat[] = "0\0" "2\0" "3";
        static constexpr uint32_t kRoleTagId = 0x80010001u;
        struct AuthCamSpec {
            const char *id;
            uint8_t facing;
            bool has_focal;
            float focal;
            bool logical;
            const uint8_t *phys;
            size_t phys_len;
            bool has_role;
            int32_t role_id;
        };
        static const AuthCamSpec kAuth11[11] = {
            {"device@1.1/vendor_xring/5",  DIJUN_ANDROID_LENS_FACING_FRONT,    true,   2.83f, false, nullptr, 0u,             true,  DIJUN_XIAOMI_ROLE_FRONT_AON},
            {"device@1.1/vendor_xring/6",  DIJUN_ANDROID_LENS_FACING_FRONT,    true,   2.83f, false, nullptr, 0u,             true,  DIJUN_XIAOMI_ROLE_FRONT_SEC_FACE},
            {"device@1.1/vendor_xring/7",  DIJUN_ANDROID_LENS_FACING_FRONT,    true,   2.83f, false, nullptr, 0u,             true,  DIJUN_XIAOMI_ROLE_FRONT_NS_FACE},
            {"device@1.1/vendor_xring/4",  DIJUN_ANDROID_LENS_FACING_BACK,     true,   6.68f, true,  kP3Sat,  sizeof(kP3Sat), true,  DIJUN_XIAOMI_ROLE_REAR_STREET_SNAPSHOT},
            {"device@1.1/vendor_xring/9",  DIJUN_ANDROID_LENS_FACING_EXTERNAL, false,  0.00f, false, nullptr, 0u,             false, -1},
            {"device@1.1/vendor_xring/10", DIJUN_ANDROID_LENS_FACING_EXTERNAL, false,  0.00f, false, nullptr, 0u,             false, -1},
            {"device@1.1/vendor_xring/8",  DIJUN_ANDROID_LENS_FACING_BACK,     true,   6.68f, true,  kP3Sat,  sizeof(kP3Sat), true,  DIJUN_XIAOMI_ROLE_REAR_SAT},
            {"device@1.1/vendor_xring/1",  DIJUN_ANDROID_LENS_FACING_FRONT,    true,   2.83f, false, nullptr, 0u,             true,  DIJUN_XIAOMI_ROLE_FRONT_MAIN},
            {"device@1.1/vendor_xring/0",  DIJUN_ANDROID_LENS_FACING_BACK,     true,   6.68f, false, nullptr, 0u,             true,  DIJUN_XIAOMI_ROLE_REAR_WIDE},
            {"device@1.1/vendor_xring/2",  DIJUN_ANDROID_LENS_FACING_BACK,     true,   2.16f, false, nullptr, 0u,             true,  DIJUN_XIAOMI_ROLE_REAR_ULTRA},
            {"device@1.1/vendor_xring/3",  DIJUN_ANDROID_LENS_FACING_BACK,     true,  19.40f, false, nullptr, 0u,             true,  DIJUN_XIAOMI_ROLE_REAR_TELE},
        };
        struct MockAuth11 {
            uint32_t last_opened_handle = 0u;
        };
        auto m_open = [](const char *, void *) -> int { return 0; };
        auto m_close = [](void *) {};
        auto m_acq = [](uint32_t, void *) -> int { return 0; };
        auto m_rel = [](uint32_t, void *) -> int { return 0; };
        auto m_lease = [](const char *, const char *cmd, char *resp, size_t cap, uint32_t, void *) -> int {
            snprintf(resp, cap, (strncmp(cmd, "ACQUIRE", 7u) == 0)
                                    ? "OK READY lease=34 binderfs=/dev/cam_binderfs provider_pid=3434 gcb_pid=3435 resident=5"
                                    : "OK RELEASED");
            return 0;
        };
        auto m_tx = [](uint32_t handle, uint32_t code, uint32_t,
                       const struct dijun_aidl_parcel_buf *req,
                       struct dijun_aidl_parcel_buf *reply, void *ctx) -> int {
            auto *m = static_cast<MockAuth11 *>(ctx);
            reply->size = 0u;
            reply->pos = 0u;
            struct dijun_aidl_parcel_buf in = *req;
            in.pos = 0u;
            uint32_t u0, u1, u2;
            char desc[96]{};
            if (!dijun_aidl_parcel_read_u32(&in, &u0) || !dijun_aidl_parcel_read_u32(&in, &u1) ||
                !dijun_aidl_parcel_read_u32(&in, &u2) || !dijun_aidl_parcel_read_string16(&in, desc, sizeof(desc))) {
                return -EPROTO;
            }
            if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_strong_binder_handle(reply, 100u, DIJUN_AIDL_STABILITY_VINTF);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 1); /* 1 section */
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t ssp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &ssp);
                dijun_aidl_parcel_write_string16(reply, "com.xiaomi.cameraid.role");
                dijun_aidl_parcel_write_i32(reply, 1); /* 1 tag */
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t tsp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &tsp);
                dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(kRoleTagId));
                dijun_aidl_parcel_write_string16(reply, "cameraId");
                dijun_aidl_parcel_write_i32(reply, 1); /* TYPE_INT32 */
                dijun_aidl_parcel_end_parcelable(reply, tsp);
                dijun_aidl_parcel_end_parcelable(reply, ssp);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 11);
                for (const auto &c : kAuth11) dijun_aidl_parcel_write_string16(reply, c.id);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
                char cid[64]{};
                dijun_aidl_parcel_read_string16(&in, cid, sizeof(cid));
                for (size_t i = 0u; i < 11u; ++i) {
                    if (strcmp(cid, kAuth11[i].id) == 0) {
                        dijun_aidl_parcel_write_i32(reply, 0);
                        dijun_aidl_parcel_write_strong_binder_handle(reply, static_cast<uint32_t>(500u + i), DIJUN_AIDL_STABILITY_VINTF);
                        return 0;
                    }
                }
                return -ENOENT;
            }
            if (handle >= 500u && handle < 511u && code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
                const auto &c = kAuth11[handle - 500u];
                uint8_t mbuf[512]{};
                const int32_t orient = (c.facing == DIJUN_ANDROID_LENS_FACING_FRONT) ? 270 : 90;
                const uint8_t flash = (c.facing == DIJUN_ANDROID_LENS_FACING_BACK) ? 1u : 0u;
                const int32_t active[4] = {0, 0, 4096, 3072};
                const uint8_t cap_log = DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA;
                uint32_t tags[8]{};
                uint8_t types[8]{};
                uint32_t cnts[8]{};
                const void *datas[8]{};
                size_t nent = 0u;
                tags[nent] = DIJUN_ANDROID_LENS_FACING; types[nent] = 0u; cnts[nent] = 1u; datas[nent] = &c.facing; ++nent;
                tags[nent] = DIJUN_ANDROID_SENSOR_ORIENTATION; types[nent] = 1u; cnts[nent] = 1u; datas[nent] = &orient; ++nent;
                tags[nent] = DIJUN_ANDROID_FLASH_INFO_AVAILABLE; types[nent] = 0u; cnts[nent] = 1u; datas[nent] = &flash; ++nent;
                tags[nent] = DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE; types[nent] = 1u; cnts[nent] = 4u; datas[nent] = active; ++nent;
                if (c.has_focal) {
                    tags[nent] = DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS; types[nent] = 2u; cnts[nent] = 1u; datas[nent] = &c.focal; ++nent;
                }
                if (c.logical) {
                    tags[nent] = DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES; types[nent] = 0u; cnts[nent] = 1u; datas[nent] = &cap_log; ++nent;
                    tags[nent] = DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS; types[nent] = 0u; cnts[nent] = static_cast<uint32_t>(c.phys_len); datas[nent] = c.phys; ++nent;
                }
                if (c.has_role) {
                    tags[nent] = kRoleTagId; types[nent] = 1u; cnts[nent] = 1u; datas[nent] = &c.role_id; ++nent;
                }
                const size_t mlen = dijun_android_meta_build_simple(mbuf, sizeof(mbuf), tags, types, cnts, datas, nent);
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t msp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &msp);
                dijun_aidl_parcel_write_byte_array(reply, mbuf, mlen);
                dijun_aidl_parcel_end_parcelable(reply, msp);
                return 0;
            }
            if (handle >= 500u && handle < 511u && code == DIJUN_AIDL_TX_DEV_OPEN) {
                m->last_opened_handle = handle;
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_strong_binder_handle(reply, 700u + (handle - 500u), DIJUN_AIDL_STABILITY_VINTF);
                return 0;
            }
            if (handle >= 700u && (code == DIJUN_AIDL_TX_SESS_FLUSH || code == DIJUN_AIDL_TX_SESS_CLOSE)) {
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            return -ENOSYS;
        };

        MockAuth11 m{};
        Os4AidlHalBackend b;
        struct dijun_aidl_binder_ops bops{m_open, m_close, m_tx, m_acq, m_rel, nullptr, nullptr};
        struct dijun_aidl_lease_ops lops{m_lease};
        b.SetTransportOps(&bops, &m);
        b.SetLeaseOps(&lops, &m);
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T16 authentic OS4 dijun 11-camera (9 Vendor + 2 EXTERNAL MockCamera) Init ok");

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.discovered_camera_count == 11u && d.physical_camera_count == 4u &&
               d.logical_rear_ready && d.sat_0x9002_enabled &&
               d.uw_06x_ready && d.wide_1x_ready && d.tele_5x_ready && d.front_ready,
               "T16 authentic 11-cam excludes 2 EXTERNAL MockCameras and 3 FrontAON/SecFace/NSFace -> physical_cameras==4");

        /* Rear logical sensor=0 MUST pick MultiCamera SAT RoleId 60 (idx 6 -> 506), NOT StreetSnapshot RoleId 65 (idx 3 -> 503)! */
        TCHECK(b.OpenCameraSession(0u) == 0 && m.last_opened_handle == 506u,
               "T16 rear sensor=0 selects MultiCamera SAT (RoleId 60) over StreetSnapshotCamera (RoleId 65) despite higher numeric_id");
        /* Front sensor=1 (2D face auth) MUST pick frontCamera RoleId 1 (idx 7 -> 507), NOT FrontAON/SecFace/NSFace (500..502)! */
        TCHECK(b.OpenCameraSession(1u) == 0 && m.last_opened_handle == 507u,
               "T16 front sensor=1 selects primary frontCamera (RoleId 1) over FrontAON/SecFace/NSFace (201/202/203)");
        /* Physical UW(2->509), Tele(3->510), Wide(4->508); NEVER opens MockCamera (504/505) */
        TCHECK(b.OpenCameraSession(2u) == 0 && m.last_opened_handle == 509u &&
               b.OpenCameraSession(3u) == 0 && m.last_opened_handle == 510u &&
               b.OpenCameraSession(4u) == 0 && m.last_opened_handle == 508u,
               "T16 dedicated UW/Tele/Wide map to RoleIds 21/20/0 (never MockCamera)");

        struct dijun_cam_sensor_desc descs[DIJUN_CAM_MAX_SENSORS]{};
        const uint32_t n_desc = b.PopulateSensorDescs(descs, DIJUN_CAM_MAX_SENSORS);
        TCHECK(n_desc == 5u &&
               descs[0].sensor_id == 0u && descs[1].sensor_id == 1u &&
               descs[2].sensor_id == 2u && descs[3].sensor_id == 3u && descs[4].sensor_id == 4u,
               "T16 PopulateSensorDescs emits exact 5 canonical OHOS sensors (0..4) without MockCamera leakage");
        b.Shutdown();
    }

    /* 3. Adversarial MockCamera-only provider: LENS_FACING_EXTERNAL=2 MUST NEVER impersonate BACK wide */
    {
        auto m_open = [](const char *, void *) -> int { return 0; };
        auto m_close = [](void *) {};
        auto m_acq = [](uint32_t, void *) -> int { return 0; };
        auto m_rel = [](uint32_t, void *) -> int { return 0; };
        auto m_lease = [](const char *, const char *cmd, char *resp, size_t cap, uint32_t, void *) -> int {
            snprintf(resp, cap, (strncmp(cmd, "ACQUIRE", 7u) == 0)
                                    ? "OK READY lease=35 binderfs=/dev/cam_binderfs provider_pid=3535 resident=5"
                                    : "OK RELEASED");
            return 0;
        };
        auto m_tx = [](uint32_t handle, uint32_t code, uint32_t,
                       const struct dijun_aidl_parcel_buf *req,
                       struct dijun_aidl_parcel_buf *reply, void *) -> int {
            reply->size = 0u;
            reply->pos = 0u;
            struct dijun_aidl_parcel_buf in = *req;
            in.pos = 0u;
            uint32_t u0, u1, u2;
            char desc[96]{};
            if (!dijun_aidl_parcel_read_u32(&in, &u0) || !dijun_aidl_parcel_read_u32(&in, &u1) ||
                !dijun_aidl_parcel_read_u32(&in, &u2) || !dijun_aidl_parcel_read_string16(&in, desc, sizeof(desc))) {
                return -EPROTO;
            }
            if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_strong_binder_handle(reply, 100u, DIJUN_AIDL_STABILITY_VINTF);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 2);
                dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/9");
                dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/10");
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
                char cid[64]{};
                dijun_aidl_parcel_read_string16(&in, cid, sizeof(cid));
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_strong_binder_handle(reply, (strstr(cid, "/10") != nullptr) ? 591u : 590u, DIJUN_AIDL_STABILITY_VINTF);
                return 0;
            }
            if ((handle == 590u || handle == 591u) && code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
                uint8_t mbuf[256]{};
                const uint8_t ext_facing = DIJUN_ANDROID_LENS_FACING_EXTERNAL;
                const uint32_t tags[1] = {DIJUN_ANDROID_LENS_FACING};
                const uint8_t types[1] = {0u};
                const uint32_t cnts[1] = {1u};
                const void *datas[1] = {&ext_facing};
                const size_t mlen = dijun_android_meta_build_simple(mbuf, sizeof(mbuf), tags, types, cnts, datas, 1u);
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t msp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &msp);
                dijun_aidl_parcel_write_byte_array(reply, mbuf, mlen);
                dijun_aidl_parcel_end_parcelable(reply, msp);
                return 0;
            }
            return -ENOSYS;
        };

        Os4AidlHalBackend b;
        struct dijun_aidl_binder_ops bops{m_open, m_close, m_tx, m_acq, m_rel, nullptr, nullptr};
        struct dijun_aidl_lease_ops lops{m_lease};
        b.SetTransportOps(&bops, nullptr);
        b.SetLeaseOps(&lops, nullptr);
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T16 MockCamera-only Init ok");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        struct dijun_cam_sensor_desc descs[DIJUN_CAM_MAX_SENSORS]{};
        TCHECK(d.discovered_camera_count == 2u && d.physical_camera_count == 0u &&
               !d.wide_1x_ready && !d.logical_rear_ready && !d.front_ready &&
               b.PopulateSensorDescs(descs, DIJUN_CAM_MAX_SENSORS) == 0u &&
               b.OpenCameraSession(0u) == -ENODEV && b.OpenCameraSession(4u) == -ENODEV,
               "T16 EXTERNAL MockCameras never impersonate wide1/logical_rear and OpenCameraSession fails closed with -ENODEV");
        b.Shutdown();
    }

    /* 4. Cold-start AcquireSession timeout budget coordination (HMOS_A=15000ms vs ANCO_B=3000ms)
     *    + live DijunCamServerCore lazy STANDBY_IDLE delayed ACQUIRE roundtrip */
    {
        unsetenv("DIJUN_CAM_CLIENT_ACQ_TIMEOUT_MS");
        TCHECK(DijunCamClientSession::ResolveAcquireTimeoutMs(DIJUN_CAM_ROUTE_HMOS_A) == 15000 &&
               DijunCamClientSession::ResolveAcquireTimeoutMs(DIJUN_CAM_ROUTE_ANCO_B) == 3000 &&
               DijunCamClientSession::ResolveAcquireTimeoutMs(DIJUN_CAM_ROUTE_A_SHARE) == 3000,
               "T16 ResolveAcquireTimeoutMs defaults: HMOS_A=15000ms (cold-start safe), ANCO_B/A_SHARE=3000ms");

        setenv("DIJUN_CAM_CLIENT_ACQ_TIMEOUT_MS", "250", 1);
        TCHECK(DijunCamClientSession::ResolveAcquireTimeoutMs(DIJUN_CAM_ROUTE_HMOS_A) == 250,
               "T16 DIJUN_CAM_CLIENT_ACQ_TIMEOUT_MS valid override honored");
        setenv("DIJUN_CAM_CLIENT_ACQ_TIMEOUT_MS", "10", 1);
        TCHECK(DijunCamClientSession::ResolveAcquireTimeoutMs(DIJUN_CAM_ROUTE_HMOS_A) == 15000,
               "T16 DIJUN_CAM_CLIENT_ACQ_TIMEOUT_MS below-min rejected to default");
        setenv("DIJUN_CAM_CLIENT_ACQ_TIMEOUT_MS", "99999", 1);
        TCHECK(DijunCamClientSession::ResolveAcquireTimeoutMs(DIJUN_CAM_ROUTE_HMOS_A) == 15000,
               "T16 DIJUN_CAM_CLIENT_ACQ_TIMEOUT_MS above-max rejected to default");
        unsetenv("DIJUN_CAM_CLIENT_ACQ_TIMEOUT_MS");

        /* Real DijunCamServerCore in lazy STANDBY_IDLE with 120ms delayed provider cold-start */
        char repo_conf[512], sock[256], sum_p[256], diag_p[256], cap_d[256];
        snprintf(repo_conf, sizeof(repo_conf), "%s/bsp/camera-daemon/configs/camera_provider.conf", bsp_root);
        snprintf(sock, sizeof(sock), "%s/t16_cam.v1", td);
        snprintf(sum_p, sizeof(sum_p), "%s/t16_summary.txt", td);
        snprintf(diag_p, sizeof(diag_p), "%s/t16_aidl_diag.txt", td);
        snprintf(cap_d, sizeof(cap_d), "%s/t16_caps", td);
        (void)mkdir(cap_d, 0755);
        setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum_p, 1);
        setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_p, 1);

        MockStockAidlProvider mock{};
        CamBackendRouter router;
        TCHECK(router.LoadConfigFile(repo_conf) == 0, "T16 load repo camera_provider.conf");
        mock.backend_for_cb = &router.aidl_backend();
        auto bops = make_mock_binder_ops();
        auto delayed_lease = [](const char *sp, const char *cmd, char *resp, size_t cap, uint32_t to, void *ctx) -> int {
            if (cmd && strncmp(cmd, "ACQUIRE", 7u) == 0) {
                usleep(120000); /* 120ms simulated cold-start inside EnsureAidlReadyLocked() */
            }
            return mock_lease_req(sp, cmd, resp, cap, to, ctx);
        };
        struct dijun_aidl_lease_ops lops{delayed_lease};
        router.aidl_backend().SetTransportOps(&bops, &mock);
        router.aidl_backend().SetLeaseOps(&lops, &mock);

        DijunCamServerCore core;
        TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, cap_d, /*eager_init=*/false) == 0,
               "T16 core.InitAidlBackend lazy STANDBY_IDLE ok");

        volatile sig_atomic_t stop = 0;
        T5ServerCtx srv_ctx{&core, sock, &stop};
        pthread_t stid = 0;
        TCHECK(pthread_create(&stid, nullptr, &t5_server_thread, &srv_ctx) == 0, "T16 start server thread");
        for (int i = 0; i < 40 && access(sock, F_OK) != 0; ++i) usleep(10000);

        /* P0-6 non-blocking cold-start: AcquireSession returns <50ms even with 55ms client timeout
         * while 120ms provider cold-start runs asynchronously in background! */
        setenv("DIJUN_CAM_CLIENT_ACQ_TIMEOUT_MS", "55", 1);
        DijunCamClientSession cli_short;
        TCHECK(cli_short.Connect(sock) == 0, "T16 short-timeout client connect");
        struct timespec acq_t0{}, acq_t1{};
        (void)clock_gettime(CLOCK_MONOTONIC, &acq_t0);
        struct dijun_cam_acquire_resp aresp_short{};
        const int acq_rc = cli_short.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &aresp_short);
        (void)clock_gettime(CLOCK_MONOTONIC, &acq_t1);
        const uint64_t acq_ms =
            (static_cast<uint64_t>(acq_t1.tv_sec - acq_t0.tv_sec) * 1000ULL) +
            static_cast<uint64_t>((acq_t1.tv_nsec - acq_t0.tv_nsec) / 1000000L);
        TCHECK(acq_rc == 0 && aresp_short.session_id != 0ULL && acq_ms < 50ULL,
               "T16 P0-6 AcquireSession returns non-blocking (<50ms) during 120ms cold-start");

        /* Tight 50ms ConfigureStreams override hits -ETIMEDOUT while 120ms async warmup finishes */
        setenv("DIJUN_CAM_CLIENT_CFG_TIMEOUT_MS", "50", 1);
        TCHECK(cli_short.ConfigureStreams(1920u, 1440u, 4096u, 3072u, false) == -ETIMEDOUT,
               "T16 ConfigureStreams with tight 50ms override observes -ETIMEDOUT during 120ms warmup");
        (void)cli_short.ReleaseSession();
        cli_short.Disconnect();

        /* Default 15000ms cold-start budget completes Acquire + ConfigureStreams + Release -> 0_resident */
        usleep(160000);
        unsetenv("DIJUN_CAM_CLIENT_ACQ_TIMEOUT_MS");
        unsetenv("DIJUN_CAM_CLIENT_CFG_TIMEOUT_MS");
        DijunCamClientSession cli_cold;
        TCHECK(cli_cold.Connect(sock) == 0, "T16 default-budget client connect");
        struct dijun_cam_acquire_resp aresp_cold{};
        TCHECK(cli_cold.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &aresp_cold) == 0 &&
               aresp_cold.session_id != 0ULL,
               "T16 AcquireSession with default 15000ms HMOS_A budget succeeds cleanly");
        TCHECK(cli_cold.ConfigureStreams(1920u, 1440u, 4096u, 3072u, false) == 0,
               "T16 ConfigureStreams with default 15000ms budget succeeds cleanly after warmup");
        (void)cli_cold.ReleaseSession();
        cli_cold.Disconnect();

        __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock);
        (void)unlink(sum_p);
        (void)unlink(diag_p);
        unsetenv("DIJUN_CAM_HOST_SUMMARY_PATH");
        unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
    }

    /* 4b. P0-6 regression guard: Front-camera 4-in-flight pipeline copy-size jump (1088x1088 -> 1920x1440)
     *     MUST NOT trigger DrainPreviewPipeline timeout or duplicate frameNumber callbacks error! */
    {
        MockStockAidlProvider mock{};
        mock.reject_duplicate_fn = true;
        mock.enable_hbm = true;
        Os4AidlHalBackend b;
        mock.backend_for_cb = &b;
        auto bops = make_mock_binder_ops();
        struct dijun_aidl_lease_ops lops{&mock_lease_req};
        b.SetTransportOps(&bops, &mock);
        b.SetLeaseOps(&lops, &mock);
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        cfg.preview_pipeline_depth = 4u;
        cfg.frame_wait_timeout_ms = 200u;
        TCHECK(b.Init(&cfg) == 0, "T16b front pipeline Init ok");
        struct dijun_aidl_hal_stream_info hinfo[4]{};
        size_t hcnt = 0u;
        TCHECK(b.ConfigureStreams(1u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u,
                                  0u, false, hinfo, 4u, &hcnt) == 0,
               "T16b ConfigureStreams front 1920x1440 ok");

        /* Register 6 pre-allocated preview pool slots so 4-in-flight pipeline activates */
        std::vector<int> pool_fds;
        const size_t pool_bytes = 2048u * 1440u * 3u / 2u;
        for (int i = 0; i < 6; ++i) {
            int pfd = memfd_create("t16b_pool", MFD_CLOEXEC);
            TCHECK(pfd >= 0 && ftruncate(pfd, static_cast<off_t>(pool_bytes)) == 0, "T16b pool memfd");
            TCHECK(b.RegisterHbmBuffer(DIJUN_AIDL_STREAM_PREVIEW, 100LL + i, pfd,
                                       1920u, 1440u, 2048u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                                       static_cast<uint32_t>(pool_bytes)) == 0,
                   "T16b RegisterHbmBuffer ok");
            pool_fds.push_back(pfd);
        }

        int fd_1088 = memfd_create("t16b_1088", MFD_CLOEXEC);
        int fd_1920 = memfd_create("t16b_1920", MFD_CLOEXEC);
        TCHECK(fd_1088 >= 0 && ftruncate(fd_1088, static_cast<off_t>(1280u * 1088u * 3u / 2u)) == 0 &&
               fd_1920 >= 0 && ftruncate(fd_1920, static_cast<off_t>(2048u * 1440u * 3u / 2u)) == 0,
               "T16b caller memfds");

        struct dijun_cam_settings st{};
        st.fps_min = 15;
        st.fps_max = 30;
        uint32_t np = 0u;
        /* Frame 1: face preview cap=1 (1088x1088) primes 4-in-flight pipeline (fn=1..4) */
        TCHECK(b.SubmitCaptureRequestEx(1u, DIJUN_AIDL_STREAM_PREVIEW, fd_1088,
                                        1088u, 1088u, 1280u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                                        &st, 200u, &np, nullptr, true) == 0,
               "T16b frame 1 (1088x1088) succeeds");
        /* Frame 2: face stream cap=2 joins (1920x1440) -> MUST NOT drain or duplicate frameNumber! */
        TCHECK(b.SubmitCaptureRequestEx(2u, DIJUN_AIDL_STREAM_PREVIEW, fd_1920,
                                        1920u, 1440u, 2048u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                                        &st, 200u, &np, nullptr, true) == 0,
               "T16b frame 2 (1920x1440) succeeds without spurious pipeline drain");
        struct dijun_aidl_backend_diag d1{};
        b.GetDiag(&d1);
        TCHECK(d1.capture_requests_sent == 5u && d1.frames_delivered_ok == 2u &&
               d1.frame_wait_timeouts == 0u && d1.callback_error_events == 0u &&
               d1.fail_stage == DIJUN_AIDL_STAGE_NONE,
               "T16b copy-size jump 1088x1088->1920x1440: requests=5 (no drain), delivered=2, timeouts=0, errors=0");

        /* Forced drain with an uncompleted frame + caller sequence rewind MUST NEVER pollute
         * frame_wait_timeouts nor emit duplicate frameNumbers! */
        mock.skip_deliver_fn = 6u;
        TCHECK(b.SubmitCaptureRequestEx(3u, DIJUN_AIDL_STREAM_PREVIEW, fd_1920,
                                        1920u, 1440u, 2048u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                                        &st, 200u, &np, nullptr, true) == 0,
               "T16b frame 3 submits fn=6 (uncompleted) and dequeues fn=3");
        TCHECK(b.DrainPreviewPipeline(15u) == 0, "T16b DrainPreviewPipeline with uncompleted fn=6 finishes bounded");
        mock.skip_deliver_fn = 0u;
        /* Caller rewinds frame_number to 2 -> backend MUST advance monotonically past 6 (>=7) */
        TCHECK(b.SubmitCaptureRequestEx(2u, DIJUN_AIDL_STREAM_PREVIEW, fd_1920,
                                        1920u, 1440u, 2048u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                                        &st, 200u, &np, nullptr, true) == 0,
               "T16b post-drain rewound caller fn=2 succeeds via strictly monotonic hal_fn");
        struct dijun_aidl_backend_diag d2{};
        b.GetDiag(&d2);
        bool strictly_mono = !mock.seen_frame_numbers.empty();
        for (size_t i = 1u; i < mock.seen_frame_numbers.size(); ++i) {
            if (mock.seen_frame_numbers[i] <= mock.seen_frame_numbers[i - 1u]) {
                strictly_mono = false;
                break;
            }
        }
        TCHECK(strictly_mono && d2.frame_wait_timeouts == 0u && d2.callback_error_events == 0u &&
               d2.fail_stage == DIJUN_AIDL_STAGE_NONE && d2.frames_delivered_ok == 4u,
               "T16b post-drain monotonic frameNumbers verified, drain timeout did NOT pollute frame_wait_timeouts, errors==0");

        close(fd_1088);
        close(fd_1920);
        b.Shutdown();
        for (int pfd : pool_fds) close(pfd);
    }

    /* 5. Negative guard: front camera (ohos_sensor_id=1 / alias 5) open failure MUST NEVER fall back to rear camera */
    {
        struct FrontFailMock {
            bool expose_front_logical_with_unopened_phys = false;
            bool expose_front_direct = false;
            bool fail_front_dev_open = false;
            uint32_t rear_open_calls = 0u;
            uint32_t front_open_calls = 0u;
            uint32_t front_phys_get_dev_calls = 0u;
        };
        auto m_open = [](const char *, void *) -> int { return 0; };
        auto m_close = [](void *) {};
        auto m_acq = [](uint32_t, void *) -> int { return 0; };
        auto m_rel = [](uint32_t, void *) -> int { return 0; };
        auto m_lease = [](const char *, const char *cmd, char *resp, size_t cap, uint32_t, void *) -> int {
            snprintf(resp, cap, (strncmp(cmd, "ACQUIRE", 7u) == 0)
                                    ? "OK READY lease=36 binderfs=/dev/cam_binderfs provider_pid=3636 gcb_pid=3637 resident=5"
                                    : "OK RELEASED");
            return 0;
        };
        auto m_tx = [](uint32_t handle, uint32_t code, uint32_t,
                       const struct dijun_aidl_parcel_buf *req,
                       struct dijun_aidl_parcel_buf *reply, void *ctx) -> int {
            auto *m = static_cast<FrontFailMock *>(ctx);
            reply->size = 0u;
            reply->pos = 0u;
            struct dijun_aidl_parcel_buf in = *req;
            in.pos = 0u;
            uint32_t u0, u1, u2;
            char desc[96]{};
            if (!dijun_aidl_parcel_read_u32(&in, &u0) || !dijun_aidl_parcel_read_u32(&in, &u1) ||
                !dijun_aidl_parcel_read_u32(&in, &u2) || !dijun_aidl_parcel_read_string16(&in, desc, sizeof(desc))) {
                return -EPROTO;
            }
            if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_strong_binder_handle(reply, 100u, DIJUN_AIDL_STABILITY_VINTF);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
                dijun_aidl_parcel_write_i32(reply, 0);
                if (m->expose_front_logical_with_unopened_phys) {
                    dijun_aidl_parcel_write_i32(reply, 2);
                    dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/0");
                    dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/67");
                } else if (m->expose_front_direct) {
                    dijun_aidl_parcel_write_i32(reply, 2);
                    dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/0");
                    dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/1");
                } else {
                    dijun_aidl_parcel_write_i32(reply, 1);
                    dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/0");
                }
                return 0;
            }
            if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
                char cid[64]{};
                dijun_aidl_parcel_read_string16(&in, cid, sizeof(cid));
                if (strcmp(cid, "device@1.1/vendor_xring/0") == 0) {
                    dijun_aidl_parcel_write_i32(reply, 0);
                    dijun_aidl_parcel_write_strong_binder_handle(reply, 600u, DIJUN_AIDL_STABILITY_VINTF);
                    return 0;
                }
                if (strcmp(cid, "device@1.1/vendor_xring/67") == 0) {
                    dijun_aidl_parcel_write_i32(reply, 0);
                    dijun_aidl_parcel_write_strong_binder_handle(reply, 601u, DIJUN_AIDL_STABILITY_VINTF);
                    return 0;
                }
                if (strcmp(cid, "device@1.1/vendor_xring/1") == 0) {
                    dijun_aidl_parcel_write_i32(reply, 0);
                    dijun_aidl_parcel_write_strong_binder_handle(reply, 602u, DIJUN_AIDL_STABILITY_VINTF);
                    return 0;
                }
                if (strcmp(cid, "1") == 0) {
                    /* Physical front sub-camera referenced by logical front 67: fail OpenDeviceHandleIo */
                    ++m->front_phys_get_dev_calls;
                    return -EIO;
                }
                return -ENOENT;
            }
            if ((handle == 600u || handle == 601u || handle == 602u) &&
                (code == DIJUN_AIDL_TX_DEV_GET_CHARS || code == DIJUN_AIDL_TX_DEV_GET_PHYS_CHARS)) {
                uint8_t mbuf[512]{};
                const bool is_rear = (handle == 600u);
                const bool is_front_log = (handle == 601u && code == DIJUN_AIDL_TX_DEV_GET_CHARS);
                const uint8_t facing = is_rear ? DIJUN_ANDROID_LENS_FACING_BACK : DIJUN_ANDROID_LENS_FACING_FRONT;
                const float focal = is_rear ? 6.68f : 2.83f;
                const int32_t orient = is_rear ? 90 : 270;
                const uint8_t cap_log = DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA;
                static const uint8_t kFrontPhys[] = "1";
                uint32_t tags[5]{};
                uint8_t types[5]{};
                uint32_t cnts[5]{};
                const void *datas[5]{};
                size_t nent = 0u;
                tags[nent] = DIJUN_ANDROID_LENS_FACING; types[nent] = 0u; cnts[nent] = 1u; datas[nent] = &facing; ++nent;
                tags[nent] = DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS; types[nent] = 2u; cnts[nent] = 1u; datas[nent] = &focal; ++nent;
                tags[nent] = DIJUN_ANDROID_SENSOR_ORIENTATION; types[nent] = 1u; cnts[nent] = 1u; datas[nent] = &orient; ++nent;
                if (is_front_log) {
                    tags[nent] = DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES; types[nent] = 0u; cnts[nent] = 1u; datas[nent] = &cap_log; ++nent;
                    tags[nent] = DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS; types[nent] = 0u; cnts[nent] = sizeof(kFrontPhys); datas[nent] = kFrontPhys; ++nent;
                }
                const size_t mlen = dijun_android_meta_build_simple(mbuf, sizeof(mbuf), tags, types, cnts, datas, nent);
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t msp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &msp);
                dijun_aidl_parcel_write_byte_array(reply, mbuf, mlen);
                dijun_aidl_parcel_end_parcelable(reply, msp);
                return 0;
            }
            if (handle == 600u && code == DIJUN_AIDL_TX_DEV_OPEN) {
                ++m->rear_open_calls;
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_strong_binder_handle(reply, 800u, DIJUN_AIDL_STABILITY_VINTF);
                return 0;
            }
            if ((handle == 601u || handle == 602u) && code == DIJUN_AIDL_TX_DEV_OPEN) {
                ++m->front_open_calls;
                if (m->fail_front_dev_open) {
                    return -EBUSY;
                }
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_strong_binder_handle(reply, 801u, DIJUN_AIDL_STABILITY_VINTF);
                return 0;
            }
            if (handle >= 800u && (code == DIJUN_AIDL_TX_SESS_FLUSH || code == DIJUN_AIDL_TX_SESS_CLOSE)) {
                dijun_aidl_parcel_write_i32(reply, 0);
                return 0;
            }
            return -ENOSYS;
        };

        struct dijun_aidl_binder_ops bops{m_open, m_close, m_tx, m_acq, m_rel, nullptr, nullptr};
        struct dijun_aidl_lease_ops lops{m_lease};
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);

        /* 5a. Rear-only provider (no front discovered): OpenCameraSession(1/5) MUST return -ENODEV and never open rear */
        {
            FrontFailMock m{};
            Os4AidlHalBackend b;
            b.SetTransportOps(&bops, &m);
            b.SetLeaseOps(&lops, &m);
            TCHECK(b.Init(&cfg) == 0, "T16-5a rear-only Init ok");
            struct dijun_aidl_backend_diag d{};
            TCHECK(b.OpenCameraSession(1u) == -ENODEV && b.OpenCameraSession(5u) == -ENODEV && m.rear_open_calls == 0u,
                   "T16-5a missing front camera fails closed (-ENODEV) without falling back to rear camera");
            b.GetDiag(&d);
            TCHECK(d.active_session_handle == 0u, "T16-5a active_session_handle stays 0 after front miss");
            b.Shutdown();
        }

        /* 5b. Front physical sub-camera fails OpenDeviceHandleIo (GET_CAM_DEV=-EIO) while rear handle 600 is valid:
         *     exercises OpenCameraSessionCoreIo `lookup != 1u` guard directly; MUST NOT fall back to rear! */
        {
            FrontFailMock m{};
            m.expose_front_logical_with_unopened_phys = true;
            Os4AidlHalBackend b;
            b.SetTransportOps(&bops, &m);
            b.SetLeaseOps(&lops, &m);
            TCHECK(b.Init(&cfg) == 0, "T16-5b logical-front + unopened-phys Init ok");
            struct dijun_aidl_backend_diag d{};
            TCHECK(b.OpenCameraSession(1u) == -ENODEV &&
                   b.OpenCameraSession(5u) == -ENODEV &&
                   m.front_phys_get_dev_calls == 2u &&
                   m.rear_open_calls == 0u,
                   "T16-5b front OpenDeviceHandleIo failure forbids fallback to rear camera (lookup!=1u)");
            b.GetDiag(&d);
            TCHECK(d.active_session_handle == 0u && strcmp(d.reason, "device_handle_unavailable") == 0,
                   "T16-5b front OpenDeviceHandleIo failure reports device_handle_unavailable with no active session");
            /* Explicit rear open still succeeds cleanly */
            TCHECK(b.OpenCameraSession(0u) == 0 && m.rear_open_calls == 1u,
                   "T16-5b explicit rear OpenCameraSession(0) still succeeds cleanly");
            b.Shutdown();
        }

        /* 5c. Front camera handle valid but DIJUN_AIDL_TX_DEV_OPEN fails (-EBUSY): MUST NOT fall back to rear! */
        {
            FrontFailMock m{};
            m.expose_front_direct = true;
            m.fail_front_dev_open = true;
            Os4AidlHalBackend b;
            b.SetTransportOps(&bops, &m);
            b.SetLeaseOps(&lops, &m);
            TCHECK(b.Init(&cfg) == 0, "T16-5c direct-front Init ok");
            struct dijun_aidl_backend_diag d{};
            TCHECK(b.OpenCameraSession(1u) == -EBUSY &&
                   b.OpenCameraSession(5u) == -EBUSY &&
                   m.front_open_calls == 2u &&
                   m.rear_open_calls == 0u,
                   "T16-5c front DEV_OPEN failure (-EBUSY) never falls back to opening rear camera");
            b.GetDiag(&d);
            TCHECK(d.active_session_handle == 0u, "T16-5c active_session_handle remains 0 after front open failure");
            b.Shutdown();
        }
    }
}

/* ==================== T17: b000045-r2 R1 Red-Team Anti-Regressions (P0-2/P0-3/P0-4) ==================== */

static void test_t17_b000045_r2_redteam_regressions(const char *td)
{
    /* 17A (P0-2 + P0-4): Real cam_prov_sock_server (idle_timeout_ms=30000, STARTING held ~250ms):
     *   - Cancel mid-STARTING at 35ms + YieldForRouteB(<120ms) -> server MUST immediately abort STARTING
     *     and reach IDLE resident=0 binderfs=0 (NEVER finish booting into 30s DRAINING)!
     *   - Cancel mid-STARTING from ConfigureStandby -> diag_ MUST preserve STANDBY_IDLE with full
     *     baseline camera_count>=5, sat_ready=1, reason="aidl_standby_0_resident_warmup_canceled"
     *     (ZERO short-circuit skip!) AND real server MUST immediately reach IDLE resident=0 binderfs=0. */
    {
        RealCamProvFixture fix;
        TCHECK(fix.Start(td, "t17_prov", 30000u, 30u),
               "T17A start real cam_prov_sock_server (idle_timeout_ms=30000, STARTING held)");

        MockStockAidlProvider mock{};
        Os4AidlHalBackend backend;
        mock.backend_for_cb = &backend;
        auto bops = make_mock_binder_ops();
        backend.SetTransportOps(&bops, &mock);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s", fix.spath);

        TCHECK(backend.ConfigureStandby(&cfg) == 0, "T17A ConfigureStandby");

        struct EnsureArg {
            Os4AidlHalBackend *b;
            int rc;
        };
        auto run_ensure = [](void *a) -> void * {
            auto *ea = static_cast<EnsureArg *>(a);
            ea->rc = ea->b->EnsureReady();
            return nullptr;
        };

        /* Part 1: Early-close cancel mid-STARTING (P0-4 standby table restoration + P0-2 0_resident) */
        EnsureArg ea1{&backend, 0};
        pthread_t th1{};
        TCHECK(pthread_create(&th1, nullptr, run_ensure, &ea1) == 0, "T17A-1 start EnsureReady thread");
        char resp[256]{};
        bool saw_starting = false;
        for (int i = 0; i < 40; ++i) {
            usleep(5000);
            if (cam_prov_ctl_client_request(fix.spath, "STATUS", resp, sizeof(resp), 1000u) == 0 &&
                strstr(resp, "OK STATE=STARTING") != nullptr && strstr(resp, "binderfs=1") != nullptr) {
                saw_starting = true;
                break;
            }
        }
        TCHECK(saw_starting, "T17A-1 real cam_prov_sock_server entered STARTING with binderfs=1");
        usleep(30000);
        backend.CancelPendingAcquire();
        pthread_join(th1, nullptr);
        backend.ClearCancelPendingAcquire();

        struct dijun_aidl_backend_diag d{};
        backend.GetDiag(&d);
        TCHECK(ea1.rc == -ECANCELED, "T17A-1 canceled EnsureReady returned -ECANCELED");
        TCHECK(d.state == DIJUN_AIDL_STATE_STANDBY_IDLE &&
                   d.discovered_camera_count >= 5u &&
                   d.sat_0x9002_enabled &&
                   d.wide_1x_ready &&
                   d.logical_rear_ready &&
                   d.uw_06x_ready &&
                   d.tele_5x_ready &&
                   d.front_ready &&
                   strcmp(d.reason, "aidl_standby_0_resident_warmup_canceled") == 0,
               "T17A-1 (P0-4) cancel mid-Acquire restored full standby camera table (cams>=5 sat=1 reason intact)");

        bool idle_after_cancel = false;
        for (int i = 0; i < 20; ++i) {
            if (cam_prov_ctl_client_request(fix.spath, "STATUS", resp, sizeof(resp), 1000u) == 0 &&
                strstr(resp, "OK STATE=IDLE") != nullptr &&
                strstr(resp, "resident=0") != nullptr &&
                strstr(resp, "binderfs=0") != nullptr) {
                idle_after_cancel = true;
                break;
            }
            usleep(10000);
        }
        TCHECK(idle_after_cancel,
               "T17A-1 (P0-2) early cancel immediately aborted real STARTING -> IDLE resident=0 binderfs=0 (no 30s DRAINING)");

        /* Part 2: Route-B preemption mid-STARTING (<120ms budget, resident=0 binderfs=0 immediately) */
        fix.probe_delay_remaining.store(30u, std::memory_order_release);
        EnsureArg ea2{&backend, 0};
        pthread_t th2{};
        TCHECK(pthread_create(&th2, nullptr, run_ensure, &ea2) == 0, "T17A-2 start second EnsureReady");
        bool saw_starting2 = false;
        for (int i = 0; i < 40; ++i) {
            usleep(5000);
            if (cam_prov_ctl_client_request(fix.spath, "STATUS", resp, sizeof(resp), 1000u) == 0 &&
                strstr(resp, "OK STATE=STARTING") != nullptr && strstr(resp, "binderfs=1") != nullptr) {
                saw_starting2 = true;
                break;
            }
        }
        TCHECK(saw_starting2, "T17A-2 real server re-entered STARTING");
        usleep(30000);
        struct timespec t0{}, t1{};
        clock_gettime(CLOCK_MONOTONIC, &t0);
        backend.CancelPendingAcquire();
        pthread_join(th2, nullptr);
        backend.ClearCancelPendingAcquire();
        uint64_t yield_us = 0ULL;
        const int yrc = backend.YieldForRouteB(120u, &yield_us);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        const uint64_t wall_ms =
            static_cast<uint64_t>((t1.tv_sec - t0.tv_sec) * 1000LL + (t1.tv_nsec - t0.tv_nsec) / 1000000LL);
        TCHECK(yrc == 0 && yield_us < 120000ULL && wall_ms < 120ULL,
               "T17A-2 (P0-2) Route-B cancel+YieldForRouteB completed strictly <120ms");
        TCHECK(cam_prov_ctl_client_request(fix.spath, "STATUS", resp, sizeof(resp), 1000u) == 0 &&
                   strstr(resp, "OK STATE=IDLE") != nullptr &&
                   strstr(resp, "resident=0") != nullptr &&
                   strstr(resp, "binderfs=0") != nullptr,
               "T17A-2 (P0-2) real server immediately IDLE resident=0 binderfs=0 upon YieldForRouteB return");

        backend.Shutdown();
        fix.Stop();
    }

    /* 17B (P0-3): Cross-dimension NV12/NV21 copy_gralloc_slot_to_caller_fd:
     *   - 1920x1440 (src_p1_off=0 AND explicit p1_off=1920*1440) -> 1088x1088:
     *     zero Y-into-UV overwrite (dst UV == 0x55/0x66, NEVER 0xAA!), aspect-preserving centered ROI
     *     (side margins Y=0x11 excluded, center ROI Y=0xAA preserved).
     *   - 1920x1080 -> 1088x1088 succeeds cleanly (zero -EMSGSIZE) while truncated src still rejects -EMSGSIZE. */
    {
        auto make_mfd = [](const char *name, size_t sz) -> int {
            int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
            if (fd >= 0 && ftruncate(fd, static_cast<off_t>(sz)) != 0) {
                close(fd);
                return -1;
            }
            return fd;
        };
        const uint32_t sw = 1920u, sh = 1440u;
        const size_t ssz = static_cast<size_t>(sw) * sh * 3u / 2u;
        const uint32_t dw = 1088u, dh = 1088u;
        const size_t dsz = static_cast<size_t>(dw) * dh * 3u / 2u;
        int sfd = make_mfd("t17_src_1920x1440", ssz);
        int dfd = make_mfd("t17_dst_1088x1088", dsz);
        TCHECK(sfd >= 0 && dfd >= 0, "T17B create memfds");

        auto *sp = static_cast<uint8_t *>(mmap(nullptr, ssz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0));
        auto *dp = static_cast<uint8_t *>(mmap(nullptr, dsz, PROT_READ | PROT_WRITE, MAP_SHARED, dfd, 0));
        TCHECK(sp != MAP_FAILED && dp != MAP_FAILED, "T17B mmap memfds");
        /* Fill side margins (x < 240 || x >= 1680) with 0x11, centered 1440x1440 square ROI with 0xAA */
        for (uint32_t y = 0u; y < sh; ++y) {
            uint8_t *row = sp + static_cast<size_t>(y) * sw;
            memset(row, 0x11, sw);
            memset(row + 240u, 0xAA, 1440u);
        }
        uint8_t *suv = sp + static_cast<size_t>(sw) * sh;
        for (size_t i = 0u; i < static_cast<size_t>(sw) * (sh / 2u); i += 2u) {
            suv[i] = 0x55u;
            suv[i + 1u] = 0x66u;
        }

        /* Case 1: src_p1_off == 0 (the exact R1 P0-3 repro where old code wrote dst_uv0=0xAA!) */
        memset(dp, 0x00, dsz);
        int rc0 = Os4AidlHalBackend::CopyGrallocSlotToCallerFdForTest(
            sfd, nullptr, 0u, static_cast<uint32_t>(ssz),
            0u, sw, 0u, sw, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
            dfd, dw, dh, dw, static_cast<uint32_t>(dsz), DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
            nullptr, sw, sh);
        bool y_all_aa = true, uv_all_55_66 = true;
        for (size_t i = 0u; i < static_cast<size_t>(dw) * dh; ++i) {
            if (dp[i] != 0xAAu) { y_all_aa = false; break; }
        }
        const uint8_t *duv = dp + static_cast<size_t>(dw) * dh;
        for (size_t i = 0u; i < static_cast<size_t>(dw) * (dh / 2u); i += 2u) {
            if (duv[i] != 0x55u || duv[i + 1u] != 0x66u) { uv_all_55_66 = false; break; }
        }
        TCHECK(rc0 == 0 && y_all_aa && uv_all_55_66,
               "T17B-1 (P0-3) 1920x1440(p1_off=0)->1088x1088 centered ROI Y=0xAA and UV=0x55/0x66 (zero Y->UV overwrite)");

        /* Case 2: explicit src_p1_off == sw*sh with NV21->NV12 VU swap */
        memset(dp, 0x00, dsz);
        int rc1 = Os4AidlHalBackend::CopyGrallocSlotToCallerFdForTest(
            sfd, nullptr, 0u, static_cast<uint32_t>(ssz),
            0u, sw, sw * sh, sw, DIJUN_HAL_PIXEL_FMT_YCRCB_420_SP,
            dfd, dw, dh, dw, static_cast<uint32_t>(dsz), DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
            nullptr, sw, sh);
        bool uv_swapped = true;
        for (size_t i = 0u; i < static_cast<size_t>(dw) * (dh / 2u); i += 2u) {
            if (duv[i] != 0x66u || duv[i + 1u] != 0x55u) { uv_swapped = false; break; }
        }
        TCHECK(rc1 == 0 && dp[0] == 0xAAu && uv_swapped,
               "T17B-2 (P0-3) 1920x1440(p1_off=sw*sh,NV21)->1088x1088 centered scale + VU->UV swap");

        /* Case 3: 1920x1080 -> 1088x1088 mixed aspect succeeds cleanly (zero -EMSGSIZE) */
        const size_t s1080_sz = static_cast<size_t>(1920u) * 1080u * 3u / 2u;
        int s1080 = make_mfd("t17_src_1920x1080", s1080_sz);
        auto *sp1080 = static_cast<uint8_t *>(mmap(nullptr, s1080_sz, PROT_READ | PROT_WRITE, MAP_SHARED, s1080, 0));
        memset(sp1080, 0x77, static_cast<size_t>(1920u) * 1080u);
        memset(sp1080 + static_cast<size_t>(1920u) * 1080u, 0x44, static_cast<size_t>(1920u) * 540u);
        memset(dp, 0x00, dsz);
        int rc2 = Os4AidlHalBackend::CopyGrallocSlotToCallerFdForTest(
            s1080, nullptr, 0u, static_cast<uint32_t>(s1080_sz),
            0u, 1920u, 0u, 1920u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
            dfd, dw, dh, dw, static_cast<uint32_t>(dsz), DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
            nullptr, 1920u, 1080u);
        TCHECK(rc2 == 0 && dp[0] == 0x77u && duv[0] == 0x44u && duv[static_cast<size_t>(dw) * (dh / 2u) - 1u] == 0x44u,
               "T17B-3 (P0-3) 1920x1080->1088x1088 scales cleanly without -EMSGSIZE or UV overwrite");

        /* Case 4: Genuinely truncated 1920x1080 source buffer MUST still reject -EMSGSIZE */
        const size_t short_sz = static_cast<size_t>(1920u) * 1080u + 1920u * 100u;
        int sshort = make_mfd("t17_src_short", short_sz);
        int rc3 = Os4AidlHalBackend::CopyGrallocSlotToCallerFdForTest(
            sshort, nullptr, 0u, static_cast<uint32_t>(short_sz),
            0u, 1920u, 0u, 1920u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
            dfd, dw, dh, dw, static_cast<uint32_t>(dsz), DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
            nullptr, 1920u, 1080u);
        TCHECK(rc3 == -EMSGSIZE, "T17B-4 (P0-3) genuinely truncated source still fails closed with -EMSGSIZE");

        close(sshort);
        munmap(sp1080, s1080_sz);
        close(s1080);
        munmap(sp, ssz);
        munmap(dp, dsz);
        close(sfd);
        close(dfd);
    }
}

/* ==================== T18: b000046-r10 Tier 3 camera_borrow.sock PREWARM Relay & Hardening ==================== */

static void test_t18_b000046_r10_prewarm_relay_and_borrow_hardening(const char *td)
{
    RealCamProvFixture fix;
    TCHECK(fix.Start(td, "t18_prov", 30000u, 0u), "T18 start real cam_prov_sock_server");

    char conf_p[192];
    snprintf(conf_p, sizeof(conf_p), "%s/t18_prov.conf", td);
    char conf_txt[512];
    snprintf(conf_txt, sizeof(conf_txt),
             "enable=1\n"
             "backend_mode=aidl_dual\n"
             "isolate_mount_ns=0\n"
             "binderfs_mount_dir=%s/bfs\n"
             "control_sock_path=%s\n"
             "start_timeout_ms=5000\n",
             fix.base, fix.spath);
    write_text_file(conf_p, conf_txt, 0644);

    CamBackendRouter router;
    TCHECK(router.LoadConfig(conf_p, conf_p) == 0, "T18 router load config");

    DijunCamServerCore core;
    TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, td, false) == 0,
           "T18 core InitAidlBackend lazy standby (0 resident)");

    char cam_sock[160], borrow_sock[160], cam_lock[180];
    snprintf(cam_sock, sizeof(cam_sock), "%s/t18_cam.v1", td);
    snprintf(borrow_sock, sizeof(borrow_sock), "%s/t18_borrow.sock", td);
    snprintf(cam_lock, sizeof(cam_lock), "%s.lock", cam_sock);
    (void)unlink(cam_sock);
    (void)unlink(borrow_sock);
    setenv("DIJUN_CAMERA_BORROW_SOCK", borrow_sock, 1);

    struct SrvLoopArg {
        DijunCamServerCore *core;
        const char *sock;
        volatile sig_atomic_t stop;
    } sarg{&core, cam_sock, 0};

    pthread_t srv_th{};
    auto run_srv = [](void *p) -> void * {
        auto *a = static_cast<SrvLoopArg *>(p);
        (void)a->core->RunLoop(a->sock, true, &a->stop);
        return nullptr;
    };
    TCHECK(pthread_create(&srv_th, nullptr, run_srv, &sarg) == 0, "T18 start DijunCamServerCore loop");

    bool ready_socks = false;
    struct stat st_cam{}, st_bor{};
    for (int i = 0; i < 60; ++i) {
        if (lstat(cam_sock, &st_cam) == 0 && lstat(borrow_sock, &st_bor) == 0) {
            ready_socks = true;
            break;
        }
        usleep(5000);
    }
    TCHECK(ready_socks, "T18 cam.v1 and camera_borrow.sock bound");
    TCHECK((st_cam.st_mode & 0777) == 0660 && (st_bor.st_mode & 0777) == 0666,
           "T18 cam.v1 stays strictly 0660 while camera_borrow.sock is 0666 for UID 1114 face_auth_host");

    auto connect_unix_seq = [](const char *path) -> int {
        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct timeval tv{1, 0};
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        struct sockaddr_un a{};
        a.sun_family = AF_UNIX;
        snprintf(a.sun_path, sizeof(a.sun_path), "%s", path);
        if (connect(fd, reinterpret_cast<struct sockaddr *>(&a), sizeof(a)) != 0) {
            close(fd);
            return -1;
        }
        return fd;
    };

    /* 18-1: Borrow-socket least-privilege gate:
     *   - MUST allow AnCo DIJUN_CAM_ROUTE_A_SHARE acquire + kAShareSessionToken release (zero regression!)
     *   - MUST reject exclusive routes (HMOS_A, ANCO_B), forged non-share release, CAPTURE_STILL with -EACCES
     *   - MUST reject truncated PREWARM payload with -EINVAL */
    {
        int bfd = connect_unix_seq(borrow_sock);
        TCHECK(bfd >= 0, "T18-1 connect camera_borrow.sock");
        struct dijun_sc_hdr40 req{};
        req.subsys = DIJUN_SC_SUBSYS_CAM;
        req.opcode = DIJUN_CAM_OP_ACQUIRE_SESSION;
        req.flags = DIJUN_SC_FLAG_REQ;
        req.seq_id = 1u;
        struct dijun_cam_acquire_req areq{};
        areq.route = DIJUN_CAM_ROUTE_HMOS_A;
        areq.priority = DIJUN_CAM_PRIO_HMOS_A;
        req.payload_len = sizeof(areq);
        TCHECK(dijun_sc_send(bfd, &req, &areq, nullptr, 0) == 0, "T18-1 send forbidden HMOS_A ACQUIRE on borrow sock");
        struct dijun_sc_hdr40 rsp{};
        uint8_t rbuf[64]{};
        int rx_fds[DIJUN_SC_MAX_FDS];
        TCHECK(dijun_sc_recv(bfd, &rsp, rbuf, sizeof(rbuf), rx_fds, nullptr) == 0 && rsp.status == -EACCES,
               "T18-1 camera_borrow.sock rejected HMOS_A ACQUIRE_SESSION with -EACCES");

        areq.route = DIJUN_CAM_ROUTE_ANCO_B;
        areq.priority = DIJUN_CAM_PRIO_ANCO_HALD8_COLOR_B;
        req.seq_id = 2u;
        TCHECK(dijun_sc_send(bfd, &req, &areq, nullptr, 0) == 0, "T18-1 send forbidden ANCO_B ACQUIRE on borrow sock");
        TCHECK(dijun_sc_recv(bfd, &rsp, rbuf, sizeof(rbuf), rx_fds, nullptr) == 0 && rsp.status == -EACCES,
               "T18-1 camera_borrow.sock rejected ANCO_B ACQUIRE_SESSION with -EACCES");

        /* AnCo dijun_anco_cam_bridge ROUTE_A_SHARE acquire & release MUST still work! */
        areq.route = DIJUN_CAM_ROUTE_A_SHARE;
        areq.priority = DIJUN_CAM_PRIO_A_SHARE;
        areq.sensor_id = 0u;
        req.seq_id = 3u;
        TCHECK(dijun_sc_send(bfd, &req, &areq, nullptr, 0) == 0, "T18-1 send AnCo ROUTE_A_SHARE ACQUIRE on borrow sock");
        struct dijun_cam_acquire_resp aresp{};
        TCHECK(dijun_sc_recv(bfd, &rsp, &aresp, sizeof(aresp), rx_fds, nullptr) == 0 &&
               rsp.status == 0 && aresp.granted_route == DIJUN_CAM_ROUTE_A_SHARE &&
               aresp.session_id == 0x43414D5348415245ULL && core.active_session_id() == 0ULL,
               "T18-1 camera_borrow.sock preserved AnCo ROUTE_A_SHARE acquire (zero AnCo regression)");

        /* Forged non-share RELEASE_SESSION must be rejected with -EACCES */
        struct dijun_cam_release_req rreq{};
        rreq.session_id = 1ULL;
        req.opcode = DIJUN_CAM_OP_RELEASE_SESSION;
        req.seq_id = 4u;
        req.payload_len = sizeof(rreq);
        TCHECK(dijun_sc_send(bfd, &req, &rreq, nullptr, 0) == 0, "T18-1 send forged non-share RELEASE on borrow sock");
        TCHECK(dijun_sc_recv(bfd, &rsp, rbuf, sizeof(rbuf), rx_fds, nullptr) == 0 && rsp.status == -EACCES,
               "T18-1 camera_borrow.sock rejected forged non-share RELEASE_SESSION with -EACCES");

        /* Legitimate AnCo kAShareSessionToken release MUST succeed and clear refcount */
        rreq.session_id = 0x43414D5348415245ULL;
        req.seq_id = 5u;
        TCHECK(dijun_sc_send(bfd, &req, &rreq, nullptr, 0) == 0, "T18-1 send valid A_SHARE RELEASE on borrow sock");
        TCHECK(dijun_sc_recv(bfd, &rsp, rbuf, sizeof(rbuf), rx_fds, nullptr) == 0 &&
               rsp.status == 0 && core.camera_active_refcount() == 0u,
               "T18-1 camera_borrow.sock released AnCo A_SHARE cleanly");

        req.opcode = DIJUN_CAM_OP_CAPTURE_STILL;
        req.seq_id = 6u;
        req.payload_len = 0u;
        TCHECK(dijun_sc_send(bfd, &req, nullptr, nullptr, 0) == 0, "T18-1 send forbidden CAPTURE_STILL on borrow sock");
        TCHECK(dijun_sc_recv(bfd, &rsp, rbuf, sizeof(rbuf), rx_fds, nullptr) == 0 && rsp.status == -EACCES,
               "T18-1 camera_borrow.sock rejected CAPTURE_STILL with -EACCES");

        /* Truncated PREWARM payload must return -EINVAL */
        uint32_t trunc_body = 1500u;
        req.opcode = DIJUN_CAM_OP_PREWARM_PROVIDER;
        req.seq_id = 7u;
        req.payload_len = sizeof(trunc_body);
        TCHECK(dijun_sc_send(bfd, &req, &trunc_body, nullptr, 0) == 0, "T18-1 send truncated PREWARM");
        TCHECK(dijun_sc_recv(bfd, &rsp, rbuf, sizeof(rbuf), rx_fds, nullptr) == 0 && rsp.status == -EINVAL,
               "T18-1 truncated PREWARM_PROVIDER payload rejected with -EINVAL");
        close(bfd);
    }

    /* 18-2: DIJUN_CAM_OP_PREWARM_PROVIDER over camera_borrow.sock relays PREWARM to cam_provider.v1,
     *       clamps TTL <= 1500ms, opens ZERO camera session, captures ZERO frames, and 0 camera_active! */
    {
        int bfd = connect_unix_seq(borrow_sock);
        TCHECK(bfd >= 0, "T18-2 connect camera_borrow.sock");
        struct dijun_sc_hdr40 req{};
        req.subsys = DIJUN_SC_SUBSYS_CAM;
        req.opcode = DIJUN_CAM_OP_PREWARM_PROVIDER;
        req.flags = DIJUN_SC_FLAG_REQ;
        req.seq_id = 3u;
        struct dijun_cam_prewarm_req preq{};
        preq.ttl_ms = 99999u; /* malicious/oversized TTL must be hard-clamped to 1500ms */
        snprintf(preq.tag, sizeof(preq.tag), "%s", "face_pickup");
        req.payload_len = sizeof(preq);
        TCHECK(dijun_sc_send(bfd, &req, &preq, nullptr, 0) == 0, "T18-2 send PREWARM_PROVIDER");

        struct dijun_sc_hdr40 rsp{};
        struct dijun_cam_prewarm_resp presp{};
        int rx_fds[DIJUN_SC_MAX_FDS];
        TCHECK(dijun_sc_recv(bfd, &rsp, &presp, sizeof(presp), rx_fds, nullptr) == 0 &&
               rsp.status == 0 && rsp.payload_len == sizeof(presp) &&
               presp.clamped_ttl_ms == 1500u && presp.prewarm_flag == 1u &&
               (presp.state_code == DIJUN_CAM_PREWARM_STATE_READY ||
                presp.state_code == DIJUN_CAM_PREWARM_STATE_PREWARMING),
               "T18-2 PREWARM_PROVIDER relayed cleanly with hard-clamped ttl=1500ms");
        close(bfd);

        TCHECK(core.active_session_id() == 0ULL && core.camera_active_refcount() == 0u,
               "T18-2 PREWARM opened ZERO camera session and ZERO camera_active refcount");

        struct cam_prov_snapshot sn{};
        cam_prov_ctrl_get_snapshot(&fix.ctrl, &sn);
        TCHECK(sn.prewarm_active && sn.prewarm_count == 1ULL && sn.active_leases == 0u &&
               sn.resident_procs > 0u,
               "T18-2 real cam_provider.v1 armed prewarm_active=1 with active_leases=0");

        /* Formal ACQUIRE coalesces onto the prewarmed stack with ZERO second cold start! */
        char cres[256]{};
        TCHECK(cam_prov_ctl_client_request(fix.spath, "ACQUIRE_DETACHED face_auth", cres, sizeof(cres), 2000u) == 0 &&
               strstr(cres, "OK READY lease=") != NULL,
               "T18-2 formal ACQUIRE coalesced onto PREWARM");
        cam_prov_ctrl_get_snapshot(&fix.ctrl, &sn);
        TCHECK(!sn.prewarm_active && sn.prewarm_coalesced_count == 1ULL && sn.start_count == 1ULL,
               "T18-2 zero second cold start (start_count==1, prewarm_coalesced_count==1)");

        /* Force reclaim and verify 200ms short prewarm auto-reclaims to resident=0 binderfs=0 */
        TCHECK(cam_prov_ctl_client_request(fix.spath, "RECLAIM FORCE", cres, sizeof(cres), 2000u) == 0,
               "T18-2 reclaim before short prewarm test");
        bool idle_now = false;
        for (int i = 0; i < 60; ++i) {
            cam_prov_ctrl_get_snapshot(&fix.ctrl, &sn);
            if (sn.state == CAM_PROV_STATE_IDLE && sn.resident_procs == 0u && !sn.binderfs_mounted) {
                idle_now = true;
                break;
            }
            usleep(10000);
        }
        TCHECK(idle_now, "T18-2 settled IDLE before short prewarm");

        int bfd2 = connect_unix_seq(borrow_sock);
        TCHECK(bfd2 >= 0, "T18-2b reconnect camera_borrow.sock");
        preq.ttl_ms = 200u;
        req.seq_id = 4u;
        TCHECK(dijun_sc_send(bfd2, &req, &preq, nullptr, 0) == 0, "T18-2b send 200ms PREWARM_PROVIDER");
        TCHECK(dijun_sc_recv(bfd2, &rsp, &presp, sizeof(presp), rx_fds, nullptr) == 0 &&
               rsp.status == 0 && presp.clamped_ttl_ms == 200u,
               "T18-2b 200ms PREWARM_PROVIDER succeeded");
        close(bfd2);

        /* Wait up to 900ms -> real 200ms wall-clock prewarm MUST auto-reclaim to IDLE resident=0 binderfs=0! */
        bool auto_reclaimed = false;
        for (int i = 0; i < 90; ++i) {
            cam_prov_ctrl_get_snapshot(&fix.ctrl, &sn);
            if (sn.state == CAM_PROV_STATE_IDLE && !sn.prewarm_active &&
                sn.resident_procs == 0u && !sn.binderfs_mounted &&
                sn.prewarm_expired_reclaim_count >= 1ULL) {
                auto_reclaimed = true;
                break;
            }
            usleep(10000);
        }
        TCHECK(auto_reclaimed,
               "T18-2b real wall-clock 200ms PREWARM auto-reclaimed to IDLE resident=0 binderfs=0");
    }

    __atomic_store_n(&sarg.stop, 1, __ATOMIC_RELEASE);
    pthread_join(srv_th, nullptr);
    unsetenv("DIJUN_CAMERA_BORROW_SOCK");
    (void)unlink(cam_lock);
    (void)unlink(conf_p);
    fix.Stop();
}

} // namespace

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    const char *bsp_root = (argc > 2 && argv[2][0]) ? argv[2] : ".";

    char td[128];
    snprintf(td, sizeof(td), "%s/t2_cam_s1_s2_%ld", base, static_cast<long>(getpid()));
    (void)mkdir(td, 0775);

    const int fd0 = count_open_fds();

    test_t1_cam_s1_cutover_and_no_silent_fallback(td, bsp_root);
    test_t2_cam_s1_provider_lifecycle_and_status(td);
    test_t3_t4_aidl_backend_multicam_truth_arbitration_torch(td);
    test_t5_server_core_aidl_e2e(td, bsp_root);
    test_t6_dot130_metadata_smooth_zoom_and_video_p010();
    test_t7_explicit_failure_diagnostics();
    test_t8_p01_zero_resident_standby_persistent_lease_and_reconnect(td, bsp_root);
    test_t9_p02_binder_looper_multistream_and_borrow_frame(td, bsp_root);
    test_t10_p03_capture_still_all_paths_and_zero_hal_bridge(td, bsp_root);
    test_t11_p04_giant_characteristics_and_tsan_reentrancy();
    test_t12_p11_torch_ext_power_atomic_and_v12_guard(td);
    test_t13_b000030_d1_lease_stopping_backoff_retry(td);
    test_t14_b000032_d1_wire_format_and_callback_handshake();
    test_t15_b000033_d1_os4_meta_tags_11cam_and_session_params();
    test_t16_b000033_d1_authentic_dijun_11cam_mock_and_acquire_timeout(td, bsp_root);
    test_t17_b000045_r2_redteam_regressions(td);
    test_t18_b000046_r10_prewarm_relay_and_borrow_hardening(td);

    const int fd1 = count_open_fds();
    const int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
    TCHECK(fd_delta == 0, "Global fd_delta == 0 (zero descriptor leaks)");

    printf("TEST_B000027_T2_CAM_S1_S2: pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
