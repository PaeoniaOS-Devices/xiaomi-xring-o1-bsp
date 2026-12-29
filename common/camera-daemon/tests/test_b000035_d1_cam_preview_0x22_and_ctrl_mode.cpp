// SPDX-License-Identifier: Apache-2.0
/*
 * b000035 Track-A (D1 Camera Preview 0x22 + CONTROL_MODE 0x0001000F + 7x 3A defaults
 * + AllocateGrallocSlotIo 0x22->0x23 fallback) Regression Suite
 *
 * Runs under Normal, ASan+UBSan+LSan, and TSan with strict fail=0 and fd_delta=0.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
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

#include <vector>

#include "os4_aidl_hal_backend.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

/* ==================== T1: Static Assertions Against Stock libcamera_metadata.so ==================== */
static_assert(DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED == 0x22,
              "DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED must be 0x22 (34)");
static_assert(DIJUN_HAL_PIXEL_FMT_IMPL_DEFINED == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED,
              "IMPL_DEFINED alias must match IMPLEMENTATION_DEFINED");
static_assert(DIJUN_HAL_PIXEL_FMT_YCBCR_420_888 == 0x23, "YCBCR_420_888 must be 0x23");
static_assert(DIJUN_HAL_PIXEL_FMT_YCRCB_420_SP == 0x11, "YCRCB_420_SP must be 0x11");
static_assert(DIJUN_HAL_PIXEL_FMT_YCBCR_P010 == 0x36, "YCBCR_P010 must be 0x36");

/* Hard check: CONTROL_MODE is 0x0001000Fu (NOT 0x0001000Eu which is EFFECT_MODE!) */
static_assert(DIJUN_ANDROID_CONTROL_MODE == 0x0001000Fu,
              "DIJUN_ANDROID_CONTROL_MODE must be 0x0001000Fu");
static_assert(DIJUN_ANDROID_CONTROL_MODE != 0x0001000Eu,
              "0x0001000Eu is android.control.effectMode, NOT android.control.mode");

/* 7 newly added standard 3A default tags */
static_assert(DIJUN_ANDROID_CONTROL_AE_ANTIBANDING_MODE == 0x00010000u, "aeAntibandingMode");
static_assert(DIJUN_ANDROID_CONTROL_AE_EXPOSURE_COMPENSATION == 0x00010001u, "aeExposureCompensation");
static_assert(DIJUN_ANDROID_CONTROL_AE_LOCK == 0x00010002u, "aeLock");
static_assert(DIJUN_ANDROID_CONTROL_AE_PRECAPTURE_TRIGGER == 0x00010006u, "aePrecaptureTrigger");
static_assert(DIJUN_ANDROID_CONTROL_AF_TRIGGER == 0x00010009u, "afTrigger");
static_assert(DIJUN_ANDROID_CONTROL_AWB_LOCK == 0x0001000Au, "awbLock");
static_assert(DIJUN_ANDROID_CONTROL_SCENE_MODE == 0x00010010u, "sceneMode");

/* All remaining 26 existing DIJUN_ANDROID_* tags verified byte-for-byte against libcamera_metadata.so */
static_assert(DIJUN_ANDROID_COLOR_CORRECTION_GAINS == 0x00000002u, "colorCorrection.gains");
static_assert(DIJUN_ANDROID_CONTROL_AE_MODE == 0x00010003u, "control.aeMode");
static_assert(DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE == 0x00010005u, "control.aeTargetFpsRange");
static_assert(DIJUN_ANDROID_CONTROL_AF_MODE == 0x00010007u, "control.afMode");
static_assert(DIJUN_ANDROID_CONTROL_AWB_MODE == 0x0001000Bu, "control.awbMode");
static_assert(DIJUN_ANDROID_CONTROL_CAPTURE_INTENT == 0x0001000Du, "control.captureIntent");
static_assert(DIJUN_ANDROID_CONTROL_VIDEO_STABILIZATION_MODE == 0x00010011u, "control.videoStabilizationMode");
static_assert(DIJUN_ANDROID_CONTROL_AE_STATE == 0x0001001Fu, "control.aeState");
static_assert(DIJUN_ANDROID_CONTROL_AF_STATE == 0x00010020u, "control.afState");
static_assert(DIJUN_ANDROID_CONTROL_AWB_STATE == 0x00010022u, "control.awbState");
static_assert(DIJUN_ANDROID_CONTROL_ZOOM_RATIO == 0x0001002Fu, "control.zoomRatio");
static_assert(DIJUN_ANDROID_FLASH_MODE == 0x00040002u, "flash.mode");
static_assert(DIJUN_ANDROID_FLASH_INFO_AVAILABLE == 0x00050000u, "flash.info.available");
static_assert(DIJUN_ANDROID_JPEG_ORIENTATION == 0x00070003u, "jpeg.orientation");
static_assert(DIJUN_ANDROID_JPEG_QUALITY == 0x00070004u, "jpeg.quality");
static_assert(DIJUN_ANDROID_LENS_FACING == 0x00080005u, "lens.facing");
static_assert(DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS == 0x00090002u, "lens.info.availableFocalLengths");
static_assert(DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES == 0x000C000Cu, "request.availableCapabilities");
static_assert(DIJUN_ANDROID_SCALER_CROP_REGION == 0x000D0000u, "scaler.cropRegion");
static_assert(DIJUN_ANDROID_SENSOR_EXPOSURE_TIME == 0x000E0000u, "sensor.exposureTime");
static_assert(DIJUN_ANDROID_SENSOR_SENSITIVITY == 0x000E0002u, "sensor.sensitivity");
static_assert(DIJUN_ANDROID_SENSOR_ORIENTATION == 0x000E000Eu, "sensor.orientation");
static_assert(DIJUN_ANDROID_SENSOR_TIMESTAMP == 0x000E0010u, "sensor.timestamp");
static_assert(DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE == 0x000F0000u, "sensor.info.activeArraySize");
static_assert(DIJUN_ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION == 0x00150002u, "info.supportedBufferManagementVersion");
static_assert(DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS == 0x001A0000u, "logicalMultiCamera.physicalIds");

namespace {

int g_pass = 0;
int g_fail = 0;

#define TCHECK(cond, msg) do { \
    if (cond) { \
        ++g_pass; \
    } else { \
        ++g_fail; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] != '.') ++cnt;
    }
    closedir(d);
    return cnt;
}

int make_memfd(const char *name, size_t size_bytes)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    if (fd < 0) return -1;
    if (size_bytes > 0u && ftruncate(fd, static_cast<off_t>(size_bytes)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

struct MetaHdr {
    uint32_t size;
    uint32_t version;
    uint32_t flags;
    uint32_t entry_count;
    uint32_t entry_capacity;
    uint32_t entries_start;
    uint32_t data_count;
    uint32_t data_capacity;
    uint32_t data_start;
    uint32_t padding;
    uint64_t vendor_id;
};
static_assert(sizeof(MetaHdr) == 48u, "MetaHdr size");

struct MetaEnt {
    uint32_t tag;
    uint32_t count;
    union {
        uint32_t offset;
        uint8_t  value[4];
    } data;
    uint8_t type;
    uint8_t reserved[3];
};
static_assert(sizeof(MetaEnt) == 16u, "MetaEnt size");

struct ConfiguredStreamCap {
    int32_t  id = 0;
    int32_t  stype = 0;
    int32_t  w = 0;
    int32_t  h = 0;
    int32_t  fmt = 0;
    uint64_t usage = 0ULL;
    int32_t  dataspace = 0;
    int32_t  rotation = 0;
    int32_t  buffer_size = 0;
    int32_t  group_id = 0;
    int64_t  dyn_range = 0LL;
    int64_t  use_case = 0LL;
};

struct AllocAttemptRec {
    int32_t  fmt = 0;
    uint64_t usage = 0ULL;
};

struct MockAllocSlot {
    int      share_fd = -1;
    int      attr_fd = -1;
    uint32_t w = 0u;
    uint32_t h = 0u;
    uint32_t stride = 0u;
    int32_t  fmt = 0;
    uint32_t size = 0u;
};

struct MockState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    Os4AidlHalBackend *backend = nullptr;
    uint32_t provider_handle = 10u;
    uint32_t allocator_handle = 20u;

    /* Per-test configuration */
    int32_t  override_fmt_reply = -1; /* -1 = echo request fmt; >=0 = return explicit overrideFormat */
    uint64_t override_producer_usage = 0x20103ULL;
    bool     allocator_reject_0x22 = false;
    bool     allocator_emit_zero_base_ifmt = false;
    bool     allocator_emit_nv21_base_ifmt = false;
    uint8_t  pixel_y0 = 0x42u;
    uint8_t  pixel_u = 0x52u;
    uint8_t  pixel_v = 0xA7u;

    /* Captured telemetry */
    uint32_t last_op_mode = 0xFFFFFFFFu;
    std::vector<ConfiguredStreamCap> last_streams;
    std::vector<AllocAttemptRec> alloc_attempts;
    std::vector<uint8_t> last_req_meta;
    std::vector<MockAllocSlot> alloc_slots;
    uint32_t cached_slot_idx = 0u;

    ~MockState()
    {
        ClearAllocSlots();
    }

    void ClearAllocSlots()
    {
        for (auto &s : alloc_slots) {
            if (s.share_fd >= 0) close(s.share_fd);
            if (s.attr_fd >= 0) close(s.attr_fd);
        }
        alloc_slots.clear();
        cached_slot_idx = 0u;
    }
};

void read_iface_tok(struct dijun_aidl_parcel_buf *p, char *out, size_t cap)
{
    uint32_t sm = 0u, sys = 0u;
    int32_t ws = 0;
    dijun_aidl_parcel_read_u32(p, &sm);
    dijun_aidl_parcel_read_i32(p, &ws);
    dijun_aidl_parcel_read_u32(p, &sys);
    dijun_aidl_parcel_read_string16(p, out, cap);
}

void build_cam_chars(uint32_t idx, uint8_t *out, size_t cap, size_t *out_len)
{
    /* idx: 0=wide(4), 1=front(1), 2=uw(2), 3=tele(3), 4=rear_sat(0) */
    uint8_t facing = (idx == 1u) ? DIJUN_ANDROID_LENS_FACING_FRONT : DIJUN_ANDROID_LENS_FACING_BACK;
    int32_t orient = (idx == 1u) ? 270 : 90;
    uint8_t flash = (idx == 1u) ? 0u : 1u;
    float focal = (idx == 2u) ? 14.0f : ((idx == 3u) ? 120.0f : ((idx == 1u) ? 26.0f : 24.0f));
    int32_t active[4] = {0, 0, (idx == 1u) ? 3264 : 4096, (idx == 1u) ? 2448 : 3072};
    uint8_t caps_single[1] = {0u};
    uint8_t caps_sat[2] = {0u, DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA};
    uint8_t hbm_off = 1u; /* non-zero = non-HBM direct allocate2 path for deterministic CopyBack test */
    const uint8_t phys_ids[] = {'0', '\0', '2', '\0', '3', '\0'};

    uint32_t tags[8];
    uint8_t  types[8];
    uint32_t counts[8];
    const void *datas[8];
    size_t n = 0u;
    tags[n] = DIJUN_ANDROID_FLASH_INFO_AVAILABLE; types[n] = 0u; counts[n] = 1u; datas[n] = &flash; ++n;
    tags[n] = DIJUN_ANDROID_LENS_FACING; types[n] = 0u; counts[n] = 1u; datas[n] = &facing; ++n;
    tags[n] = DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS; types[n] = 2u; counts[n] = 1u; datas[n] = &focal; ++n;
    tags[n] = DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES; types[n] = 0u;
    if (idx == 4u) {
        counts[n] = 2u; datas[n] = caps_sat;
    } else {
        counts[n] = 1u; datas[n] = caps_single;
    }
    ++n;
    tags[n] = DIJUN_ANDROID_SENSOR_ORIENTATION; types[n] = 1u; counts[n] = 1u; datas[n] = &orient; ++n;
    tags[n] = DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE; types[n] = 1u; counts[n] = 4u; datas[n] = active; ++n;
    tags[n] = DIJUN_ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION; types[n] = 0u; counts[n] = 1u; datas[n] = &hbm_off; ++n;
    if (idx == 4u) {
        tags[n] = DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS; types[n] = 0u;
        counts[n] = sizeof(phys_ids); datas[n] = phys_ids; ++n;
    }
    *out_len = dijun_android_meta_build_simple(out, cap, tags, types, counts, datas, n);
}

void write_mock_frame_pixels(
    int fd,
    uint32_t w,
    uint32_t h,
    uint32_t stride,
    int32_t fmt,
    uint8_t y0,
    uint8_t u_val,
    uint8_t v_val)
{
    const bool is_nv21 = (fmt == DIJUN_HAL_PIXEL_FMT_YCRCB_420_SP);
    const size_t sz = (static_cast<size_t>(stride) * h * 3u) / 2u;
    void *mp = mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mp == MAP_FAILED) return;
    auto *p = static_cast<uint8_t *>(mp);
    for (uint32_t y = 0u; y < h; ++y) {
        memset(p + static_cast<size_t>(y) * stride, static_cast<int>((y0 + (y & 7u)) & 0xffu), w);
    }
    const size_t uv_off = static_cast<size_t>(stride) * h;
    for (uint32_t y = 0u; y < h / 2u; ++y) {
        uint8_t *row = p + uv_off + static_cast<size_t>(y) * stride;
        for (uint32_t x = 0u; x + 1u < w; x += 2u) {
            row[x] = is_nv21 ? v_val : u_val;
            row[x + 1u] = is_nv21 ? u_val : v_val;
        }
    }
    munmap(mp, sz);
}

int mock_lease_req(const char *, const char *cmd, char *resp, size_t cap, uint32_t, void *)
{
    if (!resp || cap == 0u) return -EINVAL;
    if (cmd && strncmp(cmd, "ACQUIRE", 7) == 0) {
        snprintf(resp, cap, "OK lease_id=99 state=READY resident=5\n");
        return 0;
    }
    snprintf(resp, cap, "OK\n");
    return 0;
}

int mock_open_binder(const char *, void *) { return 0; }
void mock_close_binder(void *) {}
int mock_acquire_handle(uint32_t, void *) { return 0; }
int mock_release_handle(uint32_t, void *) { return 0; }
int mock_pump_cb(uint32_t, void *) { return 0; }
uint64_t mock_now_us(void *)
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000L);
}

int mock_transact(
    uint32_t handle,
    uint32_t code,
    uint32_t,
    const struct dijun_aidl_parcel_buf *req,
    struct dijun_aidl_parcel_buf *reply,
    void *ctx)
{
    auto *m = static_cast<MockState *>(ctx);
    struct dijun_aidl_parcel_buf in = *req;
    in.pos = 0u;

    /* IServiceManager */
    if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
        char iface[128], svc[256];
        read_iface_tok(&in, iface, sizeof(iface));
        dijun_aidl_parcel_read_string16(&in, svc, sizeof(svc));
        dijun_aidl_parcel_write_i32(reply, 0);
        if (strcmp(svc, DIJUN_AIDL_PROVIDER_SVC_NAME) == 0) {
            dijun_aidl_parcel_write_strong_binder_handle(reply, m->provider_handle, DIJUN_AIDL_STABILITY_VINTF);
        } else if (strcmp(svc, DIJUN_AIDL_ALLOCATOR_SVC_NAME) == 0) {
            dijun_aidl_parcel_write_strong_binder_handle(reply, m->allocator_handle, DIJUN_AIDL_STABILITY_VINTF);
        } else {
            dijun_aidl_parcel_write_null_strong_binder(reply);
        }
        return 0;
    }

    /* IAllocator/default */
    if (handle == m->allocator_handle) {
        if (code == DIJUN_AIDL_TX_INTERFACE) {
            dijun_aidl_parcel_write_string16(reply, DIJUN_AIDL_ALLOCATOR_DESCRIPTOR);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_ALLOC_ALLOCATE2) {
            char iface[128];
            read_iface_tok(&in, iface, sizeof(iface));
            int32_t bdi_nn = 0, w = 0, h = 0, layers = 0, fmt = 0;
            int64_t usage = 0LL, rsv = 0LL;
            int32_t opt_cnt = 0, req_cnt = 0;
            size_t bdi_end = 0u;
            uint8_t name128[128]{};
            size_t name_len = 0u;
            dijun_aidl_parcel_read_i32(&in, &bdi_nn);
            dijun_aidl_parcel_begin_read_parcelable(&in, &bdi_end);
            dijun_aidl_parcel_read_byte_array(&in, name128, sizeof(name128), &name_len);
            dijun_aidl_parcel_read_i32(&in, &w);
            dijun_aidl_parcel_read_i32(&in, &h);
            dijun_aidl_parcel_read_i32(&in, &layers);
            dijun_aidl_parcel_read_i32(&in, &fmt);
            dijun_aidl_parcel_read_i64(&in, &usage);
            dijun_aidl_parcel_read_i64(&in, &rsv);
            dijun_aidl_parcel_read_i32(&in, &opt_cnt);
            dijun_aidl_parcel_end_read_parcelable(&in, bdi_end);
            dijun_aidl_parcel_read_i32(&in, &req_cnt);

            pthread_mutex_lock(&m->mu);
            m->alloc_attempts.push_back({fmt, static_cast<uint64_t>(usage)});
            const bool rej_0x22 = m->allocator_reject_0x22;
            const bool zero_ifmt = m->allocator_emit_zero_base_ifmt;
            const bool nv21_ifmt = m->allocator_emit_nv21_base_ifmt;
            pthread_mutex_unlock(&m->mu);

            if (rej_0x22 && fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED) {
                dijun_aidl_parcel_write_i32(reply, -8); /* EX_SERVICE_SPECIFIC */
                dijun_aidl_parcel_write_string16(reply, "impl_defined_unsupported");
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, -ENOTSUP);
                return 0;
            }

            const bool is_16b = (fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010 || fmt == DIJUN_HAL_PIXEL_FMT_RAW16);
            const uint32_t row_b = is_16b ? (static_cast<uint32_t>(w) * 2u) : static_cast<uint32_t>(w);
            const uint32_t padded_stride = (row_b + 255u) & ~255u;
            const uint32_t buf_sz = (fmt == DIJUN_HAL_PIXEL_FMT_RAW16)
                                        ? (padded_stride * static_cast<uint32_t>(h))
                                        : ((padded_stride * static_cast<uint32_t>(h) * 3u) / 2u);

            int peer_sfd = make_memfd("b35_xring_buf", buf_sz);
            uint64_t asz = 0ULL;
            int peer_afd = dijun_aidl_create_xring_attr_fd("b35_xring_attr", static_cast<uint64_t>(usage), &asz);
            int client_sfd = (peer_sfd >= 0) ? fcntl(peer_sfd, F_DUPFD_CLOEXEC, 0) : -1;
            int client_afd = (peer_afd >= 0) ? fcntl(peer_afd, F_DUPFD_CLOEXEC, 0) : -1;
            if (peer_sfd < 0 || peer_afd < 0 || client_sfd < 0 || client_afd < 0) {
                if (peer_sfd >= 0) close(peer_sfd);
                if (peer_afd >= 0) close(peer_afd);
                if (client_sfd >= 0) close(client_sfd);
                if (client_afd >= 0) close(client_afd);
                return -ENOMEM;
            }

            int32_t stored_fmt = fmt;
            uint32_t base_ifmt = 0x100u; /* NV12 */
            if (zero_ifmt) {
                base_ifmt = 0u;
            } else if (nv21_ifmt || fmt == DIJUN_HAL_PIXEL_FMT_YCRCB_420_SP) {
                base_ifmt = 0x101u; /* NV21 */
                stored_fmt = DIJUN_HAL_PIXEL_FMT_YCRCB_420_SP;
            } else if (fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010) {
                base_ifmt = 0x104u;
            } else if (fmt == DIJUN_HAL_PIXEL_FMT_RAW16) {
                base_ifmt = 0x20u;
            }

            pthread_mutex_lock(&m->mu);
            m->alloc_slots.push_back({peer_sfd, peer_afd, static_cast<uint32_t>(w),
                                      static_cast<uint32_t>(h), padded_stride, stored_fmt, buf_sz});
            pthread_mutex_unlock(&m->mu);

            struct dijun_xring_private_handle xph{};
            memset(&xph, 0, sizeof(xph));
            xph.version = DIJUN_XRING_HANDLE_VERSION;
            xph.numFds = DIJUN_XRING_HANDLE_NUM_FDS;
            xph.numInts = DIJUN_XRING_HANDLE_NUM_INTS;
            xph.share_fd = client_sfd;
            xph.attr_fd = client_afd;
            int32_t *xi = reinterpret_cast<int32_t *>(&xph.magic);
            xi[0] = static_cast<int32_t>(DIJUN_XRING_HANDLE_MAGIC);
            xi[1] = w;
            xi[2] = h;
            xi[3] = fmt;
            xi[10] = static_cast<int32_t>(is_16b ? (padded_stride / 2u) : padded_stride);
            xi[12] = static_cast<int32_t>(base_ifmt);
            xi[13] = 1; /* uncompressed linear */
            xi[14] = 0; /* p0_off */
            xi[15] = static_cast<int32_t>(padded_stride);
            xi[21] = (fmt == DIJUN_HAL_PIXEL_FMT_RAW16) ? 0 : static_cast<int32_t>(padded_stride * static_cast<uint32_t>(h));
            xi[22] = (fmt == DIJUN_HAL_PIXEL_FMT_RAW16) ? 0 : static_cast<int32_t>(padded_stride);
            xi[35] = static_cast<int32_t>(buf_sz);
            memcpy(&xi[39], &asz, sizeof(asz));

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1);
            size_t rsp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &rsp);
            dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(padded_stride));
            dijun_aidl_parcel_write_i32(reply, 1);
            dijun_aidl_parcel_write_i32(reply, 1);
            dijun_aidl_parcel_write_xring_native_handle(reply, &xph);
            dijun_aidl_parcel_end_parcelable(reply, rsp);
            return 0;
        }
        return -EBADMSG;
    }

    /* ICameraProvider */
    if (handle == m->provider_handle) {
        if (code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
            const char *ids[5] = {
                "device@1.1/vendor_xring/0",
                "device@1.1/vendor_xring/1",
                "device@1.1/vendor_xring/2",
                "device@1.1/vendor_xring/3",
                "device@1.1/vendor_xring/4",
            };
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 5);
            for (const char *s : ids) dijun_aidl_parcel_write_string16(reply, s);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
            char iface[128], cname[128];
            read_iface_tok(&in, iface, sizeof(iface));
            dijun_aidl_parcel_read_string16(&in, cname, sizeof(cname));
            uint32_t idx = static_cast<uint32_t>(cname[strlen(cname) - 1] - '0');
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_strong_binder_handle(reply, 200u + idx, DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        return -EBADMSG;
    }

    /* ICameraDevice (200..204) */
    if (handle >= 200u && handle < 210u) {
        const uint32_t idx = handle - 200u;
        if (code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
            uint8_t meta[1024]{};
            size_t mlen = 0u;
            build_cam_chars(idx, meta, sizeof(meta), &mlen);
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1);
            size_t mp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &mp);
            dijun_aidl_parcel_write_byte_array(reply, meta, mlen);
            dijun_aidl_parcel_end_parcelable(reply, mp);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_DEV_OPEN) {
            pthread_mutex_lock(&m->mu);
            m->ClearAllocSlots();
            pthread_mutex_unlock(&m->mu);
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_strong_binder_handle(reply, 300u + idx, DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        return -EBADMSG;
    }

    /* ICameraDeviceSession (300..304) */
    if (handle >= 300u && handle < 310u) {
        if (code == DIJUN_AIDL_TX_SESS_CONFIGURE) {
            char iface[128];
            int32_t nn = 0, scnt = 0;
            size_t cfg_end = 0u;
            read_iface_tok(&in, iface, sizeof(iface));
            dijun_aidl_parcel_read_i32(&in, &nn);
            dijun_aidl_parcel_begin_read_parcelable(&in, &cfg_end);
            dijun_aidl_parcel_read_i32(&in, &scnt);
            std::vector<ConfiguredStreamCap> caps;
            for (int32_t i = 0; i < scnt; ++i) {
                int32_t pres = 0;
                dijun_aidl_parcel_read_i32(&in, &pres);
                if (!pres) continue;
                size_t send = 0u;
                ConfiguredStreamCap sc{};
                int64_t usage_i64 = 0LL;
                char phys[64]{};
                dijun_aidl_parcel_begin_read_parcelable(&in, &send);
                dijun_aidl_parcel_read_i32(&in, &sc.id);
                dijun_aidl_parcel_read_i32(&in, &sc.stype);
                dijun_aidl_parcel_read_i32(&in, &sc.w);
                dijun_aidl_parcel_read_i32(&in, &sc.h);
                dijun_aidl_parcel_read_i32(&in, &sc.fmt);
                dijun_aidl_parcel_read_i64(&in, &usage_i64);
                sc.usage = static_cast<uint64_t>(usage_i64);
                dijun_aidl_parcel_read_i32(&in, &sc.dataspace);
                dijun_aidl_parcel_read_i32(&in, &sc.rotation);
                dijun_aidl_parcel_read_string16(&in, phys, sizeof(phys));
                dijun_aidl_parcel_read_i32(&in, &sc.buffer_size);
                dijun_aidl_parcel_read_i32(&in, &sc.group_id);
                int32_t spm_cnt = 0;
                dijun_aidl_parcel_read_i32(&in, &spm_cnt); /* sensorPixelModesUsed[] */
                for (int32_t si = 0; si < spm_cnt; ++si) {
                    int32_t tmp = 0;
                    dijun_aidl_parcel_read_i32(&in, &tmp);
                }
                dijun_aidl_parcel_read_i64(&in, &sc.dyn_range);
                dijun_aidl_parcel_read_i64(&in, &sc.use_case);
                dijun_aidl_parcel_end_read_parcelable(&in, send);
                caps.push_back(sc);
            }
            int32_t op_mode = 0;
            dijun_aidl_parcel_read_i32(&in, &op_mode);
            dijun_aidl_parcel_end_read_parcelable(&in, cfg_end);

            pthread_mutex_lock(&m->mu);
            m->ClearAllocSlots();
            m->alloc_attempts.clear();
            m->last_op_mode = static_cast<uint32_t>(op_mode);
            m->last_streams = caps;
            const int32_t ovr_reply = m->override_fmt_reply;
            const uint64_t ovr_pu = m->override_producer_usage;
            pthread_mutex_unlock(&m->mu);

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(caps.size()));
            for (const auto &sc : caps) {
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t hsp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &hsp);
                dijun_aidl_parcel_write_i32(reply, sc.id);
                const int32_t ret_fmt = (sc.id == DIJUN_AIDL_STREAM_PREVIEW && ovr_reply >= 0) ? ovr_reply : sc.fmt;
                dijun_aidl_parcel_write_i32(reply, ret_fmt);
                dijun_aidl_parcel_write_i64(reply, static_cast<int64_t>(ovr_pu));
                dijun_aidl_parcel_write_i64(reply, 0LL);
                dijun_aidl_parcel_write_i32(reply, 2); /* maxBuffers=2 keeps test tight */
                dijun_aidl_parcel_write_i32(reply, sc.dataspace);
                dijun_aidl_parcel_write_string16(reply, "");
                dijun_aidl_parcel_write_bool(reply, false);
                dijun_aidl_parcel_end_parcelable(reply, hsp);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_PROC_REQ) {
            char iface[128];
            int32_t rcnt = 0, rnn = 0, fn = 0, mnn = 0;
            int64_t fmq = 0LL;
            size_t rend = 0u, mend = 0u;
            read_iface_tok(&in, iface, sizeof(iface));
            dijun_aidl_parcel_read_i32(&in, &rcnt);
            dijun_aidl_parcel_read_i32(&in, &rnn);
            dijun_aidl_parcel_begin_read_parcelable(&in, &rend);
            dijun_aidl_parcel_read_i32(&in, &fn);
            dijun_aidl_parcel_read_i64(&in, &fmq);
            dijun_aidl_parcel_read_i32(&in, &mnn);
            uint8_t meta_raw[1024]{};
            size_t meta_len = 0u;
            if (mnn) {
                dijun_aidl_parcel_begin_read_parcelable(&in, &mend);
                dijun_aidl_parcel_read_byte_array(&in, meta_raw, sizeof(meta_raw), &meta_len);
                dijun_aidl_parcel_end_read_parcelable(&in, mend);
            }
            /* inputBuffer */
            int32_t inn = 0;
            dijun_aidl_parcel_read_i32(&in, &inn);
            if (inn) {
                size_t iend = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&in, &iend);
                dijun_aidl_parcel_end_read_parcelable(&in, iend);
            }
            int32_t iw = 0, ih = 0, ob_cnt = 0, ob_nn = 0;
            dijun_aidl_parcel_read_i32(&in, &iw);
            dijun_aidl_parcel_read_i32(&in, &ih);
            dijun_aidl_parcel_read_i32(&in, &ob_cnt);
            dijun_aidl_parcel_read_i32(&in, &ob_nn);
            size_t ob_end = 0u;
            int32_t sid = 1;
            int64_t bid = 0LL;
            dijun_aidl_parcel_begin_read_parcelable(&in, &ob_end);
            dijun_aidl_parcel_read_i32(&in, &sid);
            dijun_aidl_parcel_read_i64(&in, &bid);
            dijun_aidl_parcel_end_read_parcelable(&in, ob_end);
            dijun_aidl_parcel_end_read_parcelable(&in, rend);

            /* Write pattern into first allocated slot and emit SHUTTER + CAPTURE_RESULT */
            pthread_mutex_lock(&m->mu);
            m->last_req_meta.assign(meta_raw, meta_raw + meta_len);
            if (!m->alloc_slots.empty()) {
                const uint32_t si = m->cached_slot_idx % static_cast<uint32_t>(m->alloc_slots.size());
                m->cached_slot_idx++;
                const MockAllocSlot &sl = m->alloc_slots[si];
                write_mock_frame_pixels(sl.share_fd, sl.w, sl.h, sl.stride, sl.fmt,
                                        m->pixel_y0, m->pixel_u, m->pixel_v);
            }
            pthread_mutex_unlock(&m->mu);

            /* Notify shutter */
            uint8_t cbuf[512];
            struct dijun_aidl_parcel_buf cp{};
            dijun_aidl_parcel_init(&cp, cbuf, sizeof(cbuf));
            dijun_aidl_parcel_write_interface_token(&cp, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&cp, 1);
            dijun_aidl_parcel_write_i32(&cp, 1);
            dijun_aidl_parcel_write_i32(&cp, 1); /* SHUTTER */
            size_t nsp = 0u;
            dijun_aidl_parcel_begin_parcelable(&cp, &nsp);
            dijun_aidl_parcel_write_i32(&cp, fn);
            dijun_aidl_parcel_write_i64(&cp, 123456789LL);
            dijun_aidl_parcel_write_bool(&cp, false);
            dijun_aidl_parcel_end_parcelable(&cp, nsp);
            (void)m->backend->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_NOTIFY, &cp, nullptr);

            /* CaptureResult */
            uint8_t rbuf[1024];
            struct dijun_aidl_parcel_buf rp{};
            dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));
            dijun_aidl_parcel_write_interface_token(&rp, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&rp, 1);
            dijun_aidl_parcel_write_i32(&rp, 1);
            size_t crsp = 0u;
            dijun_aidl_parcel_begin_parcelable(&rp, &crsp);
            dijun_aidl_parcel_write_i32(&rp, fn);
            dijun_aidl_parcel_write_i64(&rp, 0LL);
            dijun_aidl_parcel_write_i32(&rp, 1);
            size_t mp = 0u;
            dijun_aidl_parcel_begin_parcelable(&rp, &mp);
            dijun_aidl_parcel_write_byte_array(&rp, nullptr, 0u);
            dijun_aidl_parcel_end_parcelable(&rp, mp);
            dijun_aidl_parcel_write_i32(&rp, 1); /* outputBuffers = 1 */
            dijun_aidl_parcel_write_i32(&rp, 1);
            size_t obsp = 0u;
            dijun_aidl_parcel_begin_parcelable(&rp, &obsp);
            dijun_aidl_parcel_write_i32(&rp, sid);
            dijun_aidl_parcel_write_i64(&rp, bid);
            dijun_aidl_parcel_write_i32(&rp, 0); /* buffer null */
            dijun_aidl_parcel_write_i32(&rp, 0); /* status OK */
            dijun_aidl_parcel_write_i32(&rp, 0); /* acquireFence null */
            dijun_aidl_parcel_write_i32(&rp, 0); /* releaseFence null */
            dijun_aidl_parcel_end_parcelable(&rp, obsp);
            dijun_aidl_parcel_write_i32(&rp, 0); /* inputBuffer null */
            dijun_aidl_parcel_write_i32(&rp, 1); /* partialResult */
            dijun_aidl_parcel_write_i32(&rp, 0); /* physicalCameraMetadata */
            dijun_aidl_parcel_end_parcelable(&rp, crsp);
            (void)m->backend->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &rp, nullptr);

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_FLUSH || code == DIJUN_AIDL_TX_SESS_CLOSE) {
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        return -EBADMSG;
    }

    return -EBADMSG;
}

bool sim_libmicamera_is_preview(uint64_t usage, int64_t use_case)
{
    return (use_case == 1LL) || (use_case == 0LL && (usage & 0x900ULL) != 0ULL);
}

void verify_request_metadata_blob(const std::vector<uint8_t> &blob, const char *label)
{
    TCHECK(blob.size() >= sizeof(MetaHdr), label);
    if (blob.size() < sizeof(MetaHdr)) return;

    MetaHdr hdr{};
    memcpy(&hdr, blob.data(), sizeof(hdr));
    TCHECK(hdr.version == 1u, "meta hdr.version == 1");
    TCHECK((hdr.flags & 1u) != 0u, "meta hdr.flags has FLAG_SORTED (1)");
    TCHECK(hdr.entry_count == 16u, "meta entry_count == 16 (9 orig + 7 new 3A defaults)");
    TCHECK(hdr.entries_start == sizeof(MetaHdr), "meta entries_start == 48");
    TCHECK((hdr.data_start & 7u) == 0u, "meta data_start is 8-byte aligned");
    TCHECK(hdr.size == blob.size() && hdr.size <= 768u, "meta size matches blob and fits 768B");
    TCHECK(hdr.entries_start + hdr.entry_count * sizeof(MetaEnt) <= hdr.data_start,
           "meta entries fit before data_start");
    TCHECK(hdr.data_start + hdr.data_count <= hdr.size, "meta data fits in blob");

    /* Strict ascending order + exact type/count + absence of 0x0001000E (EFFECT_MODE) */
    const uint32_t exp_tags[16] = {
        0x00010000u, 0x00010001u, 0x00010002u, 0x00010003u,
        0x00010005u, 0x00010006u, 0x00010007u, 0x00010009u,
        0x0001000Au, 0x0001000Bu, 0x0001000Du, 0x0001000Fu,
        0x00010010u, 0x0001002Fu, 0x00040002u, 0x000D0000u,
    };
    const uint8_t exp_types[16] = {
        0u, 1u, 0u, 0u,
        1u, 0u, 0u, 0u,
        0u, 0u, 0u, 0u,
        0u, 2u, 0u, 1u,
    };
    const uint32_t exp_counts[16] = {
        1u, 1u, 1u, 1u,
        2u, 1u, 1u, 1u,
        1u, 1u, 1u, 1u,
        1u, 1u, 1u, 4u,
    };

    uint32_t prev_tag = 0u;
    bool saw_effect_mode_0x1000e = false;
    for (uint32_t i = 0u; i < hdr.entry_count; ++i) {
        MetaEnt e{};
        memcpy(&e, blob.data() + hdr.entries_start + i * sizeof(MetaEnt), sizeof(e));
        if (i > 0u) {
            TCHECK(e.tag > prev_tag, "meta tags strictly ascending (binary-search invariant)");
        }
        prev_tag = e.tag;
        if (e.tag == 0x0001000Eu) saw_effect_mode_0x1000e = true;
        TCHECK(e.tag == exp_tags[i], "meta tag exact match");
        TCHECK(e.type == exp_types[i], "meta entry type exact match");
        TCHECK(e.count == exp_counts[i], "meta entry count exact match");
        if ((e.type == 1u && e.count * 4u > 4u) || (e.type == 0u && e.count > 4u)) {
            TCHECK((e.data.offset & 7u) == 0u, "meta out-of-line offset is 8-byte aligned");
        }
    }
    TCHECK(!saw_effect_mode_0x1000e, "0x0001000E (effectMode) MUST NOT be emitted as CONTROL_MODE");

    uint8_t u8v = 0xffu;
    int32_t i32v = -99;
    int32_t crop[4]{};
    size_t n = 0u;
    TCHECK(dijun_android_meta_find_u8(blob.data(), blob.size(), 0x0001000Fu, &u8v, 1u, &n) && n == 1u && u8v == 1u,
           "find_u8(0x0001000F CONTROL_MODE) == 1 (AUTO)");
    TCHECK(dijun_android_meta_find_u8(blob.data(), blob.size(), 0x00010000u, &u8v, 1u, &n) && n == 1u && u8v == 3u,
           "find_u8(0x00010000 AE_ANTIBANDING_MODE) == 3 (AUTO)");
    TCHECK(dijun_android_meta_find_i32(blob.data(), blob.size(), 0x00010001u, &i32v, 1u, &n) && n == 1u && i32v == 0,
           "find_i32(0x00010001 AE_EXPOSURE_COMPENSATION) == 0");
    TCHECK(dijun_android_meta_find_u8(blob.data(), blob.size(), 0x00010002u, &u8v, 1u, &n) && n == 1u && u8v == 0u,
           "find_u8(0x00010002 AE_LOCK) == 0");
    TCHECK(dijun_android_meta_find_u8(blob.data(), blob.size(), 0x00010006u, &u8v, 1u, &n) && n == 1u && u8v == 0u,
           "find_u8(0x00010006 AE_PRECAPTURE_TRIGGER) == 0");
    TCHECK(dijun_android_meta_find_u8(blob.data(), blob.size(), 0x00010009u, &u8v, 1u, &n) && n == 1u && u8v == 0u,
           "find_u8(0x00010009 AF_TRIGGER) == 0");
    TCHECK(dijun_android_meta_find_u8(blob.data(), blob.size(), 0x0001000Au, &u8v, 1u, &n) && n == 1u && u8v == 0u,
           "find_u8(0x0001000A AWB_LOCK) == 0");
    TCHECK(dijun_android_meta_find_u8(blob.data(), blob.size(), 0x00010010u, &u8v, 1u, &n) && n == 1u && u8v == 0u,
           "find_u8(0x00010010 SCENE_MODE) == 0");
    TCHECK(dijun_android_meta_find_u8(blob.data(), blob.size(), 0x00040002u, &u8v, 1u, &n) && n == 1u && u8v == 0u,
           "find_u8(0x00040002 FLASH_MODE) == 0");
    TCHECK(dijun_android_meta_find_i32(blob.data(), blob.size(), 0x000D0000u, crop, 4u, &n) &&
           n == 4u && crop[2] > 0 && crop[3] > 0,
           "find_i32(0x000D0000 SCALER_CROP_REGION) valid non-zero dimensions");
}

void run_tests()
{
    MockState mock;
    Os4AidlHalBackend backend;
    mock.backend = &backend;

    struct dijun_aidl_binder_ops bops{};
    bops.open_binder = &mock_open_binder;
    bops.close_binder = &mock_close_binder;
    bops.transact = &mock_transact;
    bops.acquire_handle = &mock_acquire_handle;
    bops.release_handle = &mock_release_handle;
    bops.pump_callbacks = &mock_pump_cb;
    bops.now_us = &mock_now_us;
    struct dijun_aidl_lease_ops lops{};
    lops.request = &mock_lease_req;

    backend.SetTransportOps(&bops, &mock);
    backend.SetLeaseOps(&lops, &mock);

    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);
    int init_rc = backend.Init(&cfg);
    if (init_rc != 0) {
        struct dijun_aidl_backend_diag dd{};
        backend.GetDiag(&dd);
        fprintf(stderr, "backend.Init rc=%d stage=%u(%s) errno=%d reason=%s\n",
                init_rc, dd.fail_stage, dijun_aidl_stage_name(dd.fail_stage), dd.last_errno, dd.reason);
    }
    TCHECK(init_rc == 0, "backend.Init ok");

    struct dijun_aidl_hal_stream_info hinfo[DIJUN_AIDL_MAX_STREAMS];
    size_t hcnt = 0u;

    /* === T3: ConfigureStreams Preview Format Matrix === */
    /* 3A: Rear logical sensor=0 + photo (opMode=0x9002) non-P010 -> format == 0x22, bit 0 isPreview()==true */
    TCHECK(backend.ConfigureStreams(0u, 1920u, 1440u, 35, 0u, 0u, 0, 4096u, 3072u, 1u, false, hinfo, 4u, &hcnt) == 0,
           "T3A rear SAT photo ConfigureStreams ok");
    TCHECK(mock.last_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM, "T3A opMode == 0x9002 (SAT preserved)");
    TCHECK(!mock.last_streams.empty() && mock.last_streams[0].fmt == 0x22 &&
           (mock.last_streams[0].usage & 0x100ULL) != 0ULL &&
           mock.last_streams[0].usage == 0x20103ULL &&
           mock.last_streams[0].use_case == 1LL &&
           sim_libmicamera_is_preview(mock.last_streams[0].usage, mock.last_streams[0].use_case),
           "T3A rear SAT non-P010 preview format==0x22, usage=0x20103, useCase=1, isPreview()==true");

    /* 3B: Rear logical sensor=0 + video (ohos_op_mode=2 -> 0x8004 VIDEO_STD, NEVER 0x9002) non-P010 -> preview format == 0x22 */
    TCHECK(backend.ConfigureStreams(0u, 1920u, 1080u, 35, 1920u, 1080u, 35, 4096u, 3072u, 2u, false, hinfo, 4u, &hcnt) == 0,
           "T3B rear video ConfigureStreams ok");
    TCHECK(mock.last_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD && mock.last_streams[0].fmt == 0x22 && mock.last_streams[0].use_case == 1LL,
           "T3B rear video routes to 0x8004 VIDEO_STD with preview format==0x22");

    /* 3C: Rear logical sensor=0 + video (mode=2 -> 0x8004) + P010 -> 0x8004 allows 0x36 (YCBCR_P010) */
    TCHECK(backend.ConfigureStreams(0u, 1920u, 1080u, 35, 3840u, 2160u, 35, 4096u, 3072u, 2u, true, hinfo, 4u, &hcnt) == 0,
           "T3C rear video 0x8004 P010 ConfigureStreams ok");
    TCHECK(mock.last_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD &&
           mock.last_streams[0].fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010 &&
           mock.last_streams[0].dataspace == DIJUN_HAL_DATASPACE_BT2020_HLG &&
           mock.last_streams[0].dyn_range == 2LL,
           "T3C rear 0x8004 P010 preview stays 0x36 + BT2020_HLG");

    /* 3C2: Rear logical sensor=0 + non-video photo (mode=1 -> 0x9002) + P010=true MUST fall back to SDR 0x22 (NEVER 0x9002+0x36) */
    TCHECK(backend.ConfigureStreams(0u, 1920u, 1440u, 2001, 0u, 0u, 0, 4096u, 3072u, 1u, true, hinfo, 4u, &hcnt) == 0,
           "T3C2 rear SAT photo P010 guard ConfigureStreams ok");
    TCHECK(mock.last_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM &&
           mock.last_streams[0].fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED &&
           mock.last_streams[0].dataspace == DIJUN_HAL_DATASPACE_BT709 &&
           mock.last_streams[0].dyn_range == 1LL,
           "T3C2 rear 0x9002 photo clamps P010=true to SDR 0x22 + BT709");

    /* 3D: Rear logical sensor=0 + HFR slowmo (ohos_op_mode=6 -> 0x800D) non-P010 -> preview format == 0x22 */
    TCHECK(backend.ConfigureStreams(0u, 1920u, 1080u, 35, 1920u, 1080u, 35, 0u, 0u, 6u, false, hinfo, 4u, &hcnt) == 0,
           "T3D rear HFR slowmo ConfigureStreams ok");
    TCHECK(mock.last_op_mode == DIJUN_OS4_OPMODE_HFR_SLOWMO && mock.last_streams[0].fmt == 0x22,
           "T3D HFR slowmo 0x800D preview format==0x22");

    /* 3E: Rear physical wide sensor=4 + video (ohos_op_mode=2 -> 0x8004) non-P010 -> preview format == 0x22 */
    TCHECK(backend.ConfigureStreams(4u, 1920u, 1080u, 35, 1920u, 1080u, 35, 0u, 0u, 2u, false, hinfo, 4u, &hcnt) == 0,
           "T3E rear wide video ConfigureStreams ok");
    TCHECK(mock.last_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD && mock.last_streams[0].fmt == 0x22,
           "T3E video std 0x8004 preview format==0x22");

    /* 3F: Rear physical wide sensor=4 + normal (opMode=0) -> preview format stays 0x23 */
    TCHECK(backend.ConfigureStreams(4u, 1920u, 1440u, 35, 0u, 0u, 0, 4096u, 3072u, 1u, false, hinfo, 4u, &hcnt) == 0,
           "T3F rear wide normal ConfigureStreams ok");
    TCHECK(mock.last_op_mode == 0u && mock.last_streams[0].fmt == 0x23,
           "T3F rear wide opMode==0 preview stays 0x23");

    /* 3G: Front sensor=1 + portrait/photo (opMode=0) -> preview format stays 0x23 */
    TCHECK(backend.ConfigureStreams(1u, 1088u, 1088u, 35, 0u, 0u, 0, 3264u, 2448u, 3u, false, hinfo, 4u, &hcnt) == 0,
           "T3G front portrait ConfigureStreams ok");
    TCHECK(mock.last_op_mode == 0u && mock.last_streams[0].fmt == 0x23 && mock.last_streams[0].use_case == 1LL,
           "T3G front opMode==0 preview stays 0x23");

    /* 3H: Front sensor=1 + hdr_vivid_p010=true -> still non-P010 0x23 */
    TCHECK(backend.ConfigureStreams(1u, 1088u, 1088u, 35, 0u, 0u, 0, 3264u, 2448u, 1u, true, hinfo, 4u, &hcnt) == 0,
           "T3H front P010 guard ConfigureStreams ok");
    TCHECK(mock.last_op_mode == 0u && mock.last_streams[0].fmt == 0x23,
           "T3H front forces non-P010 preview 0x23");

    /* === T2: Request Metadata Binary Verification (Front sensor=1) === */
    const uint32_t w = 160u, h = 120u, stride = 256u;
    const uint32_t fsz = (stride * h * 3u) / 2u;
    int dst_fd = make_memfd("b35_dst", fsz);
    TCHECK(dst_fd >= 0, "create dst memfd ok");
    uint32_t nproc = 0u;
    TCHECK(backend.SubmitCaptureRequest(1u, DIJUN_AIDL_STREAM_PREVIEW, dst_fd, nullptr, &nproc) == 0 && nproc == 1u,
           "T2A front SubmitCaptureRequest ok");
    verify_request_metadata_blob(mock.last_req_meta, "T2A front meta header valid");

    /* === T4A: overrideFormat==0x22 + allocate2 rejects 0x22 -> auto fallback to 0x23 (usage==0x20103) === */
    mock.override_fmt_reply = 0x22;
    mock.override_producer_usage = 0x20103ULL;
    mock.allocator_reject_0x22 = true;
    mock.allocator_emit_zero_base_ifmt = true;
    mock.allocator_emit_nv21_base_ifmt = false;
    mock.pixel_y0 = 0x55u;
    mock.pixel_u = 0x33u;
    mock.pixel_v = 0xCCu;
    TCHECK(backend.ConfigureStreams(0u, w, h, 35, 0u, 0u, 0, 0u, 0u, 1u, false, hinfo, 4u, &hcnt) == 0,
           "T4A rear SAT ConfigureStreams(overrideFormat=0x22) ok");
    bool saw_0x22_try = false, saw_0x23_fallback = false;
    for (const auto &a : mock.alloc_attempts) {
        if (a.fmt == 0x22) saw_0x22_try = true;
        if (a.fmt == 0x23 && a.usage == 0x20103ULL) saw_0x23_fallback = true;
    }
    TCHECK(saw_0x22_try && saw_0x23_fallback,
           "T4A AllocateGrallocSlotIo tried 0x22 first then fell back to 0x23");

    nproc = 0u;
    TCHECK(backend.SubmitCaptureRequest(2u, DIJUN_AIDL_STREAM_PREVIEW, dst_fd, nullptr, &nproc) == 0 && nproc == 1u,
           "T4A rear SAT SubmitCaptureRequest after 0x22->0x23 fallback ok");
    verify_request_metadata_blob(mock.last_req_meta, "T4A rear SAT meta header valid");
    {
        void *mp = mmap(nullptr, fsz, PROT_READ, MAP_SHARED, dst_fd, 0);
        TCHECK(mp != MAP_FAILED, "T4A mmap dst_fd ok");
        if (mp != MAP_FAILED) {
            const auto *px = static_cast<const uint8_t *>(mp);
            TCHECK(px[0] == 0x55u && px[w * 10u + 20u] == static_cast<uint8_t>(0x55u + (10u & 7u)) &&
                   px[w * h] == 0x33u && px[w * h + 1u] == 0xCCu,
                   "T4A fallback 0x23 CopyBack copied YUV pixels cleanly without OOB");
            munmap(mp, fsz);
        }
    }

    /* === T4B: overrideFormat==0 + vendor producer_usage 0x20020103 + all 0x22 rejected -> 3-step fallback to 0x23 === */
    mock.override_fmt_reply = 0; /* MIVI leaves overrideFormat unset -> stays 0x22 */
    mock.override_producer_usage = 0x20020103ULL;
    mock.allocator_reject_0x22 = true;
    mock.allocator_emit_zero_base_ifmt = false;
    mock.allocator_emit_nv21_base_ifmt = false;
    TCHECK(backend.ConfigureStreams(0u, w, h, 35, 0u, 0u, 0, 0u, 0u, 1u, false, hinfo, 4u, &hcnt) == 0,
           "T4B rear SAT ConfigureStreams(overrideFormat=0, vendor usage) ok");
    TCHECK(mock.alloc_attempts.size() >= 3u &&
           mock.alloc_attempts[0].fmt == 0x22 && mock.alloc_attempts[0].usage == 0x20020103ULL &&
           mock.alloc_attempts[1].fmt == 0x22 && mock.alloc_attempts[1].usage == 0x20103ULL &&
           mock.alloc_attempts[2].fmt == 0x23 && mock.alloc_attempts[2].usage == 0x20103ULL,
           "T4B 3-step fallback: (0x22,vendor)->(0x22,0x20103)->(0x23,0x20103)");

    /* === T4C: overrideFormat==0x11 (NV21) preferred directly + VU->UV swap even when stream fmt==0x22 === */
    mock.override_fmt_reply = 0x11;
    mock.override_producer_usage = 0x20103ULL;
    mock.allocator_reject_0x22 = false;
    mock.allocator_emit_zero_base_ifmt = false;
    mock.allocator_emit_nv21_base_ifmt = true;
    mock.pixel_y0 = 0x61u;
    mock.pixel_u = 0x44u;
    mock.pixel_v = 0xB9u;
    TCHECK(backend.ConfigureStreams(0u, w, h, 35, 0u, 0u, 0, 0u, 0u, 1u, false, hinfo, 4u, &hcnt) == 0,
           "T4C rear SAT ConfigureStreams(overrideFormat=0x11 NV21) ok");
    TCHECK(!mock.alloc_attempts.empty() && mock.alloc_attempts[0].fmt == 0x11,
           "T4C AllocateGrallocSlotIo preferred HalStream.overrideFormat=0x11");
    nproc = 0u;
    TCHECK(backend.SubmitCaptureRequest(3u, DIJUN_AIDL_STREAM_PREVIEW, dst_fd, nullptr, &nproc) == 0 && nproc == 1u,
           "T4C SubmitCaptureRequest (hal_format=0, stream fmt=0x22, alloc=0x11 NV21) ok");
    {
        void *mp = mmap(nullptr, fsz, PROT_READ, MAP_SHARED, dst_fd, 0);
        TCHECK(mp != MAP_FAILED, "T4C mmap dst_fd ok");
        if (mp != MAP_FAILED) {
            const auto *px = static_cast<const uint8_t *>(mp);
            TCHECK(px[0] == 0x61u && px[w * 10u + 20u] == static_cast<uint8_t>(0x61u + (10u & 7u)) &&
                   px[w * h] == 0x44u && px[w * h + 1u] == 0xB9u,
                   "T4C CopyBack swapped NV21(VU) -> OHOS NV12(UV) accurately for 0x22 preview stream");
            munmap(mp, fsz);
        }
    }

    /* === T4D: overrideFormat==0x22 succeeds directly with base_ifmt=0x101 (NV21) -> VU->UV swap safe === */
    mock.override_fmt_reply = 0x22;
    mock.allocator_reject_0x22 = false;
    mock.allocator_emit_zero_base_ifmt = false;
    mock.allocator_emit_nv21_base_ifmt = true;
    mock.pixel_y0 = 0x72u;
    mock.pixel_u = 0x28u;
    mock.pixel_v = 0xE1u;
    TCHECK(backend.ConfigureStreams(0u, w, h, 35, 0u, 0u, 0, 0u, 0u, 1u, false, hinfo, 4u, &hcnt) == 0,
           "T4D rear SAT ConfigureStreams(overrideFormat=0x22 direct ok) ok");
    TCHECK(!mock.alloc_attempts.empty() && mock.alloc_attempts[0].fmt == 0x22,
           "T4D allocated directly with 0x22");
    nproc = 0u;
    TCHECK(backend.SubmitCaptureRequest(4u, DIJUN_AIDL_STREAM_PREVIEW, dst_fd, nullptr, &nproc) == 0 && nproc == 1u,
           "T4D SubmitCaptureRequest ok");
    {
        void *mp = mmap(nullptr, fsz, PROT_READ, MAP_SHARED, dst_fd, 0);
        TCHECK(mp != MAP_FAILED, "T4D mmap dst_fd ok");
        if (mp != MAP_FAILED) {
            const auto *px = static_cast<const uint8_t *>(mp);
            TCHECK(px[0] == 0x72u && px[w * 10u + 20u] == static_cast<uint8_t>(0x72u + (10u & 7u)) &&
                   px[w * h] == 0x28u && px[w * h + 1u] == 0xE1u,
                   "T4D direct 0x22 with NV21 base_ifmt swapped VU->UV cleanly");
            munmap(mp, fsz);
        }
    }

    close(dst_fd);
    backend.Shutdown();
    mock.ClearAllocSlots();
}

} // namespace

int main()
{
    signal(SIGPIPE, SIG_IGN);
    const int fd_before = count_open_fds();
    run_tests();
    const int fd_after = count_open_fds();
    const int fd_delta = fd_after - fd_before;
    TCHECK(fd_delta == 0, "GLOBAL zero FD leak (fd_delta == 0)");
    printf("TEST_B000035_D1_CAM_PREVIEW_0X22_AND_CTRL_MODE: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
