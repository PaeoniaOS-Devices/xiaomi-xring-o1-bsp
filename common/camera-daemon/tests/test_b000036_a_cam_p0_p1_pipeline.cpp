// SPDX-License-Identifier: Apache-2.0
/*
 * b000036 Track-A (P0 Still-Capture Crash Root-Cause Fix + P1 30fps N-in-flight Pipeline & Hot-Path)
 * Comprehensive Adversarial Regression Suite (Normal + ASan/UBSan/LSan + TSan, fail=0, fd_delta=0)
 *
 * Covers:
 *   T1 (P0-1a): kBcExitLooper == _IO('c', 13) == 0x630d verified on wire bytes from DefaultCloseBinder.
 *   T2 (P0-1b): CaptureStill 3200ms latency succeeds without timeout or Binder fd close;
 *               timeout policy (preview 3000..4000ms, still >=8000ms, night >=12000ms);
 *               processCaptureRequest timeout preserves live Binder fd (no BR_DEAD_BINDER abort)
 *               and enforces cooldown against 9ms reconnect storms;
 *               InitCoreIo reconnect preserves diag_.transact_timeouts & diag_.frame_wait_timeouts.
 *   T3 (P0-1c): In-process IBGService/default lookup + tx=2 setEventCallback + local IEventCallback
 *               (INTERFACE/PING/PID/EXT/VERSION=1/HASH/tx=1..5) + dynamic com.xiaomi.sessionparams.processId
 *               in ConfigureStreams sessionParams + streamId=3 4096x3072 YUV capture + graceful fallback.
 *   T4 (P1-3a): 3..4-in-flight preview pipeline (SubmitPreviewRequestAsync + DequeueCompletedFrame),
 *               out-of-order partial meta + strict FIFO buffer delivery, still capture preemption drain,
 *               lens switch & FlushAndCloseSession drain, zero HBM leak, AND dedicated resident
 *               Linux Binder Callback Looper thread wakeup under TSan.
 *   T5 (P1-3b): DefaultTransact first pass with write_rem > 0 strictly sets read_size == 0
 *               and reads reply only after poll(POLLIN) becomes ready (0 EAGAIN).
 *   T6 (P1-3c backend): dijun_swap_vu_to_uv byte-for-byte parity vs dijun_swap_vu_to_uv_scalar
 *               (aligned, unaligned, odd, in-place) + persistent HBM mmap cache reuse & munmap on free.
 *   T7 (P1-3c server): cam_server_core AIDL default Style 0 skips 2.76M-pixel CPU 3D LUT loop;
 *               non-first preview frames apply sparse (every 30 frames) dijun_fnv1a32 checksum.
 *   T8 (P1-3d): dijun_camera_daemon RunSingleProducerLoop emits 1 CAM_LOGW PreviewDiag every 30 frames
 *               with measured fps, mean_y, var_y, and transform.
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
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>

#include "cam_backend_router.h"
#include "cam_client_session.h"
#include "cam_provider_sidecar_ctrl.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"
#include "os4_aidl_hal_backend.h"
#include "cam_hal_types.h"

#include "dijun_camera_daemon.cpp"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

using OHOS::sptr;

namespace {

using namespace OHOS::Camera;
using namespace OHOS::HDI;
using namespace OHOS::HDI::Camera;

int g_pass = 0;
int g_fail = 0;

#define TCHECK(cond, msg) do { \
    if (cond) { \
        ++g_pass; \
    } else { \
        ++g_fail; \
        fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); \
    } \
} while (0)

uint64_t mono_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

int count_open_fds()
{
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) return -1;
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dp)) != nullptr) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') ++cnt;
    }
    closedir(dp);
    return cnt;
}

int make_memfd(const char *name, size_t bytes)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name ? name : "t36", MFD_CLOEXEC));
    if (fd < 0) return -1;
    if (ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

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

static constexpr unsigned long kHostIoctlWriteRead = _IOWR('b', 1, HostBinderWriteRead);
static constexpr uint32_t kHostBcTransaction = static_cast<uint32_t>(_IOW('c', 0, HostBinderTxnData));
static constexpr uint32_t kHostBcReply       = static_cast<uint32_t>(_IOW('c', 1, HostBinderTxnData));
static constexpr uint32_t kHostBcFreeBuffer  = static_cast<uint32_t>(_IOW('c', 3, uint64_t));
static constexpr uint32_t kHostBcIncrefs     = static_cast<uint32_t>(_IOW('c', 4, uint32_t));
static constexpr uint32_t kHostBcAcquire     = static_cast<uint32_t>(_IOW('c', 5, uint32_t));
static constexpr uint32_t kHostBcRelease     = static_cast<uint32_t>(_IOW('c', 6, uint32_t));
static constexpr uint32_t kHostBcDecrefs     = static_cast<uint32_t>(_IOW('c', 7, uint32_t));
static constexpr uint32_t kHostBcEnterLooper = static_cast<uint32_t>(_IO('c', 12));
static constexpr uint32_t kHostBcExitLooper  = static_cast<uint32_t>(_IO('c', 13));
static constexpr uint32_t kHostBrTransaction = static_cast<uint32_t>(_IOR('r', 2, HostBinderTxnData));
static constexpr uint32_t kHostBrReply       = static_cast<uint32_t>(_IOR('r', 3, HostBinderTxnData));

bool read_iface_token(struct dijun_aidl_parcel_buf *p, char *out, size_t cap)
{
    uint32_t u0 = 0u, u1 = 0u, u2 = 0u;
    return dijun_aidl_parcel_read_u32(p, &u0) &&
           dijun_aidl_parcel_read_u32(p, &u1) &&
           dijun_aidl_parcel_read_u32(p, &u2) &&
           dijun_aidl_parcel_read_string16(p, out, cap);
}

void write_camera_meta_parcelable(struct dijun_aidl_parcel_buf *p, const uint8_t *blob, size_t len)
{
    size_t sp = 0u;
    dijun_aidl_parcel_begin_parcelable(p, &sp);
    dijun_aidl_parcel_write_byte_array(p, blob, len);
    dijun_aidl_parcel_end_parcelable(p, sp);
}

void write_capture_result_parcel(
    struct dijun_aidl_parcel_buf *p,
    int32_t frame_number,
    int32_t stream_id,
    int64_t buffer_id,
    bool include_buffer,
    const uint8_t *meta_blob,
    size_t meta_len,
    int32_t partial_result = 1)
{
    dijun_aidl_parcel_write_interface_token(p, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
    dijun_aidl_parcel_write_i32(p, 1); /* 1 CaptureResult */
    dijun_aidl_parcel_write_i32(p, 1); /* non-null */
    size_t rsp = 0u;
    dijun_aidl_parcel_begin_parcelable(p, &rsp);
    dijun_aidl_parcel_write_i32(p, frame_number);
    dijun_aidl_parcel_write_i64(p, 0LL); /* fmqResultSize */
    dijun_aidl_parcel_write_i32(p, 1);
    write_camera_meta_parcelable(p, meta_blob, meta_len);
    if (include_buffer) {
        dijun_aidl_parcel_write_i32(p, 1); /* outputBuffers count = 1 */
        dijun_aidl_parcel_write_i32(p, 1); /* non-null */
        size_t bsp = 0u;
        dijun_aidl_parcel_begin_parcelable(p, &bsp);
        dijun_aidl_parcel_write_i32(p, stream_id);
        dijun_aidl_parcel_write_i64(p, buffer_id);
        dijun_aidl_parcel_write_i32(p, 1); /* empty NativeHandle */
        size_t nhsp = 0u;
        dijun_aidl_parcel_begin_parcelable(p, &nhsp);
        dijun_aidl_parcel_write_i32(p, 0);
        dijun_aidl_parcel_write_i32(p, 0);
        dijun_aidl_parcel_end_parcelable(p, nhsp);
        dijun_aidl_parcel_write_i32(p, 0); /* status = OK */
        dijun_aidl_parcel_write_i32(p, 1); /* acquireFence empty */
        size_t f1 = 0u;
        dijun_aidl_parcel_begin_parcelable(p, &f1);
        dijun_aidl_parcel_write_i32(p, 0);
        dijun_aidl_parcel_write_i32(p, 0);
        dijun_aidl_parcel_end_parcelable(p, f1);
        dijun_aidl_parcel_write_i32(p, 1); /* releaseFence empty */
        size_t f2 = 0u;
        dijun_aidl_parcel_begin_parcelable(p, &f2);
        dijun_aidl_parcel_write_i32(p, 0);
        dijun_aidl_parcel_write_i32(p, 0);
        dijun_aidl_parcel_end_parcelable(p, f2);
        dijun_aidl_parcel_end_parcelable(p, bsp);
    } else {
        dijun_aidl_parcel_write_i32(p, 0); /* 0 outputBuffers (partial meta only) */
    }
    dijun_aidl_parcel_write_i32(p, 0); /* null inputBuffer */
    dijun_aidl_parcel_write_i32(p, partial_result);
    dijun_aidl_parcel_end_parcelable(p, rsp);
}

void write_shutter_parcel(struct dijun_aidl_parcel_buf *p, int32_t frame_number, int64_t ts_ns)
{
    dijun_aidl_parcel_write_interface_token(p, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
    dijun_aidl_parcel_write_i32(p, 1);
    dijun_aidl_parcel_write_i32(p, 1);
    dijun_aidl_parcel_write_i32(p, 1); /* shutter */
    dijun_aidl_parcel_write_i32(p, 1);
    size_t sp = 0u;
    dijun_aidl_parcel_begin_parcelable(p, &sp);
    dijun_aidl_parcel_write_i32(p, frame_number);
    dijun_aidl_parcel_write_i64(p, ts_ns);
    dijun_aidl_parcel_write_i64(p, ts_ns);
    dijun_aidl_parcel_end_parcelable(p, sp);
}

/* ==================== Rich Mock AIDL Peer (Supports IBGService, HBM 6-slot, Deferred/Out-of-order Delivery) ==================== */

struct AllocMem {
    int dmabuf_fd = -1;
    int attr_fd = -1;
    uint32_t w = 0u, h = 0u, stride = 0u, byte_size = 0u;
    int32_t fmt = 0;
};

struct DeferredReq {
    int32_t frame_number = 0;
    int32_t stream_id = 0;
    int64_t buffer_id = 0;
};

struct TrackAMockPeer {
    Os4AidlHalBackend *backend = nullptr;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

    bool expose_bgservice = true;
    bool expose_process_id_vtag = true;
    bool expose_snapshot_vtags = false;
    bool expose_sdk_vtags = false;
    bool expose_heic_vtag = false;
    bool expose_q4_npu_disable_vtags = false;
    bool expose_allocator = true;
    bool hbm_mode = true;
    bool nv21_alloc = false;
    bool defer_preview_delivery = false; /* When true, processCaptureRequest queues request without immediate result */
    bool defer_still_delivery = false;   /* When true, still CaptureRequest parks in WaitForFrameCompletion */
    bool blob_omit_exif = false;
    bool blob_inject_corrupt = false;
    bool yuv_inject_stride_wrap = false;
    uint32_t override_blob_sof_w = 0u;
    uint32_t override_blob_sof_h = 0u;
    uint32_t still_delay_ms = 0u;
    int32_t  mock_jpeg_max_size = 4 * 1024 * 1024; /* 4 MiB default in tests */
    int      inject_flush_rc = 0;
    bool     record_close_trace = false;
    std::vector<std::string> close_trace;

    uint32_t bgservice_set_cb_calls = 0u;
    int32_t  bgservice_client_id_seen = 0;
    bool     session_params_had_process_id = false;
    int32_t  session_params_process_id_val = 0;
    bool     session_params_had_sdk_enabled = false;
    uint8_t  session_params_sdk_enabled_val = 0u;
    bool     session_params_had_heic_enabled = false;
    uint8_t  session_params_heic_enabled_val = 0xffu;
    int32_t  session_params_fps_range[2] = {0, 0};
    bool     session_params_had_fps_range = false;
    bool     session_params_had_mivi_sn_mode = false;
    int32_t  session_params_mivi_sn_mode_val = -1;
    bool     session_params_had_sn_enabled = false;
    uint8_t  session_params_sn_enabled_val = 0xffu;
    bool     session_params_had_sr_enabled = false;
    uint8_t  session_params_sr_enabled_val = 0xffu;
    bool     session_params_had_hdr_raw_enabled = false;
    uint8_t  session_params_hdr_raw_enabled_val = 0xffu;
    uint32_t last_prev_stream_w = 0u;
    uint32_t last_prev_stream_h = 0u;
    uint32_t last_vid_stream_w = 0u;
    uint32_t last_vid_stream_h = 0u;
    int32_t  last_req_fps_range[2] = {0, 0};
    bool     last_req_had_fps_range = false;
    bool     last_req_had_mivi_sn_mode = false;
    int32_t  last_req_mivi_sn_mode_val = -1;
    bool     last_req_had_sn_enabled = false;
    uint8_t  last_req_sn_enabled_val = 0xffu;
    bool     last_req_had_sr_enabled = false;
    uint8_t  last_req_sr_enabled_val = 0xffu;
    bool     last_req_had_hdr_raw_enabled = false;
    uint8_t  last_req_hdr_raw_enabled_val = 0xffu;
    std::vector<int32_t> last_cfg_stream_ids;
    uint32_t configure_calls = 0u;
    bool     reject_0x800d_more_than_2_streams = false;
    bool     session_params_had_is_third_app = false;
    bool     session_params_had_third_jpegr = false;
    bool     last_req_had_sdk_enabled = false;
    uint8_t  last_req_sdk_enabled_val = 0u;
    bool     last_req_had_heic_enabled = false;
    uint8_t  last_req_heic_enabled_val = 0xffu;
    bool     last_req_had_third_party_yuv = false;
    uint8_t  last_req_capture_intent = 0u;
    bool     saw_nonzero_alloc_reserved_size = false;
    uint32_t alloc_calls_total = 0u;
    int32_t  last_still_stream_fmt = 0;
    int32_t  last_still_stream_dataspace = 0;
    int32_t  last_still_stream_buffer_size = 0;
    int32_t  last_still_stream_rotation = -1;
    uint64_t last_still_stream_usage = 0ULL;
    uint32_t last_still_stream_w = 0u;
    uint32_t last_still_stream_h = 0u;
    uint32_t last_blob_alloc_w = 0u;
    uint32_t last_blob_alloc_h = 0u;
    int32_t  last_blob_alloc_fmt = 0;
    uint64_t last_blob_alloc_usage = 0ULL;
    uint8_t  last_req_jpeg_quality = 0u;
    int32_t  last_req_jpeg_orientation = -1;
    uint8_t  last_req_thumb_quality = 0u;
    int32_t  last_req_thumb_size[2] = {-1, -1};
    bool     last_req_had_xiaomi_jpeg_orient = false;
    bool     last_req_had_xiaomi_image_name = false;
    std::vector<uint8_t> last_generated_blob_jpeg;
    uint32_t proc_req_count = 0u;
    uint32_t still_req_count = 0u;
    uint32_t flush_calls = 0u;
    uint32_t close_calls = 0u;

    static constexpr uint32_t kProcessIdTag = 0x80010055u;
    static constexpr uint32_t kXiaomiJpegOrientTag = 0x80020011u;
    static constexpr uint32_t kXiaomiImageNameTag = 0x80020012u;
    static constexpr uint32_t kSdkEnabledTag = 0x802e0000u;
    static constexpr uint32_t kSdkIsThirdAppTag = 0x802e0001u;
    static constexpr uint32_t kSdkThirdJpegrTag = 0x802e0002u;
    static constexpr uint32_t kHeicSnapshotEnabledTag = 0x802f0001u;
    static constexpr uint32_t kMiviSuperNightModeTag = 0x80300001u;
    static constexpr uint32_t kSuperNightEnabledTag = 0x80300002u;
    static constexpr uint32_t kSuperResolutionEnabledTag = 0x80310001u;
    static constexpr uint32_t kHdrSrEnabledTag = 0x80320001u;
    static constexpr uint32_t kHdrRawEnabledTag = 0x80320002u;
    static constexpr uint32_t kHdrEnabledTag = 0x80320003u;
    static constexpr uint32_t kThirdPartyYuvSnapTag = 0x805a0003u;

    std::vector<AllocMem> allocs;
    std::unordered_map<int64_t, size_t> bid_to_alloc; /* maps bufferId -> allocs index */
    std::unordered_map<int, size_t> fd_to_alloc;
    std::vector<DeferredReq> deferred_reqs;

    void Cleanup()
    {
        pthread_mutex_lock(&mu);
        for (auto &a : allocs) {
            if (a.dmabuf_fd >= 0) close(a.dmabuf_fd);
            if (a.attr_fd >= 0) close(a.attr_fd);
        }
        allocs.clear();
        bid_to_alloc.clear();
        fd_to_alloc.clear();
        deferred_reqs.clear();
        pthread_mutex_unlock(&mu);
    }

    static void FillYuvFrame(int fd, uint32_t w, uint32_t h, uint32_t stride, uint32_t byte_size,
                             uint8_t y_base, bool is_nv21)
    {
        if (fd < 0 || byte_size == 0u) return;
        void *mp = mmap(nullptr, byte_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (mp == MAP_FAILED) return;
        auto *p = static_cast<uint8_t *>(mp);
        for (uint32_t y = 0u; y < h; ++y) {
            uint8_t *row = p + static_cast<size_t>(y) * stride;
            for (uint32_t x = 0u; x < w; ++x) {
                row[x] = static_cast<uint8_t>((y_base + ((x + y) & 0x1fu)) & 0xffu);
            }
        }
        const uint32_t uv_h = h / 2u;
        const size_t uv_off = static_cast<size_t>(stride) * h;
        for (uint32_t y = 0u; y < uv_h; ++y) {
            uint8_t *row = p + uv_off + static_cast<size_t>(y) * stride;
            for (uint32_t x = 0u; x + 1u < w; x += 2u) {
                if (is_nv21) {
                    row[x] = 0xA7u;     /* V */
                    row[x + 1u] = 0x52u; /* U */
                } else {
                    row[x] = 0x52u;     /* U */
                    row[x + 1u] = 0xA7u; /* V */
                }
            }
        }
        munmap(mp, byte_size);
    }

    int64_t RequestOneHbmBufferFromClient(int32_t stream_id, size_t *out_alloc_idx)
    {
        if (out_alloc_idx) *out_alloc_idx = SIZE_MAX;
        uint8_t qbuf[256]{}, rbuf[4096]{};
        struct dijun_aidl_parcel_buf qp{}, rp{};
        dijun_aidl_parcel_init(&qp, qbuf, sizeof(qbuf));
        dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));
        dijun_aidl_parcel_write_interface_token(&qp, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&qp, 1); /* 1 BufferRequest */
        dijun_aidl_parcel_write_i32(&qp, 1);
        size_t sp = 0u;
        dijun_aidl_parcel_begin_parcelable(&qp, &sp);
        dijun_aidl_parcel_write_i32(&qp, stream_id);
        dijun_aidl_parcel_write_i32(&qp, 1);
        dijun_aidl_parcel_end_parcelable(&qp, sp);
        dijun_aidl_parcel_write_i32(&qp, 1); /* out hint */

        if (backend->HandleCallbackTransactionForTarget(
                DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_REQ_BUFFERS, &qp, &rp) != 0) {
            return 0LL;
        }
        int32_t exc = 0, serr = 0, st = 0, nret = 0, nn = 0;
        if (!dijun_aidl_parcel_read_status_header(&rp, &exc, &serr) || exc != 0) return 0LL;
        if (!dijun_aidl_parcel_read_i32(&rp, &st) || st != 0) return 0LL;
        if (!dijun_aidl_parcel_read_i32(&rp, &nret) || nret < 1) return 0LL;
        if (!dijun_aidl_parcel_read_i32(&rp, &nn) || nn == 0) return 0LL;
        size_t rend = 0u;
        dijun_aidl_parcel_begin_read_parcelable(&rp, &rend);
        int32_t rsid = 0, unn = 0, utag = 0, bcnt = 0, bnn = 0;
        dijun_aidl_parcel_read_i32(&rp, &rsid);
        dijun_aidl_parcel_read_i32(&rp, &unn);
        dijun_aidl_parcel_read_i32(&rp, &utag);
        if (utag != 1) return 0LL;
        dijun_aidl_parcel_read_i32(&rp, &bcnt);
        if (bcnt < 1) return 0LL;
        dijun_aidl_parcel_read_i32(&rp, &bnn);
        size_t bend = 0u;
        dijun_aidl_parcel_begin_read_parcelable(&rp, &bend);
        int32_t bsid = 0;
        int64_t bid = 0LL;
        dijun_aidl_parcel_read_i32(&rp, &bsid);
        dijun_aidl_parcel_read_i64(&rp, &bid);
        int32_t nh_nn = 0;
        dijun_aidl_parcel_read_i32(&rp, &nh_nn);
        int fds[4]{-1, -1, -1, -1};
        size_t fcnt = 0u;
        int32_t ints[64]{};
        size_t icnt = 0u;
        if (nh_nn) {
            dijun_aidl_parcel_read_native_handle(&rp, fds, 4u, &fcnt, ints, 64u, &icnt);
        }
        dijun_aidl_parcel_end_read_parcelable(&rp, bend);
        dijun_aidl_parcel_end_read_parcelable(&rp, rend);

        pthread_mutex_lock(&mu);
        if (fcnt > 0u && fds[0] >= 0) {
            struct stat st0{};
            if (fstat(fds[0], &st0) == 0) {
                for (size_t i = 0u; i < allocs.size(); ++i) {
                    struct stat st1{};
                    if (allocs[i].dmabuf_fd >= 0 && fstat(allocs[i].dmabuf_fd, &st1) == 0 &&
                        st1.st_ino == st0.st_ino && st1.st_dev == st0.st_dev) {
                        bid_to_alloc[bid] = i;
                        break;
                    }
                }
            }
        }
        auto it = bid_to_alloc.find(bid);
        if (it != bid_to_alloc.end() && out_alloc_idx) {
            *out_alloc_idx = it->second;
        }
        pthread_mutex_unlock(&mu);
        return bid;
    }

    void DeliverFrameToClient(int32_t fn, int32_t sid, int64_t bid, bool include_buf, bool is_nv21)
    {
        if (include_buf) {
            pthread_mutex_lock(&mu);
            auto it = bid_to_alloc.find(bid);
            AllocMem am{};
            bool has_am = false;
            if (it != bid_to_alloc.end() && it->second < allocs.size()) {
                am = allocs[it->second];
                has_am = true;
            }
            pthread_mutex_unlock(&mu);
            if (has_am) {
                if (am.fmt == DIJUN_HAL_PIXEL_FMT_BLOB) {
                    const uint32_t jw = (override_blob_sof_w >= 16u)
                                            ? override_blob_sof_w
                                            : ((last_still_stream_w >= 16u && last_still_stream_w <= 640u) ? last_still_stream_w : 160u);
                    const uint32_t jh = (override_blob_sof_h >= 16u)
                                            ? override_blob_sof_h
                                            : ((last_still_stream_h >= 16u && last_still_stream_h <= 480u) ? last_still_stream_h : 120u);
                    const size_t nv_sz = static_cast<size_t>(jw) * (jh + jh / 2u);
                    std::vector<uint8_t> tmp_nv12(nv_sz, 0u);
                    struct dijun_isp_render_params rp{};
                    rp.sensor_id = 0u;
                    rp.frame_number = static_cast<uint32_t>(fn);
                    rp.width = jw;
                    rp.height = jh;
                    rp.stride = jw;
                    rp.exposure_us = 12000u;
                    rp.iso_gain = 100u;
                    (void)dijun_nv12_fill_isp_frame(tmp_nv12.data(), tmp_nv12.size(), &rp);
                    /* Inject vivid chroma into Cb/Cr so Hald8Color style/monochrome tests can clearly distinguish grading */
                    uint8_t *uvp = tmp_nv12.data() + static_cast<size_t>(jw) * jh;
                    for (uint32_t y = 0u; y < jh / 2u; ++y) {
                        for (uint32_t x = 0u; x + 1u < jw; x += 2u) {
                            uvp[y * jw + x + 0u] = (x < jw / 2u) ? 64u : 196u;
                            uvp[y * jw + x + 1u] = (y < jh / 4u) ? 204u : 72u;
                        }
                    }

                    void *mp = mmap(nullptr, am.byte_size, PROT_READ | PROT_WRITE, MAP_SHARED, am.dmabuf_fd, 0);
                    if (mp != MAP_FAILED) {
                        auto *dst = static_cast<uint8_t *>(mp);
                        memset(dst, 0, am.byte_size);
                        if (blob_inject_corrupt) {
                            /* Corrupt JPEG: SOI present, truncated garbage, no EOI */
                            dst[0] = 0xFFu;
                            dst[1] = 0xD8u;
                            dst[2] = 0xDEu;
                            dst[3] = 0xADu;
                            uint16_t bid_id = DIJUN_CAMERA3_JPEG_BLOB_ID;
                            uint32_t bsz = 128u;
                            memcpy(dst + am.byte_size - 8u, &bid_id, 2u);
                            memcpy(dst + am.byte_size - 4u, &bsz, 4u);
                        } else {
                            size_t jlen = 0u;
                            int enc_rc = 0;
                            if (blob_omit_exif) {
                                enc_rc = dijun_nv12_encode_baseline_jpeg(
                                    tmp_nv12.data(), jw, jh, jw, 92u, dst, am.byte_size - 16u, &jlen);
                                /* Strip APP1 EXIF segment so mock BLOB genuinely lacks EXIF (like stock MIVI) */
                                if (enc_rc == 0 && jlen > 32u) {
                                    size_t p = 2u;
                                    while (p + 4u <= jlen && dst[p] == 0xFFu) {
                                        const size_t ss = p;
                                        while (p < jlen && dst[p] == 0xFFu) ++p;
                                        if (p >= jlen) break;
                                        const uint8_t mk = dst[p++];
                                        if (mk == 0xDAu || mk == 0xD9u) break;
                                        if (p + 2u > jlen) break;
                                        const uint16_t sl = static_cast<uint16_t>((static_cast<uint16_t>(dst[p]) << 8) | dst[p + 1u]);
                                        if (sl < 2u || p + sl > jlen) break;
                                        const size_t se = p + sl;
                                        if (mk == 0xE1u) {
                                            memmove(dst + ss, dst + se, jlen - se);
                                            jlen -= (se - ss);
                                            p = ss;
                                            continue;
                                        }
                                        p = se;
                                    }
                                }
                            } else {
                                struct dijun_jpeg_exif_info ex{};
                                ex.orientation_deg = 90;
                                ex.exposure_us = 12000u;
                                ex.iso_speed = 160u;
                                ex.focal_length_x100 = 670u;
                                ex.focal_35mm = 24u;
                                ex.sensor_id = 0u;
                                enc_rc = dijun_nv12_encode_jpeg_with_exif(
                                    tmp_nv12.data(), jw, jh, jw, 92u, &ex, dst, am.byte_size - 16u, &jlen);
                            }
                            if (enc_rc == 0 && jlen > 0u && jlen <= am.byte_size - 8u) {
                                uint16_t bid_id = DIJUN_CAMERA3_JPEG_BLOB_ID;
                                uint16_t pad = 0u;
                                uint32_t bsz = static_cast<uint32_t>(jlen);
                                memcpy(dst + am.byte_size - 8u, &bid_id, 2u);
                                memcpy(dst + am.byte_size - 6u, &pad, 2u);
                                memcpy(dst + am.byte_size - 4u, &bsz, 4u);
                                pthread_mutex_lock(&mu);
                                last_generated_blob_jpeg.assign(dst, dst + jlen);
                                pthread_mutex_unlock(&mu);
                            }
                        }
                        munmap(mp, am.byte_size);
                    }
                } else if (yuv_inject_stride_wrap && sid == DIJUN_AIDL_STREAM_STILL && am.w > 160u && am.h > 120u) {
                    /* Simulate b000036 copyFromPreviewToEarlyYuv 160->320 stride-wrap corruption */
                    void *mp = mmap(nullptr, am.byte_size, PROT_READ | PROT_WRITE, MAP_SHARED, am.dmabuf_fd, 0);
                    if (mp != MAP_FAILED) {
                        auto *dst = static_cast<uint8_t *>(mp);
                        memset(dst, 0, am.byte_size);
                        const uint32_t pw = 160u, ph = 120u;
                        std::vector<uint8_t> prev_src(static_cast<size_t>(pw) * ph * 4u, 0u);
                        for (size_t idx = 0u; idx < prev_src.size(); ++idx) {
                            prev_src[idx] = static_cast<uint8_t>(20u + ((idx * 37u + (idx / pw) * 19u) % 210u));
                        }
                        for (uint32_t r = 0u; r < am.h; ++r) {
                            const size_t soff = static_cast<size_t>(r) * pw;
                            if (soff + am.w <= prev_src.size()) {
                                memcpy(dst + static_cast<size_t>(r) * am.stride, prev_src.data() + soff, am.w);
                            }
                        }
                        munmap(mp, am.byte_size);
                    }
                } else {
                    const uint8_t y_base = static_cast<uint8_t>(0x30u + (static_cast<uint32_t>(fn) & 0x3fu));
                    FillYuvFrame(am.dmabuf_fd, am.w, am.h, am.stride, am.byte_size, y_base, is_nv21);
                }
            }
        }
        uint8_t mblob[128]{};
        const int64_t ts = 1000000000LL + static_cast<int64_t>(fn) * 33333333LL;
        const int64_t exp_ns = 10000000LL;
        const int32_t iso = 200;
        const uint32_t tags[3] = {
            DIJUN_ANDROID_SENSOR_EXPOSURE_TIME,
            DIJUN_ANDROID_SENSOR_SENSITIVITY,
            DIJUN_ANDROID_SENSOR_TIMESTAMP,
        };
        const uint8_t types[3] = {3u, 1u, 3u};
        const uint32_t counts[3] = {1u, 1u, 1u};
        const void *datas[3] = {&exp_ns, &iso, &ts};
        const size_t mlen = dijun_android_meta_build_simple(mblob, sizeof(mblob), tags, types, counts, datas, 3u);

        uint8_t cb_buf[1024]{}, cb_rep[128]{};
        struct dijun_aidl_parcel_buf cp{}, rp{};
        dijun_aidl_parcel_init(&cp, cb_buf, sizeof(cb_buf));
        dijun_aidl_parcel_init(&rp, cb_rep, sizeof(cb_rep));
        write_capture_result_parcel(&cp, fn, sid, bid, include_buf, mblob, mlen, include_buf ? 2 : 1);
        (void)backend->HandleCallbackTransactionForTarget(
            DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &cp, &rp);
    }

    void DeliverShutterToClient(int32_t fn)
    {
        uint8_t sb[256]{}, rp_b[64]{};
        struct dijun_aidl_parcel_buf sp{}, rp{};
        dijun_aidl_parcel_init(&sp, sb, sizeof(sb));
        dijun_aidl_parcel_init(&rp, rp_b, sizeof(rp_b));
        write_shutter_parcel(&sp, fn, 1000000000LL + static_cast<int64_t>(fn) * 33333333LL);
        (void)backend->HandleCallbackTransactionForTarget(
            DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_NOTIFY, &sp, &rp);
    }
};

struct dijun_aidl_binder_ops make_track_a_mock_ops()
{
    struct dijun_aidl_binder_ops ops{};
    ops.open_binder = [](const char *, void *) -> int { return 0; };
    ops.close_binder = [](void *ctx) {
        auto *m = static_cast<TrackAMockPeer *>(ctx);
        if (m) {
            pthread_mutex_lock(&m->mu);
            if (m->record_close_trace) m->close_trace.emplace_back("CLOSE_BINDER");
            pthread_mutex_unlock(&m->mu);
        }
    };
    ops.acquire_handle = [](uint32_t, void *) -> int { return 0; };
    ops.release_handle = [](uint32_t h, void *ctx) -> int {
        auto *m = static_cast<TrackAMockPeer *>(ctx);
        if (m && (h == 300u || h == 301u)) {
            pthread_mutex_lock(&m->mu);
            if (m->record_close_trace) m->close_trace.emplace_back("RELEASE_SESSION");
            pthread_mutex_unlock(&m->mu);
        }
        return 0;
    };
    ops.pump_callbacks = [](uint32_t, void *) -> int { return 0; };
    ops.now_us = nullptr;
    ops.transact = [](uint32_t handle, uint32_t code, uint32_t,
                      const struct dijun_aidl_parcel_buf *req,
                      struct dijun_aidl_parcel_buf *reply, void *ctx) -> int {
        auto *m = static_cast<TrackAMockPeer *>(ctx);
        struct dijun_aidl_parcel_buf in = *req;
        in.pos = 0u;

        if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
            char tok[128]{}, svc[128]{};
            read_iface_token(&in, tok, sizeof(tok));
            dijun_aidl_parcel_read_string16(&in, svc, sizeof(svc));
            dijun_aidl_parcel_write_i32(reply, 0);
            if (strcmp(svc, DIJUN_AIDL_PROVIDER_SVC_NAME) == 0) {
                dijun_aidl_parcel_write_strong_binder_handle(reply, 100u, DIJUN_AIDL_STABILITY_VINTF);
            } else if (strcmp(svc, DIJUN_AIDL_ALLOCATOR_SVC_NAME) == 0 && m->expose_allocator) {
                dijun_aidl_parcel_write_strong_binder_handle(reply, 140u, DIJUN_AIDL_STABILITY_VINTF);
            } else if (strcmp(svc, DIJUN_AIDL_BGSERVICE_SVC_NAME) == 0 && m->expose_bgservice) {
                dijun_aidl_parcel_write_strong_binder_handle(reply, 150u, DIJUN_AIDL_STABILITY_VINTF);
            } else {
                dijun_aidl_parcel_write_null_strong_binder(reply);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_INTERFACE) {
            if (handle == 140u) {
                dijun_aidl_parcel_write_string16(reply, DIJUN_AIDL_ALLOCATOR_DESCRIPTOR);
                return 0;
            }
            if (handle == 150u) {
                dijun_aidl_parcel_write_string16(reply, DIJUN_AIDL_BGSERVICE_DESCRIPTOR);
                return 0;
            }
            return -ENOENT;
        }
        if (handle == 150u && code == DIJUN_AIDL_TX_BGS_SET_EVENT_CB) {
            char tok[128]{};
            int32_t cid = 0;
            read_iface_token(&in, tok, sizeof(tok));
            dijun_aidl_parcel_read_i32(&in, &cid);
            pthread_mutex_lock(&m->mu);
            ++m->bgservice_set_cb_calls;
            m->bgservice_client_id_seen = cid;
            pthread_mutex_unlock(&m->mu);
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 4242); /* mock server_pid */
            return 0;
        }
        if (handle == 140u && code == DIJUN_AIDL_TX_ALLOC_ALLOCATE2) {
            char tok[128]{};
            read_iface_token(&in, tok, sizeof(tok));
            int32_t bdi_nn = 0;
            dijun_aidl_parcel_read_i32(&in, &bdi_nn);
            size_t bdi_end = 0u;
            dijun_aidl_parcel_begin_read_parcelable(&in, &bdi_end);
            uint8_t name_bytes[128]{};
            size_t nlen = 0u;
            int32_t req_w = 160, req_h = 120, req_layers = 1, fmt = DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
            int64_t req_usage = 0LL, req_res = 0LL;
            dijun_aidl_parcel_read_byte_array(&in, name_bytes, sizeof(name_bytes), &nlen);
            dijun_aidl_parcel_read_i32(&in, &req_w);
            dijun_aidl_parcel_read_i32(&in, &req_h);
            dijun_aidl_parcel_read_i32(&in, &req_layers);
            dijun_aidl_parcel_read_i32(&in, &fmt);
            dijun_aidl_parcel_read_i64(&in, &req_usage);
            dijun_aidl_parcel_read_i64(&in, &req_res);
            dijun_aidl_parcel_end_read_parcelable(&in, bdi_end);

            /* Enforce real stock android.hardware.graphics.allocator-V2-xring.so rule:
             *   if (format == HAL_PIXEL_FORMAT_BLOB && height != 1) -> REJECT! */
            if (fmt == DIJUN_HAL_PIXEL_FMT_BLOB && req_h != 1) {
                dijun_aidl_parcel_write_i32(reply, -8); /* EX_SERVICE_SPECIFIC */
                dijun_aidl_parcel_write_string16(reply, "ERROR: Height for format BLOB must be 1.");
                return 0;
            }
            const bool is_blob = (fmt == DIJUN_HAL_PIXEL_FMT_BLOB);
            uint32_t w = (req_w >= 2) ? static_cast<uint32_t>(req_w) : 160u;
            uint32_t h = (req_h >= 1) ? static_cast<uint32_t>(req_h) : (is_blob ? 1u : 120u);
            if (!is_blob && w > 8192u) w = 160u;
            if (!is_blob && h > 8192u) h = 120u;
            const bool is_16b = (fmt == DIJUN_HAL_PIXEL_FMT_RAW16 || fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010);
            const uint32_t row_b = is_16b ? (w * 2u) : w;
            const uint32_t stride = is_blob ? w : ((row_b + 255u) & ~255u);
            const uint32_t bytes = (is_blob || fmt == DIJUN_HAL_PIXEL_FMT_RAW16)
                                       ? (stride * h)
                                       : ((stride * h * 3u) / 2u);
            const int32_t actual_fmt =
                is_blob ? DIJUN_HAL_PIXEL_FMT_BLOB
                        : ((!is_16b && m->nv21_alloc) ? DIJUN_HAL_PIXEL_FMT_YCRCB_420_SP : fmt);

            int dma_fd = make_memfd("t36_alloc_dma", bytes);
            int attr_fd = make_memfd("t36_alloc_attr", 4096u);
            int ret_dma = fcntl(dma_fd, F_DUPFD_CLOEXEC, 0);
            int ret_attr = fcntl(attr_fd, F_DUPFD_CLOEXEC, 0);

            pthread_mutex_lock(&m->mu);
            ++m->alloc_calls_total;
            if (req_res != 0LL) {
                m->saw_nonzero_alloc_reserved_size = true;
            }
            if (is_blob) {
                m->last_blob_alloc_w = w;
                m->last_blob_alloc_h = h;
                m->last_blob_alloc_fmt = fmt;
                m->last_blob_alloc_usage = static_cast<uint64_t>(req_usage);
            }
            AllocMem am{};
            am.dmabuf_fd = dma_fd;
            am.attr_fd = attr_fd;
            am.w = w;
            am.h = h;
            am.stride = stride;
            am.byte_size = bytes;
            am.fmt = actual_fmt;
            m->allocs.push_back(am);
            pthread_mutex_unlock(&m->mu);

            struct dijun_xring_private_handle xph{};
            dijun_aidl_fill_xring_private_handle(
                &xph, ret_dma, ret_attr, 4096ULL, w, h, stride,
                static_cast<uint32_t>(actual_fmt), bytes);
            int32_t *xi = reinterpret_cast<int32_t *>(&xph.magic);
            xi[11] = 0;
            xi[12] = is_blob ? 0x21
                             : (is_16b ? ((fmt == DIJUN_HAL_PIXEL_FMT_RAW16) ? 0x20 : 0x104)
                                       : (m->nv21_alloc ? 0x101 : 0x100));
            xi[13] = 0x1; /* non-AFBC linear */
            xi[14] = 0;
            xi[15] = static_cast<int32_t>(stride);
            xi[21] = (is_blob || fmt == DIJUN_HAL_PIXEL_FMT_RAW16) ? 0 : static_cast<int32_t>(stride * h);
            xi[22] = (is_blob || fmt == DIJUN_HAL_PIXEL_FMT_RAW16) ? 0 : static_cast<int32_t>(stride);
            xi[35] = static_cast<int32_t>(bytes);

            dijun_aidl_parcel_write_i32(reply, 0); /* AIDL status OK */
            dijun_aidl_parcel_write_i32(reply, 1); /* non-null AllocationResult */
            size_t asp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &asp);
            dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(stride));
            dijun_aidl_parcel_write_i32(reply, 1); /* buffers count = 1 */
            dijun_aidl_parcel_write_i32(reply, 1); /* non-null NativeHandle */
            dijun_aidl_parcel_write_xring_native_handle(reply, &xph);
            dijun_aidl_parcel_end_parcelable(reply, asp);
            /* Note: reply holds ret_dma & ret_attr in reply->fds; AllocateGrallocSlotIo transfers ownership */
            return 0;
        }
        if (handle == 100u && code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
            dijun_aidl_parcel_write_i32(reply, 0);
            int32_t sec_cnt = (m->expose_process_id_vtag ? 1 : 0) +
                              (m->expose_snapshot_vtags ? 2 : 0) +
                              (m->expose_sdk_vtags ? 1 : 0) +
                              (m->expose_heic_vtag ? 1 : 0) +
                              (m->expose_q4_npu_disable_vtags ? 6 : 0);
            dijun_aidl_parcel_write_i32(reply, sec_cnt);
            if (m->expose_process_id_vtag) {
                dijun_aidl_parcel_write_i32(reply, 1); /* non-null */
                size_t ssp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &ssp);
                dijun_aidl_parcel_write_string16(reply, "com.xiaomi.sessionparams");
                dijun_aidl_parcel_write_i32(reply, m->expose_sdk_vtags ? 2 : 1);
                dijun_aidl_parcel_write_i32(reply, 1); /* non-null */
                size_t tsp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &tsp);
                dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(TrackAMockPeer::kProcessIdTag));
                dijun_aidl_parcel_write_string16(reply, "processId");
                dijun_aidl_parcel_write_i32(reply, 1); /* TYPE_INT32 */
                dijun_aidl_parcel_end_parcelable(reply, tsp);
                if (m->expose_sdk_vtags) {
                    dijun_aidl_parcel_write_i32(reply, 1);
                    size_t tsp_y = 0u;
                    dijun_aidl_parcel_begin_parcelable(reply, &tsp_y);
                    dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(TrackAMockPeer::kThirdPartyYuvSnapTag));
                    dijun_aidl_parcel_write_string16(reply, "thirdPartyYUVSnapshot");
                    dijun_aidl_parcel_write_i32(reply, 0); /* TYPE_BYTE */
                    dijun_aidl_parcel_end_parcelable(reply, tsp_y);
                }
                dijun_aidl_parcel_end_parcelable(reply, ssp);
            }
            if (m->expose_sdk_vtags) {
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t ssp_sdk = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &ssp_sdk);
                dijun_aidl_parcel_write_string16(reply, "com.xiaomi.camera.sdk");
                dijun_aidl_parcel_write_i32(reply, 3);
                const uint32_t sdk_ids[3] = {
                    TrackAMockPeer::kSdkEnabledTag,
                    TrackAMockPeer::kSdkIsThirdAppTag,
                    TrackAMockPeer::kSdkThirdJpegrTag,
                };
                const char *sdk_names[3] = {"enabled", "isThirdApp", "thirdJpegrEnabled"};
                for (int si = 0; si < 3; ++si) {
                    dijun_aidl_parcel_write_i32(reply, 1);
                    size_t ts = 0u;
                    dijun_aidl_parcel_begin_parcelable(reply, &ts);
                    dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(sdk_ids[si]));
                    dijun_aidl_parcel_write_string16(reply, sdk_names[si]);
                    dijun_aidl_parcel_write_i32(reply, 0); /* TYPE_BYTE */
                    dijun_aidl_parcel_end_parcelable(reply, ts);
                }
                dijun_aidl_parcel_end_parcelable(reply, ssp_sdk);
            }
            if (m->expose_heic_vtag) {
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t ssp_heic = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &ssp_heic);
                dijun_aidl_parcel_write_string16(reply, "xiaomi.HeicSnapshot");
                dijun_aidl_parcel_write_i32(reply, 1);
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t ts_h = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &ts_h);
                dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(TrackAMockPeer::kHeicSnapshotEnabledTag));
                dijun_aidl_parcel_write_string16(reply, "enabled");
                dijun_aidl_parcel_write_i32(reply, 0); /* TYPE_BYTE */
                dijun_aidl_parcel_end_parcelable(reply, ts_h);
                dijun_aidl_parcel_end_parcelable(reply, ssp_heic);
            }
            if (m->expose_q4_npu_disable_vtags) {
                struct Q4VTagDef { const char *sec; const char *name; uint32_t id; int32_t ty; };
                const Q4VTagDef q4defs[6] = {
                    {"xiaomi.mivi.supernight", "mode", TrackAMockPeer::kMiviSuperNightModeTag, 1},
                    {"xiaomi.supernight", "enabled", TrackAMockPeer::kSuperNightEnabledTag, 0},
                    {"xiaomi.superResolution", "enabled", TrackAMockPeer::kSuperResolutionEnabledTag, 0},
                    {"xiaomi.hdr.sr", "enabled", TrackAMockPeer::kHdrSrEnabledTag, 0},
                    {"xiaomi.hdr.raw", "enabled", TrackAMockPeer::kHdrRawEnabledTag, 0},
                    {"xiaomi.hdr", "enabled", TrackAMockPeer::kHdrEnabledTag, 0},
                };
                for (int qi = 0; qi < 6; ++qi) {
                    dijun_aidl_parcel_write_i32(reply, 1);
                    size_t ssp_q = 0u;
                    dijun_aidl_parcel_begin_parcelable(reply, &ssp_q);
                    dijun_aidl_parcel_write_string16(reply, q4defs[qi].sec);
                    dijun_aidl_parcel_write_i32(reply, 1);
                    dijun_aidl_parcel_write_i32(reply, 1);
                    size_t ts_q = 0u;
                    dijun_aidl_parcel_begin_parcelable(reply, &ts_q);
                    dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(q4defs[qi].id));
                    dijun_aidl_parcel_write_string16(reply, q4defs[qi].name);
                    dijun_aidl_parcel_write_i32(reply, q4defs[qi].ty);
                    dijun_aidl_parcel_end_parcelable(reply, ts_q);
                    dijun_aidl_parcel_end_parcelable(reply, ssp_q);
                }
            }
            if (m->expose_snapshot_vtags) {
                /* Section: xiaomi.jpeg -> orientation (INT32) */
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t ssp1 = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &ssp1);
                dijun_aidl_parcel_write_string16(reply, "xiaomi.jpeg");
                dijun_aidl_parcel_write_i32(reply, 1);
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t tsp1 = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &tsp1);
                dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(TrackAMockPeer::kXiaomiJpegOrientTag));
                dijun_aidl_parcel_write_string16(reply, "orientation");
                dijun_aidl_parcel_write_i32(reply, 1); /* TYPE_INT32 */
                dijun_aidl_parcel_end_parcelable(reply, tsp1);
                dijun_aidl_parcel_end_parcelable(reply, ssp1);

                /* Section: xiaomi.snapshot -> imageName (BYTE) */
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t ssp2 = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &ssp2);
                dijun_aidl_parcel_write_string16(reply, "xiaomi.snapshot");
                dijun_aidl_parcel_write_i32(reply, 1);
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t tsp2 = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &tsp2);
                dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(TrackAMockPeer::kXiaomiImageNameTag));
                dijun_aidl_parcel_write_string16(reply, "imageName");
                dijun_aidl_parcel_write_i32(reply, 0); /* TYPE_BYTE */
                dijun_aidl_parcel_end_parcelable(reply, tsp2);
                dijun_aidl_parcel_end_parcelable(reply, ssp2);
            }
            return 0;
        }
        if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 2);
            dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/0");
            dijun_aidl_parcel_write_string16(reply, "device@1.1/vendor_xring/1");
            return 0;
        }
        if (handle == 100u && code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
            char tok[128]{}, cid[128]{};
            read_iface_token(&in, tok, sizeof(tok));
            dijun_aidl_parcel_read_string16(&in, cid, sizeof(cid));
            const uint32_t dh = (strstr(cid, "/1") != nullptr) ? 201u : 200u;
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_strong_binder_handle(reply, dh, DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        if ((handle == 200u || handle == 201u) && code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
            const bool is_front = (handle == 201u);
            uint8_t mbuf[512]{};
            const uint8_t facing = is_front ? DIJUN_ANDROID_LENS_FACING_FRONT : DIJUN_ANDROID_LENS_FACING_BACK;
            const int32_t orient = is_front ? 270 : 90;
            const uint8_t flash = is_front ? 0u : 1u;
            const float fl = is_front ? 3.50f : 6.72f;
            const uint8_t caps[1] = {DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA};
            const int32_t active[4] = {0, 0, 4096, 3072};
            const uint8_t hbm_ver = m->hbm_mode ? 0u : 1u;
            const uint8_t phys_ids[] = "2\0" "3\0" "4\0";
            const int32_t jpeg_max_sz = m->mock_jpeg_max_size;
            uint32_t tags[10];
            uint8_t types[10];
            uint32_t cnts[10];
            const void *datas[10];
            size_t n = 0u;
            tags[n] = DIJUN_ANDROID_FLASH_INFO_AVAILABLE; types[n] = 0u; cnts[n] = 1u; datas[n] = &flash; ++n;
            tags[n] = DIJUN_ANDROID_JPEG_MAX_SIZE; types[n] = 1u; cnts[n] = 1u; datas[n] = &jpeg_max_sz; ++n;
            tags[n] = DIJUN_ANDROID_LENS_FACING; types[n] = 0u; cnts[n] = 1u; datas[n] = &facing; ++n;
            tags[n] = DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS; types[n] = 2u; cnts[n] = 1u; datas[n] = &fl; ++n;
            if (!is_front) {
                tags[n] = DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES; types[n] = 0u; cnts[n] = 1u; datas[n] = caps; ++n;
            }
            tags[n] = DIJUN_ANDROID_SENSOR_ORIENTATION; types[n] = 1u; cnts[n] = 1u; datas[n] = &orient; ++n;
            tags[n] = DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE; types[n] = 1u; cnts[n] = 4u; datas[n] = active; ++n;
            if (m->hbm_mode) {
                tags[n] = DIJUN_ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION; types[n] = 0u; cnts[n] = 1u; datas[n] = &hbm_ver; ++n;
            }
            if (!is_front) {
                tags[n] = DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS; types[n] = 0u; cnts[n] = sizeof(phys_ids); datas[n] = phys_ids; ++n;
            }
            const size_t mlen = dijun_android_meta_build_simple(mbuf, sizeof(mbuf), tags, types, cnts, datas, n);
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1);
            write_camera_meta_parcelable(reply, mbuf, mlen);
            return 0;
        }
        if ((handle == 200u || handle == 201u) && code == DIJUN_AIDL_TX_DEV_OPEN) {
            const uint32_t sh = (handle == 201u) ? 301u : 300u;
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_strong_binder_handle(reply, sh, DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        if ((handle == 300u || handle == 301u) && code == DIJUN_AIDL_TX_SESS_CONFIGURE) {
            char tok[128]{};
            read_iface_token(&in, tok, sizeof(tok));
            int32_t cfg_nn = 0;
            dijun_aidl_parcel_read_i32(&in, &cfg_nn);
            size_t cfg_end = 0u;
            dijun_aidl_parcel_begin_read_parcelable(&in, &cfg_end);
            int32_t scnt = 0;
            dijun_aidl_parcel_read_i32(&in, &scnt);
            struct ParsedSt { int32_t id; int32_t w; int32_t h; int32_t fmt; };
            std::vector<ParsedSt> sts;
            for (int32_t i = 0; i < scnt; ++i) {
                int32_t snn = 0;
                dijun_aidl_parcel_read_i32(&in, &snn);
                size_t send = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&in, &send);
                int32_t id = 0, stype = 0, w = 0, h = 0, fmt = 0;
                int64_t usage = 0LL;
                int32_t ds = 0, rot = 0, buf_sz = 0;
                char phys_id[32]{};
                dijun_aidl_parcel_read_i32(&in, &id);
                dijun_aidl_parcel_read_i32(&in, &stype);
                dijun_aidl_parcel_read_i32(&in, &w);
                dijun_aidl_parcel_read_i32(&in, &h);
                dijun_aidl_parcel_read_i32(&in, &fmt);
                dijun_aidl_parcel_read_i64(&in, &usage);
                dijun_aidl_parcel_read_i32(&in, &ds);
                dijun_aidl_parcel_read_i32(&in, &rot);
                dijun_aidl_parcel_read_string16(&in, phys_id, sizeof(phys_id));
                dijun_aidl_parcel_read_i32(&in, &buf_sz);
                dijun_aidl_parcel_end_read_parcelable(&in, send);
                sts.push_back({id, w, h, fmt});
                if (id == DIJUN_AIDL_STREAM_PREVIEW) {
                    pthread_mutex_lock(&m->mu);
                    m->last_prev_stream_w = static_cast<uint32_t>(w);
                    m->last_prev_stream_h = static_cast<uint32_t>(h);
                    pthread_mutex_unlock(&m->mu);
                } else if (id == DIJUN_AIDL_STREAM_VIDEO) {
                    pthread_mutex_lock(&m->mu);
                    m->last_vid_stream_w = static_cast<uint32_t>(w);
                    m->last_vid_stream_h = static_cast<uint32_t>(h);
                    pthread_mutex_unlock(&m->mu);
                } else if (id == DIJUN_AIDL_STREAM_STILL) {
                    pthread_mutex_lock(&m->mu);
                    m->last_still_stream_fmt = fmt;
                    m->last_still_stream_dataspace = ds;
                    m->last_still_stream_buffer_size = buf_sz;
                    m->last_still_stream_rotation = rot;
                    m->last_still_stream_usage = static_cast<uint64_t>(usage);
                    m->last_still_stream_w = static_cast<uint32_t>(w);
                    m->last_still_stream_h = static_cast<uint32_t>(h);
                    pthread_mutex_unlock(&m->mu);
                }
            }
            int32_t op_mode = 0, sp_nn = 0;
            dijun_aidl_parcel_read_i32(&in, &op_mode);
            dijun_aidl_parcel_read_i32(&in, &sp_nn);
            pthread_mutex_lock(&m->mu);
            ++m->configure_calls;
            m->last_cfg_stream_ids.clear();
            for (const auto &s_item : sts) {
                m->last_cfg_stream_ids.push_back(s_item.id);
            }
            const bool reject_hfr_3st = m->reject_0x800d_more_than_2_streams &&
                                        op_mode == static_cast<int32_t>(DIJUN_OS4_OPMODE_HFR_SLOWMO) &&
                                        sts.size() > 2u;
            pthread_mutex_unlock(&m->mu);
            if (reject_hfr_3st) {
                dijun_aidl_parcel_write_i32(reply, -8); /* EX_SERVICE_SPECIFIC */
                dijun_aidl_parcel_write_string16(reply, "0x800D_reject_gt_2_streams");
                dijun_aidl_parcel_write_i32(reply, -19 /* ENODEV */);
                return 0;
            }
            if (sp_nn) {
                size_t spend = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&in, &spend);
                uint8_t sp_blob[512]{};
                size_t sp_len = 0u;
                dijun_aidl_parcel_read_byte_array(&in, sp_blob, sizeof(sp_blob), &sp_len);
                dijun_aidl_parcel_end_read_parcelable(&in, spend);
                int32_t pid_val = 0, fps_vals[2] = {0, 0}, sn_mode_val = -1;
                size_t fps_cnt = 0u;
                uint8_t sdk_en_val = 0u, heic_en_val = 0xffu, dummy_u8 = 0u;
                uint8_t sn_en_val = 0xffu, sr_en_val = 0xffu, hdr_raw_val = 0xffu;
                const bool has_fps =
                    dijun_android_meta_find_i32(sp_blob, sp_len, DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE, fps_vals, 2u, &fps_cnt) && fps_cnt >= 2u;
                const bool has_pid =
                    dijun_android_meta_find_i32(sp_blob, sp_len, TrackAMockPeer::kProcessIdTag, &pid_val, 1u, nullptr);
                const bool has_sdk_en =
                    dijun_android_meta_find_u8(sp_blob, sp_len, TrackAMockPeer::kSdkEnabledTag, &sdk_en_val, 1u, nullptr);
                const bool has_heic_en =
                    dijun_android_meta_find_u8(sp_blob, sp_len, TrackAMockPeer::kHeicSnapshotEnabledTag, &heic_en_val, 1u, nullptr);
                const bool has_third_app =
                    dijun_android_meta_find_u8(sp_blob, sp_len, TrackAMockPeer::kSdkIsThirdAppTag, &dummy_u8, 1u, nullptr);
                const bool has_third_jpegr =
                    dijun_android_meta_find_u8(sp_blob, sp_len, TrackAMockPeer::kSdkThirdJpegrTag, &dummy_u8, 1u, nullptr);
                const bool has_sn_mode =
                    dijun_android_meta_find_i32(sp_blob, sp_len, TrackAMockPeer::kMiviSuperNightModeTag, &sn_mode_val, 1u, nullptr);
                const bool has_sn_en =
                    dijun_android_meta_find_u8(sp_blob, sp_len, TrackAMockPeer::kSuperNightEnabledTag, &sn_en_val, 1u, nullptr);
                const bool has_sr_en =
                    dijun_android_meta_find_u8(sp_blob, sp_len, TrackAMockPeer::kSuperResolutionEnabledTag, &sr_en_val, 1u, nullptr);
                const bool has_hdr_raw =
                    dijun_android_meta_find_u8(sp_blob, sp_len, TrackAMockPeer::kHdrRawEnabledTag, &hdr_raw_val, 1u, nullptr);
                pthread_mutex_lock(&m->mu);
                m->session_params_had_fps_range = has_fps;
                m->session_params_fps_range[0] = has_fps ? fps_vals[0] : 0;
                m->session_params_fps_range[1] = has_fps ? fps_vals[1] : 0;
                if (has_pid) {
                    m->session_params_had_process_id = true;
                    m->session_params_process_id_val = pid_val;
                }
                m->session_params_had_sdk_enabled = has_sdk_en;
                m->session_params_sdk_enabled_val = has_sdk_en ? sdk_en_val : 0u;
                m->session_params_had_heic_enabled = has_heic_en;
                m->session_params_heic_enabled_val = has_heic_en ? heic_en_val : 0xffu;
                m->session_params_had_is_third_app = has_third_app;
                m->session_params_had_third_jpegr = has_third_jpegr;
                m->session_params_had_mivi_sn_mode = has_sn_mode;
                m->session_params_mivi_sn_mode_val = has_sn_mode ? sn_mode_val : -1;
                m->session_params_had_sn_enabled = has_sn_en;
                m->session_params_sn_enabled_val = has_sn_en ? sn_en_val : 0xffu;
                m->session_params_had_sr_enabled = has_sr_en;
                m->session_params_sr_enabled_val = has_sr_en ? sr_en_val : 0xffu;
                m->session_params_had_hdr_raw_enabled = has_hdr_raw;
                m->session_params_hdr_raw_enabled_val = has_hdr_raw ? hdr_raw_val : 0xffu;
                pthread_mutex_unlock(&m->mu);
            }
            dijun_aidl_parcel_end_read_parcelable(&in, cfg_end);

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(sts.size()));
            for (const auto &s : sts) {
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t hsp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &hsp);
                dijun_aidl_parcel_write_i32(reply, s.id);
                dijun_aidl_parcel_write_i32(reply, (s.fmt == DIJUN_HAL_PIXEL_FMT_IMPL_DEFINED)
                                                       ? DIJUN_HAL_PIXEL_FMT_YCBCR_420_888
                                                       : s.fmt);
                dijun_aidl_parcel_write_i64(reply, 0x20103LL);
                dijun_aidl_parcel_write_i64(reply, 0LL);
                dijun_aidl_parcel_write_i32(reply, (s.id == DIJUN_AIDL_STREAM_PREVIEW) ? 6 : 2);
                dijun_aidl_parcel_write_i32(reply, (s.fmt == DIJUN_HAL_PIXEL_FMT_BLOB)
                                                       ? DIJUN_HAL_DATASPACE_JFIF
                                                       : DIJUN_HAL_DATASPACE_BT709);
                dijun_aidl_parcel_write_string16(reply, "");
                dijun_aidl_parcel_write_bool(reply, false);
                dijun_aidl_parcel_end_parcelable(reply, hsp);
            }
            return 0;
        }
        if ((handle == 300u || handle == 301u) && code == DIJUN_AIDL_TX_SESS_PROC_REQ) {
            char tok[128]{};
            read_iface_token(&in, tok, sizeof(tok));
            int32_t rcnt = 0, rnn = 0, fn = 0;
            int64_t fmq = 0;
            dijun_aidl_parcel_read_i32(&in, &rcnt);
            dijun_aidl_parcel_read_i32(&in, &rnn);
            size_t rend = 0u;
            dijun_aidl_parcel_begin_read_parcelable(&in, &rend);
            dijun_aidl_parcel_read_i32(&in, &fn);
            dijun_aidl_parcel_read_i64(&in, &fmq);
            int32_t mnn = 0;
            uint8_t req_meta[2048]{};
            size_t req_meta_len = 0u;
            dijun_aidl_parcel_read_i32(&in, &mnn);
            if (mnn) {
                size_t mend = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&in, &mend);
                dijun_aidl_parcel_read_byte_array(&in, req_meta, sizeof(req_meta), &req_meta_len);
                dijun_aidl_parcel_end_read_parcelable(&in, mend);
            }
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

            pthread_mutex_lock(&m->mu);
            ++m->proc_req_count;
            if (req_meta_len >= 16u) {
                int32_t rfps[2] = {0, 0};
                size_t rfps_n = 0u;
                m->last_req_had_fps_range =
                    dijun_android_meta_find_i32(req_meta, req_meta_len, DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE, rfps, 2u, &rfps_n) && rfps_n >= 2u;
                if (m->last_req_had_fps_range) {
                    m->last_req_fps_range[0] = rfps[0];
                    m->last_req_fps_range[1] = rfps[1];
                }
            }
            if (sid == DIJUN_AIDL_STREAM_STILL) {
                ++m->still_req_count;
                if (req_meta_len >= 16u) {
                    uint8_t jq = 0u, tq = 0u, req_sdk_en = 0u, req_heic_en = 0xffu, req_tp_yuv = 0u, req_intent = 0u;
                    uint8_t req_sr_en = 0xffu, req_hdr_raw = 0xffu, req_sn_en = 0xffu;
                    int32_t jo = -1, ts[2] = {-1, -1}, xjo = -1, req_sn_mode = -1;
                    uint8_t xin[48]{};
                    size_t n = 0u;
                    if (dijun_android_meta_find_u8(req_meta, req_meta_len, DIJUN_ANDROID_CONTROL_CAPTURE_INTENT, &req_intent, 1u, nullptr)) {
                        m->last_req_capture_intent = req_intent;
                    }
                    if (dijun_android_meta_find_u8(req_meta, req_meta_len, DIJUN_ANDROID_JPEG_QUALITY, &jq, 1u, nullptr)) {
                        m->last_req_jpeg_quality = jq;
                    }
                    if (dijun_android_meta_find_i32(req_meta, req_meta_len, DIJUN_ANDROID_JPEG_ORIENTATION, &jo, 1u, nullptr)) {
                        m->last_req_jpeg_orientation = jo;
                    }
                    if (dijun_android_meta_find_u8(req_meta, req_meta_len, DIJUN_ANDROID_JPEG_THUMBNAIL_QUALITY, &tq, 1u, nullptr)) {
                        m->last_req_thumb_quality = tq;
                    }
                    if (dijun_android_meta_find_i32(req_meta, req_meta_len, DIJUN_ANDROID_JPEG_THUMBNAIL_SIZE, ts, 2u, &n) && n >= 2u) {
                        m->last_req_thumb_size[0] = ts[0];
                        m->last_req_thumb_size[1] = ts[1];
                    }
                    m->last_req_had_xiaomi_jpeg_orient =
                        dijun_android_meta_find_i32(req_meta, req_meta_len, TrackAMockPeer::kXiaomiJpegOrientTag, &xjo, 1u, nullptr);
                    m->last_req_had_xiaomi_image_name =
                        dijun_android_meta_find_u8(req_meta, req_meta_len, TrackAMockPeer::kXiaomiImageNameTag, xin, sizeof(xin), nullptr);
                    m->last_req_had_sdk_enabled =
                        dijun_android_meta_find_u8(req_meta, req_meta_len, TrackAMockPeer::kSdkEnabledTag, &req_sdk_en, 1u, nullptr);
                    m->last_req_sdk_enabled_val = m->last_req_had_sdk_enabled ? req_sdk_en : 0u;
                    m->last_req_had_heic_enabled =
                        dijun_android_meta_find_u8(req_meta, req_meta_len, TrackAMockPeer::kHeicSnapshotEnabledTag, &req_heic_en, 1u, nullptr);
                    m->last_req_heic_enabled_val = m->last_req_had_heic_enabled ? req_heic_en : 0xffu;
                    m->last_req_had_third_party_yuv =
                        dijun_android_meta_find_u8(req_meta, req_meta_len, TrackAMockPeer::kThirdPartyYuvSnapTag, &req_tp_yuv, 1u, nullptr);
                    m->last_req_had_mivi_sn_mode =
                        dijun_android_meta_find_i32(req_meta, req_meta_len, TrackAMockPeer::kMiviSuperNightModeTag, &req_sn_mode, 1u, nullptr);
                    m->last_req_mivi_sn_mode_val = m->last_req_had_mivi_sn_mode ? req_sn_mode : -1;
                    m->last_req_had_sn_enabled =
                        dijun_android_meta_find_u8(req_meta, req_meta_len, TrackAMockPeer::kSuperNightEnabledTag, &req_sn_en, 1u, nullptr);
                    m->last_req_sn_enabled_val = m->last_req_had_sn_enabled ? req_sn_en : 0xffu;
                    m->last_req_had_sr_enabled =
                        dijun_android_meta_find_u8(req_meta, req_meta_len, TrackAMockPeer::kSuperResolutionEnabledTag, &req_sr_en, 1u, nullptr);
                    m->last_req_sr_enabled_val = m->last_req_had_sr_enabled ? req_sr_en : 0xffu;
                    m->last_req_had_hdr_raw_enabled =
                        dijun_android_meta_find_u8(req_meta, req_meta_len, TrackAMockPeer::kHdrRawEnabledTag, &req_hdr_raw, 1u, nullptr);
                    m->last_req_hdr_raw_enabled_val = m->last_req_had_hdr_raw_enabled ? req_hdr_raw : 0xffu;
                }
            }
            const bool defer_prev = m->defer_preview_delivery && (sid == DIJUN_AIDL_STREAM_PREVIEW);
            const bool defer_still = m->defer_still_delivery && (sid == DIJUN_AIDL_STREAM_STILL);
            const bool is_nv21 = m->nv21_alloc;
            const uint32_t sdelay = (sid == DIJUN_AIDL_STREAM_STILL) ? m->still_delay_ms : 0u;
            pthread_mutex_unlock(&m->mu);

            if (sdelay > 0u) {
                usleep(sdelay * 1000u);
            }

            if (defer_still) {
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, 1); /* 1 request accepted; callback intentionally withheld */
                return 0;
            }

            if (bid == 0LL) {
                size_t aidx = SIZE_MAX;
                bid = m->RequestOneHbmBufferFromClient(sid, &aidx);
            }
            if (defer_prev) {
                pthread_mutex_lock(&m->mu);
                m->deferred_reqs.push_back({fn, sid, bid});
                pthread_mutex_unlock(&m->mu);
            } else {
                m->DeliverShutterToClient(fn);
                m->DeliverFrameToClient(fn, sid, bid, true, is_nv21);
            }

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1);
            return 0;
        }
        if ((handle == 300u || handle == 301u) && code == DIJUN_AIDL_TX_SESS_FLUSH) {
            int frc = 0;
            pthread_mutex_lock(&m->mu);
            ++m->flush_calls;
            if (m->record_close_trace) m->close_trace.emplace_back("FLUSH");
            frc = m->inject_flush_rc;
            pthread_mutex_unlock(&m->mu);
            if (frc != 0) {
                return frc;
            }
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        if ((handle == 300u || handle == 301u) && code == DIJUN_AIDL_TX_SESS_CLOSE) {
            pthread_mutex_lock(&m->mu);
            ++m->close_calls;
            if (m->record_close_trace) m->close_trace.emplace_back("CLOSE");
            pthread_mutex_unlock(&m->mu);
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        return -ENOSYS;
    };
    return ops;
}

struct dijun_aidl_lease_ops make_ok_lease_ops()
{
    struct dijun_aidl_lease_ops lops{};
    lops.request = [](const char *, const char *, char *rb, size_t rcap, uint32_t, void *) -> int {
        snprintf(rb, rcap, "OK LEASE=7 PID=777");
        return 0;
    };
    return lops;
}

/* ==================== T1: P0-1a kBcExitLooper == 0x630d ==================== */

void run_t1_bc_exit_looper()
{
    printf("=== [T1] P0-1a BC_EXIT_LOOPER == _IO('c', 13) == 0x630d ===\n");
    static_assert(DIJUN_AIDL_BC_EXIT_LOOPER == 0x630du, "DIJUN_AIDL_BC_EXIT_LOOPER must be 0x630d");
    TCHECK(DIJUN_AIDL_BC_EXIT_LOOPER == static_cast<uint32_t>(_IO('c', 13)),
           "T1 DIJUN_AIDL_BC_EXIT_LOOPER == _IO('c', 13) == 0x630d");

    struct CapCtx {
        std::atomic<uint32_t> exit_cmd{0u};
        std::atomic<int> exit_hits{0};
    } cap{};
    auto hook = [](int, unsigned long req, void *arg, void *ctx) -> int {
        auto *c = static_cast<CapCtx *>(ctx);
        if (req != kHostIoctlWriteRead || !arg) return 0;
        auto *bwr = static_cast<HostBinderWriteRead *>(arg);
        if (bwr->write_size == 4u && bwr->write_buffer != 0u) {
            uint32_t cmd = 0u;
            memcpy(&cmd, reinterpret_cast<const void *>(static_cast<uintptr_t>(bwr->write_buffer)), 4u);
            if (cmd != kHostBcEnterLooper) {
                c->exit_cmd.store(cmd, std::memory_order_release);
                c->exit_hits.fetch_add(1, std::memory_order_acq_rel);
            }
        }
        bwr->write_consumed = bwr->write_size;
        return 0;
    };
    Os4AidlHalBackend::SetHostBinderIoctlHook(hook, &cap);
    int pfd[2] = {-1, -1};
    TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T1 pipe2 ok");
    Os4AidlHalBackend b;
    TCHECK(b.AttachHostBinderFdForTest(pfd[0], true) == 0, "T1 attach binder fd ok");
    b.InvokeDefaultCloseBinderForTest();
    close(pfd[1]);
    Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);

    TCHECK(cap.exit_hits.load() == 1 && cap.exit_cmd.load() == 0x630du,
           "T1 DefaultCloseBinder wrote exact wire command 0x0000630d (BC_EXIT_LOOPER)");
}

/* ==================== T2: P0-1b Still 3200ms Non-Timeout, Fd Preserved, Counter Preserved ==================== */

void run_t2_still_timeout_and_fd_preservation()
{
    printf("=== [T2] P0-1b Still 3200ms No-Timeout, Policy Alignment, Fd Preserved & Counter Retention ===\n");

    /* T2a: Policy matrix check */
    {
        Os4AidlHalBackend b;
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        b.ConfigureStandby(&cfg);
        const uint32_t prev_to = b.ResolveTransactTimeoutMsForTest(DIJUN_AIDL_TX_SESS_PROC_REQ, 0u);
        const uint32_t still_to = b.ResolveTransactTimeoutMsForTest(DIJUN_AIDL_TX_SESS_PROC_REQ, DIJUN_AIDL_DEFAULT_STILL_TIMEOUT_MS);
        const uint32_t night_to = b.ResolveTransactTimeoutMsForTest(DIJUN_AIDL_TX_SESS_PROC_REQ, DIJUN_AIDL_DEFAULT_NIGHT_STILL_TIMEOUT_MS);
        TCHECK(prev_to >= 3000u && prev_to <= 4000u, "T2a preview PROC_REQ default timeout in [3000, 4000]ms");
        TCHECK(still_to >= 8000u, "T2a still override timeout >= 8000ms");
        TCHECK(night_to >= 12000u, "T2a night override timeout >= 12000ms");
    }

    /* T2b: Real DefaultTransact CaptureStill with 3200ms blocking delay succeeds without timeout or Binder disconnect! */
    {
        struct SlowStillCtx {
            Os4AidlHalBackend *b = nullptr;
            int wake_wfd = -1;
            int caller_mfd = -1;
            uint32_t w = 320u, h = 240u, stride = 512u, bytes = 0u;
            uint8_t rep_ok[32]{};
            size_t rep_ok_sz = 0u;
            uint8_t rep_prov[128]{}; size_t rep_prov_sz = 0u; uint64_t rep_prov_off[1]{};
            uint8_t rep_vtags[16]{}; size_t rep_vtags_sz = 0u;
            uint8_t rep_ids[128]{}; size_t rep_ids_sz = 0u;
            uint8_t rep_dev[128]{}; size_t rep_dev_sz = 0u; uint64_t rep_dev_off[1]{};
            uint8_t rep_chars[512]{}; size_t rep_chars_sz = 0u;
            uint8_t rep_sess[128]{}; size_t rep_sess_sz = 0u; uint64_t rep_sess_off[1]{};
            uint8_t rep_cfg[256]{}; size_t rep_cfg_sz = 0u;
            uint8_t rep_proc[32]{}; size_t rep_proc_sz = 0u;
            uint8_t cb_res[512]{}; size_t cb_res_sz = 0u;

            pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
            bool has_pending = false;
            uint32_t pend_h = 0u;
            uint32_t pend_c = 0u;
            int32_t pend_fn = 1;
            int64_t pend_bid = 1LL;
            pthread_t delay_thr{};
            bool delay_thr_started = false;
        } sctx{};

        sctx.bytes = (sctx.stride * sctx.h * 3u) / 2u;
        sctx.caller_mfd = make_memfd("t2b_still_mfd", sctx.bytes);
        TCHECK(sctx.caller_mfd >= 0, "T2b caller memfd ok");

        struct dijun_aidl_parcel_buf tmp{};
        dijun_aidl_parcel_init(&tmp, sctx.rep_prov, sizeof(sctx.rep_prov));
        dijun_aidl_parcel_write_i32(&tmp, 0);
        dijun_aidl_parcel_write_strong_binder_handle(&tmp, 100u, DIJUN_AIDL_STABILITY_VINTF);
        sctx.rep_prov_sz = tmp.size; sctx.rep_prov_off[0] = tmp.offsets[0];

        dijun_aidl_parcel_init(&tmp, sctx.rep_ok, sizeof(sctx.rep_ok));
        dijun_aidl_parcel_write_i32(&tmp, 0);
        sctx.rep_ok_sz = tmp.size;

        dijun_aidl_parcel_init(&tmp, sctx.rep_vtags, sizeof(sctx.rep_vtags));
        dijun_aidl_parcel_write_i32(&tmp, 0);
        dijun_aidl_parcel_write_i32(&tmp, 0);
        sctx.rep_vtags_sz = tmp.size;

        dijun_aidl_parcel_init(&tmp, sctx.rep_ids, sizeof(sctx.rep_ids));
        dijun_aidl_parcel_write_i32(&tmp, 0);
        dijun_aidl_parcel_write_i32(&tmp, 1);
        dijun_aidl_parcel_write_string16(&tmp, "device@1.1/vendor_xring/0");
        sctx.rep_ids_sz = tmp.size;

        dijun_aidl_parcel_init(&tmp, sctx.rep_dev, sizeof(sctx.rep_dev));
        dijun_aidl_parcel_write_i32(&tmp, 0);
        dijun_aidl_parcel_write_strong_binder_handle(&tmp, 200u, DIJUN_AIDL_STABILITY_VINTF);
        sctx.rep_dev_sz = tmp.size; sctx.rep_dev_off[0] = tmp.offsets[0];

        uint8_t mb[256]{};
        const uint8_t fac = DIJUN_ANDROID_LENS_FACING_BACK, fls = 1u;
        const int32_t ori = 90, act[4] = {0, 0, 4096, 3072};
        const float fl = 6.72f;
        const uint32_t ctags[5] = {
            DIJUN_ANDROID_FLASH_INFO_AVAILABLE, DIJUN_ANDROID_LENS_FACING,
            DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS, DIJUN_ANDROID_SENSOR_ORIENTATION,
            DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE,
        };
        const uint8_t ctypes[5] = {0u, 0u, 2u, 1u, 1u};
        const uint32_t ccnts[5] = {1u, 1u, 1u, 1u, 4u};
        const void *cdatas[5] = {&fls, &fac, &fl, &ori, act};
        const size_t mlen = dijun_android_meta_build_simple(mb, sizeof(mb), ctags, ctypes, ccnts, cdatas, 5u);
        dijun_aidl_parcel_init(&tmp, sctx.rep_chars, sizeof(sctx.rep_chars));
        dijun_aidl_parcel_write_i32(&tmp, 0);
        dijun_aidl_parcel_write_i32(&tmp, 1);
        write_camera_meta_parcelable(&tmp, mb, mlen);
        sctx.rep_chars_sz = tmp.size;

        dijun_aidl_parcel_init(&tmp, sctx.rep_sess, sizeof(sctx.rep_sess));
        dijun_aidl_parcel_write_i32(&tmp, 0);
        dijun_aidl_parcel_write_strong_binder_handle(&tmp, 300u, DIJUN_AIDL_STABILITY_VINTF);
        sctx.rep_sess_sz = tmp.size; sctx.rep_sess_off[0] = tmp.offsets[0];

        dijun_aidl_parcel_init(&tmp, sctx.rep_cfg, sizeof(sctx.rep_cfg));
        dijun_aidl_parcel_write_i32(&tmp, 0);
        dijun_aidl_parcel_write_i32(&tmp, 2);
        for (int sid_i = 0; sid_i < 2; ++sid_i) {
            dijun_aidl_parcel_write_i32(&tmp, 1);
            size_t hsp = 0u;
            dijun_aidl_parcel_begin_parcelable(&tmp, &hsp);
            dijun_aidl_parcel_write_i32(&tmp, sid_i == 0 ? DIJUN_AIDL_STREAM_PREVIEW : DIJUN_AIDL_STREAM_STILL);
            dijun_aidl_parcel_write_i32(&tmp, sid_i == 0 ? DIJUN_HAL_PIXEL_FMT_YCBCR_420_888 : DIJUN_HAL_PIXEL_FMT_BLOB);
            dijun_aidl_parcel_write_i64(&tmp, 0x20103LL);
            dijun_aidl_parcel_write_i64(&tmp, 0LL);
            dijun_aidl_parcel_write_i32(&tmp, 2);
            dijun_aidl_parcel_write_i32(&tmp, sid_i == 0 ? DIJUN_HAL_DATASPACE_BT709 : DIJUN_HAL_DATASPACE_JFIF);
            dijun_aidl_parcel_write_string16(&tmp, "");
            dijun_aidl_parcel_write_bool(&tmp, false);
            dijun_aidl_parcel_end_parcelable(&tmp, hsp);
        }
        sctx.rep_cfg_sz = tmp.size;

        dijun_aidl_parcel_init(&tmp, sctx.rep_proc, sizeof(sctx.rep_proc));
        dijun_aidl_parcel_write_i32(&tmp, 0);
        dijun_aidl_parcel_write_i32(&tmp, 1);
        sctx.rep_proc_sz = tmp.size;

        auto slow_ioctl = [](int fd, unsigned long req, void *arg, void *ctx) -> int {
            auto *st = static_cast<SlowStillCtx *>(ctx);
            if (req != kHostIoctlWriteRead || !arg) return 0;
            auto *bwr = static_cast<HostBinderWriteRead *>(arg);
            bwr->write_consumed = 0u;
            bwr->read_consumed = 0u;
            if (bwr->write_size > 0u && bwr->write_buffer != 0u) {
                const auto *wb = reinterpret_cast<const uint8_t *>(static_cast<uintptr_t>(bwr->write_buffer));
                size_t pos = 0u;
                while (pos + 4u <= static_cast<size_t>(bwr->write_size)) {
                    uint32_t cmd = 0u;
                    memcpy(&cmd, wb + pos, 4u);
                    pos += 4u;
                    if (cmd == kHostBcTransaction && pos + sizeof(HostBinderTxnData) <= static_cast<size_t>(bwr->write_size)) {
                        HostBinderTxnData tx{};
                        memcpy(&tx, wb + pos, sizeof(tx));
                        pos += sizeof(tx);
                        const uint32_t th = static_cast<uint32_t>(tx.target_ptr & 0xffffffffULL);
                        const uint32_t tc = tx.code;
                        pthread_mutex_lock(&st->mu);
                        st->has_pending = true;
                        st->pend_h = th;
                        st->pend_c = tc;
                        pthread_mutex_unlock(&st->mu);
                        if (th == 300u && tc == DIJUN_AIDL_TX_SESS_PROC_REQ) {
                            /* Simulate 3200ms MIVI still capture pipeline (exceeds old 2500ms hard limit!) */
                            pthread_create(&st->delay_thr, nullptr, [](void *p) -> void * {
                                auto *s = static_cast<SlowStillCtx *>(p);
                                usleep(3200000u);
                                std::vector<uint8_t> tmp_nv12(static_cast<size_t>(s->w) * (s->h + s->h / 2u), 0x64u);
                                void *mp = mmap(nullptr, s->bytes, PROT_READ | PROT_WRITE, MAP_SHARED, s->caller_mfd, 0);
                                if (mp != MAP_FAILED) {
                                    auto *dst = static_cast<uint8_t *>(mp);
                                    memset(dst, 0, s->bytes);
                                    size_t jlen = 0u;
                                    if (dijun_nv12_encode_baseline_jpeg(
                                            tmp_nv12.data(), s->w, s->h, s->w, 90u, dst, s->bytes - 16u, &jlen) == 0 &&
                                        jlen > 0u && jlen <= s->bytes - 8u) {
                                        uint16_t bid_id = DIJUN_CAMERA3_JPEG_BLOB_ID;
                                        uint32_t bsz = static_cast<uint32_t>(jlen);
                                        memcpy(dst + s->bytes - 8u, &bid_id, 2u);
                                        memcpy(dst + s->bytes - 4u, &bsz, 4u);
                                    }
                                    munmap(mp, s->bytes);
                                }
                                struct dijun_aidl_parcel_buf cp{};
                                dijun_aidl_parcel_init(&cp, s->cb_res, sizeof(s->cb_res));
                                write_capture_result_parcel(&cp, 77, DIJUN_AIDL_STREAM_STILL, 1LL, true, nullptr, 0u, 1);
                                s->cb_res_sz = cp.size;
                                uint8_t wb1 = 1u;
                                (void)write(s->wake_wfd, &wb1, 1u);
                                return nullptr;
                            }, st);
                            st->delay_thr_started = true;
                        } else {
                            uint8_t wb1 = 1u;
                            (void)write(st->wake_wfd, &wb1, 1u);
                        }
                    } else if (cmd == kHostBcReply && pos + sizeof(HostBinderTxnData) <= static_cast<size_t>(bwr->write_size)) {
                        pos += sizeof(HostBinderTxnData);
                    } else if (cmd == kHostBcFreeBuffer && pos + 8u <= static_cast<size_t>(bwr->write_size)) {
                        pos += 8u;
                    } else if (cmd == kHostBcIncrefs || cmd == kHostBcAcquire || cmd == kHostBcRelease || cmd == kHostBcDecrefs) {
                        if (pos + 4u <= static_cast<size_t>(bwr->write_size)) pos += 4u;
                    }
                }
                bwr->write_consumed = bwr->write_size;
                return 0;
            }
            if (bwr->read_size > 0u && bwr->read_buffer != 0u) {
                uint8_t dr = 0u;
                if (fd >= 0) (void)read(fd, &dr, 1u);
                pthread_mutex_lock(&st->mu);
                const bool hp = st->has_pending;
                const uint32_t th = st->pend_h;
                const uint32_t tc = st->pend_c;
                st->has_pending = false;
                pthread_mutex_unlock(&st->mu);
                if (!hp) return 0;

                auto *rb = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(bwr->read_buffer));
                size_t rpos = 0u;
                auto put_rep = [&](const uint8_t *d, size_t sz, const uint64_t *o, size_t oc) {
                    memcpy(rb + rpos, &kHostBrReply, 4u); rpos += 4u;
                    HostBinderTxnData tr{};
                    tr.data_size = sz;
                    tr.offsets_size = oc * sizeof(uint64_t);
                    tr.data_buffer = d ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(d)) : 0ULL;
                    tr.data_offsets = (o && oc) ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(o)) : 0ULL;
                    memcpy(rb + rpos, &tr, sizeof(tr)); rpos += sizeof(tr);
                };
                auto put_txn = [&](uint64_t ptr, uint32_t code, const uint8_t *d, size_t sz) {
                    memcpy(rb + rpos, &kHostBrTransaction, 4u); rpos += 4u;
                    HostBinderTxnData tr{};
                    tr.target_ptr = ptr;
                    tr.code = code;
                    tr.data_size = sz;
                    tr.data_buffer = d ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(d)) : 0ULL;
                    memcpy(rb + rpos, &tr, sizeof(tr)); rpos += sizeof(tr);
                };
                if (th == 0u && tc == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
                    put_rep(st->rep_prov, st->rep_prov_sz, st->rep_prov_off, 1u);
                } else if (th == 100u && tc == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
                    put_rep(st->rep_ok, st->rep_ok_sz, nullptr, 0u);
                } else if (th == 100u && tc == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
                    put_rep(st->rep_vtags, st->rep_vtags_sz, nullptr, 0u);
                } else if (th == 100u && tc == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
                    put_rep(st->rep_ids, st->rep_ids_sz, nullptr, 0u);
                } else if (th == 100u && tc == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
                    put_rep(st->rep_dev, st->rep_dev_sz, st->rep_dev_off, 1u);
                } else if (th == 200u && tc == DIJUN_AIDL_TX_DEV_GET_CHARS) {
                    put_rep(st->rep_chars, st->rep_chars_sz, nullptr, 0u);
                } else if (th == 200u && tc == DIJUN_AIDL_TX_DEV_OPEN) {
                    put_rep(st->rep_sess, st->rep_sess_sz, st->rep_sess_off, 1u);
                } else if (th == 300u && tc == DIJUN_AIDL_TX_SESS_CONFIGURE) {
                    put_rep(st->rep_cfg, st->rep_cfg_sz, nullptr, 0u);
                } else if (th == 300u && tc == DIJUN_AIDL_TX_SESS_PROC_REQ) {
                    put_txn(DIJUN_AIDL_LOCAL_DEV_CB_PTR, DIJUN_AIDL_TX_CB_CAPTURE_RESULT, st->cb_res, st->cb_res_sz);
                    put_rep(st->rep_proc, st->rep_proc_sz, nullptr, 0u);
                } else {
                    put_rep(st->rep_ok, st->rep_ok_sz, nullptr, 0u);
                }
                bwr->read_consumed = rpos;
            }
            return 0;
        };

        Os4AidlHalBackend::SetHostBinderIoctlHook(slow_ioctl, &sctx);
        int pfd[2] = {-1, -1};
        TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T2b pipe2 ok");
        sctx.wake_wfd = pfd[1];

        Os4AidlHalBackend b;
        sctx.b = &b;
        struct OpenCtx { Os4AidlHalBackend *b; int rfd; } octx{&b, pfd[0]};
        struct dijun_aidl_binder_ops bops{};
        bops.open_binder = [](const char *, void *c) -> int {
            auto *o = static_cast<OpenCtx *>(c);
            int fd = o->rfd; o->rfd = -1;
            return o->b->AttachHostBinderFdForTest(fd, true);
        };
        bops.close_binder = [](void *c) { static_cast<OpenCtx *>(c)->b->InvokeDefaultCloseBinderForTest(); };
        bops.transact = [](uint32_t h, uint32_t cd, uint32_t fl, const struct dijun_aidl_parcel_buf *q,
                           struct dijun_aidl_parcel_buf *r, void *c) -> int {
            return static_cast<OpenCtx *>(c)->b->InvokeDefaultTransactForTest(h, cd, fl, q, r);
        };
        bops.acquire_handle = [](uint32_t, void *) -> int { return 0; };
        bops.release_handle = [](uint32_t, void *) -> int { return 0; };
        bops.pump_callbacks = [](uint32_t ms, void *c) -> int {
            return static_cast<OpenCtx *>(c)->b->InvokeDefaultPumpCallbacksForTest(ms);
        };
        b.SetTransportOps(&bops, &octx);
        auto lops = make_ok_lease_ops();
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T2b Init via real DefaultTransact ok");

        void *mapped = mmap(nullptr, sctx.bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sctx.caller_mfd, 0);
        TCHECK(mapped != MAP_FAILED, "T2b mmap caller ok");
        struct dijun_isp_render_params rp{};
        rp.sensor_id = 0u;
        rp.frame_number = 77u;
        rp.width = sctx.w;
        rp.height = sctx.h;
        rp.stride = sctx.stride;
        struct dijun_cam_settings cs{};
        cs.ae_mode = 1u; cs.af_mode = 4u; cs.awb_mode = 1u; cs.fps_min = 15; cs.fps_max = 30;
        struct dijun_flash_converge_stats fstats{};

        const uint64_t t0 = mono_ms();
        size_t t2b_blob_len = 0u;
        int crc = b.CaptureStill(
            DIJUN_AIDL_STILL_NV12_JPEG, &rp, sctx.caller_mfd, static_cast<uint8_t *>(mapped),
            sctx.bytes, 0u, &cs, nullptr, nullptr, nullptr, nullptr, nullptr, &fstats, &t2b_blob_len);
        const uint64_t dt = mono_ms() - t0;

        if (sctx.delay_thr_started) {
            pthread_join(sctx.delay_thr, nullptr);
            sctx.delay_thr_started = false;
        }
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(crc == 0, "T2b 3200ms CaptureStill succeeds rc==0 (NOT -ETIMEDOUT!)");
        TCHECK(dt >= 3100ULL && dt < 7500ULL, "T2b 3200ms CaptureStill completed in expected real latency window");
        TCHECK(d.still_captures_ok == 1u && d.still_blob_captures_ok == 1u && d.transact_timeouts == 0u,
               "T2b still_captures_ok==1, still_blob_captures_ok==1 and transact_timeouts==0");
        TCHECK(b.GetHostBinderFdForTest() >= 0, "T2b Binder fd remains open & healthy after 3200ms CaptureStill");
        const auto *mb2 = static_cast<const uint8_t *>(mapped);
        TCHECK(t2b_blob_len >= 128u && mb2[0] == 0xFFu && mb2[1] == 0xD8u &&
                   mb2[t2b_blob_len - 2u] == 0xFFu && mb2[t2b_blob_len - 1u] == 0xD9u,
               "T2b real 0x21 BLOB still JPEG arrived cleanly in caller buffer");

        munmap(mapped, sctx.bytes);
        b.Shutdown();
        if (octx.rfd >= 0) close(octx.rfd);
        close(pfd[1]);
        close(sctx.caller_mfd);
        Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
    }

    /* T2c: Single processCaptureRequest timeout MUST NOT close live Binder fd, and InitCoreIo MUST retain transact_timeouts */
    {
        auto hung_ioctl = [](int, unsigned long req, void *arg, void *) -> int {
            if (req != kHostIoctlWriteRead || !arg) return 0;
            auto *bwr = static_cast<HostBinderWriteRead *>(arg);
            bwr->write_consumed = bwr->write_size;
            bwr->read_consumed = 0u;
            return 0;
        };
        Os4AidlHalBackend::SetHostBinderIoctlHook(hung_ioctl, nullptr);
        int pfd[2] = {-1, -1};
        TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T2c pipe2 ok");

        Os4AidlHalBackend b;
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        cfg.transact_timeout_ms = 80u;
        b.ConfigureStandby(&cfg);
        TCHECK(b.AttachHostBinderFdForTest(pfd[0], true) == 0, "T2c attach fd ok");

        uint8_t qb[32]{}, rb[32]{};
        struct dijun_aidl_parcel_buf qp{}, rp{};
        dijun_aidl_parcel_init(&qp, qb, sizeof(qb));
        dijun_aidl_parcel_init(&rp, rb, sizeof(rb));
        dijun_aidl_parcel_write_i32(&qp, 1);

        int trc = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0u, &qp, &rp);
        TCHECK(trc == -ETIMEDOUT, "T2c hung PROC_REQ returns -ETIMEDOUT");
        TCHECK(b.GetHostBinderFdForTest() >= 0,
               "T2c PROC_REQ timeout preserved live Binder fd (no abrupt BR_DEAD_BINDER abort!)");

        struct dijun_aidl_backend_diag d1{};
        b.GetDiag(&d1);
        TCHECK(d1.transact_timeouts == 1u, "T2c transact_timeouts incremented to 1");

        /* Cleanly close host binder fd, then switch to healthy mock ops and re-Init -> transact_timeouts MUST survive! */
        b.InvokeDefaultCloseBinderForTest();
        close(pfd[1]);
        Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);

        TrackAMockPeer peer;
        peer.backend = &b;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);
        cfg.transact_timeout_ms = 0u;
        TCHECK(b.Init(&cfg) == 0, "T2c reconnect InitCoreIo ok");

        struct dijun_aidl_backend_diag d2{};
        b.GetDiag(&d2);
        TCHECK(d2.transact_timeouts == 1u, "T2c InitCoreIo preserved diag_.transact_timeouts == 1 across reconnect");

        b.Shutdown();
        peer.Cleanup();
    }
}

/* ==================== T3: P0-1c IBGService Registration, IEventCallback & sessionParams.processId ==================== */

void run_t3_bgservice_and_still_stream3()
{
    printf("=== [T3] P0-1c IBGService Registration, IEventCallback, sessionParams.processId & Graceful Fallback ===\n");

    /* T3a: Full IBGService + dynamic com.xiaomi.sessionparams.processId + streamId=3 still capture */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.expose_bgservice = true;
        peer.expose_process_id_vtag = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T3a Init with IBGService ok");

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.bgservice_registered && d.bgservice_handle == 150u && d.bgservice_client_id == getpid(),
               "T3a Init registered IBGService clientId == getpid()");
        TCHECK(peer.bgservice_set_cb_calls == 1u && peer.bgservice_client_id_seen == getpid(),
               "T3a IBGService::setEventCallback(tx=2) received exact clientId");

        /* Exercise local IEventCallback meta & tx 1..5 transactions */
        uint8_t qbuf[256]{}, rbuf[256]{};
        struct dijun_aidl_parcel_buf qp{}, rp{};

        /* INTERFACE_TRANSACTION */
        dijun_aidl_parcel_init(&qp, qbuf, sizeof(qbuf));
        dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));
        TCHECK(b.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_BG_CB_PTR, DIJUN_AIDL_TX_INTERFACE, &qp, &rp) == 0,
               "T3a IEventCallback INTERFACE_TRANSACTION ok");
        char got_desc[128]{};
        TCHECK(dijun_aidl_parcel_read_string16(&rp, got_desc, sizeof(got_desc)) &&
               strcmp(got_desc, DIJUN_AIDL_BG_CB_DESCRIPTOR) == 0,
               "T3a IEventCallback INTERFACE returns exact descriptor");

        /* GET_IFACE_VERSION -> 1 */
        dijun_aidl_parcel_init(&qp, qbuf, sizeof(qbuf));
        dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));
        dijun_aidl_parcel_write_interface_token(&qp, DIJUN_AIDL_BG_CB_DESCRIPTOR);
        TCHECK(b.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_BG_CB_PTR, DIJUN_AIDL_TX_GET_IFACE_VERSION, &qp, &rp) == 0,
               "T3a IEventCallback GET_IFACE_VERSION ok");
        int32_t exc = -1, serr = 0, ver = 0;
        TCHECK(dijun_aidl_parcel_read_status_header(&rp, &exc, &serr) && exc == 0 &&
               dijun_aidl_parcel_read_i32(&rp, &ver) && ver == 1,
               "T3a IEventCallback version == 1");

        /* GET_IFACE_HASH -> 47adb550fc6511f9d2e7e89d485edf4b45f48fae */
        dijun_aidl_parcel_init(&qp, qbuf, sizeof(qbuf));
        dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));
        dijun_aidl_parcel_write_interface_token(&qp, DIJUN_AIDL_BG_CB_DESCRIPTOR);
        TCHECK(b.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_BG_CB_PTR, DIJUN_AIDL_TX_GET_IFACE_HASH, &qp, &rp) == 0,
               "T3a IEventCallback GET_IFACE_HASH ok");
        char got_hash[128]{};
        TCHECK(dijun_aidl_parcel_read_status_header(&rp, &exc, &serr) && exc == 0 &&
               dijun_aidl_parcel_read_string16(&rp, got_hash, sizeof(got_hash)) &&
               strcmp(got_hash, DIJUN_AIDL_BG_CB_HASH) == 0,
               "T3a IEventCallback hash matches binary-verified V1 hash");

        /* tx 1..5 */
        for (uint32_t tx = 1u; tx <= 5u; ++tx) {
            dijun_aidl_parcel_init(&qp, qbuf, sizeof(qbuf));
            dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));
            dijun_aidl_parcel_write_interface_token(&qp, DIJUN_AIDL_BG_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&qp, 0);
            TCHECK(b.HandleCallbackTransactionForTarget(DIJUN_AIDL_LOCAL_BG_CB_PTR, tx, &qp, &rp) == 0,
                   "T3a IEventCallback tx=1..5 handled ok");
            char ret_s[32]{};
            TCHECK(dijun_aidl_parcel_read_status_header(&rp, &exc, &serr) && exc == 0 &&
                   dijun_aidl_parcel_read_string16(&rp, ret_s, sizeof(ret_s)),
                   "T3a IEventCallback tx=1..5 returned status=0 + string16");
        }
        b.GetDiag(&d);
        TCHECK(d.bgservice_cb_events == 5u, "T3a bgservice_cb_events == 5");

        /* ConfigureStreams with rear 0x9002 SAT streamId=3 -> must carry sessionParams.processId == getpid()
         * and configure streamId=3 as 0x21 HAL_PIXEL_FORMAT_BLOB + JFIF dataspace + ANDROID_JPEG_MAX_SIZE */
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T3a ConfigureStreams ok");
        TCHECK(peer.session_params_had_process_id && peer.session_params_process_id_val == getpid(),
               "T3a ConfigureStreams sessionParams carried dynamic com.xiaomi.sessionparams.processId == getpid()");
        TCHECK(peer.last_still_stream_fmt == DIJUN_HAL_PIXEL_FMT_BLOB &&
                   peer.last_still_stream_dataspace == DIJUN_HAL_DATASPACE_JFIF &&
                   peer.last_still_stream_buffer_size == peer.mock_jpeg_max_size,
               "T3a rear 0x9002 streamId=3 configured as 0x21 BLOB + JFIF + ANDROID_JPEG_MAX_SIZE");

        const uint32_t sw = 320u, sh = 240u, sstride = 512u;
        const size_t sbytes = 4u * 1024u * 1024u;
        int smfd = make_memfd("t3a_still", static_cast<uint32_t>(sbytes));
        void *smap = mmap(nullptr, sbytes, PROT_READ | PROT_WRITE, MAP_SHARED, smfd, 0);
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u; srp.frame_number = 21u; srp.width = sw; srp.height = sh; srp.stride = sstride;
        size_t blob_len = 0u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blob_len) == 0,
               "T3a CaptureStill streamId=3 0x21 BLOB succeeds");
        const auto *jbytes = static_cast<const uint8_t *>(smap);
        TCHECK(blob_len >= 128u && jbytes[0] == 0xFFu && jbytes[1] == 0xD8u &&
                   jbytes[blob_len - 2u] == 0xFFu && jbytes[blob_len - 1u] == 0xD9u,
               "T3a CaptureStill streamId=3 delivered valid SOI..EOI BLOB JPEG");
        munmap(smap, sbytes);
        close(smfd);

        b.Shutdown();
        peer.Cleanup();
    }

    /* T3b: Missing IBGService -> graceful fallback without error */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.expose_bgservice = false;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T3b Init succeeds gracefully when IBGService absent");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(!d.bgservice_registered && d.bgservice_handle == 0u,
               "T3b bgservice_registered==false when absent");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T3b ConfigureStreams succeeds gracefully without IBGService");
        b.Shutdown();
        peer.Cleanup();
    }
}

/* ==================== T4: P1-3a 3..4-in-flight Preview Pipeline + Resident Callback Looper ==================== */

void run_t4_pipelined_preview_and_looper()
{
    printf("=== [T4] P1-3a 3..4-in-flight Preview, Out-of-Order Meta, Still/Lens/Flush Drain & Resident Looper ===\n");

    /* T4a: Decoupled SubmitPreviewRequestAsync (4 in-flight) + out-of-order partial meta + strict FIFO Dequeue */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.hbm_mode = true;
        peer.defer_preview_delivery = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T4a Init ok");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T4a ConfigureStreams ok (6 preview HBM slots)");

        for (uint32_t fn = 100u; fn <= 103u; ++fn) {
            TCHECK(b.SubmitPreviewRequestAsync(fn, 160u, 120u, 256u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr) == 0,
                   "T4a SubmitPreviewRequestAsync queued 4 in-flight requests");
        }
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.preview_inflight_peak == 4u && peer.deferred_reqs.size() == 4u,
               "T4a preview_inflight_peak == 4 (true 4-in-flight concurrency)");

        /* Deliver out-of-order partial meta & buffers:
         *   fn=103 partial meta only -> fn=101 full buffer -> fn=100 shutter -> fn=100 buffer -> fn=102 -> fn=103 */
        auto r100 = peer.deferred_reqs[0];
        auto r101 = peer.deferred_reqs[1];
        auto r102 = peer.deferred_reqs[2];
        auto r103 = peer.deferred_reqs[3];
        peer.DeliverFrameToClient(r103.frame_number, r103.stream_id, r103.buffer_id, /*include_buf=*/false, false);
        peer.DeliverFrameToClient(r101.frame_number, r101.stream_id, r101.buffer_id, /*include_buf=*/true, false);
        peer.DeliverShutterToClient(r100.frame_number);
        peer.DeliverFrameToClient(r100.frame_number, r100.stream_id, r100.buffer_id, /*include_buf=*/true, false);
        peer.DeliverFrameToClient(r102.frame_number, r102.stream_id, r102.buffer_id, /*include_buf=*/true, false);
        peer.DeliverFrameToClient(r103.frame_number, r103.stream_id, r103.buffer_id, /*include_buf=*/true, false);

        const uint32_t stride = 256u, bytes = (stride * 120u * 3u) / 2u;
        int dst_fd = make_memfd("t4a_dst", bytes);
        void *dmap = mmap(nullptr, bytes, PROT_READ, MAP_SHARED, dst_fd, 0);
        for (uint32_t exp_fn = 100u; exp_fn <= 103u; ++exp_fn) {
            uint32_t got_fn = 0u;
            TCHECK(b.DequeueCompletedFrame(dst_fd, 500u, &got_fn) == 0 && got_fn == exp_fn,
                   "T4a DequeueCompletedFrame delivered strict FIFO frame order despite out-of-order meta/buffers");
            const uint8_t exp_y = static_cast<uint8_t>(0x30u + (exp_fn & 0x3fu));
            TCHECK(static_cast<const uint8_t *>(dmap)[0] == exp_y,
                   "T4a Dequeued frame pixels match exact FIFO frame_number");
        }
        munmap(dmap, bytes);
        close(dst_fd);

        b.Shutdown();
        peer.Cleanup();
    }

    /* T4b: Transparent SubmitCaptureRequestEx 4-in-flight preview -> Still preemption -> Lens switch -> Flush drain */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.hbm_mode = true;
        peer.defer_preview_delivery = false;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T4b Init ok");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T4b ConfigureStreams rear ok");

        const uint32_t pstride = 256u, pbytes = (pstride * 120u * 3u) / 2u;
        int pmfd = make_memfd("t4b_prev", pbytes);
        void *pmap = mmap(nullptr, pbytes, PROT_READ, MAP_SHARED, pmfd, 0);
        for (uint32_t fn = 1u; fn <= 10u; ++fn) {
            TCHECK(b.SubmitCaptureRequestEx(fn, DIJUN_AIDL_STREAM_PREVIEW, pmfd, 160u, 120u, pstride,
                                            DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 1000u, nullptr) == 0,
                   "T4b pipelined SubmitCaptureRequestEx preview ok");
            TCHECK(static_cast<const uint8_t *>(pmap)[0] == static_cast<uint8_t>(0x30u + (fn & 0x3fu)),
                   "T4b pipelined preview frame pixels match exact requested frame_number");
        }
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.preview_pipeline_depth == 4u && d.preview_inflight_peak == 4u,
               "T4b transparent SubmitCaptureRequestEx maintained 4-in-flight over 6 HBM slots");

        /* Preempt active 4-in-flight preview with Still capture (rear 0x9002 0x21 BLOB) */
        const uint32_t sstride = 512u, sbytes = (sstride * 240u * 3u) / 2u;
        int smfd = make_memfd("t4b_still", sbytes);
        void *smap = mmap(nullptr, sbytes, PROT_READ | PROT_WRITE, MAP_SHARED, smfd, 0);
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u; srp.frame_number = 50u; srp.width = 320u; srp.height = 240u; srp.stride = sstride;
        size_t t4b_blob_len = 0u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &t4b_blob_len) == 0,
               "T4b CaptureStill drained 4-in-flight preview and captured 0x21 BLOB still cleanly");
        const auto *sbytes_p = static_cast<const uint8_t *>(smap);
        TCHECK(t4b_blob_len >= 128u && sbytes_p[0] == 0xFFu && sbytes_p[1] == 0xD8u &&
                   sbytes_p[t4b_blob_len - 2u] == 0xFFu && sbytes_p[t4b_blob_len - 1u] == 0xD9u,
               "T4b CaptureStill delivered valid SOI..EOI BLOB JPEG after preview drain");

        /* Resume preview, switch lens to front sensor=1, then FlushAndCloseSession */
        TCHECK(b.SubmitCaptureRequestEx(51u, DIJUN_AIDL_STREAM_PREVIEW, pmfd, 160u, 120u, pstride,
                                        DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 1000u, nullptr) == 0,
               "T4b preview resumed after still ok");
        TCHECK(b.ConfigureStreams(1u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T4b lens switch to front sensor=1 drained & reconfigured cleanly");
        TCHECK(b.SubmitCaptureRequestEx(60u, DIJUN_AIDL_STREAM_PREVIEW, pmfd, 160u, 120u, pstride,
                                        DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 1000u, nullptr) == 0,
               "T4b front sensor preview frame ok");
        TCHECK(b.FlushAndCloseSession() == 0, "T4b FlushAndCloseSession drained cleanly");

        munmap(pmap, pbytes); close(pmfd);
        munmap(smap, sbytes); close(smfd);
        b.Shutdown();
        peer.Cleanup();
    }

    /* T4c: Dedicated resident Linux Binder Callback Looper thread wakes WaitForFrameCompletion without 20ms polling */
    {
        struct LooperCtx {
            std::atomic<uint32_t> enter_cnt{0u};
            std::atomic<uint32_t> exit_cnt{0u};
            std::atomic<uint32_t> frames_pushed{0u};
            pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
            std::vector<std::vector<uint8_t>> queued_parcels;
        } lctx{};

        auto looper_ioctl = [](int fd, unsigned long req, void *arg, void *ctx) -> int {
            auto *c = static_cast<LooperCtx *>(ctx);
            if (req != kHostIoctlWriteRead || !arg) return 0;
            auto *bwr = static_cast<HostBinderWriteRead *>(arg);
            bwr->write_consumed = 0u;
            bwr->read_consumed = 0u;
            if (bwr->write_size > 0u && bwr->write_buffer != 0u) {
                const auto *wb = reinterpret_cast<const uint8_t *>(static_cast<uintptr_t>(bwr->write_buffer));
                if (bwr->write_size >= 4u) {
                    uint32_t cmd = 0u;
                    memcpy(&cmd, wb, 4u);
                    if (cmd == kHostBcEnterLooper) c->enter_cnt.fetch_add(1u, std::memory_order_acq_rel);
                    else if (cmd == kHostBcExitLooper) c->exit_cnt.fetch_add(1u, std::memory_order_acq_rel);
                }
                bwr->write_consumed = bwr->write_size;
            }
            if (bwr->read_size >= 4u + sizeof(HostBinderTxnData) && bwr->read_buffer != 0u) {
                uint8_t dr = 0u;
                if (fd >= 0) (void)read(fd, &dr, 1u);
                std::vector<uint8_t> parcel;
                pthread_mutex_lock(&c->mu);
                if (!c->queued_parcels.empty()) {
                    parcel = std::move(c->queued_parcels.front());
                    c->queued_parcels.erase(c->queued_parcels.begin());
                }
                pthread_mutex_unlock(&c->mu);
                if (!parcel.empty()) {
                    /* Keep payload alive in static ring or heap freed on BC_FREE_BUFFER; here thread-safe per-call heap */
                    auto *copy = static_cast<uint8_t *>(malloc(parcel.size()));
                    memcpy(copy, parcel.data(), parcel.size());
                    auto *rb = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(bwr->read_buffer));
                    memcpy(rb, &kHostBrTransaction, 4u);
                    HostBinderTxnData tr{};
                    tr.target_ptr = DIJUN_AIDL_LOCAL_DEV_CB_PTR;
                    tr.code = DIJUN_AIDL_TX_CB_CAPTURE_RESULT;
                    tr.flags = 0x01u; /* oneway: skip BC_REPLY */
                    tr.data_size = parcel.size();
                    tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(copy));
                    memcpy(rb + 4u, &tr, sizeof(tr));
                    bwr->read_consumed = 4u + sizeof(tr);
                    c->frames_pushed.fetch_add(1u, std::memory_order_acq_rel);
                }
            }
            if (bwr->write_size >= 12u && bwr->write_buffer != 0u) {
                const auto *wb = reinterpret_cast<const uint8_t *>(static_cast<uintptr_t>(bwr->write_buffer));
                uint32_t cmd = 0u;
                memcpy(&cmd, wb, 4u);
                if (cmd == kHostBcFreeBuffer) {
                    uint64_t ptr = 0ULL;
                    memcpy(&ptr, wb + 4u, 8u);
                    free(reinterpret_cast<void *>(static_cast<uintptr_t>(ptr)));
                }
            }
            return 0;
        };

        Os4AidlHalBackend::SetHostBinderIoctlHook(looper_ioctl, &lctx);
        int pfd[2] = {-1, -1};
        TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T4c pipe2 ok");

        Os4AidlHalBackend b;
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        b.ConfigureStandby(&cfg);
        TCHECK(b.AttachHostBinderFdForTest(pfd[0], true) == 0, "T4c attach fd ok");
        TCHECK(b.StartHostCallbackLooperForTest() == 0, "T4c StartHostCallbackLooperForTest ok");

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.cb_looper_active, "T4c diag.cb_looper_active == true");

        /* Push 6 async callbacks through pipe; verify resident looper receives all 6 without main thread polling */
        for (int32_t fn = 1; fn <= 6; ++fn) {
            uint8_t pb[512]{};
            struct dijun_aidl_parcel_buf p{};
            dijun_aidl_parcel_init(&p, pb, sizeof(pb));
            write_capture_result_parcel(&p, fn, DIJUN_AIDL_STREAM_PREVIEW, fn, true, nullptr, 0u, 1);
            pthread_mutex_lock(&lctx.mu);
            lctx.queued_parcels.emplace_back(pb, pb + p.size);
            pthread_mutex_unlock(&lctx.mu);
            uint8_t wb = 1u;
            (void)write(pfd[1], &wb, 1u);
        }
        for (int i = 0; i < 100; ++i) {
            b.GetDiag(&d);
            if (d.callback_results_received >= 6u) break;
            usleep(2000u);
        }
        TCHECK(d.callback_results_received == 6u,
               "T4c resident Binder Callback Looper thread processed all 6 async callbacks autonomously");

        const uint64_t st0 = mono_ms();
        b.StopHostCallbackLooperForTest();
        const uint64_t sdt = mono_ms() - st0;
        TCHECK(sdt < 100ULL, "T4c StopHostCallbackLooperForTest woke & joined in <100ms via eventfd");
        TCHECK(lctx.exit_cnt.load() >= 1u, "T4c looper thread emitted BC_EXIT_LOOPER (0x630d) cleanly on stop");
        b.InvokeDefaultCloseBinderForTest();
        close(pfd[1]);
        Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
    }
}

/* ==================== T5: P1-3b DefaultTransact First Pass read_size == 0 ==================== */

void run_t5_default_transact_zero_eagain()
{
    printf("=== [T5] P1-3b DefaultTransact First Pass write_rem>0 Sets read_size==0 (Zero EAGAIN) ===\n");

    struct TxSpy {
        int wake_wfd = -1;
        int32_t payload = 0x20261223;
        std::atomic<int> ioctl_calls{0};
        std::atomic<int> first_write_had_zero_read{0};
        std::atomic<int> second_read_after_pollin{0};
        std::atomic<int> bad_combo_calls{0};
    } spy{};

    auto spy_ioctl = [](int fd, unsigned long req, void *arg, void *ctx) -> int {
        auto *s = static_cast<TxSpy *>(ctx);
        if (req != kHostIoctlWriteRead || !arg) return 0;
        auto *bwr = static_cast<HostBinderWriteRead *>(arg);
        if (bwr->write_size == 4u && bwr->read_size == 0u) {
            /* BC_ENTER_LOOPER / BC_EXIT_LOOPER */
            bwr->write_consumed = bwr->write_size;
            return 0;
        }
        if (bwr->write_size == 12u && bwr->read_size == 0u) {
            /* BC_FREE_BUFFER */
            bwr->write_consumed = bwr->write_size;
            return 0;
        }
        int n = s->ioctl_calls.fetch_add(1, std::memory_order_acq_rel);
        if (n == 0) {
            if (bwr->write_size > 0u && bwr->read_size == 0u && bwr->read_buffer == 0u) {
                s->first_write_had_zero_read.store(1, std::memory_order_release);
            } else {
                s->bad_combo_calls.fetch_add(1, std::memory_order_acq_rel);
            }
            bwr->write_consumed = bwr->write_size;
            uint8_t wake = 1u;
            (void)write(s->wake_wfd, &wake, 1u);
            return 0;
        }
        if (bwr->write_size == 0u && bwr->read_size >= 4u + sizeof(HostBinderTxnData)) {
            uint8_t dr = 0u;
            if (fd >= 0) (void)read(fd, &dr, 1u);
            s->second_read_after_pollin.store(1, std::memory_order_release);
            auto *rb = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(bwr->read_buffer));
            memcpy(rb, &kHostBrReply, 4u);
            HostBinderTxnData tr{};
            tr.data_size = sizeof(s->payload);
            tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&s->payload));
            memcpy(rb + 4u, &tr, sizeof(tr));
            bwr->read_consumed = 4u + sizeof(tr);
            return 0;
        }
        s->bad_combo_calls.fetch_add(1, std::memory_order_acq_rel);
        return 0;
    };

    Os4AidlHalBackend::SetHostBinderIoctlHook(spy_ioctl, &spy);
    int pfd[2] = {-1, -1};
    TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T5 pipe2 ok");
    spy.wake_wfd = pfd[1];

    Os4AidlHalBackend b;
    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);
    b.ConfigureStandby(&cfg);
    TCHECK(b.AttachHostBinderFdForTest(pfd[0], true) == 0, "T5 attach fd ok");

    uint8_t qb[32]{}, rb[32]{};
    struct dijun_aidl_parcel_buf qp{}, rp{};
    dijun_aidl_parcel_init(&qp, qb, sizeof(qb));
    dijun_aidl_parcel_init(&rp, rb, sizeof(rb));
    dijun_aidl_parcel_write_i32(&qp, 99);

    int trc = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0u, &qp, &rp);
    int32_t got = 0;
    TCHECK(trc == 0 && dijun_aidl_parcel_read_i32(&rp, &got) && got == 0x20261223,
           "T5 DefaultTransact 2-phase write->poll->read received exact BR_REPLY");
    TCHECK(spy.first_write_had_zero_read.load() == 1 && spy.second_read_after_pollin.load() == 1 &&
           spy.bad_combo_calls.load() == 0,
           "T5 first pass write_rem>0 strictly set read_size==0 and read only after POLLIN");

    b.InvokeDefaultCloseBinderForTest();
    close(pfd[1]);
    Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
}

/* ==================== T6: P1-3c NEON/Scalar UV Swap Parity & Persistent HBM mmap Cache ==================== */

void run_t6_uv_swap_and_persistent_mmap()
{
    printf("=== [T6] P1-3c swap_vu_to_uv Byte Parity & Persistent HBM mmap Cache Reuse ===\n");

    const size_t test_lens[] = {0u, 1u, 2u, 3u, 15u, 16u, 30u, 31u, 32u, 33u, 63u, 64u, 65u, 1920u, 1921u, 4096u};
    for (size_t len : test_lens) {
        std::vector<uint8_t> src(len + 16u, 0xCCu);
        for (size_t i = 0u; i < len; ++i) {
            src[i] = static_cast<uint8_t>((i * 37u + 13u) & 0xffu);
        }
        std::vector<uint8_t> out_scalar(len + 16u, 0xEEu);
        std::vector<uint8_t> out_fast(len + 16u, 0xEEu);
        dijun_swap_vu_to_uv_scalar(out_scalar.data(), src.data(), len);
        dijun_swap_vu_to_uv(out_fast.data(), src.data(), len);
        TCHECK(memcmp(out_scalar.data(), out_fast.data(), len + 16u) == 0,
               "T6 out-of-place dijun_swap_vu_to_uv matches scalar byte-for-byte (with guard bytes)");

        /* In-place parity */
        std::vector<uint8_t> inp_scalar(src.begin(), src.end());
        std::vector<uint8_t> inp_fast(src.begin(), src.end());
        dijun_swap_vu_to_uv_scalar(inp_scalar.data(), inp_scalar.data(), len);
        dijun_swap_vu_to_uv(inp_fast.data(), inp_fast.data(), len);
        TCHECK(memcmp(inp_scalar.data(), inp_fast.data(), len + 16u) == 0,
               "T6 in-place dijun_swap_vu_to_uv matches scalar byte-for-byte");
    }

    /* Persistent HBM mmap cache reuse + NV21->NV12 chroma accuracy over 12 frames */
    TrackAMockPeer peer;
    Os4AidlHalBackend b;
    peer.backend = &b;
    peer.hbm_mode = true;
    peer.nv21_alloc = true;
    auto mops = make_track_a_mock_ops();
    auto lops = make_ok_lease_ops();
    b.SetTransportOps(&mops, &peer);
    b.SetLeaseOps(&lops, nullptr);

    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);
    TCHECK(b.Init(&cfg) == 0, "T6 Init ok");
    TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                              0u, 0u, 1u, false, nullptr, 0u, nullptr) == 0,
           "T6 ConfigureStreams ok");

    const uint32_t stride = 256u, bytes = (stride * 120u * 3u) / 2u;
    int mfd = make_memfd("t6_dst", bytes);
    void *mp = mmap(nullptr, bytes, PROT_READ, MAP_SHARED, mfd, 0);
    for (uint32_t fn = 1u; fn <= 12u; ++fn) {
        TCHECK(b.SubmitCaptureRequestEx(fn, DIJUN_AIDL_STREAM_PREVIEW, mfd, 160u, 120u, stride,
                                        DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 1000u, nullptr) == 0,
               "T6 NV21->NV12 frame delivered ok");
        const auto *px = static_cast<const uint8_t *>(mp);
        TCHECK(px[stride * 120u + 0u] == 0x52u && px[stride * 120u + 1u] == 0xA7u,
               "T6 NV21(VU) swapped accurately to NV12(UV)");
    }
    struct dijun_aidl_backend_diag d{};
    b.GetDiag(&d);
    TCHECK(d.hbm_mmap_cache_misses >= 1u && d.hbm_mmap_cache_misses <= 6u && d.hbm_mmap_cache_hits >= 6u,
           "T6 persistent HBM mmap cache reused mapped slots across 12 frames (misses<=6, hits>=6)");

    munmap(mp, bytes);
    close(mfd);
    b.FlushAndCloseSession();
    b.ReleaseIdleLease();
    b.Shutdown();
    peer.Cleanup();
}

/* ==================== T7 & T8: P1-3c Style 0 LUT Skip + Sparse Checksum + P1-3d PreviewDiag ==================== */

struct ServerThreadHelper {
    DijunCamServerCore *srv = nullptr;
    std::string sock;
    volatile sig_atomic_t stop = 0;
    pthread_t tid{};
    bool started = false;

    static void *Entry(void *arg)
    {
        auto *self = static_cast<ServerThreadHelper *>(arg);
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
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd >= 0) {
            struct sockaddr_un sa{};
            sa.sun_family = AF_UNIX;
            strncpy(sa.sun_path, sock.c_str(), sizeof(sa.sun_path) - 1u);
            (void)connect(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa));
            close(fd);
        }
        pthread_join(tid, nullptr);
        started = false;
        unlink(sock.c_str());
    }
};

void run_t7_and_t8_server_and_daemon(const std::string &scratch)
{
    printf("=== [T7+T8] P1-3c AIDL Style 0 LUT Skip, Sparse FNV1a Checksum & P1-3d 30-Frame PreviewDiag ===\n");

    const std::string conf_path = scratch + "/t78_prov.conf";
    const std::string cam_sock = scratch + "/t78_cam.sock";
    const std::string diag_path = scratch + "/t78_diag.txt";
    const std::string active_state = scratch + "/t78_active.state";
    setenv("DIJUN_CAM_SOCKET", cam_sock.c_str(), 1);
    setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_path.c_str(), 1);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);
    unsetenv("DIJUN_HALD8_COLOR_LIVE_PREVIEW");

    {
        FILE *fp = fopen(conf_path.c_str(), "w");
        if (fp) {
            fprintf(fp,
                    "enable=1\n"
                    "backend_mode=aidl_dual\n"
                    "isolate_mount_ns=0\n"
                    "binderfs_mount_dir=/dev/cam_binderfs\n"
                    "control_sock_path=%s/t78_unused.sock\n"
                    "start_timeout_ms=3000\n",
                    scratch.c_str());
            fclose(fp);
        }
    }

    TrackAMockPeer peer;
    CamBackendRouter router;
    peer.backend = &router.aidl_backend();
    TCHECK(router.LoadConfigFile(conf_path.c_str()) == 0, "T78 router LoadConfigFile ok");
    auto mops = make_track_a_mock_ops();
    auto lops = make_ok_lease_ops();
    router.aidl_backend().SetTransportOps(&mops, &peer);
    router.aidl_backend().SetLeaseOps(&lops, nullptr);
    TCHECK(router.InitAidlStandby() == 0, "T78 router InitAidlStandby ok");

    DijunCamServerCore server;
    TCHECK(server.InitAidlBackend(CamBackendRouter::ServerOps(), &router, scratch.c_str(), false) == 0,
           "T78 server InitAidlBackend ok");
    ServerThreadHelper runner;
    TCHECK(runner.Start(&server, cam_sock), "T78 server started");

    /* T7: Style 0 passthrough skips CPU LUT + sparse FNV1a every 30 frames */
    {
        DijunCamClientSession cli;
        TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T7 client connect ok");
        struct dijun_cam_acquire_resp aresp{};
        TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0, "T7 acquire ok");
        TCHECK(cli.ConfigureStreams(160u, 120u, 320u, 240u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0, "T7 configure ok");

        const uint32_t stride = 256u, bytes = (stride * 120u * 3u) / 2u;
        int mfd = make_memfd("t7_stage", bytes);
        int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);

        /* Frame 1: Style 0 bypassed, first-frame checksum computed (!= 0) */
        struct dijun_cam_frame_meta m1{};
        int od = -1, orf = -1;
        TCHECK(cli.QueueFrameZeroCopy(1u, 160u, 120u, bytes, mfd, efd, &od, &orf, &m1, stride) == 0, "T7 fn=1 ok");
        if (orf >= 0) close(orf);
        if (od >= 0) close(od);
        TCHECK(m1.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_BYPASS, "T7 fn=1 AIDL default Style 0 skips CPU 3D LUT");
        TCHECK(m1.pixel_checksum_fnv1a != 0u, "T7 fn=1 first frame computes FNV-1a checksum != 0");

        /* Frame 2..29: Style 0 bypassed + sparse checksum skipped (== 0) */
        struct dijun_cam_frame_meta m2{};
        od = -1; orf = -1;
        uint64_t one = 1ULL;
        (void)write(efd, &one, sizeof(one));
        TCHECK(cli.QueueFrameZeroCopy(2u, 160u, 120u, bytes, mfd, efd, &od, &orf, &m2, stride) == 0, "T7 fn=2 ok");
        if (orf >= 0) close(orf);
        if (od >= 0) close(od);
        TCHECK(m2.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_BYPASS, "T7 fn=2 Style 0 bypassed");
        TCHECK(m2.pixel_checksum_fnv1a == 0u, "T7 fn=2 non-first preview skipped FNV-1a checksum (sparse)");

        /* Frame 30: sparse periodic FNV-1a checksum fires (!= 0) */
        struct dijun_cam_frame_meta m30{};
        od = -1; orf = -1;
        (void)write(efd, &one, sizeof(one));
        TCHECK(cli.QueueFrameZeroCopy(30u, 160u, 120u, bytes, mfd, efd, &od, &orf, &m30, stride) == 0, "T7 fn=30 ok");
        if (orf >= 0) close(orf);
        if (od >= 0) close(od);
        TCHECK(m30.pixel_checksum_fnv1a != 0u, "T7 fn=30 sparse periodic FNV-1a checksum computed != 0");

        /* Explicit non-default Style 1 (Hald8Color Vivid) forwards via MIVI/AIDL metadata with ZERO CPU LUT mutation */
        struct dijun_cam_settings st{};
        st.session_id = aresp.session_id;
        st.ae_mode = 1u; st.af_mode = 4u; st.awb_mode = 1u; st.fps_min = 15; st.fps_max = 30;
        st.zoom_ratio_x100 = 100u;
        st.hald8_color_style_set = 1u;
        st.hald8_color_color_style = DIJUN_HALD8_COLOR_STYLE_VIVID;
        TCHECK(cli.UpdateSettings(st) == 0, "T7 UpdateSettings Style 1 ok");
        struct dijun_cam_frame_meta mv{};
        od = -1; orf = -1;
        (void)write(efd, &one, sizeof(one));
        TCHECK(cli.QueueFrameZeroCopy(31u, 160u, 120u, bytes, mfd, efd, &od, &orf, &mv, stride) == 0, "T7 fn=31 vivid ok");
        if (orf >= 0) close(orf);
        if (od >= 0) close(od);
        TCHECK(mv.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_VIVID,
               "T7 explicit non-default Style 1 forwarded via AIDL/MIVI metadata (zero CPU LUT)");

        close(mfd);
        close(efd);
        TCHECK(cli.ReleaseSession(0) == 0, "T7 release ok");
        cli.Disconnect();
    }

    /* T8: dijun_camera_daemon RunSingleProducerLoop emits CAM_LOGW PreviewDiag every 30 frames */
    {
        struct DiagCap {
            pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
            std::vector<std::string> preview_diags;
        } dcap{};

        dijun_set_host_log_hook([](int level, const char *msg, void *ctx) {
            if (level == 5 && msg && strstr(msg, "PreviewDiag ") != nullptr) {
                auto *c = static_cast<DiagCap *>(ctx);
                pthread_mutex_lock(&c->mu);
                c->preview_diags.emplace_back(msg);
                pthread_mutex_unlock(&c->mu);
            }
        }, &dcap);

        setenv("DIJUN_CAM_ATTACH_WAIT_MS", "0", 1);
        DijunCamClientSession cli;
        TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T8 daemon client connect ok");
        struct dijun_cam_acquire_resp aresp{};
        TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0, "T8 acquire ok");

        bool dev_closed = false;
        struct dijun_cam_settings shared_s{};
        shared_s.session_id = aresp.session_id;
        shared_s.ae_mode = 1u; shared_s.af_mode = 4u; shared_s.awb_mode = 1u;
        shared_s.fps_min = 30; shared_s.fps_max = 30;
        shared_s.zoom_ratio_x100 = 100u;
        sptr<DijunStreamOperatorImpl> sop(
            new DijunStreamOperatorImpl(&cli, 0u, nullptr, nullptr, &shared_s, nullptr, &dev_closed));

        std::vector<StreamInfoLite> sinfos(1);
        sinfos[0].streamId_ = 1;
        sinfos[0].width_ = 160;
        sinfos[0].height_ = 120;
        sinfos[0].format_ = 24;
        sinfos[0].dataspace_ = 0;
        sinfos[0].intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        sinfos[0].tunneledMode_ = false;
        TCHECK(sop->CreateStreams(sinfos) == 0, "T8 CreateStreams ok");
        std::vector<uint8_t> mode_set;
        TCHECK(sop->CommitStreams(0, mode_set) == 0, "T8 CommitStreams ok");

        CaptureInfoLite cinfo{};
        cinfo.streamIds_.push_back(1);
        cinfo.enableShutterCallback_ = false;
        TCHECK(sop->Capture(101, cinfo, true) == 0, "T8 Capture streaming started");

        /* Wait until at least 1 PreviewDiag (frame 30) is emitted (<= 5s) */
        std::string diag_line;
        for (int i = 0; i < 500; ++i) {
            pthread_mutex_lock(&dcap.mu);
            if (!dcap.preview_diags.empty()) {
                diag_line = dcap.preview_diags[0];
            }
            pthread_mutex_unlock(&dcap.mu);
            if (!diag_line.empty()) break;
            usleep(10000u);
        }

        TCHECK(sop->CancelCapture(101) == 0, "T8 CancelCapture ok");
        sop->StopProducerIfEmptyOrForce(true);
        sop = nullptr;
        TCHECK(cli.ReleaseSession(0) == 0, "T8 ReleaseSession ok");
        cli.Disconnect();
        dijun_set_host_log_hook(nullptr, nullptr);
        unsetenv("DIJUN_CAM_ATTACH_WAIT_MS");

        TCHECK(!diag_line.empty(), "T8 RunSingleProducerLoop emitted CAM_LOGW PreviewDiag at frame 30");
        double fps = 0.0, mean_y = 0.0, var_y = 0.0;
        int tfm = -99;
        unsigned frames = 0u;
        if (!diag_line.empty()) {
            const char *fp = strstr(diag_line.c_str(), "frames=");
            const char *fpsp = strstr(diag_line.c_str(), "fps=");
            const char *myp = strstr(diag_line.c_str(), "mean_y=");
            const char *vyp = strstr(diag_line.c_str(), "var_y=");
            const char *tp = strstr(diag_line.c_str(), "transform=");
            if (fp) frames = static_cast<unsigned>(strtoul(fp + 7, nullptr, 10));
            if (fpsp) fps = strtod(fpsp + 4, nullptr);
            if (myp) mean_y = strtod(myp + 7, nullptr);
            if (vyp) var_y = strtod(vyp + 6, nullptr);
            if (tp) tfm = atoi(tp + 10);
        }
        TCHECK(frames == 30u && fps > 0.0 && mean_y > 10.0 && var_y > 1.0 && tfm == 0,
               "T8 PreviewDiag contains valid frames=30, fps>0, mean_y>10, var_y>1 (non-flat), transform=0");
    }

    runner.Stop();
    router.Shutdown();
    peer.Cleanup();
    unlink(conf_path.c_str());
    unlink(diag_path.c_str());
    unlink(active_state.c_str());
    unsetenv("DIJUN_CAM_SOCKET");
    unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
    unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
}

/* ==================== T9..T13 (b000037 Track A): 0x21 BLOB Still, Style 0/1..3, Dead-Transport <100ms, Preemption & Mirror ==================== */

static size_t find_jpeg_sos_offset(const uint8_t *jpg, size_t len)
{
    if (!jpg || len < 4u || jpg[0] != 0xFFu || jpg[1] != 0xD8u) return 0u;
    size_t pos = 2u;
    while (pos + 2u <= len) {
        if (jpg[pos] != 0xFFu) return 0u;
        const size_t seg_start = pos;
        while (pos < len && jpg[pos] == 0xFFu) ++pos;
        if (pos >= len) return 0u;
        const uint8_t m = jpg[pos++];
        if (m == 0xDAu) return seg_start;
        if (m == 0xD9u) return 0u;
        if (m == 0x01u || (m >= 0xD0u && m <= 0xD8u)) continue;
        if (pos + 2u > len) return 0u;
        const uint16_t sl = static_cast<uint16_t>((static_cast<uint16_t>(jpg[pos]) << 8) | jpg[pos + 1u]);
        if (sl < 2u || pos + sl > len) return 0u;
        pos += sl;
    }
    return 0u;
}

void run_t9_blob_alloc_tags_and_front_non_regression()
{
    printf("=== [T9] b000037 Rear 0x9002 0x21 BLOB Config/1D-Alloc/JPEG-Tags & Front 0x0 0x23 Non-Regression ===\n");

    /* T9a: Rear 0x9002 BLOB stream config + 1D linear IAllocator + dynamic MIVI snapshot vendor tags */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.expose_snapshot_vtags = true;
        peer.mock_jpeg_max_size = 6 * 1024 * 1024; /* 6 MiB */
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T9a Init ok");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T9a ConfigureStreams rear 0x9002 ok");
        TCHECK(peer.last_still_stream_fmt == DIJUN_HAL_PIXEL_FMT_BLOB &&
                   peer.last_still_stream_dataspace == DIJUN_HAL_DATASPACE_JFIF &&
                   peer.last_still_stream_rotation == 0 &&
                   peer.last_still_stream_buffer_size == 6 * 1024 * 1024,
               "T9a Stream 3 exact BLOB 0x21 + JFIF 0x08c20000 + rotation=0 + bufferSize=6MiB");
        TCHECK(peer.last_blob_alloc_w == 6u * 1024u * 1024u &&
                   peer.last_blob_alloc_h == 1u &&
                   peer.last_blob_alloc_fmt == DIJUN_HAL_PIXEL_FMT_BLOB &&
                   (peer.last_blob_alloc_usage & 0x100ULL) == 0ULL,
               "T9a IAllocator received strict 1D linear w=6MiB, h=1, fmt=0x21 without GPU_TEXTURE");

        struct dijun_cam_settings st{};
        st.jpeg_quality = 95u;
        st.jpeg_orientation = 90;
        const size_t sbytes = 4u * 1024u * 1024u;
        int smfd = make_memfd("t9a_blob", static_cast<uint32_t>(sbytes));
        void *smap = mmap(nullptr, sbytes, PROT_READ | PROT_WRITE, MAP_SHARED, smfd, 0);
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u; srp.frame_number = 42u; srp.width = 320u; srp.height = 240u; srp.stride = 512u;
        size_t blob_len = 0u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, &st, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blob_len) == 0,
               "T9a CaptureStill 0x21 BLOB ok");
        TCHECK(peer.last_req_jpeg_quality == 95u &&
                   peer.last_req_jpeg_orientation == 90 &&
                   peer.last_req_thumb_quality == 90u &&
                   peer.last_req_thumb_size[0] == 0 && peer.last_req_thumb_size[1] == 0,
               "T9a CaptureRequest carried ANDROID_JPEG_QUALITY=95, ORIENTATION=90, THUMBNAIL_*");
        TCHECK(peer.last_req_had_xiaomi_jpeg_orient && peer.last_req_had_xiaomi_image_name,
               "T9a CaptureRequest carried dynamically verified xiaomi.jpeg.orientation & xiaomi.snapshot.imageName");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.still_blob_captures_ok == 1u && d.last_still_stream_format == DIJUN_HAL_PIXEL_FMT_BLOB,
               "T9a diag recorded still_blob_captures_ok==1 and fmt=0x21");
        munmap(smap, sbytes);
        close(smfd);

        /* T9b: Front camera (sensor 1, opMode 0x0 NORMAL) MUST remain untouched on 0x23 YCBCR_420_888 */
        TCHECK(b.ConfigureStreams(1u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 0u, false, nullptr, 0u, nullptr) == 0,
               "T9b ConfigureStreams front 0x0 NORMAL ok");
        TCHECK(peer.last_still_stream_fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888 &&
                   peer.last_still_stream_dataspace == DIJUN_HAL_DATASPACE_BT709 &&
                   peer.last_still_stream_buffer_size == 0,
               "T9b front 0x0 NORMAL still stream preserved on 0x23 YCBCR_420_888 + BT709");

        const uint32_t fstride = 512u, fbytes = (fstride * 240u * 3u) / 2u;
        int fmfd = make_memfd("t9b_front", fbytes);
        void *fmap = mmap(nullptr, fbytes, PROT_READ | PROT_WRITE, MAP_SHARED, fmfd, 0);
        struct dijun_isp_render_params frp{};
        frp.sensor_id = 1u; frp.frame_number = 43u; frp.width = 320u; frp.height = 240u; frp.stride = fstride;
        size_t front_blob_len = 999u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &frp, fmfd, static_cast<uint8_t *>(fmap),
                              fbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &front_blob_len) == 0,
               "T9b front 0x0 0x23 CaptureStill succeeds");
        TCHECK(front_blob_len == 0u && static_cast<const uint8_t *>(fmap)[0] == static_cast<uint8_t>(0x30u + 43u),
               "T9b front 0x23 still returned NV12 pixels (blob_len==0) with zero regression");
        munmap(fmap, fbytes);
        close(fmfd);

        b.Shutdown();
        peer.Cleanup();
    }

    /* T9c: Zero blind vendor tag writes when snapshot vendor tags are absent */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.expose_snapshot_vtags = false;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T9c Init ok");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T9c ConfigureStreams ok");
        const size_t sbytes = 4u * 1024u * 1024u;
        int smfd = make_memfd("t9c_blob", static_cast<uint32_t>(sbytes));
        void *smap = mmap(nullptr, sbytes, PROT_READ | PROT_WRITE, MAP_SHARED, smfd, 0);
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u; srp.frame_number = 51u; srp.width = 320u; srp.height = 240u; srp.stride = 512u;
        size_t blob_len = 0u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blob_len) == 0,
               "T9c CaptureStill ok without snapshot vendor tags");
        TCHECK(!peer.last_req_had_xiaomi_jpeg_orient && !peer.last_req_had_xiaomi_image_name &&
                   peer.last_req_jpeg_quality == 95u,
               "T9c zero blind vendor tags written when unadvertised; default JPEG quality == 95");
        munmap(smap, sbytes);
        close(smfd);
        b.Shutdown();
        peer.Cleanup();
    }
}

void run_t10_integrity_guardrails()
{
    printf("=== [T10] b000037 BLOB Corrupt Fail-Closed & YUV 1920->4096 Stride Corruption Guardrails ===\n");

    /* T10a: Corrupt 0x21 BLOB buffer MUST fail closed (-EBADMSG) and increment still_blob_integrity_rejects */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.blob_inject_corrupt = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T10a Init ok");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T10a ConfigureStreams ok");
        const size_t sbytes = 4u * 1024u * 1024u;
        int smfd = make_memfd("t10a_corrupt", static_cast<uint32_t>(sbytes));
        void *smap = mmap(nullptr, sbytes, PROT_READ | PROT_WRITE, MAP_SHARED, smfd, 0);
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u; srp.frame_number = 61u; srp.width = 320u; srp.height = 240u; srp.stride = 512u;
        size_t blob_len = 0u;
        int crc = b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                                 sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blob_len);
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(crc == -EBADMSG && blob_len == 0u && d.still_blob_integrity_rejects >= 1u,
               "T10a corrupt BLOB rejected fail-closed with -EBADMSG & still_blob_integrity_rejects>=1");
        munmap(smap, sbytes);
        close(smfd);
        b.Shutdown();
        peer.Cleanup();
    }

    /* T10b: YUV 0x23 stride wrap (dst[r,x]=src[r*preview_w+x]) MUST fail closed (-EBADMSG) */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.yuv_inject_stride_wrap = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T10b Init ok");
        /* Front 0x0 NORMAL uses 0x23 YUV still path */
        TCHECK(b.ConfigureStreams(1u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 0u, false, nullptr, 0u, nullptr) == 0,
               "T10b ConfigureStreams front 0x23 ok");
        const uint32_t fstride = 512u, fbytes = (fstride * 240u * 3u) / 2u;
        int fmfd = make_memfd("t10b_wrap", fbytes);
        void *fmap = mmap(nullptr, fbytes, PROT_READ | PROT_WRITE, MAP_SHARED, fmfd, 0);
        struct dijun_isp_render_params frp{};
        frp.sensor_id = 1u; frp.frame_number = 62u; frp.width = 320u; frp.height = 240u; frp.stride = fstride;
        int yrc = b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &frp, fmfd, static_cast<uint8_t *>(fmap),
                                 fbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(yrc == -EBADMSG && d.still_yuv_stride_rejects >= 1u,
               "T10b 160->320 stride-wrapped YUV still rejected fail-closed with -EBADMSG");
        munmap(fmap, fbytes);
        close(fmfd);
        b.Shutdown();
        peer.Cleanup();
    }
}

void run_t11_server_blob_style0_passthrough_and_lut_reencode(const std::string &scratch)
{
    printf("=== [T11] b000037 Style 0 Zero-Reencode Passthrough, Lossless EXIF Inject & Style 1..3 LUT Re-encode ===\n");

    const std::string conf_path = scratch + "/t11_prov.conf";
    const std::string diag_path = scratch + "/t11_diag.txt";
    const std::string cam_sock = scratch + "/t11_cam.v1";
    const std::string active_state = scratch + "/t11_active.state";
    const std::string dump_dir = scratch + "/t11_caps";
    (void)mkdir(dump_dir.c_str(), 0755);
    {
        FILE *fp = fopen(conf_path.c_str(), "w");
        if (fp) {
            fprintf(fp, "enable=1\nbackend_mode=aidl_only\ncontrol_sock_path=%s/mock_prov.v1\n", scratch.c_str());
            fclose(fp);
        }
    }
    setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_path.c_str(), 1);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);

    TrackAMockPeer peer;
    CamBackendRouter router;
    TCHECK(router.LoadConfigFile(conf_path.c_str()) == 0, "T11 LoadConfigFile ok");
    peer.backend = &router.aidl_backend();
    auto mops = make_track_a_mock_ops();
    auto lops = make_ok_lease_ops();
    router.aidl_backend().SetTransportOps(&mops, &peer);
    router.aidl_backend().SetLeaseOps(&lops, nullptr);

    DijunCamServerCore core;
    TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, dump_dir.c_str(), true) == 0,
           "T11 InitAidlBackend ok");
    ServerThreadHelper runner;
    TCHECK(runner.Start(&core, cam_sock), "T11 ServerRunner started");

    DijunCamClientSession cli;
    TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T11 client connect ok");
    struct dijun_cam_acquire_resp aresp{};
    TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0, "T11 acquire ok");
    TCHECK(cli.ConfigureStreams(160u, 120u, 320u, 240u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0, "T11 configure ok");

    /* T11a: Style 0 (Natural) with stock EXIF present -> 100% byte-identical ZERO-reencode passthrough! */
    {
        peer.blob_omit_exif = false;
        struct dijun_cam_settings st{};
        st.session_id = aresp.session_id;
        st.ae_mode = 1u; st.af_mode = 4u; st.awb_mode = 1u;
        st.fps_min = 15; st.fps_max = 30;
        st.jpeg_quality = 95u;
        st.jpeg_orientation = 90;
        st.hald8_color_color_style = DIJUN_HALD8_COLOR_STYLE_NATURAL;
        st.hald8_color_style_set = 1u;
        TCHECK(cli.UpdateSettings(st) == 0, "T11a UpdateSettings Style 0 ok");

        int jfd = -1;
        struct dijun_cam_still_resp sresp{};
        TCHECK(cli.CaptureStill(101u, 320u, 240u, 95u, false, nullptr, &jfd, &sresp, 0u) == 0 && jfd >= 0,
               "T11a CaptureStill Style 0 ok");
        void *jp = mmap(nullptr, sresp.jpeg_bytes, PROT_READ, MAP_SHARED, jfd, 0);
        TCHECK(jp != MAP_FAILED, "T11a mmap output jpeg ok");
        if (jp != MAP_FAILED) {
            pthread_mutex_lock(&peer.mu);
            const std::vector<uint8_t> orig = peer.last_generated_blob_jpeg;
            pthread_mutex_unlock(&peer.mu);
            TCHECK(sresp.jpeg_bytes == orig.size() && memcmp(jp, orig.data(), orig.size()) == 0,
                   "T11a Style 0 with EXIF passed through 100% byte-for-byte with ZERO re-encode");
            munmap(jp, sresp.jpeg_bytes);
        }
        if (jfd >= 0) close(jfd);
    }

    /* T11b: Style 0 when HAL JPEG lacks EXIF -> lossless APP1 EXIF injection (identical SOS..EOI scan bytes!) */
    {
        peer.blob_omit_exif = true;
        int jfd = -1;
        struct dijun_cam_still_resp sresp{};
        TCHECK(cli.CaptureStill(102u, 320u, 240u, 95u, false, nullptr, &jfd, &sresp, 0u) == 0 && jfd >= 0,
               "T11b CaptureStill Style 0 (no EXIF input) ok");
        void *jp = mmap(nullptr, sresp.jpeg_bytes, PROT_READ, MAP_SHARED, jfd, 0);
        TCHECK(jp != MAP_FAILED, "T11b mmap output jpeg ok");
        if (jp != MAP_FAILED) {
            const auto *out_b = static_cast<const uint8_t *>(jp);
            uint8_t has_ori = 0u, has_fl = 0u, has_fl35 = 0u;
            TCHECK(dijun_jpeg_inspect_exif(out_b, sresp.jpeg_bytes, &has_ori, &has_fl, &has_fl35) == 0 &&
                       has_ori == 1u && has_fl == 1u && has_fl35 == 1u,
                   "T11b lossless EXIF injection populated Orientation + FocalLength + Focal35mm");
            pthread_mutex_lock(&peer.mu);
            const std::vector<uint8_t> orig = peer.last_generated_blob_jpeg;
            pthread_mutex_unlock(&peer.mu);
            const size_t orig_sos = find_jpeg_sos_offset(orig.data(), orig.size());
            const size_t out_sos = find_jpeg_sos_offset(out_b, sresp.jpeg_bytes);
            const size_t orig_scan_len = (orig_sos > 0u) ? (orig.size() - orig_sos) : 0u;
            const size_t out_scan_len = (out_sos > 0u) ? (sresp.jpeg_bytes - out_sos) : 0u;
            TCHECK(orig_scan_len > 32u && orig_scan_len == out_scan_len &&
                       memcmp(orig.data() + orig_sos, out_b + out_sos, orig_scan_len) == 0,
                   "T11b lossless EXIF injection preserved 100% identical SOS..EOI DCT scan bytes (ZERO re-encode)");
            munmap(jp, sresp.jpeg_bytes);
        }
        if (jfd >= 0) close(jfd);
    }

    /* T11c (Wave C4 Decision 3B): Non-Style 0 (Style 1 Vivid, Style 2 MonoNat, Style 3 MonoHC)
     * preserves zero-reencode native 0x21 BLOB passthrough (CPU soft LUT decode->re-encode purged;
     * Hald8Color tone styles run inside stock OS4 AIDL MIVI). */
    {
        peer.blob_omit_exif = false;
        const uint8_t styles[3] = {DIJUN_HALD8_COLOR_STYLE_VIVID, DIJUN_HALD8_COLOR_STYLE_MONO_NAT, DIJUN_HALD8_COLOR_STYLE_MONO_HC};
        for (size_t si = 0u; si < 3u; ++si) {
            struct dijun_cam_settings st{};
            st.session_id = aresp.session_id;
            st.ae_mode = 1u; st.af_mode = 4u; st.awb_mode = 1u;
            st.fps_min = 15; st.fps_max = 30;
            st.jpeg_quality = 95u;
            st.jpeg_orientation = 90;
            st.hald8_color_color_style = styles[si];
            st.hald8_color_style_set = 1u;
            TCHECK(cli.UpdateSettings(st) == 0, "T11c UpdateSettings Style 1..3 ok");

            int jfd = -1;
            struct dijun_cam_still_resp sresp{};
            TCHECK(cli.CaptureStill(110u + static_cast<uint32_t>(si), 320u, 240u, 95u, false, nullptr, &jfd, &sresp, 0u) == 0 &&
                       jfd >= 0 && sresp.applied_hald8_color_style == styles[si],
                   "T11c CaptureStill non-Style0 preserves native 0x21 BLOB passthrough cleanly");
            void *jp = mmap(nullptr, sresp.jpeg_bytes, PROT_READ, MAP_SHARED, jfd, 0);
            TCHECK(jp != MAP_FAILED, "T11c mmap styled jpeg ok");
            if (jp != MAP_FAILED) {
                const auto *out_b = static_cast<const uint8_t *>(jp);
                uint32_t dw = 0u, dh = 0u;
                std::vector<uint8_t> dec_nv12(320u * 240u * 3u / 2u + 4096u, 0u);
                TCHECK(dijun_jpeg_decode_baseline_to_nv12(out_b, sresp.jpeg_bytes, &dw, &dh,
                                                          dec_nv12.data(), dec_nv12.size(), 320u) == 0 &&
                           dw == 320u && dh == 240u,
                       "T11c native passthrough BLOB JPEG decodes cleanly to 320x240 NV12");
                pthread_mutex_lock(&peer.mu);
                const std::vector<uint8_t> orig = peer.last_generated_blob_jpeg;
                pthread_mutex_unlock(&peer.mu);
                TCHECK(sresp.jpeg_bytes == orig.size() &&
                           memcmp(out_b, orig.data(), sresp.jpeg_bytes) == 0,
                       "T11c zero CPU LUT soft-JPEG re-encode (byte-identical native MIVI BLOB)");
                munmap(jp, sresp.jpeg_bytes);
            }
            if (jfd >= 0) close(jfd);
        }
    }

    cli.ReleaseSession(0);
    cli.Disconnect();
    runner.Stop();
    router.Shutdown();
    peer.Cleanup();
    unlink(conf_path.c_str());
    unlink(diag_path.c_str());
    unlink(active_state.c_str());
    unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
    unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
}

void run_t12_dead_transport_fast_fail(const std::string &scratch)
{
    printf("=== [T12] b000037 transport_dead_ <=100ms Fast-Fail (UpdateSettings / SubmitCaptureRequestEx / DefaultTransact) ===\n");

    const std::string conf_path = scratch + "/t12_prov.conf";
    const std::string diag_path = scratch + "/t12_diag.txt";
    const std::string cam_sock = scratch + "/t12_cam.v1";
    const std::string active_state = scratch + "/t12_active.state";
    const std::string dump_dir = scratch + "/t12_caps";
    (void)mkdir(dump_dir.c_str(), 0755);
    {
        FILE *fp = fopen(conf_path.c_str(), "w");
        if (fp) {
            fprintf(fp, "enable=1\nbackend_mode=aidl_only\ncontrol_sock_path=%s/mock_prov.v1\n", scratch.c_str());
            fclose(fp);
        }
    }
    setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_path.c_str(), 1);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);

    /* T12a: Direct Os4AidlHalBackend & end-to-end ServerCore UpdateSettings fast-fail (<100ms, eliminates 3001ms stall) */
    {
        TrackAMockPeer peer;
        CamBackendRouter router;
        TCHECK(router.LoadConfigFile(conf_path.c_str()) == 0, "T12a LoadConfigFile ok");
        peer.backend = &router.aidl_backend();
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        router.aidl_backend().SetTransportOps(&mops, &peer);
        router.aidl_backend().SetLeaseOps(&lops, nullptr);

        DijunCamServerCore core;
        TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, dump_dir.c_str(), true) == 0, "T12a Init ok");
        ServerThreadHelper runner;
        TCHECK(runner.Start(&core, cam_sock), "T12a ServerRunner started");

        DijunCamClientSession cli;
        TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T12a client connect ok");
        struct dijun_cam_acquire_resp aresp{};
        TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0, "T12a acquire ok");

        /* Latch transport_dead_ == true as if XrCamProvider just crashed */
        router.aidl_backend().SetTransportDeadForTest(true);

        struct dijun_cam_settings st{};
        st.session_id = aresp.session_id;
        st.ae_mode = 1u; st.af_mode = 4u; st.awb_mode = 1u;
        st.fps_min = 15; st.fps_max = 30;
        st.zoom_ratio_x100 = 200u;

        const uint64_t t0 = mono_ms();
        int urc = router.aidl_backend().UpdateSettings(&st);
        const uint64_t dt_upd = mono_ms() - t0;
        TCHECK(urc == -EPIPE && dt_upd <= 100ULL,
               "T12a Os4AidlHalBackend::UpdateSettings fast-failed -EPIPE in <=100ms");

        const uint64_t t1 = mono_ms();
        int mfd = make_memfd("t12_dead", 160u * 120u * 3u / 2u);
        uint32_t np = 0u;
        int src = router.aidl_backend().SubmitCaptureRequestEx(
            90u, DIJUN_AIDL_STREAM_PREVIEW, mfd, 160u, 120u, 160u, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, &st, 5000u, &np);
        const uint64_t dt_sub = mono_ms() - t1;
        close(mfd);
        TCHECK(src == -EPIPE && dt_sub <= 100ULL,
               "T12a SubmitCaptureRequestEx fast-failed -EPIPE in <=100ms when transport_dead_==true");

        const uint64_t t2 = mono_ms();
        int ipc_rc = cli.UpdateSettings(st);
        const uint64_t dt_ipc = mono_ms() - t2;
        TCHECK(ipc_rc == -EPIPE && dt_ipc <= 100ULL,
               "T12a End-to-end IPC UpdateSettings fast-failed -EPIPE in <=100ms (zero 3001ms stall)");

        struct dijun_aidl_backend_diag d{};
        router.aidl_backend().GetDiag(&d);
        TCHECK(d.dead_transport_fast_fails >= 3u, "T12a dead_transport_fast_fails counter incremented");

        cli.ReleaseSession(0);
        cli.Disconnect();
        runner.Stop();
        router.Shutdown();
        peer.Cleanup();
    }

    /* T12b: Mid-flight DefaultTransact aborts <=100ms when provider dies during 8000ms wait */
    {
        struct SilentPipeCtx { int pfd[2] = {-1, -1}; } sp{};
        TCHECK(pipe2(sp.pfd, O_NONBLOCK | O_CLOEXEC) == 0, "T12b pipe2 ok");
        Os4AidlHalBackend b;
        Os4AidlHalBackend::SetHostBinderIoctlHook(
            [](int, unsigned long req, void *arg, void *) -> int {
                if (req == kHostIoctlWriteRead && arg) {
                    auto *bwr = static_cast<HostBinderWriteRead *>(arg);
                    bwr->write_consumed = bwr->write_size;
                    bwr->read_consumed = 0u;
                    return 0;
                }
                return 0;
            }, nullptr);
        b.AttachHostBinderFdForTest(sp.pfd[0], true);

        struct KillCtx { Os4AidlHalBackend *b; };
        KillCtx kctx{&b};
        pthread_t kt = 0;
        TCHECK(pthread_create(&kt, nullptr, [](void *arg) -> void * {
            usleep(15000u);
            static_cast<KillCtx *>(arg)->b->SetTransportDeadForTest(true);
            return nullptr;
        }, &kctx) == 0, "T12b spawn async dead-binder notifier");

        uint8_t tx[64]{}, rx[64]{};
        struct dijun_aidl_parcel_buf req{}, rep{};
        dijun_aidl_parcel_init(&req, tx, sizeof(tx));
        dijun_aidl_parcel_init(&rep, rx, sizeof(rx));
        dijun_aidl_parcel_write_i32(&req, 1);

        const uint64_t t0 = mono_ms();
        int trc = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0u, &req, &rep);
        const uint64_t dt = mono_ms() - t0;
        pthread_join(kt, nullptr);
        Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
        b.InvokeDefaultCloseBinderForTest();
        close(sp.pfd[1]);
        TCHECK(trc == -EPIPE && dt <= 100ULL,
               "T12b DefaultTransact aborted -EPIPE in <=100ms on mid-flight transport_dead_");
    }

    unlink(conf_path.c_str());
    unlink(diag_path.c_str());
    unlink(active_state.c_str());
    unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
    unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
}

void run_t13_preemption_anti_onerror12_and_front_mirror(const std::string &scratch)
{
    printf("=== [T13] b000037 Rapid Preemption Reopen Anti-OnError12 & Front CAPTURE_MIRROR/Rotation Consistency ===\n");

    const std::string conf_path = scratch + "/t13_prov.conf";
    const std::string diag_path = scratch + "/t13_diag.txt";
    const std::string cam_sock = scratch + "/t13_cam.v1";
    const std::string active_state = scratch + "/t13_active.state";
    const std::string dump_dir = scratch + "/t13_caps";
    (void)mkdir(dump_dir.c_str(), 0755);
    {
        FILE *fp = fopen(conf_path.c_str(), "w");
        if (fp) {
            fprintf(fp, "enable=1\nbackend_mode=aidl_only\ncontrol_sock_path=%s/mock_prov.v1\n", scratch.c_str());
            fclose(fp);
        }
    }
    setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_path.c_str(), 1);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);
    setenv("DIJUN_CAM_SOCKET", cam_sock.c_str(), 1);
    setenv("DIJUN_CAM_ATTACH_WAIT_MS", "0", 1);

    TrackAMockPeer peer;
    CamBackendRouter router;
    TCHECK(router.LoadConfigFile(conf_path.c_str()) == 0, "T13 LoadConfigFile ok");
    peer.backend = &router.aidl_backend();
    auto mops = make_track_a_mock_ops();
    auto lops = make_ok_lease_ops();
    router.aidl_backend().SetTransportOps(&mops, &peer);
    router.aidl_backend().SetLeaseOps(&lops, nullptr);

    DijunCamServerCore core;
    TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, dump_dir.c_str(), false) == 0,
           "T13 InitAidlBackend standby ok");
    ServerThreadHelper runner;
    TCHECK(runner.Start(&core, cam_sock), "T13 ServerRunner started");

    DijunCamClientSession cli;
    TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T13 client connect ok");
    DijunCameraHostImpl host(&cli);

    /* T13a: 5 consecutive rapid preemption reopens (same-sensor & cross-sensor without calling Close first,
     * mimicking fast Home->Camera reopen after crash/suspend) -> zero -EBUSY / zero OnError 12! */
    const char *seq_cids[5] = {"device/0", "device/0", "device/1", "device/1", "device/0"};
    sptr<HdiBase> held_prev;
    for (int i = 0; i < 5; ++i) {
        sptr<HdiBase> dev;
        int32_t orc = host.OpenCamera(seq_cids[i], nullptr, dev);
        TCHECK(orc == 0 && dev.GetRefPtr() != nullptr,
               "T13a rapid preemption OpenCamera succeeded without -EBUSY / OnError 12");
        if (dev.GetRefPtr()) {
            auto *dimpl = static_cast<DijunCameraDeviceImpl *>(dev.GetRefPtr());
            sptr<HdiBase> op;
            TCHECK(dimpl->GetStreamOperator(nullptr, op) == 0 && op.GetRefPtr() != nullptr,
                   "T13a GetStreamOperator ok after preemption");
            auto *sop = static_cast<DijunStreamOperatorImpl *>(op.GetRefPtr());
            std::vector<StreamInfoLite> sinfos(1);
            sinfos[0].streamId_ = 1;
            sinfos[0].width_ = 160;
            sinfos[0].height_ = 120;
            sinfos[0].format_ = 24;
            sinfos[0].intent_ = DIJUN_STREAM_INTENT_PREVIEW;
            TCHECK(sop->CreateStreams(sinfos) == 0, "T13a CreateStreams ok");
            std::vector<uint8_t> mode_set;
            TCHECK(sop->CommitStreams(0, mode_set) == 0, "T13a CommitStreams ok");
        }
        held_prev = dev;
    }
    held_prev = nullptr;
    TCHECK(host.EntireCloseDevice() == 0, "T13a EntireCloseDevice clean ok");

    /* T13b: Front camera OHOS_CONTROL_CAPTURE_MIRROR + OHOS_JPEG_ORIENTATION normalization & NV12 mirror parity */
    {
        struct dijun_cam_settings s{};
        s.jpeg_orientation = 0;
        s.capture_mirror = 0u;
        std::vector<OHOS::Camera::MetaEntry> entries;
        OHOS::Camera::MetaEntry e_mir{};
        e_mir.tag_id = OHOS::Camera::OHOS_CONTROL_CAPTURE_MIRROR;
        e_mir.data_type = OHOS::Camera::OHOS_META_TYPE_BYTE;
        e_mir.count = 1u;
        e_mir.raw = {1u};
        entries.push_back(e_mir);

        OHOS::Camera::MetaEntry e_ori{};
        e_ori.tag_id = OHOS::Camera::OHOS_JPEG_ORIENTATION;
        e_ori.data_type = OHOS::Camera::OHOS_META_TYPE_INT32;
        e_ori.count = 1u;
        int32_t neg_rot = -90;
        e_ori.raw.resize(4u);
        memcpy(e_ori.raw.data(), &neg_rot, 4u);
        entries.push_back(e_ori);

        std::vector<uint8_t> blob;
        TCHECK(OHOS::Camera::OhosMetadataCodec::EncodeEntries(entries, blob), "T13b EncodeEntries ok");
        ApplyControlSettingsBlob(blob, 1u, &s, nullptr, nullptr, -1, 1440u, 1080u);
        TCHECK(s.capture_mirror == 1u && s.jpeg_orientation == 270,
               "T13b OHOS_CONTROL_CAPTURE_MIRROR=1 decoded & orientation -90 normalized to 270");

        /* Verify NV12 horizontal mirror preserves UV pairs and flips X cleanly */
        const uint32_t mw = 16u, mh = 8u, mstride = 16u;
        std::vector<uint8_t> nv(mw * (mh + mh / 2u), 0u);
        for (uint32_t y = 0u; y < mh; ++y) {
            for (uint32_t x = 0u; x < mw; ++x) nv[y * mstride + x] = static_cast<uint8_t>(10u + x);
        }
        uint8_t *uv = nv.data() + mstride * mh;
        for (uint32_t y = 0u; y < mh / 2u; ++y) {
            for (uint32_t p = 0u; p < mw / 2u; ++p) {
                uv[y * mstride + p * 2u + 0u] = static_cast<uint8_t>(40u + p);      /* U */
                uv[y * mstride + p * 2u + 1u] = static_cast<uint8_t>(200u - p);     /* V */
            }
        }
        TCHECK(dijun_nv12_mirror_horizontal(nv.data(), mw, mh, mstride) == 0, "T13b dijun_nv12_mirror_horizontal ok");
        TCHECK(nv[0] == 25u && nv[15] == 10u && uv[0] == 47u && uv[1] == 193u && uv[14] == 40u && uv[15] == 200u,
               "T13b NV12 mirror flipped Y & UV pairs without swapping U/V channels");
    }

    cli.Disconnect();
    runner.Stop();
    router.Shutdown();
    peer.Cleanup();
    unlink(conf_path.c_str());
    unlink(diag_path.c_str());
    unlink(active_state.c_str());
    unsetenv("DIJUN_CAM_SOCKET");
    unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
    unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
    unsetenv("DIJUN_CAM_ATTACH_WAIT_MS");
}

/* Parse exact Orientation (0x0112), ExifImageWidth (0xA002), ExifImageHeight (0xA003) from APP1 EXIF */
struct ParsedExifFields {
    bool     found_app1 = false;
    uint16_t orientation = 0u;
    uint32_t exif_w = 0u;
    uint32_t exif_h = 0u;
};

ParsedExifFields parse_jpeg_exif_fields(const uint8_t *jpg, size_t len)
{
    ParsedExifFields out{};
    if (!jpg || len < 32u || jpg[0] != 0xFFu || jpg[1] != 0xD8u) return out;
    auto rd16 = [](const uint8_t *p, bool le) -> uint16_t {
        return le ? static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8))
                  : static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
    };
    auto rd32 = [](const uint8_t *p, bool le) -> uint32_t {
        return le ? (static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
                     (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24))
                  : ((static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
                     (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]));
    };
    size_t pos = 2u;
    while (pos + 4u <= len) {
        if (jpg[pos] != 0xFFu) break;
        while (pos < len && jpg[pos] == 0xFFu) ++pos;
        if (pos >= len) break;
        const uint8_t marker = jpg[pos++];
        if (marker == 0xDAu || marker == 0xD9u) break;
        if (pos + 2u > len) break;
        const uint16_t seg_len = static_cast<uint16_t>((static_cast<uint16_t>(jpg[pos]) << 8) | jpg[pos + 1u]);
        if (seg_len < 2u || pos + seg_len > len) break;
        if (marker == 0xE1u && seg_len >= 22u && memcmp(jpg + pos + 2u, "Exif\0\0", 6u) == 0) {
            out.found_app1 = true;
            const uint8_t *tiff = jpg + pos + 8u;
            const size_t tlen = static_cast<size_t>(seg_len) - 8u;
            const bool le = (tiff[0] == 'I' && tiff[1] == 'I');
            if (!le && !(tiff[0] == 'M' && tiff[1] == 'M')) return out;
            const uint32_t ifd0_off = rd32(tiff + 4u, le);
            if (ifd0_off + 2u > tlen) return out;
            const uint16_t cnt0 = rd16(tiff + ifd0_off, le);
            uint32_t exif_ifd_off = 0u;
            for (uint16_t i = 0u; i < cnt0; ++i) {
                const size_t eoff = static_cast<size_t>(ifd0_off) + 2u + static_cast<size_t>(i) * 12u;
                if (eoff + 12u > tlen) break;
                const uint16_t tag = rd16(tiff + eoff, le);
                if (tag == 0x0112u) {
                    out.orientation = rd16(tiff + eoff + 8u, le);
                } else if (tag == 0x8769u) {
                    exif_ifd_off = rd32(tiff + eoff + 8u, le);
                }
            }
            if (exif_ifd_off > 0u && exif_ifd_off + 2u <= tlen) {
                const uint16_t cnt1 = rd16(tiff + exif_ifd_off, le);
                for (uint16_t i = 0u; i < cnt1; ++i) {
                    const size_t eoff = static_cast<size_t>(exif_ifd_off) + 2u + static_cast<size_t>(i) * 12u;
                    if (eoff + 12u > tlen) break;
                    const uint16_t tag = rd16(tiff + eoff, le);
                    const uint16_t ty = rd16(tiff + eoff + 2u, le);
                    const uint32_t val = (ty == 3u) ? static_cast<uint32_t>(rd16(tiff + eoff + 8u, le))
                                                    : rd32(tiff + eoff + 8u, le);
                    if (tag == 0xA002u) out.exif_w = val;
                    else if (tag == 0xA003u) out.exif_h = val;
                }
            }
            return out;
        }
        pos += seg_len;
    }
    return out;
}

void run_t14_reconnect_counter_preservation_and_format_diag()
{
    printf("=== [T14] b000038 Init() Reconnect Counter Preservation & FormatDiagSummary stills_ok Label ===\n");

    TrackAMockPeer peer;
    Os4AidlHalBackend b;
    peer.backend = &b;
    peer.expose_sdk_vtags = true;
    auto mops = make_track_a_mock_ops();
    auto lops = make_ok_lease_ops();
    b.SetTransportOps(&mops, &peer);
    b.SetLeaseOps(&lops, nullptr);

    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);
    TCHECK(b.Init(&cfg) == 0, "T14 initial Init ok");

    /* 1) 2 front NV12 stills */
    TCHECK(b.ConfigureStreams(1u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                              320u, 240u, 0u, false, nullptr, 0u, nullptr) == 0,
           "T14 configure front 0x23 ok");
    const uint32_t fstride = 512u, fbytes = (fstride * 240u * 3u) / 2u;
    int fmfd = make_memfd("t14_front", fbytes);
    void *fmap = mmap(nullptr, fbytes, PROT_READ | PROT_WRITE, MAP_SHARED, fmfd, 0);
    for (uint32_t k = 0u; k < 2u; ++k) {
        struct dijun_isp_render_params frp{};
        frp.sensor_id = 1u; frp.frame_number = 10u + k; frp.width = 320u; frp.height = 240u; frp.stride = fstride;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &frp, fmfd, static_cast<uint8_t *>(fmap),
                              fbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) == 0,
               "T14 front NV12 still ok");
    }
    /* 1 YUV stride corruption reject */
    peer.yuv_inject_stride_wrap = true;
    {
        struct dijun_isp_render_params frp{};
        frp.sensor_id = 1u; frp.frame_number = 12u; frp.width = 320u; frp.height = 240u; frp.stride = fstride;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &frp, fmfd, static_cast<uint8_t *>(fmap),
                              fbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) == -EBADMSG,
               "T14 YUV stride reject recorded");
    }
    peer.yuv_inject_stride_wrap = false;
    munmap(fmap, fbytes);
    close(fmfd);

    /* 2) Rear 0x21 BLOB: 1 normal + 1 SOF mismatch + 1 corrupt reject */
    TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                              320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
           "T14 configure rear 0x9002 BLOB ok");
    const size_t sbytes = 4u * 1024u * 1024u;
    int smfd = make_memfd("t14_blob", static_cast<uint32_t>(sbytes));
    void *smap = mmap(nullptr, sbytes, PROT_READ | PROT_WRITE, MAP_SHARED, smfd, 0);
    {
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u; srp.frame_number = 20u; srp.width = 320u; srp.height = 240u; srp.stride = 512u;
        size_t blen = 0u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == 0,
               "T14 rear BLOB still #1 ok");
        /* Force SOF0 160x120 while requesting 320x240 -> increments still_sof_dim_mismatches */
        peer.override_blob_sof_w = 160u;
        peer.override_blob_sof_h = 120u;
        srp.frame_number = 21u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == 0,
               "T14 rear BLOB still #2 (SOF mismatch) ok");
        peer.override_blob_sof_w = 0u;
        peer.override_blob_sof_h = 0u;
        peer.blob_inject_corrupt = true;
        srp.frame_number = 22u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == -EBADMSG,
               "T14 rear BLOB corrupt reject recorded");
        peer.blob_inject_corrupt = false;
    }
    munmap(smap, sbytes);
    close(smfd);

    /* 3) Dead transport fast-fail */
    b.SetTransportDeadForTest(true);
    struct dijun_cam_settings st{};
    TCHECK(b.UpdateSettings(&st) == -EPIPE, "T14 UpdateSettings dead fast-fail recorded");

    struct dijun_aidl_backend_diag before{};
    b.GetDiag(&before);
    TCHECK(before.still_captures_ok == 4u &&
               before.still_blob_captures_ok == 2u &&
               before.still_blob_integrity_rejects >= 1u &&
               before.still_yuv_stride_rejects >= 1u &&
               before.still_sof_dim_mismatches == 1u &&
               before.dead_transport_fast_fails >= 1u,
           "T14 pre-reconnect diagnostic counters populated accurately");

    /* 4) Full reconnect Init() MUST preserve ALL counters instead of resetting them to 0! */
    TCHECK(b.Init(&cfg) == 0, "T14 reconnect Init() succeeded");
    struct dijun_aidl_backend_diag after{};
    b.GetDiag(&after);
    TCHECK(after.still_captures_ok == before.still_captures_ok &&
               after.still_blob_captures_ok == before.still_blob_captures_ok &&
               after.still_blob_integrity_rejects == before.still_blob_integrity_rejects &&
               after.still_yuv_stride_rejects == before.still_yuv_stride_rejects &&
               after.still_sof_dim_mismatches == before.still_sof_dim_mismatches &&
               after.dead_transport_fast_fails == before.dead_transport_fast_fails,
           "T14 Init() reconnect preserved still_blob/reject/sof_mismatch/dead_transport counters 100%");

    char summary[4096]{};
    const size_t slen = b.FormatDiagSummary(summary, sizeof(summary));
    TCHECK(slen > 0u &&
               strstr(summary, "stills_ok=total:4,nv12:2,blob:2,raw16:0\n") != nullptr &&
               strstr(summary, "still_blob=ok:2,") != nullptr &&
               strstr(summary, "sof_mismatch:1,") != nullptr,
           "T14 FormatDiagSummary reports exact stills_ok=total:4,nv12:2,blob:2,raw16:0 & sof_mismatch:1");

    b.Shutdown();
    peer.Cleanup();
}

void run_t15_lossless_exif_true_sof0_enforcement(const std::string &scratch)
{
    printf("=== [T15] b000038 dijun_jpeg_inject_exif_lossless & ServerCore True SOF0 Enforcement ===\n");

    /* T15a: Direct 1920x1440 SOF0 JPEG + caller requested 4096x3072 -> EXIF MUST write 1920x1440! */
    {
        const uint32_t w = 1920u, h = 1440u;
        const size_t nv_sz = static_cast<size_t>(w) * (h + h / 2u);
        std::vector<uint8_t> nv12(nv_sz, 128u);
        for (uint32_t y = 0u; y < h; ++y) {
            memset(nv12.data() + static_cast<size_t>(y) * w, static_cast<uint8_t>((y * 3u) & 0xFFu), w);
        }
        std::vector<uint8_t> raw_jpg(2u * 1024u * 1024u, 0u);
        size_t raw_len = 0u;
        TCHECK(dijun_nv12_encode_baseline_jpeg(nv12.data(), w, h, w, 85u, raw_jpg.data(), raw_jpg.size(), &raw_len) == 0 &&
                   raw_len >= 64u,
               "T15a encoded 1920x1440 baseline JPEG ok");
        /* Strip APP1 EXIF so raw_jpg mimics real no-EXIF MIVI output */
        {
            size_t p = 2u;
            while (p + 4u <= raw_len && raw_jpg[p] == 0xFFu) {
                const size_t ss = p;
                while (p < raw_len && raw_jpg[p] == 0xFFu) ++p;
                if (p >= raw_len) break;
                const uint8_t mk = raw_jpg[p++];
                if (mk == 0xDAu || mk == 0xD9u) break;
                if (p + 2u > raw_len) break;
                const uint16_t sl = static_cast<uint16_t>((static_cast<uint16_t>(raw_jpg[p]) << 8) | raw_jpg[p + 1u]);
                if (sl < 2u || p + sl > raw_len) break;
                const size_t se = p + sl;
                if (mk == 0xE1u) {
                    memmove(raw_jpg.data() + ss, raw_jpg.data() + se, raw_len - se);
                    raw_len -= (se - ss);
                    p = ss;
                    continue;
                }
                p = se;
            }
        }

        struct dijun_jpeg_exif_info ex{};
        ex.orientation_deg = 90;
        ex.exposure_us = 15000u;
        ex.iso_speed = 100u;
        ex.focal_length_x100 = 670u;
        ex.focal_35mm = 24u;
        std::vector<uint8_t> out_jpg(raw_len + 8192u, 0u);
        size_t out_len = 0u;
        TCHECK(dijun_jpeg_inject_exif_lossless(
                   raw_jpg.data(), raw_len, 4096u, 3072u, &ex, out_jpg.data(), out_jpg.size(), &out_len) == 0 &&
                   out_len > raw_len,
               "T15a dijun_jpeg_inject_exif_lossless succeeded");

        uint32_t sof_w = 0u, sof_h = 0u;
        TCHECK(dijun_jpeg_extract_blob_payload(out_jpg.data(), out_len, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                   sof_w == 1920u && sof_h == 1440u,
               "T15a output JPEG SOF0 remains true 1920x1440");
        ParsedExifFields ef = parse_jpeg_exif_fields(out_jpg.data(), out_len);
        TCHECK(ef.found_app1 && ef.exif_w == 1920u && ef.exif_h == 1440u && ef.orientation == 6u,
               "T15a EXIF ExifImageWidth/Height strictly == true SOF0 1920x1440 (NEVER fake 4096x3072!)");
    }

    /* T15b: End-to-end DijunCamServerCore::HandleCaptureStill requesting 4096x3072 while HAL returns 320x240 SOF0 */
    {
        const std::string conf_path = scratch + "/t15_prov.conf";
        const std::string diag_path = scratch + "/t15_diag.txt";
        const std::string cam_sock = scratch + "/t15_cam.v1";
        const std::string active_state = scratch + "/t15_active.state";
        const std::string dump_dir = scratch + "/t15_caps";
        (void)mkdir(dump_dir.c_str(), 0755);
        {
            FILE *fp = fopen(conf_path.c_str(), "w");
            if (fp) {
                fprintf(fp, "enable=1\nbackend_mode=aidl_only\ncontrol_sock_path=%s/mock_prov.v1\n", scratch.c_str());
                fclose(fp);
            }
        }
        setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_path.c_str(), 1);
        setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);

        TrackAMockPeer peer;
        CamBackendRouter router;
        TCHECK(router.LoadConfigFile(conf_path.c_str()) == 0, "T15b LoadConfigFile ok");
        peer.backend = &router.aidl_backend();
        peer.blob_omit_exif = true;
        peer.override_blob_sof_w = 320u;
        peer.override_blob_sof_h = 240u;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        router.aidl_backend().SetTransportOps(&mops, &peer);
        router.aidl_backend().SetLeaseOps(&lops, nullptr);

        DijunCamServerCore core;
        TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, dump_dir.c_str(), true) == 0, "T15b Init ok");
        ServerThreadHelper runner;
        TCHECK(runner.Start(&core, cam_sock), "T15b ServerRunner started");

        DijunCamClientSession cli;
        TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T15b client connect ok");
        struct dijun_cam_acquire_resp aresp{};
        TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0, "T15b acquire ok");
        TCHECK(cli.ConfigureStreams(160u, 120u, 4096u, 3072u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0, "T15b configure ok");
        struct dijun_cam_settings st{};
        st.session_id = aresp.session_id;
        st.ae_mode = 1u; st.af_mode = 4u; st.awb_mode = 1u;
        st.fps_min = 15; st.fps_max = 30;
        st.jpeg_quality = 95u;
        st.jpeg_orientation = 90;
        TCHECK(cli.UpdateSettings(st) == 0, "T15b UpdateSettings ok");

        int jfd = -1;
        struct dijun_cam_still_resp sresp{};
        TCHECK(cli.CaptureStill(150u, 4096u, 3072u, 95u, false, nullptr, &jfd, &sresp, 0u) == 0 && jfd >= 0,
               "T15b CaptureStill succeeded");
        TCHECK(sresp.width == 320u && sresp.height == 240u,
               "T15b still response width/height corrected to real SOF0 320x240");
        void *jp = mmap(nullptr, sresp.jpeg_bytes, PROT_READ, MAP_SHARED, jfd, 0);
        if (jp != MAP_FAILED) {
            ParsedExifFields ef = parse_jpeg_exif_fields(static_cast<const uint8_t *>(jp), sresp.jpeg_bytes);
            TCHECK(ef.found_app1 && ef.exif_w == 320u && ef.exif_h == 240u && ef.orientation == 6u,
                   "T15b end-to-end EXIF matches true SOF0 320x240 & Orientation=6");
            munmap(jp, sresp.jpeg_bytes);
        }
        if (jfd >= 0) close(jfd);

        struct dijun_aidl_backend_diag d{};
        router.aidl_backend().GetDiag(&d);
        TCHECK(core.still_exif_sof_mismatches() == 1u && d.still_sof_dim_mismatches == 1u,
               "T15b both ServerCore and AidlBackend incremented SOF mismatch diagnostic counters");

        cli.ReleaseSession(0);
        cli.Disconnect();
        runner.Stop();
        router.Shutdown();
        peer.Cleanup();
        unlink(conf_path.c_str());
        unlink(diag_path.c_str());
        unlink(active_state.c_str());
        unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
        unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
    }
}

void run_t16_sidecar_crash_instant_wakeup_and_death_notification(const std::string &scratch)
{
    printf("=== [T16] b000038 Mid-Capture Sidecar Crash Instant Wakeup (<50ms UpdateSettings) & Death Notification ===\n");

    /* T16a: Mid-flight CaptureStill parked in 8000ms WaitForFrameCompletion -> sidecar dies ->
     * CaptureStill AND queued UpdateSettings BOTH return -EPIPE in <50ms (zero 3000ms stall!) */
    {
        const std::string conf_path = scratch + "/t16_prov.conf";
        const std::string diag_path = scratch + "/t16_diag.txt";
        const std::string cam_sock = scratch + "/t16_cam.v1";
        const std::string active_state = scratch + "/t16_active.state";
        const std::string dump_dir = scratch + "/t16_caps";
        (void)mkdir(dump_dir.c_str(), 0755);
        {
            FILE *fp = fopen(conf_path.c_str(), "w");
            if (fp) {
                fprintf(fp, "enable=1\nbackend_mode=aidl_only\ncontrol_sock_path=%s/mock_prov.v1\n", scratch.c_str());
                fclose(fp);
            }
        }
        setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_path.c_str(), 1);
        setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);

        TrackAMockPeer peer;
        CamBackendRouter router;
        TCHECK(router.LoadConfigFile(conf_path.c_str()) == 0, "T16a LoadConfigFile ok");
        peer.backend = &router.aidl_backend();
        peer.defer_still_delivery = true; /* Hold CaptureStill inside WaitForFrameCompletion(8000ms) */
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        router.aidl_backend().SetTransportOps(&mops, &peer);
        router.aidl_backend().SetLeaseOps(&lops, nullptr);

        DijunCamServerCore core;
        TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, dump_dir.c_str(), true) == 0, "T16a Init ok");
        ServerThreadHelper runner;
        TCHECK(runner.Start(&core, cam_sock), "T16a ServerRunner started");

        DijunCamClientSession cli;
        TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T16a client connect ok");
        struct dijun_cam_acquire_resp aresp{};
        TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0, "T16a acquire ok");
        TCHECK(cli.ConfigureStreams(160u, 120u, 320u, 240u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0, "T16a configure ok");

        struct CapWorkerCtx {
            DijunCamClientSession *cli = nullptr;
            std::atomic<int> rc{0};
            std::atomic<uint64_t> done_ms{0ULL};
        } cw;
        cw.cli = &cli;
        pthread_t cap_tid = 0;
        TCHECK(pthread_create(&cap_tid, nullptr, [](void *arg) -> void * {
            auto *c = static_cast<CapWorkerCtx *>(arg);
            int jfd = -1;
            struct dijun_cam_still_resp sresp{};
            int r = c->cli->CaptureStill(160u, 320u, 240u, 95u, false, nullptr, &jfd, &sresp, 0u);
            if (jfd >= 0) close(jfd);
            c->rc.store(r, std::memory_order_release);
            c->done_ms.store(mono_ms(), std::memory_order_release);
            return nullptr;
        }, &cw) == 0, "T16a spawned in-flight CaptureStill thread");

        /* Wait until CaptureRequest actually reaches mock peer and parks inside WaitForFrameCompletion */
        for (int wait_i = 0; wait_i < 200; ++wait_i) {
            pthread_mutex_lock(&peer.mu);
            const uint32_t sc = peer.still_req_count;
            pthread_mutex_unlock(&peer.mu);
            if (sc >= 1u) break;
            usleep(2000u);
        }
        usleep(10000u);

        /* Simulate sidecar SIGSEGV death notification while CaptureStill is mid-wait, then race UpdateSettings */
        const uint64_t t_death = mono_ms();
        router.aidl_backend().SetTransportDeadForTest(true);

        pthread_join(cap_tid, nullptr);
        const uint64_t cap_wake_ms = (cw.done_ms.load() >= t_death) ? (cw.done_ms.load() - t_death) : 0ULL;

        struct dijun_cam_settings st{};
        st.session_id = aresp.session_id;
        st.ae_mode = 1u; st.af_mode = 4u; st.awb_mode = 1u;
        st.fps_min = 15; st.fps_max = 30;
        st.zoom_ratio_x100 = 200u;
        const int urc = cli.UpdateSettings(st);
        const uint64_t upd_total_ms = mono_ms() - t_death;

        TCHECK(cw.rc.load() == -EPIPE && cap_wake_ms < 50ULL,
               "T16a mid-flight CaptureStill woke with -EPIPE in <50ms on sidecar death (zero 8000ms hang)");
        TCHECK(urc == -EPIPE && upd_total_ms < 50ULL,
               "T16a subsequent UpdateSettings fast-failed -EPIPE in <50ms from death (zero 3000ms stall)");

        /* Second CaptureStill when already transport_dead_ MUST also fast-fail -EPIPE in <50ms (no respawn stall) */
        const uint64_t t_cap2 = mono_ms();
        int jfd2 = -1;
        struct dijun_cam_still_resp sresp2{};
        const int cap2_rc = cli.CaptureStill(161u, 320u, 240u, 95u, false, nullptr, &jfd2, &sresp2, 0u);
        const uint64_t dt_cap2 = mono_ms() - t_cap2;
        if (jfd2 >= 0) close(jfd2);
        TCHECK(cap2_rc == -EPIPE && dt_cap2 < 50ULL,
               "T16a post-death CaptureStill fast-failed -EPIPE in <50ms without blocking RunLoop");

        cli.ReleaseSession(0);
        cli.Disconnect();
        runner.Stop();
        router.Shutdown();
        peer.Cleanup();
        unlink(conf_path.c_str());
        unlink(diag_path.c_str());
        unlink(active_state.c_str());
        unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
        unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
    }

    /* T16b: Resident Callback Looper polls lease_sock_fd_ and latches transport_dead_ <50ms on sidecar HUP */
    {
        int bpipe[2] = {-1, -1};
        int lspair[2] = {-1, -1};
        TCHECK(pipe2(bpipe, O_NONBLOCK | O_CLOEXEC) == 0, "T16b pipe2 ok");
        TCHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, lspair) == 0, "T16b socketpair ok");

        Os4AidlHalBackend b;
        Os4AidlHalBackend::SetHostBinderIoctlHook(
            [](int, unsigned long req, void *arg, void *) -> int {
                if (req == kHostIoctlWriteRead && arg) {
                    auto *bwr = static_cast<HostBinderWriteRead *>(arg);
                    bwr->write_consumed = bwr->write_size;
                    bwr->read_consumed = 0u;
                    return 0;
                }
                return 0;
            }, nullptr);
        b.AttachHostBinderFdForTest(bpipe[0], false);
        b.SetLeaseSockFdForTest(lspair[0]);
        TCHECK(b.StartHostCallbackLooperForTest() == 0, "T16b StartHostCallbackLooper ok");
        usleep(5000u);
        TCHECK(!b.IsTransportDeadFast(), "T16b transport alive while lease peer connected");

        const uint64_t t_hup = mono_ms();
        close(lspair[1]); /* Simulate sidecar daemon crash closing lease socket */
        bool dead_seen = false;
        uint64_t dt_hup = 0ULL;
        for (int i = 0; i < 100; ++i) {
            if (b.IsTransportDeadFast()) {
                dead_seen = true;
                dt_hup = mono_ms() - t_hup;
                break;
            }
            usleep(1000u);
        }
        TCHECK(dead_seen && dt_hup < 50ULL,
               "T16b Callback Looper detected lease_sock_fd_ POLLHUP and latched transport_dead_ in <50ms");

        b.StopHostCallbackLooperForTest();
        b.SetLeaseSockFdForTest(-1);
        close(lspair[0]);
        b.InvokeDefaultCloseBinderForTest();
        Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
        close(bpipe[1]);
    }

    /* T16c: BC_REQUEST_DEATH_NOTIFICATION (0x400c630e) & BC_CLEAR_DEATH_NOTIFICATION (0x400c630f) exact wire ABI */
    {
        struct DeathWireCap {
            std::vector<std::vector<uint8_t>> writes;
        } cap{};
        int bpipe[2] = {-1, -1};
        TCHECK(pipe2(bpipe, O_NONBLOCK | O_CLOEXEC) == 0, "T16c pipe2 ok");
        Os4AidlHalBackend b;
        Os4AidlHalBackend::SetHostBinderIoctlHook(
            [](int, unsigned long req, void *arg, void *ctx) -> int {
                auto *c = static_cast<DeathWireCap *>(ctx);
                if (req == kHostIoctlWriteRead && arg) {
                    auto *bwr = static_cast<HostBinderWriteRead *>(arg);
                    if (bwr->write_size > 0u && bwr->write_buffer != 0u) {
                        const auto *p = reinterpret_cast<const uint8_t *>(static_cast<uintptr_t>(bwr->write_buffer));
                        c->writes.emplace_back(p, p + bwr->write_size);
                        bwr->write_consumed = bwr->write_size;
                    }
                    bwr->read_consumed = 0u;
                    return 0;
                }
                return 0;
            }, &cap);
        b.AttachHostBinderFdForTest(bpipe[0], false);

        const uint64_t test_cookie = 0x1122334455667788ULL;
        TCHECK(b.InvokeRegisterDeathNotificationForTest(0x123u, test_cookie) == 0,
               "T16c RegisterDeathNotificationIo succeeded");
        TCHECK(b.InvokeClearDeathNotificationForTest(0x123u, test_cookie) == 0,
               "T16c ClearDeathNotificationIo succeeded");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.death_notifications_registered == 1u && cap.writes.size() == 2u &&
                   cap.writes[0].size() == 16u && cap.writes[1].size() == 16u,
               "T16c emitted exact 16-byte death notification register & clear commands");
        if (cap.writes.size() == 2u && cap.writes[0].size() == 16u && cap.writes[1].size() == 16u) {
            uint32_t c0 = 0u, h0 = 0u, c1 = 0u, h1 = 0u;
            uint64_t k0 = 0ULL, k1 = 0ULL;
            memcpy(&c0, cap.writes[0].data(), 4u);
            memcpy(&h0, cap.writes[0].data() + 4u, 4u);
            memcpy(&k0, cap.writes[0].data() + 8u, 8u);
            memcpy(&c1, cap.writes[1].data(), 4u);
            memcpy(&h1, cap.writes[1].data() + 4u, 4u);
            memcpy(&k1, cap.writes[1].data() + 8u, 8u);
            TCHECK(c0 == 0x400c630eu && h0 == 0x123u && k0 == test_cookie &&
                       c1 == 0x400c630fu && h1 == 0x123u && k1 == test_cookie,
                   "T16c verified exact Linux 6.18 UAPI BC_REQUEST/CLEAR_DEATH_NOTIFICATION bytes");
        }
        b.InvokeDefaultCloseBinderForTest();
        Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
        close(bpipe[1]);
    }
}

void run_t17_front_sensor_exif_orientation_and_preview_invariant(const std::string &scratch)
{
    printf("=== [T17] b000039 Front Sensor=1/5 EXIF Orientation=6 (4x2 Truth Table) & Preview/Rear Non-Regression ===\n");

    /* T17a: Exhaustive 4-angle x mirror=0/1 truth table for front (sensor 1 & 5) vs rear (sensor 0/2/3/4).
     * Real-silicon b000038 proof: OV32B raw head is at -x (needs 90 deg CW = EXIF 6), Camera.hap sends
     * OHOS_JPEG_ORIENTATION=90 with capture_mirror=0 in portrait -> MUST stay 90 (EXIF 6); when mirror=1
     * horizontally flips raw x, portrait/upside-down head axis flips by 180 deg (90->270 [EXIF 8], 270->90 [EXIF 6]). */
    TCHECK(DijunCamServerCore::ResolveStillExifOrientationDeg(1u, 0, 0u) == 0 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(1u, 90, 0u) == 90 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(1u, 180, 0u) == 180 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(1u, 270, 0u) == 270 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(5u, 0, 0u) == 0 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(5u, 90, 0u) == 90 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(5u, 180, 0u) == 180 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(5u, 270, 0u) == 270,
           "T17a front sensor=1/5 mirror=0 preserves 0->0, 90->90 (EXIF 6), 180->180, 270->270");
    TCHECK(DijunCamServerCore::ResolveStillExifOrientationDeg(1u, 0, 1u) == 0 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(1u, 90, 1u) == 270 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(1u, 180, 1u) == 180 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(1u, 270, 1u) == 90 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(5u, 90, 1u) == 270 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(5u, 270, 1u) == 90,
           "T17a front sensor=1/5 mirror=1 keeps landscape 0/180 and flips portrait 90->270 (EXIF 8), 270->90 (EXIF 6)");
    TCHECK(DijunCamServerCore::ResolveStillExifOrientationDeg(0u, 90, 0u) == 90 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(0u, 90, 1u) == 90 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(2u, 90, 0u) == 90 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(3u, 90, 0u) == 90 &&
               DijunCamServerCore::ResolveStillExifOrientationDeg(4u, 90, 0u) == 90,
           "T17a rear sensors 0/2/3/4 keep 90->90 (EXIF 6) completely unchanged");

    /* T17b: DefaultSensorDesc(1) preserves OHOS_SENSOR_ORIENTATION=270 for upright front preview */
    {
        struct dijun_cam_sensor_desc fdesc{}, rdesc{};
        DefaultSensorDesc(1u, fdesc);
        DefaultSensorDesc(0u, rdesc);
        TCHECK(fdesc.orientation == 270 && rdesc.orientation == 90,
               "T17b DefaultSensorDesc keeps front=270 (upright HStreamRepeat GRAPHIC_FLIP_H_ROT270) & rear=90");
    }

    /* T17c: End-to-end CaptureStill on front device/1 (jpeg_orientation=270 -> EXIF Orientation=6!)
     * and rear device/0 (jpeg_orientation=90 -> EXIF Orientation=6!) */
    {
        const std::string conf_path = scratch + "/t17_prov.conf";
        const std::string diag_path = scratch + "/t17_diag.txt";
        const std::string cam_sock = scratch + "/t17_cam.v1";
        const std::string active_state = scratch + "/t17_active.state";
        const std::string dump_dir = scratch + "/t17_caps";
        (void)mkdir(dump_dir.c_str(), 0755);
        {
            FILE *fp = fopen(conf_path.c_str(), "w");
            if (fp) {
                fprintf(fp, "enable=1\nbackend_mode=aidl_only\ncontrol_sock_path=%s/mock_prov.v1\n", scratch.c_str());
                fclose(fp);
            }
        }
        setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_path.c_str(), 1);
        setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);

        TrackAMockPeer peer;
        CamBackendRouter router;
        TCHECK(router.LoadConfigFile(conf_path.c_str()) == 0, "T17c LoadConfigFile ok");
        peer.backend = &router.aidl_backend();
        peer.blob_omit_exif = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        router.aidl_backend().SetTransportOps(&mops, &peer);
        router.aidl_backend().SetLeaseOps(&lops, nullptr);

        DijunCamServerCore core;
        TCHECK(core.InitAidlBackend(CamBackendRouter::ServerOps(), &router, dump_dir.c_str(), true) == 0, "T17c Init ok");
        ServerThreadHelper runner;
        TCHECK(runner.Start(&core, cam_sock), "T17c ServerRunner started");

        DijunCamClientSession cli;
        TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T17c client connect ok");

        /* Front device/1 portrait capture (OHOS sends jpeg_orientation=90, capture_mirror=0) */
        {
            struct dijun_cam_acquire_resp aresp{};
            TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &aresp) == 0, "T17c acquire front ok");
            TCHECK(cli.ConfigureStreams(160u, 120u, 320u, 240u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0, "T17c cfg front ok");
            struct dijun_cam_settings st{};
            st.session_id = aresp.session_id;
            st.ae_mode = 1u; st.af_mode = 4u; st.awb_mode = 1u;
            st.fps_min = 15; st.fps_max = 30;
            st.jpeg_quality = 92u;
            st.jpeg_orientation = 90;
            st.capture_mirror = 0u;
            TCHECK(cli.UpdateSettings(st) == 0, "T17c UpdateSettings front ok");

            int jfd = -1;
            struct dijun_cam_still_resp sresp{};
            TCHECK(cli.CaptureStill(170u, 320u, 240u, 92u, false, nullptr, &jfd, &sresp, 0u) == 0 && jfd >= 0,
                   "T17c front CaptureStill ok");
            void *jp = mmap(nullptr, sresp.jpeg_bytes, PROT_READ, MAP_SHARED, jfd, 0);
            if (jp != MAP_FAILED) {
                ParsedExifFields ef = parse_jpeg_exif_fields(static_cast<const uint8_t *>(jp), sresp.jpeg_bytes);
                uint32_t sw = 0u, sh = 0u;
                const int sof_rc = dijun_jpeg_extract_blob_payload(
                    static_cast<const uint8_t *>(jp), sresp.jpeg_bytes, nullptr, nullptr, &sw, &sh);
                TCHECK(sof_rc == 0 && sw == 320u && sh == 240u &&
                           ef.found_app1 && ef.orientation == 6u && ef.exif_w == 320u && ef.exif_h == 240u,
                       "T17c front sensor=1 portrait (req=90,mirror=0) SOF0==EXIF==320x240 Orientation=6");
                munmap(jp, sresp.jpeg_bytes);
            }
            if (jfd >= 0) close(jfd);

            /* Mirrored front portrait capture (req=90, mirror=1 -> EXIF Orientation=8) */
            st.capture_mirror = 1u;
            TCHECK(cli.UpdateSettings(st) == 0, "T17c UpdateSettings front mirror=1 ok");
            int jmfd = -1;
            struct dijun_cam_still_resp msresp{};
            TCHECK(cli.CaptureStill(172u, 320u, 240u, 92u, false, nullptr, &jmfd, &msresp, 0u) == 0 && jmfd >= 0,
                   "T17c front mirrored CaptureStill ok");
            void *jmp = mmap(nullptr, msresp.jpeg_bytes, PROT_READ, MAP_SHARED, jmfd, 0);
            if (jmp != MAP_FAILED) {
                ParsedExifFields mef = parse_jpeg_exif_fields(static_cast<const uint8_t *>(jmp), msresp.jpeg_bytes);
                TCHECK(mef.found_app1 && mef.orientation == 8u && mef.exif_w == 320u && mef.exif_h == 240u,
                       "T17c front sensor=1 mirrored portrait (req=90,mirror=1) wrote EXIF Orientation=8");
                munmap(jmp, msresp.jpeg_bytes);
            }
            if (jmfd >= 0) close(jmfd);
            cli.ReleaseSession(0);
        }

        /* Rear device/0 portrait capture (OHOS sends jpeg_orientation=90) */
        {
            struct dijun_cam_acquire_resp aresp{};
            TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0, "T17c acquire rear ok");
            TCHECK(cli.ConfigureStreams(160u, 120u, 320u, 240u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0, "T17c cfg rear ok");
            struct dijun_cam_settings st{};
            st.session_id = aresp.session_id;
            st.ae_mode = 1u; st.af_mode = 4u; st.awb_mode = 1u;
            st.fps_min = 15; st.fps_max = 30;
            st.jpeg_quality = 95u;
            st.jpeg_orientation = 90;
            TCHECK(cli.UpdateSettings(st) == 0, "T17c UpdateSettings rear ok");

            int jfd = -1;
            struct dijun_cam_still_resp sresp{};
            TCHECK(cli.CaptureStill(171u, 320u, 240u, 95u, false, nullptr, &jfd, &sresp, 0u) == 0 && jfd >= 0,
                   "T17c rear CaptureStill ok");
            void *jp = mmap(nullptr, sresp.jpeg_bytes, PROT_READ, MAP_SHARED, jfd, 0);
            if (jp != MAP_FAILED) {
                ParsedExifFields ef = parse_jpeg_exif_fields(static_cast<const uint8_t *>(jp), sresp.jpeg_bytes);
                TCHECK(ef.found_app1 && ef.orientation == 6u,
                       "T17c rear sensor=0 still kept EXIF Orientation=6 unchanged");
                munmap(jp, sresp.jpeg_bytes);
            }
            if (jfd >= 0) close(jfd);
            cli.ReleaseSession(0);
        }

        cli.Disconnect();
        runner.Stop();
        router.Shutdown();
        peer.Cleanup();
        unlink(conf_path.c_str());
        unlink(diag_path.c_str());
        unlink(active_state.c_str());
        unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
        unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
    }
}

void run_t18_sync_darkroom_sdk_metadata_and_anti_oob_invariants()
{
    printf("=== [T18] b000038 Rear 0x9002 Sync Darkroom com.xiaomi.camera.sdk.enabled & Zero-Padding Anti-OOB ===\n");

    /* T18a: Rear 0x9002 injects com.xiaomi.camera.sdk.enabled=1 in BOTH sessionParams and BLOB CaptureRequest,
     * leaves isThirdApp/thirdJpegrEnabled/thirdPartyYUVSnapshot unset, and keeps IAllocator reservedSize==0 */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.expose_sdk_vtags = true;
        peer.expose_snapshot_vtags = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T18a Init ok");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T18a ConfigureStreams rear 0x9002 ok");

        TCHECK(peer.session_params_had_sdk_enabled && peer.session_params_sdk_enabled_val == 1u,
               "T18a sessionParams injected dynamically verified com.xiaomi.camera.sdk.enabled=1 (BYTE)");
        TCHECK(!peer.session_params_had_is_third_app && !peer.session_params_had_third_jpegr,
               "T18a isThirdApp & thirdJpegrEnabled strictly UNSET (preserves CameraUser::MIUI + 0x9002 SAT!)");
        TCHECK(peer.alloc_calls_total > 0u && !peer.saw_nonzero_alloc_reserved_size,
               "T18a ALL IAllocator::allocate2 calls strictly enforce reservedSize==0 (zero padding cheat)");

        const size_t sbytes = 4u * 1024u * 1024u;
        int smfd = make_memfd("t18a_blob", static_cast<uint32_t>(sbytes));
        void *smap = mmap(nullptr, sbytes, PROT_READ | PROT_WRITE, MAP_SHARED, smfd, 0);
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u; srp.frame_number = 180u; srp.width = 320u; srp.height = 240u; srp.stride = 512u;
        size_t blen = 0u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == 0 &&
                   blen >= 64u,
               "T18a rear 0x9002 Sync Darkroom BLOB CaptureStill ok");
        TCHECK(peer.last_req_capture_intent == 2u &&
                   peer.last_req_had_sdk_enabled && peer.last_req_sdk_enabled_val == 1u &&
                   !peer.last_req_had_third_party_yuv,
               "T18a BLOB CaptureRequest carried STILL_CAPTURE(2) + sdk.enabled=1 + thirdPartyYUVSnapshot UNSET");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.sdk_sync_snapshot_enabled && d.sat_0x9002_enabled,
               "T18a diag recorded sdk_sync_snapshot_enabled=1 & sat_0x9002_enabled=1");
        munmap(smap, sbytes);
        close(smfd);

        /* T18b: Front 0x0 NORMAL MUST NOT set com.xiaomi.camera.sdk.enabled */
        TCHECK(b.ConfigureStreams(1u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 0u, false, nullptr, 0u, nullptr) == 0,
               "T18b ConfigureStreams front 0x0 ok");
        b.GetDiag(&d);
        TCHECK(!peer.session_params_had_sdk_enabled && !d.sdk_sync_snapshot_enabled,
               "T18b front 0x0 NORMAL leaves com.xiaomi.camera.sdk.enabled unset");

        b.Shutdown();
        peer.Cleanup();
    }

    /* T18c: Zero blind writes when provider does NOT advertise com.xiaomi.camera.sdk.enabled */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.expose_sdk_vtags = false;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T18c Init ok");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T18c ConfigureStreams rear ok without sdk vtags");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(!peer.session_params_had_sdk_enabled && !d.sdk_sync_snapshot_enabled,
               "T18c zero blind writes when com.xiaomi.camera.sdk.enabled unadvertised");
        b.Shutdown();
        peer.Cleanup();
    }
}

void run_t19_b000039_a3a_close_session_after_flush_timeout()
{
    printf("=== [T19] b000039 Bug A3a SESS_CLOSE Always Sent After FLUSH -ETIMEDOUT / Non-Fatal Error Before FD Close ===\n");

    /* T19a: FLUSH -> -ETIMEDOUT MUST still execute DIJUN_AIDL_TX_SESS_CLOSE BEFORE RELEASE_SESSION & CLOSE_BINDER */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.inject_flush_rc = -ETIMEDOUT;
        peer.record_close_trace = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T19a Init ok");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T19a ConfigureStreams ok");
        peer.close_trace.clear();
        b.Shutdown();
        TCHECK(peer.flush_calls == 1u && peer.close_calls == 1u,
               "T19a FLUSH -> -ETIMEDOUT still issued DIJUN_AIDL_TX_SESS_CLOSE (1/1)");
        TCHECK(peer.close_trace.size() == 4u &&
                   peer.close_trace[0] == "FLUSH" &&
                   peer.close_trace[1] == "CLOSE" &&
                   peer.close_trace[2] == "RELEASE_SESSION" &&
                   peer.close_trace[3] == "CLOSE_BINDER",
               "T19a exact teardown order FLUSH -> CLOSE -> RELEASE_SESSION -> CLOSE_BINDER");
        peer.Cleanup();
    }

    /* T19b: FLUSH -> non-fatal -EIO MUST still execute DIJUN_AIDL_TX_SESS_CLOSE before FD close */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.inject_flush_rc = -EIO;
        peer.record_close_trace = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T19b Init ok");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T19b ConfigureStreams ok");
        peer.close_trace.clear();
        b.Shutdown();
        TCHECK(peer.flush_calls == 1u && peer.close_calls == 1u &&
                   peer.close_trace.size() == 4u &&
                   peer.close_trace[0] == "FLUSH" && peer.close_trace[1] == "CLOSE" &&
                   peer.close_trace[3] == "CLOSE_BINDER",
               "T19b FLUSH -> -EIO still issued DIJUN_AIDL_TX_SESS_CLOSE before CLOSE_BINDER");
        peer.Cleanup();
    }

    /* T19c: FLUSH -> true transport-dead -EPIPE MUST latch dead and skip SESS_CLOSE / RELEASE_SESSION */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.inject_flush_rc = -EPIPE;
        peer.record_close_trace = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T19c Init ok");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T19c ConfigureStreams ok");
        peer.close_trace.clear();
        b.Shutdown();
        TCHECK(peer.flush_calls == 1u && peer.close_calls == 0u &&
                   peer.close_trace.size() == 2u &&
                   peer.close_trace[0] == "FLUSH" && peer.close_trace[1] == "CLOSE_BINDER",
               "T19c FLUSH -> -EPIPE skipped SESS_CLOSE and released binder immediately");
        peer.Cleanup();
    }

    /* T19d: Real Linux 6.18 per-tid Binder transaction_stack & late BR_REPLY adversarial suite.
     * Mock ioctl tracks transaction_stack[tid], pending_replies[tid], and late_replies[tid]
     * keyed by real Linux syscall(SYS_gettid):
     *   - T19d-neg:  Same-tid sync SESS_CLOSE after un-replied PROC_REQ timeout triggers
     *                BR_FAILED_REPLY (close NOT delivered) AND stale late BR_REPLY sits on T0.
     *   - T19d-pos1: PROC_REQ sync timeout on T0 -> CloseActiveSessionIo() dispatches SESS_CLOSE
     *                on fresh tid W != T0 (stack empty), leaves T0's late BR_REPLY untouched,
     *                joins W strictly before close(bfd).
     *   - T19d-pos2: SESS_FLUSH timeout on W1 -> SESS_CLOSE via DefaultTransact runs on fresh
     *                W2 (W2 != T0 && W2 != W1), leaves W1's late BR_REPLY untouched, rc == 0.
     *   - T19d-pos3: Full CloseActiveSessionIo() with stale==false and hung SESS_FLUSH delivers
     *                SESS_CLOSE on distinct fresh tid W2 with active_isolated_workers == 0.
     *   - T19d-pos4: Hung SESS_CLOSE returns bounded -ETIMEDOUT, latches transport_dead_,
     *                follow-up fast-fails -EPIPE, active_isolated_workers == 0 before close(bfd).
     *   - T19d-pos5: Follow-up PROC_REQ called on dirty T0 automatically isolates onto a clean tid. */
    {
        static constexpr uint32_t kT19dBrFailedReply = static_cast<uint32_t>(_IO('r', 17));
        static constexpr uint32_t kT19dBcReqDeath    = static_cast<uint32_t>(_IOW('c', 14, uint8_t[12]));
        static constexpr uint32_t kT19dBcClrDeath    = static_cast<uint32_t>(_IOW('c', 15, uint8_t[12]));

        struct PerTidReply {
            uint32_t tag = 0u;
            bool     is_failed = false;
        };
        struct PerTidHookCtx {
            int wake_wfd = -1;
            bool hang_proc_req = false;
            bool hang_flush = false;
            bool hang_close = false;
            bool inject_late_on_timeout_read = false;
            uint8_t rep_ok[32]{};
            size_t rep_ok_sz = 0u;
            uint8_t rep_stale[32]{};
            size_t rep_stale_sz = 0u;
            pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
            std::unordered_map<int, std::vector<uint32_t>> tx_stack;
            std::unordered_map<int, std::deque<PerTidReply>> pending_replies;
            std::unordered_map<int, std::deque<uint32_t>> late_replies;
            std::vector<std::pair<uint32_t, int>> tx_history;
            std::vector<int> close_delivered_tids;
            std::vector<int> flush_seen_tids;
            std::vector<int> proc_req_tids;
            uint32_t same_tid_failed_replies = 0u;
            uint32_t stale_replies_consumed = 0u;
            uint32_t close_seen = 0u;
            uint32_t flush_seen = 0u;
            bool close_binder_called = false;
            int active_workers_at_close_check = -1;
        };

        auto init_ctx = [](PerTidHookCtx &c) {
            struct dijun_aidl_parcel_buf tmp{};
            dijun_aidl_parcel_init(&tmp, c.rep_ok, sizeof(c.rep_ok));
            dijun_aidl_parcel_write_i32(&tmp, 0);
            c.rep_ok_sz = tmp.size;
            dijun_aidl_parcel_init(&tmp, c.rep_stale, sizeof(c.rep_stale));
            dijun_aidl_parcel_write_i32(&tmp, 0x5A5A);
            c.rep_stale_sz = tmp.size;
        };

        auto hook = [](int fd, unsigned long req, void *arg, void *ctx) -> int {
            auto *st = static_cast<PerTidHookCtx *>(ctx);
            if (req != kHostIoctlWriteRead || !arg) return 0;
            const int tid = static_cast<int>(syscall(SYS_gettid));
            auto *bwr = static_cast<HostBinderWriteRead *>(arg);
            bwr->write_consumed = 0u;
            bwr->read_consumed = 0u;
            if (bwr->write_size > 0u && bwr->write_buffer != 0u) {
                const auto *wb = reinterpret_cast<const uint8_t *>(static_cast<uintptr_t>(bwr->write_buffer));
                size_t pos = 0u;
                while (pos + 4u <= static_cast<size_t>(bwr->write_size)) {
                    uint32_t cmd = 0u;
                    memcpy(&cmd, wb + pos, 4u);
                    pos += 4u;
                    if (cmd == kHostBcTransaction && pos + sizeof(HostBinderTxnData) <= static_cast<size_t>(bwr->write_size)) {
                        HostBinderTxnData tx{};
                        memcpy(&tx, wb + pos, sizeof(tx));
                        pos += sizeof(tx);
                        bool wake = false;
                        pthread_mutex_lock(&st->mu);
                        const bool is_sync = ((tx.flags & 0x01u) == 0u);
                        if (is_sync && !st->tx_stack[tid].empty()) {
                            /* Real Linux 6.18 Binder rejects reusing a thread with non-NULL transaction_stack! */
                            ++st->same_tid_failed_replies;
                            st->pending_replies[tid].push_back(PerTidReply{0u, true});
                            wake = true;
                        } else {
                            if (is_sync) {
                                st->tx_stack[tid].push_back(tx.code);
                            }
                            st->tx_history.push_back({tx.code, tid});
                            bool do_reply = true;
                            if (tx.code == DIJUN_AIDL_TX_SESS_PROC_REQ) {
                                st->proc_req_tids.push_back(tid);
                                do_reply = !st->hang_proc_req;
                            } else if (tx.code == DIJUN_AIDL_TX_SESS_FLUSH) {
                                ++st->flush_seen;
                                st->flush_seen_tids.push_back(tid);
                                do_reply = !st->hang_flush;
                            } else if (tx.code == DIJUN_AIDL_TX_SESS_CLOSE) {
                                ++st->close_seen;
                                st->close_delivered_tids.push_back(tid);
                                do_reply = !st->hang_close;
                            }
                            if (is_sync && do_reply) {
                                st->pending_replies[tid].push_back(PerTidReply{tx.code, false});
                                wake = true;
                            }
                        }
                        pthread_mutex_unlock(&st->mu);
                        if (wake) {
                            uint8_t wb1 = 1u;
                            (void)write(st->wake_wfd, &wb1, 1u);
                        }
                    } else if (cmd == kHostBcFreeBuffer && pos + 8u <= static_cast<size_t>(bwr->write_size)) {
                        pos += 8u;
                    } else if (cmd == kT19dBcReqDeath || cmd == kT19dBcClrDeath) {
                        if (pos + 12u <= static_cast<size_t>(bwr->write_size)) pos += 12u;
                    } else if (cmd == kHostBcIncrefs || cmd == kHostBcAcquire || cmd == kHostBcRelease || cmd == kHostBcDecrefs) {
                        if (pos + 4u <= static_cast<size_t>(bwr->write_size)) pos += 4u;
                    }
                }
                bwr->write_consumed = bwr->write_size;
                if (bwr->read_size == 0u) return 0;
            }
            if (bwr->read_size > 0u && bwr->read_buffer != 0u) {
                uint8_t dr = 0u;
                if (fd >= 0) (void)read(fd, &dr, 1u);
                bool have_failed = false;
                bool have_late = false;
                bool have_ok = false;
                pthread_mutex_lock(&st->mu);
                if (!st->pending_replies[tid].empty() && st->pending_replies[tid].front().is_failed) {
                    st->pending_replies[tid].pop_front();
                    have_failed = true;
                } else if (!st->late_replies[tid].empty()) {
                    st->late_replies[tid].pop_front();
                    ++st->stale_replies_consumed;
                    have_late = true;
                } else if (!st->pending_replies[tid].empty()) {
                    st->pending_replies[tid].pop_front();
                    if (!st->tx_stack[tid].empty()) st->tx_stack[tid].pop_back();
                    have_ok = true;
                }
                pthread_mutex_unlock(&st->mu);

                auto *rb = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(bwr->read_buffer));
                size_t rpos = 0u;
                if (have_failed) {
                    memcpy(rb + rpos, &kT19dBrFailedReply, 4u); rpos += 4u;
                    bwr->read_consumed = rpos;
                } else if (have_late) {
                    memcpy(rb + rpos, &kHostBrReply, 4u); rpos += 4u;
                    HostBinderTxnData tr{};
                    tr.data_size = st->rep_stale_sz;
                    tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(st->rep_stale));
                    memcpy(rb + rpos, &tr, sizeof(tr)); rpos += sizeof(tr);
                    bwr->read_consumed = rpos;
                } else if (have_ok) {
                    memcpy(rb + rpos, &kHostBrReply, 4u); rpos += 4u;
                    HostBinderTxnData tr{};
                    tr.data_size = st->rep_ok_sz;
                    tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(st->rep_ok));
                    memcpy(rb + rpos, &tr, sizeof(tr)); rpos += sizeof(tr);
                    bwr->read_consumed = rpos;
                }
            }
            return 0;
        };

        const int caller_tid = static_cast<int>(syscall(SYS_gettid));

        /* T19d-neg: Prove raw same-tid sync SESS_CLOSE after PROC_REQ timeout triggers BR_FAILED_REPLY
         * and leaves stale late BR_REPLY sitting in T0's per-thread queue! */
        {
            PerTidHookCtx hctx{};
            init_ctx(hctx);
            hctx.hang_proc_req = true;
            int pfd[2] = {-1, -1};
            TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T19d-neg pipe2 ok");
            hctx.wake_wfd = pfd[1];

            Os4AidlHalBackend::SetHostBinderIoctlHook(hook, &hctx);
            Os4AidlHalBackend b;
            struct dijun_aidl_backend_cfg cfg{};
            Os4AidlHalBackend::InitDefaultConfig(&cfg);
            cfg.transact_timeout_ms = 50u;
            b.ConfigureStandby(&cfg);
            TCHECK(b.AttachHostBinderFdForTest(pfd[0], true) == 0, "T19d-neg attach fd ok");

            uint8_t qb[64]{}, rb[64]{};
            struct dijun_aidl_parcel_buf qp{}, rp{};
            dijun_aidl_parcel_init(&qp, qb, sizeof(qb));
            dijun_aidl_parcel_init(&rp, rb, sizeof(rb));
            dijun_aidl_parcel_write_interface_token(&qp, DIJUN_AIDL_SESSION_DESCRIPTOR);
            int prc = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0u, &qp, &rp);
            TCHECK(prc == -ETIMEDOUT, "T19d-neg hung PROC_REQ returns -ETIMEDOUT");
            TCHECK(b.IsTidDirtyForTest(caller_tid), "T19d-neg marked caller tid dirty after sync timeout");

            /* Queue late BR_REPLY (0x5A5A) onto caller_tid's per-thread queue */
            pthread_mutex_lock(&hctx.mu);
            hctx.late_replies[caller_tid].push_back(0x5A5Au);
            pthread_mutex_unlock(&hctx.mu);

            /* Raw same-tid sync SESS_CLOSE MUST hit BR_FAILED_REPLY and NOT deliver SESS_CLOSE */
            struct {
                uint32_t cmd;
                HostBinderTxnData txn;
            } __attribute__((packed)) raw_tx{};
            raw_tx.cmd = kHostBcTransaction;
            raw_tx.txn.target_ptr = 300u;
            raw_tx.txn.code = DIJUN_AIDL_TX_SESS_CLOSE;
            raw_tx.txn.flags = 0u;
            HostBinderWriteRead bwr_w{};
            bwr_w.write_size = sizeof(raw_tx);
            bwr_w.write_buffer = reinterpret_cast<uintptr_t>(&raw_tx);
            TCHECK(hook(pfd[0], kHostIoctlWriteRead, &bwr_w, &hctx) == 0, "T19d-neg raw write ok");
            uint8_t rbuf_raw[128]{};
            HostBinderWriteRead bwr_r{};
            bwr_r.read_size = sizeof(rbuf_raw);
            bwr_r.read_buffer = reinterpret_cast<uintptr_t>(rbuf_raw);
            TCHECK(hook(pfd[0], kHostIoctlWriteRead, &bwr_r, &hctx) == 0, "T19d-neg raw read ok");
            uint32_t br_code = 0u;
            if (bwr_r.read_consumed >= 4u) memcpy(&br_code, rbuf_raw, 4u);
            TCHECK(br_code == kT19dBrFailedReply && hctx.same_tid_failed_replies == 1u && hctx.close_seen == 0u,
                   "T19d-neg same-tid sync SESS_CLOSE rejected with BR_FAILED_REPLY (close NOT delivered)");

            /* Next read on dirty T0 consumes stale late reply (0x5A5A) proving mis-read hazard */
            bwr_r = {};
            bwr_r.read_size = sizeof(rbuf_raw);
            bwr_r.read_buffer = reinterpret_cast<uintptr_t>(rbuf_raw);
            TCHECK(hook(pfd[0], kHostIoctlWriteRead, &bwr_r, &hctx) == 0, "T19d-neg raw stale read ok");
            TCHECK(hctx.stale_replies_consumed == 1u,
                   "T19d-neg dirty tid read consumed stale late BR_REPLY");

            b.InvokeDefaultCloseBinderForTest();
            close(pfd[1]);
            Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
        }

        /* T19d-pos1: PROC_REQ sync timeout on T0 -> CloseActiveSessionIo() runs SESS_CLOSE on fresh tid W != T0
         * without touching T0's late BR_REPLY, joins W strictly before close(bfd)! */
        {
            PerTidHookCtx hctx{};
            init_ctx(hctx);
            hctx.hang_proc_req = true;
            hctx.hang_close = false;
            int pfd[2] = {-1, -1};
            TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T19d-pos1 pipe2 ok");
            hctx.wake_wfd = pfd[1];

            Os4AidlHalBackend::SetHostBinderIoctlHook(hook, &hctx);
            Os4AidlHalBackend b;
            struct dijun_aidl_backend_cfg cfg{};
            Os4AidlHalBackend::InitDefaultConfig(&cfg);
            cfg.transact_timeout_ms = 50u;
            b.ConfigureStandby(&cfg);
            TCHECK(b.AttachHostBinderFdForTest(pfd[0], true) == 0, "T19d-pos1 attach fd ok");

            uint8_t qb[64]{}, rb[64]{};
            struct dijun_aidl_parcel_buf qp{}, rp{};
            dijun_aidl_parcel_init(&qp, qb, sizeof(qb));
            dijun_aidl_parcel_init(&rp, rb, sizeof(rb));
            dijun_aidl_parcel_write_interface_token(&qp, DIJUN_AIDL_SESSION_DESCRIPTOR);
            int prc = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0u, &qp, &rp);
            TCHECK(prc == -ETIMEDOUT && b.GetHostBinderFdForTest() >= 0 && b.IsTidDirtyForTest(caller_tid),
                   "T19d-pos1 PROC_REQ timeout kept fd open and marked T0 dirty");

            /* Queue late BR_REPLY onto T0; CloseActiveSessionIo MUST NOT swallow it! */
            pthread_mutex_lock(&hctx.mu);
            hctx.late_replies[caller_tid].push_back(0x5A5Au);
            pthread_mutex_unlock(&hctx.mu);

            b.SetActiveSessionHandleForTest(300u, true);
            TCHECK(b.FlushAndCloseSession() == 0, "T19d-pos1 FlushAndCloseSession ok");
            TCHECK(hctx.close_seen == 1u && hctx.same_tid_failed_replies == 0u && hctx.stale_replies_consumed == 0u,
                   "T19d-pos1 SESS_CLOSE delivered cleanly with 0 BR_FAILED_REPLY and 0 stale consumes");
            TCHECK(hctx.close_delivered_tids.size() == 1u && hctx.close_delivered_tids[0] != caller_tid,
                   "T19d-pos1 SESS_CLOSE executed on fresh tid W != T0");
            TCHECK(hctx.late_replies[caller_tid].size() == 1u,
                   "T19d-pos1 T0 late BR_REPLY remained untouched");
            TCHECK(b.GetActiveIsolatedWorkersForTest() == 0u,
                   "T19d-pos1 zero active isolated workers before close(bfd)");

            /* T19d-pos5: Calling PROC_REQ again on dirty T0 automatically isolates onto a clean tid! */
            hctx.hang_proc_req = false;
            dijun_aidl_parcel_init(&qp, qb, sizeof(qb));
            dijun_aidl_parcel_init(&rp, rb, sizeof(rb));
            dijun_aidl_parcel_write_interface_token(&qp, DIJUN_AIDL_SESSION_DESCRIPTOR);
            int prc2 = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0u, &qp, &rp);
            TCHECK(prc2 == 0 && hctx.proc_req_tids.size() == 2u && hctx.proc_req_tids[1] != caller_tid &&
                       hctx.same_tid_failed_replies == 0u && hctx.stale_replies_consumed == 0u,
                   "T19d-pos5 retry PROC_REQ on dirty T0 isolated onto fresh clean tid");
            TCHECK(b.GetActiveIsolatedWorkersForTest() == 0u,
                   "T19d-pos5 zero active isolated workers before close(bfd)");

            b.InvokeDefaultCloseBinderForTest();
            close(pfd[1]);
            Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
        }

        /* T19d-pos2/pos3/pos4: SESS_FLUSH timeout on W1 -> SESS_CLOSE on fresh W2 != T0 && W2 != W1
         * (both direct DefaultTransact and full CloseActiveSessionIo with stale==false), plus hung
         * SESS_CLOSE latches transport_dead_ and joins workers before close(bfd). */
        {
            PerTidHookCtx hctx{};
            init_ctx(hctx);
            hctx.hang_flush = true;
            hctx.hang_close = false;
            int pfd[2] = {-1, -1};
            TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T19d-pos2 pipe2 ok");
            hctx.wake_wfd = pfd[1];

            Os4AidlHalBackend::SetHostBinderIoctlHook(hook, &hctx);
            Os4AidlHalBackend b;
            struct dijun_aidl_backend_cfg cfg{};
            Os4AidlHalBackend::InitDefaultConfig(&cfg);
            cfg.transact_timeout_ms = 60u;
            b.ConfigureStandby(&cfg);
            TCHECK(b.AttachHostBinderFdForTest(pfd[0], true) == 0, "T19d-pos2 attach fd ok");

            uint8_t qb[64]{}, rb[64]{};
            struct dijun_aidl_parcel_buf qp{}, rp{};
            dijun_aidl_parcel_init(&qp, qb, sizeof(qb));
            dijun_aidl_parcel_init(&rp, rb, sizeof(rb));
            dijun_aidl_parcel_write_interface_token(&qp, DIJUN_AIDL_SESSION_DESCRIPTOR);
            int frc = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_FLUSH, 0u, &qp, &rp);
            TCHECK(frc == -ETIMEDOUT, "T19d-pos2 hung FLUSH returned -ETIMEDOUT");
            TCHECK(b.GetHostBinderFdForTest() >= 0, "T19d-pos2 FLUSH timeout kept live Binder fd open");
            TCHECK(hctx.flush_seen_tids.size() == 1u && hctx.flush_seen_tids[0] != caller_tid,
                   "T19d-pos2 FLUSH ran on fresh worker W1 != T0");
            const int w1_tid = hctx.flush_seen_tids.empty() ? -1 : hctx.flush_seen_tids[0];
            TCHECK(b.IsTidDirtyForTest(w1_tid), "T19d-pos2 W1 marked dirty after FLUSH timeout");
            pthread_mutex_lock(&hctx.mu);
            hctx.late_replies[w1_tid].push_back(0x5A5Au);
            pthread_mutex_unlock(&hctx.mu);

            /* Immediately follow up with SESS_CLOSE -> MUST run on fresh W2 != T0 && W2 != W1! */
            dijun_aidl_parcel_init(&qp, qb, sizeof(qb));
            dijun_aidl_parcel_init(&rp, rb, sizeof(rb));
            dijun_aidl_parcel_write_interface_token(&qp, DIJUN_AIDL_SESSION_DESCRIPTOR);
            int crc = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_CLOSE, 0u, &qp, &rp);
            TCHECK(crc == 0 && hctx.flush_seen == 1u && hctx.close_seen == 1u &&
                       hctx.same_tid_failed_replies == 0u && hctx.stale_replies_consumed == 0u,
                   "T19d-pos2 follow-up SESS_CLOSE succeeded rc==0 on live fd after FLUSH -ETIMEDOUT");
            TCHECK(hctx.close_delivered_tids.size() == 1u &&
                       hctx.close_delivered_tids[0] != caller_tid &&
                       hctx.close_delivered_tids[0] != w1_tid,
                   "T19d-pos2 SESS_CLOSE ran on fresh W2 != T0 && W2 != W1");
            TCHECK(hctx.late_replies[w1_tid].size() == 1u,
                   "T19d-pos2 W1 late BR_REPLY untouched");
            TCHECK(b.GetActiveIsolatedWorkersForTest() == 0u,
                   "T19d-pos2 zero active isolated workers");

            /* T19d-pos3: Full CloseActiveSessionIo() with stale==false, hung FLUSH -> clean SESS_CLOSE */
            b.SetActiveSessionHandleForTest(300u, false);
            TCHECK(b.FlushAndCloseSession() == 0, "T19d-pos3 FlushAndCloseSession ok");
            TCHECK(hctx.flush_seen == 2u && hctx.close_seen == 2u &&
                       hctx.same_tid_failed_replies == 0u && hctx.stale_replies_consumed == 0u,
                   "T19d-pos3 CloseActiveSessionIo delivered SESS_CLOSE after hung SESS_FLUSH");
            TCHECK(hctx.flush_seen_tids.size() == 2u && hctx.close_delivered_tids.size() == 2u &&
                       hctx.close_delivered_tids[1] != hctx.flush_seen_tids[1] &&
                       hctx.close_delivered_tids[1] != caller_tid,
                   "T19d-pos3 FLUSH and SESS_CLOSE used distinct fresh tids");
            TCHECK(b.GetActiveIsolatedWorkersForTest() == 0u,
                   "T19d-pos3 zero active isolated workers");

            /* T19d-pos4: If SESS_CLOSE itself hangs, bounded timeout returns -ETIMEDOUT AND latches transport_dead_ */
            hctx.hang_close = true;
            dijun_aidl_parcel_init(&qp, qb, sizeof(qb));
            dijun_aidl_parcel_init(&rp, rb, sizeof(rb));
            dijun_aidl_parcel_write_interface_token(&qp, DIJUN_AIDL_SESSION_DESCRIPTOR);
            int crc_hang = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_CLOSE, 0u, &qp, &rp);
            TCHECK(crc_hang == -ETIMEDOUT, "T19d-pos4 hung SESS_CLOSE bounded timeout returns -ETIMEDOUT");
            int crc_after = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_CLOSE, 0u, &qp, &rp);
            TCHECK(crc_after == -EPIPE, "T19d-pos4 hung SESS_CLOSE latched transport_dead_ (-EPIPE fast-fail)");
            TCHECK(b.GetActiveIsolatedWorkersForTest() == 0u,
                   "T19d-pos4 zero active isolated workers strictly before close(bfd)");

            b.InvokeDefaultCloseBinderForTest();
            close(pfd[1]);
            Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
            printf("[T19d] per_tid_binder neg=BR_FAILED_REPLY+stale_read pos=isolated_fresh_tids(PROC_REQ,FLUSH,CLOSE)+join_before_close\n");
        }
    }
}

void run_t20_b000039_a2b_heic_disable_and_0x9002_blob_accounting()
{
    printf("=== [T20] b000039 Bug A2b xiaomi.HeicSnapshot.enabled=0 & 0x9002 Valid/Corrupt BLOB Accounting ===\n");

    /* T20a: Rear 0x9002 injects BOTH sdk.enabled=1 AND xiaomi.HeicSnapshot.enabled=0 (TYPE_BYTE)
     * in sessionParams & BLOB CaptureRequest; valid BLOB increments stills_ok.blob++, corrupt BLOB
     * fails closed with blob_rej++ without incrementing stills_ok.blob. */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.expose_sdk_vtags = true;
        peer.expose_heic_vtag = true;
        peer.expose_snapshot_vtags = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T20a Init ok");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T20a ConfigureStreams rear 0x9002 ok");
        TCHECK(peer.session_params_had_sdk_enabled && peer.session_params_sdk_enabled_val == 1u &&
                   peer.session_params_had_heic_enabled && peer.session_params_heic_enabled_val == 0u,
               "T20a rear 0x9002 sessionParams carries sdk.enabled=1 AND xiaomi.HeicSnapshot.enabled=0 (BYTE)");
        TCHECK(!peer.saw_nonzero_alloc_reserved_size,
               "T20a zero reservedSize padding hack preserved");

        const size_t sbytes = 4u * 1024u * 1024u;
        int smfd = make_memfd("t20a_blob", static_cast<uint32_t>(sbytes));
        void *smap = mmap(nullptr, sbytes, PROT_READ | PROT_WRITE, MAP_SHARED, smfd, 0);
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u; srp.frame_number = 200u; srp.width = 320u; srp.height = 240u; srp.stride = 512u;
        size_t blen = 0u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == 0 &&
                   blen >= 64u,
               "T20a valid rear 0x9002 JPEG BLOB capture succeeds");
        TCHECK(peer.last_req_had_sdk_enabled && peer.last_req_sdk_enabled_val == 1u &&
                   peer.last_req_had_heic_enabled && peer.last_req_heic_enabled_val == 0u,
               "T20a rear 0x9002 BLOB CaptureRequest carries sdk.enabled=1 AND xiaomi.HeicSnapshot.enabled=0");

        struct dijun_aidl_backend_diag d1{};
        b.GetDiag(&d1);
        TCHECK(d1.still_blob_captures_ok == 1u && d1.still_blob_integrity_rejects == 0u,
               "T20a valid BLOB incremented still_blob_captures_ok==1 with blob_rej==0");
        char diag_line[4096]{};
        const size_t dlen = b.FormatDiagSummary(diag_line, sizeof(diag_line));
        TCHECK(dlen > 0u &&
                   strstr(diag_line, "stills_ok=total:1,nv12:0,blob:1,raw16:0\n") != nullptr &&
                   strstr(diag_line, "still_blob=ok:1,") != nullptr,
               "T20a FormatDiagSummary reports stills_ok=total:1,nv12:0,blob:1,raw16:0 & still_blob=ok:1");

        /* Corrupt BLOB MUST still Fail-Closed with -EBADMSG and blob_rej++ */
        peer.blob_inject_corrupt = true;
        srp.frame_number = 201u;
        blen = 0u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == -EBADMSG,
               "T20a corrupt rear 0x9002 BLOB fails closed (-EBADMSG)");
        peer.blob_inject_corrupt = false;
        struct dijun_aidl_backend_diag d2{};
        b.GetDiag(&d2);
        TCHECK(d2.still_blob_captures_ok == 1u && d2.still_blob_integrity_rejects == 1u,
               "T20a corrupt BLOB kept still_blob_captures_ok==1 and incremented blob_rej==1");
        munmap(smap, sbytes);
        close(smfd);

        /* T20b: Front 0x0 NORMAL and Rear 0x8004 VIDEO MUST NOT inject sdk.enabled or HeicSnapshot.enabled */
        TCHECK(b.ConfigureStreams(1u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 0u, false, nullptr, 0u, nullptr) == 0,
               "T20b ConfigureStreams front 0x0 ok");
        TCHECK(!peer.session_params_had_sdk_enabled && !peer.session_params_had_heic_enabled,
               "T20b front 0x0 leaves both sdk.enabled and HeicSnapshot.enabled UNSET");

        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 160u, 120u, 0,
                                  320u, 240u, 2u, false, nullptr, 0u, nullptr) == 0,
               "T20b ConfigureStreams rear 0x8004 video ok");
        TCHECK(!peer.session_params_had_sdk_enabled && !peer.session_params_had_heic_enabled,
               "T20b rear 0x8004 video preserves ResolveHalOpMode and leaves sdk/heic tags UNSET");

        b.Shutdown();
        peer.Cleanup();
    }

    /* T20c: Zero blind writes when xiaomi.HeicSnapshot.enabled is NOT advertised by provider */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.expose_sdk_vtags = true;
        peer.expose_heic_vtag = false;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T20c Init ok");
        TCHECK(b.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  320u, 240u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T20c ConfigureStreams rear 0x9002 ok");
        TCHECK(peer.session_params_had_sdk_enabled && !peer.session_params_had_heic_enabled,
               "T20c zero blind writes when xiaomi.HeicSnapshot.enabled unadvertised");
        b.Shutdown();
        peer.Cleanup();
    }
}

void run_t21_b000040_q4_q5_1_q5_2_q5_3_guards()
{
    printf("=== [T21] b000040 Q4 NPU Tag Guard, Q5-1 60fps SessionParams, Q5-2 2336x1080 Guard & Q5-3 Front Video 180deg NV12 ===\n");

    /* T21a (R4): Rear 0x9002 keeps xiaomi.HeicSnapshot.enabled=0 AND removes Q4's
     * temporary zero-overrides on mivi.supernight.mode, supernight.enabled,
     * superResolution.enabled, hdr.sr/raw/.enabled in BOTH sessionParams & BLOB CaptureRequest,
     * so native VIP9000 NPU RawSR/SuperNight execute with the 7 stock DAC rules. */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.expose_sdk_vtags = true;
        peer.expose_heic_vtag = true;
        peer.expose_q4_npu_disable_vtags = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T21a Init ok");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  4096u, 3072u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T21a ConfigureStreams rear 0x9002 ok");
        TCHECK(peer.session_params_had_heic_enabled && peer.session_params_heic_enabled_val == 0u,
               "T21a rear 0x9002 sessionParams preserves xiaomi.HeicSnapshot.enabled == 0");
        TCHECK(!peer.session_params_had_mivi_sn_mode &&
                   !peer.session_params_had_sn_enabled &&
                   !peer.session_params_had_sr_enabled &&
                   !peer.session_params_had_hdr_raw_enabled,
               "T21a rear 0x9002 sessionParams leaves RawSR/SuperNight/HDR tags UNSET (R4 NPU enabled)");

        const size_t sbytes = 4u * 1024u * 1024u;
        int smfd = make_memfd("t21a_blob", static_cast<uint32_t>(sbytes));
        void *smap = mmap(nullptr, sbytes, PROT_READ | PROT_WRITE, MAP_SHARED, smfd, 0);
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u; srp.frame_number = 210u; srp.width = 4096u; srp.height = 3072u; srp.stride = 4096u;
        size_t blen = 0u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == 0 &&
                   blen >= 64u,
               "T21a rear 0x9002 BLOB still capture succeeds");
        TCHECK(peer.last_req_had_heic_enabled && peer.last_req_heic_enabled_val == 0u,
               "T21a rear 0x9002 BLOB CaptureRequest preserves xiaomi.HeicSnapshot.enabled == 0");
        TCHECK(!peer.last_req_had_mivi_sn_mode &&
                   !peer.last_req_had_sr_enabled &&
                   !peer.last_req_had_hdr_raw_enabled,
               "T21a rear 0x9002 BLOB CaptureRequest leaves RawSR/SuperNight/HDR tags UNSET (R4 NPU enabled)");
        munmap(smap, sbytes);
        close(smfd);

        /* T21b (Q5-1): Video 0x8004 with fps=[60,60] writes sessionParams {60,60} AND repeating request {60,60};
         * HFR_SLOWMO keeps {120,120}; unset/invalid falls back to {15,30}; Q4 tags stay UNSET on video! */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                  1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                  4096u, 2304u, 2u, false, nullptr, 0u, nullptr, false, 60, 60) == 0,
               "T21b ConfigureStreams rear 0x8004 1080p60 ok");
        TCHECK(peer.session_params_had_fps_range &&
                   peer.session_params_fps_range[0] == 60 && peer.session_params_fps_range[1] == 60,
               "T21b 0x8004 fps=[60,60] wrote sessionParams AE_TARGET_FPS_RANGE == {60,60}");
        TCHECK(!peer.session_params_had_mivi_sn_mode && !peer.session_params_had_sr_enabled &&
                   !peer.session_params_had_hdr_raw_enabled,
               "T21b rear 0x8004 video leaves Q4 still-only tags UNSET");
        TCHECK(peer.last_prev_stream_w == 1920u && peer.last_prev_stream_h == 1080u &&
                   peer.last_vid_stream_w == 1920u && peer.last_vid_stream_h == 1080u,
               "T21b standard 16:9 1920x1080 video passes through untouched");

        const uint32_t vstride = 1920u, vbytes = (vstride * 1080u * 3u) / 2u;
        int vmfd = make_memfd("t21b_vid60", vbytes);
        struct dijun_cam_settings vset60{};
        vset60.operation_mode = 2u; vset60.capture_intent = 3u;
        vset60.ae_mode = 1u; vset60.af_mode = 4u; vset60.awb_mode = 1u;
        vset60.fps_min = 60; vset60.fps_max = 60;
        uint32_t nproc = 0u;
        TCHECK(b.SubmitCaptureRequestEx(1u, DIJUN_AIDL_STREAM_VIDEO, vmfd, 1920u, 1080u, vstride,
                                        DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, &vset60, 1000u, &nproc, nullptr, false) == 0,
               "T21b video request with fps=[60,60] ok");
        TCHECK(peer.last_req_had_fps_range &&
                   peer.last_req_fps_range[0] == 60 && peer.last_req_fps_range[1] == 60,
               "T21b video CaptureRequest carried CONTROL_AE_TARGET_FPS_RANGE == {60,60}");
        close(vmfd);

        /* 4K60 16:9 video passes through untouched with {60,60} */
        TCHECK(b.ConfigureStreams(0u, 3840u, 2160u, DIJUN_CAM_WIRE_FMT_NV12,
                                  3840u, 2160u, DIJUN_CAM_WIRE_FMT_NV12,
                                  4096u, 2304u, 2u, false, nullptr, 0u, nullptr, false, 60, 60) == 0,
               "T21b ConfigureStreams rear 4K60 ok");
        TCHECK(peer.session_params_fps_range[0] == 60 && peer.session_params_fps_range[1] == 60 &&
                   peer.last_prev_stream_w == 3840u && peer.last_prev_stream_h == 2160u &&
                   peer.last_vid_stream_w == 3840u && peer.last_vid_stream_h == 2160u,
               "T21b 4K60 16:9 video preserves 3840x2160 and sessionParams {60,60}");

        /* HFR_SLOWMO (op=6) MUST still emit {120,120} */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                  1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                  0u, 0u, 6u, false, nullptr, 0u, nullptr, false, 60, 60) == 0,
               "T21b ConfigureStreams HFR_SLOWMO ok");
        TCHECK(peer.session_params_fps_range[0] == 120 && peer.session_params_fps_range[1] == 120,
               "T21b HFR_SLOWMO preserves sessionParams {120,120}");

        /* Unset / invalid fps range MUST safely fall back to {15,30} */
        int32_t fb_fps[2] = {0, 0};
        Os4AidlHalBackend::ResolveSessionFpsRange(DIJUN_OS4_OPMODE_VIDEO_STD, 0, 0, fb_fps);
        TCHECK(fb_fps[0] == 15 && fb_fps[1] == 30, "T21b ResolveSessionFpsRange(0,0) -> {15,30}");
        Os4AidlHalBackend::ResolveSessionFpsRange(DIJUN_OS4_OPMODE_VIDEO_STD, 60, 30, fb_fps);
        TCHECK(fb_fps[0] == 15 && fb_fps[1] == 30, "T21b ResolveSessionFpsRange(60,30 invalid) -> {15,30}");
        Os4AidlHalBackend::ResolveSessionFpsRange(DIJUN_OS4_OPMODE_VIDEO_STD, 30, 960, fb_fps);
        TCHECK(fb_fps[0] == 15 && fb_fps[1] == 30, "T21b ResolveSessionFpsRange(30,960 >240) -> {15,30}");
        Os4AidlHalBackend::ResolveSessionFpsRange(DIJUN_OS4_OPMODE_VIDEO_STD, 60, 60, fb_fps);
        TCHECK(fb_fps[0] == 60 && fb_fps[1] == 60, "T21b ResolveSessionFpsRange(60,60) -> {60,60}");

        /* T21c (Q5-2): Fullscreen widescreen 2336x1080 + cap=4160x1928 on video 0x8004 MUST be
         * sanitized to 1920x1080 + 4096x2304 before hitting XrCamProvider (prevents ISP FW
         * node_pe_stripe.c:582 pe_strps_calc_crop Assert), while photo mode keeps 4160x1928! */
        TCHECK(b.ConfigureStreams(0u, 2336u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                  2336u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                  4160u, 1928u, 2u, false, nullptr, 0u, nullptr, false, 60, 60) == 0,
               "T21c ConfigureStreams video 2336x1080+4160x1928 ok");
        TCHECK(peer.last_prev_stream_w == 1920u && peer.last_prev_stream_h == 1080u &&
                   peer.last_vid_stream_w == 1920u && peer.last_vid_stream_h == 1080u &&
                   peer.last_still_stream_w == 4096u && peer.last_still_stream_h == 2304u &&
                   peer.session_params_fps_range[0] == 60 && peer.session_params_fps_range[1] == 60,
               "T21c video 2336x1080+4160x1928 safely aligned to 1920x1080+4096x2304 @ 60fps");

        /* Photo mode 0x9002 full-screen 4160x1928 MUST stay untouched */
        TCHECK(b.ConfigureStreams(0u, 2336u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                  0u, 0u, 0,
                                  4160u, 1928u, 1u, false, nullptr, 0u, nullptr) == 0,
               "T21c photo 0x9002 2336x1080+4160x1928 ok");
        TCHECK(peer.last_prev_stream_w == 2336u && peer.last_prev_stream_h == 1080u &&
                   peer.last_still_stream_w == 4160u && peer.last_still_stream_h == 1928u,
               "T21c photo 0x9002 preserves 2336x1080 preview and 4160x1928 fullscreen still");

        b.Shutdown();
        peer.Cleanup();
    }

    /* T21d (Q5-3): Front video (is_vid=1) 180-degree NV12 pixel + interleaved UV pair verification! */
    {
        TCHECK(ShouldRotateFrontVideo180(1u, true, DIJUN_STREAM_INTENT_VIDEO, false),
               "T21d front sensor=1 video NV12 enables 180deg rotation");
        TCHECK(ShouldRotateFrontVideo180(5u, false, DIJUN_STREAM_INTENT_VIDEO, false),
               "T21d front sensor=5 video NV12 enables 180deg rotation even if is_video_sub=false");
        TCHECK(!ShouldRotateFrontVideo180(1u, true, DIJUN_STREAM_INTENT_PREVIEW, false),
               "T21d front mixed-sub PREVIEW (is_video_sub=true) stays untouched");
        TCHECK(!ShouldRotateFrontVideo180(1u, true, DIJUN_STREAM_INTENT_STILL_CAPTURE, false),
               "T21d front mixed-sub STILL_CAPTURE (is_video_sub=true) stays untouched");
        TCHECK(!ShouldRotateFrontVideo180(1u, false, DIJUN_STREAM_INTENT_PREVIEW, false),
               "T21d front preview (is_vid=0) stays untouched (upright via GRAPHIC_FLIP_H_ROT270)");
        TCHECK(!ShouldRotateFrontVideo180(1u, false, DIJUN_STREAM_INTENT_STILL_CAPTURE, false),
               "T21d front photo still stays untouched (upright via Mirror + EXIF=6)");
        TCHECK(!ShouldRotateFrontVideo180(0u, true, DIJUN_STREAM_INTENT_VIDEO, false),
               "T21d rear video stays untouched");
        TCHECK(!ShouldRotateFrontVideo180(1u, true, DIJUN_STREAM_INTENT_VIDEO, true),
               "T21d front P010 video stays untouched");

        constexpr uint32_t W = 8u, H = 6u, S_SRC = 16u, S_DST = 32u;
        std::vector<uint8_t> src(S_SRC * (H + H / 2u), 0xCCu);
        std::vector<uint8_t> dst(S_DST * (H + H / 2u), 0x00u);

        for (uint32_t y = 0u; y < H; ++y) {
            for (uint32_t x = 0u; x < W; ++x) {
                src[y * S_SRC + x] = static_cast<uint8_t>(16u + y * 16u + x);
            }
        }
        const uint8_t kHeadY = 0xFEu;
        src[1u * S_SRC + (W - 1u)] = kHeadY;

        uint8_t *suv = src.data() + S_SRC * H;
        for (uint32_t ky = 0u; ky < H / 2u; ++ky) {
            for (uint32_t kx = 0u; kx < W / 2u; ++kx) {
                suv[ky * S_SRC + kx * 2u + 0u] = static_cast<uint8_t>(0x10u + ky * 16u + kx);
                suv[ky * S_SRC + kx * 2u + 1u] = static_cast<uint8_t>(0x90u + ky * 16u + kx);
            }
        }

        RotateNv12_180Copy(src.data(), W, H, S_SRC, dst.data(), S_DST);

        bool y_ok = true;
        for (uint32_t y = 0u; y < H; ++y) {
            for (uint32_t x = 0u; x < W; ++x) {
                if (dst[y * S_DST + x] != src[(H - 1u - y) * S_SRC + (W - 1u - x)]) {
                    y_ok = false;
                }
            }
        }
        TCHECK(y_ok, "T21d RotateNv12_180Copy Y plane exact pixel match with padded stride");

        const uint32_t head_dst_x = 0u;
        const uint32_t head_dst_y = H - 1u - 1u;
        const uint32_t head_disp_y = head_dst_x;
        const uint32_t head_disp_x = H - 1u - head_dst_y;
        TCHECK(dst[head_dst_y * S_DST + head_dst_x] == kHeadY &&
                   head_disp_y == 0u && head_disp_x == 1u,
               "T21d head marker (+x,y=1) -> rotated (0,H-2) -> MP4 rot=-90 upright (disp_y=0, disp_x=1, det=+1)");

        bool uv_ok = true;
        const uint8_t *duv = dst.data() + S_DST * H;
        for (uint32_t ky = 0u; ky < H / 2u; ++ky) {
            for (uint32_t kx = 0u; kx < W / 2u; ++kx) {
                const uint32_t sky = (H / 2u) - 1u - ky;
                const uint32_t skx = (W / 2u) - 1u - kx;
                const uint8_t exp_u = static_cast<uint8_t>(0x10u + sky * 16u + skx);
                const uint8_t exp_v = static_cast<uint8_t>(0x90u + sky * 16u + skx);
                if (duv[ky * S_DST + kx * 2u + 0u] != exp_u ||
                    duv[ky * S_DST + kx * 2u + 1u] != exp_v) {
                    uv_ok = false;
                }
            }
        }
        TCHECK(uv_ok, "T21d RotateNv12_180Copy UV chroma plane preserves exact (U,V) pair order without U/V swap");

        /* R2 P1-2: Non-aligned stride boundary (W=18, H=10, src_stride=20) via ApplyFrontVideo180IfNeeded */
        constexpr uint32_t UW = 18u, UH = 10u, US_SRC = 20u;
        std::vector<uint8_t> usrc(US_SRC * (UH + UH / 2u), 0xA5u);
        for (uint32_t y = 0u; y < UH; ++y) {
            for (uint32_t x = 0u; x < UW; ++x) usrc[y * US_SRC + x] = static_cast<uint8_t>((y * 19u + x) & 0xFFu);
        }
        uint8_t *usuv = usrc.data() + US_SRC * UH;
        for (uint32_t ky = 0u; ky < UH / 2u; ++ky) {
            for (uint32_t kx = 0u; kx < UW / 2u; ++kx) {
                usuv[ky * US_SRC + kx * 2u + 0u] = static_cast<uint8_t>(0x20u + ky * 11u + kx);
                usuv[ky * US_SRC + kx * 2u + 1u] = static_cast<uint8_t>(0xA0u + ky * 13u + kx);
            }
        }
        const uint8_t *px_ptr = usrc.data();
        uint32_t cur_stride = US_SRC;
        std::vector<uint8_t> rbuf;
        TCHECK(!ApplyFrontVideo180IfNeeded(1u, true, DIJUN_STREAM_INTENT_PREVIEW, false,
                                           px_ptr, UW, UH, cur_stride, rbuf) &&
                   px_ptr == usrc.data() && cur_stride == US_SRC,
               "T21d ApplyFrontVideo180IfNeeded leaves mixed PREVIEW untouched");
        TCHECK(!ApplyFrontVideo180IfNeeded(1u, true, DIJUN_STREAM_INTENT_VIDEO, false,
                                           px_ptr, 17u, UH, cur_stride, rbuf) &&
                   px_ptr == usrc.data() && cur_stride == US_SRC,
               "T21d ApplyFrontVideo180IfNeeded safely skips odd width without corrupting buffer");
        TCHECK(ApplyFrontVideo180IfNeeded(1u, true, DIJUN_STREAM_INTENT_VIDEO, false,
                                          px_ptr, UW, UH, cur_stride, rbuf) &&
                   cur_stride == 256u && px_ptr == rbuf.data(),
               "T21d ApplyFrontVideo180IfNeeded rotates unaligned stride W=18x10 (s=20 -> align256=256)");
        bool unalign_ok = true;
        for (uint32_t y = 0u; y < UH; ++y) {
            for (uint32_t x = 0u; x < UW; ++x) {
                if (px_ptr[y * cur_stride + x] != usrc[(UH - 1u - y) * US_SRC + (UW - 1u - x)]) {
                    unalign_ok = false;
                }
            }
        }
        const uint8_t *uduv = px_ptr + cur_stride * UH;
        for (uint32_t ky = 0u; ky < UH / 2u; ++ky) {
            for (uint32_t kx = 0u; kx < UW / 2u; ++kx) {
                const uint32_t sky = (UH / 2u) - 1u - ky;
                const uint32_t skx = (UW / 2u) - 1u - kx;
                if (uduv[ky * cur_stride + kx * 2u + 0u] != usuv[sky * US_SRC + skx * 2u + 0u] ||
                    uduv[ky * cur_stride + kx * 2u + 1u] != usuv[sky * US_SRC + skx * 2u + 1u]) {
                    unalign_ok = false;
                }
            }
        }
        TCHECK(unalign_ok, "T21d unaligned stride (W=18,H=10,s=20->256) Y and (U,V) pair exact match");
    }

    /* T21e (R2 P1-3): Cross-session last_settings_fps_min_/max_ reset across FlushAndCloseSession,
     * ReleaseIdleLease, Shutdown, YieldForRouteB, and direct sensor switch (0 -> 1); pre-open
     * UpdateSettings on idle backend (sh==0) stays intact for the upcoming first session! */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);

        struct dijun_cam_settings s60{};
        s60.ae_mode = 1u; s60.af_mode = 4u; s60.awb_mode = 1u;
        s60.fps_min = 60; s60.fps_max = 60;

        auto verify_no_60fps_leak = [&](const char *tag, uint32_t sid) {
            TCHECK(b.ConfigureStreams(sid, 1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                      1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                      0u, 0u, 2u, false, nullptr, 0u, nullptr, false, 0, 0) == 0, tag);
            TCHECK(peer.session_params_fps_range[0] == 15 && peer.session_params_fps_range[1] == 30, tag);
            int vmfd = make_memfd("t21e_def", (1920u * 1080u * 3u) / 2u);
            uint32_t nproc = 0u;
            TCHECK(b.SubmitCaptureRequestEx(1u, DIJUN_AIDL_STREAM_VIDEO, vmfd, 1920u, 1080u, 1920u,
                                            DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 1000u, &nproc, nullptr, false) == 0, tag);
            TCHECK(peer.last_req_fps_range[0] == 15 && peer.last_req_fps_range[1] == 30, tag);
            close(vmfd);
        };

        /* 1. Pre-open UpdateSettings(60,60) before first ConfigureStreams (sh==0) MUST apply {60,60} */
        TCHECK(b.Init(&cfg) == 0, "T21e Init ok");
        TCHECK(b.UpdateSettings(&s60) == 0, "T21e pre-open UpdateSettings(60,60) ok");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                  1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                  0u, 0u, 2u, false, nullptr, 0u, nullptr, false, 0, 0) == 0 &&
                   peer.session_params_fps_range[0] == 60 && peer.session_params_fps_range[1] == 60,
               "T21e pre-open UpdateSettings(60,60) applies on first session");

        /* 2. FlushAndCloseSession clears last_settings_fps_min_/max_ */
        TCHECK(b.FlushAndCloseSession() == 0, "T21e FlushAndCloseSession ok");
        verify_no_60fps_leak("T21e after FlushAndCloseSession defaults to {15,30}", 0u);

        /* 3. Direct sensor switch (0 @ 60fps -> 1 @ default) clears last_settings_fps_min_/max_ */
        TCHECK(b.UpdateSettings(&s60) == 0, "T21e set 60fps on rear ok");
        verify_no_60fps_leak("T21e after rear->front switch defaults to {15,30}", 1u);

        /* 4. ReleaseIdleLease clears last_settings_fps_min_/max_ */
        TCHECK(b.UpdateSettings(&s60) == 0, "T21e set 60fps before idle ok");
        TCHECK(b.ReleaseIdleLease() == 0 && b.Init(&cfg) == 0, "T21e ReleaseIdleLease + re-Init ok");
        verify_no_60fps_leak("T21e after ReleaseIdleLease defaults to {15,30}", 0u);

        /* 5. YieldForRouteB clears last_settings_fps_min_/max_ */
        TCHECK(b.UpdateSettings(&s60) == 0, "T21e set 60fps before yield ok");
        TCHECK(b.YieldForRouteB(500u, nullptr) == 0 && b.ReacquireAfterRouteB() == 0, "T21e Yield+Reacquire ok");
        verify_no_60fps_leak("T21e after YieldForRouteB defaults to {15,30}", 0u);

        /* 6. Shutdown clears last_settings_fps_min_/max_ */
        TCHECK(b.UpdateSettings(&s60) == 0, "T21e set 60fps before shutdown ok");
        b.Shutdown();
        TCHECK(b.Init(&cfg) == 0, "T21e re-Init after Shutdown ok");
        verify_no_60fps_leak("T21e after Shutdown defaults to {15,30}", 0u);

        b.Shutdown();
        peer.Cleanup();
    }
}

void run_t22_b000041_t4_slowmo_2stream_npu_vtags_and_cam_type()
{
    printf("=== [T22] b000041 Track T4: 0x800D 2-Stream Pruning, 60fps Cache Throttle, NPU SuperNight/RawSR VTags & CameraType ===\n");

    /* T22a: 0x800D (mode=6 and mode=13) MUST prune Stream 3 (STILL) and Stream 4 (RAW16),
     * submitting strictly [Preview(1), Video(2)] so XrCamProvider never returns -19 (ENODEV).
     * CaptureStill during 0x800D uses video-snap path with ZERO ConfigureStreams reconfig. */
    {
        TCHECK(Os4AidlHalBackend::ShouldPruneStillStreamsForOpMode(DIJUN_OS4_OPMODE_HFR_SLOWMO) &&
                   !Os4AidlHalBackend::ShouldPruneStillStreamsForOpMode(DIJUN_OS4_OPMODE_VIDEO_STD) &&
                   !Os4AidlHalBackend::ShouldPruneStillStreamsForOpMode(DIJUN_OS4_OPMODE_SAT_MULTI_CAM) &&
                   !Os4AidlHalBackend::ShouldPruneStillStreamsForOpMode(DIJUN_OS4_OPMODE_NORMAL),
               "T22a ShouldPruneStillStreamsForOpMode matches ONLY 0x800D");

        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.reject_0x800d_more_than_2_streams = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T22a Init ok");

        for (uint32_t hfr_mode : {6u, 13u}) {
            struct dijun_aidl_hal_stream_info hinfo[DIJUN_AIDL_MAX_STREAMS]{};
            size_t hcnt = 0u;
            /* Pass non-zero 4096x3072 still AND include_raw16_stream=true: both MUST be pruned on 0x800D! */
            TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                      1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                      4096u, 3072u, hfr_mode, false, hinfo, 4u, &hcnt,
                                      /*include_raw16_stream=*/true, 120, 120) == 0,
                   "T22a 0x800D ConfigureStreams with OHOS still+raw16 passes ENODEV gate");
            TCHECK(hcnt == 2u &&
                       peer.last_cfg_stream_ids.size() == 2u &&
                       peer.last_cfg_stream_ids[0] == DIJUN_AIDL_STREAM_PREVIEW &&
                       peer.last_cfg_stream_ids[1] == DIJUN_AIDL_STREAM_VIDEO &&
                       peer.session_params_fps_range[0] == 120 &&
                       peer.session_params_fps_range[1] == 120,
                   "T22a 0x800D transmits strictly 2 streams [Preview, Video] + {120,120}");
        }

        /* Deliver 1 HFR video frame and verify CaptureStill uses cached video-snap with 0 reconfig */
        const uint32_t vw = 320u, vh = 240u, vstride = 320u;
        const size_t vbytes = (static_cast<size_t>(vstride) * vh * 3u) / 2u;
        TCHECK(b.ConfigureStreams(0u, vw, vh, DIJUN_CAM_WIRE_FMT_NV12,
                                  vw, vh, DIJUN_CAM_WIRE_FMT_NV12,
                                  4096u, 3072u, 13u, false, nullptr, 0u, nullptr, false, 120, 120) == 0,
               "T22a 0x800D 320x240 ConfigureStreams ok");
        const uint32_t cfg_before_snap = peer.configure_calls;
        int vmfd = make_memfd("t22a_hfr_vid", static_cast<uint32_t>(vbytes));
        uint32_t nproc = 0u;
        TCHECK(b.SubmitCaptureRequestEx(1u, DIJUN_AIDL_STREAM_VIDEO, vmfd, vw, vh, vstride,
                                        DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 1000u, &nproc, nullptr, false) == 0,
               "T22a 0x800D Stream 2 video frame delivered ok");
        int smfd = make_memfd("t22a_hfr_snap", static_cast<uint32_t>(vbytes));
        void *smap = mmap(nullptr, vbytes, PROT_READ | PROT_WRITE, MAP_SHARED, smfd, 0);
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u; srp.frame_number = 2u; srp.width = vw; srp.height = vh; srp.stride = vstride;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              vbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) == 0 &&
                   peer.configure_calls == cfg_before_snap,
               "T22a 0x800D CaptureStill reuses video-snap path with ZERO ConfigureStreams reconfig");
        munmap(smap, vbytes);
        close(smfd);
        close(vmfd);

        /* Control: mode=2 (0x8004) STILL keeps 3 streams [1, 2, 3] */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                  1920u, 1080u, DIJUN_CAM_WIRE_FMT_NV12,
                                  4096u, 2304u, 2u, false, nullptr, 0u, nullptr, false, 60, 60) == 0 &&
                   peer.last_cfg_stream_ids.size() == 3u &&
                   peer.last_cfg_stream_ids[2] == DIJUN_AIDL_STREAM_STILL,
               "T22a mode=2 (0x8004) preserves 3 streams including Stream 3 STILL");

        b.Shutdown();
        peer.Cleanup();
    }

    /* T22b: 4K60/1080p60 video-snap cache throttle pure helper boundaries */
    {
        TCHECK(Os4AidlHalBackend::ShouldCacheVideoSnapNow(false, 0u, 1u, 0u, 0u, 3840u, 2160u, 0ULL, 1000ULL),
               "T22b cold start always caches frame 0 immediately");
        TCHECK(!Os4AidlHalBackend::ShouldCacheVideoSnapNow(true, 1u, 1u, 3840u, 2160u, 3840u, 2160u, 1000000ULL, 1016667ULL),
               "T22b skips redundant 4K60 cache 16.6ms after previous cache");
        TCHECK(!Os4AidlHalBackend::ShouldCacheVideoSnapNow(true, 1u, 1u, 3840u, 2160u, 3840u, 2160u, 1000000ULL, 1499999ULL),
               "T22b skips cache at 499.999ms (< 500ms interval)");
        TCHECK(Os4AidlHalBackend::ShouldCacheVideoSnapNow(true, 1u, 1u, 3840u, 2160u, 3840u, 2160u, 1000000ULL, 1500000ULL),
               "T22b refreshes cache at >= 500ms boundary");
        TCHECK(Os4AidlHalBackend::ShouldCacheVideoSnapNow(true, 1u, 2u, 3840u, 2160u, 3840u, 2160u, 1000000ULL, 1010000ULL),
               "T22b immediately caches on new session_handle");
        TCHECK(Os4AidlHalBackend::ShouldCacheVideoSnapNow(true, 1u, 1u, 1920u, 1080u, 3840u, 2160u, 1000000ULL, 1010000ULL),
               "T22b immediately caches on resolution change");
    }

    /* T22c: Dynamic VIP9000 NPU SuperNight & RawSR vendor tags (zero blind writes) */
    {
        TrackAMockPeer peer;
        Os4AidlHalBackend b;
        peer.backend = &b;
        peer.expose_sdk_vtags = true;
        peer.expose_heic_vtag = true;
        peer.expose_q4_npu_disable_vtags = true;
        auto mops = make_track_a_mock_ops();
        auto lops = make_ok_lease_ops();
        b.SetTransportOps(&mops, &peer);
        b.SetLeaseOps(&lops, nullptr);

        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        TCHECK(b.Init(&cfg) == 0, "T22c Init ok");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  4096u, 3072u, 4u /* NIGHT */, false, nullptr, 0u, nullptr) == 0,
               "T22c ConfigureStreams rear 0x9002 NIGHT ok");

        const size_t sbytes = 4u * 1024u * 1024u;
        int smfd = make_memfd("t22c_npu_blob", static_cast<uint32_t>(sbytes));
        void *smap = mmap(nullptr, sbytes, PROT_READ | PROT_WRITE, MAP_SHARED, smfd, 0);
        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u; srp.frame_number = 301u; srp.width = 4096u; srp.height = 3072u; srp.stride = 4096u;
        size_t blen = 0u;

        /* 1. Night capture -> xiaomi.mivi.supernight.mode=2 + xiaomi.supernight.enabled=1, HEIC=0, SR unset */
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NIGHT, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == 0 &&
                   blen >= 64u,
               "T22c rear 0x9002 NIGHT still capture succeeds");
        TCHECK(peer.last_req_had_mivi_sn_mode && peer.last_req_mivi_sn_mode_val == 2 &&
                   peer.last_req_had_sn_enabled && peer.last_req_sn_enabled_val == 1u &&
                   !peer.last_req_had_sr_enabled &&
                   peer.last_req_had_heic_enabled && peer.last_req_heic_enabled_val == 0u,
               "T22c NIGHT still emits mivi.supernight.mode=2 & supernight.enabled=1 with HEIC=0");

        /* 2. Rear zoom >= 2.0x photo -> xiaomi.superResolution.enabled=1, SuperNight unset, HEIC=0 */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, DIJUN_CAM_WIRE_FMT_NV12, 0u, 0u, 0,
                                  4096u, 3072u, 1u /* PHOTO */, false, nullptr, 0u, nullptr) == 0,
               "T22c ConfigureStreams rear 0x9002 PHOTO ok");
        uint32_t phys_sid = 0u, rel_z = 100u;
        TCHECK(b.RouteZoom(200u /* 2.0x */, 1u, &phys_sid, &rel_z) == 0, "T22c RouteZoom 2.0x ok");
        srp.frame_number = 302u;
        blen = 0u;
        TCHECK(b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, smfd, static_cast<uint8_t *>(smap),
                              sbytes, 0u, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen) == 0 &&
                   blen >= 64u,
               "T22c rear 0x9002 2.0x zoom still capture succeeds");
        TCHECK(peer.last_req_had_sr_enabled && peer.last_req_sr_enabled_val == 1u &&
                   !peer.last_req_had_mivi_sn_mode && !peer.last_req_had_sn_enabled &&
                   peer.last_req_had_heic_enabled && peer.last_req_heic_enabled_val == 0u,
               "T22c 2.0x zoom still emits xiaomi.superResolution.enabled=1 with HEIC=0");

        munmap(smap, sbytes);
        close(smfd);
        b.Shutdown();
        peer.Cleanup();
    }

    /* T22d (b000042 P0-1 regression guard): device/0 & device/1 MUST report
     * OHOS_META_CAMERA_TYPE_UNSPECIFIED (5 -> FW 0 = CAMERA_TYPE_DEFAULT) so stock Camera.hap
     * CameraDeviceManager matches cameraPosition + CAMERA_TYPE_DEFAULT; device/2..5 preserve
     * physical lens types and rear-only DNG (format[4]) capability. */
    {
        struct CamTypeExpect {
            uint32_t sid;
            uint32_t facing;
            uint8_t  expect_pos;
            uint8_t  expect_type;
            bool     expect_dng;
        };
        const CamTypeExpect cases[] = {
            {0u,  DIJUN_CAM_FACING_BACK,  1u, OHOS::Camera::OHOS_META_CAMERA_TYPE_UNSPECIFIED, true},
            {1u,  DIJUN_CAM_FACING_FRONT, 0u, OHOS::Camera::OHOS_META_CAMERA_TYPE_UNSPECIFIED, false},
            {2u,  DIJUN_CAM_FACING_BACK,  1u, OHOS::Camera::OHOS_META_CAMERA_TYPE_ULTRA_WIDE,  true},
            {3u,  DIJUN_CAM_FACING_BACK,  1u, OHOS::Camera::OHOS_META_CAMERA_TYPE_TELEPHOTO,   true},
            {4u,  DIJUN_CAM_FACING_BACK,  1u, OHOS::Camera::OHOS_META_CAMERA_TYPE_WIDE_ANGLE,  true},
            {5u,  DIJUN_CAM_FACING_FRONT, 0u, OHOS::Camera::OHOS_META_CAMERA_TYPE_WIDE_ANGLE,  false},
            {99u, DIJUN_CAM_FACING_BACK,  1u, OHOS::Camera::OHOS_META_CAMERA_TYPE_UNSPECIFIED, true},
        };
        for (const auto &c : cases) {
            struct dijun_cam_sensor_desc desc{};
            desc.sensor_id = c.sid;
            desc.facing = c.facing;
            desc.flash_available = (c.facing == DIJUN_CAM_FACING_BACK) ? 1u : 0u;
            std::vector<uint8_t> ab;
            OHOS::Camera::OhosMetadataCodec::BuildCameraAbility(desc, ab);
            std::vector<OHOS::Camera::MetaEntry> entries;
            TCHECK(OHOS::Camera::OhosMetadataCodec::DecodeEntries(ab, entries), "T22d DecodeEntries ok");
            const auto *e_pos = OHOS::Camera::OhosMetadataCodec::FindEntry(
                entries, OHOS::Camera::OHOS_ABILITY_CAMERA_POSITION);
            TCHECK(e_pos && e_pos->count == 1u && e_pos->raw[0] == c.expect_pos,
                   "T22d OHOS_ABILITY_CAMERA_POSITION matches facing");
            const auto *e_typ = OHOS::Camera::OhosMetadataCodec::FindEntry(
                entries, OHOS::Camera::OHOS_ABILITY_CAMERA_TYPE);
            TCHECK(e_typ && e_typ->count == 1u && e_typ->raw[0] == c.expect_type,
                   "T22d OHOS_ABILITY_CAMERA_TYPE matches expected DEFAULT/physical type");
            if (c.sid == 0u || c.sid == 1u || c.sid == 99u) {
                TCHECK(e_typ && e_typ->raw[0] == OHOS::Camera::OHOS_META_CAMERA_TYPE_UNSPECIFIED &&
                           e_typ->raw[0] != OHOS::Camera::OHOS_META_CAMERA_TYPE_WIDE_ANGLE,
                       "T22d device/0, device/1, and fallback MUST emit CAMERA_TYPE_DEFAULT (5->FW 0)");
            }

            const auto *e_cfg = OHOS::Camera::OhosMetadataCodec::FindEntry(
                entries, OHOS::Camera::OHOS_ABILITY_STREAM_AVAILABLE_BASIC_CONFIGS);
            bool saw_dng = false;
            if (e_cfg && e_cfg->raw.size() >= 12u) {
                const size_t n_i32 = e_cfg->raw.size() / 4u;
                for (size_t k = 0u; k + 2u < n_i32; k += 3u) {
                    int32_t fmt_v = 0;
                    memcpy(&fmt_v, e_cfg->raw.data() + k * 4u, 4u);
                    if (fmt_v == OHOS::Camera::OHOS_META_CAMERA_FORMAT_DNG) {
                        saw_dng = true;
                        break;
                    }
                }
            }
            TCHECK(saw_dng == c.expect_dng, "T22d DNG (format[4]=RAW16) preserved on rear sensors only");
        }
    }
}

} // namespace

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const char *home_env = getenv("HOME");
    const std::string default_scratch = (home_env && home_env[0])
                                            ? (std::string(home_env) + "/.cache/paeonia-tmp/b000036-a-test-rt")
                                            : std::string(".build_tmp/b000036-a-test-rt");
    const std::string scratch = (argc > 1 && argv[1] && argv[1][0])
                                    ? std::string(argv[1])
                                    : default_scratch;
    (void)mkdir(scratch.c_str(), 0755);

    const int fd_before = count_open_fds();
    run_t1_bc_exit_looper();
    run_t2_still_timeout_and_fd_preservation();
    run_t3_bgservice_and_still_stream3();
    run_t4_pipelined_preview_and_looper();
    run_t5_default_transact_zero_eagain();
    run_t6_uv_swap_and_persistent_mmap();
    run_t7_and_t8_server_and_daemon(scratch);
    run_t9_blob_alloc_tags_and_front_non_regression();
    run_t10_integrity_guardrails();
    run_t11_server_blob_style0_passthrough_and_lut_reencode(scratch);
    run_t12_dead_transport_fast_fail(scratch);
    run_t13_preemption_anti_onerror12_and_front_mirror(scratch);
    run_t14_reconnect_counter_preservation_and_format_diag();
    run_t15_lossless_exif_true_sof0_enforcement(scratch);
    run_t16_sidecar_crash_instant_wakeup_and_death_notification(scratch);
    run_t17_front_sensor_exif_orientation_and_preview_invariant(scratch);
    run_t18_sync_darkroom_sdk_metadata_and_anti_oob_invariants();
    run_t19_b000039_a3a_close_session_after_flush_timeout();
    run_t20_b000039_a2b_heic_disable_and_0x9002_blob_accounting();
    run_t21_b000040_q4_q5_1_q5_2_q5_3_guards();
    run_t22_b000041_t4_slowmo_2stream_npu_vtags_and_cam_type();
    const int fd_after = count_open_fds();
    const int fd_delta = fd_after - fd_before;

    TCHECK(fd_delta == 0, "GLOBAL zero FD leak (fd_delta == 0)");
    printf("TEST_B000036_A_CAM_P0_P1_PIPELINE: pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
