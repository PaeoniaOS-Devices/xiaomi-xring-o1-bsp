/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun Route A Pure OHOS musl Camera Daemon (`dijun_camera_daemon`)
 *
 * Drop-in `/vendor/bin/CameraDaemon` replacement for HMOS 207.0.0.115:
 *   1. Links directly against `.115` `libcamera_stub_1.0..1.8.z.so`,
 *      `libhdi.z.so`, `libipc_single.z.so`, `libutils.z.so`, `libhilog.so`.
 *   2. Implements binary-verified `.115` HDI vtables:
 *      - `V1_7::ICameraHost`           (36 slots: +0x000..+0x118)
 *      - `V1_7::ICameraDevice`         (22 slots: +0x000..+0x0a8)
 *      - `V1_5::IStreamOperator`       (24 slots: +0x000..+0x0b8)
 *      - `V1_8::IImageProcessService`  (11 slots: +0x000..+0x050)
 *      - `V1_8::IImageProcessSession`  (15 slots: +0x000..+0x070)
 *   3. Translates OHOS `MetadataUtils` blobs (ability, 3A AE/AF/AWB, FPS,
 *      zoom crop, JPEG orientation) and `BufferHandle` DMA-BUF + sync fence
 *      transfers to `/dev/unix/socket/dijun/cam.v1`.
 * ============================================================================ */

#include "cam_client_session.h"
#include "cam_ext_ctrl_uds.h"
#include "cam_hfr_slmt_pipeline.h"
#include "dijun_buffer_producer_ipc.h"
#include "dijun_cam_compat_dispatch.h"
#include "dijun_torch_ext_state.h"
#ifndef DIJUN_HOST_UNITTEST
#include "dijun_hdf_devmgr_reg.h"
#include "ohos_ipc_min.h"
#endif
#include "ohos_metadata_codec.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include "jpeg_encoder.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef ABS_HAT0X
#define ABS_HAT0X 0x10
#endif
static_assert(sizeof(struct input_absinfo) == 24u, "Linux input_absinfo ABI must be 24 bytes");

#include <deque>
#include <memory>
#include <string>
#include <vector>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#ifndef DIJUN_HOST_UNITTEST
extern "C" int HiLogPrint(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...);
static inline void dijun_cam_hilog(int level, const char *func, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
static inline void dijun_cam_hilog(int level, const char *func, const char *fmt, ...)
{
    char msg[384];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    msg[sizeof(msg) - 1u] = '\0';
    (void)HiLogPrint(3, level, 0xD002B01u, "DijunCamDaemon", "%{public}s: %{public}s", func, msg);
}
#define CAM_LOGI(fmt, ...) dijun_cam_hilog(4, __func__, fmt, ##__VA_ARGS__)
#define CAM_LOGW(fmt, ...) dijun_cam_hilog(5, __func__, fmt, ##__VA_ARGS__)
#define CAM_LOGE(fmt, ...) dijun_cam_hilog(6, __func__, fmt, ##__VA_ARGS__)

static inline uint64_t dijun_cam_early_mono_ns(void)
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

#define CAM_LOGW_RL(last_ns_var, interval_ns, fmt, ...)                                      \
    do {                                                                                     \
        if (dijun_cam_compat::RateLimitAllow(&(last_ns_var), dijun_cam_early_mono_ns(),      \
                                             (interval_ns))) {                               \
            CAM_LOGW(fmt, ##__VA_ARGS__);                                                    \
        }                                                                                    \
    } while (0)

#define CAM_LOGE_RL(last_ns_var, interval_ns, fmt, ...)                                      \
    do {                                                                                     \
        if (dijun_cam_compat::RateLimitAllow(&(last_ns_var), dijun_cam_early_mono_ns(),      \
                                             (interval_ns))) {                               \
            CAM_LOGE(fmt, ##__VA_ARGS__);                                                    \
        }                                                                                    \
    } while (0)

/* Strong anchors into `.115` `libcamera_stub_1.0..1.8.z.so` so `ld.lld` binds
   all stub DSOs and executes every `ObjectDelegator` `.init_array` constructor.
   Slot 7 anchors `V1_7::CameraHostStub::CameraHostStubGetVersion` instead of
   `OnRemoteRequest` because `dijun_camera_daemon` interposes `OnRemoteRequest`
   to serve `.130` `GetAccessoryInfo` (cmd 32). */
extern "C" {
void _ZN4OHOS3HDI6Camera4V1_014CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE(void);
void _ZN4OHOS3HDI6Camera4V1_114CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE(void);
void _ZN4OHOS3HDI6Camera4V1_214CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE(void);
void _ZN4OHOS3HDI6Camera4V1_314CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE(void);
void _ZN4OHOS3HDI6Camera4V1_414CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE(void);
void _ZN4OHOS3HDI6Camera4V1_514CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE(void);
void _ZN4OHOS3HDI6Camera4V1_614CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE(void);
void _ZN4OHOS3HDI6Camera4V1_714CameraHostStub24CameraHostStubGetVersionERNS_13MessageParcelES5_RNS_13MessageOptionE(void);
void _ZN4OHOS3HDI6Camera4V1_823ImageProcessServiceStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE(void);
void _ZN4OHOS3HDI6Camera4V1_716CameraDeviceStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE(void);
void _ZN4OHOS3HDI6Camera4V1_518StreamOperatorStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE(void);
void _ZN4OHOS3HDI6Camera4V1_823ImageProcessSessionStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE(void);
}

__attribute__((used))
static void (*const g_anchor_camera_stubs[12])(void) = {
    _ZN4OHOS3HDI6Camera4V1_014CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE,
    _ZN4OHOS3HDI6Camera4V1_114CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE,
    _ZN4OHOS3HDI6Camera4V1_214CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE,
    _ZN4OHOS3HDI6Camera4V1_314CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE,
    _ZN4OHOS3HDI6Camera4V1_414CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE,
    _ZN4OHOS3HDI6Camera4V1_514CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE,
    _ZN4OHOS3HDI6Camera4V1_614CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE,
    _ZN4OHOS3HDI6Camera4V1_714CameraHostStub24CameraHostStubGetVersionERNS_13MessageParcelES5_RNS_13MessageOptionE,
    _ZN4OHOS3HDI6Camera4V1_823ImageProcessServiceStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE,
    _ZN4OHOS3HDI6Camera4V1_716CameraDeviceStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE,
    _ZN4OHOS3HDI6Camera4V1_518StreamOperatorStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE,
    _ZN4OHOS3HDI6Camera4V1_823ImageProcessSessionStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE,
};

/* Direct symbol bindings into platform libipc_single.z.so (@@1.0) & libutils.z.so
 * (OHOS::Parcel sits at offset 0 inside OHOS::MessageParcel; verified stub_1.7 @ 0x23490). */
static_assert(sizeof(std::u16string) == 24u, "libc++ ABI v1 u16string must be 24 bytes");
std::u16string DijunMsgParcelReadInterfaceToken(void *parcel)
    __asm__("_ZN4OHOS13MessageParcel18ReadInterfaceTokenEv");
bool DijunParcelReadBool(void *parcel, bool *out_val)
    __asm__("_ZN4OHOS6Parcel8ReadBoolERb");
bool DijunParcelWriteUint32(void *parcel, uint32_t value)
    __asm__("_ZN4OHOS6Parcel11WriteUint32Ej");

static bool dijun_v17_read_token(void *data, char16_t *buf, size_t cap, size_t *out_len)
{
    if (data == nullptr || buf == nullptr || out_len == nullptr) {
        return false;
    }
    std::u16string tok = DijunMsgParcelReadInterfaceToken(data);
    *out_len = tok.size();
    if (tok.size() != dijun_cam_compat::kCameraHostV17TokenLen || tok.size() > cap) {
        return false;
    }
    memcpy(buf, tok.data(), tok.size() * sizeof(char16_t));
    return true;
}

static uintptr_t dijun_v17_lookup_next(void *)
{
    static constexpr const char kSym[] =
        "_ZN4OHOS3HDI6Camera4V1_714CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE";
    void *sym = dlsym(RTLD_NEXT, kSym);
    return reinterpret_cast<uintptr_t>(sym);
}

static uintptr_t g_v17_host_on_remote_next = 0u;
static uint64_t g_v17_cmd32_ok_log_ns = 0ULL;
static uint64_t g_v17_cmd32_err_log_ns = 0ULL;
static uint64_t g_v17_next_miss_log_ns = 0ULL;

extern "C" __attribute__((visibility("default"), used, noinline))
int32_t _ZN4OHOS3HDI6Camera4V1_714CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE(
    void *self, uint32_t code, void *data, void *reply, void *option)
{
    static const dijun_cam_compat::ParcelOps kOps = {
        dijun_v17_read_token,
        DijunParcelReadBool,
        DijunParcelWriteUint32,
    };
    const auto self_fn =
        &_ZN4OHOS3HDI6Camera4V1_714CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE;
    dijun_cam_compat::OnRemoteRequestFn next_fn = nullptr;
    if (code != dijun_cam_compat::kCameraHostV17CmdGetAccessoryInfo) {
        const uintptr_t addr = dijun_cam_compat::ResolveNextSymPtr(
            &g_v17_host_on_remote_next,
            reinterpret_cast<uintptr_t>(self_fn),
            dijun_v17_lookup_next,
            nullptr);
        if (addr != 0u) {
            next_fn = reinterpret_cast<dijun_cam_compat::OnRemoteRequestFn>(addr);
        }
    }
    bool missing_next = false;
    const int32_t rc = dijun_cam_compat::DispatchCameraHostV17OnRemoteRequest(
        self, code, data, reply, option, &kOps, self_fn, next_fn, &missing_next);
    if (code == dijun_cam_compat::kCameraHostV17CmdGetAccessoryInfo) {
        if (rc == dijun_cam_compat::kHdfSuccess) {
            CAM_LOGW_RL(g_v17_cmd32_ok_log_ns, 60000000000ULL,
                        "GetAccessoryInfo(cmd=32) handled count=0 (V1_7 compat)");
        } else {
            CAM_LOGW_RL(g_v17_cmd32_err_log_ns, 5000000000ULL,
                        "GetAccessoryInfo(cmd=32) rejected rc=%d", rc);
        }
    } else if (missing_next) {
        CAM_LOGE_RL(g_v17_next_miss_log_ns, 5000000000ULL,
                    "V1_7::CameraHostStub::OnRemoteRequest next unavailable cmd=%u", code);
    }
    return rc;
}
#else
using DijunHostLogHookFn = void (*)(int level, const char *msg, void *ctx);
static DijunHostLogHookFn g_dijun_host_log_hook = nullptr;
static void *g_dijun_host_log_hook_ctx = nullptr;
static inline void dijun_set_host_log_hook(DijunHostLogHookFn fn, void *ctx) noexcept
{
    g_dijun_host_log_hook_ctx = ctx;
    __atomic_store_n(&g_dijun_host_log_hook, fn, __ATOMIC_RELEASE);
}
static inline void dijun_host_sink_log_v(int level, const char *fmt, ...)
{
    DijunHostLogHookFn fn = __atomic_load_n(&g_dijun_host_log_hook, __ATOMIC_ACQUIRE);
    if (!fn || !fmt) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fn(level, buf, g_dijun_host_log_hook_ctx);
}
#define CAM_LOGI(fmt, ...) dijun_host_sink_log_v(4, fmt, ##__VA_ARGS__)
#define CAM_LOGW(fmt, ...) dijun_host_sink_log_v(5, fmt, ##__VA_ARGS__)
#define CAM_LOGE(fmt, ...) dijun_host_sink_log_v(6, fmt, ##__VA_ARGS__)
namespace OHOS {
class HostRefBase {
public:
    HostRefBase() : ref_cnt_(0) {}
    virtual ~HostRefBase() = default;
    void IncRef() { __atomic_add_fetch(&ref_cnt_, 1, __ATOMIC_RELAXED); }
    void DecRef()
    {
        if (__atomic_sub_fetch(&ref_cnt_, 1, __ATOMIC_ACQ_REL) == 0) {
            delete this;
        }
    }
private:
    int ref_cnt_;
};
template <typename T>
class sptr {
public:
    sptr() : ptr_(nullptr) {}
    sptr(std::nullptr_t) : ptr_(nullptr) {}
    explicit sptr(T *p) : ptr_(p)
    {
        if (ptr_) ptr_->IncRef();
    }
    sptr(const sptr &o) : ptr_(o.ptr_)
    {
        if (ptr_) ptr_->IncRef();
    }
    ~sptr()
    {
        if (ptr_) ptr_->DecRef();
    }
    sptr &operator=(const sptr &o)
    {
        if (this != &o) {
            if (o.ptr_) o.ptr_->IncRef();
            if (ptr_) ptr_->DecRef();
            ptr_ = o.ptr_;
        }
        return *this;
    }
    sptr &operator=(std::nullptr_t)
    {
        if (ptr_) {
            ptr_->DecRef();
            ptr_ = nullptr;
        }
        return *this;
    }
    T *GetRefPtr() const { return ptr_; }
    T *operator->() const { return ptr_; }
    bool operator==(std::nullptr_t) const { return ptr_ == nullptr; }
    bool operator!=(std::nullptr_t) const { return ptr_ != nullptr; }
private:
    T *ptr_;
};
class IRemoteObject : public HostRefBase {};
namespace HDI {
class HdiBase : public HostRefBase {};
} // namespace HDI
} // namespace OHOS
#endif

namespace OHOS {
namespace HDI {
namespace Camera {

using ::OHOS::Camera::DijunBufferHandle;
using ::OHOS::Camera::OhosMetadataCodec;

struct CameraResourceCostLite {
    uint32_t resourceCost;
    std::vector<std::string> mutuallyExclusiveCameraIds;
};

/* Binary-exact `.115` `V1_0::StreamInfo` (0x30 B), `V1_1::StreamInfo_V1_1` (0x48 B),
   `V1_5::StreamInfo_V1_5` (0x60 B), and `V1_0::CaptureInfo` */
struct StreamInfoLite {
    int32_t  streamId_;
    int32_t  width_;
    int32_t  height_;
    int32_t  format_;
    int32_t  dataspace_;
    int32_t  intent_;
    bool     tunneledMode_;
    sptr<HdiBase> bufferQueue_;
    int32_t  minFrameDuration_;
    int32_t  encodeType_;
};

struct ExtendedStreamInfoLite {
    int32_t type_;
    int32_t width_;
    int32_t height_;
    int32_t format_;
    int32_t dataspace_;
    sptr<HdiBase> bufferQueue_;
};

struct StreamInfoV1_1Lite {
    StreamInfoLite base;
    std::vector<ExtendedStreamInfoLite> extendedStreamInfos_;
};

struct StreamInfoV1_5Lite {
    StreamInfoV1_1Lite v1_1;
    std::vector<uint8_t> settings_;
};

struct CaptureInfoLite {
    std::vector<int32_t> streamIds_;
    std::vector<uint8_t> captureSetting_;
    bool enableShutterCallback_;
};

struct CaptureEndedInfoLite {
    int32_t streamId_;
    int32_t frameCount_;
};

/* OHOS `.115` HStreamIntent 枚举实证 (libcamera_service.z.so:0x226034):
   0 = PREVIEW, 1 = VIDEO, 2 = STILL_CAPTURE */
enum DijunOhosStreamIntent : int32_t {
    DIJUN_STREAM_INTENT_PREVIEW       = 0,
    DIJUN_STREAM_INTENT_VIDEO         = 1,
    DIJUN_STREAM_INTENT_STILL_CAPTURE = 2,
};

enum DijunExtendedStreamInfoType : int32_t {
    DIJUN_EXT_STREAM_QUICK_THUMBNAIL = 0,
    DIJUN_EXT_STREAM_RAW             = 2,
};

/* OHOS Surface BufferUsage (`display_type.h`) */
constexpr uint64_t kOhosSurfaceUsageDefault =
    (1ULL << 0) /* CPU_READ */ | (1ULL << 1) /* CPU_WRITE */ | (1ULL << 3) /* MEM_DMA */;

struct ActiveStreamState {
    int32_t streamId;
    int32_t width;
    int32_t height;
    int32_t format;
    int32_t dataspace;
    int32_t intent;
    int32_t encodeType;
    sptr<HdiBase> bufferQueue;
    std::shared_ptr<OHOS::Camera::DijunBufferProducerClient> producerClient;
    bool hasThumbnailStream;
    int32_t thumbWidth;
    int32_t thumbHeight;
    int32_t thumbFormat;
    int32_t thumbDataspace;
    sptr<HdiBase> thumbnailBufferQueue;
    std::shared_ptr<OHOS::Camera::DijunBufferProducerClient> thumbnailProducerClient;
    bool hasRawStream;
    int32_t rawWidth;
    int32_t rawHeight;
    int32_t rawFormat;
    int32_t rawDataspace;
    sptr<HdiBase> rawBufferQueue;
    std::shared_ptr<OHOS::Camera::DijunBufferProducerClient> rawProducerClient;
    bool hasPendingReqFps;
    int32_t pendingReqFpsMin;
    int32_t pendingReqFpsMax;
    uint64_t pendingReqFpsGen;
};

typedef char check_streaminfo_1_0_[(sizeof(StreamInfoLite) == 0x30) ? 1 : -1];
typedef char check_streaminfo_1_1_[(sizeof(StreamInfoV1_1Lite) == 0x48) ? 1 : -1];
typedef char check_streaminfo_1_5_[(sizeof(StreamInfoV1_5Lite) == 0x60) ? 1 : -1];
typedef char check_ext_streaminfo_sz_[(sizeof(ExtendedStreamInfoLite) == 0x20) ? 1 : -1];
typedef char check_ext_streaminfo_type_[(__builtin_offsetof(ExtendedStreamInfoLite, type_) == 0x00) ? 1 : -1];
typedef char check_ext_streaminfo_w_[(__builtin_offsetof(ExtendedStreamInfoLite, width_) == 0x04) ? 1 : -1];
typedef char check_ext_streaminfo_h_[(__builtin_offsetof(ExtendedStreamInfoLite, height_) == 0x08) ? 1 : -1];
typedef char check_ext_streaminfo_fmt_[(__builtin_offsetof(ExtendedStreamInfoLite, format_) == 0x0c) ? 1 : -1];
typedef char check_ext_streaminfo_ds_[(__builtin_offsetof(ExtendedStreamInfoLite, dataspace_) == 0x10) ? 1 : -1];
typedef char check_ext_streaminfo_bq_[(__builtin_offsetof(ExtendedStreamInfoLite, bufferQueue_) == 0x18) ? 1 : -1];

namespace {

uint64_t daemon_monotonic_ns()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

void daemon_wait_close_fence(int fence_fd)
{
    if (fence_fd < 0) {
        return;
    }
    struct pollfd pfd{};
    pfd.fd = fence_fd;
    pfd.events = POLLIN;
    (void)poll(&pfd, 1, 50);
    close(fence_fd);
}

bool stream_is_dng_capture(const ActiveStreamState *st)
{
    if (!st) {
        return false;
    }
    return (st->encodeType == 6 || st->encodeType == 5);
}

bool stream_is_still_capture(const ActiveStreamState *st)
{
    if (!st) {
        return false;
    }
    if (st->intent == DIJUN_STREAM_INTENT_PREVIEW || st->intent == DIJUN_STREAM_INTENT_VIDEO) {
        return false;
    }
    return (st->intent == DIJUN_STREAM_INTENT_STILL_CAPTURE) ||
           (st->encodeType == 3) ||
           stream_is_dng_capture(st) ||
           (st->format == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB);
}

/* b000044 B44-2 (P1-3): Guard against still-capture or 1D BLOB (eff_fmt=38) streams entering
 * the 2D streaming preview/video producer loop (e.g. BurstCapture / mode-switch Capture(isStreaming=true)
 * on streamId=3 4096x3072 eff_fmt=38 -> Bufferqueue Alloc Failed -5 / bq_rc=50002000). */
static inline bool stream_is_blob_or_still_only(const ActiveStreamState *st)
{
    if (!st) {
        return false;
    }
    return stream_is_still_capture(st) ||
           (st->format == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB);
}

/* b000046-r5 Track 2B: Gentle 1.25x viewfinder crop strictly for front-camera square
 * face-enrollment preview (e.g. 1088x1088) when the same session carries a coexisting
 * distinct 1920x1440 streaming YUV algorithm stream and no still/BLOB/video streams.
 * Regular front selfie photo/video and all rear camera paths strictly return 100u. */
constexpr uint32_t kFrontFacePreviewZoomX100 = 125u;

struct FrontFaceStreamDesc {
    int32_t stream_id;
    uint32_t width;
    uint32_t height;
    int32_t intent;
    bool is_blob_or_still;
};

uint32_t SelectFrontFacePreviewZoomX100(
    uint32_t sensor_id,
    const FrontFaceStreamDesc &target,
    const FrontFaceStreamDesc *session_streams,
    size_t session_stream_count)
{
    if (sensor_id != 1u || !session_streams || session_stream_count < 2u) {
        return 100u;
    }
    if (target.is_blob_or_still ||
        target.intent != DIJUN_STREAM_INTENT_PREVIEW ||
        target.width < 2u || target.width != target.height) {
        return 100u;
    }
    bool has_coexisting_1920x1440_algo = false;
    for (size_t i = 0u; i < session_stream_count; ++i) {
        const FrontFaceStreamDesc &other = session_streams[i];
        if (other.is_blob_or_still || other.intent == DIJUN_STREAM_INTENT_VIDEO) {
            return 100u;
        }
        if (other.stream_id != target.stream_id &&
            other.width == 1920u && other.height == 1440u) {
            has_coexisting_1920x1440_algo = true;
        }
    }
    return has_coexisting_1920x1440_algo ? kFrontFacePreviewZoomX100 : 100u;
}

void DownsampleNv12Zoom(
    const uint8_t *src,
    uint32_t sw,
    uint32_t sh,
    uint8_t *dst,
    uint32_t dw,
    uint32_t dh,
    uint32_t src_stride = 0u,
    uint32_t dst_stride = 0u,
    uint32_t zoom_x100 = 100u)
{
    if (!src || !dst || sw < 2u || sh < 2u || dw < 2u || dh < 2u) {
        return;
    }
    sw &= ~1u;
    sh &= ~1u;
    dw &= ~1u;
    dh &= ~1u;
    if (zoom_x100 < 100u) zoom_x100 = 100u;
    if (zoom_x100 > 400u) zoom_x100 = 400u;
    const uint32_t s_st = (src_stride >= sw) ? src_stride : sw;
    const uint32_t d_st = (dst_stride >= dw) ? dst_stride : dw;
    if (zoom_x100 == 100u && sw == dw && sh == dh) {
        if (s_st == dw && d_st == dw) {
            memcpy(dst, src, static_cast<size_t>(dw) * dh * 3u / 2u);
        } else {
            const uint8_t *suv = src + static_cast<size_t>(s_st) * sh;
            uint8_t *duv = dst + static_cast<size_t>(d_st) * dh;
            for (uint32_t y = 0u; y < dh; ++y) {
                memcpy(dst + static_cast<size_t>(y) * d_st, src + static_cast<size_t>(y) * s_st, dw);
            }
            for (uint32_t y = 0u; y < (dh >> 1); ++y) {
                memcpy(duv + static_cast<size_t>(y) * d_st, suv + static_cast<size_t>(y) * s_st, dw);
            }
        }
        return;
    }
    /* R9: 等比居中裁剪，消除 4:3 (1440x1080) -> 16:9 (1920x1080/1280x720) 录像拉伸 */
    uint32_t roi_w = sw;
    uint32_t roi_h = sh;
    const uint64_t lhs = static_cast<uint64_t>(sw) * dh;
    const uint64_t rhs = static_cast<uint64_t>(sh) * dw;
    if (lhs > rhs) {
        roi_w = static_cast<uint32_t>(rhs / dh) & ~1u;
    } else if (rhs > lhs) {
        roi_h = static_cast<uint32_t>(lhs / dw) & ~1u;
    }
    if (zoom_x100 > 100u) {
        roi_w = static_cast<uint32_t>((static_cast<uint64_t>(roi_w) * 100ULL) / zoom_x100) & ~1u;
        roi_h = static_cast<uint32_t>((static_cast<uint64_t>(roi_h) * 100ULL) / zoom_x100) & ~1u;
    }
    if (roi_w < 2u) roi_w = 2u;
    if (roi_h < 2u) roi_h = 2u;
    if (roi_w > sw) roi_w = sw;
    if (roi_h > sh) roi_h = sh;
    const uint32_t roi_x = ((sw - roi_w) >> 1) & ~1u;
    const uint32_t roi_y = ((sh - roi_h) >> 1) & ~1u;

    const size_t src_y_sz = static_cast<size_t>(s_st) * sh;
    const size_t dst_y_sz = static_cast<size_t>(d_st) * dh;
    const uint8_t *src_uv = src + src_y_sz;
    uint8_t *dst_uv = dst + dst_y_sz;

    /* W38-R4 4K60 fast path: exact 2x downsample (e.g. 3840x2160 -> 1920x1080) with zero 64-bit division */
    if (zoom_x100 == 100u && roi_x == 0u && roi_y == 0u && sw == (dw << 1) && sh == (dh << 1)) {
        for (uint32_t y = 0u; y < dh; ++y) {
            const uint8_t *srow = src + static_cast<size_t>(y << 1) * s_st;
            uint8_t *drow = dst + static_cast<size_t>(y) * d_st;
            for (uint32_t x = 0u; x < dw; ++x) {
                drow[x] = srow[x << 1];
            }
        }
        const uint32_t duv_h = dh >> 1;
        const uint32_t duv_pairs = dw >> 1;
        for (uint32_t y = 0u; y < duv_h; ++y) {
            const uint8_t *srow = src_uv + static_cast<size_t>(y << 1) * s_st;
            uint8_t *drow = dst_uv + static_cast<size_t>(y) * d_st;
            for (uint32_t px = 0u; px < duv_pairs; ++px) {
                const uint32_t sx = px << 2;
                drow[px * 2u] = srow[sx];
                drow[px * 2u + 1u] = srow[sx + 1u];
            }
        }
        return;
    }

    std::vector<uint32_t> x_map(dw);
    for (uint32_t x = 0u; x < dw; ++x) {
        uint32_t sx = roi_x + static_cast<uint32_t>((static_cast<uint64_t>(x) * roi_w) / dw);
        if (sx >= sw) sx = sw - 1u;
        x_map[x] = sx;
    }
    for (uint32_t y = 0u; y < dh; ++y) {
        uint32_t sy = roi_y + static_cast<uint32_t>((static_cast<uint64_t>(y) * roi_h) / dh);
        if (sy >= sh) sy = sh - 1u;
        const uint8_t *srow = src + static_cast<size_t>(sy) * s_st;
        uint8_t *drow = dst + static_cast<size_t>(y) * d_st;
        for (uint32_t x = 0u; x < dw; ++x) {
            drow[x] = srow[x_map[x]];
        }
    }
    const uint32_t suv_h = sh >> 1;
    const uint32_t duv_h = dh >> 1;
    const uint32_t roi_uv_y = roi_y >> 1;
    const uint32_t roi_uv_h = roi_h >> 1;
    const uint32_t roi_uv_xp = roi_x >> 1;
    const uint32_t roi_uv_pairs = roi_w >> 1;
    const uint32_t duv_pairs = dw >> 1;
    for (uint32_t px = 0u; px < duv_pairs; ++px) {
        uint32_t sxp = roi_uv_xp + static_cast<uint32_t>((static_cast<uint64_t>(px) * roi_uv_pairs) / duv_pairs);
        if (sxp >= (sw >> 1)) sxp = (sw >> 1) - 1u;
        x_map[px] = sxp * 2u;
    }
    for (uint32_t y = 0u; y < duv_h; ++y) {
        uint32_t sy = roi_uv_y + static_cast<uint32_t>((static_cast<uint64_t>(y) * roi_uv_h) / duv_h);
        if (sy >= suv_h) sy = suv_h - 1u;
        const uint8_t *srow = src_uv + static_cast<size_t>(sy) * s_st;
        uint8_t *drow = dst_uv + static_cast<size_t>(y) * d_st;
        for (uint32_t px = 0u; px < duv_pairs; ++px) {
            const uint32_t sx = x_map[px];
            drow[px * 2u] = srow[sx];
            drow[px * 2u + 1u] = srow[sx + 1u];
        }
    }
}

void DownsampleNv12(
    const uint8_t *src,
    uint32_t sw,
    uint32_t sh,
    uint8_t *dst,
    uint32_t dw,
    uint32_t dh,
    uint32_t src_stride = 0u,
    uint32_t dst_stride = 0u)
{
    DownsampleNv12Zoom(src, sw, sh, dst, dw, dh, src_stride, dst_stride, 100u);
}

void DownsampleP010(
    const uint8_t *src,
    uint32_t sw,
    uint32_t sh,
    uint8_t *dst,
    uint32_t dw,
    uint32_t dh,
    uint32_t src_stride_bytes = 0u,
    uint32_t dst_stride_bytes = 0u)
{
    if (!src || !dst || sw < 2u || sh < 2u || dw < 2u || dh < 2u ||
        sw > 0x3FFFFFFFu || sh > 0x3FFFFFFFu || dw > 0x3FFFFFFFu || dh > 0x3FFFFFFFu) {
        return;
    }
    const uint32_t s_st = (src_stride_bytes >= sw * 2u) ? src_stride_bytes : (sw * 2u);
    const uint32_t d_st = (dst_stride_bytes >= dw * 2u) ? dst_stride_bytes : (dw * 2u);
    const uint8_t *src_uv = src + static_cast<size_t>(s_st) * sh;
    uint8_t *dst_uv = dst + static_cast<size_t>(d_st) * dh;

    if (sw == dw && sh == dh) {
        if (s_st == d_st) {
            memcpy(dst, src, static_cast<size_t>(s_st) * sh * 3u / 2u);
        } else {
            for (uint32_t y = 0u; y < dh; ++y) {
                memcpy(dst + static_cast<size_t>(y) * d_st,
                       src + static_cast<size_t>(y) * s_st,
                       static_cast<size_t>(dw) * 2u);
            }
            const uint32_t uv_h = dh >> 1;
            for (uint32_t y = 0u; y < uv_h; ++y) {
                memcpy(dst_uv + static_cast<size_t>(y) * d_st,
                       src_uv + static_cast<size_t>(y) * s_st,
                       static_cast<size_t>(dw) * 2u);
            }
        }
        return;
    }

    uint32_t roi_x = 0u, roi_y = 0u, roi_w = sw, roi_h = sh;
    const uint64_t lhs = static_cast<uint64_t>(sw) * static_cast<uint64_t>(dh);
    const uint64_t rhs = static_cast<uint64_t>(dw) * static_cast<uint64_t>(sh);
    if (lhs > rhs + static_cast<uint64_t>(dh) * 2ULL) {
        roi_w = static_cast<uint32_t>(rhs / dh) & ~1u;
        if (roi_w < 2u) roi_w = 2u;
        if (roi_w > sw) roi_w = sw;
        roi_x = ((sw - roi_w) / 2u) & ~1u;
    } else if (rhs > lhs + static_cast<uint64_t>(dw) * 2ULL) {
        roi_h = static_cast<uint32_t>(lhs / dw) & ~1u;
        if (roi_h < 2u) roi_h = 2u;
        if (roi_h > sh) roi_h = sh;
        roi_y = ((sh - roi_h) / 2u) & ~1u;
    }

    if (roi_x == 0u && roi_y == 0u &&
        static_cast<uint64_t>(roi_w) == static_cast<uint64_t>(dw) * 2ULL &&
        static_cast<uint64_t>(roi_h) == static_cast<uint64_t>(dh) * 2ULL) {
        for (uint32_t y = 0u; y < dh; ++y) {
            const uint8_t *srow = src + (static_cast<size_t>(y) * 2u) * s_st;
            uint8_t *drow = dst + static_cast<size_t>(y) * d_st;
            for (uint32_t x = 0u; x < dw; ++x) {
                memcpy(drow + static_cast<size_t>(x) * 2u, srow + static_cast<size_t>(x) * 4u, 2u);
            }
        }
        const uint32_t duv_h = dh >> 1;
        const uint32_t duv_pairs = dw >> 1;
        for (uint32_t y = 0u; y < duv_h; ++y) {
            const uint8_t *srow = src_uv + (static_cast<size_t>(y) * 2u) * s_st;
            uint8_t *drow = dst_uv + static_cast<size_t>(y) * d_st;
            for (uint32_t px = 0u; px < duv_pairs; ++px) {
                memcpy(drow + static_cast<size_t>(px) * 4u, srow + static_cast<size_t>(px) * 8u, 4u);
            }
        }
        return;
    }

    std::vector<uint32_t> x_map(dw);
    for (uint32_t x = 0u; x < dw; ++x) {
        uint32_t sx = roi_x + static_cast<uint32_t>((static_cast<uint64_t>(x) * roi_w) / dw);
        if (sx >= sw) sx = sw - 1u;
        x_map[x] = sx;
    }
    for (uint32_t y = 0u; y < dh; ++y) {
        uint32_t sy = roi_y + static_cast<uint32_t>((static_cast<uint64_t>(y) * roi_h) / dh);
        if (sy >= sh) sy = sh - 1u;
        const uint8_t *srow = src + static_cast<size_t>(sy) * s_st;
        uint8_t *drow = dst + static_cast<size_t>(y) * d_st;
        for (uint32_t x = 0u; x < dw; ++x) {
            memcpy(drow + static_cast<size_t>(x) * 2u, srow + static_cast<size_t>(x_map[x]) * 2u, 2u);
        }
    }
    const uint32_t suv_h = sh >> 1;
    const uint32_t duv_h = dh >> 1;
    const uint32_t roi_uv_y = roi_y >> 1;
    const uint32_t roi_uv_h = roi_h >> 1;
    const uint32_t roi_uv_xp = roi_x >> 1;
    const uint32_t roi_uv_pairs = roi_w >> 1;
    const uint32_t duv_pairs = dw >> 1;
    for (uint32_t px = 0u; px < duv_pairs; ++px) {
        uint32_t sxp = roi_uv_xp + static_cast<uint32_t>((static_cast<uint64_t>(px) * roi_uv_pairs) / duv_pairs);
        if (sxp >= (sw >> 1)) sxp = (sw >> 1) - 1u;
        x_map[px] = sxp * 4u;
    }
    for (uint32_t y = 0u; y < duv_h; ++y) {
        uint32_t sy = roi_uv_y + static_cast<uint32_t>((static_cast<uint64_t>(y) * roi_uv_h) / duv_h);
        if (sy >= suv_h) sy = suv_h - 1u;
        const uint8_t *srow = src_uv + static_cast<size_t>(sy) * s_st;
        uint8_t *drow = dst_uv + static_cast<size_t>(y) * d_st;
        for (uint32_t px = 0u; px < duv_pairs; ++px) {
            memcpy(drow + static_cast<size_t>(px) * 4u, srow + static_cast<size_t>(x_map[px]), 4u);
        }
    }
}

int ParseCameraSensorId(const std::string &cameraId)
{
    if (cameraId == "device/0" || cameraId == "0") return 0;
    if (cameraId == "device/1" || cameraId == "1") return 1;
    if (cameraId == "device/2" || cameraId == "2") return 2;
    if (cameraId == "device/3" || cameraId == "3") return 3;
    if (cameraId == "device/4" || cameraId == "4") return 4;
    if (cameraId == "device/5" || cameraId == "5") return 5;
    return -1;
}

void DefaultSensorDesc(uint32_t sid, struct dijun_cam_sensor_desc &out)
{
    memset(&out, 0, sizeof(out));
    out.sensor_id = (sid <= 5u) ? sid : 0u;
    out.online = 1u;
    out.preview_width = 1920u;
    out.preview_height = 1080u;
    if (out.sensor_id == 1u || out.sensor_id == 5u) {
        out.facing = DIJUN_CAM_FACING_FRONT;
        /* Keep OHOS_SENSOR_ORIENTATION=270 in GetCameraAbility so OHOS HStreamRepeat::SetStreamTransform
         * selects GRAPHIC_FLIP_H_ROT270 (upright front preview); still/thumbnail rotation is calibrated
         * independently in ResolveStillRotationDegForSensor() & DijunCamServerCore::ResolveStillExifOrientationDeg(). */
        out.orientation = 270;
        out.active_width = 3264u;
        out.active_height = 2448u;
        snprintf(out.camera_id, sizeof(out.camera_id), "device/%u", out.sensor_id);
        snprintf(out.sensor_name, sizeof(out.sensor_name), "%s",
                 (out.sensor_id == 5u) ? "ov32b_wide" : "ov32b");
    } else {
        out.facing = DIJUN_CAM_FACING_BACK;
        out.orientation = 90;
        out.active_width = (out.sensor_id == 2u) ? 4080u : 4096u;
        out.active_height = 3072u;
        out.flash_available = (out.sensor_id == 0u || out.sensor_id == 4u) ? 1u : 0u;
        snprintf(out.camera_id, sizeof(out.camera_id), "device/%u", out.sensor_id);
        const char *name = (out.sensor_id == 0u) ? "ovx9100"
                         : ((out.sensor_id == 4u) ? "ovx9100_wide"
                         : ((out.sensor_id == 2u) ? "s5kjn1" : "imx858"));
        snprintf(out.sensor_name, sizeof(out.sensor_name), "%s", name);
    }
}

static inline bool IsHdrVividDataspace(int32_t ds)
{
    return (ds == 4457732 || ds == 0x00440304 || ds == 0x00240504 ||
            ds == 0x00440404 || ds == 0x00240404 || ds == 12 || ds == 16 || ds == 17);
}

int32_t ColorGamutFromDataspace(int32_t ds, int32_t *out_ds_hint, bool is_p010_fmt = false)
{
    if (ds == 4457732 || ds == 0x00440304 || ds == 16 || (is_p010_fmt && (ds == 0 || IsHdrVividDataspace(ds)))) {
        if (out_ds_hint) *out_ds_hint = 0x00440504; /* 4457732 = CM_BT2020_HLG_LIMIT */
        return 10; /* BT2020 HLG (HDR Vivid) */
    }
    if (ds == 0x00230206 || ds == 0x00430206 || ds == 7 || ds == 8) {
        if (out_ds_hint) *out_ds_hint = (ds == 0x00430206) ? 0x00430206 : 0x00230206;
        return 7; /* DISPLAY_P3 */
    }
    if (ds == 0x00210101 || ds == 0x00410101 || ds == 6 || ds == 15) {
        if (out_ds_hint) *out_ds_hint = (ds == 0x00410101) ? 0x00410101 : 0x00210101;
        return 6; /* BT709 */
    }
    if (out_ds_hint) *out_ds_hint = (ds == 0x00430201) ? 0x00430201 : 0x00230201;
    return 4; /* SRGB */
}

int32_t NormalizeStreamingSurfaceFormat(const ActiveStreamState *st)
{
    if (st && stream_is_still_capture(st)) {
        if (st->encodeType == 3 || stream_is_dng_capture(st) ||
            st->format == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB ||
            st->format == 5 || st->format == 2000) {
            return OHOS::Camera::DIJUN_PIXEL_FMT_BLOB;
        }
        return (st->format > 0) ? st->format : OHOS::Camera::DIJUN_PIXEL_FMT_BLOB;
    }
    if (!st || st->format <= 0) {
        return OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP;
    }
    /* CAM-HDR-01: Unconditionally map all 10-bit P010 representations:
     * fmt=6 / 7 / 54 (0x36) / 2001 / 35 -> 35 (YCBCR_P010), 2002 / 36 -> 36 (YCRCB_P010). */
    switch (st->format) {
    case 6:
    case 7:
    case 54:
    case 2001:
    case OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010:
        return OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010;
    case 2002:
    case OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_P010:
        return OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_P010;
    case 3:
    case 1003:
    case OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP:
        return OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP;
    case 4:
    case 1004:
    case OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_420_SP:
        return OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_420_SP;
    case OHOS::Camera::DIJUN_PIXEL_FMT_RGBA_8888:
    case OHOS::Camera::DIJUN_PIXEL_FMT_BGRA_8888:
        return st->format;
    default:
        return OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP;
    }
}

static inline bool IsFrontSlowMo120Allowed(uint32_t op_mode, uint32_t max_w, uint32_t max_h)
{
    return OHOS::Camera::IsSlowMoOrHfrOpMode(op_mode) && (max_w <= 1920u) && (max_h <= 1080u);
}

static inline int32_t FrontMaxAllowedFps(uint32_t op_mode, uint32_t max_w, uint32_t max_h)
{
    return IsFrontSlowMo120Allowed(op_mode, max_w, max_h) ? 120 : 60;
}

static inline int32_t RearMaxAllowedFps(
    uint32_t sensor_id, uint32_t op_mode, uint8_t intent, uint32_t max_w, uint32_t max_h)
{
    if (intent != 3u) {
        if (op_mode == OHOS::Camera::OHOS_OP_MODE_NIGHT ||
            op_mode == OHOS::Camera::OHOS_OP_MODE_LIGHT_PAINTING ||
            op_mode == OHOS::Camera::OHOS_OP_MODE_QUICK_SHOT_PHOTO) {
            return 30;
        }
        return 60;
    }
    if (max_w >= 7680u || max_h >= 4320u) {
        return 30;
    }
    const bool is_uw = (sensor_id == 2u);
    /* Wave C1 P1-2 (binary-verified RCamControlSettings.txt):
     *   - Rear Wide (OVX9100, sid=0/4) & 5x Tele (IMX858, sid=3) support 4K@120fps, 1080p@240fps, 720p@240fps.
     *   - Rear Ultra-Wide (S5KJN1, sid=2) caps at 4K@60fps (strictly avoids 4K120), 1080p@120fps, 720p@240fps. */
    if (max_w > 1920u || max_h > 1080u) {
        if (!is_uw && max_w <= 3840u && max_h <= 2160u &&
            (OHOS::Camera::IsSlowMoOrHfrOpMode(op_mode) ||
             op_mode == OHOS::Camera::OHOS_OP_MODE_VIDEO ||
             op_mode == OHOS::Camera::OHOS_OP_MODE_PROFESSIONAL_VIDEO ||
             op_mode == OHOS::Camera::OHOS_OP_MODE_CINEMA_VIDEO)) {
            return 120;
        }
        return 60;
    }
    if (OHOS::Camera::IsSlowMoOrHfrOpMode(op_mode)) {
        if (is_uw) {
            return (max_w <= 1280u && max_h <= 720u) ? 240 : 120;
        }
        return 240;
    }
    return 60;
}

void ApplyDeviceFlashSetting(uint32_t sensor_id, uint8_t flash_mode, const char *caller);

static inline int32_t NormalizeRotationDeg90(int32_t deg)
{
    int32_t r = ((deg % 360) + 360) % 360;
    if (r == 0 || r == 90 || r == 180 || r == 270) {
        return r;
    }
    return ((r + 45) / 90 * 90) % 360;
}

static inline void MirrorNv12HorizontalInPlace(uint8_t *nv12, uint32_t width, uint32_t height, uint32_t stride)
{
    if (!nv12 || width < 2u || height < 2u || stride < width) {
        return;
    }
    for (uint32_t y = 0u; y < height; ++y) {
        uint8_t *row = nv12 + static_cast<size_t>(y) * stride;
        uint32_t l = 0u, r = width - 1u;
        while (l < r) {
            const uint8_t t = row[l];
            row[l] = row[r];
            row[r] = t;
            ++l;
            --r;
        }
    }
    uint8_t *uv = nv12 + static_cast<size_t>(stride) * height;
    const uint32_t uv_h = height / 2u;
    const uint32_t uv_pairs = width / 2u;
    for (uint32_t y = 0u; y < uv_h; ++y) {
        uint8_t *row = uv + static_cast<size_t>(y) * stride;
        uint32_t l = 0u, r = (uv_pairs > 0u) ? (uv_pairs - 1u) : 0u;
        while (l < r) {
            const uint8_t u0 = row[l * 2u + 0u];
            const uint8_t v0 = row[l * 2u + 1u];
            row[l * 2u + 0u] = row[r * 2u + 0u];
            row[l * 2u + 1u] = row[r * 2u + 1u];
            row[r * 2u + 0u] = u0;
            row[r * 2u + 1u] = v0;
            ++l;
            --r;
        }
    }
}

/* b000040 Q5-3: Front camera video (is_vid=1) 180-degree NV12 rotation.
 * Real-silicon proof (b000039 IMG_225742 & VID_225904/225915):
 *   - Front OV32B keeps OHOS_SENSOR_ORIENTATION=270 so HStreamRepeat preview stays upright
 *     via GRAPHIC_FLIP_H_ROT270, and front still stays upright via Mirror + EXIF=6.
 *   - Camera.hap writes MP4 displaymatrix rotation=-90 (90 deg CW) for front video while
 *     raw OV32B portrait head sits at +x (needs 270 deg CW -> R(90 CW) * R(180) = R(270 CW)).
 *   - Rotating front is_vid=1 NV12 frames by 180 degrees (preserving interleaved [U,V] pair
 *     byte order without swapping U/V) yields 100% upright non-mirrored video while leaving
 *     front preview (is_vid=0) and front still capture completely untouched. */
static inline bool ShouldRotateFrontVideo180(
    uint32_t sensor_id,
    bool is_video_sub,
    int32_t stream_intent,
    bool is_p010) noexcept
{
    (void)is_video_sub;
    return (sensor_id == 1u || sensor_id == 5u) &&
           stream_intent == DIJUN_STREAM_INTENT_VIDEO &&
           !is_p010;
}

static inline void RotateNv12_180Copy(
    const uint8_t *src,
    uint32_t width,
    uint32_t height,
    uint32_t src_stride,
    uint8_t *dst,
    uint32_t dst_stride) noexcept
{
    if (!src || !dst || width < 2u || height < 2u ||
        (width & 1u) != 0u || (height & 1u) != 0u ||
        src_stride < width || dst_stride < width) {
        return;
    }
    for (uint32_t y = 0u; y < height; ++y) {
        const uint8_t *srow = src + static_cast<size_t>(height - 1u - y) * src_stride;
        uint8_t *drow = dst + static_cast<size_t>(y) * dst_stride;
        for (uint32_t x = 0u; x < width; ++x) {
            drow[x] = srow[width - 1u - x];
        }
    }
    const uint8_t *suv = src + static_cast<size_t>(src_stride) * height;
    uint8_t *duv = dst + static_cast<size_t>(dst_stride) * height;
    const uint32_t uv_h = height / 2u;
    const uint32_t uv_pairs = width / 2u;
    for (uint32_t y = 0u; y < uv_h; ++y) {
        const uint8_t *srow = suv + static_cast<size_t>(uv_h - 1u - y) * src_stride;
        uint8_t *drow = duv + static_cast<size_t>(y) * dst_stride;
        for (uint32_t k = 0u; k < uv_pairs; ++k) {
            const uint32_t sk = uv_pairs - 1u - k;
            drow[k * 2u + 0u] = srow[sk * 2u + 0u];
            drow[k * 2u + 1u] = srow[sk * 2u + 1u];
        }
    }
}

static inline bool ApplyFrontVideo180IfNeeded(
    uint32_t sensor_id,
    bool is_video_sub,
    int32_t stream_intent,
    bool is_p010,
    const uint8_t *&deliver_px,
    uint32_t width,
    uint32_t height,
    uint32_t &deliver_stride,
    std::vector<uint8_t> &rot_buf)
{
    if (!deliver_px ||
        !ShouldRotateFrontVideo180(sensor_id, is_video_sub, stream_intent, is_p010) ||
        width < 2u || height < 2u || (width & 1u) != 0u || (height & 1u) != 0u ||
        deliver_stride < width) {
        return false;
    }
    const uint32_t rot_stride = dijun_cam_align256(width);
    const size_t need_rot =
        static_cast<size_t>(rot_stride) *
        (static_cast<size_t>(height) + static_cast<size_t>(height >> 1));
    if (rot_buf.size() < need_rot) {
        rot_buf.resize(need_rot);
    }
    RotateNv12_180Copy(deliver_px, width, height, deliver_stride, rot_buf.data(), rot_stride);
    deliver_px = rot_buf.data();
    deliver_stride = rot_stride;
    return true;
}

/* b000040 Q5-2 & b000044 R7-1 (P0-2): Align ultrawide (>1.889:1) and non-standard /
 * non-64-aligned or non-16-aligned video dims (e.g. mode=24 prev=2400x1352) to safe 16:9
 * matching Os4AidlHalBackend::SanitizeVideoStreamDimsForXringIsp. */
static inline bool SanitizeVideoDimsForXringIspDaemon(uint32_t &w, uint32_t &h) noexcept
{
    const bool is_std_video_dim =
        (w == 7680u && h == 4320u) ||
        (w == 3840u && h == 2160u) ||
        (w == 2720u && h == 1536u) ||
        (w == 1920u && h == 1080u) ||
        (w == 1280u && h == 720u) ||
        (w == 1920u && h == 1440u) ||
        (w == 1440u && h == 1080u) ||
        (w == 1280u && h == 960u) ||
        (w == 960u && h == 720u) ||
        (w == 720u && h == 480u) ||
        (w == 640u && h == 480u);
    if (w == 0u || h == 0u || is_std_video_dim) {
        return false;
    }
    const uint32_t orig_w = w;
    const uint32_t orig_h = h;
    if (static_cast<uint64_t>(w) * 9ULL > static_cast<uint64_t>(h) * 17ULL) {
        if (h == 1080u) {
            w = 1920u;
        } else {
            uint32_t tw = static_cast<uint32_t>((static_cast<uint64_t>(h) * 16ULL) / 9ULL);
            tw = (tw + 32u) & ~63u;
            if (tw < 640u) tw = 640u;
            w = tw & ~1u;
        }
        return (w != orig_w || h != orig_h);
    }
    if (w >= 1280u && h >= 720u && ((w % 64u) != 0u || (h % 16u) != 0u)) {
        if (w > 1920u && w < 3840u &&
            static_cast<uint64_t>(w) * 9ULL >= static_cast<uint64_t>(h) * 15ULL) {
            w = 1920u;
            h = 1080u;
        } else {
            uint32_t tw = w & ~63u;
            if (tw < 640u) tw = 640u;
            uint32_t th = h & ~15u;
            if (tw == 1920u && h >= 1080u && h <= 1120u) {
                th = 1080u;
            } else if (th < 360u) {
                th = 360u;
            }
            w = tw;
            h = th;
        }
        return (w != orig_w || h != orig_h);
    }
    return false;
}

/* b000044 B44-2 & R7-1 (P0-2): Unconditionally sanitize ultrawide (>1.889:1) companion
 * capture dims, and sanitize mismatched 4:3 companion capture (e.g. 4096x3072 -> 4096x2304)
 * when video dims were sanitized or running OHOS_OP_MODE_CINEMA_VIDEO (mode=24). */
static inline bool SanitizeVideoCaptureDimsForXringIspDaemon(
    uint32_t &w,
    uint32_t &h,
    bool video_dims_sanitized = false) noexcept
{
    const bool is_ultrawide_cap =
        (w > 0u && h > 0u && (static_cast<uint64_t>(w) * 9ULL > static_cast<uint64_t>(h) * 17ULL));
    const bool is_mismatched_narrow_cap =
        (video_dims_sanitized && w > 0u && h > 0u &&
         (static_cast<uint64_t>(w) * 9ULL < static_cast<uint64_t>(h) * 15ULL));
    if (is_ultrawide_cap || is_mismatched_narrow_cap) {
        const uint32_t orig_w = w;
        const uint32_t orig_h = h;
        if (w >= 4096u) {
            w = 4096u;
            h = 2304u;
        } else {
            uint32_t tw = w & ~63u;
            if (tw < 640u) tw = 640u;
            uint32_t th = static_cast<uint32_t>((static_cast<uint64_t>(tw) * 9ULL + 8ULL) / 16ULL);
            th = (th + 63u) & ~63u;
            if (th < 384u) th = 384u;
            w = tw;
            h = th;
        }
        return (w != orig_w || h != orig_h);
    }
    return false;
}

/* b000046-r3 P0-B: Decide whether streaming Capture() should preserve an active SlowMo/HFR
 * fps_max (>=100) against a lower fps_max carried in info.captureSetting_.
 * - Preview requests (!cap_targets_video) while another video subscription is active ALWAYS
 *   preserve the active HFR video fps (e.g. preview parcel 120 or 30 must not downgrade 240).
 * - On Rear 1080p SlowMo, stale low fps (<100, e.g. 15/30/60) is blocked on both video and
 *   preview requests, while legitimate HFR gear switches (>=100, e.g. 240 -> 120) on video
 *   requests (or preview without an active video sub) are allowed. */
static inline bool ShouldPreserveSlowMoHfrFps(
    bool is_front,
    uint32_t op_mode,
    uint32_t max_w,
    uint32_t max_h,
    int32_t prev_fps_max,
    int32_t cap_fps_max,
    bool cap_targets_video,
    bool has_other_video_sub) noexcept
{
    if (!OHOS::Camera::IsSlowMoOrHfrOpMode(op_mode) ||
        prev_fps_max < 100 ||
        cap_fps_max >= prev_fps_max) {
        return false;
    }
    if (!cap_targets_video && has_other_video_sub) {
        return true;
    }
    const bool rear_1080p_slowmo =
        (!is_front && (max_w == 0u || (max_w <= 1920u && max_h <= 1080u)));
    return (rear_1080p_slowmo && cap_fps_max < 100);
}

void ApplyControlSettingsBlob(
    const std::vector<uint8_t> &blob,
    uint32_t sensor_id,
    struct dijun_cam_settings *settings,
    uint32_t *zoom_atomic,
    pthread_mutex_t *settings_lock = nullptr,
    int32_t override_op_mode = -1,
    uint32_t max_stream_w = 0u,
    uint32_t max_stream_h = 0u)
{
    if (blob.empty() || !settings) {
        return;
    }
    if (settings_lock) {
        pthread_mutex_lock(settings_lock);
    }
    struct dijun_cam_settings cur = *settings;
    const int32_t prev_fps_max = cur.fps_max;
    (void)OHOS::Camera::OhosMetadataCodec::DecodeControlSettings(blob, cur);
    /* Decode OHOS_CONTROL_CAPTURE_MIRROR (0x10000019) directly via OhosMetadataCodec::DecodeEntries
     * (keeping ohos_metadata_codec.cpp untouched for Track B isolation) and normalize jpeg_orientation
     * so front capture mirror & data_rotation remain strictly consistent across thumbnail/still/EXIF. */
    {
        std::vector<OHOS::Camera::MetaEntry> mentries;
        if (OHOS::Camera::OhosMetadataCodec::DecodeEntries(blob, mentries)) {
            const OHOS::Camera::MetaEntry *me =
                OHOS::Camera::OhosMetadataCodec::FindEntry(mentries, OHOS::Camera::OHOS_CONTROL_CAPTURE_MIRROR);
            if (me && !me->raw.empty()) {
                cur.capture_mirror = (me->raw[0] != 0u) ? 1u : 0u;
            }
        }
    }
    cur.jpeg_orientation = NormalizeRotationDeg90(cur.jpeg_orientation);
    if (cur.fps_min > cur.fps_max && cur.fps_min > 0) {
        cur.fps_max = cur.fps_min;
    }
    /* MOD05 + R3-I: Front ov32b (sensor=1/5) supports up to 60fps normally (incl. 4K60) and 120fps in SLOW_MOTION(6)/HIGH_FRAME_RATE(13) <=1080p */
    const bool is_front_sid = (sensor_id == 1u || sensor_id == 5u);
    const uint32_t eff_op = (override_op_mode >= 0) ? static_cast<uint32_t>(override_op_mode) : cur.operation_mode;
    const int32_t front_fps_cap =
        (max_stream_w > 0u || max_stream_h > 0u)
            ? FrontMaxAllowedFps(eff_op, max_stream_w, max_stream_h)
            : (OHOS::Camera::IsSlowMoOrHfrOpMode(eff_op) ? 120 : 60);
    if (is_front_sid && cur.fps_max > front_fps_cap) {
        cur.fps_max = front_fps_cap;
        if (cur.fps_min > front_fps_cap || cur.fps_min <= 0) {
            cur.fps_min = (front_fps_cap > 60) ? front_fps_cap : 30;
        }
    } else if (!is_front_sid && cur.fps_max > 240) {
        /* Reject/clamp fake >240fps (e.g. 960fps) while preserving valid 120/240 before CommitStreams(SLOW_MOTION). */
        cur.fps_max = 240;
        if (cur.fps_min > 240) {
            cur.fps_min = 240;
        }
    }
    /* b000046-r3 P0-B: Keep Rear 1080p SlowMo >=120fps across subsequent UpdateSettings/Capture
     * calls so stale [15,30]/[30,30]/[60,60] parcels (<100) never silently deactivate HFR
     * dual-thread dispatch OR downgrade an active 240fps gear to 120fps, while still allowing
     * explicit HFR gear switches (>=100, e.g. 240 <-> 120). */
    if (!is_front_sid && OHOS::Camera::IsSlowMoOrHfrOpMode(eff_op) && cur.capture_intent == 3u &&
        (max_stream_w == 0u || (max_stream_w <= 1920u && max_stream_h <= 1080u))) {
        if (cur.fps_max < 100) {
            cur.fps_max = (prev_fps_max >= 120 && prev_fps_max <= 240) ? prev_fps_max : 120;
        } else if (cur.fps_max < 120) {
            cur.fps_max = 120;
        }
    }
    /* Lock constant target video FPS range on both rear and front sensors */
    if (cur.capture_intent == 3u && cur.fps_max >= 24) {
        cur.fps_min = cur.fps_max;
    }
    const bool do_flash = (cur.flash_mode_set != 0u);
    const uint8_t flash_m = cur.flash_mode;
    cur.flash_mode_set = 0u;

    uint32_t prev_z = zoom_atomic ? __atomic_load_n(zoom_atomic, __ATOMIC_ACQUIRE) : cur.zoom_ratio_x100;
    if (prev_z < OHOS::Camera::OhosMetadataCodec::kMinZoomRatioX100) {
        prev_z = 100u;
    } else if (prev_z > OHOS::Camera::OhosMetadataCodec::kMaxZoomRatioX100) {
        prev_z = OHOS::Camera::OhosMetadataCodec::kMaxZoomRatioX100;
    }
    uint32_t z = prev_z;
    bool zoom_decoded = OHOS::Camera::OhosMetadataCodec::DecodeZoomRatioSetting(blob, z);
    if (zoom_decoded) {
        float smin = 1.0f, smax = 10.0f;
        OHOS::Camera::OhosMetadataCodec::ResolveSensorZoomRange(sensor_id, smin, smax);
        const uint32_t min_z100 = static_cast<uint32_t>(smin * 100.0f + 0.5f);
        const uint32_t max_z100 = static_cast<uint32_t>(smax * 100.0f + 0.5f);
        if (z < min_z100) z = min_z100;
        if (z > max_z100) z = max_z100;
        if (zoom_atomic) {
            __atomic_store_n(zoom_atomic, z, __ATOMIC_RELEASE);
        }
        cur.zoom_ratio_x100 = z;
        struct dijun_cam_sensor_desc sdesc{};
        DefaultSensorDesc(sensor_id, sdesc);
        const uint32_t base_w = sdesc.active_width > 0u ? sdesc.active_width : 4096u;
        const uint32_t base_h = sdesc.active_height > 0u ? sdesc.active_height : 3072u;
        /* R6-4 + R9: >1.0x 计算相对裁剪区；<=1.0x (含 0.51x) 返回全幅有效像素阵以免 crop=0x0 */
        if (z > 100u) {
            uint32_t cw = ((base_w * 100u) / z) & ~1u;
            uint32_t ch = ((base_h * 100u) / z) & ~1u;
            if (cw < 16u) cw = 16u;
            if (ch < 16u) ch = 16u;
            cur.crop_x = ((base_w - cw) >> 1) & ~1u;
            cur.crop_y = ((base_h - ch) >> 1) & ~1u;
            cur.crop_w = cw;
            cur.crop_h = ch;
        } else {
            cur.crop_x = 0u;
            cur.crop_y = 0u;
            cur.crop_w = base_w;
            cur.crop_h = base_h;
        }
    }
    *settings = cur;
    if (settings_lock) {
        pthread_mutex_unlock(settings_lock);
    }
    if (do_flash) {
        ApplyDeviceFlashSetting(sensor_id, flash_m, "control_settings");
    }
    if (zoom_decoded && z != prev_z) {
        CAM_LOGI("ApplyControlSettingsBlob zoom sensor=%u %u->%u crop=%ux%u@(%u,%u)",
                 sensor_id, prev_z, z,
                 cur.crop_w, cur.crop_h, cur.crop_x, cur.crop_y);
    }
}

void EmitDeviceResult(const sptr<HdiBase> &dev_cb, uint64_t ts_ns, const std::vector<uint8_t> &meta_blob)
{
    HdiBase *raw = dev_cb.GetRefPtr();
    if (!raw) {
        return;
    }
    void **vtbl = *reinterpret_cast<void ***>(raw);
    if (!vtbl || !vtbl[3]) {
        return;
    }
    typedef int32_t (*OnResultFn)(HdiBase *, uint64_t, const std::vector<uint8_t> &);
    (void)reinterpret_cast<OnResultFn>(vtbl[3])(raw, ts_ns, meta_blob);
}

void EmitStreamStarted(const sptr<HdiBase> &op_cb, int32_t captureId, const std::vector<int32_t> &streamIds)
{
    HdiBase *raw = op_cb.GetRefPtr();
    if (!raw) {
        return;
    }
    void **vtbl = *reinterpret_cast<void ***>(raw);
    if (!vtbl || !vtbl[2]) {
        return;
    }
    typedef int32_t (*OnStartedFn)(HdiBase *, int32_t, const std::vector<int32_t> &);
    (void)reinterpret_cast<OnStartedFn>(vtbl[2])(raw, captureId, streamIds);
}

void EmitStreamEnded(const sptr<HdiBase> &op_cb, int32_t captureId, const std::vector<CaptureEndedInfoLite> &infos)
{
    HdiBase *raw = op_cb.GetRefPtr();
    if (!raw) {
        return;
    }
    void **vtbl = *reinterpret_cast<void ***>(raw);
    if (!vtbl || !vtbl[3]) {
        return;
    }
    typedef int32_t (*OnEndedFn)(HdiBase *, int32_t, const std::vector<CaptureEndedInfoLite> &);
    (void)reinterpret_cast<OnEndedFn>(vtbl[3])(raw, captureId, infos);
}

void EmitStreamShutter(const sptr<HdiBase> &op_cb, int32_t captureId, const std::vector<int32_t> &streamIds, uint64_t ts)
{
    HdiBase *raw = op_cb.GetRefPtr();
    if (!raw) {
        return;
    }
    void **vtbl = *reinterpret_cast<void ***>(raw);
    if (!vtbl || !vtbl[5]) {
        return;
    }
    typedef int32_t (*OnShutterFn)(HdiBase *, int32_t, const std::vector<int32_t> &, uint64_t);
    (void)reinterpret_cast<OnShutterFn>(vtbl[5])(raw, captureId, streamIds, ts);
}

bool CallbackSupportsV13(const sptr<HdiBase> &op_cb, uint32_t minor_ver)
{
    if (minor_ver < 3u) {
        return false;
    }
    HdiBase *raw = op_cb.GetRefPtr();
    if (!raw) {
        return false;
    }
    void **vtbl = *reinterpret_cast<void ***>(raw);
    if (!vtbl || !vtbl[6]) {
        return false;
    }
    typedef int32_t (*GetVerFn)(HdiBase *, uint32_t &, uint32_t &);
    uint32_t maj = 0u, min = 0u;
    if (reinterpret_cast<GetVerFn>(vtbl[6])(raw, maj, min) == 0) {
        if (!((maj > 1u) || (maj == 1u && min >= 3u))) {
            return false;
        }
        return vtbl[10] != nullptr && vtbl[11] != nullptr;
    }
    if (vtbl[7]) {
        typedef bool (*IsProxyFn)(HdiBase *);
        if (reinterpret_cast<IsProxyFn>(vtbl[7])(raw)) {
            return vtbl[10] != nullptr && vtbl[11] != nullptr;
        }
    }
    return false;
}

void EmitStreamCaptureReady(const sptr<HdiBase> &op_cb, int32_t captureId, const std::vector<int32_t> &streamIds, uint64_t ts)
{
    HdiBase *raw = op_cb.GetRefPtr();
    if (!raw) {
        return;
    }
    void **vtbl = *reinterpret_cast<void ***>(raw);
    if (!vtbl || !vtbl[10]) {
        return;
    }
    typedef int32_t (*OnCaptureReadyFn)(HdiBase *, int32_t, const std::vector<int32_t> &, uint64_t);
    (void)reinterpret_cast<OnCaptureReadyFn>(vtbl[10])(raw, captureId, streamIds, ts);
}

void EmitStreamShutterEnd(const sptr<HdiBase> &op_cb, int32_t captureId, const std::vector<int32_t> &streamIds, uint64_t ts)
{
    HdiBase *raw = op_cb.GetRefPtr();
    if (!raw) {
        return;
    }
    void **vtbl = *reinterpret_cast<void ***>(raw);
    if (!vtbl || !vtbl[11]) {
        return;
    }
    typedef int32_t (*OnShutterEndFn)(HdiBase *, int32_t, const std::vector<int32_t> &, uint64_t);
    (void)reinterpret_cast<OnShutterEndFn>(vtbl[11])(raw, captureId, streamIds, ts);
}

typedef void (*DijunTorchEvtCb)(int status_evt, const char *reason, void *user_ctx);

/* Exact Weber-Fechner gamma=2.2 centi-mA (0.01 mA) curve matching dijun_torch_math.h:
 * I_total(0) = 0; I_total(L) = 12 + 488 * ((L - 1) / 254)^2.2 for L in 1..255.
 * Zero libm dependency, 100% deterministic across host and ARM64. */
static const uint16_t kDijunCamTorchGammaCma[256] = {
        0U,  1200U,  1200U,  1201U,  1203U,  1205U,  1209U,  1213U,
     1218U,  1224U,  1231U,  1240U,  1249U,  1259U,  1271U,  1283U,
     1297U,  1311U,  1327U,  1344U,  1363U,  1382U,  1403U,  1424U,
     1448U,  1472U,  1497U,  1524U,  1552U,  1582U,  1612U,  1644U,
     1677U,  1712U,  1748U,  1785U,  1823U,  1863U,  1904U,  1947U,
     1991U,  2036U,  2083U,  2131U,  2180U,  2231U,  2284U,  2337U,
     2392U,  2449U,  2507U,  2566U,  2627U,  2689U,  2753U,  2818U,
     2885U,  2953U,  3023U,  3094U,  3166U,  3240U,  3316U,  3393U,
     3472U,  3552U,  3633U,  3716U,  3801U,  3887U,  3975U,  4064U,
     4155U,  4247U,  4341U,  4437U,  4534U,  4632U,  4732U,  4834U,
     4937U,  5042U,  5149U,  5257U,  5366U,  5478U,  5590U,  5705U,
     5821U,  5939U,  6058U,  6179U,  6301U,  6425U,  6551U,  6679U,
     6808U,  6938U,  7071U,  7205U,  7340U,  7477U,  7616U,  7757U,
     7899U,  8043U,  8189U,  8336U,  8485U,  8636U,  8788U,  8942U,
     9098U,  9255U,  9414U,  9575U,  9737U,  9901U, 10067U, 10235U,
    10404U, 10575U, 10748U, 10922U, 11099U, 11277U, 11456U, 11638U,
    11821U, 12006U, 12192U, 12380U, 12571U, 12762U, 12956U, 13151U,
    13348U, 13547U, 13748U, 13950U, 14154U, 14360U, 14568U, 14778U,
    14989U, 15202U, 15417U, 15633U, 15852U, 16072U, 16294U, 16517U,
    16743U, 16970U, 17200U, 17430U, 17663U, 17898U, 18134U, 18372U,
    18612U, 18854U, 19098U, 19343U, 19591U, 19840U, 20091U, 20344U,
    20598U, 20855U, 21113U, 21373U, 21635U, 21899U, 22165U, 22432U,
    22702U, 22973U, 23246U, 23521U, 23798U, 24076U, 24357U, 24639U,
    24923U, 25210U, 25498U, 25787U, 26079U, 26373U, 26668U, 26966U,
    27265U, 27566U, 27869U, 28174U, 28481U, 28790U, 29100U, 29413U,
    29727U, 30044U, 30362U, 30682U, 31004U, 31328U, 31654U, 31982U,
    32311U, 32643U, 32977U, 33312U, 33649U, 33989U, 34330U, 34673U,
    35018U, 35365U, 35714U, 36065U, 36418U, 36773U, 37129U, 37488U,
    37849U, 38211U, 38576U, 38942U, 39310U, 39681U, 40053U, 40427U,
    40803U, 41182U, 41562U, 41944U, 42328U, 42714U, 43102U, 43492U,
    43884U, 44277U, 44673U, 45071U, 45471U, 45873U, 46277U, 46682U,
    47090U, 47500U, 47912U, 48325U, 48741U, 49159U, 49578U, 50000U
};

static constexpr uint32_t kDijunTorchDefaultLevel = 128u; /* 118 mA total -> 59 mA per ch (NEVER 500 mA) */
static constexpr uint32_t kDijunTorchTotalMinMa = 12u;
static constexpr uint32_t kDijunTorchTotalMaxMa = 500u;
/* Kernel xrisp_flash_core.c:224-228 writes xrisp_flash_torch_curr to BOTH LED1 and LED2,
 * so libdijun_torch_bridge.so::dijun_torch_set(en, req_ma) MUST receive per-channel mA! */
static constexpr uint32_t kDijunTorchPerChMinMa = 6u;
static constexpr uint32_t kDijunTorchPerChMaxMa = 250u;

static inline uint32_t TorchLevelToTotalMaGamma22(uint32_t level)
{
    if (level == 0u) {
        return 0u;
    }
    if (level > 255u) {
        level = 255u;
    }
    uint32_t ma = (static_cast<uint32_t>(kDijunCamTorchGammaCma[level]) + 50u) / 100u;
    if (ma < kDijunTorchTotalMinMa) {
        ma = kDijunTorchTotalMinMa;
    }
    if (ma > kDijunTorchTotalMaxMa) {
        ma = kDijunTorchTotalMaxMa;
    }
    return ma;
}

static inline uint32_t TorchLevelToPerChMaGamma22(uint32_t level)
{
    if (level == 0u) {
        return 0u;
    }
    uint32_t per_ch = TorchLevelToTotalMaGamma22(level) / 2u;
    if (per_ch < kDijunTorchPerChMinMa) {
        per_ch = kDijunTorchPerChMinMa;
    }
    if (per_ch > kDijunTorchPerChMaxMa) {
        per_ch = kDijunTorchPerChMaxMa;
    }
    return per_ch;
}

static inline bool IsValidTorchThermMc(int32_t mc)
{
    return (mc >= -40000 && mc <= 150000);
}

/* Match Track-2 dijun_torch_math.h chassis mapping (43/48/55 C -> 55/65/75 C). */
static inline int32_t TorchChassisMcToMappedMc(int32_t chassis_mc)
{
    if (!IsValidTorchThermMc(chassis_mc)) {
        return -40001;
    }
    if (chassis_mc >= 55000) {
        return 75000;
    }
    if (chassis_mc >= 48000) {
        return 65000;
    }
    if (chassis_mc >= 43000) {
        const int64_t delta = static_cast<int64_t>(chassis_mc - 43000);
        return 55000 + static_cast<int32_t>((10000LL * delta) / 5000LL);
    }
    return chassis_mc;
}

/* Match Track-2 dijun_torch_effective_therm_mc() dual-zone fusion + 68 C absolute LED CRIT. */
static inline int32_t TorchComputeEffectiveThermMc(
    int32_t flash_mc,
    bool has_flash,
    int32_t chassis_mc,
    bool has_chassis,
    int32_t conf_eff_mc,
    bool has_conf_eff)
{
    if (has_conf_eff && IsValidTorchThermMc(conf_eff_mc)) {
        int32_t eff = conf_eff_mc;
        if (has_flash && IsValidTorchThermMc(flash_mc)) {
            if (flash_mc >= 75000 && flash_mc > eff) {
                eff = flash_mc;
            } else if (flash_mc >= 68000 && eff < 65000) {
                eff = 65000;
            }
        }
        if (has_chassis && IsValidTorchThermMc(chassis_mc)) {
            const int32_t cm = TorchChassisMcToMappedMc(chassis_mc);
            if (cm > eff) {
                eff = cm;
            }
        }
        return eff;
    }
    if (has_flash && IsValidTorchThermMc(flash_mc)) {
        if (flash_mc >= 75000) {
            return flash_mc;
        }
        if (!has_chassis || !IsValidTorchThermMc(chassis_mc)) {
            return flash_mc;
        }
        int32_t local_margin = 0;
        if (chassis_mc <= 40000) {
            local_margin = 10000;
        } else if (chassis_mc < 45000) {
            const int64_t rem = static_cast<int64_t>(45000 - chassis_mc);
            local_margin = static_cast<int32_t>((10000LL * rem) / 5000LL);
        }
        int32_t flash_adj = flash_mc - local_margin;
        if (flash_adj < chassis_mc) {
            flash_adj = chassis_mc;
        }
        if (flash_mc >= 68000 && flash_adj < 65000) {
            flash_adj = 65000;
        }
        const int32_t cm = TorchChassisMcToMappedMc(chassis_mc);
        return (flash_adj > cm) ? flash_adj : cm;
    }
    if (has_chassis && IsValidTorchThermMc(chassis_mc)) {
        return TorchChassisMcToMappedMc(chassis_mc);
    }
    return -40001;
}

static inline uint32_t TorchThermMcToTotalCapMa(int32_t therm_mc, bool *out_shutoff)
{
    if (!IsValidTorchThermMc(therm_mc)) {
        return kDijunTorchTotalMaxMa;
    }
    if (therm_mc >= 75000) {
        if (out_shutoff) {
            *out_shutoff = true;
        }
        return 0u;
    }
    if (therm_mc >= 65000) {
        return 120u;
    }
    if (therm_mc >= 55000) {
        const int64_t num = static_cast<int64_t>(therm_mc - 55000) * 25000LL;
        const int64_t cma = 50000LL - (num / 10000LL);
        const uint32_t ma = static_cast<uint32_t>((cma + 50LL) / 100LL);
        return (ma < 250u) ? 250u : ((ma > kDijunTorchTotalMaxMa) ? kDijunTorchTotalMaxMa : ma);
    }
    return kDijunTorchTotalMaxMa;
}

struct DijunTorchStateSnapshot {
    bool     loaded = false;
    bool     shutoff = false;
    uint32_t remembered_per_ch_ma = 0u;
    uint32_t remembered_ma = 0u;
    uint32_t remembered_level = 0u;
    uint32_t active_level = 0u;
    uint32_t active_ma = 0u;
    uint32_t thermal_cap_total_ma = kDijunTorchTotalMaxMa;
    uint32_t thermal_cap_per_ch_ma = kDijunTorchPerChMaxMa;
};

static void LoadTorchStateConf(DijunTorchStateSnapshot *out)
{
    if (!out) {
        return;
    }
    *out = DijunTorchStateSnapshot{};
    const char *path = getenv("DIJUN_TORCH_STATE_CONF_PATH");
    if (!path || !path[0]) {
        path = "/data/vendor/dijun/torch_state.conf";
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 4096) {
        close(fd);
        return;
    }
    char buf[4097];
    size_t total = 0u;
    while (total < 4096u) {
        ssize_t n = read(fd, buf + total, 4096u - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return;
        }
        if (n == 0) {
            break;
        }
        total += static_cast<size_t>(n);
    }
    close(fd);
    buf[total] = '\0';
    out->loaded = true;

    bool has_therm_cap = false;
    uint32_t conf_cap_ma = kDijunTorchTotalMaxMa;
    uint32_t max_ma_field = kDijunTorchTotalMaxMa;
    uint32_t thermal_state = 0u;
    bool has_sensor_ok = false;
    uint32_t thermal_sensor_ok = 1u;
    bool has_flash_mc = false;
    int32_t flash_therm_mc = 0;
    bool has_chassis_mc = false;
    int32_t chassis_therm_mc = 0;
    bool has_eff_mc = false;
    int32_t effective_therm_mc = 0;

    char *p = buf;
    while (*p) {
        char *line = p;
        while (*p && *p != '\n' && *p != '\r') {
            ++p;
        }
        if (*p) {
            *p++ = '\0';
            while (*p == '\n' || *p == '\r') {
                ++p;
            }
        }
        while (*line == ' ' || *line == '\t') {
            ++line;
        }
        if (!line[0] || line[0] == '#') {
            continue;
        }
        char *eq = strchr(line, '=');
        if (!eq) {
            continue;
        }
        *eq = '\0';
        const char *key = line;
        const char *val = eq + 1;
        while (*val == ' ' || *val == '\t') {
            ++val;
        }
        if (!val[0]) {
            continue;
        }
        char *ep = nullptr;
        long lv = strtol(val, &ep, 10);
        if (ep == val) {
            continue;
        }
        if (strcmp(key, "remembered_per_ch_ma") == 0) {
            if (lv >= 1L && lv <= static_cast<long>(kDijunTorchPerChMaxMa)) {
                out->remembered_per_ch_ma = static_cast<uint32_t>(lv);
            }
        } else if (strcmp(key, "remembered_ma") == 0) {
            if (lv >= 1L && lv <= static_cast<long>(kDijunTorchTotalMaxMa)) {
                out->remembered_ma = static_cast<uint32_t>(lv);
            }
        } else if (strcmp(key, "torch_remembered_level") == 0 ||
                   strcmp(key, "remembered_level") == 0 ||
                   strcmp(key, "last_nonzero_level") == 0 ||
                   strcmp(key, "saved_level") == 0) {
            if (lv >= 1L && lv <= 255L) {
                out->remembered_level = static_cast<uint32_t>(lv);
            }
        } else if (strcmp(key, "torch_level") == 0) {
            if (lv >= 1L && lv <= 255L) {
                out->active_level = static_cast<uint32_t>(lv);
            }
        } else if (strcmp(key, "torch_ma") == 0) {
            if (lv >= 1L && lv <= static_cast<long>(kDijunTorchTotalMaxMa)) {
                out->active_ma = static_cast<uint32_t>(lv);
            }
        } else if (strcmp(key, "thermal_cap_ma") == 0) {
            if (lv >= 0L && lv <= static_cast<long>(kDijunTorchTotalMaxMa)) {
                conf_cap_ma = static_cast<uint32_t>(lv);
                has_therm_cap = true;
            }
        } else if (strcmp(key, "max_ma") == 0) {
            if (lv >= static_cast<long>(kDijunTorchTotalMinMa) && lv <= static_cast<long>(kDijunTorchTotalMaxMa)) {
                max_ma_field = static_cast<uint32_t>(lv);
            }
        } else if (strcmp(key, "shutoff_latched") == 0) {
            if (lv != 0L) {
                out->shutoff = true;
            }
        } else if (strcmp(key, "thermal_state") == 0) {
            if (lv >= 0L && lv <= 16L) {
                thermal_state = static_cast<uint32_t>(lv);
            }
        } else if (strcmp(key, "thermal_sensor_ok") == 0) {
            thermal_sensor_ok = (lv != 0L) ? 1u : 0u;
            has_sensor_ok = true;
        } else if (strcmp(key, "effective_therm_mc") == 0) {
            if (lv >= -40000L && lv <= 150000L) {
                effective_therm_mc = static_cast<int32_t>(lv);
                has_eff_mc = true;
            }
        } else if (strcmp(key, "chassis_therm_mc") == 0) {
            if (lv >= -40000L && lv <= 150000L) {
                chassis_therm_mc = static_cast<int32_t>(lv);
                has_chassis_mc = true;
            }
        } else if (strcmp(key, "flash_therm_mc") == 0) {
            if (lv >= -40000L && lv <= 150000L) {
                flash_therm_mc = static_cast<int32_t>(lv);
                has_flash_mc = true;
            }
        }
    }

    if (thermal_state == 3u) {
        out->shutoff = true;
    }
    uint32_t eff_total_cap = (max_ma_field < kDijunTorchTotalMaxMa) ? max_ma_field : kDijunTorchTotalMaxMa;
    if (has_therm_cap) {
        if (conf_cap_ma == 0u) {
            out->shutoff = true;
            eff_total_cap = 0u;
        } else if (conf_cap_ma < eff_total_cap) {
            eff_total_cap = conf_cap_ma;
        }
    }
    if (has_eff_mc || has_flash_mc || has_chassis_mc) {
        const int32_t eff_mc = TorchComputeEffectiveThermMc(
            flash_therm_mc, has_flash_mc, chassis_therm_mc, has_chassis_mc, effective_therm_mc, has_eff_mc);
        if (IsValidTorchThermMc(eff_mc)) {
            bool mc_shutoff = false;
            const uint32_t mc_cap = TorchThermMcToTotalCapMa(eff_mc, &mc_shutoff);
            if (mc_shutoff) {
                out->shutoff = true;
                eff_total_cap = 0u;
            } else if (mc_cap < eff_total_cap) {
                eff_total_cap = mc_cap;
            }
        }
    }
    if ((has_sensor_ok && thermal_sensor_ok == 0u) || thermal_state == 4u) {
        if (eff_total_cap > 250u) {
            eff_total_cap = 250u;
        }
    }
    const uint32_t eff_per_ch_cap = eff_total_cap / 2u;
    if (out->shutoff || eff_total_cap < kDijunTorchTotalMinMa || eff_per_ch_cap < kDijunTorchPerChMinMa) {
        out->shutoff = true;
        out->thermal_cap_total_ma = 0u;
        out->thermal_cap_per_ch_ma = 0u;
    } else {
        out->thermal_cap_total_ma = eff_total_cap;
        out->thermal_cap_per_ch_ma =
            (eff_per_ch_cap > kDijunTorchPerChMaxMa) ? kDijunTorchPerChMaxMa : eff_per_ch_cap;
    }
}

static uint32_t ResolveRememberedTorchPerChMa(
    uint32_t mem_fallback_per_ch_ma,
    bool *out_shutoff,
    uint32_t *out_cap_per_ch_ma,
    bool *out_conf_loaded = nullptr)
{
    DijunTorchStateSnapshot snap{};
    LoadTorchStateConf(&snap);
    if (out_conf_loaded) {
        *out_conf_loaded = snap.loaded;
    }
    if (out_cap_per_ch_ma) {
        *out_cap_per_ch_ma = snap.thermal_cap_per_ch_ma;
    }
    if (snap.shutoff) {
        if (out_shutoff) {
            *out_shutoff = true;
        }
        return 0u;
    }
    if (out_shutoff) {
        *out_shutoff = false;
    }

    /* Priority contract aligned with Track-2:
     * remembered_per_ch_ma -> remembered_ma/2 -> gamma(remembered_level)/2 ->
     * gamma(torch_level)/2 -> torch_ma/2 -> in-memory per_ch -> 59u (L=128). */
    uint32_t req_per_ch = 0u;
    if (snap.remembered_per_ch_ma >= 1u) {
        req_per_ch = snap.remembered_per_ch_ma;
    } else if (snap.remembered_ma >= kDijunTorchTotalMinMa) {
        req_per_ch = snap.remembered_ma / 2u;
    } else if (snap.remembered_level >= 1u) {
        req_per_ch = TorchLevelToPerChMaGamma22(snap.remembered_level);
    } else if (snap.active_level >= 1u) {
        req_per_ch = TorchLevelToPerChMaGamma22(snap.active_level);
    } else if (snap.active_ma >= kDijunTorchTotalMinMa) {
        req_per_ch = snap.active_ma / 2u;
    } else if (mem_fallback_per_ch_ma >= kDijunTorchPerChMinMa &&
               mem_fallback_per_ch_ma <= kDijunTorchPerChMaxMa) {
        req_per_ch = mem_fallback_per_ch_ma;
    } else {
        req_per_ch = TorchLevelToPerChMaGamma22(kDijunTorchDefaultLevel); /* 59 mA per ch */
    }

    if (req_per_ch > snap.thermal_cap_per_ch_ma) {
        req_per_ch = snap.thermal_cap_per_ch_ma;
    }
    if (req_per_ch < kDijunTorchPerChMinMa) {
        req_per_ch = kDijunTorchPerChMinMa;
    }
    if (req_per_ch > kDijunTorchPerChMaxMa) {
        req_per_ch = kDijunTorchPerChMaxMa;
    }
    return req_per_ch;
}

/* SetFlashlight_V1_2 receives normalized current ratio ALREADY gamma=2.2-mapped by Track-2
 * (e.g. L=128 -> 0.236 -> 59 mA per ch). Map linearly to per-channel mA without double-gamma! */
[[maybe_unused]] static uint32_t ResolveLevelFloatTorchPerChMa(float level, bool *out_shutoff, uint32_t *out_cap_per_ch_ma)
{
    DijunTorchStateSnapshot snap{};
    LoadTorchStateConf(&snap);
    if (out_cap_per_ch_ma) {
        *out_cap_per_ch_ma = snap.thermal_cap_per_ch_ma;
    }
    if (snap.shutoff) {
        if (out_shutoff) {
            *out_shutoff = true;
        }
        return 0u;
    }
    if (out_shutoff) {
        *out_shutoff = false;
    }
    if (level <= 0.0f) {
        return 0u;
    }
    const float clamped = (level > 1.0f) ? 1.0f : level;
    uint32_t req_per_ch = static_cast<uint32_t>(clamped * static_cast<float>(kDijunTorchPerChMaxMa) + 0.5f);
    if (req_per_ch > snap.thermal_cap_per_ch_ma) {
        req_per_ch = snap.thermal_cap_per_ch_ma;
    }
    if (req_per_ch < kDijunTorchPerChMinMa) {
        req_per_ch = kDijunTorchPerChMinMa;
    }
    if (req_per_ch > kDijunTorchPerChMaxMa) {
        req_per_ch = kDijunTorchPerChMaxMa;
    }
    return req_per_ch;
}

static inline uint64_t TorchDebounceMonoNs()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

struct DijunTorchDynApi {
    /* Strict lock ordering (NEVER invert): busy_dispatch_mu -> busy_mu -> mu. */
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t busy_dispatch_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t busy_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t busy_cv{};
    bool busy_cv_inited = false;
    bool busy_hw_active = false;
    int  busy_hw_dispatched = 0;
    bool release_pending = false;
    bool release_thread_started = false;
    bool release_thread_stop = false;
    uint64_t release_deadline_ns = 0ULL;
    pthread_t release_thread{};
    void *dl_handle = nullptr;
    bool attempted = false;
    int (*init_fn)(void) = nullptr;
    void (*shutdown_fn)(void) = nullptr;
    int (*set_fn)(int enable, uint32_t req_ma) = nullptr;
    int (*set_level_fn)(float level, uint32_t *out_ma) = nullptr;
    int (*set_camera_busy_fn)(int busy) = nullptr;
    int (*set_callback_fn)(DijunTorchEvtCb cb, void *ctx) = nullptr;

    DijunTorchDynApi()
    {
        pthread_condattr_t cattr;
        pthread_condattr_init(&cattr);
        pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
        pthread_cond_init(&busy_cv, &cattr);
        pthread_condattr_destroy(&cattr);
        busy_cv_inited = true;
    }

    ~DijunTorchDynApi()
    {
        StopReleaseThread();
        if (busy_cv_inited) {
            pthread_cond_destroy(&busy_cv);
            busy_cv_inited = false;
        }
    }

    static DijunTorchDynApi &Instance()
    {
        static DijunTorchDynApi s_api;
        return s_api;
    }

    static uint32_t ResolveReleaseDebounceMs()
    {
        uint32_t ms = 250u;
        const char *env = getenv("DIJUN_TORCH_RELEASE_DEBOUNCE_MS");
        if (env && env[0]) {
            char *ep = nullptr;
            unsigned long v = strtoul(env, &ep, 10);
            if (ep != env && *ep == '\0' && v <= 2000UL) {
                ms = static_cast<uint32_t>(v);
            }
        }
        return ms;
    }

    /* Serialized hardware busy_fn(0/1) synchronizer:
     * Under busy_dispatch_mu, converges hardware state to latest busy_hw_active so a late
     * timer thread can NEVER deliver a stale busy_fn(0) after a newer SetCameraBusy(1). */
    void SyncBusyHardware()
    {
        pthread_mutex_lock(&busy_dispatch_mu);
        for (;;) {
            int (*busy_fn)(int) = nullptr;
            int want = 0;
            pthread_mutex_lock(&busy_mu);
            want = busy_hw_active ? 1 : 0;
            if (want == busy_hw_dispatched) {
                pthread_mutex_unlock(&busy_mu);
                break;
            }
            pthread_mutex_lock(&mu);
            busy_fn = set_camera_busy_fn;
            pthread_mutex_unlock(&mu);
            pthread_mutex_unlock(&busy_mu);
            if (busy_fn) {
                (void)busy_fn(want);
            }
            pthread_mutex_lock(&busy_mu);
            busy_hw_dispatched = want;
            pthread_mutex_unlock(&busy_mu);
        }
        pthread_mutex_unlock(&busy_dispatch_mu);
    }

    static void *ReleaseTimerThreadEntry(void *arg)
    {
        auto *self = static_cast<DijunTorchDynApi *>(arg);
        if (!self) {
            return nullptr;
        }
        for (;;) {
            bool need_sync = false;
            pthread_mutex_lock(&self->busy_mu);
            while (!self->release_thread_stop && !self->release_pending) {
                pthread_cond_wait(&self->busy_cv, &self->busy_mu);
            }
            if (self->release_thread_stop) {
                pthread_mutex_unlock(&self->busy_mu);
                break;
            }
            while (!self->release_thread_stop && self->release_pending) {
                const uint64_t now_ns = TorchDebounceMonoNs();
                if (now_ns >= self->release_deadline_ns) {
                    self->release_pending = false;
                    if (self->busy_hw_active) {
                        self->busy_hw_active = false;
                        need_sync = true;
                    }
                    break;
                }
                struct timespec dl{};
                dl.tv_sec = static_cast<time_t>(self->release_deadline_ns / 1000000000ULL);
                dl.tv_nsec = static_cast<long>(self->release_deadline_ns % 1000000000ULL);
                (void)pthread_cond_timedwait(&self->busy_cv, &self->busy_mu, &dl);
            }
            pthread_mutex_unlock(&self->busy_mu);
            if (need_sync) {
                self->SyncBusyHardware();
            }
        }
        return nullptr;
    }

    void StopReleaseThread()
    {
        pthread_t th{};
        bool need_join = false;
        pthread_mutex_lock(&busy_mu);
        if (release_thread_started) {
            release_thread_stop = true;
            release_pending = false;
            pthread_cond_broadcast(&busy_cv);
            th = release_thread;
            release_thread_started = false;
            need_join = true;
        }
        pthread_mutex_unlock(&busy_mu);
        if (need_join) {
            (void)pthread_join(th, nullptr);
        }
    }

    bool EnsureLoaded()
    {
        pthread_mutex_lock(&mu);
        if (!attempted) {
            attempted = true;
            const char *env_so = getenv("DIJUN_TORCH_BRIDGE_SO");
            const char *cands[5] = {
                (env_so && env_so[0]) ? env_so : nullptr,
                "/vendor/lib64/libdijun_torch_bridge.so",
                "/data/vendor/libdijun_torch_bridge.so",
                "/data/local/tmp/s4d_periph_r4/libdijun_torch_bridge.so",
                "libdijun_torch_bridge.so",
            };
            const char *loaded_from = nullptr;
            for (int i = 0; i < 5 && !dl_handle; ++i) {
                if (cands[i]) {
                    dl_handle = dlopen(cands[i], RTLD_NOW | RTLD_LOCAL);
                    if (dl_handle) {
                        loaded_from = cands[i];
                    }
                }
            }
            if (dl_handle) {
                init_fn = reinterpret_cast<int (*)(void)>(dlsym(dl_handle, "dijun_torch_init"));
                shutdown_fn = reinterpret_cast<void (*)(void)>(dlsym(dl_handle, "dijun_torch_shutdown"));
                set_fn = reinterpret_cast<int (*)(int, uint32_t)>(dlsym(dl_handle, "dijun_torch_set"));
                set_level_fn = reinterpret_cast<int (*)(float, uint32_t *)>(dlsym(dl_handle, "dijun_torch_set_level"));
                set_camera_busy_fn = reinterpret_cast<int (*)(int)>(dlsym(dl_handle, "dijun_torch_set_camera_busy"));
                set_callback_fn = reinterpret_cast<int (*)(DijunTorchEvtCb, void *)>(dlsym(dl_handle, "dijun_torch_set_callback"));
                int irc = init_fn ? init_fn() : -1;
                CAM_LOGI("torch_bridge loaded from %s init_rc=%d", loaded_from ? loaded_from : "unknown", irc);
            } else {
                CAM_LOGE("torch_bridge dlopen unavailable (%s)", dlerror() ? dlerror() : "none");
            }
        }
        bool ready = (set_fn != nullptr && set_camera_busy_fn != nullptr);
        pthread_mutex_unlock(&mu);
        return ready;
    }

    int Set(int en, uint32_t req_ma)
    {
        if (!EnsureLoaded()) {
            return -ENOSYS;
        }
        pthread_mutex_lock(&mu);
        int (*fn)(int, uint32_t) = set_fn;
        pthread_mutex_unlock(&mu);
        return fn ? fn(en, req_ma) : -ENOSYS;
    }

    int SetLevel(float level, uint32_t *out_ma)
    {
        if (!EnsureLoaded()) {
            return -ENOSYS;
        }
        pthread_mutex_lock(&mu);
        int (*fn)(float, uint32_t *) = set_level_fn;
        pthread_mutex_unlock(&mu);
        return fn ? fn(level, out_ma) : -ENOSYS;
    }

    bool IsCameraBusyActive()
    {
        pthread_mutex_lock(&busy_mu);
        bool active = busy_hw_active;
        pthread_mutex_unlock(&busy_mu);
        return active;
    }

    void FlushPendingRelease()
    {
        pthread_mutex_lock(&busy_mu);
        if (release_pending) {
            release_pending = false;
            busy_hw_active = false;
            pthread_cond_broadcast(&busy_cv);
        }
        pthread_mutex_unlock(&busy_mu);
        SyncBusyHardware();
    }

    void SetCameraBusy(int busy, bool immediate = false)
    {
        if (!EnsureLoaded()) {
            return;
        }
        bool need_sync = false;
        pthread_mutex_lock(&busy_mu);
        if (busy != 0) {
            /* Cancel any queued release grace timer so rapid Close -> OpenCamera never emits
             * transient AVAILABLE_OFF -> UNAVAILABLE jitter (12 ms switch bounce). */
            release_pending = false;
            busy_hw_active = true;
            need_sync = true;
            pthread_cond_broadcast(&busy_cv);
        } else {
            if (!busy_hw_active) {
                release_pending = false;
                pthread_mutex_unlock(&busy_mu);
                SyncBusyHardware();
                return;
            }
            const uint32_t debounce_ms = immediate ? 0u : ResolveReleaseDebounceMs();
            if (debounce_ms == 0u) {
                release_pending = false;
                busy_hw_active = false;
                need_sync = true;
                pthread_cond_broadcast(&busy_cv);
            } else {
                release_pending = true;
                release_deadline_ns = TorchDebounceMonoNs() + static_cast<uint64_t>(debounce_ms) * 1000000ULL;
                if (!release_thread_started) {
                    release_thread_stop = false;
                    if (pthread_create(&release_thread, nullptr, &DijunTorchDynApi::ReleaseTimerThreadEntry, this) == 0) {
                        release_thread_started = true;
                    } else {
                        /* Fallback to synchronous release if thread creation fails */
                        release_pending = false;
                        busy_hw_active = false;
                        need_sync = true;
                    }
                }
                pthread_cond_broadcast(&busy_cv);
            }
        }
        pthread_mutex_unlock(&busy_mu);
        if (need_sync) {
            SyncBusyHardware();
        }
    }

    void SetCallback(DijunTorchEvtCb cb, void *ctx)
    {
        if (!EnsureLoaded()) {
            return;
        }
        pthread_mutex_lock(&mu);
        int (*fn)(DijunTorchEvtCb, void *) = set_callback_fn;
        pthread_mutex_unlock(&mu);
        if (fn) {
            (void)fn(cb, ctx);
        }
    }

    void Shutdown()
    {
        FlushPendingRelease();
        StopReleaseThread();
        pthread_mutex_lock(&mu);
        if (set_callback_fn) {
            (void)set_callback_fn(nullptr, nullptr);
        }
        if (shutdown_fn) {
            shutdown_fn();
        }
        pthread_mutex_unlock(&mu);
    }

#if defined(DIJUN_HOST_UNITTEST)
    void ConfigureTestHooks(
        int (*mock_set)(int, uint32_t),
        int (*mock_set_level)(float, uint32_t *),
        int (*mock_set_busy)(int),
        int (*mock_set_cb)(DijunTorchEvtCb, void *))
    {
        StopReleaseThread();
        pthread_mutex_lock(&busy_dispatch_mu);
        pthread_mutex_lock(&busy_mu);
        busy_hw_active = false;
        busy_hw_dispatched = 0;
        release_pending = false;
        release_deadline_ns = 0ULL;
        pthread_mutex_unlock(&busy_mu);
        pthread_mutex_unlock(&busy_dispatch_mu);
        pthread_mutex_lock(&mu);
        attempted = true;
        init_fn = nullptr;
        shutdown_fn = nullptr;
        set_fn = mock_set;
        set_level_fn = mock_set_level;
        set_camera_busy_fn = mock_set_busy;
        set_callback_fn = mock_set_cb;
        pthread_mutex_unlock(&mu);
    }
#endif
};

/* Binary-verified on HMOS 207.0.0.115 CameraHostCallbackProxy (+0x20 subobject):
   slot 3 (+0x18): V1_0::OnFlashlightStatus(const std::string &cameraId, int32_t status)
   slot 8 (+0x40): V1_2::OnFlashlightStatus_V1_2(int32_t status) */
void EmitFlashlightStatus(
    const sptr<HdiBase> &host_cb,
    uint32_t host_cb_ver,
    const std::string &cameraId,
    int32_t status,
    bool also_v10)
{
    HdiBase *raw = host_cb.GetRefPtr();
    if (!raw) {
        return;
    }
    void **vtbl = *reinterpret_cast<void ***>(raw);
    if (!vtbl) {
        return;
    }
    if (host_cb_ver >= 12u && vtbl[8]) {
        typedef int32_t (*OnFlashV12Fn)(HdiBase *, int32_t);
        (void)reinterpret_cast<OnFlashV12Fn>(vtbl[8])(raw, status);
    }
    if ((host_cb_ver == 10u || also_v10) && vtbl[3]) {
        typedef int32_t (*OnFlashV10Fn)(HdiBase *, const std::string &, int32_t);
        (void)reinterpret_cast<OnFlashV10Fn>(vtbl[3])(raw, cameraId, status);
    }
}

} // namespace

/* ============================================================================
 * W37-P1-1b: In-Camera Flash Unified XRING Sysfs Safe Controller
 *   - Shares `/sys/kernel/xrisp/xrisp_flash`, `/data/vendor/dijun_torch.lock`
 *     (`flock`), and `/data/vendor/torch_diag.log` with Control Center Torch
 *     (`libdijun_torch_bridge.so`) while `camera_busy == 1` blocks external
 *     Control Center preemption (`-EBUSY`).
 *   - Enforces hard `<= 500 mA` current clamp, strict power-down sequence
 *     (`xrisp_flash_torch_en = "1 0 2 0\n"` BEFORE `xrisp_flash_power = "0\n"`),
 *     300s thermal watchdog, rear-camera-only guard, and automatic shutoff on
 *     mode change / `Reset()` / `Close()` / `EntireCloseDevice()` / exit.
 *   - Zero `fchmod`, zero `abort`/`exit`, zero `thread_local` (`emutls=0`).
 * ============================================================================ */
static char     g_sig_flash_paths[2][3][304]{};
static uint32_t g_sig_flash_slot = 0u;
static uint32_t g_sig_flash_active = 0u;

class DijunInCamFlashController {
public:
    static constexpr uint32_t kMinMa = 45u;
    static constexpr uint32_t kPreFlashLowMa = 120u;
    static constexpr uint32_t kPreFlashMa = 180u;
    static constexpr uint32_t kDefaultTorchFillMa = 160u;
    static constexpr uint32_t kDefaultPulseMa = 240u;
    static constexpr uint32_t kMaxMa = 500u;
    /* SGM37864 true flash pulse contract (`xrisp_flash_core.c` & `xrisp_flash_sgm37864_dev.c`):
     *   - xrisp_flash_timeout   : reg index 0..15 (9 = 400ms FLASH_TIMEOUT_SAFE_MAX_DURATION_REG; NEVER "400\n"!)
     *   - xrisp_flash_leds_curr : "1 <4..2000> 2 <4..2000>\n" (default "1 600 2 600\n"; NEVER single "600\n"!)
     *   - xrisp_flash_leds_en   : "1 1 2 1\n" (on) / "1 0 2 0\n" (off), followed by xrisp_flash_power="0\n". */
    static constexpr uint32_t kKernelFlashMinMa = 4u;
    static constexpr uint32_t kKernelFlashMaxMa = 2000u;
    static constexpr uint32_t kDefaultFlashPulseMa = 600u;
    static constexpr uint32_t kFlashPulseMinMa = 45u;
    static constexpr uint32_t kFlashPulseMaxMa = 1200u;
    static constexpr uint32_t kDefaultFlashTimeoutReg = 9u;
    static constexpr uint32_t kMaxSafeFlashTimeoutReg = 9u;
    static constexpr uint32_t kKernelMaxFlashTimeoutReg = 15u;
    static constexpr uint32_t kDefaultWatchdogMs = 300000u;
    static constexpr uint32_t kDefaultPulseWatchdogMs = 3000u;
    static constexpr size_t   kMaxDiagLogBytes = 65536u;

    static DijunInCamFlashController &Instance()
    {
        static DijunInCamFlashController s_ctrl;
        return s_ctrl;
    }

    ~DijunInCamFlashController()
    {
        ForceOff("controller_dtor");
    }

    static void EmergencyFlashOffAsyncSafe()
    {
        /* Strictly async-signal-safe SGM37864 shutoff: ONLY extinguish if this daemon
         * currently owns flash power/enable (never kill external control-center torch). */
        if (__atomic_load_n(&g_sig_flash_active, __ATOMIC_ACQUIRE) == 0u) {
            return;
        }
        const uint32_t slot = __atomic_load_n(&g_sig_flash_slot, __ATOMIC_ACQUIRE) & 1u;
        const char *flen_p = g_sig_flash_paths[slot][0];
        const char *en_p = g_sig_flash_paths[slot][1];
        const char *pw_p = g_sig_flash_paths[slot][2];
        if (!flen_p[0]) flen_p = "/sys/kernel/xrisp/xrisp_flash/xrisp_flash_leds_en";
        if (!en_p[0]) en_p = "/sys/kernel/xrisp/xrisp_flash/xrisp_flash_torch_en";
        if (!pw_p[0]) pw_p = "/sys/kernel/xrisp/xrisp_flash/xrisp_flash_power";
        const char off_en[] = "1 0 2 0\n";
        const char off_pw[] = "0\n";
        int fd = open(flen_p, O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            (void)write(fd, off_en, sizeof(off_en) - 1u);
            close(fd);
        }
        fd = open(en_p, O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            (void)write(fd, off_en, sizeof(off_en) - 1u);
            close(fd);
        }
        fd = open(pw_p, O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            (void)write(fd, off_pw, sizeof(off_pw) - 1u);
            close(fd);
        }
        __atomic_store_n(&g_sig_flash_active, 0u, __ATOMIC_RELEASE);
    }

    static bool ParseStrictUint(const char *p, const char *end, uint32_t *out)
    {
        if (!p || !end || p >= end || !out) return false;
        uint64_t v = 0ULL;
        for (const char *q = p; q < end; ++q) {
            if (*q < '0' || *q > '9') return false;
            v = v * 10ULL + static_cast<uint64_t>(*q - '0');
            if (v > 0xFFFFFFFFULL) return false;
        }
        *out = static_cast<uint32_t>(v);
        return true;
    }

    static int SplitStrictUintsNewline(const char *payload, uint32_t out[4])
    {
        if (!payload || !payload[0]) return -1;
        const size_t len = strlen(payload);
        if (len < 2u || payload[len - 1u] != '\n') return -1;
        const char *p = payload;
        const char *end = payload + (len - 1u);
        int cnt = 0;
        while (p < end) {
            if (cnt >= 4) return -1;
            const char *tok_start = p;
            while (p < end && *p != ' ') {
                ++p;
            }
            if (!ParseStrictUint(tok_start, p, &out[cnt])) return -1;
            ++cnt;
            if (p < end) {
                ++p; /* single space separator only */
                if (p == end) return -1;
            }
        }
        return cnt;
    }

    static bool ValidatePowerPayload(const char *payload)
    {
        uint32_t vals[4]{};
        return SplitStrictUintsNewline(payload, vals) == 1 && (vals[0] == 0u || vals[0] == 1u);
    }

    static bool ValidateTorchCurrPayload(const char *payload)
    {
        uint32_t vals[4]{};
        return SplitStrictUintsNewline(payload, vals) == 1 && vals[0] >= 1u && vals[0] <= kMaxMa;
    }

    static bool ValidateFlashTimeoutPayload(const char *payload)
    {
        uint32_t vals[4]{};
        return SplitStrictUintsNewline(payload, vals) == 1 && vals[0] <= kKernelMaxFlashTimeoutReg;
    }

    static bool ValidateFlashLedsCurrPayload(const char *payload)
    {
        uint32_t vals[4]{};
        const int n = SplitStrictUintsNewline(payload, vals);
        if (n == 2) {
            return (vals[0] == 1u || vals[0] == 2u) &&
                   vals[1] >= kKernelFlashMinMa && vals[1] <= kKernelFlashMaxMa;
        }
        if (n == 4) {
            return vals[0] == 1u && vals[2] == 2u &&
                   vals[1] >= kKernelFlashMinMa && vals[1] <= kKernelFlashMaxMa &&
                   vals[3] >= kKernelFlashMinMa && vals[3] <= kKernelFlashMaxMa;
        }
        return false;
    }

    static bool ValidateFlashLedsEnPayload(const char *payload)
    {
        uint32_t vals[4]{};
        const int n = SplitStrictUintsNewline(payload, vals);
        if (n == 2) {
            return (vals[0] == 1u || vals[0] == 2u) && (vals[1] == 0u || vals[1] == 1u);
        }
        if (n == 4) {
            return vals[0] == 1u && vals[2] == 2u &&
                   (vals[1] == 0u || vals[1] == 1u) && (vals[3] == 0u || vals[3] == 1u);
        }
        return false;
    }

    static bool ValidateNodePayload(const char *node, const char *payload)
    {
        if (!node || !payload) return false;
        if (strcmp(node, "xrisp_flash_power") == 0) return ValidatePowerPayload(payload);
        if (strcmp(node, "xrisp_flash_torch_curr") == 0) return ValidateTorchCurrPayload(payload);
        if (strcmp(node, "xrisp_flash_torch_en") == 0) return ValidateFlashLedsEnPayload(payload);
        if (strcmp(node, "xrisp_flash_timeout") == 0) return ValidateFlashTimeoutPayload(payload);
        if (strcmp(node, "xrisp_flash_leds_curr") == 0) return ValidateFlashLedsCurrPayload(payload);
        if (strcmp(node, "xrisp_flash_leds_en") == 0) return ValidateFlashLedsEnPayload(payload);
        return false;
    }

    static bool IsRearFlashSensor(uint32_t sensor_id)
    {
        /* Rear logical/physical sensors: 0=main, 2=UW, 3=5x tele, 4=wide_aux; 1=front ov32b (blocked) */
        return (sensor_id == 0u || sensor_id == 2u || sensor_id == 3u || sensor_id == 4u);
    }

    int SetTorchFill(bool enable, const char *reason)
    {
        pthread_mutex_lock(&mu_);
        EnsureCondInitLocked();
        int rc = 0;
        if (enable) {
            /* Mutual exclusion: extinguish any active high-current still flash pulse before torch fill */
            const bool cleared_pulse = (still_pulse_active_ || hw_flash_pulse_lit_);
            if (cleared_pulse) {
                still_pulse_active_ = false;
                pulse_deadline_ns_ = 0ULL;
            }
            uint32_t raw_req_ma = kDefaultTorchFillMa;
            uint32_t eff_ma = ResolveClampedMa(kDefaultTorchFillMa, "DIJUN_CAM_TORCH_FILL_MA", &raw_req_ma);
            rc = ApplyHwLocked(true, eff_ma, raw_req_ma, reason ? reason : "always_open_on");
            if (rc == 0) {
                torch_fill_active_ = true;
                deadline_ns_ = MonoNs() + static_cast<uint64_t>(watchdog_ms_) * 1000000ULL;
                StartWatchdogLocked();
            } else {
                /* ApplyHwLocked already rolled back hardware power on error: never leave stale
                 * torch_fill_active_=true, which would suppress EndStillPulse() shutoff! */
                const bool had_active = cleared_pulse || torch_fill_active_;
                torch_fill_active_ = false;
                deadline_ns_ = 0ULL;
                if (had_active && wd_running_) {
                    pthread_cond_broadcast(&wd_cv_);
                }
            }
        } else {
            const bool need_hw_off =
                !still_pulse_active_ && (torch_fill_active_ || hw_lit_ || hw_flash_pulse_lit_ || hw_powered_);
            torch_fill_active_ = false;
            deadline_ns_ = 0ULL;
            if (need_hw_off) {
                rc = ApplyHwLocked(false, 0u, 0u, reason ? reason : "always_open_off");
            }
            pthread_t join_tid = 0;
            if (!still_pulse_active_ && wd_running_) {
                wd_stop_ = true;
                pthread_cond_broadcast(&wd_cv_);
                join_tid = wd_tid_;
                wd_tid_ = 0;
                wd_running_ = false;
            } else if (wd_running_) {
                pthread_cond_broadcast(&wd_cv_);
            }
            pthread_mutex_unlock(&mu_);
            if (join_tid != 0) {
                (void)pthread_join(join_tid, nullptr);
            }
            return rc;
        }
        pthread_mutex_unlock(&mu_);
        return rc;
    }

    int BeginStillPulse(const char *reason)
    {
        pthread_mutex_lock(&mu_);
        EnsureCondInitLocked();
        int rc = 0;
        const bool flash_hw_expired =
            hw_flash_pulse_lit_ &&
            flash_pulse_hw_expire_ns_ > 0ULL &&
            MonoNs() >= flash_pulse_hw_expire_ns_;
        if (torch_fill_active_ && hw_lit_) {
            /* Mutual exclusion with active continuous torch fill: reuse torch without colliding modes */
            __atomic_store_n(&last_pulse_true_flash_atomic_, 0u, __ATOMIC_RELEASE);
            LogDiag("BeginStillPulse reuse active torch_fill=1 eff_ma=%u reason=%s",
                    last_eff_ma_, reason ? reason : "still_pulse_reuse");
        } else if (!hw_lit_ || flash_hw_expired) {
            char sdir[256]{};
            const bool has_dir = ResolveSysfsDir(sdir, sizeof(sdir));
            const bool can_true_flash = has_dir && HasTrueFlashPulseNodes(sdir);
            if (can_true_flash) {
                if (flash_hw_expired) {
                    /* SGM37864 hardware timeout auto-extinguished previous pulse: re-arm main flash pulse */
                    uint32_t raw_flash_ma = kDefaultFlashPulseMa;
                    uint32_t eff_flash_ma = ResolveClampedFlashPulseMa(&raw_flash_ma);
                    uint32_t raw_timeout_reg = kDefaultFlashTimeoutReg;
                    uint32_t eff_timeout_reg = ResolveClampedFlashTimeoutReg(&raw_timeout_reg);
                    rc = ApplyFlashPulseLocked(
                        eff_flash_ma, raw_flash_ma, eff_timeout_reg, raw_timeout_reg,
                        reason ? reason : "still_flash_pulse_refire");
                } else {
                    /* Step 1: brief pre-flash in torch mode (120 mA <= 500 mA) to stabilize AE */
                    rc = ApplyHwLocked(true, kPreFlashLowMa, kPreFlashLowMa, "still_preflash");
                    if (rc == 0) {
#ifdef DIJUN_HOST_UNITTEST
                        uint32_t pre_ms = 0u;
#else
                        uint32_t pre_ms = 20u;
#endif
                        if (const char *env_pre = getenv("DIJUN_CAM_PREFLASH_MS")) {
                            uint32_t pv = 0u;
                            if (ParseStrictUint(env_pre, env_pre + strlen(env_pre), &pv)) {
                                pre_ms = (pv > 120u) ? 120u : pv;
                            }
                        }
                        if (pre_ms > 0u) {
                            usleep(pre_ms * 1000u);
                        }
                        uint32_t raw_flash_ma = kDefaultFlashPulseMa;
                        uint32_t eff_flash_ma = ResolveClampedFlashPulseMa(&raw_flash_ma);
                        uint32_t raw_timeout_reg = kDefaultFlashTimeoutReg;
                        uint32_t eff_timeout_reg = ResolveClampedFlashTimeoutReg(&raw_timeout_reg);
                        /* Step 2: switch torch off -> exact SGM37864 main flash pulse */
                        rc = ApplyFlashPulseLocked(
                            eff_flash_ma, raw_flash_ma, eff_timeout_reg, raw_timeout_reg,
                            reason ? reason : "still_flash_pulse_on");
                    }
                }
            } else {
                /* Torch-only fallback (e.g. before leds_* DAC chown or 3-node legacy mock) */
                uint32_t raw_req_ma = kDefaultPulseMa;
                uint32_t eff_ma = ResolveClampedMa(kDefaultPulseMa, "DIJUN_CAM_FLASH_PULSE_MA", &raw_req_ma);
                const uint32_t cap_pre = (eff_ma > 240u) ? kPreFlashMa : kPreFlashLowMa;
                const uint32_t pre_ma = (eff_ma > cap_pre) ? cap_pre : eff_ma;
                rc = ApplyHwLocked(true, pre_ma, raw_req_ma, "still_preflash");
                if (rc == 0 && pre_ma < eff_ma) {
#ifdef DIJUN_HOST_UNITTEST
                    uint32_t pre_ms = 0u;
#else
                    uint32_t pre_ms = 20u;
#endif
                    if (const char *env_pre = getenv("DIJUN_CAM_PREFLASH_MS")) {
                        unsigned long pv = strtoul(env_pre, nullptr, 10);
                        pre_ms = (pv > 120UL) ? 120u : static_cast<uint32_t>(pv);
                    }
                    if (pre_ms > 0u) {
                        usleep(pre_ms * 1000u);
                    }
                    rc = ApplyHwLocked(true, eff_ma, raw_req_ma, reason ? reason : "still_pulse_on");
                }
                __atomic_store_n(&last_pulse_true_flash_atomic_, 0u, __ATOMIC_RELEASE);
            }
        } else {
            LogDiag("BeginStillPulse reuse active lit=1 flash=%d eff_ma=%u reason=%s",
                    hw_flash_pulse_lit_ ? 1 : 0, last_eff_ma_, reason ? reason : "still_pulse_reuse");
        }
        if (rc == 0) {
            still_pulse_active_ = true;
            pulse_deadline_ns_ = MonoNs() + static_cast<uint64_t>(pulse_watchdog_ms_) * 1000000ULL;
            ++pulse_count_;
            __atomic_store_n(&pulse_count_atomic_, pulse_count_, __ATOMIC_RELEASE);
            StartWatchdogLocked();
        }
        pthread_mutex_unlock(&mu_);
        return rc;
    }

    void EndStillPulse(const char *reason)
    {
        pthread_mutex_lock(&mu_);
        still_pulse_active_ = false;
        pulse_deadline_ns_ = 0ULL;
        if (hw_flash_pulse_lit_ || (!torch_fill_active_ && (hw_lit_ || hw_powered_))) {
            if (hw_flash_pulse_lit_ && torch_fill_active_) {
                torch_fill_active_ = false;
                deadline_ns_ = 0ULL;
            }
            (void)ApplyHwLocked(false, 0u, 0u, reason ? reason : "still_pulse_off");
        }
        pthread_t join_tid = 0;
        if (!torch_fill_active_ && wd_running_) {
            wd_stop_ = true;
            pthread_cond_broadcast(&wd_cv_);
            join_tid = wd_tid_;
            wd_tid_ = 0;
            wd_running_ = false;
        } else if (wd_running_) {
            pthread_cond_broadcast(&wd_cv_);
        }
        pthread_mutex_unlock(&mu_);
        if (join_tid != 0) {
            (void)pthread_join(join_tid, nullptr);
        }
    }

    void ForceOff(const char *reason)
    {
        pthread_mutex_lock(&mu_);
        torch_fill_active_ = false;
        still_pulse_active_ = false;
        deadline_ns_ = 0ULL;
        pulse_deadline_ns_ = 0ULL;
        if (hw_lit_ || hw_flash_pulse_lit_ || hw_powered_) {
            (void)ApplyHwLocked(false, 0u, 0u, reason ? reason : "force_off");
        }
        pthread_t join_tid = 0;
        if (wd_running_) {
            wd_stop_ = true;
            pthread_cond_broadcast(&wd_cv_);
            join_tid = wd_tid_;
            wd_tid_ = 0;
            wd_running_ = false;
        }
        pthread_mutex_unlock(&mu_);
        if (join_tid != 0) {
            (void)pthread_join(join_tid, nullptr);
        }
    }

    void Shutdown()
    {
        ForceOff("daemon_shutdown");
    }

    bool IsLit() const
    {
        return __atomic_load_n(&hw_lit_atomic_, __ATOMIC_ACQUIRE) != 0u;
    }

    bool LastPulseUsedTrueFlash() const
    {
        return __atomic_load_n(&last_pulse_true_flash_atomic_, __ATOMIC_ACQUIRE) != 0u;
    }

    uint64_t LitDurationMs() const
    {
        if (__atomic_load_n(&hw_lit_atomic_, __ATOMIC_ACQUIRE) == 0u) {
            return 0ULL;
        }
        const uint64_t since = __atomic_load_n(&lit_since_ns_atomic_, __ATOMIC_ACQUIRE);
        if (since == 0ULL) {
            return 0ULL;
        }
        const uint64_t now = MonoNs();
        return (now >= since) ? ((now - since) / 1000000ULL) : 0ULL;
    }

    uint32_t LastEffectiveMa() const
    {
        return __atomic_load_n(&last_eff_ma_atomic_, __ATOMIC_ACQUIRE);
    }

    uint32_t PulseCount() const
    {
        return __atomic_load_n(&pulse_count_atomic_, __ATOMIC_ACQUIRE);
    }

    uint32_t WatchdogTrips() const
    {
        return __atomic_load_n(&watchdog_trips_atomic_, __ATOMIC_ACQUIRE);
    }

    void SetWatchdogMs(uint32_t ms)
    {
        if (ms < 50u) ms = 50u;
        if (ms > 600000u) ms = 600000u;
        pthread_mutex_lock(&mu_);
        watchdog_ms_ = ms;
        if (torch_fill_active_) {
            deadline_ns_ = MonoNs() + static_cast<uint64_t>(watchdog_ms_) * 1000000ULL;
            if (wd_running_) {
                pthread_cond_broadcast(&wd_cv_);
            }
        }
        pthread_mutex_unlock(&mu_);
    }

    void SetPulseWatchdogMs(uint32_t ms)
    {
        if (ms < 40u) ms = 40u;
        if (ms > 30000u) ms = 30000u;
        pthread_mutex_lock(&mu_);
        pulse_watchdog_ms_ = ms;
        if (still_pulse_active_) {
            pulse_deadline_ns_ = MonoNs() + static_cast<uint64_t>(pulse_watchdog_ms_) * 1000000ULL;
            if (wd_running_) {
                pthread_cond_broadcast(&wd_cv_);
            }
        }
        pthread_mutex_unlock(&mu_);
    }

private:
    DijunInCamFlashController() = default;

    static uint64_t MonoNs()
    {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
    }

    static uint32_t ResolveClampedMa(uint32_t default_ma, const char *mode_env, uint32_t *out_raw_req)
    {
        uint32_t req = default_ma;
        const char *env_ma = (mode_env && mode_env[0]) ? getenv(mode_env) : nullptr;
        if (!env_ma || !env_ma[0]) {
            env_ma = getenv("DIJUN_CAM_TORCH_MA");
        }
        if (env_ma && env_ma[0]) {
            unsigned long v = strtoul(env_ma, nullptr, 10);
            if (v > 0UL) {
                req = (v > 100000UL) ? 100000u : static_cast<uint32_t>(v);
            }
        }
        if (out_raw_req) {
            *out_raw_req = req;
        }
        if (req < kMinMa) return kMinMa;
        if (req > kMaxMa) return kMaxMa;
        return req;
    }

    static uint32_t ResolveClampedFlashPulseMa(uint32_t *out_raw_req)
    {
        uint32_t req = kDefaultFlashPulseMa;
        const char *env_ma = getenv("DIJUN_CAM_FLASH_PULSE_MA");
        if (env_ma && env_ma[0]) {
            uint32_t v = 0u;
            if (ParseStrictUint(env_ma, env_ma + strlen(env_ma), &v) && v > 0u) {
                req = (v > 100000u) ? 100000u : v;
            }
        }
        if (out_raw_req) {
            *out_raw_req = req;
        }
        if (req < kFlashPulseMinMa) return kFlashPulseMinMa;
        if (req > kFlashPulseMaxMa) return kFlashPulseMaxMa;
        return req;
    }

    static uint32_t ResolveClampedFlashTimeoutReg(uint32_t *out_raw_req)
    {
        uint32_t req = kDefaultFlashTimeoutReg;
        const char *env_reg = getenv("DIJUN_CAM_FLASH_TIMEOUT_REG");
        if (env_reg && env_reg[0]) {
            uint32_t v = 0u;
            if (ParseStrictUint(env_reg, env_reg + strlen(env_reg), &v)) {
                req = (v > 100000u) ? 100000u : v;
            }
        }
        if (out_raw_req) {
            *out_raw_req = req;
        }
        if (req > kMaxSafeFlashTimeoutReg) return kMaxSafeFlashTimeoutReg;
        return req;
    }

    static void ArmSignalShutoffLocked(const char *sdir)
    {
        if (sdir && sdir[0]) {
            char pw_chk[304];
            int pn = snprintf(pw_chk, sizeof(pw_chk), "%s/xrisp_flash_power", sdir);
            const uint32_t cur = __atomic_load_n(&g_sig_flash_slot, __ATOMIC_RELAXED) & 1u;
            if (pn > 0 && static_cast<size_t>(pn) < sizeof(pw_chk) &&
                strcmp(g_sig_flash_paths[cur][2], pw_chk) != 0) {
                const uint32_t nxt = cur ^ 1u;
                int n0 = snprintf(g_sig_flash_paths[nxt][0], sizeof(g_sig_flash_paths[nxt][0]),
                                  "%s/xrisp_flash_leds_en", sdir);
                int n1 = snprintf(g_sig_flash_paths[nxt][1], sizeof(g_sig_flash_paths[nxt][1]),
                                  "%s/xrisp_flash_torch_en", sdir);
                int n2 = snprintf(g_sig_flash_paths[nxt][2], sizeof(g_sig_flash_paths[nxt][2]),
                                  "%s/xrisp_flash_power", sdir);
                if (n0 > 0 && static_cast<size_t>(n0) < sizeof(g_sig_flash_paths[nxt][0]) &&
                    n1 > 0 && static_cast<size_t>(n1) < sizeof(g_sig_flash_paths[nxt][1]) &&
                    n2 > 0 && static_cast<size_t>(n2) < sizeof(g_sig_flash_paths[nxt][2])) {
                    __atomic_store_n(&g_sig_flash_slot, nxt, __ATOMIC_RELEASE);
                }
            }
        }
        __atomic_store_n(&g_sig_flash_active, 1u, __ATOMIC_RELEASE);
    }

    static void DisarmSignalShutoffLocked()
    {
        __atomic_store_n(&g_sig_flash_active, 0u, __ATOMIC_RELEASE);
    }

    void EnsureCondInitLocked()
    {
        if (!cond_inited_) {
            pthread_condattr_t attr;
            pthread_condattr_init(&attr);
            pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
            pthread_cond_init(&wd_cv_, &attr);
            pthread_condattr_destroy(&attr);
            cond_inited_ = true;
        }
    }

    void StartWatchdogLocked()
    {
        if (wd_running_) {
            pthread_cond_broadcast(&wd_cv_);
            return;
        }
        wd_stop_ = false;
        if (pthread_create(&wd_tid_, nullptr, &DijunInCamFlashController::WatchdogEntry, this) == 0) {
            wd_running_ = true;
        }
    }

    static void *WatchdogEntry(void *arg)
    {
        static_cast<DijunInCamFlashController *>(arg)->WatchdogLoop();
        return nullptr;
    }

    void WatchdogLoop()
    {
        pthread_mutex_lock(&mu_);
        while (!wd_stop_ && (torch_fill_active_ || still_pulse_active_)) {
            const uint64_t now = MonoNs();
            if (pulse_deadline_ns_ > 0ULL && now >= pulse_deadline_ns_) {
                still_pulse_active_ = false;
                pulse_deadline_ns_ = 0ULL;
                ++watchdog_trips_;
                __atomic_store_n(&watchdog_trips_atomic_, watchdog_trips_, __ATOMIC_RELEASE);
                if (!torch_fill_active_ && (hw_lit_ || hw_flash_pulse_lit_ || hw_powered_)) {
                    (void)ApplyHwLocked(false, 0u, 0u, "incam_pulse_watchdog_timeout");
                }
                continue;
            }
            if (deadline_ns_ > 0ULL && now >= deadline_ns_) {
                torch_fill_active_ = false;
                deadline_ns_ = 0ULL;
                ++watchdog_trips_;
                __atomic_store_n(&watchdog_trips_atomic_, watchdog_trips_, __ATOMIC_RELEASE);
                if (!still_pulse_active_ && (hw_lit_ || hw_flash_pulse_lit_ || hw_powered_)) {
                    (void)ApplyHwLocked(false, 0u, 0u, "incam_watchdog_timeout");
                }
                continue;
            }
            uint64_t next_dl = 0ULL;
            if (torch_fill_active_ && deadline_ns_ > 0ULL) {
                next_dl = deadline_ns_;
            }
            if (still_pulse_active_ && pulse_deadline_ns_ > 0ULL) {
                if (next_dl == 0ULL || pulse_deadline_ns_ < next_dl) {
                    next_dl = pulse_deadline_ns_;
                }
            }
            if (next_dl == 0ULL) {
                break;
            }
            struct timespec absts{};
            absts.tv_sec = static_cast<time_t>(next_dl / 1000000000ULL);
            absts.tv_nsec = static_cast<long>(next_dl % 1000000000ULL);
            (void)pthread_cond_timedwait(&wd_cv_, &mu_, &absts);
        }
        pthread_t detach_tid = 0;
        if (!wd_stop_ && wd_running_) {
            detach_tid = wd_tid_;
            wd_tid_ = 0;
            wd_running_ = false;
        }
        pthread_mutex_unlock(&mu_);
        if (detach_tid != 0) {
            (void)pthread_detach(detach_tid);
        }
    }

    static bool CheckFlashSysfsDir(const char *dir)
    {
        if (!dir || !dir[0]) return false;
        const char *req_files[3] = {
            "xrisp_flash_power",
            "xrisp_flash_torch_en",
            "xrisp_flash_torch_curr",
        };
        char p[256];
        for (int i = 0; i < 3; ++i) {
            int n = snprintf(p, sizeof(p), "%s/%s", dir, req_files[i]);
            if (n <= 0 || static_cast<size_t>(n) >= sizeof(p)) return false;
            if (access(p, W_OK) != 0) return false;
        }
        return true;
    }

    static bool ScanSysfsRecursive(const char *base, int depth, char *out, size_t out_sz)
    {
        if (depth > 5 || !base) return false;
        DIR *dp = opendir(base);
        if (!dp) return false;
        struct dirent *de = nullptr;
        while ((de = readdir(dp)) != nullptr) {
            if (de->d_name[0] == '.') continue;
            char sub[256];
            int n = snprintf(sub, sizeof(sub), "%s/%s", base, de->d_name);
            if (n <= 0 || static_cast<size_t>(n) >= sizeof(sub)) continue;
            if (strcmp(de->d_name, "xrisp_flash") == 0 && CheckFlashSysfsDir(sub)) {
                snprintf(out, out_sz, "%s", sub);
                closedir(dp);
                return true;
            }
            struct stat st{};
            if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) {
                if (ScanSysfsRecursive(sub, depth + 1, out, out_sz)) {
                    closedir(dp);
                    return true;
                }
            }
        }
        closedir(dp);
        return false;
    }

    static bool ResolveSysfsDir(char *out, size_t out_sz)
    {
        const char *env_dir = getenv("DIJUN_TORCH_SYSFS_DIR");
        if (env_dir && env_dir[0]) {
            if (CheckFlashSysfsDir(env_dir)) {
                snprintf(out, out_sz, "%s", env_dir);
                return true;
            }
            return false;
        }
        if (CheckFlashSysfsDir("/sys/kernel/xrisp/xrisp_flash")) {
            snprintf(out, out_sz, "%s", "/sys/kernel/xrisp/xrisp_flash");
            return true;
        }
        const char *roots[2] = {"/sys/kernel/xrisp", "/sys/devices/platform"};
        for (int i = 0; i < 2; ++i) {
            if (ScanSysfsRecursive(roots[i], 0, out, out_sz)) {
                return true;
            }
        }
        return false;
    }

    static bool HasWritableNode(const char *dir, const char *node)
    {
        if (!dir || !dir[0] || !node || !node[0]) return false;
        char p[256];
        int n = snprintf(p, sizeof(p), "%s/%s", dir, node);
        if (n <= 0 || static_cast<size_t>(n) >= sizeof(p)) return false;
        return access(p, W_OK) == 0;
    }

    static bool HasTrueFlashPulseNodes(const char *dir)
    {
        return HasWritableNode(dir, "xrisp_flash_timeout") &&
               HasWritableNode(dir, "xrisp_flash_leds_curr") &&
               HasWritableNode(dir, "xrisp_flash_leds_en");
    }

    static int WriteSysfsExact(const char *dir, const char *node, const char *payload)
    {
        if (!ValidateNodePayload(node, payload)) {
            return -EINVAL;
        }
        char p[256];
        int n = snprintf(p, sizeof(p), "%s/%s", dir, node);
        if (n <= 0 || static_cast<size_t>(n) >= sizeof(p)) return -ENAMETOOLONG;
        int fd = open(p, O_WRONLY | O_TRUNC | O_CLOEXEC);
        if (fd < 0) {
            fd = open(p, O_WRONLY | O_CLOEXEC);
        }
        if (fd < 0) return -errno;
        const size_t len = strlen(payload);
        ssize_t wr = write(fd, payload, len);
        int saved_err = (wr < 0) ? -errno : 0;
        close(fd);
        if (wr < 0) return saved_err;
        return (static_cast<size_t>(wr) == len) ? 0 : -EIO;
    }

    static int AcquireCrossLock()
    {
        const char *lp = getenv("DIJUN_TORCH_LOCK_PATH");
        if (!lp || !lp[0]) {
            lp = "/data/vendor/dijun_torch.lock";
        }
        /* Prefer 0664 so cross-UID CameraDaemon and dijun_ctrl_agent share the lock file.
         * Under caps=[] without CAP_DAC_OVERRIDE, a lock file created 0644 by another UID
         * rejects O_RDWR with EACCES; fall back to O_RDONLY (valid for BSD flock(2)) while
         * preserving O_NOFOLLOW, O_NONBLOCK (prevent FIFO hang), and fstat S_ISREG checks. */
        int fd = open(lp, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0664);
        if (fd < 0 && (errno == EACCES || errno == EROFS)) {
            int saved_err = errno;
            fd = open(lp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
            if (fd < 0 && errno == ENOENT) {
                errno = saved_err;
            }
        }
        if (fd < 0) return -1;
        struct stat st{};
        if (fstat(fd, &st) != 0) {
            int saved_err = errno;
            close(fd);
            errno = saved_err;
            return -1;
        }
        if (!S_ISREG(st.st_mode)) {
            close(fd);
            errno = EINVAL;
            return -1;
        }
        if (flock(fd, LOCK_EX) != 0) {
            int saved_err = errno;
            close(fd);
            errno = saved_err;
            return -1;
        }
        return fd;
    }

    static void ReleaseCrossLock(int fd)
    {
        if (fd >= 0) {
            (void)flock(fd, LOCK_UN);
            close(fd);
        }
    }
#ifdef DIJUN_CAM_HOST_TEST
public:
    static int AcquireCrossLockForTest() { return AcquireCrossLock(); }
private:
#endif

    static void LogDiag(const char *fmt, ...) __attribute__((format(printf, 1, 2)))
    {
        const char *log_path = getenv("DIJUN_TORCH_DIAG_LOG");
        if (!log_path || !log_path[0]) {
            log_path = "/data/vendor/torch_diag.log";
        }
        char line[384];
        const unsigned long long ms = static_cast<unsigned long long>(MonoNs() / 1000000ULL);
        int pfx = snprintf(line, sizeof(line), "[%llu ms] [incam_flash] ", ms);
        if (pfx < 0 || static_cast<size_t>(pfx) >= sizeof(line) - 2u) return;
        va_list ap;
        va_start(ap, fmt);
        int body = vsnprintf(line + pfx, sizeof(line) - static_cast<size_t>(pfx) - 1u, fmt, ap);
        va_end(ap);
        if (body < 0) body = 0;
        size_t total = static_cast<size_t>(pfx) + static_cast<size_t>(body);
        if (total >= sizeof(line) - 1u) total = sizeof(line) - 2u;
        line[total++] = '\n';
        line[total] = '\0';

        int flags = O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC;
        struct stat st{};
        if (stat(log_path, &st) == 0 && static_cast<size_t>(st.st_size) > kMaxDiagLogBytes) {
            flags = O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC;
        }
        int fd = open(log_path, flags, 0664);
        if (fd >= 0) {
            (void)write(fd, line, total);
            close(fd);
        }
    }

    int ApplyFlashPulseLocked(
        uint32_t eff_ma,
        uint32_t raw_req_ma,
        uint32_t timeout_reg,
        uint32_t raw_timeout_reg,
        const char *reason)
    {
        char sdir[256]{};
        if (!ResolveSysfsDir(sdir, sizeof(sdir)) || !HasTrueFlashPulseNodes(sdir)) {
            LogDiag("ApplyFlashPulse(reason=%s) flash nodes unavailable", reason);
            if (hw_lit_ || hw_flash_pulse_lit_ || hw_powered_) {
                (void)ApplyHwLocked(false, 0u, 0u, "flash_pulse_nodes_lost");
            }
            return -ENODEV;
        }
        if (eff_ma < kFlashPulseMinMa) eff_ma = kFlashPulseMinMa;
        if (eff_ma > kFlashPulseMaxMa) eff_ma = kFlashPulseMaxMa;
        if (timeout_reg > kMaxSafeFlashTimeoutReg) timeout_reg = kMaxSafeFlashTimeoutReg;

        char timeout_buf[16];
        char leds_curr_buf[48];
        snprintf(timeout_buf, sizeof(timeout_buf), "%u\n", timeout_reg);
        snprintf(leds_curr_buf, sizeof(leds_curr_buf), "1 %u 2 %u\n", eff_ma, eff_ma);

        int lfd = AcquireCrossLock();
        int rc = 0;
        ArmSignalShutoffLocked(sdir);
        if (hw_flash_pulse_lit_) {
            /* Clear any latched SGM37864 timeout/MODE_MASK state before re-firing main flash */
            rc = WriteSysfsExact(sdir, "xrisp_flash_leds_en", "1 0 2 0\n");
            if (rc == 0) {
                hw_flash_pulse_lit_ = false;
                flash_pulse_hw_expire_ns_ = 0ULL;
            }
            if (rc == 0 && hw_powered_) {
                rc = WriteSysfsExact(sdir, "xrisp_flash_power", "0\n");
                if (rc == 0) {
                    hw_powered_ = false;
                }
            }
        }
        if (rc == 0 && !hw_powered_) {
            rc = WriteSysfsExact(sdir, "xrisp_flash_power", "1\n");
            if (rc == 0) {
                hw_powered_ = true;
            }
        }
        if (rc == 0) {
            /* Cleanly drop pre-flash torch LED enable before engaging SGM37864 FLASH_MODE */
            rc = WriteSysfsExact(sdir, "xrisp_flash_torch_en", "1 0 2 0\n");
        }
        if (rc == 0) {
            rc = WriteSysfsExact(sdir, "xrisp_flash_timeout", timeout_buf);
        }
        if (rc == 0) {
            rc = WriteSysfsExact(sdir, "xrisp_flash_leds_curr", leds_curr_buf);
        }
        if (rc == 0) {
            rc = WriteSysfsExact(sdir, "xrisp_flash_leds_en", "1 1 2 1\n");
        }
        if (rc == 0) {
            const uint64_t now_ns = MonoNs();
            if (!hw_lit_) {
                __atomic_store_n(&lit_since_ns_atomic_, now_ns, __ATOMIC_RELEASE);
            }
            hw_lit_ = true;
            hw_flash_pulse_lit_ = true;
            flash_pulse_hw_expire_ns_ = now_ns + static_cast<uint64_t>(timeout_reg + 1u) * 40000000ULL;
            last_eff_ma_ = eff_ma;
            __atomic_store_n(&hw_lit_atomic_, 1u, __ATOMIC_RELEASE);
            __atomic_store_n(&last_eff_ma_atomic_, eff_ma, __ATOMIC_RELEASE);
            __atomic_store_n(&last_pulse_true_flash_atomic_, 1u, __ATOMIC_RELEASE);
            LogDiag("FLASH_PULSE ON ok reason=%s req_ma=%u eff_ma=%u timeout_reg=%u raw_treg=%u",
                    reason, raw_req_ma, eff_ma, timeout_reg, raw_timeout_reg);
        } else {
            if (hw_powered_) {
                (void)WriteSysfsExact(sdir, "xrisp_flash_leds_en", "1 0 2 0\n");
                (void)WriteSysfsExact(sdir, "xrisp_flash_torch_en", "1 0 2 0\n");
                if (WriteSysfsExact(sdir, "xrisp_flash_power", "0\n") == 0) {
                    hw_powered_ = false;
                }
            }
            if (!hw_powered_) {
                DisarmSignalShutoffLocked();
            }
            hw_lit_ = false;
            hw_flash_pulse_lit_ = false;
            flash_pulse_hw_expire_ns_ = 0ULL;
            last_eff_ma_ = 0u;
            __atomic_store_n(&hw_lit_atomic_, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&last_eff_ma_atomic_, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&last_pulse_true_flash_atomic_, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&lit_since_ns_atomic_, 0ULL, __ATOMIC_RELEASE);
            LogDiag("FLASH_PULSE ON failed rc=%d reason=%s -> safe power=0 rollback", rc, reason);
        }
        ReleaseCrossLock(lfd);
        if (rc == 0) {
            CAM_LOGI("InCamFlash FLASH_PULSE ON reason=%s eff_ma=%u timeout_reg=%u", reason, eff_ma, timeout_reg);
        } else {
            CAM_LOGE("InCamFlash FLASH_PULSE ON failed reason=%s rc=%d", reason, rc);
        }
        return rc;
    }

    int ApplyHwLocked(bool enable, uint32_t eff_ma, uint32_t raw_req_ma, const char *reason)
    {
        if (!enable && !hw_lit_ && !hw_flash_pulse_lit_ && !hw_powered_) {
            return 0;
        }
        char sdir[256]{};
        if (!ResolveSysfsDir(sdir, sizeof(sdir))) {
            LogDiag("ApplyHw(en=%d reason=%s) sysfs unavailable", enable ? 1 : 0, reason);
            if (!enable) {
                hw_lit_ = false;
                hw_flash_pulse_lit_ = false;
                flash_pulse_hw_expire_ns_ = 0ULL;
                hw_powered_ = false;
                DisarmSignalShutoffLocked();
                last_eff_ma_ = 0u;
                __atomic_store_n(&hw_lit_atomic_, 0u, __ATOMIC_RELEASE);
                __atomic_store_n(&last_eff_ma_atomic_, 0u, __ATOMIC_RELEASE);
                __atomic_store_n(&lit_since_ns_atomic_, 0ULL, __ATOMIC_RELEASE);
            }
            return -ENODEV;
        }

        if (eff_ma > kMaxMa) eff_ma = kMaxMa;
        if (enable && eff_ma < kMinMa) eff_ma = kMinMa;

        int lfd = AcquireCrossLock();
        int rc = 0;
        if (enable) {
            bool did_power_cycle = false;
            char curr_buf[32];
            snprintf(curr_buf, sizeof(curr_buf), "%u\n", eff_ma);
            ArmSignalShutoffLocked(sdir);
            if (hw_flash_pulse_lit_) {
                /* Mutual exclusion + kernel quirk workaround (`xrisp_flash_sgm37864_dev.c:630,679`):
                 * debug_led_flash_enable(0) does `val |= FIELD_PREP(MODE_MASK, 0)` (leaves 0b11),
                 * and debug_torch_enable() does `val |= FIELD_PREP(MODE_MASK, 0b10)` (`0b11|0b10=0b11`!).
                 * Cycle xrisp_flash_power 0->1 (pinctrl sleep->default) so FLASH_ENABLE_ADDR resets cleanly. */
                rc = WriteSysfsExact(sdir, "xrisp_flash_leds_en", "1 0 2 0\n");
                if (rc == 0) {
                    hw_flash_pulse_lit_ = false;
                    flash_pulse_hw_expire_ns_ = 0ULL;
                }
                if (rc == 0 && hw_powered_) {
                    rc = WriteSysfsExact(sdir, "xrisp_flash_power", "0\n");
                    if (rc == 0) {
                        hw_powered_ = false;
                        did_power_cycle = true;
                    }
                }
            }
            /* Match xrisp_flash_sgm37864_dev.c:147 atomic power_cnt: write power=1 ONLY on false->true */
            if (rc == 0 && !hw_powered_) {
                rc = WriteSysfsExact(sdir, "xrisp_flash_power", "1\n");
                if (rc == 0) {
                    hw_powered_ = true;
                }
            }
            if (rc == 0) {
                rc = WriteSysfsExact(sdir, "xrisp_flash_torch_curr", curr_buf);
            }
            if (rc == 0) {
                rc = WriteSysfsExact(sdir, "xrisp_flash_torch_en", "1 1 2 1\n");
            }
            if (rc == 0) {
                if (!hw_lit_) {
                    __atomic_store_n(&lit_since_ns_atomic_, MonoNs(), __ATOMIC_RELEASE);
                }
                hw_lit_ = true;
                last_eff_ma_ = eff_ma;
                __atomic_store_n(&hw_lit_atomic_, 1u, __ATOMIC_RELEASE);
                __atomic_store_n(&last_eff_ma_atomic_, eff_ma, __ATOMIC_RELEASE);
                LogDiag("ON ok reason=%s req_ma=%u eff_ma=%u max_clamp=%u power=1 power_cycle=%d",
                        reason, raw_req_ma, eff_ma, kMaxMa, did_power_cycle ? 1 : 0);
            } else {
                if (hw_powered_) {
                    /* W43-CAM + MOD05: disable flash+torch channels then power=0; never write torch_curr=0! */
                    if (hw_flash_pulse_lit_ || HasWritableNode(sdir, "xrisp_flash_leds_en")) {
                        (void)WriteSysfsExact(sdir, "xrisp_flash_leds_en", "1 0 2 0\n");
                    }
                    (void)WriteSysfsExact(sdir, "xrisp_flash_torch_en", "1 0 2 0\n");
                    if (WriteSysfsExact(sdir, "xrisp_flash_power", "0\n") == 0) {
                        hw_powered_ = false;
                    }
                }
                if (!hw_powered_) {
                    DisarmSignalShutoffLocked();
                }
                hw_lit_ = false;
                hw_flash_pulse_lit_ = false;
                flash_pulse_hw_expire_ns_ = 0ULL;
                last_eff_ma_ = 0u;
                __atomic_store_n(&hw_lit_atomic_, 0u, __ATOMIC_RELEASE);
                __atomic_store_n(&last_eff_ma_atomic_, 0u, __ATOMIC_RELEASE);
                __atomic_store_n(&lit_since_ns_atomic_, 0ULL, __ATOMIC_RELEASE);
                LogDiag("ON failed rc=%d reason=%s -> safe power=0 rollback", rc, reason);
            }
        } else {
            /* Strict SGM37864 shutoff protocol:
             *   1) Write xrisp_flash_leds_en = "1 0 2 0\n" if flash pulse node active/writable;
             *   2) Write xrisp_flash_torch_en = "1 0 2 0\n" while rail is still powered;
             *   3) Write xrisp_flash_power = "0\n" once to cut power & enter pinctrl sleep
             *      (required because xrisp_flash_sgm37864_dev.c:630 ORs MODE_MASK with 0). */
            int rc_flen = 0;
            if (hw_flash_pulse_lit_ || HasWritableNode(sdir, "xrisp_flash_leds_en")) {
                rc_flen = WriteSysfsExact(sdir, "xrisp_flash_leds_en", "1 0 2 0\n");
            }
            int rc_en = WriteSysfsExact(sdir, "xrisp_flash_torch_en", "1 0 2 0\n");
            int rc_pw = 0;
            if (hw_powered_) {
                rc_pw = WriteSysfsExact(sdir, "xrisp_flash_power", "0\n");
                if (rc_pw == 0) {
                    hw_powered_ = false;
                }
            }
            if (!hw_powered_) {
                DisarmSignalShutoffLocked();
            }
            const bool external_already_off =
                (rc_pw == 0 && (rc_en == -EINVAL || rc_en == -EIO) &&
                 (rc_flen == 0 || rc_flen == -EINVAL || rc_flen == -EIO) &&
                 reason && (strstr(reason, "reset") != nullptr || strstr(reason, "disconnect") != nullptr ||
                            strstr(reason, "close") != nullptr || strstr(reason, "dtor") != nullptr ||
                            strstr(reason, "preempt") != nullptr || strstr(reason, "shutdown") != nullptr));
            const int first_err = (rc_flen != 0) ? rc_flen : ((rc_en != 0) ? rc_en : rc_pw);
            rc = external_already_off ? 0 : first_err;
            hw_lit_ = false;
            hw_flash_pulse_lit_ = false;
            flash_pulse_hw_expire_ns_ = 0ULL;
            last_eff_ma_ = 0u;
            __atomic_store_n(&hw_lit_atomic_, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&last_eff_ma_atomic_, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&lit_since_ns_atomic_, 0ULL, __ATOMIC_RELEASE);
            LogDiag("OFF reason=%s rc_flen=%d rc_en=%d rc_pw=%d rc=%d power=0",
                    reason, rc_flen, rc_en, rc_pw, rc);
        }
        ReleaseCrossLock(lfd);
        if (enable && rc == 0) {
            CAM_LOGI("InCamFlash ON reason=%s req_ma=%u eff_ma=%u", reason, raw_req_ma, eff_ma);
        } else if (!enable) {
            CAM_LOGI("InCamFlash OFF reason=%s rc=%d", reason, rc);
        }
        return rc;
    }

    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t  wd_cv_{};
    pthread_t       wd_tid_ = 0;
    bool            cond_inited_ = false;
    bool            wd_running_ = false;
    bool            wd_stop_ = false;
    bool            torch_fill_active_ = false;
    bool            still_pulse_active_ = false;
    bool            hw_lit_ = false;
    bool            hw_flash_pulse_lit_ = false;
    bool            hw_powered_ = false;
    uint32_t        last_eff_ma_ = 0u;
    uint32_t        pulse_count_ = 0u;
    uint32_t        watchdog_trips_ = 0u;
    uint32_t        watchdog_ms_ = kDefaultWatchdogMs;
    uint32_t        pulse_watchdog_ms_ = kDefaultPulseWatchdogMs;
    uint64_t        deadline_ns_ = 0ULL;
    uint64_t        pulse_deadline_ns_ = 0ULL;
    uint64_t        flash_pulse_hw_expire_ns_ = 0ULL;
    uint64_t        lit_since_ns_atomic_ = 0ULL;
    uint32_t        hw_lit_atomic_ = 0u;
    uint32_t        last_eff_ma_atomic_ = 0u;
    uint32_t        last_pulse_true_flash_atomic_ = 0u;
    uint32_t        pulse_count_atomic_ = 0u;
    uint32_t        watchdog_trips_atomic_ = 0u;
};

/* ============================================================================
 * MOD05: Passive `vi530x` dToF Evdev Reader (`EVIOCGABS(ABS_HAT0X)`)
 *   - Dynamically resolves `/sys/class/input/inputN/name == "vi530x"` ->
 *     `/dev/input/eventM` (never hardcodes `event4`).
 *   - NEVER opens the ToF misc char device (whose `tof_release()` unconditionally
 *     powers off `vi5301` and clears `fw_loaded` on any `close()`!).
 *   - Opens evdev strictly `O_RDONLY | O_NONBLOCK | O_CLOEXEC`, executes
 *     `EVIOCGABS(ABS_HAT0X)`, and immediately closes fd (zero fd leak).
 * ============================================================================ */
class DijunVi530xEvdevReader {
public:
    typedef int (*IoctlFn)(int fd, unsigned long req, void *arg);

    struct Sample {
        bool     device_found = false;
        bool     ioctl_ok = false;
        bool     chip_enabled = false;
        uint16_t distance_mm = 0u;
        int32_t  raw_value = 0;
        int32_t  last_errno = 0;
        char     event_path[384]{};
    };

    static DijunVi530xEvdevReader &Instance()
    {
        static DijunVi530xEvdevReader s_reader;
        return s_reader;
    }

    static bool ParsePrefixedNumber(const char *name, const char *prefix, uint32_t *out_num)
    {
        if (!name || !prefix || !out_num) return false;
        const size_t plen = strlen(prefix);
        if (strncmp(name, prefix, plen) != 0 || name[plen] == '\0') return false;
        uint64_t v = 0ULL;
        for (const char *p = name + plen; *p != '\0'; ++p) {
            if (*p < '0' || *p > '9') return false;
            v = v * 10ULL + static_cast<uint64_t>(*p - '0');
            if (v > 0xFFFFULL) return false;
        }
        *out_num = static_cast<uint32_t>(v);
        return true;
    }

    static bool ReadTrimmedSmallFile(const char *path, char *buf, size_t buf_sz)
    {
        if (!path || !buf || buf_sz < 2u) return false;
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        ssize_t n = read(fd, buf, buf_sz - 1u);
        close(fd);
        if (n <= 0) return false;
        buf[n] = '\0';
        size_t len = static_cast<size_t>(n);
        while (len > 0u &&
               (buf[len - 1u] == '\n' || buf[len - 1u] == '\r' ||
                buf[len - 1u] == ' ' || buf[len - 1u] == '\t')) {
            buf[--len] = '\0';
        }
        return true;
    }

    static bool DiscoverEventPath(
        const char *sysfs_input_dir,
        const char *dev_input_dir,
        char *out_event_path,
        size_t out_sz,
        bool *out_chip_enabled = nullptr)
    {
        if (out_chip_enabled) *out_chip_enabled = false;
        if (!sysfs_input_dir || !sysfs_input_dir[0] || !dev_input_dir || !dev_input_dir[0] ||
            !out_event_path || out_sz < 16u) {
            return false;
        }
        out_event_path[0] = '\0';
        DIR *dp = opendir(sysfs_input_dir);
        if (!dp) return false;

        bool found_bound = false;
        uint32_t bound_input_idx = 0xFFFFFFFFu;
        uint32_t bound_event_idx = 0xFFFFFFFFu;
        bool bound_chip_en = false;

        bool found_flat = false;
        uint32_t flat_input_idx = 0xFFFFFFFFu;
        bool flat_chip_en = false;
        std::vector<uint32_t> other_claimed_events;

        struct dirent *de = nullptr;
        while ((de = readdir(dp)) != nullptr) {
            uint32_t in_idx = 0u;
            if (!ParsePrefixedNumber(de->d_name, "input", &in_idx)) {
                continue;
            }
            char name_path[512];
            int np = snprintf(name_path, sizeof(name_path), "%s/input%u/name", sysfs_input_dir, in_idx);
            if (np <= 0 || static_cast<size_t>(np) >= sizeof(name_path)) continue;
            char dev_name[64]{};
            const bool has_name = ReadTrimmedSmallFile(name_path, dev_name, sizeof(dev_name));
            const bool is_vi530x = (has_name && strcmp(dev_name, "vi530x") == 0);

            uint32_t ev_idx = in_idx;
            bool ev_found_child = false;
            char in_dir[512];
            int idn = snprintf(in_dir, sizeof(in_dir), "%s/input%u", sysfs_input_dir, in_idx);
            if (idn > 0 && static_cast<size_t>(idn) < sizeof(in_dir)) {
                DIR *idp = opendir(in_dir);
                if (idp) {
                    struct dirent *ide = nullptr;
                    while ((ide = readdir(idp)) != nullptr) {
                        uint32_t cand_ev = 0u;
                        if (ParsePrefixedNumber(ide->d_name, "event", &cand_ev)) {
                            if (is_vi530x) {
                                if (!ev_found_child || cand_ev < ev_idx) {
                                    ev_idx = cand_ev;
                                    ev_found_child = true;
                                }
                            } else {
                                other_claimed_events.push_back(cand_ev);
                            }
                        }
                    }
                    closedir(idp);
                }
            }
            if (!is_vi530x) continue;

            bool chip_en = false;
            char ce_path[512];
            int cen = snprintf(ce_path, sizeof(ce_path), "%s/input%u/chip_enable", sysfs_input_dir, in_idx);
            if (cen > 0 && static_cast<size_t>(cen) < sizeof(ce_path)) {
                char ce_buf[32]{};
                if (ReadTrimmedSmallFile(ce_path, ce_buf, sizeof(ce_buf))) {
                    char *endp = nullptr;
                    long cv = strtol(ce_buf, &endp, 10);
                    if (endp != ce_buf && cv > 0L) chip_en = true;
                }
            }

            if (ev_found_child) {
                if (!found_bound || in_idx < bound_input_idx) {
                    found_bound = true;
                    bound_input_idx = in_idx;
                    bound_event_idx = ev_idx;
                    bound_chip_en = chip_en;
                }
            } else {
                if (!found_flat || in_idx < flat_input_idx) {
                    found_flat = true;
                    flat_input_idx = in_idx;
                    flat_chip_en = chip_en;
                }
            }
        }
        closedir(dp);

        bool found = false;
        uint32_t best_event_idx = 0xFFFFFFFFu;
        bool best_chip_en = false;
        if (found_bound) {
            found = true;
            best_event_idx = bound_event_idx;
            best_chip_en = bound_chip_en;
        } else if (found_flat) {
            /* Reject flat inputN -> eventN fallback if another inputK owns eventN or sysfs eventN disagrees */
            bool claimed_by_other = false;
            for (size_t ci = 0u; ci < other_claimed_events.size(); ++ci) {
                if (other_claimed_events[ci] == flat_input_idx) {
                    claimed_by_other = true;
                    break;
                }
            }
            if (!claimed_by_other) {
                char ev_name_path[512];
                int enn = snprintf(ev_name_path, sizeof(ev_name_path), "%s/event%u/device/name",
                                   sysfs_input_dir, flat_input_idx);
                if (enn > 0 && static_cast<size_t>(enn) < sizeof(ev_name_path)) {
                    char ev_dev_name[64]{};
                    if (ReadTrimmedSmallFile(ev_name_path, ev_dev_name, sizeof(ev_dev_name)) &&
                        strcmp(ev_dev_name, "vi530x") != 0) {
                        claimed_by_other = true;
                    }
                }
            }
            if (!claimed_by_other) {
                found = true;
                best_event_idx = flat_input_idx;
                best_chip_en = flat_chip_en;
            }
        }
        if (!found) return false;

        int ep = snprintf(out_event_path, out_sz, "%s/event%u", dev_input_dir, best_event_idx);
        if (ep <= 0 || static_cast<size_t>(ep) >= out_sz) {
            out_event_path[0] = '\0';
            return false;
        }
        if (out_chip_enabled) *out_chip_enabled = best_chip_en;
        return true;
    }

    Sample ReadSample(bool force_refresh = false)
    {
        pthread_mutex_lock(&mu_);
        const uint64_t now_ns = MonoNs();
        const uint64_t ttl_ns = cached_.ioctl_ok ? 50000000ULL : 500000000ULL;
        if (!force_refresh && last_probe_ns_ > 0ULL && now_ns >= last_probe_ns_ &&
            (now_ns - last_probe_ns_) < ttl_ns) {
            Sample copy = cached_;
            pthread_mutex_unlock(&mu_);
            return copy;
        }
        const IoctlFn fn = ioctl_fn_ ? ioctl_fn_ : &DefaultIoctl;
        const char *env_sys = getenv("DIJUN_TOF_SYSFS_INPUT_DIR");
        const char *env_dev = getenv("DIJUN_TOF_DEV_INPUT_DIR");
        const char *sysfs_dir = (env_sys && env_sys[0]) ? env_sys : "/sys/class/input";
        const char *dev_dir = (env_dev && env_dev[0]) ? env_dev : "/dev/input";

        Sample cur{};
        if (!DiscoverEventPath(sysfs_dir, dev_dir, cur.event_path, sizeof(cur.event_path), &cur.chip_enabled)) {
            cur.last_errno = ENOENT;
            cached_ = cur;
            last_probe_ns_ = now_ns;
            pthread_mutex_unlock(&mu_);
            return cur;
        }
        cur.device_found = true;

        /* Safety belt: confirm basename is strictly event<digits>, never a ToF misc device */
        const char *base = strrchr(cur.event_path, '/');
        base = base ? (base + 1) : cur.event_path;
        uint32_t ev_num_chk = 0u;
        if (!ParsePrefixedNumber(base, "event", &ev_num_chk)) {
            cur.last_errno = EINVAL;
            cached_ = cur;
            last_probe_ns_ = now_ns;
            pthread_mutex_unlock(&mu_);
            return cur;
        }

        /* O_NOFOLLOW prevents following any symlink to the ToF misc char device */
        int fd = open(cur.event_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) {
            cur.last_errno = errno;
            cached_ = cur;
            last_probe_ns_ = now_ns;
            pthread_mutex_unlock(&mu_);
            return cur;
        }

        struct input_absinfo abs_dist{};
        errno = 0;
        int irc = fn(fd, static_cast<unsigned long>(EVIOCGABS(ABS_HAT0X)), &abs_dist);
        int saved_err = (irc < 0) ? (errno ? errno : EIO) : 0;
        if (irc == 0 && !ioctl_fn_) {
            char ev_name[64]{};
            if (ioctl(fd, EVIOCGNAME(sizeof(ev_name)), ev_name) < 0 || strcmp(ev_name, "vi530x") != 0) {
                irc = -1;
                saved_err = ENODEV;
            }
        }
        close(fd);

        if (irc == 0 && abs_dist.value >= 0) {
            cur.ioctl_ok = true;
            cur.raw_value = abs_dist.value;
            cur.distance_mm = (abs_dist.value > 65535) ? 65535u : static_cast<uint16_t>(abs_dist.value);
            cur.last_errno = 0;
        } else {
            cur.ioctl_ok = false;
            cur.raw_value = abs_dist.value;
            cur.distance_mm = 0u;
            cur.last_errno = (irc < 0) ? saved_err : EINVAL;
        }
        cached_ = cur;
        last_probe_ns_ = now_ns;
        pthread_mutex_unlock(&mu_);
        return cur;
    }

    void EnrichRearFrameMeta(uint32_t sensor_id, struct dijun_cam_frame_meta &meta)
    {
        if (!DijunInCamFlashController::IsRearFlashSensor(sensor_id)) {
            return;
        }
        const Sample s = ReadSample(false);
        if (s.ioctl_ok) {
            meta.tof_available = 1u;
            if (s.distance_mm > 0u || meta.tof_distance_mm == 0u) {
                meta.tof_distance_mm = s.distance_mm;
            }
        }
    }

    void EnrichRearFrameMetaCachedOnly(uint32_t sensor_id, struct dijun_cam_frame_meta &meta)
    {
        if (!DijunInCamFlashController::IsRearFlashSensor(sensor_id)) {
            return;
        }
        pthread_mutex_lock(&mu_);
        const Sample s = cached_;
        pthread_mutex_unlock(&mu_);
        if (s.ioctl_ok) {
            meta.tof_available = 1u;
            if (s.distance_mm > 0u || meta.tof_distance_mm == 0u) {
                meta.tof_distance_mm = s.distance_mm;
            }
        }
    }

    void ResetCache()
    {
        pthread_mutex_lock(&mu_);
        cached_ = Sample{};
        last_probe_ns_ = 0ULL;
        pthread_mutex_unlock(&mu_);
    }

#ifdef DIJUN_HOST_UNITTEST
    void SetIoctlFnForTest(IoctlFn fn)
    {
        pthread_mutex_lock(&mu_);
        ioctl_fn_ = fn;
        cached_ = Sample{};
        last_probe_ns_ = 0ULL;
        pthread_mutex_unlock(&mu_);
    }
#endif

private:
    DijunVi530xEvdevReader() = default;

    static int DefaultIoctl(int fd, unsigned long req, void *arg)
    {
        return ioctl(fd, req, arg);
    }

    static uint64_t MonoNs()
    {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
    }

    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IoctlFn         ioctl_fn_ = nullptr;
    Sample          cached_{};
    uint64_t        last_probe_ns_ = 0ULL;
};

namespace {

void ApplyDeviceFlashSetting(uint32_t sensor_id, uint8_t flash_mode, const char *caller)
{
    if (!DijunInCamFlashController::IsRearFlashSensor(sensor_id)) {
        DijunInCamFlashController::Instance().ForceOff("non_rear_sensor");
        return;
    }
    if (flash_mode == 3u) { /* OHOS_CAMERA_FLASH_MODE_ALWAYS_OPEN */
        (void)DijunInCamFlashController::Instance().SetTorchFill(true, caller);
    } else {
        (void)DijunInCamFlashController::Instance().SetTorchFill(false, caller);
    }
}

} // namespace

/* Shared session-lifecycle serializer, monotonic device generation table, and
 * Wave C4 R1 P0-1/P1-1 in-flight Stage-2 DPS deferred idle-UDS reclaim coordinator.
 * Held by std::shared_ptr in DijunCameraHostImpl, DijunCameraDeviceImpl,
 * DijunStreamOperatorImpl, DijunImageProcessServiceImpl, and DijunImageProcessSessionImpl.
 * Lock ordering: session_ctrl_->mu -> cam_client (tx_lock_ -> io_lock_). */
struct DijunCamSessionCtrl {
    struct PendingDpsItem {
        std::string image_id;
        uint64_t deadline_ms = 0ULL;
    };

    pthread_mutex_t mu{};
    pthread_cond_t cv{};
    uint64_t active_gen = 0ULL;
    DijunCamClientSession *cam_client = nullptr;
    bool has_active_dev = false;
    int opening_in_progress = 0;
    bool deferred_disconnect_pending = false;
    bool shutting_down = false;
    bool reaper_running = false;
    bool reaper_joinable = false;
    pthread_t reaper_tid{};
    std::vector<PendingDpsItem> pending_dps;

    static uint64_t MonoMs() noexcept
    {
        struct timespec ts{};
        (void)clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
               static_cast<uint64_t>(ts.tv_nsec / 1000000L);
    }

    static uint64_t DpsTimeoutMs() noexcept
    {
        uint64_t v = 10000ULL;
        const char *env = getenv("DIJUN_CAM_DPS_JOB_TIMEOUT_MS");
        if (env && env[0]) {
            char *end = nullptr;
            unsigned long long parsed = strtoull(env, &end, 10);
            if (end && end != env && parsed >= 30ULL && parsed <= 60000ULL) {
                v = static_cast<uint64_t>(parsed);
            }
        }
        return v;
    }

    static void MonoMsToTimespec(uint64_t target_ms, struct timespec *ts_out) noexcept
    {
        ts_out->tv_sec = static_cast<time_t>(target_ms / 1000ULL);
        ts_out->tv_nsec = static_cast<long>((target_ms % 1000ULL) * 1000000ULL);
    }

    DijunCamSessionCtrl()
    {
        pthread_mutex_init(&mu, nullptr);
        pthread_condattr_t cattr;
        pthread_condattr_init(&cattr);
        pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
        pthread_cond_init(&cv, &cattr);
        pthread_condattr_destroy(&cattr);
    }

    ~DijunCamSessionCtrl()
    {
        DetachClient();
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&mu);
    }

    DijunCamSessionCtrl(const DijunCamSessionCtrl &) = delete;
    DijunCamSessionCtrl &operator=(const DijunCamSessionCtrl &) = delete;

    void AttachClient(DijunCamClientSession *cli)
    {
        pthread_mutex_lock(&mu);
        cam_client = cli;
        shutting_down = false;
        pthread_mutex_unlock(&mu);
    }

    void DetachClient()
    {
        pthread_t tid{};
        bool need_join = false;
        pthread_mutex_lock(&mu);
        shutting_down = true;
        deferred_disconnect_pending = false;
        pthread_cond_broadcast(&cv);
        if (reaper_joinable) {
            tid = reaper_tid;
            reaper_joinable = false;
            need_join = true;
        }
        pthread_mutex_unlock(&mu);
        if (need_join) {
            (void)pthread_join(tid, nullptr);
        }
        pthread_mutex_lock(&mu);
        cam_client = nullptr;
        pending_dps.clear();
        pthread_mutex_unlock(&mu);
    }

    void ReapExpiredPendingDpsLocked()
    {
        const uint64_t now = MonoMs();
        size_t w = 0u;
        for (size_t i = 0; i < pending_dps.size(); ++i) {
            if (pending_dps[i].deadline_ms > 0ULL && now >= pending_dps[i].deadline_ms) {
                continue;
            }
            if (w != i) {
                pending_dps[w] = std::move(pending_dps[i]);
            }
            ++w;
        }
        pending_dps.resize(w);
    }

    bool HasActiveDpsLocked()
    {
        ReapExpiredPendingDpsLocked();
        if (!pending_dps.empty()) return true;
        return (cam_client != nullptr && cam_client->ActivePendingDpsCount() > 0u);
    }

    void RegisterPendingDps(const std::string &image_id)
    {
        if (image_id.empty()) return;
        pthread_mutex_lock(&mu);
        ReapExpiredPendingDpsLocked();
        const uint64_t deadline = MonoMs() + DpsTimeoutMs();
        for (size_t i = 0; i < pending_dps.size(); ++i) {
            if (pending_dps[i].image_id == image_id) {
                pending_dps[i].deadline_ms = deadline;
                pthread_mutex_unlock(&mu);
                return;
            }
        }
        if (pending_dps.size() >= 64u) {
            pending_dps.erase(pending_dps.begin());
        }
        pending_dps.push_back(PendingDpsItem{image_id, deadline});
        pthread_mutex_unlock(&mu);
    }

    void CompletePendingDps(const std::string &image_id)
    {
        pthread_mutex_lock(&mu);
        if (!image_id.empty()) {
            for (size_t i = 0; i < pending_dps.size(); ++i) {
                if (pending_dps[i].image_id == image_id) {
                    pending_dps.erase(pending_dps.begin() + static_cast<ptrdiff_t>(i));
                    break;
                }
            }
        }
        if (!HasActiveDpsLocked() && !has_active_dev && opening_in_progress == 0) {
            deferred_disconnect_pending = false;
            if (cam_client) {
                (void)cam_client->DisconnectIfIdle();
            }
            pthread_cond_broadcast(&cv);
        }
        pthread_mutex_unlock(&mu);
    }

    void ClearAllPendingDps()
    {
        pthread_mutex_lock(&mu);
        pending_dps.clear();
        if (!HasActiveDpsLocked() && !has_active_dev && opening_in_progress == 0) {
            deferred_disconnect_pending = false;
            if (cam_client) {
                (void)cam_client->DisconnectIfIdle();
            }
            pthread_cond_broadcast(&cv);
        }
        pthread_mutex_unlock(&mu);
    }

    void OnCameraOpenedLocked()
    {
        has_active_dev = true;
        deferred_disconnect_pending = false;
        pthread_cond_broadcast(&cv);
    }

    void FinishCameraCloseAndUnlock()
    {
        has_active_dev = false;
        if (!HasActiveDpsLocked()) {
            deferred_disconnect_pending = false;
            pthread_cond_broadcast(&cv);
            if (cam_client && opening_in_progress == 0) {
                (void)cam_client->DisconnectIfIdle();
            }
            pthread_mutex_unlock(&mu);
            return;
        }
        deferred_disconnect_pending = true;
        pthread_cond_broadcast(&cv);
        if (reaper_running || shutting_down) {
            pthread_mutex_unlock(&mu);
            return;
        }
        pthread_t prev_tid{};
        bool need_join = false;
        if (reaper_joinable) {
            prev_tid = reaper_tid;
            reaper_joinable = false;
            need_join = true;
        }
        pthread_mutex_unlock(&mu);
        if (need_join) {
            (void)pthread_join(prev_tid, nullptr);
        }
        pthread_mutex_lock(&mu);
        if (!shutting_down && deferred_disconnect_pending && !has_active_dev && !reaper_running) {
            if (!HasActiveDpsLocked()) {
                deferred_disconnect_pending = false;
                if (cam_client && opening_in_progress == 0) {
                    (void)cam_client->DisconnectIfIdle();
                }
            } else {
                reaper_running = true;
                if (pthread_create(&reaper_tid, nullptr, &DijunCamSessionCtrl::ReaperThreadEntry, this) == 0) {
                    reaper_joinable = true;
                } else {
                    reaper_running = false;
                }
            }
        }
        pthread_mutex_unlock(&mu);
    }

    void MaybeDisconnectIdleAfterQuery()
    {
        pthread_mutex_lock(&mu);
        if (!has_active_dev && opening_in_progress == 0 && !deferred_disconnect_pending &&
            !HasActiveDpsLocked() && cam_client) {
            (void)cam_client->DisconnectIfIdle();
        }
        pthread_mutex_unlock(&mu);
    }

    bool DeferredDisconnectPending()
    {
        pthread_mutex_lock(&mu);
        const bool v = deferred_disconnect_pending;
        pthread_mutex_unlock(&mu);
        return v;
    }

    static void *ReaperThreadEntry(void *vp)
    {
        auto *self = static_cast<DijunCamSessionCtrl *>(vp);
        pthread_mutex_lock(&self->mu);
        while (!self->shutting_down && self->deferred_disconnect_pending && !self->has_active_dev) {
            if (!self->HasActiveDpsLocked()) {
                self->deferred_disconnect_pending = false;
                if (self->cam_client && self->opening_in_progress == 0) {
                    (void)self->cam_client->DisconnectIfIdle();
                }
                break;
            }
            const uint64_t now = MonoMs();
            uint64_t next_dl = now + 25ULL;
            for (size_t i = 0; i < self->pending_dps.size(); ++i) {
                if (self->pending_dps[i].deadline_ms > 0ULL && self->pending_dps[i].deadline_ms < next_dl) {
                    next_dl = self->pending_dps[i].deadline_ms;
                }
            }
            if (self->cam_client) {
                const uint64_t cdl = self->cam_client->NextPendingDpsDeadlineMs();
                if (cdl > 0ULL && cdl < next_dl) {
                    next_dl = cdl;
                }
            }
            if (next_dl <= now) {
                next_dl = now + 5ULL;
            }
            struct timespec wake_ts{};
            MonoMsToTimespec(next_dl, &wake_ts);
            (void)pthread_cond_timedwait(&self->cv, &self->mu, &wake_ts);
        }
        self->reaper_running = false;
        pthread_cond_broadcast(&self->cv);
        pthread_mutex_unlock(&self->mu);
        return nullptr;
    }
};

/* ============================================================================
 * Binary-Exact `V1_5::IStreamOperator` Implementation (+0x000..+0x0b8)
 * ============================================================================ */
class DijunStreamOperatorImpl : public HdiBase {
public:
    DijunStreamOperatorImpl(
        DijunCamClientSession *cam_client,
        uint32_t sensor_id,
        const sptr<HdiBase> &dev_cb,
        const sptr<HdiBase> &op_cb,
        struct dijun_cam_settings *shared_settings,
        uint32_t *shared_zoom_x100 = nullptr,
        const bool *device_closed = nullptr,
        uint32_t op_cb_minor_ver = 0u,
        pthread_mutex_t *shared_result_lock = nullptr,
        uint8_t *shared_ambient_low_light = nullptr,
        pthread_mutex_t *shared_settings_lock = nullptr,
        std::shared_ptr<void> owner_lifetime_pin = nullptr,
        uint32_t *shared_committed_w = nullptr,
        uint32_t *shared_committed_h = nullptr,
        uint64_t *shared_explicit_fps_gen = nullptr)
        : owner_lifetime_pin_(std::move(owner_lifetime_pin)),
          cam_client_(cam_client),
          sensor_id_(sensor_id),
          dev_cb_(dev_cb),
          op_cb_(op_cb),
          op_cb_minor_ver_(op_cb_minor_ver),
          shared_settings_(shared_settings),
          shared_zoom_x100_(shared_zoom_x100),
          device_closed_(device_closed),
          shared_result_lock_(shared_result_lock),
          shared_ambient_low_light_(shared_ambient_low_light),
          shared_settings_lock_(shared_settings_lock),
          shared_committed_w_(shared_committed_w),
          shared_committed_h_(shared_committed_h),
          shared_explicit_fps_gen_(shared_explicit_fps_gen),
          frame_seq_(1u),
          producer_thread_(0),
          producer_started_(false),
          producer_thread_alive_(0),
          producer_stop_(0),
          abort_trailing_(0),
          still_capture_active_(0),
          producer_in_queue_frame_(0),
          still_thread_(0),
          still_thread_started_(false),
          still_worker_stop_(0),
          inflight_still_cap_id_(-1),
          inflight_still_cancelled_(false),
          thumb_cache_w_(0u),
          thumb_cache_h_(0u),
          last_pts_ns_(0)
    {
        pthread_mutex_init(&state_lock_, nullptr);
        pthread_mutex_init(&own_result_lock_, nullptr);
        pthread_mutex_init(&own_settings_lock_, nullptr);
        pthread_mutex_init(&still_lock_, nullptr);
        pthread_mutex_init(&thumb_cache_lock_, nullptr);
        pthread_condattr_t cattr;
        pthread_condattr_init(&cattr);
        pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
        pthread_cond_init(&prod_cv_, &cattr);
        pthread_cond_init(&still_cv_, &cattr);
        pthread_condattr_destroy(&cattr);
    }

    ~DijunStreamOperatorImpl() override
    {
        ClearStreams();
        pthread_cond_destroy(&still_cv_);
        pthread_cond_destroy(&prod_cv_);
        pthread_mutex_destroy(&thumb_cache_lock_);
        pthread_mutex_destroy(&still_lock_);
        pthread_mutex_destroy(&own_settings_lock_);
        pthread_mutex_destroy(&own_result_lock_);
        pthread_mutex_destroy(&state_lock_);
    }

    pthread_mutex_t *SettingsLockPtr()
    {
        return shared_settings_lock_ ? shared_settings_lock_ : &own_settings_lock_;
    }

#if defined(DIJUN_HOST_UNITTEST)
    uint32_t frame_seq_for_test() const
    {
        return __atomic_load_n(&frame_seq_, __ATOMIC_ACQUIRE);
    }
#endif

    bool SnapshotSharedSettings(struct dijun_cam_settings *out)
    {
        if (!shared_settings_ || !out) {
            return false;
        }
        pthread_mutex_t *slk = SettingsLockPtr();
        pthread_mutex_lock(slk);
        *out = *shared_settings_;
        pthread_mutex_unlock(slk);
        return true;
    }

    void EmitResultBlobSerialized(uint64_t ts_ns, const struct dijun_cam_frame_meta &base_meta)
    {
        if (!dev_cb_.GetRefPtr()) {
            return;
        }
        struct dijun_cam_settings ssnap{};
        const bool has_s = SnapshotSharedSettings(&ssnap);
        pthread_mutex_t *rlk = shared_result_lock_ ? shared_result_lock_ : &own_result_lock_;
        pthread_mutex_lock(rlk);
        struct dijun_cam_frame_meta m = base_meta;
        DijunVi530xEvdevReader::Instance().EnrichRearFrameMeta(sensor_id_, m);
        if (has_s) {
            m.ae_mode = ssnap.ae_mode;
            m.af_mode = ssnap.af_mode;
            m.awb_mode = ssnap.awb_mode;
            m.flash_mode = ssnap.flash_mode;
            m.operation_mode = ssnap.operation_mode;
            m.wb_kelvin = ssnap.manual_wb_kelvin;
            m.focus_distance_diopters =
                ((ssnap.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_FOCUS) != 0u) ? ssnap.manual_focus_distance : 1.0f;
            if (m.crop_w == 0u || m.crop_h == 0u) {
                m.crop_x = ssnap.crop_x;
                m.crop_y = ssnap.crop_y;
                m.crop_w = ssnap.crop_w;
                m.crop_h = ssnap.crop_h;
            }
            if (m.applied_filter_type == 0u && ssnap.filter_type != 0u) {
                m.applied_filter_type = ssnap.filter_type;
            }
            if (m.applied_xmage_effect == 0u && ssnap.xmage_color_effect != 0u) {
                m.applied_xmage_effect = ssnap.xmage_color_effect;
            }
            if (m.applied_color_style_valid == 0u && ssnap.color_style_active != 0u) {
                m.applied_color_style_valid = 1u;
                memcpy(m.applied_color_style, ssnap.color_style_params, sizeof(m.applied_color_style));
            }
        }
        if (m.light_status == 0u) {
            const uint8_t low = __atomic_load_n(&ambient_low_light_, __ATOMIC_ACQUIRE);
            m.light_status = (low != 0u) ? 1u : 2u;
        }
        const uint32_t cur_z100 = shared_zoom_x100_
                                      ? __atomic_load_n(shared_zoom_x100_, __ATOMIC_ACQUIRE)
                                      : 100u;
        const uint8_t cur_vstab = has_s ? ssnap.video_stab_mode : 0u;
        if (m.current_fps == 0u) {
            const int32_t fmax = has_s ? ssnap.fps_max : 30;
            m.current_fps = (fmax >= 15 && fmax <= 240) ? static_cast<uint32_t>(fmax) : 30u;
        }
        float z_min = 1.0f, z_max = 10.0f;
        OHOS::Camera::OhosMetadataCodec::ResolveSensorZoomRange(sensor_id_, z_min, z_max);
        /* Wave C1 Pillar 2/3/4 (P0-3): Populate honest extended telemetry (Master Lens,
         * SpatialDap Vision, UltraRAW, and explicit AI 4x SLMT interpolation annotation) and
         * keep stock BuildCaptureResult strictly `.130` schema-clean while publishing the
         * Wave C1 ext status blob alongside it. */
        if (has_s) {
            m.active_master_lens_mm = ssnap.master_lens_mm;
            m.active_spatial_dap_vision = ssnap.spatial_dap_vision_mode;
            m.active_ultraraw = ssnap.ultraraw_mode;
            if (ssnap.hfr_slmt_mode == 3u) {
                m.ai_interpolated = 1u;
                m.slmt_interp_factor = DIJUN_SLMT_INTERP_FACTOR;
                m.hfr_batch_size = DIJUN_HFR_MAX_BATCH_SIZE;
                m.native_sensor_fps = 240u;
                m.effective_output_fps = 960u;
            } else if (ssnap.hfr_slmt_mode == 2u) {
                m.ai_interpolated = 0u;
                m.slmt_interp_factor = 1u;
                m.hfr_batch_size = DIJUN_HFR_MAX_BATCH_SIZE;
                m.native_sensor_fps = 240u;
                m.effective_output_fps = 240u;
            } else if (ssnap.hfr_slmt_mode == 1u) {
                m.ai_interpolated = 0u;
                m.slmt_interp_factor = 1u;
                m.hfr_batch_size = DIJUN_HFR_MAX_BATCH_SIZE;
                m.native_sensor_fps = 120u;
                m.effective_output_fps = 120u;
            }
        }
        std::vector<uint8_t> res_blob;
        OHOS::Camera::OhosMetadataCodec::BuildCaptureResult(m, res_blob, cur_z100, cur_vstab, z_min, z_max);
        OHOS::Camera::OhosMetadataCodec::BuildWaveC1ExtStatus(m, last_wave_c1_ext_status_);
        EmitDeviceResult(dev_cb_, ts_ns, res_blob);
        pthread_mutex_unlock(rlk);
    }

    void GetLastWaveC1ExtStatus(std::vector<uint8_t> &out)
    {
        pthread_mutex_t *rlk = shared_result_lock_ ? shared_result_lock_ : &own_result_lock_;
        pthread_mutex_lock(rlk);
        out = last_wave_c1_ext_status_;
        pthread_mutex_unlock(rlk);
    }

    void GetHfrDualStats(struct dijun_dual_dispatcher_stats *out, uint32_t *out_slmt_ai_frames = nullptr)
    {
        pthread_mutex_lock(&state_lock_);
        if (out) *out = last_hfr_dual_stats_;
        if (out_slmt_ai_frames) *out_slmt_ai_frames = last_hfr_slmt_ai_frames_;
        pthread_mutex_unlock(&state_lock_);
    }

    void SetSharedTelemetryPtrs(
        uint32_t *exp_p,
        uint32_t *iso_p,
        uint64_t *owned_sid_p = nullptr,
        int *superseded_p = nullptr,
        std::shared_ptr<DijunCamSessionCtrl> session_ctrl = nullptr,
        uint64_t device_gen = 0ULL)
    {
        shared_last_exp_us_ = exp_p;
        shared_last_iso_gain_ = iso_p;
        owned_session_id_ptr_ = owned_sid_p;
        superseded_ptr_ = superseded_p;
        session_ctrl_ = std::move(session_ctrl);
        device_gen_ = device_gen;
    }

    bool IsDeviceInactiveLocked() const
    {
        if (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE)) {
            return true;
        }
        if (superseded_ptr_ && __atomic_load_n(superseded_ptr_, __ATOMIC_ACQUIRE) != 0) {
            return true;
        }
        if (session_ctrl_ && device_gen_ != 0ULL && session_ctrl_->active_gen != device_gen_) {
            return true;
        }
        return false;
    }

    void NotifyServerStreamsStopped(uint32_t reason = DIJUN_CAM_STOP_REASON_KEEP_WARM_HW)
    {
        if (!cam_client_ || !cam_client_->is_connected()) {
            return;
        }
        if (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE)) {
            return;
        }
        if (superseded_ptr_ && __atomic_load_n(superseded_ptr_, __ATOMIC_ACQUIRE) != 0) {
            return;
        }
        const uint64_t cur_sid = cam_client_->session_id();
        if (cur_sid == 0ULL) {
            return;
        }
        if (owned_session_id_ptr_) {
            const uint64_t owner_sid = __atomic_load_n(owned_session_id_ptr_, __ATOMIC_ACQUIRE);
            if (owner_sid != 0ULL && owner_sid != cur_sid) {
                return;
            }
        }
        (void)cam_client_->StopStream(reason);
    }

    bool CancelInFlightNightStillForLensSwitch()
    {
        bool canceled_night = false;
        pthread_mutex_lock(&still_lock_);
        if (inflight_still_cap_id_ >= 0 && inflight_still_is_night_) {
            inflight_still_cancelled_ = true;
            canceled_night = true;
            pthread_cond_broadcast(&still_cv_);
        }
        pthread_mutex_unlock(&still_lock_);
        if (canceled_night && cam_client_) {
            /* Wake StillWorkerThread's WaitMatchingReply(CAPTURE_STILL) immediately so io_lock_
             * is released and Binder UpdateSettings() reaches Sidecar without waiting 3.6..10.5s. */
            cam_client_->SetAbortStillWait(true);
        }
        return canceled_night;
    }

    void UpdateAmbientMeteringFromFrame(const struct dijun_cam_frame_meta &meta)
    {
        __atomic_store_n(&last_exp_us_, meta.exposure_us, __ATOMIC_RELEASE);
        __atomic_store_n(&last_iso_gain_, meta.analog_gain_iso, __ATOMIC_RELEASE);
        if (shared_last_exp_us_) {
            __atomic_store_n(shared_last_exp_us_, meta.exposure_us, __ATOMIC_RELEASE);
        }
        if (shared_last_iso_gain_) {
            __atomic_store_n(shared_last_iso_gain_, meta.analog_gain_iso, __ATOMIC_RELEASE);
        }
        /* Only update ambient scene brightness when LED is NOT illuminating the scene */
        if (!DijunInCamFlashController::Instance().IsLit()) {
            const uint8_t low = OHOS::Camera::OhosMetadataCodec::IsLowLightAmbient(
                                    meta.exposure_us, meta.analog_gain_iso, meta.ae_state, meta.mean_luma_y)
                                    ? 1u
                                    : 0u;
            __atomic_store_n(&unlit_exp_us_, meta.exposure_us, __ATOMIC_RELEASE);
            __atomic_store_n(&unlit_iso_gain_, meta.analog_gain_iso, __ATOMIC_RELEASE);
            __atomic_store_n(&ambient_low_light_, low, __ATOMIC_RELEASE);
            if (shared_ambient_low_light_) {
                __atomic_store_n(shared_ambient_low_light_, low, __ATOMIC_RELEASE);
            }
        }
    }

    int64_t AllocMonotonicPtsNs(int64_t raw_candidate_ns, int64_t min_delta_ns = 1000000LL)
    {
        const int64_t wall = static_cast<int64_t>(daemon_monotonic_ns());
        const int64_t eff_min = (min_delta_ns > 0LL) ? min_delta_ns : 500000LL;
        pthread_mutex_lock(&state_lock_);
        int64_t cand = wall;
        if (raw_candidate_ns > 0LL) {
            const int64_t wall_diff = (raw_candidate_ns >= wall) ? (raw_candidate_ns - wall) : (wall - raw_candidate_ns);
            /* Prefer authentic hardware shutter timestamp when within +-500ms of monotonic wall */
            if (wall_diff <= 500000000LL) {
                cand = raw_candidate_ns;
            }
        }
        if (last_pts_ns_ > 0LL) {
            if (cand < last_pts_ns_ + eff_min) {
                cand = last_pts_ns_ + eff_min;
            } else if (cand > last_pts_ns_ + 500000000LL && wall <= last_pts_ns_ + 500000000LL) {
                /* Guard encoder PTS against sudden anomalous positive timestamp jumps */
                cand = (wall >= last_pts_ns_ + eff_min) ? wall : (last_pts_ns_ + eff_min);
            }
        }
        last_pts_ns_ = cand;
        pthread_mutex_unlock(&state_lock_);
        return cand;
    }

    void SignalAbortTrailing()
    {
        __atomic_store_n(&abort_trailing_, 1, __ATOMIC_RELEASE);
        pthread_mutex_lock(&state_lock_);
        pthread_cond_broadcast(&prod_cv_);
        pthread_mutex_unlock(&state_lock_);
    }

    void WaitProducerPacingUs(uint64_t wait_us)
    {
        if (wait_us == 0ULL || __atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) != 0) {
            return;
        }
        const uint64_t target_ns = daemon_monotonic_ns() + wait_us * 1000ULL;
        struct timespec dl{};
        dl.tv_sec = static_cast<time_t>(target_ns / 1000000000ULL);
        dl.tv_nsec = static_cast<long>(target_ns % 1000000000ULL);
        pthread_mutex_lock(&state_lock_);
        while (__atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) == 0 &&
               daemon_monotonic_ns() < target_ns) {
            if (pthread_cond_timedwait(&prod_cv_, &state_lock_, &dl) == ETIMEDOUT) {
                break;
            }
        }
        pthread_mutex_unlock(&state_lock_);
    }

    static void ResetDetachedStreamProducers(std::shared_ptr<ActiveStreamState> &st)
    {
        if (!st) {
            return;
        }
        if (st->producerClient) {
            st->producerClient->Reset(false);
        }
        if (st->thumbnailProducerClient) {
            /* Auxiliary camera_service internal consumer: use async oneway disconnect to avoid
             * re-entrant HStreamCapture::ReleaseStream / ThumbnailBufferConsumer lock inversion. */
            st->thumbnailProducerClient->Reset(true);
        }
        st->thumbnailBufferQueue = nullptr;
        if (st->rawProducerClient) {
            st->rawProducerClient->Reset(true);
        }
        st->rawBufferQueue = nullptr;
        st->bufferQueue = nullptr;
    }

    void MarkAllStreamProducersClosingLocked()
    {
        for (size_t i = 0; i < streams_.size(); ++i) {
            if (!streams_[i]) continue;
            if (streams_[i]->producerClient) streams_[i]->producerClient->MarkClosing();
            if (streams_[i]->thumbnailProducerClient) streams_[i]->thumbnailProducerClient->MarkClosing();
            if (streams_[i]->rawProducerClient) streams_[i]->rawProducerClient->MarkClosing();
        }
    }

    void StopProducerIfEmptyOrForce(bool force)
    {
        pthread_t th = 0;
        bool need_join = false;
        const bool closing_dev = (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE));
        pthread_mutex_lock(&state_lock_);
        if (producer_started_ && (force || subs_.empty())) {
            __atomic_store_n(&producer_stop_, 1, __ATOMIC_RELEASE);
            pthread_cond_broadcast(&prod_cv_);
            th = producer_thread_;
            producer_started_ = false;
            need_join = true;
            if (!closing_dev && __atomic_load_n(&producer_thread_alive_, __ATOMIC_ACQUIRE) != 0) {
                /* Brief 6 ms grace wait on prod_cv_; if still in-flight (e.g. TSan 169 ms pixel fill or stalled ISP),
                 * soft-abort wakes poll() in <50 us WITHOUT closing sock_fd_ so warm sessions stay intact! */
                const uint64_t grace_ns = daemon_monotonic_ns() + 6000000ULL;
                struct timespec gdl{};
                gdl.tv_sec = static_cast<time_t>(grace_ns / 1000000000ULL);
                gdl.tv_nsec = static_cast<long>(grace_ns % 1000000000ULL);
                while (__atomic_load_n(&producer_thread_alive_, __ATOMIC_ACQUIRE) != 0) {
                    if (pthread_cond_timedwait(&prod_cv_, &state_lock_, &gdl) == ETIMEDOUT) {
                        break;
                    }
                }
            }
        }
        pthread_mutex_unlock(&state_lock_);
        if (need_join) {
            bool armed_abort = false;
            if (cam_client_ && __atomic_load_n(&producer_thread_alive_, __ATOMIC_ACQUIRE) != 0) {
                cam_client_->SetAbortFrameWait(true, closing_dev);
                armed_abort = true;
            }
            (void)pthread_join(th, nullptr);
            if (armed_abort && cam_client_) {
                cam_client_->SetAbortFrameWait(false, false);
            }
        }
    }

    void ClearStreams()
    {
        pthread_mutex_lock(&state_lock_);
        const bool had_streams = !streams_.empty();
        MarkAllStreamProducersClosingLocked();
        pthread_mutex_unlock(&state_lock_);

        SignalAbortTrailing();
        StopAllWorkers();

        std::vector<std::shared_ptr<ActiveStreamState>> detached;
        pthread_mutex_lock(&state_lock_);
        detached.swap(streams_);
        const bool was_committed = stream_committed_to_server_;
        stream_committed_to_server_ = false;
        pthread_mutex_unlock(&state_lock_);
        SyncCommittedStreamDims(0u, 0u);

        for (size_t i = 0; i < detached.size(); ++i) {
            ResetDetachedStreamProducers(detached[i]);
        }
        detached.clear();

        pthread_mutex_lock(&thumb_cache_lock_);
        thumb_cache_nv12_.clear();
        thumb_cache_w_ = 0u;
        thumb_cache_h_ = 0u;
        pthread_mutex_unlock(&thumb_cache_lock_);

        if (had_streams || was_committed) {
            NotifyServerStreamsStopped(DIJUN_CAM_STOP_REASON_KEEP_WARM_HW);
        }
    }

    void EnsureSessionActive(bool force_reconnect = false)
    {
        if (!cam_client_) {
            return;
        }
        /* Hold owner_lifetime_pin_ + session_ctrl_ across the entire reconnect/acquire sequence
         * so concurrent DijunCameraDeviceImpl destruction or OpenCamera/EntireCloseDevice
         * can NEVER cause UAF on DeviceSharedState or clobber another camera's live session. */
        std::shared_ptr<void> pin_shared = owner_lifetime_pin_;
        std::shared_ptr<DijunCamSessionCtrl> sctrl = session_ctrl_;
        if (sctrl) {
            pthread_mutex_lock(&sctrl->mu);
        }
        if (IsDeviceInactiveLocked()) {
            if (sctrl) {
                pthread_mutex_unlock(&sctrl->mu);
            }
            return;
        }
        if (force_reconnect) {
            /* b000028-T2: Release previous owned session S1 BEFORE disconnecting and clear
             * shared owned_session_id atomically so xring_cam_host never strands S1/S2 in
             * camera_active.state="1" across CommitStreams(-5) reconnect cycles. */
            const uint64_t old_owner_sid = owned_session_id_ptr_
                                               ? __atomic_load_n(owned_session_id_ptr_, __ATOMIC_ACQUIRE)
                                               : 0ULL;
            const uint64_t cur_sid = cam_client_->session_id();
            if (cam_client_->is_connected() && (old_owner_sid != 0ULL || cur_sid != 0ULL)) {
                if (old_owner_sid != 0ULL) {
                    (void)cam_client_->ReleaseSessionIfMatches(old_owner_sid, 0);
                }
                if (cam_client_->session_id() != 0ULL) {
                    (void)cam_client_->ReleaseSession(0);
                }
            }
            if (owned_session_id_ptr_) {
                __atomic_store_n(owned_session_id_ptr_, 0ULL, __ATOMIC_RELEASE);
            }
            cam_client_->Disconnect();
        }
        if (!cam_client_->is_connected() || cam_client_->session_id() == 0ULL) {
            if (IsDeviceInactiveLocked()) {
                if (sctrl) {
                    pthread_mutex_unlock(&sctrl->mu);
                }
                return;
            }
            char cam_id[16];
            snprintf(cam_id, sizeof(cam_id), "device/%u", sensor_id_);
            struct dijun_cam_acquire_resp resp{};
            int arc = cam_client_->AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, cam_id, sensor_id_, &resp);
            if (arc == 0 && resp.session_id != 0ULL) {
                if (IsDeviceInactiveLocked()) {
                    /* Concurrent Close() or MarkSuperseded() raced while AcquireSession was in-flight:
                     * release newly acquired session immediately to guarantee zero leak! */
                    (void)cam_client_->ReleaseSessionIfMatches(resp.session_id, 0);
                    if (owned_session_id_ptr_) {
                        __atomic_store_n(owned_session_id_ptr_, 0ULL, __ATOMIC_RELEASE);
                    }
                    CAM_LOGW("EnsureSessionActive(%s, force=%d) inactive mid-acquire -> released orphan session=0x%llx",
                             cam_id, force_reconnect ? 1 : 0, (unsigned long long)resp.session_id);
                    if (sctrl) {
                        pthread_mutex_unlock(&sctrl->mu);
                    }
                    return;
                }
                if (owned_session_id_ptr_) {
                    __atomic_store_n(owned_session_id_ptr_, resp.session_id, __ATOMIC_RELEASE);
                }
            }
            CAM_LOGI("EnsureSessionActive(%s, force=%d) re-acquire rc=%d session=0x%llx",
                     cam_id, force_reconnect ? 1 : 0, arc, (unsigned long long)resp.session_id);
        } else if (owned_session_id_ptr_) {
            const uint64_t active_sid = cam_client_->session_id();
            if (active_sid != 0ULL &&
                __atomic_load_n(owned_session_id_ptr_, __ATOMIC_ACQUIRE) == 0ULL &&
                !IsDeviceInactiveLocked()) {
                __atomic_store_n(owned_session_id_ptr_, active_sid, __ATOMIC_RELEASE);
            }
        }
        if (sctrl) {
            pthread_mutex_unlock(&sctrl->mu);
        }
    }

    struct StreamSubscription {
        int32_t captureId;
        bool enableShutter;
        std::vector<int32_t> streamIds;
        std::vector<std::shared_ptr<ActiveStreamState>> streams;
        std::vector<int32_t> frame_counts;
        bool shutter_emitted;
        bool is_video_sub;
    };

    static bool HasAnyAttachedSubStream(const std::vector<StreamSubscription> &subs)
    {
        for (size_t si = 0; si < subs.size(); ++si) {
            for (size_t j = 0; j < subs[si].streams.size(); ++j) {
                const auto &st = subs[si].streams[j];
                if (st && !stream_is_blob_or_still_only(st.get()) &&
                    st->producerClient && st->producerClient->IsAttached()) {
                    return true;
                }
            }
        }
        return false;
    }

    bool WaitForAnyAttachedStreamUs(uint64_t wait_us)
    {
        if (wait_us == 0ULL) {
            return false;
        }
        const uint64_t now_ns = daemon_monotonic_ns();
        const uint64_t max_wait_us = (UINT64_MAX - now_ns) / 1000ULL;
        const uint64_t clamped_us = (wait_us > max_wait_us) ? max_wait_us : wait_us;
        const uint64_t target_ns = now_ns + clamped_us * 1000ULL;
        struct timespec dl{};
        dl.tv_sec = static_cast<time_t>(target_ns / 1000000000ULL);
        dl.tv_nsec = static_cast<long>(target_ns % 1000000000ULL);
        if (dl.tv_sec < 0) {
            dl.tv_sec = static_cast<time_t>(INT64_MAX);
            dl.tv_nsec = 999999999L;
        }
        auto is_ready_or_stopped_locked = [this]() -> bool {
            return __atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) != 0 ||
                   (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE)) ||
                   (cam_client_ && cam_client_->was_preempted()) ||
                   subs_.empty() ||
                   HasAnyAttachedSubStream(subs_);
        };
        bool ready_or_stopped = false;
        pthread_mutex_lock(&state_lock_);
        for (;;) {
            if (is_ready_or_stopped_locked()) {
                ready_or_stopped = true;
                break;
            }
            if (daemon_monotonic_ns() >= target_ns) {
                break;
            }
            const int tw = pthread_cond_timedwait(&prod_cv_, &state_lock_, &dl);
            if (tw != 0 && tw != EINTR) {
                ready_or_stopped = is_ready_or_stopped_locked();
                break;
            }
        }
        pthread_mutex_unlock(&state_lock_);
        return ready_or_stopped;
    }

#if defined(DIJUN_HOST_UNITTEST)
    void SetTestSubForWait(const std::shared_ptr<ActiveStreamState> &st, int32_t capture_id)
    {
        pthread_mutex_lock(&state_lock_);
        streams_.clear();
        subs_.clear();
        if (st) {
            streams_.push_back(st);
            StreamSubscription sub{};
            sub.captureId = capture_id;
            sub.streamIds.push_back(st->streamId);
            sub.streams.push_back(st);
            sub.frame_counts.push_back(0);
            subs_.push_back(std::move(sub));
        }
        pthread_cond_broadcast(&prod_cv_);
        pthread_mutex_unlock(&state_lock_);
    }
    void ClearTestSubsForWait()
    {
        pthread_mutex_lock(&state_lock_);
        subs_.clear();
        pthread_cond_broadcast(&prod_cv_);
        pthread_mutex_unlock(&state_lock_);
    }
    void NotifyProducerCvForTest()
    {
        pthread_mutex_lock(&state_lock_);
        pthread_cond_broadcast(&prod_cv_);
        pthread_mutex_unlock(&state_lock_);
    }
    void MarkClosedAndNotifyForTest(bool *closed_ptr)
    {
        pthread_mutex_lock(&state_lock_);
        if (closed_ptr) __atomic_store_n(closed_ptr, true, __ATOMIC_RELEASE);
        pthread_cond_broadcast(&prod_cv_);
        pthread_mutex_unlock(&state_lock_);
    }
    uint32_t video_malformed_reject_cnt()
    {
        pthread_mutex_lock(&state_lock_);
        const uint32_t v = video_malformed_reject_cnt_;
        pthread_mutex_unlock(&state_lock_);
        return v;
    }
    uint32_t video_single_dedupe_hits()
    {
        pthread_mutex_lock(&state_lock_);
        const uint32_t v = video_single_dedupe_hits_;
        pthread_mutex_unlock(&state_lock_);
        return v;
    }
    uint32_t cfg_epipe_breaker_hits()
    {
        pthread_mutex_lock(&state_lock_);
        const uint32_t v = cfg_epipe_breaker_hits_;
        pthread_mutex_unlock(&state_lock_);
        return v;
    }
    std::shared_ptr<ActiveStreamState> FindStreamForTest(int32_t streamId)
    {
        pthread_mutex_lock(&state_lock_);
        auto st = FindStreamLocked(streamId);
        pthread_mutex_unlock(&state_lock_);
        return st;
    }
#endif

    void EmitSubEnded(const StreamSubscription &sub) const
    {
        std::vector<CaptureEndedInfoLite> ended;
        ended.reserve(sub.streams.size());
        bool has_still = false;
        for (size_t i = 0; i < sub.streams.size(); ++i) {
            if (!sub.streams[i]) continue;
            if (stream_is_still_capture(sub.streams[i].get())) {
                has_still = true;
            }
            CaptureEndedInfoLite ei{};
            ei.streamId_ = sub.streams[i]->streamId;
            const int32_t cnt = (i < sub.frame_counts.size()) ? sub.frame_counts[i] : 0;
            ei.frameCount_ = (cnt > 0) ? cnt : 1;
            ended.push_back(ei);
        }
        if (has_still && CallbackSupportsV13(op_cb_, op_cb_minor_ver_)) {
            const uint64_t ts = daemon_monotonic_ns();
            EmitStreamShutterEnd(op_cb_, sub.captureId, sub.streamIds, ts);
            EmitStreamCaptureReady(op_cb_, sub.captureId, sub.streamIds, ts);
        }
        EmitStreamEnded(op_cb_, sub.captureId, ended);
    }

    struct PendingStillJob {
        int32_t captureId = 0;
        bool enableShutter = false;
        std::vector<int32_t> streamIds;
        std::vector<std::shared_ptr<ActiveStreamState>> streams;
        struct dijun_cam_settings settings_snap{};
        bool has_settings_snap = false;
        bool has_settings_update = false;
        uint8_t ambient_low_light_snap = 0u;
        uint32_t unlit_exp_us_snap = 0u;
        uint32_t unlit_iso_gain_snap = 0u;
        uint64_t enqueue_mono_ns = 0ULL;
    };

    void StopStillWorker()
    {
        std::deque<PendingStillJob> dropped;
        pthread_t th = 0;
        bool need_join = false;

        pthread_mutex_lock(&still_lock_);
        __atomic_store_n(&still_worker_stop_, 1, __ATOMIC_RELEASE);
        inflight_still_cancelled_ = true;
        dropped.swap(still_queue_);
        pthread_cond_broadcast(&still_cv_);
        bool still_inflight = (inflight_still_cap_id_ >= 0);
        if (still_thread_started_) {
            th = still_thread_;
            still_thread_started_ = false;
            need_join = true;
            if (still_inflight) {
                const uint64_t grace_ns = daemon_monotonic_ns() + 4000000ULL;
                struct timespec gdl{};
                gdl.tv_sec = static_cast<time_t>(grace_ns / 1000000000ULL);
                gdl.tv_nsec = static_cast<long>(grace_ns % 1000000000ULL);
                while (inflight_still_cap_id_ >= 0) {
                    if (pthread_cond_timedwait(&still_cv_, &still_lock_, &gdl) == ETIMEDOUT) {
                        break;
                    }
                }
                still_inflight = (inflight_still_cap_id_ >= 0);
            }
        }
        pthread_mutex_unlock(&still_lock_);

        DijunInCamFlashController::Instance().EndStillPulse("still_worker_stop");
        if (need_join) {
            bool armed_abort = false;
            if (still_inflight && cam_client_) {
                cam_client_->SetAbortFrameWait(true);
                armed_abort = true;
            }
            (void)pthread_join(th, nullptr);
            if (armed_abort && cam_client_) {
                cam_client_->SetAbortFrameWait(false);
            }
        }

        for (size_t i = 0; i < dropped.size(); ++i) {
            std::vector<CaptureEndedInfoLite> ended;
            for (size_t k = 0; k < dropped[i].streamIds.size(); ++k) {
                CaptureEndedInfoLite ei{};
                ei.streamId_ = dropped[i].streamIds[k];
                ei.frameCount_ = 0;
                ended.push_back(ei);
            }
            EmitStreamEnded(op_cb_, dropped[i].captureId, ended);
        }

        pthread_mutex_lock(&still_lock_);
        __atomic_store_n(&still_worker_stop_, 0, __ATOMIC_RELEASE);
        inflight_still_cap_id_ = -1;
        inflight_still_cancelled_ = false;
        inflight_still_is_night_ = false;
        inflight_still_streams_.clear();
        pthread_mutex_unlock(&still_lock_);
    }

    static bool StreamIdListsOverlap(const std::vector<int32_t> &a, const std::vector<int32_t> &b)
    {
        for (size_t i = 0; i < a.size(); ++i) {
            for (size_t j = 0; j < b.size(); ++j) {
                if (a[i] == b[j]) {
                    return true;
                }
            }
        }
        return false;
    }

    void CancelStillJobsForStreams(const std::vector<int32_t> &sids)
    {
        if (sids.empty()) {
            return;
        }
        std::vector<PendingStillJob> canceled;
        bool canceled_inflight = false;

        pthread_mutex_lock(&still_lock_);
        for (size_t i = 0; i < still_queue_.size();) {
            if (StreamIdListsOverlap(still_queue_[i].streamIds, sids)) {
                canceled.push_back(still_queue_[i]);
                still_queue_.erase(still_queue_.begin() + static_cast<ptrdiff_t>(i));
            } else {
                ++i;
            }
        }
        bool armed_still_abort = false;
        if (inflight_still_cap_id_ >= 0 && StreamIdListsOverlap(inflight_still_streams_, sids)) {
            inflight_still_cancelled_ = true;
            canceled_inflight = true;
            pthread_cond_broadcast(&still_cv_);

            const uint64_t grace_ns = daemon_monotonic_ns() + 4000000ULL;
            struct timespec dl{};
            dl.tv_sec = static_cast<time_t>(grace_ns / 1000000000ULL);
            dl.tv_nsec = static_cast<long>(grace_ns % 1000000000ULL);
            const int32_t wait_cap = inflight_still_cap_id_;
            while (inflight_still_cap_id_ == wait_cap) {
                if (pthread_cond_timedwait(&still_cv_, &still_lock_, &dl) == ETIMEDOUT) {
                    break;
                }
            }
            if (inflight_still_cap_id_ == wait_cap && cam_client_) {
                cam_client_->SetAbortFrameWait(true);
                armed_still_abort = true;
                const uint64_t abort_ns = daemon_monotonic_ns() + 12000000ULL;
                struct timespec adl{};
                adl.tv_sec = static_cast<time_t>(abort_ns / 1000000000ULL);
                adl.tv_nsec = static_cast<long>(abort_ns % 1000000000ULL);
                while (inflight_still_cap_id_ == wait_cap) {
                    if (pthread_cond_timedwait(&still_cv_, &still_lock_, &adl) == ETIMEDOUT) {
                        break;
                    }
                }
            }
        }
        pthread_mutex_unlock(&still_lock_);
        if (armed_still_abort && cam_client_) {
            cam_client_->SetAbortFrameWait(false);
        }

        if (canceled_inflight) {
            DijunInCamFlashController::Instance().EndStillPulse("stream_release_cancel");
        }
        for (size_t i = 0; i < canceled.size(); ++i) {
            const uint64_t ts = daemon_monotonic_ns();
            if (CallbackSupportsV13(op_cb_, op_cb_minor_ver_)) {
                EmitStreamShutterEnd(op_cb_, canceled[i].captureId, canceled[i].streamIds, ts);
                EmitStreamCaptureReady(op_cb_, canceled[i].captureId, canceled[i].streamIds, ts);
            }
            std::vector<CaptureEndedInfoLite> ended;
            for (size_t k = 0; k < canceled[i].streamIds.size(); ++k) {
                CaptureEndedInfoLite ei{};
                ei.streamId_ = canceled[i].streamIds[k];
                ei.frameCount_ = 0;
                ended.push_back(ei);
            }
            EmitStreamEnded(op_cb_, canceled[i].captureId, ended);
        }
    }

    void StopAllWorkers()
    {
        SignalAbortTrailing();
        StopStillWorker();
        std::vector<StreamSubscription> stopped;
        pthread_mutex_lock(&state_lock_);
        stopped.swap(subs_);
        pthread_mutex_unlock(&state_lock_);

        StopProducerIfEmptyOrForce(true);

        for (size_t i = 0; i < stopped.size(); ++i) {
            EmitSubEnded(stopped[i]);
        }
    }

    int32_t ValidateStreamsSupportInternal(
        int32_t operationMode,
        const std::vector<uint8_t> &modeSetting,
        const std::vector<StreamInfoLite> &infos,
        bool has_raw_ext,
        int32_t &supportType)
    {
        if (operationMode < 0 || operationMode > 64) {
            supportType = 2; /* NOT_SUPPORTED */
            CAM_LOGI("IsStreamsSupported sensor=%u opMode=%d rejected (invalid opMode)", sensor_id_, operationMode);
            return 0;
        }

        const bool is_front = (sensor_id_ == 1u || sensor_id_ == 5u);
        struct dijun_cam_settings qset{};
        if (!modeSetting.empty()) {
            (void)OHOS::Camera::OhosMetadataCodec::DecodeControlSettings(modeSetting, qset);
        }
        const int32_t req_fps_max = (qset.fps_min > qset.fps_max) ? qset.fps_min : qset.fps_max;
        const bool is_video_op_mode =
            (operationMode == static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_VIDEO) ||
             operationMode == static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_SLOW_MOTION) ||
             operationMode == static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_HIGH_FRAME_RATE) ||
             operationMode == static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_VIDEO_MACRO) ||
             operationMode == static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_PROFESSIONAL_VIDEO) ||
             operationMode == static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_APERTURE_VIDEO) ||
             operationMode == static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_CINEMA_VIDEO));

        const bool is_slow_mo_mode =
            OHOS::Camera::IsSlowMoOrHfrOpMode(static_cast<uint32_t>(operationMode));
        if (is_front) {
            const int32_t max_front_mode_fps = is_slow_mo_mode ? 120 : 60;
            if (has_raw_ext || req_fps_max > max_front_mode_fps) {
                supportType = 2; /* NOT_SUPPORTED */
                CAM_LOGI("IsStreamsSupported front guard reject sensor=%u opMode=%d raw_ext=%d req_fps_max=%d cap=%d",
                         sensor_id_, operationMode, has_raw_ext ? 1 : 0, req_fps_max, max_front_mode_fps);
                return 0;
            }
        } else {
            const int32_t max_rear_mode_fps = is_slow_mo_mode ? 240 : 60;
            if (req_fps_max > max_rear_mode_fps) {
                supportType = 2; /* NOT_SUPPORTED */
                CAM_LOGI("IsStreamsSupported rear guard reject sensor=%u opMode=%d req_fps_max=%d cap=%d",
                         sensor_id_, operationMode, req_fps_max, max_rear_mode_fps);
                return 0;
            }
        }

        for (size_t i = 0; i < infos.size(); ++i) {
            const StreamInfoLite &si = infos[i];
            if (si.width_ <= 0 || si.height_ <= 0 ||
                si.width_ > 16384 || si.height_ > 12288) {
                supportType = 2; /* NOT_SUPPORTED */
                return 0;
            }
            const bool is_raw_enc = (si.encodeType_ == 6 || si.encodeType_ == 5);
            const bool is_vid_stream = (si.intent_ == DIJUN_STREAM_INTENT_VIDEO);
            if (is_front) {
                if (is_raw_enc) {
                    supportType = 2; /* NOT_SUPPORTED: no front DNG/RAW */
                    CAM_LOGI("IsStreamsSupported front guard reject DNG stream sensor=%u opMode=%d enc=%d",
                             sensor_id_, operationMode, si.encodeType_);
                    return 0;
                }
                if ((is_vid_stream || (is_video_op_mode && si.intent_ != DIJUN_STREAM_INTENT_STILL_CAPTURE)) &&
                    (si.width_ > 3840 || si.height_ > 2160)) {
                    supportType = 2; /* NOT_SUPPORTED: front ov32b rejects >4K (e.g. 8K), accepts <=4K@60 */
                    CAM_LOGI("IsStreamsSupported front guard reject >4K video %dx%d sensor=%u opMode=%d",
                             si.width_, si.height_, sensor_id_, operationMode);
                    return 0;
                }
                if (req_fps_max > 60 && si.intent_ != DIJUN_STREAM_INTENT_STILL_CAPTURE &&
                    (si.width_ > 1920 || si.height_ > 1080)) {
                    supportType = 2; /* NOT_SUPPORTED: front >60fps (SLOW-MO 120) limited to <=1080p; rejects 4K >60fps */
                    CAM_LOGI("IsStreamsSupported front guard reject >1080p@>60 %dx%d@%d sensor=%u opMode=%d",
                             si.width_, si.height_, req_fps_max, sensor_id_, operationMode);
                    return 0;
                }
            } else {
                const bool is_rear_slow_mo = is_slow_mo_mode;
                if (req_fps_max > 240) {
                    supportType = 2; /* NOT_SUPPORTED: strip fake >240fps (e.g. 960fps AI interpolation) */
                    CAM_LOGI("IsStreamsSupported rear fps guard reject >240 %dx%d@%d sensor=%u opMode=%d",
                             si.width_, si.height_, req_fps_max, sensor_id_, operationMode);
                    return 0;
                }
                if (is_vid_stream && (si.width_ >= 7680 || si.height_ >= 4320) && req_fps_max > 30) {
                    supportType = 2; /* NOT_SUPPORTED: rear 8K capped at [24,30] fps */
                    CAM_LOGI("IsStreamsSupported rear 8K fps guard reject %dx%d@%d sensor=%u opMode=%d",
                             si.width_, si.height_, req_fps_max, sensor_id_, operationMode);
                    return 0;
                }
                if (req_fps_max > 60 && si.intent_ != DIJUN_STREAM_INTENT_STILL_CAPTURE &&
                    (!is_rear_slow_mo || si.width_ > 1920 || si.height_ > 1080)) {
                    supportType = 2; /* NOT_SUPPORTED: rear HFR (120/240fps) strictly requires SLOW_MOTION <=1080p */
                    CAM_LOGI("IsStreamsSupported rear HFR guard reject %dx%d@%d sensor=%u opMode=%d",
                             si.width_, si.height_, req_fps_max, sensor_id_, operationMode);
                    return 0;
                }
            }
        }

        __atomic_store_n(&last_supported_op_mode_, operationMode, __ATOMIC_RELEASE);
        supportType = 0; /* DYNAMIC_SUPPORTED */
        CAM_LOGI("IsStreamsSupported sensor=%u opMode=%d streams=%zu req_fps_max=%d raw_ext=%d -> supportType=0",
                 sensor_id_, operationMode, infos.size(), req_fps_max, has_raw_ext ? 1 : 0);
        return 0;
    }

    /* [slot 2: +0x010] V1_0::IsStreamsSupported */
    virtual int32_t IsStreamsSupported(
        int32_t operationMode,
        const std::vector<uint8_t> &modeSetting,
        const std::vector<StreamInfoLite> &infos,
        int32_t &supportType)
    {
        return ValidateStreamsSupportInternal(operationMode, modeSetting, infos, false, supportType);
    }

    /* [slot 3: +0x018] V1_0::CreateStreams */
    virtual int32_t CreateStreams(const std::vector<StreamInfoLite> &streamInfos)
    {
        for (size_t i = 0; i < streamInfos.size(); ++i) {
            UpsertStream(streamInfos[i]);
        }
        return 0;
    }

    /* [slot 4: +0x020] V1_0::ReleaseStreams */
    virtual int32_t ReleaseStreams(const std::vector<int32_t> &streamIds)
    {
        if (streamIds.empty()) {
            return 0;
        }
        pthread_mutex_lock(&state_lock_);
        for (size_t i = 0; i < streamIds.size(); ++i) {
            for (size_t j = 0; j < streams_.size(); ++j) {
                if (streams_[j] && streams_[j]->streamId == streamIds[i]) {
                    if (streams_[j]->producerClient) streams_[j]->producerClient->MarkClosing();
                    if (streams_[j]->thumbnailProducerClient) streams_[j]->thumbnailProducerClient->MarkClosing();
                    if (streams_[j]->rawProducerClient) streams_[j]->rawProducerClient->MarkClosing();
                }
            }
        }
        pthread_mutex_unlock(&state_lock_);

        SignalAbortTrailing();
        CancelStillJobsForStreams(streamIds);
        StopWorkersUsingStreams(streamIds);

        std::vector<std::shared_ptr<ActiveStreamState>> released;
        released.reserve(streamIds.size());
        uint32_t rem_pw = 0u, rem_ph = 0u;
        uint64_t rem_max_area = 0ULL;
        bool became_empty = false;
        pthread_mutex_lock(&state_lock_);
        for (size_t i = 0; i < streamIds.size(); ++i) {
            for (size_t j = 0; j < streams_.size();) {
                if (streams_[j] && streams_[j]->streamId == streamIds[i]) {
                    CAM_LOGI("ReleaseStream id=%d", streamIds[i]);
                    released.push_back(streams_[j]);
                    streams_.erase(streams_.begin() + static_cast<ptrdiff_t>(j));
                } else {
                    ++j;
                }
            }
        }
        for (size_t j = 0; j < streams_.size(); ++j) {
            const auto &st = streams_[j];
            if (!st || stream_is_still_capture(st.get())) continue;
            const uint32_t sw = (st->width > 0) ? static_cast<uint32_t>(st->width) : 0u;
            const uint32_t sh = (st->height > 0) ? static_cast<uint32_t>(st->height) : 0u;
            const uint64_t area = static_cast<uint64_t>(sw) * static_cast<uint64_t>(sh);
            if (area > rem_max_area) {
                rem_max_area = area;
                rem_pw = sw;
                rem_ph = sh;
            }
        }
        became_empty = streams_.empty();
        if (became_empty) {
            stream_committed_to_server_ = false;
        }
        pthread_mutex_unlock(&state_lock_);
        SyncCommittedStreamDims(rem_pw, rem_ph);

        /* Reset producer clients and release BufferQueue sptrs strictly OUTSIDE state_lock_ */
        for (size_t i = 0; i < released.size(); ++i) {
            ResetDetachedStreamProducers(released[i]);
        }
        if (became_empty && !released.empty()) {
            NotifyServerStreamsStopped(DIJUN_CAM_STOP_REASON_KEEP_WARM_HW);
        }
        return 0;
    }

    /* [slot 5: +0x028] V1_0::CommitStreams */
    virtual int32_t CommitStreams(int32_t mode, const std::vector<uint8_t> &modeSetting)
    {
        const uint32_t eff_op_mode = (mode >= 0) ? static_cast<uint32_t>(mode) : 0u;
        const bool is_video_op_mode_early =
            (eff_op_mode == OHOS::Camera::OHOS_OP_MODE_VIDEO ||
             eff_op_mode == OHOS::Camera::OHOS_OP_MODE_SLOW_MOTION ||
             eff_op_mode == OHOS::Camera::OHOS_OP_MODE_HIGH_FRAME_RATE ||
             eff_op_mode == OHOS::Camera::OHOS_OP_MODE_VIDEO_MACRO ||
             eff_op_mode == OHOS::Camera::OHOS_OP_MODE_PROFESSIONAL_VIDEO ||
             eff_op_mode == OHOS::Camera::OHOS_OP_MODE_APERTURE_VIDEO ||
             eff_op_mode == OHOS::Camera::OHOS_OP_MODE_CINEMA_VIDEO);
        int32_t mode_req_fmin = 0, mode_req_fmax = 0;
        const bool mode_has_explicit_fps =
            (!modeSetting.empty() &&
             OHOS::Camera::OhosMetadataCodec::ExtractControlFpsRange(modeSetting, mode_req_fmin, mode_req_fmax));

        /* b000038 Track-B P0-2 storm & crash circuit-breaker guard (evaluated BEFORE
         * EnsureSessionActive / UpdateSettings):
         *   (1) Strictly malformed video-mode commit with >=1 streams and zero preview/video
         *       (e.g. hilog.068 `mode=2 streams=1 cap=4096x1888`) -> reject immediately with -EINVAL.
         *   (2) Any mode=2 commit missing DIJUN_STREAM_INTENT_VIDEO (incl. streams=1 preview-only
         *       and hilog.088 streams=2 Preview+Photo) OR repeated mode=2 single video stream ->
         *       dedupe/backoff window AND zero max_tries=25 retry storm.
         *   (3) Any stream signature triggering >=2 consecutive transport-dead (-EPIPE/-ECONNRESET/
         *       -ENOTCONN/-EBADF) crashes -> trip circuit breaker immediately, never hammer XrCamProvider. */
        static constexpr uint64_t kVideoSingleDedupeWindowNs = 2000000000ULL;
        static constexpr uint64_t kVideoFailBackoffBaseNs = 250000000ULL;
        static constexpr uint64_t kVideoFailBackoffMaxNs = 2000000000ULL;
        static constexpr uint64_t kVideoStormLogIntervalNs = 1000000000ULL;
        auto is_transport_dead_rc = [](int32_t err) -> bool {
            return (err == -ECONNRESET || err == -EPIPE || err == -ENOTCONN || err == -EBADF);
        };
        bool is_video_single_stream = false;
        bool is_video_missing_vid_stream = false;
        uint64_t video_single_sig = 0ULL;
        uint64_t commit_cfg_sig = 0ULL;
        uint32_t prior_epipe_streak = 0u;
        {
            int32_t ss_fmin = 0, ss_fmax = 0;
            if (shared_settings_) {
                struct dijun_cam_settings ss_peek{};
                if (SnapshotSharedSettings(&ss_peek)) {
                    ss_fmin = ss_peek.fps_min;
                    ss_fmax = ss_peek.fps_max;
                }
            }
            const bool dev_inactive =
                (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE)) ||
                (cam_client_ && cam_client_->was_preempted());
            const bool peer_sess_alive = (cam_client_ && cam_client_->session_id() != 0ULL);

            auto fnv_mix = [](uint64_t h, uint64_t v) -> uint64_t {
                for (int b = 0; b < 8; ++b) {
                    h ^= (v >> (b * 8)) & 0xFFULL;
                    h *= 1099511628211ULL;
                }
                return h;
            };
            const uint64_t now_ns = daemon_monotonic_ns();
            uint32_t log_malformed_cnt = 0u;
            uint32_t log_malformed_sc = 0u;
            uint32_t log_malformed_cw = 0u;
            uint32_t log_malformed_ch = 0u;
            bool do_log_malformed = false;
            bool do_dedupe_return = false;
            bool do_epipe_break = false;
            int32_t dedupe_rc = 0;
            uint32_t log_dedupe_hits = 0u;
            uint32_t log_dedupe_sc = 0u;
            int32_t log_dedupe_has_vid = 0;
            int32_t log_single_intent = 0;
            int32_t log_single_w = 0;
            int32_t log_single_h = 0;
            int32_t log_single_fmt = 0;
            uint32_t log_epipe_streak = 0u;
            bool do_log_dedupe = false;

            pthread_mutex_lock(&state_lock_);
            size_t peek_sc = 0u;
            bool peek_has_prev = false;
            bool peek_has_vid = false;
            uint32_t peek_cw = 0u, peek_ch = 0u;
            int32_t single_intent = 0, single_w = 0, single_h = 0, single_fmt = 0;
            uint64_t sig = 14695981039346656037ULL;
            sig = fnv_mix(sig, sensor_id_);
            sig = fnv_mix(sig, eff_op_mode);
            sig = fnv_mix(sig, mode_has_explicit_fps ? 1ULL : 0ULL);
            sig = fnv_mix(sig, static_cast<uint64_t>(static_cast<uint32_t>(mode_has_explicit_fps ? mode_req_fmin : ss_fmin)));
            sig = fnv_mix(sig, static_cast<uint64_t>(static_cast<uint32_t>(mode_has_explicit_fps ? mode_req_fmax : ss_fmax)));
            for (size_t i = 0; i < streams_.size(); ++i) {
                const auto &st = streams_[i];
                if (!st) continue;
                ++peek_sc;
                if (stream_is_still_capture(st.get())) {
                    peek_cw = (st->width > 0) ? static_cast<uint32_t>(st->width) : 0u;
                    peek_ch = (st->height > 0) ? static_cast<uint32_t>(st->height) : 0u;
                } else if (st->intent == DIJUN_STREAM_INTENT_VIDEO) {
                    peek_has_vid = true;
                } else {
                    peek_has_prev = true;
                }
                single_intent = st->intent;
                single_w = st->width;
                single_h = st->height;
                single_fmt = st->format;
                sig = fnv_mix(sig, static_cast<uint64_t>(static_cast<uint32_t>(st->streamId)));
                sig = fnv_mix(sig, static_cast<uint64_t>(static_cast<uint32_t>(st->width)));
                sig = fnv_mix(sig, static_cast<uint64_t>(static_cast<uint32_t>(st->height)));
                sig = fnv_mix(sig, static_cast<uint64_t>(static_cast<uint32_t>(st->format)));
                sig = fnv_mix(sig, static_cast<uint64_t>(static_cast<uint32_t>(st->dataspace)));
                sig = fnv_mix(sig, static_cast<uint64_t>(static_cast<uint32_t>(st->intent)));
                sig = fnv_mix(sig, static_cast<uint64_t>(static_cast<uint32_t>(st->encodeType)));
            }
            commit_cfg_sig = sig;
            if (is_video_op_mode_early && peek_sc >= 1u && !peek_has_prev && !peek_has_vid) {
                ++video_malformed_reject_cnt_;
                if (last_video_malformed_log_ns_ == 0ULL ||
                    (now_ns >= last_video_malformed_log_ns_ &&
                     (now_ns - last_video_malformed_log_ns_) >= kVideoStormLogIntervalNs)) {
                    last_video_malformed_log_ns_ = now_ns;
                    do_log_malformed = true;
                    log_malformed_cnt = video_malformed_reject_cnt_;
                    log_malformed_sc = static_cast<uint32_t>(peek_sc);
                    log_malformed_cw = peek_cw;
                    log_malformed_ch = peek_ch;
                }
                pthread_mutex_unlock(&state_lock_);
                if (do_log_malformed) {
                    CAM_LOGW("CommitStreams guard reject malformed video mode=%u streams=%u cap=%ux%u rejects=%u rc=%d",
                             eff_op_mode, log_malformed_sc, log_malformed_cw, log_malformed_ch,
                             log_malformed_cnt, -EINVAL);
                }
                return -EINVAL;
            }
            const bool is_std_video_op_mode =
                (eff_op_mode == OHOS::Camera::OHOS_OP_MODE_VIDEO ||
                 eff_op_mode == OHOS::Camera::OHOS_OP_MODE_VIDEO_MACRO ||
                 eff_op_mode == OHOS::Camera::OHOS_OP_MODE_PROFESSIONAL_VIDEO ||
                 eff_op_mode == OHOS::Camera::OHOS_OP_MODE_APERTURE_VIDEO ||
                 eff_op_mode == OHOS::Camera::OHOS_OP_MODE_CINEMA_VIDEO);
            is_video_missing_vid_stream =
                (is_std_video_op_mode && peek_sc >= 1u && !peek_has_vid);
            const bool is_video_single_vid_only =
                (is_std_video_op_mode && peek_sc == 1u && peek_has_vid);
            if (!dev_inactive && last_epipe_cfg_valid_ && last_epipe_cfg_sig_ == sig &&
                last_epipe_cfg_streak_ >= 1u) {
                const uint64_t epipe_elapsed = (now_ns >= last_epipe_cfg_ns_)
                                                   ? (now_ns - last_epipe_cfg_ns_)
                                                   : 0ULL;
                const uint64_t epipe_window = (last_epipe_cfg_streak_ >= 2u)
                                                  ? kVideoFailBackoffMaxNs
                                                  : kVideoFailBackoffBaseNs;
                if (epipe_elapsed < epipe_window) {
                    ++cfg_epipe_breaker_hits_;
                    ++video_single_dedupe_hits_;
                    do_epipe_break = true;
                    dedupe_rc = last_epipe_cfg_rc_;
                    log_epipe_streak = last_epipe_cfg_streak_;
                    log_dedupe_sc = static_cast<uint32_t>(peek_sc);
                    log_dedupe_has_vid = peek_has_vid ? 1 : 0;
                    log_dedupe_hits = cfg_epipe_breaker_hits_;
                }
            }
            if (!do_epipe_break && last_epipe_cfg_valid_ && last_epipe_cfg_sig_ == sig) {
                prior_epipe_streak = last_epipe_cfg_streak_;
            }
            if (!do_epipe_break && (is_video_missing_vid_stream || is_video_single_vid_only)) {
                is_video_single_stream = true;
                video_single_sig = sig;
                if (!dev_inactive && last_video_single_valid_ && last_video_single_sig_ == sig) {
                    const uint64_t elapsed = (now_ns >= last_video_single_commit_ns_)
                                                 ? (now_ns - last_video_single_commit_ns_)
                                                 : 0ULL;
                    uint64_t window_ns = kVideoSingleDedupeWindowNs;
                    if (last_video_single_rc_ != 0) {
                        if (is_transport_dead_rc(last_video_single_rc_) &&
                            video_single_fail_streak_ >= 2u) {
                            window_ns = kVideoFailBackoffMaxNs;
                        } else {
                            const uint32_t shift = (video_single_fail_streak_ > 1u)
                                                       ? ((video_single_fail_streak_ - 1u > 3u)
                                                              ? 3u
                                                              : (video_single_fail_streak_ - 1u))
                                                       : 0u;
                            window_ns = kVideoFailBackoffBaseNs << shift;
                            if (window_ns > kVideoFailBackoffMaxNs) window_ns = kVideoFailBackoffMaxNs;
                        }
                    }
                    if (elapsed < window_ns) {
                        bool can_suppress = false;
                        if (last_video_single_rc_ != 0) {
                            dedupe_rc = last_video_single_rc_;
                            can_suppress = true;
                        } else if (stream_committed_to_server_ && peer_sess_alive) {
                            dedupe_rc = 0;
                            can_suppress = true;
                        } else if (!stream_committed_to_server_) {
                            dedupe_rc = -EAGAIN;
                            can_suppress = true;
                        }
                        if (can_suppress) {
                            ++video_single_dedupe_hits_;
                            do_dedupe_return = true;
                            if (last_video_single_log_ns_ == 0ULL ||
                                (now_ns >= last_video_single_log_ns_ &&
                                 (now_ns - last_video_single_log_ns_) >= kVideoStormLogIntervalNs)) {
                                last_video_single_log_ns_ = now_ns;
                                do_log_dedupe = true;
                                log_dedupe_hits = video_single_dedupe_hits_;
                                log_dedupe_sc = static_cast<uint32_t>(peek_sc);
                                log_dedupe_has_vid = peek_has_vid ? 1 : 0;
                                log_single_intent = single_intent;
                                log_single_w = single_w;
                                log_single_h = single_h;
                                log_single_fmt = single_fmt;
                            }
                        }
                    }
                }
            } else if (!do_epipe_break && (!is_video_op_mode_early || (peek_has_prev && peek_has_vid))) {
                last_video_single_valid_ = false;
                last_video_single_sig_ = 0ULL;
                last_video_single_commit_ns_ = 0ULL;
                last_video_single_rc_ = 0;
                video_single_fail_streak_ = 0u;
            }
            pthread_mutex_unlock(&state_lock_);

            if (do_epipe_break) {
                CAM_LOGW("CommitStreams circuit-breaker open mode=%u streams=%u has_vid=%d streak=%u hits=%u rc=%d",
                         eff_op_mode, log_dedupe_sc, log_dedupe_has_vid, log_epipe_streak,
                         log_dedupe_hits, dedupe_rc);
                return dedupe_rc;
            }
            if (do_dedupe_return) {
                if (do_log_dedupe) {
                    CAM_LOGW("CommitStreams guard dedupe mode=%u streams=%u has_vid=%d %dx%d fmt=%d intent=%d hits=%u rc=%d",
                             eff_op_mode, log_dedupe_sc, log_dedupe_has_vid, log_single_w, log_single_h,
                             log_single_fmt, log_single_intent, log_dedupe_hits, dedupe_rc);
                }
                return dedupe_rc;
            }
        }

        EnsureSessionActive();
        __atomic_store_n(&last_supported_op_mode_, (mode >= 0) ? mode : -1, __ATOMIC_RELEASE);
        bool need_settings_sync = true;
        if (shared_settings_) {
            pthread_mutex_t *slk = SettingsLockPtr();
            pthread_mutex_lock(slk);
            if (shared_settings_->operation_mode != eff_op_mode) {
                /* Clear stale ColorStyle when switching operation_mode (e.g. PHOTO ->
                 * VIDEO/SNAPSHOT/NIGHT where .130 skips SetColorStyleSetting) before
                 * applying any explicit modeSetting for the new session. */
                static constexpr float kNeutralColorStyle[7] = {
                    0.0f, 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f
                };
                shared_settings_->color_style_active = 0u;
                shared_settings_->color_style_type = 0u;
                shared_settings_->color_style_stride = 0u;
                memcpy(shared_settings_->color_style_params, kNeutralColorStyle, sizeof(kNeutralColorStyle));
                /* Clear stale NIGHT/PRO manual exposure/ISO/focus/WB when switching into an
                 * auto mode (PHOTO/PORTRAIT/VIDEO/SLOW_MOTION/etc.) so a prior 4s Night shutter
                 * cannot poison subsequent auto preview frame pacing and freeze the viewfinder. */
                const bool target_is_manual_mode =
                    (eff_op_mode == OHOS::Camera::OHOS_OP_MODE_NIGHT ||
                     eff_op_mode == OHOS::Camera::OHOS_OP_MODE_PROFESSIONAL_PHOTO ||
                     eff_op_mode == OHOS::Camera::OHOS_OP_MODE_PROFESSIONAL_VIDEO ||
                     eff_op_mode == OHOS::Camera::OHOS_OP_MODE_LIGHT_PAINTING);
                if (!target_is_manual_mode) {
                    shared_settings_->pro_manual_flags = 0u;
                    shared_settings_->manual_iso = 0u;
                    shared_settings_->manual_exposure_ns = 0ULL;
                    shared_settings_->manual_focus_distance = 0.0f;
                    shared_settings_->manual_wb_kelvin = 0;
                    shared_settings_->night_sub_mode = 0u;
                }
            }
            pthread_mutex_unlock(slk);
        }
        if (shared_settings_ && !modeSetting.empty()) {
            ApplyControlSettingsBlob(modeSetting, sensor_id_, shared_settings_, shared_zoom_x100_, SettingsLockPtr(), mode);
        }
        uint32_t pw = 1920u, ph = 1080u, cw = 4096u, ch = 3072u;
        uint64_t max_ns_area = 0ULL;
        bool has_video_stream = false;
        bool has_raw_dng_stream = false;
        bool has_p010_stream = false;
        bool has_vid_pending_fps = false;
        int32_t vid_pending_fmin = 0, vid_pending_fmax = 0;
        bool has_prev_pending_fps = false;
        int32_t prev_pending_fmin = 0, prev_pending_fmax = 0;
        size_t scount = 0;
        uint32_t max_ns_w = 0u, max_ns_h = 0u;
        uint64_t cur_fps_gen = 0ULL;
        if (shared_explicit_fps_gen_) {
            pthread_mutex_t *slk = SettingsLockPtr();
            pthread_mutex_lock(slk);
            if (mode_has_explicit_fps) {
                ++(*shared_explicit_fps_gen_);
            }
            cur_fps_gen = *shared_explicit_fps_gen_;
            pthread_mutex_unlock(slk);
        }
        pthread_mutex_lock(&state_lock_);
        scount = streams_.size();
        for (size_t i = 0; i < streams_.size(); ++i) {
            const auto &st = streams_[i];
            if (!st) continue;
            if (st->hasPendingReqFps) {
                if (!stream_is_still_capture(st.get()) && st->pendingReqFpsGen == cur_fps_gen) {
                    int32_t pfmin = st->pendingReqFpsMin;
                    int32_t pfmax = (st->pendingReqFpsMax >= pfmin) ? st->pendingReqFpsMax : pfmin;
                    if (st->intent == DIJUN_STREAM_INTENT_VIDEO) {
                        if (!has_vid_pending_fps || pfmax > vid_pending_fmax) {
                            has_vid_pending_fps = true;
                            vid_pending_fmin = pfmin;
                            vid_pending_fmax = pfmax;
                        }
                    } else if (!has_prev_pending_fps || pfmax > prev_pending_fmax) {
                        has_prev_pending_fps = true;
                        prev_pending_fmin = pfmin;
                        prev_pending_fmax = pfmax;
                    }
                }
                st->hasPendingReqFps = false;
                st->pendingReqFpsMin = 0;
                st->pendingReqFpsMax = 0;
                st->pendingReqFpsGen = 0ULL;
            }
            if (stream_is_dng_capture(st.get()) || st->hasRawStream) {
                has_raw_dng_stream = true;
            }
            const int32_t norm_fmt = NormalizeStreamingSurfaceFormat(st.get());
            if (norm_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010 ||
                norm_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_P010) {
                has_p010_stream = true;
            }
            if (stream_is_still_capture(st.get())) {
                cw = static_cast<uint32_t>(st->width);
                ch = static_cast<uint32_t>(st->height);
            } else {
                if (st->intent == DIJUN_STREAM_INTENT_VIDEO) {
                    has_video_stream = true;
                }
                const uint32_t sw = (st->width > 0) ? static_cast<uint32_t>(st->width) : 0u;
                const uint32_t sh = (st->height > 0) ? static_cast<uint32_t>(st->height) : 0u;
                if (sw > max_ns_w) max_ns_w = sw;
                if (sh > max_ns_h) max_ns_h = sh;
                const uint64_t area = static_cast<uint64_t>(sw) * static_cast<uint64_t>(sh);
                if (area > max_ns_area) {
                    max_ns_area = area;
                    pw = sw;
                    ph = sh;
                }
            }
        }
        pthread_mutex_unlock(&state_lock_);

        const bool is_video_op_mode =
            (eff_op_mode == OHOS::Camera::OHOS_OP_MODE_VIDEO ||
             eff_op_mode == OHOS::Camera::OHOS_OP_MODE_SLOW_MOTION ||
             eff_op_mode == OHOS::Camera::OHOS_OP_MODE_HIGH_FRAME_RATE ||
             eff_op_mode == OHOS::Camera::OHOS_OP_MODE_VIDEO_MACRO ||
             eff_op_mode == OHOS::Camera::OHOS_OP_MODE_PROFESSIONAL_VIDEO ||
             eff_op_mode == OHOS::Camera::OHOS_OP_MODE_APERTURE_VIDEO ||
             eff_op_mode == OHOS::Camera::OHOS_OP_MODE_CINEMA_VIDEO);

        const bool is_front = (sensor_id_ == 1u || sensor_id_ == 5u);
        if (is_front && (has_video_stream || is_video_op_mode) &&
            (pw > 3840u || ph > 2160u)) {
            pw = 3840u;
            ph = 2160u;
        }
        if (has_video_stream || is_video_op_mode) {
            const bool prev_san = SanitizeVideoDimsForXringIspDaemon(pw, ph);
            (void)SanitizeVideoCaptureDimsForXringIspDaemon(
                cw, ch, prev_san || (eff_op_mode == OHOS::Camera::OHOS_OP_MODE_CINEMA_VIDEO));
        }
        const uint32_t guard_w = (max_ns_w > 0u) ? max_ns_w : pw;
        const uint32_t guard_h = (max_ns_h > 0u) ? max_ns_h : ph;
        /* P0-3: Sync exact HAL-configured (pw, ph) rather than independent (max_ns_w, max_ns_h)
         * so mixed streams (e.g. 1920x1080 + 1088x1088) never request 1920x1088 (-EMSGSIZE). */
        SyncCommittedStreamDims(max_ns_w > 0u ? pw : 0u, max_ns_w > 0u ? ph : 0u);

        uint8_t logged_intent = 1u;
        int32_t logged_fps_min = 0;
        int32_t logged_fps_max = 0;
        if (shared_settings_) {
            struct dijun_cam_settings ssnap{};
            pthread_mutex_t *slk = SettingsLockPtr();
            pthread_mutex_lock(slk);
            shared_settings_->operation_mode = eff_op_mode;
            if (!mode_has_explicit_fps && (has_vid_pending_fps || has_prev_pending_fps)) {
                int32_t sfmin = has_vid_pending_fps ? vid_pending_fmin : prev_pending_fmin;
                int32_t sfmax = has_vid_pending_fps ? vid_pending_fmax : prev_pending_fmax;
                if (sfmax > 240) {
                    sfmax = 240;
                    if (sfmin > 240) sfmin = 240;
                }
                shared_settings_->fps_min = sfmin;
                shared_settings_->fps_max = sfmax;
            }
            shared_settings_->raw_dng_requested = (!is_front && has_raw_dng_stream) ? 1u : 0u;
            shared_settings_->hdr_vivid_enable = (!is_front && has_p010_stream) ? 1u : 0u;
            uint8_t desired_intent = 1u;
            if (eff_op_mode == OHOS::Camera::OHOS_OP_MODE_QUICK_SHOT_PHOTO) {
                /* W42-P1: Keep TEMPLATE_PREVIEW(1) on single-stream CamX sessions; ZSL(5) triggers
                 * ERROR_REQUEST(2) bursts when switching out of NIGHT/PORTRAIT without a ZSL stream. */
                desired_intent = 1u;
            } else if (is_video_op_mode ||
                       (has_video_stream &&
                        eff_op_mode != OHOS::Camera::OHOS_OP_MODE_CAPTURE &&
                        eff_op_mode != OHOS::Camera::OHOS_OP_MODE_PORTRAIT &&
                        eff_op_mode != OHOS::Camera::OHOS_OP_MODE_NIGHT &&
                        eff_op_mode != OHOS::Camera::OHOS_OP_MODE_CAPTURE_MACRO &&
                        eff_op_mode != OHOS::Camera::OHOS_OP_MODE_PROFESSIONAL_PHOTO &&
                        eff_op_mode != OHOS::Camera::OHOS_OP_MODE_HIGH_RES_PHOTO)) {
                desired_intent = 3u; /* TEMPLATE_RECORD */
            }
            shared_settings_->capture_intent = desired_intent;
            const int32_t front_fps_cap = FrontMaxAllowedFps(eff_op_mode, guard_w, guard_h);
            if (is_front && shared_settings_->fps_max > front_fps_cap) {
                shared_settings_->fps_max = front_fps_cap;
                if (shared_settings_->fps_min > front_fps_cap || shared_settings_->fps_min <= 0) {
                    shared_settings_->fps_min = (front_fps_cap > 60) ? front_fps_cap : 30;
                }
            }
            if (desired_intent == 3u) {
                if (!is_front && (pw >= 7680u || ph >= 4320u)) {
                    if (shared_settings_->fps_max > 30 || shared_settings_->fps_max <= 0) {
                        shared_settings_->fps_max = 30;
                    }
                    shared_settings_->fps_min = shared_settings_->fps_max;
                } else {
                    if (!is_front && OHOS::Camera::IsSlowMoOrHfrOpMode(eff_op_mode)) {
                        const int32_t rear_sm_cap = (guard_w <= 1920u && guard_h <= 1080u) ? 240 : 60;
                        if (shared_settings_->fps_max > rear_sm_cap) {
                            shared_settings_->fps_max = rear_sm_cap;
                        } else if (rear_sm_cap >= 120 && shared_settings_->fps_max < 120) {
                            /* b000046-r3 P0-B: Promote stale Photo/50MP fps_max (30/60) to 120fps
                             * when entering 1080p SlowMo so 0x0001 HFR batching is not bypassed. */
                            shared_settings_->fps_max = 120;
                        } else if (shared_settings_->fps_max <= 0) {
                            shared_settings_->fps_max = 60;
                        }
                    } else if (!is_front && shared_settings_->fps_max > 60) {
                        shared_settings_->fps_max = 60;
                    }
                    if (shared_settings_->fps_max >= 24) {
                        shared_settings_->fps_min = shared_settings_->fps_max;
                    } else if (shared_settings_->fps_max > 0 && shared_settings_->fps_min > shared_settings_->fps_max) {
                        shared_settings_->fps_min = shared_settings_->fps_max;
                    }
                }
                if ((sensor_id_ == 0u || sensor_id_ == 3u || sensor_id_ == 4u) &&
                    shared_settings_->fps_max >= 50 && shared_settings_->stab_mode_set == 0u) {
                    shared_settings_->video_stab_mode = 1u;
                    shared_settings_->ois_mode = 1u;
                }
            } else if (!is_front) {
                if (eff_op_mode == OHOS::Camera::OHOS_OP_MODE_NIGHT ||
                    eff_op_mode == OHOS::Camera::OHOS_OP_MODE_LIGHT_PAINTING) {
                    if (shared_settings_->fps_max > 30 || shared_settings_->fps_max <= 0) {
                        shared_settings_->fps_max = 30;
                    }
                    if (shared_settings_->fps_min < 20 || shared_settings_->fps_min > shared_settings_->fps_max) {
                        shared_settings_->fps_min =
                            (shared_settings_->fps_max >= 20) ? 20 : shared_settings_->fps_max;
                    }
                } else if (eff_op_mode == OHOS::Camera::OHOS_OP_MODE_QUICK_SHOT_PHOTO) {
                    if (shared_settings_->fps_max > 30 || shared_settings_->fps_max <= 0) {
                        shared_settings_->fps_max = 30;
                    }
                    if (shared_settings_->fps_min < 24 || shared_settings_->fps_min > shared_settings_->fps_max) {
                        shared_settings_->fps_min =
                            (shared_settings_->fps_max >= 24) ? 24 : shared_settings_->fps_max;
                    }
                } else if (shared_settings_->fps_max > 60) {
                    /* Reset stale SLOW-MO HFR (120/240fps) back to smooth photo preview [24,30] */
                    shared_settings_->fps_max = 30;
                    shared_settings_->fps_min = 24;
                } else if (shared_settings_->fps_max >= 24 && shared_settings_->fps_min < 24) {
                    /* Keep PHOTO/PORTRAIT/PRO auto preview floor >=24fps so indoor AE stays crisp */
                    shared_settings_->fps_min = 24;
                } else if (shared_settings_->fps_max > 0 && shared_settings_->fps_min > shared_settings_->fps_max) {
                    shared_settings_->fps_min =
                        (shared_settings_->fps_max >= 24) ? 24 : shared_settings_->fps_max;
                }
            } else {
                /* Front non-video preview: raise dynamic floor from 15 -> 24 when fps_max >= 24 */
                if (shared_settings_->fps_max >= 24 && shared_settings_->fps_min < 24) {
                    shared_settings_->fps_min = 24;
                }
            }
            ssnap = *shared_settings_;
            if (need_settings_sync) {
                shared_settings_->af_trigger = 0u;
            }
            logged_intent = ssnap.capture_intent;
            logged_fps_min = ssnap.fps_min;
            logged_fps_max = ssnap.fps_max;
            pthread_mutex_unlock(slk);

            if (!DijunInCamFlashController::IsRearFlashSensor(sensor_id_)) {
                DijunInCamFlashController::Instance().ForceOff("commit_non_rear");
            }
            if (need_settings_sync && cam_client_) {
                (void)cam_client_->UpdateSettings(ssnap);
            }
        }

        const uint32_t wire_fmt = (!is_front && has_p010_stream)
                                      ? DIJUN_CAM_WIRE_FMT_P010
                                      : DIJUN_CAM_WIRE_FMT_NV12;
        if (cam_client_) {
            cam_client_->SetAbortFrameWait(false);
        }
        int rc = cam_client_ ? cam_client_->ConfigureStreams(pw, ph, cw, ch, true, wire_fmt) : 0;
        if (rc == 0) {
            pthread_mutex_lock(&state_lock_);
            stream_committed_to_server_ = true;
            pthread_mutex_unlock(&state_lock_);
        }
        uint32_t epipe_streak_now = is_transport_dead_rc(rc) ? (prior_epipe_streak + 1u) : 0u;
        if (rc != 0 && !is_video_single_stream && !is_video_missing_vid_stream &&
            cam_client_ && !cam_client_->was_preempted() &&
            !(device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE))) {
            const bool is_transport_err = is_transport_dead_rc(rc);
            /* Os4AidlHalBackend::ConfigureStreams already performs 1 internal auto-reconnect on
             * transport-dead errors; never loop max_tries=25 on -EPIPE / sidecar crashes here.
             * Non-transport transient errors (e.g. -EIO) retain 1 retry. */
            const int max_tries = is_transport_err ? 0 : 1;
            if (max_tries > 0) {
                CAM_LOGE("CommitStreams transient err=%d -> auto-reconnect retry (max=%d streak=%u)",
                         rc, max_tries, epipe_streak_now);
            } else {
                CAM_LOGE("CommitStreams transport crash circuit-break err=%d streak=%u (no retry storm)",
                         rc, epipe_streak_now);
            }
            for (int rtry = 0; rtry < max_tries && rc != 0; ++rtry) {
                if (cam_client_->was_preempted() ||
                    (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE))) {
                    break;
                }
                EnsureSessionActive(true);
                if (cam_client_->session_id() != 0ULL) {
                    struct dijun_cam_settings rsnap{};
                    if (SnapshotSharedSettings(&rsnap)) {
                        (void)cam_client_->UpdateSettings(rsnap);
                    }
                    rc = cam_client_->ConfigureStreams(pw, ph, cw, ch, true, wire_fmt);
                }
                if (is_transport_dead_rc(rc)) {
                    ++epipe_streak_now;
                    if (epipe_streak_now >= 2u) {
                        CAM_LOGE("CommitStreams transport crash circuit-break err=%d streak=%u (stop retry)",
                                 rc, epipe_streak_now);
                        break;
                    }
                } else if (rc == 0) {
                    epipe_streak_now = 0u;
                }
            }
        }
        pthread_mutex_lock(&state_lock_);
        if (rc == 0) {
            stream_committed_to_server_ = true;
            if (last_epipe_cfg_sig_ == commit_cfg_sig) {
                last_epipe_cfg_valid_ = false;
                last_epipe_cfg_sig_ = 0ULL;
                last_epipe_cfg_ns_ = 0ULL;
                last_epipe_cfg_streak_ = 0u;
                last_epipe_cfg_rc_ = 0;
            }
        } else if (is_transport_dead_rc(rc)) {
            last_epipe_cfg_valid_ = true;
            last_epipe_cfg_sig_ = commit_cfg_sig;
            last_epipe_cfg_ns_ = daemon_monotonic_ns();
            last_epipe_cfg_streak_ = (epipe_streak_now > 8u) ? 8u : (epipe_streak_now ? epipe_streak_now : 1u);
            last_epipe_cfg_rc_ = rc;
        }
        if (is_video_single_stream) {
            const bool same_sig = (last_video_single_valid_ && last_video_single_sig_ == video_single_sig);
            last_video_single_valid_ = true;
            last_video_single_sig_ = video_single_sig;
            last_video_single_commit_ns_ = daemon_monotonic_ns();
            last_video_single_rc_ = rc;
            if (rc != 0) {
                uint32_t next_streak = same_sig ? (video_single_fail_streak_ + 1u) : 1u;
                video_single_fail_streak_ = (next_streak > 8u) ? 8u : next_streak;
            } else {
                video_single_fail_streak_ = 0u;
            }
        }
        pthread_mutex_unlock(&state_lock_);
        CAM_LOGW("CommitStreams sensor=%u mode=%d streams=%zu prev=%ux%u cap=%ux%u p010=%d intent=%u fps=[%d,%d] rc=%d",
                 sensor_id_, mode, scount, pw, ph, cw, ch, (!is_front && has_p010_stream) ? 1 : 0,
                 logged_intent, logged_fps_min, logged_fps_max, rc);
        return rc;
    }

    /* [slot 6: +0x030] V1_0::GetStreamAttributes */
    virtual int32_t GetStreamAttributes(std::vector<uint8_t> &attributes)
    {
        attributes.clear();
        return 0;
    }

    /* [slot 7: +0x038] V1_0::AttachBufferQueue */
    virtual int32_t AttachBufferQueue(int32_t streamId, const sptr<HdiBase> &bufferProducer)
    {
        std::shared_ptr<ActiveStreamState> st;
        pthread_mutex_lock(&state_lock_);
        for (size_t i = 0; i < streams_.size(); ++i) {
            if (streams_[i] && streams_[i]->streamId == streamId) {
                st = streams_[i];
                st->bufferQueue = bufferProducer;
                if (!st->producerClient) {
                    st->producerClient = std::make_shared<OHOS::Camera::DijunBufferProducerClient>();
                }
                break;
            }
        }
        pthread_mutex_unlock(&state_lock_);

        if (!st) {
            CAM_LOGE("AttachBufferQueue missing streamId=%d", streamId);
            return -1;
        }
        bool attached = false;
        int32_t conn_rc = -1;
        if (bufferProducer.GetRefPtr() && st->producerClient) {
            attached = st->producerClient->AttachFromSequenceable(bufferProducer.GetRefPtr());
            if (attached) {
                conn_rc = st->producerClient->Connect();
                pthread_mutex_lock(&state_lock_);
                pthread_cond_broadcast(&prod_cv_);
                pthread_mutex_unlock(&state_lock_);
            }
        } else if (st->producerClient) {
            st->producerClient->Reset();
        }
        CAM_LOGI("AttachBufferQueue streamId=%d has_bq=%d attached=%d connect_rc=%d",
                 streamId, bufferProducer.GetRefPtr() ? 1 : 0, attached ? 1 : 0, conn_rc);
        return 0;
    }

    /* [slot 8: +0x040] V1_0::DetachBufferQueue */
    virtual int32_t DetachBufferQueue(int32_t streamId)
    {
        pthread_mutex_lock(&state_lock_);
        for (size_t i = 0; i < streams_.size(); ++i) {
            if (streams_[i] && streams_[i]->streamId == streamId && streams_[i]->producerClient) {
                streams_[i]->producerClient->MarkClosing();
            }
        }
        pthread_mutex_unlock(&state_lock_);

        SignalAbortTrailing();
        std::vector<int32_t> one_id;
        one_id.push_back(streamId);
        CancelStillJobsForStreams(one_id);
        StopWorkersUsingStreams(one_id);

        std::shared_ptr<OHOS::Camera::DijunBufferProducerClient> det_prod;
        sptr<HdiBase> det_bq;
        bool matched = false;
        pthread_mutex_lock(&state_lock_);
        for (size_t i = 0; i < streams_.size(); ++i) {
            if (streams_[i] && streams_[i]->streamId == streamId) {
                det_prod = streams_[i]->producerClient;
                det_bq = streams_[i]->bufferQueue;
                streams_[i]->bufferQueue = nullptr;
                matched = true;
                break;
            }
        }
        pthread_mutex_unlock(&state_lock_);

        if (matched) {
            if (det_prod) {
                det_prod->Reset(false);
            }
            det_bq = nullptr;
            CAM_LOGI("DetachBufferQueue streamId=%d", streamId);
        }
        return 0;
    }

    /* [slot 9: +0x048] V1_0::Capture */
    virtual int32_t Capture(int32_t captureId, const CaptureInfoLite &info, bool isStreaming)
    {
        if (!cam_client_) {
            return -1;
        }
        if (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE)) {
            return -ENODEV;
        }

        bool effective_streaming = isStreaming;
        if (effective_streaming) {
            bool any_non_still = false;
            bool any_still = false;
            pthread_mutex_lock(&state_lock_);
            for (size_t i = 0; i < info.streamIds_.size(); ++i) {
                auto st = FindStreamLocked(info.streamIds_[i]);
                if (!st) continue;
                if (stream_is_blob_or_still_only(st.get())) {
                    any_still = true;
                } else {
                    any_non_still = true;
                }
            }
            pthread_mutex_unlock(&state_lock_);
            if (!any_non_still && any_still) {
                /* b000044 B44-2 (P1-3): BurstCapture / mode-switch Capture(isStreaming=true)
                 * targeting a still/BLOB (eff_fmt=38) stream MUST NOT enter the 2D streaming
                 * producer loop (where SubmitNv12Frame triggers Bufferqueue Alloc Failed -5).
                 * Redirect cleanly onto the async still worker (1D SubmitBlobBytes). */
                CAM_LOGW("Capture streaming redirected still/BLOB cap=%d sensor=%u streams=%zu -> async still path",
                         captureId, sensor_id_, info.streamIds_.size());
                effective_streaming = false;
            }
        }

        if (effective_streaming) {
            uint32_t pre_max_w = 0u, pre_max_h = 0u;
            bool cap_targets_video = false;
            bool has_other_video_sub = false;
            pthread_mutex_lock(&state_lock_);
            for (size_t i = 0; i < info.streamIds_.size(); ++i) {
                auto st = FindStreamLocked(info.streamIds_[i]);
                if (st && !stream_is_still_capture(st.get())) {
                    if (st->width > 0 && static_cast<uint32_t>(st->width) > pre_max_w) pre_max_w = static_cast<uint32_t>(st->width);
                    if (st->height > 0 && static_cast<uint32_t>(st->height) > pre_max_h) pre_max_h = static_cast<uint32_t>(st->height);
                    if (st->intent == DIJUN_STREAM_INTENT_VIDEO) cap_targets_video = true;
                }
            }
            for (size_t si = 0; si < subs_.size(); ++si) {
                if (subs_[si].captureId == captureId) continue;
                if (subs_[si].is_video_sub) has_other_video_sub = true;
                for (size_t j = 0; j < subs_[si].streams.size(); ++j) {
                    const auto &st = subs_[si].streams[j];
                    if (st && !stream_is_still_capture(st.get())) {
                        if (st->width > 0 && static_cast<uint32_t>(st->width) > pre_max_w) pre_max_w = static_cast<uint32_t>(st->width);
                        if (st->height > 0 && static_cast<uint32_t>(st->height) > pre_max_h) pre_max_h = static_cast<uint32_t>(st->height);
                    }
                }
            }
            pthread_mutex_unlock(&state_lock_);
            if (shared_committed_w_ && shared_committed_h_) {
                pthread_mutex_t *slk = SettingsLockPtr();
                pthread_mutex_lock(slk);
                if (*shared_committed_w_ > pre_max_w) pre_max_w = *shared_committed_w_;
                if (*shared_committed_h_ > pre_max_h) pre_max_h = *shared_committed_h_;
                pthread_mutex_unlock(slk);
            }
            if (shared_settings_ && !info.captureSetting_.empty()) {
                int32_t c_fmin = 0, c_fmax = 0;
                const bool has_cfps = OHOS::Camera::OhosMetadataCodec::ExtractControlFpsRange(
                    info.captureSetting_, c_fmin, c_fmax);
                bool preserve_hfr_fps = false;
                int32_t saved_fmin = 0, saved_fmax = 0;
                if (has_cfps) {
                    struct dijun_cam_settings pre_s{};
                    const bool is_front_pre = (sensor_id_ == 1u || sensor_id_ == 5u);
                    if (SnapshotSharedSettings(&pre_s) &&
                        ShouldPreserveSlowMoHfrFps(
                            is_front_pre, pre_s.operation_mode, pre_max_w, pre_max_h,
                            pre_s.fps_max, c_fmax, cap_targets_video, has_other_video_sub)) {
                        preserve_hfr_fps = true;
                        saved_fmin = pre_s.fps_min;
                        saved_fmax = pre_s.fps_max;
                    }
                }
                ApplyControlSettingsBlob(
                    info.captureSetting_, sensor_id_, shared_settings_, shared_zoom_x100_,
                    SettingsLockPtr(), -1, pre_max_w, pre_max_h);
                EnsureSessionActive();
                struct dijun_cam_settings ssnap{};
                pthread_mutex_t *slk = SettingsLockPtr();
                pthread_mutex_lock(slk);
                if (preserve_hfr_fps &&
                    OHOS::Camera::IsSlowMoOrHfrOpMode(shared_settings_->operation_mode) &&
                    shared_settings_->fps_max < saved_fmax) {
                    shared_settings_->fps_min = saved_fmin;
                    shared_settings_->fps_max = saved_fmax;
                } else if (has_cfps && !preserve_hfr_fps && shared_explicit_fps_gen_) {
                    ++(*shared_explicit_fps_gen_);
                }
                ssnap = *shared_settings_;
                shared_settings_->af_trigger = 0u;
                pthread_mutex_unlock(slk);
                (void)cam_client_->UpdateSettings(ssnap);
            }
            /* R6-6: Single Capture Producer fanout — register subscription cleanly without
             * spawning competing QueueFrameZeroCopy threads across preview & video captures. */
            StopWorkerByCaptureId(captureId);
            StopWorkersUsingStreams(info.streamIds_);

            std::vector<std::shared_ptr<ActiveStreamState>> targets;
            std::vector<int32_t> target_stream_ids;
            bool is_vid = false;
            uint32_t sub_max_w = pre_max_w;
            uint32_t sub_max_h = pre_max_h;
            pthread_mutex_lock(&state_lock_);
            for (size_t i = 0; i < info.streamIds_.size(); ++i) {
                auto st = FindStreamLocked(info.streamIds_[i]);
                if (st) {
                    if (stream_is_blob_or_still_only(st.get())) {
                        CAM_LOGW("Capture streaming skipped still/BLOB stream cap=%d id=%d %dx%d fmt=%d intent=%d",
                                 captureId, st->streamId, st->width, st->height, st->format, st->intent);
                        continue;
                    }
                    targets.push_back(st);
                    target_stream_ids.push_back(st->streamId);
                    if (st->width > 0 && static_cast<uint32_t>(st->width) > sub_max_w) {
                        sub_max_w = static_cast<uint32_t>(st->width);
                    }
                    if (st->height > 0 && static_cast<uint32_t>(st->height) > sub_max_h) {
                        sub_max_h = static_cast<uint32_t>(st->height);
                    }
                    if (st->intent == DIJUN_STREAM_INTENT_VIDEO) {
                        is_vid = true;
                    }
                }
            }
            if (targets.empty()) {
                pthread_mutex_unlock(&state_lock_);
                CAM_LOGE("Capture streaming cap=%d rejected: no active streams", captureId);
                return -ENOENT;
            }

            StreamSubscription sub{};
            sub.captureId = captureId;
            sub.enableShutter = info.enableShutterCallback_;
            sub.streamIds = target_stream_ids;
            sub.streams = targets;
            sub.frame_counts.assign(targets.size(), 0);
            sub.shutter_emitted = false;
            sub.is_video_sub = is_vid;
            subs_.push_back(sub);

            __atomic_store_n(&abort_trailing_, 0, __ATOMIC_RELEASE);
            if (cam_client_) {
                cam_client_->SetAbortFrameWait(false);
            }
            bool need_start = !producer_started_;
            int prc = 0;
            if (need_start) {
                __atomic_store_n(&producer_stop_, 0, __ATOMIC_RELEASE);
                __atomic_store_n(&producer_thread_alive_, 1, __ATOMIC_RELEASE);
                prc = pthread_create(&producer_thread_, nullptr, ProducerThreadEntry, this);
                if (prc == 0) {
                    producer_started_ = true;
                } else {
                    __atomic_store_n(&producer_thread_alive_, 0, __ATOMIC_RELEASE);
                    subs_.pop_back();
                }
            } else {
                pthread_cond_broadcast(&prod_cv_);
            }
            const size_t total_subs_snap = subs_.size();
            pthread_mutex_unlock(&state_lock_);

            if (prc == 0) {
                const bool is_front_cap = (sensor_id_ == 1u || sensor_id_ == 5u);
                if (shared_settings_ && cam_client_) {
                    bool need_vid_lock = false;
                    struct dijun_cam_settings vsnap{};
                    pthread_mutex_t *slk = SettingsLockPtr();
                    pthread_mutex_lock(slk);
                    if (is_vid && shared_settings_->capture_intent != 3u) {
                        shared_settings_->capture_intent = 3u;
                        need_vid_lock = true;
                    }
                    const uint32_t eff_sub_w = sub_max_w > 0u ? sub_max_w : 1920u;
                    const uint32_t eff_sub_h = sub_max_h > 0u ? sub_max_h : 1080u;
                    if (is_front_cap) {
                        const int32_t sub_front_cap = FrontMaxAllowedFps(
                            shared_settings_->operation_mode, eff_sub_w, eff_sub_h);
                        if (shared_settings_->fps_max > sub_front_cap) {
                            shared_settings_->fps_max = sub_front_cap;
                            if (shared_settings_->fps_min > sub_front_cap || shared_settings_->fps_min <= 0) {
                                shared_settings_->fps_min = (sub_front_cap > 60) ? sub_front_cap : 30;
                            }
                            need_vid_lock = true;
                        }
                    } else {
                        const int32_t sub_rear_cap = RearMaxAllowedFps(
                            sensor_id_, shared_settings_->operation_mode, shared_settings_->capture_intent,
                            eff_sub_w, eff_sub_h);
                        if (shared_settings_->fps_max > sub_rear_cap) {
                            const int32_t target_cap = (shared_settings_->capture_intent == 3u) ? sub_rear_cap : 30;
                            shared_settings_->fps_max = target_cap;
                            if (shared_settings_->fps_min > target_cap || shared_settings_->fps_min <= 0) {
                                shared_settings_->fps_min =
                                    (shared_settings_->capture_intent == 3u)
                                        ? target_cap
                                        : ((target_cap >= 15) ? 15 : target_cap);
                            }
                            need_vid_lock = true;
                        }
                    }
                    if (is_vid && shared_settings_->fps_max >= 24 &&
                        shared_settings_->fps_min != shared_settings_->fps_max) {
                        shared_settings_->fps_min = shared_settings_->fps_max;
                        need_vid_lock = true;
                    }
                    vsnap = *shared_settings_;
                    pthread_mutex_unlock(slk);
                    if (need_vid_lock) {
                        EnsureSessionActive();
                        (void)cam_client_->UpdateSettings(vsnap);
                    }
                }
                EmitStreamStarted(op_cb_, captureId, target_stream_ids);
            }
            CAM_LOGW("Capture streaming subscribed cap=%d sensor=%u streams=%zu is_vid=%d total_subs=%zu prc=%d",
                     captureId, sensor_id_, targets.size(), is_vid ? 1 : 0, total_subs_snap, prc);
            return (prc == 0) ? 0 : -EAGAIN;
        }

        /* W43-CAM P0 Root-Cause Fix (isCaptureReady_ synchronous IPC callback inversion deadlock):
         * Non-streaming still capture MUST NOT run CaptureStill() or emit OnCaptureReady/OnCaptureEnded
         * synchronously inside Binder Capture()! camera_service executes `{1077} set capture not ready`
         * (isCaptureReady_ = false) AFTER streamOperator->Capture() returns 0; any OnCaptureReady fired
         * prior to return is permanently overwritten by false -> all subsequent shots fail 7400201!
         * Enqueue the still job onto our dedicated serial async worker thread and immediately return 0. */
        PendingStillJob job{};
        job.captureId = captureId;
        job.enableShutter = info.enableShutterCallback_;
        job.streamIds = info.streamIds_;
        job.ambient_low_light_snap = __atomic_load_n(&ambient_low_light_, __ATOMIC_ACQUIRE);
        job.unlit_exp_us_snap = __atomic_load_n(&unlit_exp_us_, __ATOMIC_ACQUIRE);
        job.unlit_iso_gain_snap = __atomic_load_n(&unlit_iso_gain_, __ATOMIC_ACQUIRE);

        if (shared_settings_) {
            if (!info.captureSetting_.empty()) {
                ApplyControlSettingsBlob(info.captureSetting_, sensor_id_, shared_settings_, shared_zoom_x100_, SettingsLockPtr());
                job.has_settings_update = true;
            }
            pthread_mutex_t *slk = SettingsLockPtr();
            pthread_mutex_lock(slk);
            job.settings_snap = *shared_settings_;
            if (job.has_settings_update) {
                shared_settings_->af_trigger = 0u;
            }
            job.has_settings_snap = true;
            pthread_mutex_unlock(slk);
        }

        pthread_mutex_lock(&state_lock_);
        job.streams.reserve(info.streamIds_.size());
        for (size_t i = 0; i < info.streamIds_.size(); ++i) {
            auto st = FindStreamLocked(info.streamIds_[i]);
            if (st) {
                job.streams.push_back(st);
            }
        }
        pthread_mutex_unlock(&state_lock_);

        if (job.streams.empty()) {
            CAM_LOGE("Capture still cap=%d rejected: no active streams", captureId);
            return -ENOENT;
        }

        job.enqueue_mono_ns = daemon_monotonic_ns();
        size_t qdepth = 0u;
        pthread_mutex_lock(&still_lock_);
        if (__atomic_load_n(&still_worker_stop_, __ATOMIC_ACQUIRE) != 0) {
            pthread_mutex_unlock(&still_lock_);
            return -ECANCELED;
        }
        if (!still_thread_started_) {
            if (pthread_create(&still_thread_, nullptr, StillWorkerThreadEntry, this) != 0) {
                pthread_mutex_unlock(&still_lock_);
                CAM_LOGE("Capture still cap=%d failed to start async still worker", captureId);
                return -EAGAIN;
            }
            still_thread_started_ = true;
        }
        still_queue_.push_back(job);
        qdepth = still_queue_.size();
        pthread_cond_broadcast(&still_cv_);
        pthread_mutex_unlock(&still_lock_);

        CAM_LOGI("Capture still enqueued async cap=%d sensor=%u streams=%zu qdepth=%zu",
                 captureId, sensor_id_, job.streams.size(), qdepth);
        return 0;
    }

    void NotifyProducerWake()
    {
        pthread_mutex_lock(&state_lock_);
        pthread_cond_broadcast(&prod_cv_);
        pthread_mutex_unlock(&state_lock_);
    }

    /* [slot 10: +0x050] V1_0::CancelCapture */
    virtual int32_t CancelCapture(int32_t captureId)
    {
        CAM_LOGI("CancelCapture cap=%d", captureId);
        StreamSubscription removed{};
        bool found = false;

        pthread_mutex_lock(&state_lock_);
        for (size_t i = 0; i < subs_.size(); ++i) {
            if (subs_[i].captureId == captureId) {
                removed = subs_[i];
                subs_.erase(subs_.begin() + static_cast<ptrdiff_t>(i));
                found = true;
                if (subs_.empty()) {
                    pthread_cond_broadcast(&prod_cv_);
                }
                break;
            }
        }

        if (found && removed.is_video_sub &&
            __atomic_load_n(&abort_trailing_, __ATOMIC_ACQUIRE) == 0 &&
            !(device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE))) {
            /* R6-2 + W49F: Abortable +3ms wall wait (+15ms monotonic PTS) so MovieFileOutput::Stop() sees
             * pts > stopTimestamp_ - frameDuration and completes EOS fast without delaying camera switch */
            struct timespec deadline{};
            clock_gettime(CLOCK_MONOTONIC, &deadline);
            deadline.tv_nsec += 3000000L;
            if (deadline.tv_nsec >= 1000000000L) {
                deadline.tv_sec += 1;
                deadline.tv_nsec -= 1000000000L;
            }
            while (__atomic_load_n(&abort_trailing_, __ATOMIC_ACQUIRE) == 0 &&
                   __atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) == 0 &&
                   !(device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE))) {
                int tw = pthread_cond_timedwait(&prod_cv_, &state_lock_, &deadline);
                if (tw == ETIMEDOUT) {
                    break;
                }
            }
            const bool aborted =
                (__atomic_load_n(&abort_trailing_, __ATOMIC_ACQUIRE) != 0) ||
                (__atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) != 0) ||
                (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE));
            if (!aborted && cam_client_) {
                std::vector<std::shared_ptr<ActiveStreamState>> live_vids;
                for (size_t si = 0; si < removed.streams.size(); ++si) {
                    const auto &vst = removed.streams[si];
                    if (vst && vst->intent == DIJUN_STREAM_INTENT_VIDEO &&
                        FindStreamLocked(vst->streamId) != nullptr &&
                        vst->producerClient && vst->producerClient->IsAttached()) {
                        live_vids.push_back(vst);
                    }
                }
                pthread_mutex_unlock(&state_lock_);
                for (size_t vi = 0; vi < live_vids.size(); ++vi) {
                    const uint32_t seq = __atomic_fetch_add(&frame_seq_, 1u, __ATOMIC_RELAXED);
                    const int64_t trail_ts = AllocMonotonicPtsNs(
                        static_cast<int64_t>(daemon_monotonic_ns()), 15000000LL);
                    int trc = DeliverOneNv12Frame(live_vids[vi], seq, false, -1, 0, trail_ts);
                    CAM_LOGI("CancelCapture trailing video frame cap=%d stream=%d pts=%lld rc=%d",
                             captureId, live_vids[vi]->streamId, static_cast<long long>(trail_ts), trc);
                }
                EmitSubEnded(removed);
                StopProducerIfEmptyOrForce(false);
                return 0;
            }
        }
        pthread_mutex_unlock(&state_lock_);

        if (found) {
            EmitSubEnded(removed);
            StopProducerIfEmptyOrForce(false);
            return 0;
        }

        /* Also cancel any queued or in-flight async still capture matching captureId */
        PendingStillJob canceled_still{};
        bool found_queued_still = false;
        bool found_inflight_still = false;
        pthread_mutex_lock(&still_lock_);
        for (size_t i = 0; i < still_queue_.size(); ++i) {
            if (still_queue_[i].captureId == captureId) {
                canceled_still = still_queue_[i];
                still_queue_.erase(still_queue_.begin() + static_cast<ptrdiff_t>(i));
                found_queued_still = true;
                break;
            }
        }
        if (!found_queued_still && inflight_still_cap_id_ == captureId) {
            inflight_still_cancelled_ = true;
            found_inflight_still = true;
            pthread_cond_broadcast(&still_cv_);
        }
        pthread_mutex_unlock(&still_lock_);

        if (found_inflight_still) {
            DijunInCamFlashController::Instance().EndStillPulse("cancel_capture");
        }
        if (found_queued_still) {
            const uint64_t ts = daemon_monotonic_ns();
            if (CallbackSupportsV13(op_cb_, op_cb_minor_ver_)) {
                EmitStreamShutterEnd(op_cb_, canceled_still.captureId, canceled_still.streamIds, ts);
                EmitStreamCaptureReady(op_cb_, canceled_still.captureId, canceled_still.streamIds, ts);
            }
            std::vector<CaptureEndedInfoLite> ended;
            for (size_t k = 0; k < canceled_still.streamIds.size(); ++k) {
                CaptureEndedInfoLite ei{};
                ei.streamId_ = canceled_still.streamIds[k];
                ei.frameCount_ = 0;
                ended.push_back(ei);
            }
            EmitStreamEnded(op_cb_, canceled_still.captureId, ended);
        }
        return 0;
    }

    /* [slot 11: +0x058] V1_0::ChangeToOfflineStream */
    virtual int32_t ChangeToOfflineStream(
        const std::vector<int32_t> &streamIds,
        const sptr<HdiBase> &cb,
        sptr<HdiBase> &offlineOperator)
    {
        (void)streamIds;
        (void)cb;
        offlineOperator = nullptr;
        return 0;
    }

    /* [slot 12: +0x060] HdiBase/V1_0::GetVersion */
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1u;
        minorVer = 5u;
        return 0;
    }

    /* [slot 13: +0x068] IsProxy */
    virtual bool IsProxy() { return false; }

    /* [slot 14: +0x070] GetDesc -> u"ohos.hdi.camera.v1_5.IStreamOperator" */
    virtual const std::u16string GetDesc()
    {
        return u"ohos.hdi.camera.v1_5.IStreamOperator";
    }

    /* [slot 15: +0x078] V1_1::IsStreamsSupported_V1_1 */
    virtual int32_t IsStreamsSupported_V1_1(
        int32_t mode,
        const std::vector<uint8_t> &modeSetting,
        const std::vector<StreamInfoV1_1Lite> &infos,
        int32_t &type)
    {
        std::vector<StreamInfoLite> base;
        base.reserve(infos.size());
        bool has_raw_ext = false;
        for (size_t i = 0; i < infos.size(); ++i) {
            base.push_back(infos[i].base);
            for (size_t ei = 0; ei < infos[i].extendedStreamInfos_.size(); ++ei) {
                if (infos[i].extendedStreamInfos_[ei].type_ == DIJUN_EXT_STREAM_RAW) {
                    has_raw_ext = true;
                }
            }
        }
        return ValidateStreamsSupportInternal(mode, modeSetting, base, has_raw_ext, type);
    }

    /* [slot 16: +0x080] V1_1::CreateStreams_V1_1 */
    virtual int32_t CreateStreams_V1_1(const std::vector<StreamInfoV1_1Lite> &infos)
    {
        for (size_t i = 0; i < infos.size(); ++i) {
            UpsertStream(infos[i].base, &infos[i].extendedStreamInfos_);
        }
        return 0;
    }

    /* [slot 17: +0x088] V1_1::CommitStreams_V1_1 */
    virtual int32_t CommitStreams_V1_1(int32_t mode, const std::vector<uint8_t> &modeSetting)
    {
        return CommitStreams(mode, modeSetting);
    }

    /* [slot 18: +0x090] V1_2::UpdateStreams */
    virtual int32_t UpdateStreams(const std::vector<StreamInfoV1_1Lite> &infos)
    {
        return CreateStreams_V1_1(infos);
    }

    /* [slot 19: +0x098] V1_2::ConfirmCapture */
    virtual int32_t ConfirmCapture(int32_t captureId)
    {
        (void)captureId;
        return 0;
    }

    /* [slot 20: +0x0a0] V1_3::EnableResult */
    virtual int32_t EnableResult(int32_t streamId, const std::vector<uint8_t> &results)
    {
        (void)streamId;
        (void)results;
        return 0;
    }

    /* [slot 21: +0x0a8] V1_3::DisableResult */
    virtual int32_t DisableResult(int32_t streamId, const std::vector<uint8_t> &results)
    {
        (void)streamId;
        (void)results;
        return 0;
    }

    /* [slot 22: +0x0b0] V1_4::ChangeToOfflineStream_V1_4 */
    virtual int32_t ChangeToOfflineStream_V1_4(
        const std::vector<int32_t> &streamIds,
        const sptr<HdiBase> &cb,
        sptr<HdiBase> &offlineOperator)
    {
        return ChangeToOfflineStream(streamIds, cb, offlineOperator);
    }

    /* [slot 23: +0x0b8] V1_5::CreateStreams_V1_5 */
    virtual int32_t CreateStreams_V1_5(const std::vector<StreamInfoV1_5Lite> &infos)
    {
        for (size_t i = 0; i < infos.size(); ++i) {
            const StreamInfoLite &base = infos[i].v1_1.base;
            const bool is_ns = (base.intent_ != DIJUN_STREAM_INTENT_STILL_CAPTURE &&
                                base.encodeType_ != 1 && base.encodeType_ != 5 && base.encodeType_ != 6);
            int32_t rfps[2] = {0, 0};
            const bool has_rfps =
                (is_ns && !infos[i].settings_.empty() &&
                 OHOS::Camera::OhosMetadataCodec::ExtractControlFpsRange(infos[i].settings_, rfps[0], rfps[1]));
            if (shared_settings_ && !infos[i].settings_.empty()) {
                /* Clamp immediate shared_settings_ strictly to the CURRENT active operation_mode
                 * (zero pre-CommitStreams elevation window), while UpsertStream preserves the
                 * stream's explicit requested FPS for CommitStreams(SLOW_MOTION=6/HFR=13) even when
                 * `.115` libcamera_service.z.so skips IsStreamsSupported(). */
                const uint32_t sw = (is_ns && base.width_ > 0) ? static_cast<uint32_t>(base.width_) : 0u;
                const uint32_t sh = (is_ns && base.height_ > 0) ? static_cast<uint32_t>(base.height_) : 0u;
                ApplyControlSettingsBlob(infos[i].settings_, sensor_id_, shared_settings_, shared_zoom_x100_,
                                         SettingsLockPtr(), -1, sw, sh);
            }
            uint64_t req_fps_gen = 0ULL;
            if (has_rfps && shared_explicit_fps_gen_) {
                pthread_mutex_t *slk = SettingsLockPtr();
                pthread_mutex_lock(slk);
                req_fps_gen = *shared_explicit_fps_gen_;
                pthread_mutex_unlock(slk);
            }
            UpsertStream(base, &infos[i].v1_1.extendedStreamInfos_, has_rfps ? rfps : nullptr, req_fps_gen);
        }
        return 0;
    }

#ifdef DIJUN_HOST_UNITTEST
    int32_t last_supported_op_mode() const
    {
        return __atomic_load_n(&last_supported_op_mode_, __ATOMIC_ACQUIRE);
    }

    bool AttachRawProducerForTest(
        int32_t streamId,
        void *raw_tok,
        const OHOS::Camera::DijunParcelOps *raw_ops)
    {
        std::shared_ptr<ActiveStreamState> st;
        std::shared_ptr<OHOS::Camera::DijunBufferProducerClient> raw_prod;
        pthread_mutex_lock(&state_lock_);
        st = FindStreamLocked(streamId);
        if (st && raw_tok && raw_ops) {
            st->hasRawStream = true;
            if (!st->rawProducerClient) {
                st->rawProducerClient = std::make_shared<OHOS::Camera::DijunBufferProducerClient>();
            }
            raw_prod = st->rawProducerClient;
        }
        pthread_mutex_unlock(&state_lock_);
        if (raw_prod && raw_tok && raw_ops) {
            raw_prod->AttachCustomTransport(raw_tok, raw_ops);
        }
        return (st != nullptr);
    }

    bool AttachCustomStreamProducersForTest(
        int32_t streamId,
        void *main_tok,
        const OHOS::Camera::DijunParcelOps *main_ops,
        void *thumb_tok,
        const OHOS::Camera::DijunParcelOps *thumb_ops)
    {
        std::shared_ptr<ActiveStreamState> st;
        std::shared_ptr<OHOS::Camera::DijunBufferProducerClient> main_prod;
        std::shared_ptr<OHOS::Camera::DijunBufferProducerClient> thumb_prod;
        pthread_mutex_lock(&state_lock_);
        st = FindStreamLocked(streamId);
        if (st) {
            if (main_tok && main_ops) {
                if (!st->producerClient) {
                    st->producerClient = std::make_shared<OHOS::Camera::DijunBufferProducerClient>();
                }
                main_prod = st->producerClient;
            }
            if (thumb_tok && thumb_ops) {
                st->hasThumbnailStream = true;
                if (!st->thumbnailProducerClient) {
                    st->thumbnailProducerClient = std::make_shared<OHOS::Camera::DijunBufferProducerClient>();
                }
                thumb_prod = st->thumbnailProducerClient;
            }
        }
        pthread_mutex_unlock(&state_lock_);
        if (main_prod && main_tok && main_ops) {
            main_prod->AttachCustomTransport(main_tok, main_ops);
        }
        if (thumb_prod && thumb_tok && thumb_ops) {
            thumb_prod->AttachCustomTransport(thumb_tok, thumb_ops);
        }
        return st != nullptr;
    }

    int TriggerQuickThumbnailForTest(
        int32_t streamId,
        int32_t captureId,
        int64_t shot_image_id,
        uint32_t main_w,
        uint32_t main_h,
        int32_t data_rotation_deg = 0)
    {
        std::shared_ptr<ActiveStreamState> st;
        pthread_mutex_lock(&state_lock_);
        st = FindStreamLocked(streamId);
        pthread_mutex_unlock(&state_lock_);
        return DeliverQuickThumbnailForStill(st, captureId, shot_image_id, main_w, main_h, data_rotation_deg);
    }
#endif

private:
    static void *StillWorkerThreadEntry(void *arg)
    {
        auto *self = static_cast<DijunStreamOperatorImpl *>(arg);
        if (self) {
            self->RunStillCaptureWorkerLoop();
        }
        return nullptr;
    }

    static uint64_t GetStillAsyncHandoffUs()
    {
        uint64_t us = 3000ULL;
        const char *env_h = getenv("DIJUN_STILL_ASYNC_HANDOFF_US");
        if (env_h && env_h[0]) {
            unsigned long long v = strtoull(env_h, nullptr, 10);
            if (v <= 100000ULL) {
                us = static_cast<uint64_t>(v);
            }
        }
        return us;
    }

    bool IsCurrentStillAbortedLocked() const
    {
        return (__atomic_load_n(&still_worker_stop_, __ATOMIC_ACQUIRE) != 0) ||
               inflight_still_cancelled_ ||
               (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE));
    }

    bool IsCurrentStillAborted()
    {
        pthread_mutex_lock(&still_lock_);
        const bool ab = IsCurrentStillAbortedLocked();
        pthread_mutex_unlock(&still_lock_);
        return ab;
    }

    void WaitUntilMonoNsAbortable(uint64_t target_ns)
    {
        const uint64_t now_ns = daemon_monotonic_ns();
        if (now_ns >= target_ns) {
            return;
        }
        struct timespec dl{};
        dl.tv_sec = static_cast<time_t>(target_ns / 1000000000ULL);
        dl.tv_nsec = static_cast<long>(target_ns % 1000000000ULL);
        pthread_mutex_lock(&still_lock_);
        while (!IsCurrentStillAbortedLocked() && daemon_monotonic_ns() < target_ns) {
            int tw = pthread_cond_timedwait(&still_cv_, &still_lock_, &dl);
            if (tw == ETIMEDOUT) {
                break;
            }
        }
        pthread_mutex_unlock(&still_lock_);
    }

    void UpdatePreviewThumbCache(const uint8_t *nv12_src, uint32_t src_w, uint32_t src_h, uint32_t src_stride = 0u)
    {
        if (!nv12_src || src_w < 64u || src_h < 64u) {
            return;
        }
        uint32_t tw = 512u;
        uint32_t th = static_cast<uint32_t>((static_cast<uint64_t>(src_h) * tw) / src_w) & ~1u;
        if (th > 512u) {
            th = 512u;
            tw = static_cast<uint32_t>((static_cast<uint64_t>(src_w) * th) / src_h) & ~1u;
        }
        if (tw < 64u) tw = 64u;
        if (th < 64u) th = 64u;
        const size_t need = static_cast<size_t>(tw) * th * 3u / 2u;
        std::vector<uint8_t> tmp(need);
        DownsampleNv12(nv12_src, src_w, src_h, tmp.data(), tw, th, src_stride ? src_stride : src_w, tw);
        pthread_mutex_lock(&thumb_cache_lock_);
        thumb_cache_nv12_.swap(tmp);
        thumb_cache_w_ = tw;
        thumb_cache_h_ = th;
        pthread_mutex_unlock(&thumb_cache_lock_);
    }

    void UpdatePreviewThumbCacheFromP010(
        const uint8_t *p010_src,
        uint32_t src_w,
        uint32_t src_h,
        uint32_t src_stride_bytes = 0u)
    {
        if (!p010_src || src_w < 64u || src_h < 64u) {
            return;
        }
        uint32_t tw = 512u;
        uint32_t th = static_cast<uint32_t>((static_cast<uint64_t>(src_h) * tw) / src_w) & ~1u;
        if (th > 512u) {
            th = 512u;
            tw = static_cast<uint32_t>((static_cast<uint64_t>(src_w) * th) / src_h) & ~1u;
        }
        if (tw < 64u) tw = 64u;
        if (th < 64u) th = 64u;
        const size_t nv12_need = static_cast<size_t>(tw) * th * 3u / 2u;
        std::vector<uint8_t> tmp_nv12(nv12_need);
        if (!OHOS::Camera::DijunBufferProducerClient::ConvertP010ToNv12(
                p010_src, src_w, src_h, src_stride_bytes ? src_stride_bytes : (src_w * 2u),
                tmp_nv12.data(), tw, th, tw, false, 0u, nv12_need)) {
            return;
        }
        pthread_mutex_lock(&thumb_cache_lock_);
        thumb_cache_nv12_.swap(tmp_nv12);
        thumb_cache_w_ = tw;
        thumb_cache_h_ = th;
        pthread_mutex_unlock(&thumb_cache_lock_);
    }

    bool CopyPreviewThumbCache(uint32_t dst_w, uint32_t dst_h, std::vector<uint8_t> &out)
    {
        std::vector<uint8_t> snap;
        uint32_t sw = 0u, sh = 0u;
        pthread_mutex_lock(&thumb_cache_lock_);
        if (!thumb_cache_nv12_.empty() && thumb_cache_w_ >= 64u && thumb_cache_h_ >= 64u) {
            snap = thumb_cache_nv12_;
            sw = thumb_cache_w_;
            sh = thumb_cache_h_;
        }
        pthread_mutex_unlock(&thumb_cache_lock_);
        if (snap.empty()) {
            return false;
        }
        const size_t need = static_cast<size_t>(dst_w) * dst_h * 3u / 2u;
        out.resize(need);
        DownsampleNv12(snap.data(), sw, sh, out.data(), dst_w, dst_h);
        return true;
    }

    int DeliverQuickThumbnailForStill(
        const std::shared_ptr<ActiveStreamState> &st,
        int32_t captureId,
        int64_t shot_image_id,
        uint32_t main_w,
        uint32_t main_h,
        int32_t data_rotation_deg = 0)
    {
        if (!st || !st->hasThumbnailStream || !st->thumbnailProducerClient ||
            !st->thumbnailProducerClient->IsAttached()) {
            return 0;
        }
        uint32_t tw = (st->thumbWidth >= 64) ? static_cast<uint32_t>(st->thumbWidth) : 0u;
        uint32_t th = (st->thumbHeight >= 64) ? static_cast<uint32_t>(st->thumbHeight) : 0u;
        if (tw == 0u || th == 0u) {
            const uint32_t ref_w = (main_w >= 64u) ? main_w : 1920u;
            const uint32_t ref_h = (main_h >= 64u) ? main_h : 1440u;
            if (ref_w >= ref_h) {
                tw = 512u;
                th = static_cast<uint32_t>((static_cast<uint64_t>(ref_h) * tw) / ref_w);
            } else {
                th = 512u;
                tw = static_cast<uint32_t>((static_cast<uint64_t>(ref_w) * th) / ref_h);
            }
        }
        if (tw > 1024u) tw = 1024u;
        if (th > 1024u) th = 1024u;
        tw = (tw < 64u) ? 64u : (tw & ~1u);
        th = (th < 64u) ? 64u : (th & ~1u);
        const uint32_t sz = (tw * th * 3u) / 2u;

        std::vector<uint8_t> thumb_nv12;
        bool got_real_thumb = CopyPreviewThumbCache(tw, th, thumb_nv12);
        if (!got_real_thumb) {
            if (cam_client_) {
                int mfd = static_cast<int>(syscall(SYS_memfd_create, "dijun_qthumb", MFD_CLOEXEC));
                int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
                if (mfd >= 0 && efd >= 0 && ftruncate(mfd, static_cast<off_t>(sz)) == 0) {
                    const uint32_t tseq = __atomic_fetch_add(&frame_seq_, 1u, __ATOMIC_RELAXED);
                    int out_dmabuf = -1, out_fence = -1;
                    struct dijun_cam_frame_meta tmeta_in{};
                    int qrc = cam_client_->QueueFrameZeroCopy(
                        tseq, tw, th, sz, mfd, efd, &out_dmabuf, &out_fence, &tmeta_in);
                    daemon_wait_close_fence(out_fence);
                    if (qrc == 0 && out_dmabuf >= 0) {
                        void *p = mmap(nullptr, sz, PROT_READ, MAP_SHARED, out_dmabuf, 0);
                        if (p != MAP_FAILED) {
                            thumb_nv12.resize(sz);
                            memcpy(thumb_nv12.data(), p, sz);
                            munmap(p, sz);
                            got_real_thumb = true;
                        }
                    }
                    if (out_dmabuf >= 0) close(out_dmabuf);
                }
                if (mfd >= 0) close(mfd);
                if (efd >= 0) close(efd);
            }
        }
        if (!got_real_thumb || thumb_nv12.size() < sz) {
            CAM_LOGE("QuickThumbnail skipped cap=%d stream=%d: no live preview/HAL frame (zero-fake-data gate)",
                     captureId, st->streamId);
            return -EIO;
        }
        if ((sensor_id_ == 1u || sensor_id_ == 5u) && shared_settings_) {
            uint8_t mirror_on = 0u;
            if (SettingsLockPtr()) pthread_mutex_lock(SettingsLockPtr());
            mirror_on = shared_settings_->capture_mirror;
            if (SettingsLockPtr()) pthread_mutex_unlock(SettingsLockPtr());
            if (mirror_on != 0u) {
                MirrorNv12HorizontalInPlace(thumb_nv12.data(), tw, th, tw);
            }
        }

        int32_t ds_hint = 0x00230201;
        OHOS::Camera::DijunSurfaceRequestCfg tcfg{};
        tcfg.width = static_cast<int32_t>(tw);
        tcfg.height = static_cast<int32_t>(th);
        tcfg.stride_alignment = 8;
        tcfg.format = (st->thumbFormat > 0 && st->thumbFormat != OHOS::Camera::DIJUN_PIXEL_FMT_BLOB)
                          ? st->thumbFormat
                          : OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_420_SP;
        tcfg.usage = kOhosSurfaceUsageDefault;
        tcfg.timeout_ms = 100;
        tcfg.color_gamut = ColorGamutFromDataspace(st->thumbDataspace ? st->thumbDataspace : st->dataspace, &ds_hint);

        OHOS::Camera::DijunPhotoExtraMeta tmeta{};
        tmeta.valid = true;
        tmeta.capture_id = captureId;
        tmeta.data_size = static_cast<int32_t>(sz);
        tmeta.data_width = static_cast<int32_t>(tw);
        tmeta.data_height = static_cast<int32_t>(th);
        tmeta.data_stride = static_cast<int32_t>(tw);
        tmeta.is_degraded = 1;
        tmeta.image_id = shot_image_id;
        tmeta.deferred_processing_type = 0;
        tmeta.deferred_image_format = 3; /* YUV quick thumbnail */
        tmeta.image_count = 1;
        tmeta.color_space_dataspace = ds_hint;
        tmeta.data_rotation = data_rotation_deg;

        int32_t surf_fmt = tcfg.format;
        int32_t frc = st->thumbnailProducerClient->SubmitNv12Frame(
            tcfg, thumb_nv12.data(), tw, th, tw,
            static_cast<int64_t>(daemon_monotonic_ns()), &surf_fmt, &tmeta);
        CAM_LOGI("QuickThumbnail cap=%d imgId=%lld stream=%d %ux%u fmt=%d surf_fmt=%d flush_rc=%d",
                 captureId, static_cast<long long>(shot_image_id),
                 st->streamId, tw, th, tcfg.format, surf_fmt, frc);
        return frc;
    }

    void ExecuteOneStillJob(const PendingStillJob &job)
    {
        const uint64_t handoff_us = GetStillAsyncHandoffUs();
        const uint64_t start_gate_us = (handoff_us > 1500ULL) ? 1500ULL : handoff_us;
        if (start_gate_us > 0ULL) {
            WaitUntilMonoNsAbortable(job.enqueue_mono_ns + start_gate_us * 1000ULL);
        }

        if (__atomic_load_n(&still_worker_stop_, __ATOMIC_ACQUIRE) != 0 ||
            (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE))) {
            return;
        }

        struct StillCaptureBusyGuard {
            volatile int *counter;
            int *in_qframe;
            volatile int *stop_flag;
            const bool *closed_flag;
            pthread_mutex_t *lk;
            pthread_cond_t *cv;
            StillCaptureBusyGuard(volatile int *c, int *iq, volatile int *sf, const bool *cf,
                                  pthread_mutex_t *l, pthread_cond_t *v)
                : counter(c), in_qframe(iq), stop_flag(sf), closed_flag(cf), lk(l), cv(v)
            {
                pthread_mutex_lock(lk);
                __atomic_add_fetch(counter, 1, __ATOMIC_ACQ_REL);
                /* b000046 P0-NEW-2: Quiesce & drain any in-flight RunSingleProducerLoop
                 * QueueFrameZeroCopy before CaptureStill (especially 50MP 8192x6144 BLOB)
                 * so concurrent preview requests never interleave or race with still capture. */
                const uint64_t wait_dl_ns = daemon_monotonic_ns() + 600000000ULL;
                while (in_qframe && *in_qframe > 0) {
                    if ((stop_flag && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE) != 0) ||
                        (closed_flag && __atomic_load_n(closed_flag, __ATOMIC_ACQUIRE))) {
                        break;
                    }
                    const uint64_t now_ns = daemon_monotonic_ns();
                    if (now_ns >= wait_dl_ns) break;
                    uint64_t slice_ns = wait_dl_ns - now_ns;
                    if (slice_ns > 20000000ULL) slice_ns = 20000000ULL;
                    struct timespec ts{};
                    clock_gettime(CLOCK_MONOTONIC, &ts);
                    const uint64_t tgt_ns = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
                                            static_cast<uint64_t>(ts.tv_nsec) + slice_ns;
                    ts.tv_sec = static_cast<time_t>(tgt_ns / 1000000000ULL);
                    ts.tv_nsec = static_cast<long>(tgt_ns % 1000000000ULL);
                    (void)pthread_cond_timedwait(cv, lk, &ts);
                }
                pthread_mutex_unlock(lk);
            }
            ~StillCaptureBusyGuard()
            {
                pthread_mutex_lock(lk);
                __atomic_sub_fetch(counter, 1, __ATOMIC_ACQ_REL);
                pthread_cond_broadcast(cv);
                pthread_mutex_unlock(lk);
            }
        } busy_guard(&still_capture_active_, &producer_in_queue_frame_, &still_worker_stop_,
                     device_closed_, &state_lock_, &prod_cv_);

        if (job.has_settings_update && cam_client_ && !IsCurrentStillAborted()) {
            EnsureSessionActive();
            (void)cam_client_->UpdateSettings(job.settings_snap);
        }

        EmitStreamStarted(op_cb_, job.captureId, job.streamIds);

        int rc = 0;
        bool shutter_emitted_early = false;
        std::vector<CaptureEndedInfoLite> ended;

        for (size_t i = 0; i < job.streams.size(); ++i) {
            if (IsCurrentStillAborted()) {
                rc = -ECANCELED;
                break;
            }
            const auto &st = job.streams[i];
            if (!st) continue;

            const uint32_t w = (st->width > 0) ? static_cast<uint32_t>(st->width) : 1920u;
            const uint32_t h = (st->height > 0) ? static_cast<uint32_t>(st->height) : 1080u;
            const bool still = stream_is_still_capture(st.get());
            const uint32_t seq = __atomic_fetch_add(&frame_seq_, 1u, __ATOMIC_RELAXED);

            if (still) {
                /* W38-CAM-FLASH-AE + W43-CAM async still: pre-flash / AE converge / safe flash OFF */
                bool want_flash_pulse = false;
                bool is_torch_fill = false;
                const uint8_t fm = job.has_settings_snap ? job.settings_snap.flash_mode : 0u;
                if (DijunInCamFlashController::IsRearFlashSensor(sensor_id_)) {
                    if (fm == 1u) {
                        want_flash_pulse = true;
                    } else if (fm == 2u) {
                        const char *force_auto = getenv("DIJUN_CAM_AUTO_FLASH_FORCE");
                        if (force_auto && force_auto[0] == '1') {
                            want_flash_pulse = true;
                        } else if (force_auto && force_auto[0] == '0') {
                            want_flash_pulse = false;
                        } else {
                            want_flash_pulse = (job.ambient_low_light_snap != 0u) ||
                                               OHOS::Camera::OhosMetadataCodec::IsLowLightAmbient(
                                                   job.unlit_exp_us_snap, job.unlit_iso_gain_snap);
                        }
                    } else if (fm == 3u) {
                        is_torch_fill = DijunInCamFlashController::Instance().IsLit();
                    }
                }

                struct StillFlashPulseGuard {
                    DijunStreamOperatorImpl *owner = nullptr;
                    bool active = false;
                    StillFlashPulseGuard(DijunStreamOperatorImpl *self, bool fire)
                        : owner(self)
                    {
                        if (fire && DijunInCamFlashController::Instance().BeginStillPulse("still_capture") == 0) {
                            active = true;
#ifdef DIJUN_HOST_UNITTEST
                            uint32_t settle_ms = 0u;
#else
                            uint32_t settle_ms = 35u;
#endif
                            const char *env_settle = getenv("DIJUN_CAM_FLASH_SETTLE_MS");
                            if (env_settle && env_settle[0]) {
                                unsigned long sv = strtoul(env_settle, nullptr, 10);
                                settle_ms = (sv > 300UL) ? 300u : static_cast<uint32_t>(sv);
                            }
                            if (settle_ms > 0u && owner) {
                                owner->WaitUntilMonoNsAbortable(
                                    daemon_monotonic_ns() + static_cast<uint64_t>(settle_ms) * 1000000ULL);
                            }
                        }
                    }
                    void EndNow(const char *why)
                    {
                        if (active) {
                            active = false;
                            DijunInCamFlashController::Instance().EndStillPulse(why);
                        }
                    }
                    ~StillFlashPulseGuard()
                    {
                        EndNow("still_capture_done");
                    }
                } flash_guard(this, want_flash_pulse && !IsCurrentStillAborted());

                /* Unique monotonic photoId shared by quick thumbnail and full photo */
                const int64_t shot_image_id = OHOS::Camera::DijunAllocateUniquePhotoImageId(job.captureId);
                const bool is_front_shot = (sensor_id_ == 1u || sensor_id_ == 5u);
                const int32_t raw_shot_rot = NormalizeRotationDeg90(
                    job.has_settings_snap ? job.settings_snap.jpeg_orientation : 90);
                const uint8_t shot_mirror = job.has_settings_snap ? job.settings_snap.capture_mirror : 0u;
                const int32_t shot_rotation_deg =
                    is_front_shot
                        ? ((shot_mirror != 0u && (raw_shot_rot == 90 || raw_shot_rot == 270))
                               ? ((raw_shot_rot + 180) % 360)
                               : raw_shot_rot)
                        : raw_shot_rot;

                /* W43-CAM: Deliver quick thumbnail immediately (<100ms << 1000ms timeout) if attached! */
                if (!IsCurrentStillAborted() && st->hasThumbnailStream &&
                    st->thumbnailProducerClient && st->thumbnailProducerClient->IsAttached()) {
                    (void)DeliverQuickThumbnailForStill(
                        st, job.captureId, shot_image_id, w, h, shot_rotation_deg);
                }

                if (flash_guard.active || is_torch_fill) {
                    struct dijun_cam_frame_meta fstart{};
                    fstart.focus_state = 1u;
                    fstart.flash_mode = fm;
                    fstart.flash_state = 2u;     /* internal 2 -> .115 raw 3u (FLASH_STATE_FLASHING) */
                    fstart.exposure_state = 1u;  /* internal 1 -> .115 raw 4u (EXPOSURE_STATE_SCAN) */
                    fstart.snapshot_duration_ms = 0u;
                    EmitResultBlobSerialized(daemon_monotonic_ns(), fstart);
                }

                uint32_t still_flags = 0u;
                if (flash_guard.active) {
                    still_flags |= DIJUN_STILL_FLAG_FLASH_AE_CONVERGE;
                } else if (is_torch_fill) {
                    still_flags |= (DIJUN_STILL_FLAG_FLASH_TORCH_FILL | DIJUN_STILL_FLAG_FLASH_AE_CONVERGE);
                }

                const bool is_front_still = (sensor_id_ == 1u || sensor_id_ == 5u);
                const bool want_dng = (!is_front_still) && stream_is_dng_capture(st.get());
                if (want_dng) {
                    still_flags |= DIJUN_STILL_FLAG_FORMAT_DNG;
                } else if (job.has_settings_snap && job.settings_snap.operation_mode == 4u &&
                           !flash_guard.active && !is_torch_fill) {
                    still_flags |= DIJUN_STILL_FLAG_NIGHT_MULTIFRAME;
                }

                struct DaemonScopedFd {
                    int fd = -1;
                    explicit DaemonScopedFd(int f = -1) : fd(f) {}
                    ~DaemonScopedFd() { Reset(); }
                    void Reset(int nf = -1)
                    {
                        if (fd >= 0 && fd != nf) close(fd);
                        fd = nf;
                    }
                };

                const bool want_blob = want_dng || (st->encodeType == 3) ||
                                       (st->format == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB);
                if (want_blob) {
                    DaemonScopedFd jpeg_fd_guard;
                    struct dijun_cam_still_resp sresp{};
                    const uint32_t qual = (job.has_settings_snap && job.settings_snap.jpeg_quality > 0u)
                                              ? job.settings_snap.jpeg_quality
                                              : 90u;
                    if (!IsCurrentStillAborted()) {
                        int raw_jfd = -1;
                        rc = cam_client_->CaptureStill(seq, w, h, qual, true, nullptr, &raw_jfd, &sresp, still_flags);
                        jpeg_fd_guard.Reset(raw_jfd);
                    } else {
                        rc = -ECANCELED;
                    }

                    /* Immediately extinguish flash pulse (SGM37864 rc=0) & reset FLASH_STATE_READY */
                    const bool had_flash_pulse = flash_guard.active;
                    flash_guard.EndNow("still_capture_done");
                    {
                        struct dijun_cam_frame_meta fend{};
                        fend.exposure_us = sresp.converged_exposure_us;
                        fend.analog_gain_iso = sresp.converged_iso;
                        fend.mean_luma_y = sresp.converged_mean_y;
                        fend.focus_state = 1u;
                        fend.flash_mode = fm;
                        fend.flash_state = DijunInCamFlashController::IsRearFlashSensor(sensor_id_) ? 1u : 0u;
                        fend.exposure_state = 2u; /* CONVERGED */
                        fend.snapshot_duration_ms = 0u;
                        fend.bayer_cfa_pattern = sresp.bayer_cfa_pattern ? sresp.bayer_cfa_pattern : 3u;
                        const bool is_night_still_job =
                            ((still_flags & DIJUN_STILL_FLAG_NIGHT_MULTIFRAME) != 0u) ||
                            (job.has_settings_snap && job.settings_snap.operation_mode == 4u);
                        if (had_flash_pulse || is_torch_fill || fm != 0u || is_night_still_job) {
                            EmitResultBlobSerialized(daemon_monotonic_ns(), fend);
                        }
                    }

                    if (!IsCurrentStillAborted() && job.enableShutter && !shutter_emitted_early) {
                        EmitStreamShutter(op_cb_, job.captureId, job.streamIds, daemon_monotonic_ns());
                        shutter_emitted_early = true;
                    }

                    if (!IsCurrentStillAborted() && rc == 0 && jpeg_fd_guard.fd >= 0 && sresp.jpeg_bytes > 0u &&
                        st->producerClient && st->producerClient->IsAttached()) {
                        void *jp = mmap(nullptr, sresp.jpeg_bytes, PROT_READ, MAP_SHARED, jpeg_fd_guard.fd, 0);
                        if (jp != MAP_FAILED) {
                            int32_t ds_hint = 0x00230201;
                            const int32_t blob_cap = OHOS::Camera::DijunComputeBlobCapacityBytes(
                                sresp.jpeg_bytes, w, h, 0u);
                            OHOS::Camera::DijunSurfaceRequestCfg cfg{};
                            cfg.width = blob_cap;
                            cfg.height = 1;
                            cfg.stride_alignment = 4096;
                            cfg.format = OHOS::Camera::DIJUN_PIXEL_FMT_BLOB;
                            cfg.usage = kOhosSurfaceUsageDefault;
                            cfg.timeout_ms = 200;
                            cfg.color_gamut = ColorGamutFromDataspace(st->dataspace, &ds_hint);
                            OHOS::Camera::DijunPhotoExtraMeta pmeta{};
                            pmeta.valid = true;
                            pmeta.capture_id = job.captureId;
                            const uint32_t out_meta_w = (sresp.width >= 16u) ? sresp.width : w;
                            const uint32_t out_meta_h = (sresp.height >= 16u) ? sresp.height : h;
                            pmeta.data_size = static_cast<int32_t>(sresp.jpeg_bytes);
                            pmeta.data_width = static_cast<int32_t>(out_meta_w);
                            pmeta.data_height = static_cast<int32_t>(out_meta_h);
                            pmeta.data_stride = static_cast<int32_t>((out_meta_w + 15u) & ~15u);
                            pmeta.is_degraded = 0;
                            pmeta.image_id = shot_image_id;
                            pmeta.deferred_processing_type = 0;
                            pmeta.deferred_image_format = want_dng ? 4 : 1; /* 4=DNG, 1=JPG */
                            pmeta.image_count = 1;
                            pmeta.color_space_dataspace = ds_hint;
                            pmeta.data_rotation = shot_rotation_deg;
                            int32_t flush_rc = st->producerClient->SubmitBlobBytes(
                                cfg,
                                static_cast<const uint8_t *>(jp),
                                sresp.jpeg_bytes,
                                static_cast<int64_t>(daemon_monotonic_ns()),
                                &pmeta);
                            munmap(jp, sresp.jpeg_bytes);
                            CAM_LOGI("StillCapture cap=%d imgId=%lld stream=%d %s %ux%u req=%dx1 bytes=%u exp=%uus iso=%u mean_y=%u night_n=%u flush_rc=%d path=%s",
                                     job.captureId, static_cast<long long>(shot_image_id),
                                     st->streamId, want_dng ? "DNG" : "BLOB", w, h, cfg.width, sresp.jpeg_bytes,
                                     sresp.converged_exposure_us, sresp.converged_iso,
                                     sresp.converged_mean_y, static_cast<unsigned>(sresp.night_merged_frames),
                                     flush_rc, sresp.saved_path);
                            CAM_LOGW("StillCapture done cap=%d stream=%d %s %ux%u bytes=%u req_rot=%d mirror=%u resolved_exif_orient=%d flush_rc=%d",
                                     job.captureId, st->streamId, want_dng ? "DNG" : "BLOB",
                                     w, h, sresp.jpeg_bytes, raw_shot_rot,
                                     static_cast<unsigned>(shot_mirror), shot_rotation_deg, flush_rc);
                            rc = flush_rc;
                        } else {
                            CAM_LOGE("StillCapture mmap jpeg_fd failed errno=%d", errno);
                        }
                    } else {
                        CAM_LOGW("StillCapture skipped cap=%d stream=%d rc=%d bytes=%u has_bq=%d",
                                 job.captureId, st->streamId, rc, sresp.jpeg_bytes,
                                 (st->producerClient && st->producerClient->IsAttached()) ? 1 : 0);
                        CAM_LOGI("StillCapture cap=%d stream=%d rc=%d bytes=%u has_bq=%d path=%s",
                                 job.captureId, st->streamId, rc, sresp.jpeg_bytes,
                                 (st->producerClient && st->producerClient->IsAttached()) ? 1 : 0,
                                 sresp.saved_path);
                    }
                    jpeg_fd_guard.Reset();

                    /* W46-CAM: Paired RAW DNG delivery when ExtendedStreamInfo type_=2 (RAW) is attached */
                    if (!want_dng && !is_front_still && !IsCurrentStillAborted() && rc == 0 &&
                        st->hasRawStream && st->rawProducerClient && st->rawProducerClient->IsAttached()) {
                        const uint32_t rw = (st->rawWidth >= 64) ? static_cast<uint32_t>(st->rawWidth) : w;
                        const uint32_t rh = (st->rawHeight >= 64) ? static_cast<uint32_t>(st->rawHeight) : h;
                        DaemonScopedFd raw_fd_guard;
                        struct dijun_cam_still_resp rresp{};
                        int raw_rfd = -1;
                        int rrc = cam_client_->CaptureStill(
                            seq, rw, rh, 100u, true, nullptr, &raw_rfd, &rresp,
                            (still_flags & ~(DIJUN_STILL_FLAG_FLASH_AE_CONVERGE | DIJUN_STILL_FLAG_NIGHT_MULTIFRAME)) |
                                DIJUN_STILL_FLAG_FORMAT_DNG);
                        raw_fd_guard.Reset(raw_rfd);
                        if (rrc == 0 && raw_fd_guard.fd >= 0 && rresp.jpeg_bytes > 0u) {
                            void *rp = mmap(nullptr, rresp.jpeg_bytes, PROT_READ, MAP_SHARED, raw_fd_guard.fd, 0);
                            if (rp != MAP_FAILED) {
                                int32_t rds_hint = 0x00230201;
                                const int32_t rcap = OHOS::Camera::DijunComputeBlobCapacityBytes(
                                    rresp.jpeg_bytes, rw, rh, 0u);
                                OHOS::Camera::DijunSurfaceRequestCfg rcfg{};
                                rcfg.width = rcap;
                                rcfg.height = 1;
                                rcfg.stride_alignment = 4096;
                                rcfg.format = OHOS::Camera::DIJUN_PIXEL_FMT_BLOB;
                                rcfg.usage = kOhosSurfaceUsageDefault;
                                rcfg.timeout_ms = 200;
                                rcfg.color_gamut = ColorGamutFromDataspace(st->rawDataspace ? st->rawDataspace : st->dataspace, &rds_hint);
                                OHOS::Camera::DijunPhotoExtraMeta rmeta{};
                                rmeta.valid = true;
                                rmeta.capture_id = job.captureId;
                                rmeta.data_size = static_cast<int32_t>(rresp.jpeg_bytes);
                                rmeta.data_width = static_cast<int32_t>(rw);
                                rmeta.data_height = static_cast<int32_t>(rh);
                                rmeta.data_stride = static_cast<int32_t>((rw + 15u) & ~15u);
                                rmeta.is_degraded = 0;
                                rmeta.image_id = shot_image_id;
                                rmeta.deferred_processing_type = 0;
                                rmeta.deferred_image_format = 4; /* DNG */
                                rmeta.image_count = 1;
                                rmeta.color_space_dataspace = rds_hint;
                                rmeta.data_rotation = shot_rotation_deg;
                                int32_t rfrc = st->rawProducerClient->SubmitBlobBytes(
                                    rcfg,
                                    static_cast<const uint8_t *>(rp),
                                    rresp.jpeg_bytes,
                                    static_cast<int64_t>(daemon_monotonic_ns()),
                                    &rmeta);
                                munmap(rp, rresp.jpeg_bytes);
                                CAM_LOGI("StillCaptureRawExt cap=%d imgId=%lld stream=%d DNG %ux%u bytes=%u flush_rc=%d path=%s",
                                         job.captureId, static_cast<long long>(shot_image_id),
                                         st->streamId, rw, rh, rresp.jpeg_bytes, rfrc, rresp.saved_path);
                            }
                        }
                    }
                } else {
                    const bool had_flash_pulse = flash_guard.active;
                    if (!IsCurrentStillAborted()) {
                        rc = DeliverOneNv12Frame(
                            st, seq, true, job.captureId, shot_image_id, 0, shot_rotation_deg);
                    } else {
                        rc = -ECANCELED;
                    }
                    flash_guard.EndNow("still_capture_done");
                    const bool is_night_still_job =
                        ((still_flags & DIJUN_STILL_FLAG_NIGHT_MULTIFRAME) != 0u) ||
                        (job.has_settings_snap && job.settings_snap.operation_mode == 4u);
                    if (had_flash_pulse || is_torch_fill || is_night_still_job) {
                        struct dijun_cam_frame_meta fend{};
                        fend.focus_state = 1u;
                        fend.flash_mode = fm;
                        fend.flash_state = DijunInCamFlashController::IsRearFlashSensor(sensor_id_) ? 1u : 0u;
                        fend.exposure_state = 2u;
                        fend.snapshot_duration_ms = 0u;
                        EmitResultBlobSerialized(daemon_monotonic_ns(), fend);
                    }
                }
            } else {
                rc = DeliverOneNv12Frame(st, seq, true, job.captureId, 0);
            }

            CaptureEndedInfoLite ei{};
            ei.streamId_ = st->streamId;
            ei.frameCount_ = (rc == 0 && !IsCurrentStillAborted()) ? 1 : 0;
            ended.push_back(ei);
        }

        if (ended.empty()) {
            for (size_t k = 0; k < job.streamIds.size(); ++k) {
                CaptureEndedInfoLite ei{};
                ei.streamId_ = job.streamIds[k];
                ei.frameCount_ = 0;
                ended.push_back(ei);
            }
        }

        /* Enforce async handoff floor before OnCaptureReady so fast mocks/non-flash shots NEVER race
         * ahead of camera_service's `{1077} set capture not ready` right after Capture() returns! */
        if (handoff_us > 0ULL && !IsCurrentStillAborted()) {
            WaitUntilMonoNsAbortable(job.enqueue_mono_ns + handoff_us * 1000ULL);
        }

        const bool tearing_down =
            (__atomic_load_n(&still_worker_stop_, __ATOMIC_ACQUIRE) != 0) ||
            (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE));
        const uint64_t end_ts = daemon_monotonic_ns();
        if (!tearing_down) {
            if (job.enableShutter && !shutter_emitted_early) {
                EmitStreamShutter(op_cb_, job.captureId, job.streamIds, end_ts);
            }
            if (CallbackSupportsV13(op_cb_, op_cb_minor_ver_)) {
                EmitStreamShutterEnd(op_cb_, job.captureId, job.streamIds, end_ts);
                EmitStreamCaptureReady(op_cb_, job.captureId, job.streamIds, end_ts);
            }
        }
        EmitStreamEnded(op_cb_, job.captureId, ended);
    }

    void RunStillCaptureWorkerLoop()
    {
        while (true) {
            PendingStillJob job{};
            pthread_mutex_lock(&still_lock_);
            while (still_queue_.empty() && __atomic_load_n(&still_worker_stop_, __ATOMIC_ACQUIRE) == 0) {
                pthread_cond_wait(&still_cv_, &still_lock_);
            }
            if (__atomic_load_n(&still_worker_stop_, __ATOMIC_ACQUIRE) != 0) {
                pthread_mutex_unlock(&still_lock_);
                break;
            }
            job = still_queue_.front();
            still_queue_.pop_front();
            inflight_still_cap_id_ = job.captureId;
            inflight_still_cancelled_ = false;
            inflight_still_is_night_ = (job.has_settings_snap && job.settings_snap.operation_mode == 4u);
            inflight_still_streams_ = job.streamIds;
            pthread_mutex_unlock(&still_lock_);

            ExecuteOneStillJob(job);

            pthread_mutex_lock(&still_lock_);
            inflight_still_cap_id_ = -1;
            inflight_still_cancelled_ = false;
            inflight_still_is_night_ = false;
            inflight_still_streams_.clear();
            pthread_cond_broadcast(&still_cv_);
            pthread_mutex_unlock(&still_lock_);
        }
        DijunInCamFlashController::Instance().EndStillPulse("still_worker_exit");
    }

    static void *ProducerThreadEntry(void *arg)
    {
        auto *op = static_cast<DijunStreamOperatorImpl *>(arg);
        if (op) {
            op->RunSingleProducerLoop();
            pthread_mutex_lock(&op->state_lock_);
            __atomic_store_n(&op->producer_thread_alive_, 0, __ATOMIC_RELEASE);
            pthread_cond_broadcast(&op->prod_cv_);
            pthread_mutex_unlock(&op->state_lock_);
        }
        return nullptr;
    }

    void RunSingleProducerLoop()
    {
        static constexpr size_t kStageRingSlots = 8u;
        int stage_mfds[kStageRingSlots];
        void *stage_maps[kStageRingSlots];
        uint32_t stage_caps[kStageRingSlots];
        for (size_t i = 0u; i < kStageRingSlots; ++i) {
            stage_mfds[i] = -1;
            stage_maps[i] = nullptr;
            stage_caps[i] = 0u;
        }
        int stage_efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        uint32_t loop_idx = 0u;
        uint32_t consec_canceled = 0u;
        uint32_t diag_total_ok_frames = 0u;
        uint32_t diag_win_frames = 0u;
        uint64_t diag_win_start_ns = 0ULL;
        int32_t  diag_last_transform = 0;
        struct StreamLogState {
            int32_t stream_id = -1;
            int32_t last_flush_err = 0;
            uint32_t consec_flush_err = 0u;
            uint32_t unattached_skip_cnt = 0u;
            bool first_attached_logged = false;
        };
        std::vector<StreamLogState> stream_logs;
        auto get_stream_log = [&stream_logs](int32_t sid) -> StreamLogState & {
            for (size_t i = 0; i < stream_logs.size(); ++i) {
                if (stream_logs[i].stream_id == sid) {
                    return stream_logs[i];
                }
            }
            if (stream_logs.size() >= 16u) {
                stream_logs.erase(stream_logs.begin());
            }
            StreamLogState st{};
            st.stream_id = sid;
            stream_logs.push_back(st);
            return stream_logs.back();
        };
        uint64_t attach_wait_sig = 0ULL;
        bool attach_wait_done = false;
        uint64_t attach_wait_us = 500000ULL;
#if defined(DIJUN_HOST_UNITTEST)
        if (const char *aw = getenv("DIJUN_CAM_ATTACH_WAIT_MS")) {
            char *ep = nullptr;
            unsigned long v = strtoul(aw, &ep, 10);
            if (ep != aw && *ep == '\0' && v <= 5000UL) {
                attach_wait_us = static_cast<uint64_t>(v) * 1000ULL;
            }
        }
#endif
        std::vector<uint8_t> scaled_buf;
        std::vector<uint8_t> nv12_downshift_buf;
        std::vector<uint8_t> front_vid_rot_buf;

        /* Wave C1 Pillar 3 (Decision 2B, P0-1 fix): True zero-copy dual-thread HFR dispatcher
         * with BOTH high-speed zero-copy recording thread (DMA-BUF + release fence + optional
         * AI 4x SLMT 240->960fps) AND independent ~30fps throttled async preview thread.
         * Reference-counted 8-slot memfd/DMA-BUF ring guarantees zero tearing, zero TSan race,
         * zero black screen, and fd_delta == 0. */
        struct HfrSlotMeta {
            std::vector<std::shared_ptr<ActiveStreamState>> video_streams;
            std::vector<int32_t> video_cap_ids;
            std::vector<std::shared_ptr<ActiveStreamState>> preview_streams;
            std::vector<int32_t> preview_cap_ids;
            uint32_t width = 0u;
            uint32_t height = 0u;
            uint32_t stride = 0u;
            bool is_p010 = false;
            bool slmt_4x_enabled = false;
            uint32_t native_fps = 120u;
        };
        struct HfrDualLoopCtx {
            DijunStreamOperatorImpl *owner = nullptr;
            uint32_t sensor_id = 0u;
            pthread_mutex_t mu;
            pthread_cond_t slot_cv;
            uint32_t slot_ref[kStageRingSlots];
            bool prev_busy = false;
            HfrSlotMeta slot_meta[kStageRingSlots];
            /* Video worker thread-owned buffers & SLMT 4x interpolator (no lock needed inside video thread) */
            std::vector<uint8_t> vid_scaled_buf;
            std::vector<uint8_t> vid_downshift_buf;
            std::vector<uint8_t> vid_rot_buf;
            std::vector<uint8_t> slmt_prev_frame;
            int64_t slmt_prev_ts_ns = 0LL;
            uint32_t slmt_w = 0u;
            uint32_t slmt_h = 0u;
            uint32_t slmt_stride = 0u;
            bool slmt_has_prev = false;
            DijunSlmt4xInterpolator slmt_interp;
            uint32_t slmt_ai_frames_emitted = 0u;
            /* Preview worker thread-owned buffers (no lock needed inside preview thread) */
            std::vector<uint8_t> prev_scaled_buf;
            std::vector<uint8_t> prev_downshift_buf;

            HfrDualLoopCtx()
            {
                pthread_mutex_init(&mu, nullptr);
                pthread_condattr_t ca;
                pthread_condattr_init(&ca);
                pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
                pthread_cond_init(&slot_cv, &ca);
                pthread_condattr_destroy(&ca);
                memset(slot_ref, 0, sizeof(slot_ref));
            }
            ~HfrDualLoopCtx()
            {
                slmt_interp.Shutdown();
                pthread_cond_destroy(&slot_cv);
                pthread_mutex_destroy(&mu);
            }
            void ReleaseSlotRef(size_t sidx, bool clear_prev_busy)
            {
                pthread_mutex_lock(&mu);
                if (clear_prev_busy) {
                    prev_busy = false;
                }
                if (sidx < kStageRingSlots && slot_ref[sidx] > 0u) {
                    --slot_ref[sidx];
                    if (slot_ref[sidx] == 0u) {
                        pthread_cond_broadcast(&slot_cv);
                    }
                }
                pthread_mutex_unlock(&mu);
            }
            void WaitSlotFree(size_t sidx, volatile int *stop_p)
            {
                pthread_mutex_lock(&mu);
                while (sidx < kStageRingSlots && slot_ref[sidx] > 0u &&
                       (!stop_p || __atomic_load_n(stop_p, __ATOMIC_ACQUIRE) == 0)) {
                    struct timespec ts{};
                    clock_gettime(CLOCK_MONOTONIC, &ts);
                    ts.tv_nsec += 5000000L;
                    if (ts.tv_nsec >= 1000000000L) {
                        ts.tv_sec += 1;
                        ts.tv_nsec -= 1000000000L;
                    }
                    (void)pthread_cond_timedwait(&slot_cv, &mu, &ts);
                }
                pthread_mutex_unlock(&mu);
            }
        };

        auto deliver_streams_from_px = [](
            DijunStreamOperatorImpl *owner,
            uint32_t sensor_id,
            const std::vector<std::shared_ptr<ActiveStreamState>> &streams,
            const std::vector<int32_t> &cap_ids,
            bool is_video_path,
            const uint8_t *src_px,
            size_t src_bytes,
            uint32_t src_w,
            uint32_t src_h,
            uint32_t src_stride,
            bool src_p010,
            int64_t pts_ns,
            std::vector<uint8_t> &downshift_buf,
            std::vector<uint8_t> &scaled_buf_local,
            std::vector<uint8_t> &rot_buf_local) -> bool {
            bool any_delivered = false;
            for (size_t k = 0u; k < streams.size(); ++k) {
                const auto &st = streams[k];
                if (!st || !st->producerClient || !st->producerClient->IsAttached()) continue;
                const uint32_t width = (st->width > 0) ? static_cast<uint32_t>(st->width) : src_w;
                const uint32_t height = (st->height > 0) ? static_cast<uint32_t>(st->height) : src_h;
                const int32_t req_fmt = NormalizeStreamingSurfaceFormat(st.get());
                if (req_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB) continue;
                const bool is_st_p010 =
                    (req_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010 ||
                     req_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_P010);
                const uint8_t *deliver_px = src_px;
                uint32_t deliver_stride = src_stride;
                bool conv_ok = true;
                if (src_p010 && !is_st_p010) {
                    deliver_stride = dijun_cam_align256(width);
                    const size_t need_nv12 =
                        static_cast<size_t>(deliver_stride) *
                        (static_cast<size_t>(height) + static_cast<size_t>(height >> 1));
                    if (downshift_buf.size() < need_nv12) downshift_buf.resize(need_nv12);
                    conv_ok = OHOS::Camera::DijunBufferProducerClient::ConvertP010ToNv12(
                        src_px, src_w, src_h, src_stride,
                        downshift_buf.data(), width, height, deliver_stride,
                        false, src_bytes, need_nv12);
                    deliver_px = downshift_buf.data();
                } else if (width != src_w || height != src_h) {
                    deliver_stride = dijun_cam_align256(src_p010 ? (width * 2u) : width);
                    const size_t need_sub =
                        static_cast<size_t>(deliver_stride) *
                        (static_cast<size_t>(height) + static_cast<size_t>(height >> 1));
                    if (scaled_buf_local.size() < need_sub) scaled_buf_local.resize(need_sub);
                    if (src_p010) {
                        DownsampleP010(src_px, src_w, src_h, scaled_buf_local.data(),
                                       width, height, src_stride, deliver_stride);
                    } else {
                        DownsampleNv12(src_px, src_w, src_h, scaled_buf_local.data(),
                                       width, height, src_stride, deliver_stride);
                    }
                    deliver_px = scaled_buf_local.data();
                }
                if (conv_ok && is_video_path) {
                    (void)ApplyFrontVideo180IfNeeded(
                        sensor_id, true, st->intent,
                        src_p010 && is_st_p010,
                        deliver_px, width, height, deliver_stride, rot_buf_local);
                }
                if (!conv_ok) continue;
                int32_t surf_fmt = req_fmt;
                const int32_t eff_ds =
                    (src_p010 && !is_st_p010 && IsHdrVividDataspace(st->dataspace)) ? 0 : st->dataspace;
                OHOS::Camera::DijunSurfaceRequestCfg cfg{};
                cfg.width = static_cast<int32_t>(width);
                cfg.height = static_cast<int32_t>(height);
                cfg.stride_alignment = 256;
                cfg.format = req_fmt;
                cfg.usage = kOhosSurfaceUsageDefault;
                cfg.timeout_ms = 0;
                cfg.color_gamut = ColorGamutFromDataspace(eff_ds, nullptr, is_st_p010);
                int32_t frc = -EINVAL;
                if (src_p010 && is_st_p010) {
                    frc = st->producerClient->SubmitP010Frame(
                        cfg, deliver_px, width, height, deliver_stride, pts_ns, &surf_fmt, false, nullptr);
                } else {
                    frc = st->producerClient->SubmitNv12Frame(
                        cfg, deliver_px, width, height, deliver_stride, pts_ns, &surf_fmt);
                }
                if (frc == 0) {
                    any_delivered = true;
                }
            }
            if (any_delivered && owner && !cap_ids.empty()) {
                std::vector<StreamSubscription> emit_shutters;
                pthread_mutex_lock(&owner->state_lock_);
                for (size_t ci = 0u; ci < cap_ids.size(); ++ci) {
                    for (size_t k = 0u; k < owner->subs_.size(); ++k) {
                        if (owner->subs_[k].captureId == cap_ids[ci]) {
                            if (owner->subs_[k].enableShutter && !owner->subs_[k].shutter_emitted) {
                                owner->subs_[k].shutter_emitted = true;
                                emit_shutters.push_back(owner->subs_[k]);
                            }
                            for (size_t c = 0u; c < owner->subs_[k].frame_counts.size(); ++c) {
                                owner->subs_[k].frame_counts[c] += 1;
                            }
                            break;
                        }
                    }
                }
                pthread_mutex_unlock(&owner->state_lock_);
                for (size_t si = 0u; si < emit_shutters.size(); ++si) {
                    EmitStreamShutter(owner->op_cb_, emit_shutters[si].captureId,
                                      emit_shutters[si].streamIds, static_cast<uint64_t>(pts_ns));
                }
            }
            return any_delivered;
        };

        auto hfr_video_cb = [deliver_streams_from_px](const struct dijun_dual_frame_packet *pkt, void *ctx) {
            auto *dc = static_cast<HfrDualLoopCtx *>(ctx);
            if (!dc || !pkt) return;
            const size_t sidx = static_cast<size_t>(pkt->frame_number % kStageRingSlots);
            if (pkt->dmabuf_fd < 0 || pkt->byte_size == 0u) {
                dc->ReleaseSlotRef(sidx, false);
                return;
            }
            void *mapped = mmap(nullptr, pkt->byte_size, PROT_READ, MAP_SHARED, pkt->dmabuf_fd, 0);
            if (mapped == MAP_FAILED) {
                dc->ReleaseSlotRef(sidx, false);
                return;
            }
            const HfrSlotMeta &sm = dc->slot_meta[sidx];
            const uint8_t *src_px = static_cast<const uint8_t *>(mapped);
            const size_t need_nv12 =
                static_cast<size_t>(sm.stride) *
                (static_cast<size_t>(sm.height) + static_cast<size_t>(sm.height >> 1));

            if (sm.slmt_4x_enabled && !sm.is_p010 && sm.width >= 16u && sm.height >= 16u &&
                sm.width <= 1920u && sm.height <= 1080u && pkt->byte_size >= need_nv12) {
                if (dc->slmt_w != sm.width || dc->slmt_h != sm.height || dc->slmt_stride != sm.stride) {
                    dc->slmt_has_prev = false;
                    dc->slmt_w = sm.width;
                    dc->slmt_h = sm.height;
                    dc->slmt_stride = sm.stride;
                    const uint32_t nfps = (sm.native_fps > 0u && sm.native_fps <= 240u) ? sm.native_fps : 240u;
                    (void)dc->slmt_interp.Init(sm.width, sm.height, nfps, nullptr, nullptr);
                }
                if (dc->slmt_has_prev && dc->slmt_prev_frame.size() >= need_nv12) {
                    struct SlmtOutCtx {
                        HfrDualLoopCtx *dc;
                        const HfrSlotMeta *sm;
                        const decltype(deliver_streams_from_px) *deliver_fn;
                    } sctx{dc, &sm, &deliver_streams_from_px};
                    auto on_slmt = [](const uint8_t *nv12, size_t bytes,
                                      const struct dijun_slmt_frame_meta *meta, void *c) {
                        auto *sc = static_cast<SlmtOutCtx *>(c);
                        if (!sc || !sc->dc || !sc->sm || !meta) return;
                        (*sc->deliver_fn)(
                            sc->dc->owner, sc->dc->sensor_id,
                            sc->sm->video_streams, sc->sm->video_cap_ids, true,
                            nv12, bytes, sc->sm->width, sc->sm->height, sc->sm->stride,
                            false, meta->timestamp_ns,
                            sc->dc->vid_downshift_buf, sc->dc->vid_scaled_buf, sc->dc->vid_rot_buf);
                        if (meta->ai_interpolated && meta->is_synthesized_frame) {
                            ++sc->dc->slmt_ai_frames_emitted;
                        }
                    };
                    (void)dc->slmt_interp.InterpolatePair(
                        dc->slmt_prev_frame.data(), src_px, sm.stride, need_nv12,
                        dc->slmt_prev_ts_ns, pkt->timestamp_ns, on_slmt, &sctx);
                } else {
                    (void)deliver_streams_from_px(
                        dc->owner, dc->sensor_id, sm.video_streams, sm.video_cap_ids, true,
                        src_px, pkt->byte_size, sm.width, sm.height, sm.stride, false, pkt->timestamp_ns,
                        dc->vid_downshift_buf, dc->vid_scaled_buf, dc->vid_rot_buf);
                }
                if (dc->slmt_prev_frame.size() < need_nv12) dc->slmt_prev_frame.resize(need_nv12);
                memcpy(dc->slmt_prev_frame.data(), src_px, need_nv12);
                dc->slmt_prev_ts_ns = pkt->timestamp_ns;
                dc->slmt_has_prev = true;
            } else {
                (void)deliver_streams_from_px(
                    dc->owner, dc->sensor_id, sm.video_streams, sm.video_cap_ids, true,
                    src_px, pkt->byte_size, sm.width, sm.height, sm.stride, sm.is_p010, pkt->timestamp_ns,
                    dc->vid_downshift_buf, dc->vid_scaled_buf, dc->vid_rot_buf);
            }
            munmap(mapped, pkt->byte_size);
            dc->ReleaseSlotRef(sidx, false);
        };

        auto hfr_preview_cb = [deliver_streams_from_px](const struct dijun_dual_frame_packet *pkt, void *ctx) {
            auto *dc = static_cast<HfrDualLoopCtx *>(ctx);
            if (!dc || !pkt) return;
            const size_t sidx = static_cast<size_t>(pkt->frame_number % kStageRingSlots);
            if (pkt->dmabuf_fd < 0 || pkt->byte_size == 0u) {
                dc->ReleaseSlotRef(sidx, true);
                return;
            }
            void *mapped = mmap(nullptr, pkt->byte_size, PROT_READ, MAP_SHARED, pkt->dmabuf_fd, 0);
            if (mapped == MAP_FAILED) {
                dc->ReleaseSlotRef(sidx, true);
                return;
            }
            const HfrSlotMeta &sm = dc->slot_meta[sidx];
            std::vector<uint8_t> dummy_rot;
            (void)deliver_streams_from_px(
                dc->owner, dc->sensor_id, sm.preview_streams, sm.preview_cap_ids, false,
                static_cast<const uint8_t *>(mapped), pkt->byte_size,
                sm.width, sm.height, sm.stride, sm.is_p010, pkt->timestamp_ns,
                dc->prev_downshift_buf, dc->prev_scaled_buf, dummy_rot);
            munmap(mapped, pkt->byte_size);
            dc->ReleaseSlotRef(sidx, true);
        };

        /* Bridge lambdas with capture -> static trampolines via HfrDualLoopCtx wrapper */
        struct HfrCbBridge {
            HfrDualLoopCtx *ctx;
            decltype(hfr_video_cb) *vid_fn;
            decltype(hfr_preview_cb) *prev_fn;
        };
        HfrDualLoopCtx hfr_dual_ctx;
        hfr_dual_ctx.owner = this;
        hfr_dual_ctx.sensor_id = sensor_id_;
        HfrCbBridge hfr_bridge{&hfr_dual_ctx, &hfr_video_cb, &hfr_preview_cb};
        auto hfr_video_trampoline = [](const struct dijun_dual_frame_packet *pkt, void *arg) {
            auto *b = static_cast<HfrCbBridge *>(arg);
            if (b && b->vid_fn) (*b->vid_fn)(pkt, b->ctx);
        };
        auto hfr_preview_trampoline = [](const struct dijun_dual_frame_packet *pkt, void *arg) {
            auto *b = static_cast<HfrCbBridge *>(arg);
            if (b && b->prev_fn) (*b->prev_fn)(pkt, b->ctx);
        };
        DijunDualThreadFrameDispatcher hfr_dual_disp;
        bool hfr_dual_active = false;
        uint64_t hfr_last_preview_push_ns = 0ULL;
        uint32_t hfr_pkt_seq = 0u;

        while (__atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) == 0 &&
               cam_client_ && !cam_client_->was_preempted()) {
            const uint64_t t0_ns = daemon_monotonic_ns();
            std::vector<StreamSubscription> snap_subs;
            uint32_t max_w = 0u;
            uint32_t max_h = 0u;
            int32_t cfg_fps_max = 30;

            struct dijun_cam_settings loop_ssnap{};
            const bool has_loop_s = SnapshotSharedSettings(&loop_ssnap);
            if (has_loop_s && loop_ssnap.fps_max > 0) {
                cfg_fps_max = loop_ssnap.fps_max;
            }
            pthread_mutex_lock(&state_lock_);
            snap_subs = subs_;
            std::vector<FrontFaceStreamDesc> snap_session_streams;
            snap_session_streams.reserve(streams_.size());
            for (size_t i = 0; i < streams_.size(); ++i) {
                const auto &sst = streams_[i];
                if (!sst) continue;
                const int32_t sfmt = NormalizeStreamingSurfaceFormat(sst.get());
                const bool s_blob_or_still =
                    stream_is_blob_or_still_only(sst.get()) ||
                    (sfmt == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB);
                snap_session_streams.push_back(FrontFaceStreamDesc{
                    sst->streamId,
                    (sst->width > 0) ? static_cast<uint32_t>(sst->width) : 0u,
                    (sst->height > 0) ? static_cast<uint32_t>(sst->height) : 0u,
                    sst->intent,
                    s_blob_or_still
                });
            }
            bool any_sub_p010 = false;
            uint64_t max_sub_area = 0ULL;
            for (size_t si = 0; si < snap_subs.size(); ++si) {
                for (size_t j = 0; j < snap_subs[si].streams.size(); ++j) {
                    const auto &st = snap_subs[si].streams[j];
                    if (!st || stream_is_blob_or_still_only(st.get())) continue;
                    const int32_t nfmt = NormalizeStreamingSurfaceFormat(st.get());
                    if (nfmt == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB) continue;
                    const uint32_t sw = (st->width > 0) ? static_cast<uint32_t>(st->width) : 1920u;
                    const uint32_t sh = (st->height > 0) ? static_cast<uint32_t>(st->height) : 1080u;
                    const uint64_t area = static_cast<uint64_t>(sw) * static_cast<uint64_t>(sh);
                    if (area > max_sub_area) {
                        max_sub_area = area;
                        max_w = sw;
                        max_h = sh;
                    }
                    if (nfmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010 ||
                        nfmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_P010) {
                        any_sub_p010 = true;
                    }
                }
            }
            pthread_mutex_unlock(&state_lock_);

            if (snap_subs.empty() || __atomic_load_n(&still_capture_active_, __ATOMIC_ACQUIRE) > 0) {
                if (snap_subs.empty()) {
                    attach_wait_sig = 0ULL;
                    attach_wait_done = false;
                    stream_logs.clear();
                }
                WaitProducerPacingUs(4000ULL);
                continue;
            }
            if (shared_committed_w_ && shared_committed_h_) {
                pthread_mutex_t *slk = SettingsLockPtr();
                pthread_mutex_lock(slk);
                const uint32_t cw = *shared_committed_w_;
                const uint32_t ch = *shared_committed_h_;
                pthread_mutex_unlock(slk);
                if (cw >= 2u && ch >= 2u) {
                    max_w = cw;
                    max_h = ch;
                }
            }
            if (max_w == 0u) max_w = 1920u;
            if (max_h == 0u) max_h = 1080u;
            if ((max_w & 1u) != 0u) max_w &= ~1u;
            if ((max_h & 1u) != 0u) max_h &= ~1u;
            if (max_w < 2u) max_w = 2u;
            if (max_h < 2u) max_h = 2u;
            bool any_video_sub_loop = (has_loop_s && loop_ssnap.capture_intent == 3u);
            for (size_t si = 0; !any_video_sub_loop && si < snap_subs.size(); ++si) {
                if (snap_subs[si].is_video_sub) {
                    any_video_sub_loop = true;
                }
            }
            if (any_video_sub_loop) {
                (void)SanitizeVideoDimsForXringIspDaemon(max_w, max_h);
            }
            if (sensor_id_ == 1u || sensor_id_ == 5u) {
                const int32_t loop_front_cap = FrontMaxAllowedFps(
                    has_loop_s ? loop_ssnap.operation_mode : 0u, max_w, max_h);
                if (cfg_fps_max > loop_front_cap) {
                    cfg_fps_max = loop_front_cap;
                }
            } else if (has_loop_s) {
                const int32_t loop_rear_cap = RearMaxAllowedFps(
                    sensor_id_, loop_ssnap.operation_mode, loop_ssnap.capture_intent, max_w, max_h);
                if (cfg_fps_max > loop_rear_cap) {
                    cfg_fps_max = (loop_ssnap.capture_intent == 3u) ? loop_rear_cap : 30;
                }
            }
            const bool master_is_p010 =
                (sensor_id_ != 1u && sensor_id_ != 5u) &&
                (any_sub_p010 || (has_loop_s && loop_ssnap.hdr_vivid_enable != 0u));
            const uint32_t stage_stride = dijun_cam_align256(master_is_p010 ? (max_w * 2u) : max_w);
            const uint32_t max_sz = (stage_stride * max_h * 3u) / 2u;

            bool has_preview_sub_pre = false;
            bool has_video_sub_pre = false;
            for (size_t si = 0; si < snap_subs.size(); ++si) {
                if (snap_subs[si].is_video_sub) has_video_sub_pre = true;
                else has_preview_sub_pre = true;
            }
            const bool want_hfr_dual_now = (cfg_fps_max >= 100 && has_video_sub_pre && has_preview_sub_pre);
            const size_t ring_slot = want_hfr_dual_now
                                         ? static_cast<size_t>(hfr_pkt_seq % kStageRingSlots)
                                         : 0u;
            if (hfr_dual_active) {
                hfr_dual_ctx.WaitSlotFree(ring_slot, &producer_stop_);
                if (__atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) != 0) break;
            }

            if (stage_mfds[ring_slot] < 0 || stage_caps[ring_slot] < max_sz || !stage_maps[ring_slot]) {
                if (stage_maps[ring_slot] && stage_caps[ring_slot] > 0u) {
                    munmap(stage_maps[ring_slot], stage_caps[ring_slot]);
                    stage_maps[ring_slot] = nullptr;
                }
                if (stage_mfds[ring_slot] >= 0) {
                    close(stage_mfds[ring_slot]);
                    stage_mfds[ring_slot] = -1;
                }
                stage_mfds[ring_slot] = static_cast<int>(syscall(SYS_memfd_create, "dijun_hdi_stream", MFD_CLOEXEC));
                if (stage_mfds[ring_slot] >= 0 && ftruncate(stage_mfds[ring_slot], static_cast<off_t>(max_sz)) == 0) {
                    stage_maps[ring_slot] = mmap(nullptr, max_sz, PROT_READ, MAP_SHARED, stage_mfds[ring_slot], 0);
                    if (stage_maps[ring_slot] == MAP_FAILED) {
                        stage_maps[ring_slot] = nullptr;
                    }
                }
                if (!stage_maps[ring_slot] && stage_mfds[ring_slot] >= 0) {
                    close(stage_mfds[ring_slot]);
                    stage_mfds[ring_slot] = -1;
                }
                stage_caps[ring_slot] = stage_maps[ring_slot] ? max_sz : 0u;
            }
            int cur_stage_mfd = stage_mfds[ring_slot];
            void *cur_stage_map = stage_maps[ring_slot];
            if (cur_stage_mfd < 0 || stage_efd < 0 || !cur_stage_map) {
                WaitProducerPacingUs(5000ULL);
                continue;
            }

            /* Track active stream-set signature before queuing so that once the 1st warm-up
             * frame and initial attach wait complete without any attached surface (e.g., Camera.hap
             * first-launch onboarding guide), ProducerLoop parks cleanly on prod_cv_ instead of
             * spinning hundreds of discarded defer-unattached frames through ISP/IPC, and wakes
             * immediately (<1 ms) when AttachBufferQueue attaches the viewfinder surface. */
            {
                uint64_t sig = 1469598103934665603ULL ^ static_cast<uint64_t>(snap_subs.size());
                for (size_t si = 0; si < snap_subs.size(); ++si) {
                    sig = (sig ^ static_cast<uint32_t>(snap_subs[si].captureId)) * 1099511628211ULL;
                    for (size_t j = 0; j < snap_subs[si].streams.size(); ++j) {
                        const int32_t sid = snap_subs[si].streams[j] ? snap_subs[si].streams[j]->streamId : -1;
                        sig = (sig ^ static_cast<uint32_t>(sid)) * 1099511628211ULL;
                    }
                }
                if (sig == 0ULL) {
                    sig = 1ULL;
                }
                if (sig != attach_wait_sig) {
                    attach_wait_sig = sig;
                    attach_wait_done = false;
                }
                if (attach_wait_done && attach_wait_us > 0ULL && !HasAnyAttachedSubStream(snap_subs)) {
                    (void)WaitForAnyAttachedStreamUs(100000ULL);
                    continue;
                }
            }

            uint64_t one = 1ULL;
            (void)write(stage_efd, &one, sizeof(one));

            pthread_mutex_lock(&state_lock_);
            if (__atomic_load_n(&still_capture_active_, __ATOMIC_ACQUIRE) > 0) {
                pthread_mutex_unlock(&state_lock_);
                WaitProducerPacingUs(4000ULL);
                continue;
            }
            ++producer_in_queue_frame_;
            pthread_mutex_unlock(&state_lock_);

            const uint32_t seq = __atomic_fetch_add(&frame_seq_, 1u, __ATOMIC_RELAXED);
            int out_dmabuf = -1, out_fence = -1;
            struct dijun_cam_frame_meta meta{};
            int qrc = cam_client_->QueueFrameZeroCopy(
                seq, max_w, max_h, max_sz, cur_stage_mfd, stage_efd, &out_dmabuf, &out_fence, &meta, stage_stride);

            pthread_mutex_lock(&state_lock_);
            if (producer_in_queue_frame_ > 0) --producer_in_queue_frame_;
            pthread_cond_broadcast(&prod_cv_);
            pthread_mutex_unlock(&state_lock_);
            if (!want_hfr_dual_now || qrc != 0) {
                daemon_wait_close_fence(out_fence);
                out_fence = -1;
            }
            if (out_dmabuf >= 0) {
                close(out_dmabuf);
                out_dmabuf = -1;
            }

            bool any_ok = false;
            bool all_backpressure = true;
            bool had_attached_stream = false;

            /* R4P8-C1: ServerCore already drops genuinely cross-generation stale frames (-ECANCELED)
             * and serves smooth digital relay frames during physical lens transitions (qrc == 0).
             * Never discard valid completed frames on the client side, preventing Bufferqueue starvation. */

            if (qrc == 0) {
                consec_canceled = 0u;
                any_ok = true;
                UpdateAmbientMeteringFromFrame(meta);
                /* Wait for initial BufferProducer attach AFTER QueueFrameZeroCopy so ISP/sensor
                 * cold-start warm-up (~140-270 ms) overlaps with AttachBufferQueue instead of
                 * delaying the first preview frame. */
                if (!attach_wait_done && !HasAnyAttachedSubStream(snap_subs)) {
                    const bool woke = (attach_wait_us > 0ULL) && WaitForAnyAttachedStreamUs(attach_wait_us);
                    attach_wait_done = true;
                    if (woke) {
                        if (out_fence >= 0) {
                            daemon_wait_close_fence(out_fence);
                            out_fence = -1;
                        }
                        if (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE)) {
                            break;
                        }
                        continue;
                    }
                    if (attach_wait_us > 0ULL) {
                        CAM_LOGW("ProducerLoop initial attach wait timed out wait_ms=%u cap=%d subs=%zu",
                                 static_cast<unsigned>(attach_wait_us / 1000ULL),
                                 snap_subs[0].captureId, snap_subs.size());
                    }
                }
                const int64_t pts_min_delta = (cfg_fps_max >= 100) ? 500000LL : 1000000LL;
                const int64_t frame_pts_ns =
                    AllocMonotonicPtsNs(static_cast<int64_t>(meta.sensor_timestamp_ns), pts_min_delta);
                const uint8_t *src_px = static_cast<const uint8_t *>(cur_stage_map);
                const uint32_t thumb_mask =
                    (cfg_fps_max >= 100) ? 31u : ((cfg_fps_max >= 50) ? 15u : 1u);
                if (loop_idx == 0u || (loop_idx & thumb_mask) == 0u) {
                    if (master_is_p010) {
                        UpdatePreviewThumbCacheFromP010(src_px, max_w, max_h, stage_stride);
                    } else {
                        UpdatePreviewThumbCache(src_px, max_w, max_h, stage_stride);
                    }
                }
                std::vector<int32_t> shutter_caps;

                /* Wave C1 Pillar 3 (P0-1 fixed): Activate BOTH zero-copy video thread AND
                 * ~30fps throttled async preview thread during >=100fps dual-stream HFR recording,
                 * passing valid DMA-BUF FD (`cur_stage_mfd >= 0`) and release fence (`out_fence`). */
                if (want_hfr_dual_now && !hfr_dual_active) {
                    struct dijun_dual_dispatcher_cfg dcfg{};
                    dijun_dual_dispatcher_cfg_init(&dcfg);
                    dcfg.enable_video_thread = true;
                    dcfg.enable_preview_thread = true;
                    dcfg.preview_min_interval_ns = DIJUN_HFR_PREVIEW_THROTTLE_NS;
                    dcfg.on_video_frame = hfr_video_trampoline;
                    dcfg.on_video_ctx = &hfr_bridge;
                    dcfg.on_preview_frame = hfr_preview_trampoline;
                    dcfg.on_preview_ctx = &hfr_bridge;
                    if (hfr_dual_disp.Start(&dcfg) == 0) {
                        hfr_dual_active = true;
                        hfr_last_preview_push_ns = 0ULL;
                        CAM_LOGW("WaveC1 HFR dual-thread dispatcher started (video=%dfps zero-copy + async_preview=30fps)",
                                 cfg_fps_max);
                    }
                } else if (!want_hfr_dual_now && hfr_dual_active) {
                    hfr_dual_disp.Stop();
                    struct dijun_dual_dispatcher_stats dst{};
                    hfr_dual_disp.GetStats(&dst);
                    pthread_mutex_lock(&state_lock_);
                    last_hfr_dual_stats_ = dst;
                    last_hfr_slmt_ai_frames_ = hfr_dual_ctx.slmt_ai_frames_emitted;
                    pthread_mutex_unlock(&state_lock_);
                    hfr_dual_active = false;
                }

                bool hfr_dual_dispatched_ok = false;
                if (hfr_dual_active) {
                    std::vector<std::shared_ptr<ActiveStreamState>> vstreams;
                    std::vector<int32_t> vcaps;
                    std::vector<std::shared_ptr<ActiveStreamState>> pstreams;
                    std::vector<int32_t> pcaps;
                    for (size_t si = 0; si < snap_subs.size(); ++si) {
                        bool sub_has_att = false;
                        for (size_t j = 0; j < snap_subs[si].streams.size(); ++j) {
                            const auto &st = snap_subs[si].streams[j];
                            if (!st || stream_is_blob_or_still_only(st.get()) ||
                                NormalizeStreamingSurfaceFormat(st.get()) == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB) {
                                continue;
                            }
                            if (st->producerClient && st->producerClient->IsAttached()) {
                                sub_has_att = true;
                                if (snap_subs[si].is_video_sub) {
                                    vstreams.push_back(st);
                                } else {
                                    pstreams.push_back(st);
                                }
                            }
                        }
                        if (sub_has_att) {
                            if (snap_subs[si].is_video_sub) vcaps.push_back(snap_subs[si].captureId);
                            else pcaps.push_back(snap_subs[si].captureId);
                        }
                    }

                    const bool need_vid = !vstreams.empty();
                    const uint64_t now_ns_hfr = daemon_monotonic_ns();
                    bool need_prev = false;
                    if (!pstreams.empty()) {
                        pthread_mutex_lock(&hfr_dual_ctx.mu);
                        const bool p_idle = !hfr_dual_ctx.prev_busy;
                        pthread_mutex_unlock(&hfr_dual_ctx.mu);
                        if (p_idle &&
                            (hfr_last_preview_push_ns == 0ULL ||
                             (now_ns_hfr > hfr_last_preview_push_ns &&
                              (now_ns_hfr - hfr_last_preview_push_ns) >= DIJUN_HFR_PREVIEW_THROTTLE_NS))) {
                            need_prev = true;
                        }
                    }

                    if (need_vid || need_prev) {
                        HfrSlotMeta &sm = hfr_dual_ctx.slot_meta[ring_slot];
                        sm.video_streams = std::move(vstreams);
                        sm.video_cap_ids = std::move(vcaps);
                        sm.preview_streams = std::move(pstreams);
                        sm.preview_cap_ids = std::move(pcaps);
                        sm.width = max_w;
                        sm.height = max_h;
                        sm.stride = stage_stride;
                        sm.is_p010 = master_is_p010;
                        sm.slmt_4x_enabled = (has_loop_s && loop_ssnap.hfr_slmt_mode == 3u);
                        sm.native_fps = (cfg_fps_max >= 200) ? 240u : 120u;

                        pthread_mutex_lock(&hfr_dual_ctx.mu);
                        hfr_dual_ctx.slot_ref[ring_slot] = (need_vid ? 1u : 0u) + (need_prev ? 1u : 0u);
                        if (need_prev) hfr_dual_ctx.prev_busy = true;
                        pthread_mutex_unlock(&hfr_dual_ctx.mu);

                        struct dijun_dual_dispatcher_stats st_before{};
                        hfr_dual_disp.GetStats(&st_before);

                        struct dijun_dual_frame_packet pkt{};
                        pkt.frame_number = hfr_pkt_seq;
                        pkt.width = max_w;
                        pkt.height = max_h;
                        pkt.stride = stage_stride;
                        pkt.byte_size = max_sz;
                        pkt.timestamp_ns = frame_pts_ns;
                        pkt.dmabuf_fd = cur_stage_mfd;
                        pkt.release_fence_fd = out_fence;
                        pkt.ai_interpolated = sm.slmt_4x_enabled;
                        pkt.native_sensor_fps = sm.native_fps;
                        pkt.effective_output_fps = sm.slmt_4x_enabled ? (sm.native_fps * DIJUN_SLMT_INTERP_FACTOR) : sm.native_fps;

                        int sub_rc = hfr_dual_disp.SubmitFrame(&pkt, need_vid, need_prev);
                        for (int rtry = 0; rtry < 10 && sub_rc == -EAGAIN && need_vid; ++rtry) {
                            usleep(1000u);
                            sub_rc = hfr_dual_disp.SubmitFrame(&pkt, true, false);
                        }

                        struct dijun_dual_dispatcher_stats st_after{};
                        hfr_dual_disp.GetStats(&st_after);
                        if (need_vid && sub_rc != 0) {
                            hfr_dual_ctx.ReleaseSlotRef(ring_slot, false);
                        }
                        if (need_prev) {
                            if (st_after.preview_enqueued > st_before.preview_enqueued) {
                                hfr_last_preview_push_ns = now_ns_hfr;
                            } else {
                                /* Throttled inside dispatcher: release preview slot_ref cleanly */
                                hfr_dual_ctx.ReleaseSlotRef(ring_slot, true);
                            }
                        }

                        if (out_fence >= 0) {
                            /* Dispatcher independently duped out_fence for queued threads; close caller copy */
                            close(out_fence);
                            out_fence = -1;
                        }

                        if (sub_rc == 0) {
                            ++hfr_pkt_seq;
                            hfr_dual_dispatched_ok = true;
                            had_attached_stream = true;
                            all_backpressure = false;
                        }
                    } else if (!vstreams.empty() || !pstreams.empty()) {
                        had_attached_stream = true;
                    }
                }
                if (out_fence >= 0) {
                    daemon_wait_close_fence(out_fence);
                    out_fence = -1;
                }

                for (size_t si = 0; !hfr_dual_dispatched_ok && si < snap_subs.size(); ++si) {
                    if (__atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) != 0) break;
                    StreamSubscription &sub = snap_subs[si];
                    bool sub_delivered_any = false;
                    for (size_t j = 0; j < sub.streams.size(); ++j) {
                        if (__atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) != 0) break;
                        const auto &st = sub.streams[j];
                        if (!st) continue;

                        const uint32_t width = (st->width > 0) ? static_cast<uint32_t>(st->width) : max_w;
                        const uint32_t height = (st->height > 0) ? static_cast<uint32_t>(st->height) : max_h;
                        int32_t flush_rc = -ENODEV;
                        const int32_t req_fmt = NormalizeStreamingSurfaceFormat(st.get());
                        if (stream_is_blob_or_still_only(st.get()) ||
                            req_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB) {
                            StreamLogState &slog = get_stream_log(st->streamId);
                            ++slog.unattached_skip_cnt;
                            if (slog.unattached_skip_cnt == 1u || (slog.unattached_skip_cnt % 120u) == 0u) {
                                CAM_LOGW("StreamFrame skip-still-blob cap=%d id=%d seq=%u %ux%u eff_fmt=%d skip=%u",
                                         sub.captureId, st->streamId, seq, width, height, req_fmt,
                                         slog.unattached_skip_cnt);
                            }
                            continue;
                        }
                        const bool st_attached = (st->producerClient && st->producerClient->IsAttached());
                        StreamLogState &slog = get_stream_log(st->streamId);
                        if (!st_attached) {
                            ++slog.unattached_skip_cnt;
                            if (slog.unattached_skip_cnt == 1u || (slog.unattached_skip_cnt % 120u) == 0u) {
                                CAM_LOGW("StreamFrame defer-unattached cap=%d id=%d seq=%u %ux%u eff_fmt=%d skip=%u backend=%u",
                                         sub.captureId, st->streamId, seq, width, height, req_fmt,
                                         slog.unattached_skip_cnt, meta.hal_backend);
                            }
                            continue;
                        }
                        const bool is_st_p010 =
                            (req_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010 ||
                             req_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_P010);
                        const bool downshift_p010_to_nv12 = (master_is_p010 && !is_st_p010);
                        const uint8_t *deliver_px = src_px;
                        uint32_t deliver_stride = stage_stride;
                        bool conv_ok = true;
                        if (downshift_p010_to_nv12) {
                            /* MOD05: Mixed P010 master + 8-bit ScanCode/preview substream -> downshift P010 [15:8] to NV12 */
                            deliver_stride = dijun_cam_align256(width);
                            const size_t need_nv12 =
                                static_cast<size_t>(deliver_stride) *
                                (static_cast<size_t>(height) + static_cast<size_t>(height >> 1));
                            if (nv12_downshift_buf.size() < need_nv12) {
                                nv12_downshift_buf.resize(need_nv12);
                            }
                            conv_ok = OHOS::Camera::DijunBufferProducerClient::ConvertP010ToNv12(
                                src_px, max_w, max_h, stage_stride,
                                nv12_downshift_buf.data(), width, height, deliver_stride,
                                false, max_sz, need_nv12);
                            deliver_px = nv12_downshift_buf.data();
                        } else if (width != max_w || height != max_h) {
                            deliver_stride = dijun_cam_align256(master_is_p010 ? (width * 2u) : width);
                            const size_t need_sub =
                                static_cast<size_t>(deliver_stride) *
                                (static_cast<size_t>(height) + static_cast<size_t>(height >> 1));
                            if (scaled_buf.size() < need_sub) {
                                scaled_buf.resize(need_sub);
                            }
                            if (master_is_p010) {
                                DownsampleP010(src_px, max_w, max_h, scaled_buf.data(), width, height, stage_stride, deliver_stride);
                            } else {
                                const FrontFaceStreamDesc cur_desc{
                                    st->streamId,
                                    width,
                                    height,
                                    st->intent,
                                    false
                                };
                                const uint32_t preview_zoom_x100 = SelectFrontFacePreviewZoomX100(
                                    sensor_id_, cur_desc,
                                    snap_session_streams.data(), snap_session_streams.size());
                                DownsampleNv12Zoom(src_px, max_w, max_h, scaled_buf.data(), width, height,
                                                   stage_stride, deliver_stride, preview_zoom_x100);
                            }
                            deliver_px = scaled_buf.data();
                        }
                        if (conv_ok) {
                            (void)ApplyFrontVideo180IfNeeded(
                                sensor_id_, sub.is_video_sub, st->intent,
                                master_is_p010 && is_st_p010,
                                deliver_px, width, height, deliver_stride, front_vid_rot_buf);
                        }

                        int32_t surf_fmt = req_fmt;
                        had_attached_stream = true;
                        const int32_t eff_ds =
                            (downshift_p010_to_nv12 && IsHdrVividDataspace(st->dataspace))
                                ? 0
                                : st->dataspace;
                        OHOS::Camera::DijunSurfaceRequestCfg cfg{};
                        cfg.width = static_cast<int32_t>(width);
                        cfg.height = static_cast<int32_t>(height);
                        cfg.stride_alignment = 256;
                        cfg.format = req_fmt;
                        cfg.usage = kOhosSurfaceUsageDefault;
                        cfg.timeout_ms = 0;
                        cfg.color_gamut = ColorGamutFromDataspace(eff_ds, nullptr, is_st_p010);
                        diag_last_transform = cfg.transform;
                        if (!conv_ok) {
                            flush_rc = -EINVAL;
                        } else if (master_is_p010 && is_st_p010) {
                            flush_rc = st->producerClient->SubmitP010Frame(
                                cfg,
                                deliver_px,
                                width,
                                height,
                                deliver_stride,
                                frame_pts_ns,
                                &surf_fmt,
                                false,
                                nullptr);
                        } else {
                            flush_rc = st->producerClient->SubmitNv12Frame(
                                cfg,
                                deliver_px,
                                width,
                                height,
                                deliver_stride,
                                frame_pts_ns,
                                &surf_fmt);
                        }
                        if (flush_rc != 40601000 && flush_rc != -EAGAIN) {
                            all_backpressure = false;
                        }
                        if (flush_rc == 0) {
                            sub_delivered_any = true;
                        }
                        bool logged_first_now = false;
                        if (!slog.first_attached_logged) {
                            slog.first_attached_logged = true;
                            logged_first_now = true;
                            CAM_LOGW("StreamFrame first cap=%d id=%d seq=%u %ux%u eff_fmt=%d surf_fmt=%d p010=%d bq_rc=%d backend=%u",
                                     sub.captureId, st->streamId, seq, width, height, req_fmt, surf_fmt,
                                     master_is_p010 ? 1 : 0, flush_rc, meta.hal_backend);
                        }
                        if (flush_rc == 0) {
                            if (slog.consec_flush_err > 0u) {
                                CAM_LOGW("StreamFrame recovered cap=%d id=%d seq=%u after_errs=%u last_rc=%d",
                                         sub.captureId, st->streamId, seq, slog.consec_flush_err, slog.last_flush_err);
                                slog.consec_flush_err = 0u;
                                slog.last_flush_err = 0;
                            }
                        } else {
                            ++slog.consec_flush_err;
                            if (!logged_first_now &&
                                (slog.consec_flush_err <= 3u || flush_rc != slog.last_flush_err ||
                                 (slog.consec_flush_err % 30u) == 0u)) {
                                CAM_LOGW("StreamFrame flush-err cap=%d id=%d seq=%u %ux%u eff_fmt=%d surf_fmt=%d p010=%d bq_rc=%d streak=%u backend=%u",
                                         sub.captureId, st->streamId, seq, width, height, req_fmt, surf_fmt,
                                         master_is_p010 ? 1 : 0, flush_rc, slog.consec_flush_err, meta.hal_backend);
                            }
                            slog.last_flush_err = flush_rc;
                        }
                        if (logged_first_now || (loop_idx % 60u) == 0u ||
                            (flush_rc != 0 && (slog.consec_flush_err <= 5u || (slog.consec_flush_err % 30u) == 0u))) {
                            CAM_LOGI("StreamFrame cap=%d id=%d seq=%u %ux%u raw_fmt=%d eff_fmt=%d surf_fmt=%d p010=%d p010_ds=%d pts=%lld bq_rc=%d backend=%u csum=0x%08x",
                                     sub.captureId, st->streamId, seq, width, height, st->format, req_fmt, surf_fmt,
                                     master_is_p010 ? 1 : 0, downshift_p010_to_nv12 ? 1 : 0,
                                     static_cast<long long>(frame_pts_ns), flush_rc, meta.hal_backend, meta.pixel_checksum_fnv1a);
                        }
                    }

                    if (sub_delivered_any) {
                        if (sub.enableShutter && !sub.shutter_emitted) {
                            shutter_caps.push_back(sub.captureId);
                        }
                        pthread_mutex_lock(&state_lock_);
                        for (size_t k = 0; k < subs_.size(); ++k) {
                            if (subs_[k].captureId == sub.captureId) {
                                if (sub.enableShutter && !subs_[k].shutter_emitted) {
                                    subs_[k].shutter_emitted = true;
                                }
                                for (size_t c = 0; c < subs_[k].frame_counts.size(); ++c) {
                                    subs_[k].frame_counts[c] += 1;
                                }
                                break;
                            }
                        }
                        pthread_mutex_unlock(&state_lock_);
                    }
                }

                for (size_t sh = 0; sh < shutter_caps.size(); ++sh) {
                    for (size_t si = 0; si < snap_subs.size(); ++si) {
                        if (snap_subs[si].captureId == shutter_caps[sh] && !snap_subs[si].shutter_emitted) {
                            EmitStreamShutter(op_cb_, snap_subs[si].captureId, snap_subs[si].streamIds,
                                              static_cast<uint64_t>(frame_pts_ns));
                            break;
                        }
                    }
                }

                /* If all streams became detached mid-session (e.g. surface swap or UI backgrounding),
                 * mark attach_wait_done so the very next iteration parks on prod_cv_ rather than
                 * spinning discarded defer-unattached frames. */
                if (!had_attached_stream && !HasAnyAttachedSubStream(snap_subs)) {
                    attach_wait_done = true;
                }

                /* P1-3d: Every 30 delivered preview frames emit 1 CAM_LOGW diagnostic line with
                 * real measured fps, sampled luma mean_y, variance var_y, and surface transform. */
                ++diag_total_ok_frames;
                ++diag_win_frames;
                const uint64_t diag_now_ns = daemon_monotonic_ns();
                if (diag_win_start_ns == 0ULL) {
                    diag_win_start_ns = diag_now_ns;
                }
                if ((diag_total_ok_frames % 30u) == 0u) {
                    const uint64_t dt_ns = (diag_now_ns > diag_win_start_ns) ? (diag_now_ns - diag_win_start_ns) : 0ULL;
                    const double meas_fps = (dt_ns > 0ULL)
                                                ? (static_cast<double>(diag_win_frames) * 1000000000.0 / static_cast<double>(dt_ns))
                                                : 0.0;
                    double sum_y = 0.0;
                    double sum_y2 = 0.0;
                    uint64_t sample_cnt = 0ULL;
                    const uint32_t step_y = (max_h >= 64u) ? 16u : 4u;
                    const uint32_t step_x = (max_w >= 64u) ? 16u : 4u;
                    for (uint32_t sy = 0u; sy < max_h; sy += step_y) {
                        const uint8_t *row_p = src_px + static_cast<size_t>(sy) * static_cast<size_t>(stage_stride);
                        for (uint32_t sx = 0u; sx < max_w; sx += step_x) {
                            const double yv = master_is_p010
                                                  ? static_cast<double>(row_p[static_cast<size_t>(sx) * 2u + 1u])
                                                  : static_cast<double>(row_p[sx]);
                            sum_y += yv;
                            sum_y2 += yv * yv;
                            ++sample_cnt;
                        }
                    }
                    const double mean_y = (sample_cnt > 0ULL) ? (sum_y / static_cast<double>(sample_cnt)) : 0.0;
                    double var_y = (sample_cnt > 0ULL) ? ((sum_y2 / static_cast<double>(sample_cnt)) - mean_y * mean_y) : 0.0;
                    if (var_y < 0.0) var_y = 0.0;
                    CAM_LOGW("PreviewDiag frames=%u %ux%u fps=%.2f mean_y=%.1f var_y=%.1f transform=%d p010=%d backend=%u",
                             diag_total_ok_frames, max_w, max_h, meas_fps, mean_y, var_y,
                             diag_last_transform, master_is_p010 ? 1 : 0, meta.hal_backend);
                    diag_win_start_ns = diag_now_ns;
                    diag_win_frames = 0u;
                }

                struct dijun_cam_settings cur_loop_s{};
                const bool has_cur_loop_s = SnapshotSharedSettings(&cur_loop_s);
                meta.flash_mode = has_cur_loop_s ? cur_loop_s.flash_mode : 0u;
                /* W38-R2: Keep idle/preview flash_state at READY (internal 1 -> .115 raw 2u) even under
                 * ALWAYS_OPEN fill so Camera.hap shutter button stays ready for every consecutive shot! */
                meta.flash_state = DijunInCamFlashController::IsRearFlashSensor(sensor_id_) ? 1u : 0u;
                meta.exposure_state = 2u; /* CONVERGED */
                EmitResultBlobSerialized(static_cast<uint64_t>(frame_pts_ns), meta);
            } else {
                all_backpressure = false;
                if (qrc == -ECANCELED) {
                    /* R3.3-C (#394 Issue 4B): -ECANCELED (-125) is expected during graceful stop,
                     * CancelCapture, ReleaseStreams, or rapid mode/240fps consumer surface switch.
                     * Never spam CAM_LOGE or abort an active session; exit silently if stopping,
                     * or clear stale soft-abort & seamlessly resync the stream on consecutive cancels! */
                    if (__atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) != 0 ||
                        cam_client_->was_preempted() ||
                        (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE))) {
                        break;
                    }
                    ++consec_canceled;
                    if (consec_canceled == 1u || (consec_canceled % 30u) == 0u) {
                        CAM_LOGI("QueueFrameZeroCopy transient cancel qrc=-125 streak=%u (resyncing)", consec_canceled);
                    }
                    if (cam_client_->session_id() == 0ULL) {
                        EnsureSessionActive(true);
                    }
                    const bool should_resync =
                        (consec_canceled == 3u) ||
                        (consec_canceled > 3u && (consec_canceled % 15u) == 0u);
                    if (should_resync && cam_client_->session_id() != 0ULL &&
                        __atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) == 0 &&
                        !cam_client_->was_preempted() &&
                        !(device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE))) {
                        cam_client_->SetAbortFrameWait(false, false);
                        struct dijun_cam_settings rsnap{};
                        if (SnapshotSharedSettings(&rsnap)) {
                            (void)cam_client_->UpdateSettings(rsnap);
                        }
                        const uint32_t rec_wire_fmt =
                            master_is_p010 ? DIJUN_CAM_WIRE_FMT_P010 : DIJUN_CAM_WIRE_FMT_NV12;
                        if (cam_client_->ConfigureStreams(max_w, max_h, 4096u, 3072u, true, rec_wire_fmt) == 0) {
                            CAM_LOGI("ProducerLoop resynced after -ECANCELED streak=%u %ux%u",
                                     consec_canceled, max_w, max_h);
                            consec_canceled = 0u;
                        }
                    }
                    WaitProducerPacingUs(consec_canceled >= 3u ? 20000ULL : 4000ULL);
                    continue;
                }
                consec_canceled = 0u;
                if (loop_idx < 5u || (loop_idx % 60u) == 0u) {
                    CAM_LOGE("QueueFrameZeroCopy failed qrc=%d", qrc);
                }
                if (qrc == -ETIMEDOUT) {
                    /* R3.2-D: Transient worker watchdog recycle must not tear down preview
                     * producer loop; pace briefly and retry on freshly spawned worker! */
                    WaitProducerPacingUs(20000ULL);
                    continue;
                }
                if (qrc == -ECONNRESET || qrc == -EPIPE || qrc == -ENOTCONN || qrc == -EBADF || qrc == -EACCES) {
                    DijunInCamFlashController::Instance().ForceOff("cam_ipc_disconnect");
                    bool recovered = false;
                    /* Cover dijun_sidecar_init.c:2488 xring_cam_host respawn backoff (2s / 4s)
                     * via interruptible 100ms pacing steps (aborts in <1ms on stop/close). */
                    for (int rtry = 0; rtry < 50 && !recovered; ++rtry) {
                        if (cam_client_->was_preempted() ||
                            __atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) != 0 ||
                            (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE))) {
                            break;
                        }
                        if (rtry > 0) {
                            WaitProducerPacingUs(100000ULL);
                            if (cam_client_->was_preempted() ||
                                __atomic_load_n(&producer_stop_, __ATOMIC_ACQUIRE) != 0 ||
                                (device_closed_ && __atomic_load_n(device_closed_, __ATOMIC_ACQUIRE))) {
                                break;
                            }
                        }
                        EnsureSessionActive(true);
                        if (cam_client_->session_id() != 0ULL) {
                            struct dijun_cam_settings rsnap{};
                            if (SnapshotSharedSettings(&rsnap)) {
                                (void)cam_client_->UpdateSettings(rsnap);
                            }
                            const uint32_t rec_wire_fmt = master_is_p010 ? DIJUN_CAM_WIRE_FMT_P010 : DIJUN_CAM_WIRE_FMT_NV12;
                            if (cam_client_->ConfigureStreams(max_w, max_h, 4096u, 3072u, true, rec_wire_fmt) == 0) {
                                CAM_LOGI("ProducerLoop auto-recovered IPC session=0x%llx attempt=%d",
                                         (unsigned long long)cam_client_->session_id(), rtry + 1);
                                recovered = true;
                            }
                        }
                    }
                    if (recovered) {
                        WaitProducerPacingUs(10000ULL);
                        continue;
                    }
                    break;
                }
            }

            ++loop_idx;
            if (!any_ok && cam_client_->was_preempted()) {
                break;
            }
            if (any_ok && had_attached_stream && all_backpressure) {
                WaitProducerPacingUs(2000ULL);
                continue;
            }
            const uint64_t elapsed_us = (daemon_monotonic_ns() - t0_ns) / 1000ULL;
            /* b000041 Track T4: On real OS4_HW high-fps (>=50fps) streams, the XRING ISP sensor
             * VSYNC already paces QueueFrameZeroCopy. Avoid adding client timer-slack sleep after
             * real hardware waits (>=4ms) while keeping pacing active for fast mock/DEGRADED_SW loops. */
            const bool hw_high_fps_paced =
                (any_ok && meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW &&
                 cfg_fps_max >= 50 && elapsed_us >= 4000ULL);
            const uint64_t target_budget =
                (cfg_fps_max >= 200) ? 3800ULL
                : ((cfg_fps_max >= 100) ? 7500ULL
                : ((cfg_fps_max >= 50) ? 15000ULL
                : ((cfg_fps_max == 24) ? 41666ULL : 33333ULL)));
            const uint64_t budget_us = hw_high_fps_paced ? 0ULL : (any_ok ? target_budget : 16000ULL);
            const uint64_t rem_us = (elapsed_us < budget_us) ? (budget_us - elapsed_us) : 0ULL;
            if (rem_us > 0ULL) {
                WaitProducerPacingUs(rem_us);
            }
        }

        if (hfr_dual_active) {
            hfr_dual_disp.Stop();
            struct dijun_dual_dispatcher_stats dst{};
            hfr_dual_disp.GetStats(&dst);
            pthread_mutex_lock(&state_lock_);
            last_hfr_dual_stats_ = dst;
            last_hfr_slmt_ai_frames_ = hfr_dual_ctx.slmt_ai_frames_emitted;
            pthread_mutex_unlock(&state_lock_);
            hfr_dual_active = false;
        }
        for (size_t i = 0u; i < kStageRingSlots; ++i) {
            if (stage_maps[i] && stage_caps[i] > 0u) {
                munmap(stage_maps[i], stage_caps[i]);
                stage_maps[i] = nullptr;
            }
            if (stage_mfds[i] >= 0) {
                close(stage_mfds[i]);
                stage_mfds[i] = -1;
            }
        }
        if (stage_efd >= 0) close(stage_efd);
        CAM_LOGW("SingleProducerStopped loops=%u preempted=%d",
                 loop_idx, cam_client_ && cam_client_->was_preempted() ? 1 : 0);
    }

    int DeliverOneNv12Frame(
        const std::shared_ptr<ActiveStreamState> &st,
        uint32_t seq,
        bool emit_meta,
        int32_t capture_id = -1,
        int64_t shared_image_id = 0,
        int64_t forced_pts_ns = 0,
        int32_t data_rotation_deg = 0)
    {
        const uint32_t w = (st && st->width > 0) ? static_cast<uint32_t>(st->width) : 1920u;
        const uint32_t h = (st && st->height > 0) ? static_cast<uint32_t>(st->height) : 1080u;
        const int32_t req_fmt = NormalizeStreamingSurfaceFormat(st.get());
        if (req_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB) {
            CAM_LOGW("DeliverOneNv12Frame rejected BLOB eff_fmt=38 stream=%d %ux%u (must use SubmitBlobBytes)",
                     st ? st->streamId : -1, w, h);
            return -EINVAL;
        }
        const bool want_p010 =
            (sensor_id_ != 1u && sensor_id_ != 5u) &&
            (req_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010 ||
             req_fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_P010);
        const uint32_t w_stride = dijun_cam_align256(want_p010 ? (w * 2u) : w);
        const uint32_t sz = (w_stride * h * 3u) / 2u;

        struct LocalScopedFd {
            int fd = -1;
            explicit LocalScopedFd(int f = -1) : fd(f) {}
            ~LocalScopedFd() { Reset(); }
            void Reset(int nf = -1)
            {
                if (fd >= 0 && fd != nf) close(fd);
                fd = nf;
            }
        };
        LocalScopedFd mfd_guard(static_cast<int>(syscall(SYS_memfd_create, "dijun_hdi_frame", MFD_CLOEXEC)));
        LocalScopedFd efd_guard(eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK));
        if (mfd_guard.fd < 0 || efd_guard.fd < 0 || ftruncate(mfd_guard.fd, static_cast<off_t>(sz)) != 0) {
            return -errno;
        }

        int raw_out_dmabuf = -1, out_fence = -1;
        struct dijun_cam_frame_meta meta{};
        int rc = cam_client_->QueueFrameZeroCopy(
            seq, w, h, sz, mfd_guard.fd, efd_guard.fd, &raw_out_dmabuf, &out_fence, &meta, w_stride);
        LocalScopedFd out_dmabuf_guard(raw_out_dmabuf);
        daemon_wait_close_fence(out_fence);
        mfd_guard.Reset();
        efd_guard.Reset();

        const int64_t deliver_ts_ns =
            (forced_pts_ns > 0)
                ? forced_pts_ns
                : AllocMonotonicPtsNs(static_cast<int64_t>(meta.sensor_timestamp_ns));

        if (rc == 0 && out_dmabuf_guard.fd >= 0) {
            UpdateAmbientMeteringFromFrame(meta);
            if (st && st->producerClient && st->producerClient->IsAttached()) {
                void *src_px = mmap(nullptr, sz, PROT_READ, MAP_SHARED, out_dmabuf_guard.fd, 0);
                if (src_px != MAP_FAILED) {
                    const bool single_downshift_p010 = (!want_p010 && meta.hdr_vivid_p010 != 0u && w_stride >= w * 2u);
                    std::vector<uint8_t> single_nv12;
                    const uint8_t *deliver_px = static_cast<const uint8_t *>(src_px);
                    bool conv_ok = true;
                    if (single_downshift_p010) {
                        const size_t need_nv12 =
                            static_cast<size_t>(w_stride) * (static_cast<size_t>(h) + static_cast<size_t>(h >> 1));
                        single_nv12.resize(need_nv12);
                        conv_ok = OHOS::Camera::DijunBufferProducerClient::ConvertP010ToNv12(
                            static_cast<const uint8_t *>(src_px), w, h, w_stride,
                            single_nv12.data(), w, h, w_stride, false, sz, need_nv12);
                        deliver_px = single_nv12.data();
                    }
                    const int32_t eff_ds =
                        (single_downshift_p010 && IsHdrVividDataspace(st->dataspace)) ? 0 : st->dataspace;
                    int32_t ds_hint = want_p010 ? 0x00440504 : 0x00230201;
                    OHOS::Camera::DijunSurfaceRequestCfg cfg{};
                    cfg.width = static_cast<int32_t>(w);
                    cfg.height = static_cast<int32_t>(h);
                    cfg.stride_alignment = 256;
                    cfg.format = req_fmt;
                    cfg.usage = kOhosSurfaceUsageDefault;
                    cfg.timeout_ms = (capture_id >= 0 && stream_is_still_capture(st.get())) ? 200 : 0;
                    cfg.color_gamut = ColorGamutFromDataspace(eff_ds, &ds_hint, want_p010);
                    OHOS::Camera::DijunPhotoExtraMeta pmeta{};
                    const OHOS::Camera::DijunPhotoExtraMeta *pmeta_ptr = nullptr;
                    if (capture_id >= 0 && stream_is_still_capture(st.get())) {
                        const int64_t img_id = (shared_image_id > 0)
                                                   ? shared_image_id
                                                   : OHOS::Camera::DijunAllocateUniquePhotoImageId(capture_id);
                        pmeta.valid = true;
                        pmeta.capture_id = capture_id;
                        pmeta.data_size = static_cast<int32_t>(sz);
                        pmeta.data_width = static_cast<int32_t>(w);
                        pmeta.data_height = static_cast<int32_t>(h);
                        pmeta.data_stride = static_cast<int32_t>(w_stride);
                        pmeta.is_degraded = 0;
                        pmeta.image_id = img_id;
                        pmeta.deferred_processing_type = 0;
                        pmeta.deferred_image_format =
                            (cfg.format == OHOS::Camera::DIJUN_PIXEL_FMT_RGBA_8888 ||
                             cfg.format == OHOS::Camera::DIJUN_PIXEL_FMT_BGRA_8888)
                                ? 0
                                : 3; /* PhotoFormat::YUV for non-BLOB NV12/NV21 */
                        pmeta.image_count = 1;
                        pmeta.color_space_dataspace = ds_hint;
                        pmeta.data_rotation = NormalizeRotationDeg90(data_rotation_deg);
                        pmeta_ptr = &pmeta;
                    }
                    if (!want_p010 && capture_id >= 0 && stream_is_still_capture(st.get()) &&
                        (sensor_id_ == 1u || sensor_id_ == 5u) && shared_settings_) {
                        uint8_t mirror_on = 0u;
                        if (SettingsLockPtr()) pthread_mutex_lock(SettingsLockPtr());
                        mirror_on = shared_settings_->capture_mirror;
                        if (SettingsLockPtr()) pthread_mutex_unlock(SettingsLockPtr());
                        if (mirror_on != 0u && conv_ok) {
                            if (single_nv12.empty()) {
                                single_nv12.assign(deliver_px, deliver_px + sz);
                                deliver_px = single_nv12.data();
                            }
                            MirrorNv12HorizontalInPlace(single_nv12.data(), w, h, w_stride);
                        }
                    }
                    uint32_t eff_stride = w_stride;
                    std::vector<uint8_t> front_vid_rot_buf;
                    if (!want_p010 && conv_ok && st) {
                        (void)ApplyFrontVideo180IfNeeded(
                            sensor_id_, false, st->intent, want_p010,
                            deliver_px, w, h, eff_stride, front_vid_rot_buf);
                    }
                    int32_t surf_fmt = cfg.format;
                    int32_t flush_rc = !conv_ok
                        ? -EINVAL
                        : (want_p010
                               ? st->producerClient->SubmitP010Frame(
                                     cfg,
                                     deliver_px,
                                     w,
                                     h,
                                     eff_stride,
                                     deliver_ts_ns,
                                     &surf_fmt,
                                     false,
                                     pmeta_ptr)
                               : st->producerClient->SubmitNv12Frame(
                                     cfg,
                                     deliver_px,
                                     w,
                                     h,
                                     eff_stride,
                                     deliver_ts_ns,
                                     &surf_fmt,
                                     pmeta_ptr));
                    munmap(src_px, sz);
                    CAM_LOGI("SingleFrame cap=%d imgId=%lld id=%d seq=%u %ux%u fmt=%d surf_fmt=%d flush_rc=%d",
                             capture_id,
                             static_cast<long long>(pmeta_ptr ? pmeta.image_id : 0),
                             st->streamId, seq, w, h, st->format, surf_fmt, flush_rc);
                    rc = flush_rc;
                } else {
                    rc = -errno;
                }
            }
            if (emit_meta) {
                struct dijun_cam_settings nv_ssnap{};
                const bool has_nv_s = SnapshotSharedSettings(&nv_ssnap);
                meta.flash_mode = has_nv_s ? nv_ssnap.flash_mode : 0u;
                meta.flash_state = DijunInCamFlashController::IsRearFlashSensor(sensor_id_) ? 1u : 0u;
                meta.exposure_state = 2u; /* CONVERGED */
                EmitResultBlobSerialized(static_cast<uint64_t>(deliver_ts_ns), meta);
            }
        }
        return rc;
    }

    void StopWorkerByCaptureId(int32_t captureId)
    {
        StreamSubscription victim{};
        bool found = false;
        pthread_mutex_lock(&state_lock_);
        for (size_t i = 0; i < subs_.size(); ++i) {
            if (subs_[i].captureId == captureId) {
                victim = subs_[i];
                subs_.erase(subs_.begin() + static_cast<ptrdiff_t>(i));
                found = true;
                break;
            }
        }
        pthread_mutex_unlock(&state_lock_);
        if (found) {
            EmitSubEnded(victim);
        }
        StopProducerIfEmptyOrForce(false);
    }

    void StopWorkersUsingStreams(const std::vector<int32_t> &sids)
    {
        if (sids.empty()) {
            return;
        }
        std::vector<StreamSubscription> victims;
        pthread_mutex_lock(&state_lock_);
        for (size_t i = 0; i < subs_.size();) {
            bool hit = false;
            for (size_t a = 0; a < subs_[i].streamIds.size() && !hit; ++a) {
                for (size_t b = 0; b < sids.size(); ++b) {
                    if (subs_[i].streamIds[a] == sids[b]) {
                        hit = true;
                        break;
                    }
                }
            }
            if (hit) {
                victims.push_back(subs_[i]);
                subs_.erase(subs_.begin() + static_cast<ptrdiff_t>(i));
            } else {
                ++i;
            }
        }
        pthread_mutex_unlock(&state_lock_);
        for (size_t i = 0; i < victims.size(); ++i) {
            EmitSubEnded(victims[i]);
        }
        StopProducerIfEmptyOrForce(false);
    }

    void UpsertStream(
        const StreamInfoLite &si,
        const std::vector<ExtendedStreamInfoLite> *ext_infos = nullptr,
        const int32_t *req_fps_pair = nullptr,
        uint64_t req_fps_gen = 0ULL)
    {
        const ExtendedStreamInfoLite *thumb_ext = nullptr;
        const ExtendedStreamInfoLite *raw_ext = nullptr;
        if (ext_infos) {
            for (size_t ei = 0; ei < ext_infos->size(); ++ei) {
                if ((*ext_infos)[ei].type_ == DIJUN_EXT_STREAM_QUICK_THUMBNAIL && !thumb_ext) {
                    thumb_ext = &(*ext_infos)[ei];
                } else if ((*ext_infos)[ei].type_ == DIJUN_EXT_STREAM_RAW && !raw_ext) {
                    raw_ext = &(*ext_infos)[ei];
                }
            }
        }

        std::shared_ptr<ActiveStreamState> st;
        bool is_new = false;
        bool reset_thumb = false;
        bool reset_raw = false;
        pthread_mutex_lock(&state_lock_);
        for (size_t i = 0; i < streams_.size(); ++i) {
            if (streams_[i] && streams_[i]->streamId == si.streamId_) {
                st = streams_[i];
                break;
            }
        }
        if (!st) {
            st = std::make_shared<ActiveStreamState>();
            st->streamId = si.streamId_;
            st->producerClient = std::make_shared<OHOS::Camera::DijunBufferProducerClient>();
            st->hasThumbnailStream = false;
            st->thumbWidth = 0;
            st->thumbHeight = 0;
            st->thumbFormat = 0;
            st->thumbDataspace = 0;
            st->hasRawStream = false;
            st->rawWidth = 0;
            st->rawHeight = 0;
            st->rawFormat = 0;
            st->rawDataspace = 0;
            st->hasPendingReqFps = false;
            st->pendingReqFpsMin = 0;
            st->pendingReqFpsMax = 0;
            st->pendingReqFpsGen = 0ULL;
            streams_.push_back(st);
            is_new = true;
        }
        int32_t norm_w = si.width_;
        int32_t norm_h = si.height_;
        if (norm_w < 64) norm_w = 64;
        if (norm_h < 64) norm_h = 64;
        if (norm_w > 8192) norm_w = 8192;
        if (norm_h > 6144) norm_h = 6144;
        norm_w &= ~1;
        norm_h &= ~1;
        st->width = norm_w;
        st->height = norm_h;
        st->format = si.format_;
        st->dataspace = si.dataspace_;
        st->intent = si.intent_;
        st->encodeType = si.encodeType_;
        if (req_fps_pair) {
            st->hasPendingReqFps = true;
            st->pendingReqFpsMin = req_fps_pair[0];
            st->pendingReqFpsMax = req_fps_pair[1];
            st->pendingReqFpsGen = req_fps_gen;
        } else {
            st->hasPendingReqFps = false;
            st->pendingReqFpsMin = 0;
            st->pendingReqFpsMax = 0;
            st->pendingReqFpsGen = 0ULL;
        }
        if (si.bufferQueue_.GetRefPtr()) {
            st->bufferQueue = si.bufferQueue_;
        }
        if (ext_infos) {
            if (thumb_ext) {
                st->hasThumbnailStream = true;
                st->thumbWidth = thumb_ext->width_;
                st->thumbHeight = thumb_ext->height_;
                st->thumbFormat = thumb_ext->format_;
                st->thumbDataspace = thumb_ext->dataspace_;
                if (thumb_ext->bufferQueue_.GetRefPtr()) {
                    st->thumbnailBufferQueue = thumb_ext->bufferQueue_;
                    if (!st->thumbnailProducerClient) {
                        st->thumbnailProducerClient = std::make_shared<OHOS::Camera::DijunBufferProducerClient>();
                    }
                }
            } else {
                st->hasThumbnailStream = false;
                st->thumbWidth = 0;
                st->thumbHeight = 0;
                st->thumbFormat = 0;
                st->thumbDataspace = 0;
                st->thumbnailBufferQueue = nullptr;
                reset_thumb = (st->thumbnailProducerClient != nullptr);
            }
            if (raw_ext && sensor_id_ != 1u && sensor_id_ != 5u) {
                st->hasRawStream = true;
                st->rawWidth = raw_ext->width_;
                st->rawHeight = raw_ext->height_;
                st->rawFormat = raw_ext->format_;
                st->rawDataspace = raw_ext->dataspace_;
                if (raw_ext->bufferQueue_.GetRefPtr()) {
                    st->rawBufferQueue = raw_ext->bufferQueue_;
                    if (!st->rawProducerClient) {
                        st->rawProducerClient = std::make_shared<OHOS::Camera::DijunBufferProducerClient>();
                    }
                }
            } else {
                st->hasRawStream = false;
                st->rawWidth = 0;
                st->rawHeight = 0;
                st->rawFormat = 0;
                st->rawDataspace = 0;
                st->rawBufferQueue = nullptr;
                reset_raw = (st->rawProducerClient != nullptr);
            }
        }
        pthread_mutex_unlock(&state_lock_);

        if (reset_thumb && st->thumbnailProducerClient) {
            st->thumbnailProducerClient->Reset(true);
        }
        if (reset_raw && st->rawProducerClient) {
            st->rawProducerClient->Reset(true);
        }

        bool attached = false;
        int32_t conn_rc = -1;
        if (si.bufferQueue_.GetRefPtr() && st->producerClient) {
            attached = st->producerClient->AttachFromSequenceable(si.bufferQueue_.GetRefPtr());
            if (attached) {
                conn_rc = st->producerClient->Connect();
            }
        } else if (st->producerClient) {
            attached = st->producerClient->IsAttached();
        }
        struct dijun_cam_settings dsnap{};
        const bool has_dsnap = SnapshotSharedSettings(&dsnap);
        const int32_t sup_op = __atomic_load_n(&last_supported_op_mode_, __ATOMIC_ACQUIRE);
        const int32_t log_fmin = req_fps_pair ? req_fps_pair[0] : (has_dsnap ? dsnap.fps_min : 0);
        const int32_t log_fmax = req_fps_pair ? req_fps_pair[1] : (has_dsnap ? dsnap.fps_max : 0);
        CAM_LOGI("CreateStream(%s) sensor=%u id=%d %dx%d fmt=%d ds=%d intent=%d enc=%d mode=%u sup_mode=%d fps=[%d,%d] has_bq=%d attached=%d conn_rc=%d",
                 is_new ? "new" : "upd", sensor_id_, si.streamId_, si.width_, si.height_, si.format_, si.dataspace_,
                 si.intent_, si.encodeType_, has_dsnap ? dsnap.operation_mode : 0u, sup_op,
                 log_fmin, log_fmax,
                 si.bufferQueue_.GetRefPtr() ? 1 : 0, attached ? 1 : 0, conn_rc);

        if (thumb_ext) {
            bool t_attached = false;
            int32_t t_conn_rc = -1;
            if (thumb_ext->bufferQueue_.GetRefPtr() && st->thumbnailProducerClient) {
                t_attached = st->thumbnailProducerClient->AttachFromSequenceable(thumb_ext->bufferQueue_.GetRefPtr());
                if (t_attached) {
                    t_conn_rc = st->thumbnailProducerClient->Connect();
                }
            } else if (st->thumbnailProducerClient) {
                t_attached = st->thumbnailProducerClient->IsAttached();
            }
            CAM_LOGI("CreateStreamThumb id=%d type=%d %dx%d fmt=%d ds=%d has_bq=%d attached=%d conn_rc=%d",
                     si.streamId_, thumb_ext->type_, thumb_ext->width_, thumb_ext->height_,
                     thumb_ext->format_, thumb_ext->dataspace_,
                     thumb_ext->bufferQueue_.GetRefPtr() ? 1 : 0,
                     t_attached ? 1 : 0, t_conn_rc);
        }
        if (raw_ext && sensor_id_ != 1u && sensor_id_ != 5u) {
            bool r_attached = false;
            int32_t r_conn_rc = -1;
            if (raw_ext->bufferQueue_.GetRefPtr() && st->rawProducerClient) {
                r_attached = st->rawProducerClient->AttachFromSequenceable(raw_ext->bufferQueue_.GetRefPtr());
                if (r_attached) {
                    r_conn_rc = st->rawProducerClient->Connect();
                }
            } else if (st->rawProducerClient) {
                r_attached = st->rawProducerClient->IsAttached();
            }
            CAM_LOGI("CreateStreamRaw id=%d type=%d %dx%d fmt=%d ds=%d has_bq=%d attached=%d conn_rc=%d",
                     si.streamId_, raw_ext->type_, raw_ext->width_, raw_ext->height_,
                     raw_ext->format_, raw_ext->dataspace_,
                     raw_ext->bufferQueue_.GetRefPtr() ? 1 : 0,
                     r_attached ? 1 : 0, r_conn_rc);
        }
    }

    void SyncCommittedStreamDims(uint32_t w, uint32_t h)
    {
        if (!shared_committed_w_ || !shared_committed_h_) return;
        pthread_mutex_t *slk = SettingsLockPtr();
        pthread_mutex_lock(slk);
        *shared_committed_w_ = w;
        *shared_committed_h_ = h;
        pthread_mutex_unlock(slk);
    }

    std::shared_ptr<ActiveStreamState> FindStreamLocked(int32_t streamId) const
    {
        for (size_t i = 0; i < streams_.size(); ++i) {
            if (streams_[i] && streams_[i]->streamId == streamId) {
                return streams_[i];
            }
        }
        return nullptr;
    }

    std::shared_ptr<void> owner_lifetime_pin_;
    DijunCamClientSession *cam_client_;
    uint32_t sensor_id_;
    sptr<HdiBase> dev_cb_;
    sptr<HdiBase> op_cb_;
    uint32_t op_cb_minor_ver_;
    struct dijun_cam_settings *shared_settings_;
    uint32_t *shared_zoom_x100_;
    const bool *device_closed_;
    pthread_mutex_t *shared_result_lock_;
    uint8_t *shared_ambient_low_light_;
    pthread_mutex_t *shared_settings_lock_;
    uint32_t *shared_committed_w_;
    uint32_t *shared_committed_h_;
    uint64_t *shared_explicit_fps_gen_;
    uint32_t *shared_last_exp_us_ = nullptr;
    uint32_t *shared_last_iso_gain_ = nullptr;
    uint64_t *owned_session_id_ptr_ = nullptr;
    int *superseded_ptr_ = nullptr;
    std::shared_ptr<DijunCamSessionCtrl> session_ctrl_;
    uint64_t device_gen_ = 0ULL;
    bool stream_committed_to_server_ = false;
    uint32_t video_malformed_reject_cnt_ = 0u;
    uint64_t last_video_malformed_log_ns_ = 0ULL;
    uint64_t last_video_single_commit_ns_ = 0ULL;
    uint64_t last_video_single_sig_ = 0ULL;
    uint64_t last_video_single_log_ns_ = 0ULL;
    uint32_t video_single_dedupe_hits_ = 0u;
    uint32_t video_single_fail_streak_ = 0u;
    int32_t last_video_single_rc_ = 0;
    bool last_video_single_valid_ = false;
    uint64_t last_epipe_cfg_sig_ = 0ULL;
    uint64_t last_epipe_cfg_ns_ = 0ULL;
    uint32_t last_epipe_cfg_streak_ = 0u;
    uint32_t cfg_epipe_breaker_hits_ = 0u;
    int32_t last_epipe_cfg_rc_ = 0;
    bool last_epipe_cfg_valid_ = false;
    uint32_t frame_seq_;
    pthread_mutex_t state_lock_;
    pthread_mutex_t own_result_lock_;
    pthread_mutex_t own_settings_lock_;
    pthread_mutex_t still_lock_;
    pthread_mutex_t thumb_cache_lock_;
    pthread_cond_t prod_cv_;
    pthread_cond_t still_cv_;
    std::vector<std::shared_ptr<ActiveStreamState>> streams_;
    std::vector<StreamSubscription> subs_;
    std::deque<PendingStillJob> still_queue_;
    pthread_t producer_thread_;
    bool producer_started_;
    int producer_thread_alive_;
    volatile int producer_stop_;
    volatile int abort_trailing_;
    volatile int still_capture_active_;
    int producer_in_queue_frame_;
    pthread_t still_thread_;
    bool still_thread_started_;
    volatile int still_worker_stop_;
    int32_t inflight_still_cap_id_;
    bool inflight_still_cancelled_;
    bool inflight_still_is_night_ = false;
    std::vector<int32_t> inflight_still_streams_;
    std::vector<uint8_t> thumb_cache_nv12_;
    uint32_t thumb_cache_w_;
    uint32_t thumb_cache_h_;
    int64_t last_pts_ns_;
    uint32_t last_exp_us_ = 0u;
    uint32_t last_iso_gain_ = 0u;
    uint32_t unlit_exp_us_ = 0u;
    uint32_t unlit_iso_gain_ = 0u;
    uint8_t ambient_low_light_ = 0u;
    int32_t last_supported_op_mode_ = -1;
    std::vector<uint8_t> last_wave_c1_ext_status_;
    struct dijun_dual_dispatcher_stats last_hfr_dual_stats_{};
    uint32_t last_hfr_slmt_ai_frames_ = 0u;
};

/* ============================================================================
 * Binary-Exact `V1_7::ICameraDevice` Implementation (+0x000..+0x0a8)
 * ============================================================================ */
class DijunCameraDeviceImpl : public HdiBase {
public:
    struct DeviceSharedState {
        struct dijun_cam_settings settings{};
        uint32_t zoom_ratio_x100 = 100u;
        uint32_t committed_stream_w = 0u;
        uint32_t committed_stream_h = 0u;
        uint64_t explicit_fps_gen = 0ULL;
        uint64_t last_zoom_emit_ns = 0ULL;
        uint32_t last_exp_us = 0u;
        uint32_t last_iso_gain = 0u;
        uint32_t active_phys_lens = 0u;
        uint64_t owned_session_id = 0ULL;
        uint64_t device_gen = 0ULL;
        int superseded = 0;
        uint8_t ambient_low_light = 0u;
        bool closed = false;
        pthread_mutex_t result_emit_lock{};
        pthread_mutex_t settings_lock{};

        DeviceSharedState()
        {
            pthread_mutex_init(&result_emit_lock, nullptr);
            pthread_mutex_init(&settings_lock, nullptr);
        }

        ~DeviceSharedState()
        {
            pthread_mutex_destroy(&settings_lock);
            pthread_mutex_destroy(&result_emit_lock);
        }
    };

    DijunCameraDeviceImpl(
        DijunCamClientSession *cam_client,
        uint32_t sensor_id,
        const sptr<HdiBase> &dev_cb,
        uint64_t owned_session_id = 0ULL,
        std::shared_ptr<DijunCamSessionCtrl> session_ctrl = nullptr,
        uint64_t device_gen = 0ULL)
        : cam_client_(cam_client),
          sensor_id_(sensor_id),
          dev_cb_(dev_cb),
          result_mode_(0),
          session_ctrl_(std::move(session_ctrl)),
          shared_(std::make_shared<DeviceSharedState>()),
          last_op_(nullptr)
    {
        if (!session_ctrl_) {
            session_ctrl_ = std::make_shared<DijunCamSessionCtrl>();
            session_ctrl_->AttachClient(cam_client_);
            session_ctrl_->active_gen = 1ULL;
            session_ctrl_->has_active_dev = true;
            device_gen = 1ULL;
        }
        shared_->owned_session_id = owned_session_id;
        shared_->device_gen = device_gen;
        shared_->superseded = 0;
        ResetDefaultSettings();
    }

    ~DijunCameraDeviceImpl() override
    {
        const bool was_closed = __atomic_exchange_n(&shared_->closed, true, __ATOMIC_ACQ_REL);
        StopActiveStreams();
        pthread_mutex_lock(&session_ctrl_->mu);
        const bool still_owner =
            (__atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) == 0) &&
            (shared_->device_gen == 0ULL || session_ctrl_->active_gen == shared_->device_gen);
        if (still_owner) {
            const uint64_t sid = __atomic_exchange_n(&shared_->owned_session_id, 0ULL, __ATOMIC_ACQ_REL);
            const uint64_t live_sid = cam_client_ ? cam_client_->session_id() : 0ULL;
            if (!was_closed || sid != 0ULL || live_sid != 0ULL) {
                DijunInCamFlashController::Instance().ForceOff("device_dtor");
                if (cam_client_) {
                    if (sid != 0ULL) {
                        (void)cam_client_->ReleaseSessionIfMatches(sid, 0);
                    }
                    const uint64_t rem_sid = cam_client_->session_id();
                    if (rem_sid != 0ULL) {
                        CAM_LOGW("~DijunCameraDeviceImpl sensor=%u fallback releasing active session=0x%llx (owned_was=0x%llx)",
                                 sensor_id_, (unsigned long long)rem_sid, (unsigned long long)sid);
                        (void)cam_client_->ReleaseSession(0);
                    }
                }
            }
            if (!was_closed) {
                DijunTorchDynApi::Instance().SetCameraBusy(0);
            }
            session_ctrl_->FinishCameraCloseAndUnlock();
            return;
        }
        pthread_mutex_unlock(&session_ctrl_->mu);
    }

    uint64_t TakeOwnedSessionId()
    {
        return __atomic_exchange_n(&shared_->owned_session_id, 0ULL, __ATOMIC_ACQ_REL);
    }

    void MarkSuperseded()
    {
        __atomic_store_n(&shared_->superseded, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&shared_->closed, true, __ATOMIC_RELEASE);
        DijunStreamOperatorImpl *cur_op = nullptr;
        sptr<HdiBase> cur_keep;
        pthread_mutex_lock(&shared_->settings_lock);
        cur_op = last_op_;
        cur_keep = last_op_holder_;
        pthread_mutex_unlock(&shared_->settings_lock);
        if (cur_op) {
            cur_op->NotifyProducerWake();
        }
    }

    void SetInitialOperationMode(uint32_t op_mode)
    {
        pthread_mutex_lock(&shared_->settings_lock);
        shared_->settings.operation_mode = op_mode;
        pthread_mutex_unlock(&shared_->settings_lock);
    }

    /* Wave C1 Pillar 2 (P0-2 fix): Apply verified cam_ext_ctrl.v1 UDS state directly to
     * shared_settings_ and push live UpdateSettings() to xring_cam_host / Os4AidlHalBackend. */
    int32_t ApplyExtCtrlState(const struct dijun_cam_ext_state &st)
    {
        if (__atomic_load_n(&shared_->closed, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) != 0) {
            return 0;
        }
        if (!dijun_cam_ext_validate_state(&st)) {
            return -EINVAL;
        }
        struct dijun_cam_settings ssnap{};
        pthread_mutex_lock(&shared_->settings_lock);
        dijun_cam_ext_apply_to_settings(&st, &shared_->settings);
        if ((st.ext_mask & DIJUN_C1_EXT_FLAG_HFR_SLMT) != 0u) {
            if (st.hfr_slmt_mode == 1u) {
                shared_->settings.operation_mode = OHOS::Camera::OHOS_OP_MODE_HIGH_FRAME_RATE;
                shared_->settings.fps_min = 120;
                shared_->settings.fps_max = 120;
                shared_->settings.capture_intent = 3u;
            } else if (st.hfr_slmt_mode == 2u || st.hfr_slmt_mode == 3u) {
                shared_->settings.operation_mode = OHOS::Camera::OHOS_OP_MODE_HIGH_FRAME_RATE;
                shared_->settings.fps_min = 240;
                shared_->settings.fps_max = 240;
                shared_->settings.capture_intent = 3u;
            }
        }
        ssnap = shared_->settings;
        pthread_mutex_unlock(&shared_->settings_lock);

        int32_t rc = 0;
        if (cam_client_ && cam_client_->is_connected() && cam_client_->session_id() != 0ULL) {
            rc = cam_client_->UpdateSettings(ssnap);
        }
        CAM_LOGI("ApplyExtCtrlState sensor=%u gen=%u ext_mask=0x%02x hald8_color=%u ml=%u dv=%u hfr=%u ur=%u rc=%d",
                 sensor_id_, st.generation, st.ext_mask, st.hald8_color_style, st.master_lens_mm,
                 st.spatial_dap_vision_mode, st.hfr_slmt_mode, st.ultraraw_mode, rc);
        return rc;
    }

    void SnapshotSettings(struct dijun_cam_settings *out)
    {
        if (!out) return;
        pthread_mutex_lock(&shared_->settings_lock);
        *out = shared_->settings;
        pthread_mutex_unlock(&shared_->settings_lock);
    }

    void ResetDefaultSettings()
    {
        pthread_mutex_lock(&shared_->settings_lock);
        memset(&shared_->settings, 0, sizeof(shared_->settings));
        shared_->settings.ae_mode = 1u;
        shared_->settings.af_mode = 3u;
        shared_->settings.awb_mode = 1u;
        shared_->settings.flash_mode = 0u;
        shared_->settings.fps_min = 24;
        shared_->settings.fps_max = 30;
        shared_->settings.jpeg_quality = 90u;
        shared_->settings.capture_intent = 1u;
        shared_->settings.zoom_ratio_x100 = 100u;
        shared_->committed_stream_w = 0u;
        shared_->committed_stream_h = 0u;
        shared_->active_phys_lens = sensor_id_;
        pthread_mutex_unlock(&shared_->settings_lock);
        __atomic_store_n(&shared_->zoom_ratio_x100, 100u, __ATOMIC_RELEASE);
        __atomic_store_n(&shared_->last_zoom_emit_ns, 0ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&shared_->ambient_low_light, 0u, __ATOMIC_RELEASE);
        enabled_results_.clear();
    }

    void EnsureSessionActive()
    {
        if (!cam_client_) {
            return;
        }
        if (__atomic_load_n(&shared_->closed, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) != 0) {
            return;
        }
        pthread_mutex_lock(&session_ctrl_->mu);
        if (__atomic_load_n(&shared_->closed, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) != 0 ||
            (shared_->device_gen != 0ULL && session_ctrl_->active_gen != shared_->device_gen)) {
            pthread_mutex_unlock(&session_ctrl_->mu);
            return;
        }
        if (cam_client_->session_id() == 0ULL) {
            char cam_id[16];
            snprintf(cam_id, sizeof(cam_id), "device/%u", sensor_id_);
            struct dijun_cam_acquire_resp resp{};
            int arc = cam_client_->AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, cam_id, sensor_id_, &resp);
            if (arc == 0 && resp.session_id != 0ULL) {
                if (__atomic_load_n(&shared_->closed, __ATOMIC_ACQUIRE) ||
                    __atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) != 0 ||
                    (shared_->device_gen != 0ULL && session_ctrl_->active_gen != shared_->device_gen)) {
                    (void)cam_client_->ReleaseSessionIfMatches(resp.session_id, 0);
                    __atomic_store_n(&shared_->owned_session_id, 0ULL, __ATOMIC_RELEASE);
                    CAM_LOGW("Device EnsureSessionActive(%s) inactive mid-acquire -> released orphan session=0x%llx",
                             cam_id, (unsigned long long)resp.session_id);
                    pthread_mutex_unlock(&session_ctrl_->mu);
                    return;
                }
                __atomic_store_n(&shared_->owned_session_id, resp.session_id, __ATOMIC_RELEASE);
            }
            CAM_LOGI("Device EnsureSessionActive(%s) rc=%d session=0x%llx",
                     cam_id, arc, (unsigned long long)resp.session_id);
        }
        pthread_mutex_unlock(&session_ctrl_->mu);
    }

    void StopActiveStreams()
    {
        DijunStreamOperatorImpl *old_op = nullptr;
        sptr<HdiBase> old_holder;
        pthread_mutex_lock(&shared_->settings_lock);
        old_op = last_op_;
        old_holder = last_op_holder_;
        last_op_ = nullptr;
        last_op_holder_ = nullptr;
        pthread_mutex_unlock(&shared_->settings_lock);
        if (old_op) {
            old_op->ClearStreams();
        } else if (__atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) == 0 &&
                   !__atomic_load_n(&shared_->closed, __ATOMIC_ACQUIRE) &&
                   cam_client_ && cam_client_->is_connected()) {
            const uint64_t sid = __atomic_load_n(&shared_->owned_session_id, __ATOMIC_ACQUIRE);
            const uint64_t cur_sid = cam_client_->session_id();
            if (cur_sid != 0ULL && (sid == 0ULL || sid == cur_sid)) {
                (void)cam_client_->StopStream(DIJUN_CAM_STOP_REASON_KEEP_WARM_HW);
            }
        }
    }

    /* [slot 2: +0x010] V1_0::GetStreamOperator */
    virtual int32_t GetStreamOperator(const sptr<HdiBase> &cb, sptr<HdiBase> &streamOperator)
    {
        return GetStreamOperatorImpl(cb, streamOperator, 0u);
    }

    /* [slot 3: +0x018] V1_0::UpdateSettings */
    virtual int32_t UpdateSettings(const std::vector<uint8_t> &settings)
    {
        if (__atomic_load_n(&shared_->closed, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) != 0) {
            return 0;
        }
        bool zoom_only_has_zoom = false;
        bool zoom_only_has_prepare = false;
        uint8_t zoom_only_prepare_val = 0u;
        const bool is_zoom_only = OHOS::Camera::OhosMetadataCodec::IsZoomOnlyControlBlob(
            settings, &zoom_only_has_zoom, &zoom_only_has_prepare, &zoom_only_prepare_val);

        pthread_mutex_lock(&shared_->settings_lock);
        const struct dijun_cam_settings prev_s = shared_->settings;
        const uint8_t prev_flash = shared_->settings.flash_mode;
        const uint8_t prev_light_ctrl = shared_->settings.light_status_ctrl;
        const uint8_t prev_prepare_zoom = shared_->settings.zoom_prepare_state;
        const uint8_t prev_filter_type = shared_->settings.filter_type;
        const uint8_t prev_xmage_effect = shared_->settings.xmage_color_effect;
        const uint8_t prev_cs_active = shared_->settings.color_style_active;
        const uint8_t prev_cs_type = shared_->settings.color_style_type;
        float prev_cs_params[7]{};
        memcpy(prev_cs_params, shared_->settings.color_style_params, sizeof(prev_cs_params));
        const uint32_t prev_zoom_x100 = __atomic_load_n(&shared_->zoom_ratio_x100, __ATOMIC_ACQUIRE);
        const uint32_t comm_w = shared_->committed_stream_w;
        const uint32_t comm_h = shared_->committed_stream_h;
        if (is_zoom_only && !zoom_only_has_zoom && zoom_only_has_prepare &&
            zoom_only_prepare_val == prev_prepare_zoom) {
            /* Deduplicate repeated OHOS_CAMERA_ZOOMSMOOTH_PREPARE_ENABLE/DISABLE bursts atomically */
            pthread_mutex_unlock(&shared_->settings_lock);
            return 0;
        }
        pthread_mutex_unlock(&shared_->settings_lock);

        int32_t ufmin = 0, ufmax = 0;
        const bool upd_has_fps =
            (!is_zoom_only && !settings.empty() &&
             OHOS::Camera::OhosMetadataCodec::ExtractControlFpsRange(settings, ufmin, ufmax));
        const bool prev_lit = DijunInCamFlashController::Instance().IsLit();
        ApplyControlSettingsBlob(
            settings, sensor_id_, &shared_->settings, &shared_->zoom_ratio_x100,
            &shared_->settings_lock, -1, comm_w, comm_h);
        /* b000034: Never block 15s-25s reconnecting a dead/disconnected peer inside UpdateSettings();
         * settings are already latched in shared_->settings and will sync on next CommitStreams(). */
        const bool has_live_session =
            (cam_client_ != nullptr && cam_client_->is_connected() && cam_client_->session_id() != 0ULL);

        const uint32_t new_zoom_x100 = __atomic_load_n(&shared_->zoom_ratio_x100, __ATOMIC_ACQUIRE);
        struct dijun_cam_settings ssnap{};
        bool phys_lens_changed = false;
        bool effective_zoom_only = is_zoom_only;
        pthread_mutex_lock(&shared_->settings_lock);
        if (upd_has_fps) {
            ++shared_->explicit_fps_gen;
        }
        ssnap = shared_->settings;
        if (!effective_zoom_only && comm_w > 0u && comm_h > 0u) {
            /* Even when camera_service sends a full merged settings parcel on zoom tap/drag,
             * keep the <1 ms non-blocking async lens-switch & digital-relay fastpath active
             * whenever only zoom/crop/prepare fields actually changed. */
            struct dijun_cam_settings norm_prev = prev_s;
            struct dijun_cam_settings norm_cur = ssnap;
            norm_prev.zoom_ratio_x100 = 0u;
            norm_prev.zoom_prepare_state = 0u;
            norm_prev.zoom_direction = 0u;
            norm_prev.zoom_only_fastpath = 0u;
            norm_prev.crop_x = 0u; norm_prev.crop_y = 0u; norm_prev.crop_w = 0u; norm_prev.crop_h = 0u;
            norm_cur.zoom_ratio_x100 = 0u;
            norm_cur.zoom_prepare_state = 0u;
            norm_cur.zoom_direction = 0u;
            norm_cur.zoom_only_fastpath = 0u;
            norm_cur.crop_x = 0u; norm_cur.crop_y = 0u; norm_cur.crop_w = 0u; norm_cur.crop_h = 0u;
            const bool zoom_delta_only =
                (ssnap.af_trigger == 0u && ssnap.ae_precapture_trigger == 0u &&
                 memcmp(&norm_prev, &norm_cur, sizeof(norm_prev)) == 0 &&
                 (new_zoom_x100 != prev_zoom_x100 ||
                  ssnap.zoom_prepare_state != prev_prepare_zoom ||
                  ssnap.zoom_direction != prev_s.zoom_direction ||
                  ssnap.crop_x != prev_s.crop_x || ssnap.crop_y != prev_s.crop_y ||
                  ssnap.crop_w != prev_s.crop_w || ssnap.crop_h != prev_s.crop_h));
            if (zoom_delta_only) {
                effective_zoom_only = true;
            }
        }
        ssnap.zoom_only_fastpath = effective_zoom_only ? 1u : 0u;
        shared_->settings.af_trigger = 0u;
        /* R4P8-C1 R2: Hysteresis physical lens routing strictly matching ServerCore
         * RouteZoomAndConfigureLocked (UW <95 / >=98, Tele >=480 / <460). During active
         * smooth-zoom drag (zoom_prepare_state != 0), do NOT overwrite active_phys_lens early
         * and do NOT abort in-flight Night still until drag settles or commits. */
        uint32_t old_phys_lens = shared_->active_phys_lens;
        uint32_t new_phys_lens = sensor_id_;
        if (sensor_id_ == 0u) {
            const uint32_t uw_exit_thresh = (old_phys_lens == 2u) ? 98u : 95u;
            const uint32_t tele_enter_thresh = (old_phys_lens == 3u) ? 460u : 480u;
            if (new_zoom_x100 < uw_exit_thresh) {
                new_phys_lens = 2u;
            } else if (new_zoom_x100 >= tele_enter_thresh) {
                new_phys_lens = 3u;
            } else {
                new_phys_lens = 0u;
            }
        }
        const bool is_zoom_drag_defer = (ssnap.zoom_prepare_state != 0u);
        if (!is_zoom_drag_defer && new_phys_lens != old_phys_lens) {
            shared_->active_phys_lens = new_phys_lens;
            phys_lens_changed = true;
        }
        DijunStreamOperatorImpl *op_snap = last_op_;
        sptr<HdiBase> op_keep = last_op_holder_;
        pthread_mutex_unlock(&shared_->settings_lock);

        /* Cancel in-flight night multi-frame still BEFORE dispatching UpdateSettings to Sidecar
         * so Binder thread never blocks on Night io_lock_. */
        if (phys_lens_changed) {
            if (op_snap) {
                (void)op_snap->CancelInFlightNightStillForLensSwitch();
            }
        }

        int32_t rc = (has_live_session && cam_client_) ? cam_client_->UpdateSettings(ssnap) : 0;
        if (rc == -ETIMEDOUT || rc == -ECONNRESET || rc == -EPIPE || rc == -ENOTCONN) {
            /* R3.2-D: shared_->settings is already atomically latched and re-synced on worker
             * recovery / next ConfigureStreams. Never propagate raw -ETIMEDOUT (-110) back to
             * OHOS camera_service (which drops hdiCameraDevice_ and triggers 7400201 fatal error). */
            CAM_LOGE("UpdateSettings transient worker recovery rc=%d (sensor=%u op=%u fps=[%d,%d]) -> returning 0",
                     rc, sensor_id_, ssnap.operation_mode, ssnap.fps_min, ssnap.fps_max);
            rc = 0;
        }
        const uint32_t z100 = new_zoom_x100;
        const uint64_t now_ns = daemon_monotonic_ns();
        const bool zoom_changed = (z100 != prev_zoom_x100);
        const bool zoom_settled = (ssnap.zoom_prepare_state == 0u && prev_prepare_zoom != 0u);
        const bool now_lit = DijunInCamFlashController::Instance().IsLit();
        const bool color_meta_changed =
            (ssnap.filter_type != prev_filter_type) ||
            (ssnap.xmage_color_effect != prev_xmage_effect) ||
            (ssnap.color_style_active != prev_cs_active) ||
            (ssnap.color_style_type != prev_cs_type) ||
            (memcmp(ssnap.color_style_params, prev_cs_params, sizeof(prev_cs_params)) != 0);
        bool emit_zoom_now = false;
        if (zoom_changed || zoom_settled) {
            const uint32_t zdiff = (z100 >= prev_zoom_x100) ? (z100 - prev_zoom_x100) : (prev_zoom_x100 - z100);
            const uint64_t prev_emit = __atomic_load_n(&shared_->last_zoom_emit_ns, __ATOMIC_ACQUIRE);
            if (zoom_settled || zdiff >= 10u || now_ns < prev_emit || (now_ns - prev_emit) >= 16000000ULL) {
                emit_zoom_now = true;
            }
        }
        if (dev_cb_.GetRefPtr() &&
            (ssnap.flash_mode != prev_flash || now_lit != prev_lit ||
             ssnap.light_status_ctrl != prev_light_ctrl || color_meta_changed || emit_zoom_now)) {
            pthread_mutex_lock(&shared_->result_emit_lock);
            struct dijun_cam_frame_meta smeta{};
            smeta.ae_mode = ssnap.ae_mode;
            smeta.af_mode = ssnap.af_mode;
            smeta.awb_mode = ssnap.awb_mode;
            smeta.focus_state = 1u;
            smeta.awb_state = 0u;
            smeta.flash_mode = ssnap.flash_mode;
            smeta.flash_state = DijunInCamFlashController::IsRearFlashSensor(sensor_id_) ? 1u : 0u;
            smeta.exposure_state = 2u; /* CONVERGED */
            smeta.light_status = (__atomic_load_n(&shared_->ambient_low_light, __ATOMIC_ACQUIRE) != 0u) ? 1u : 2u;
            smeta.crop_x = ssnap.crop_x;
            smeta.crop_y = ssnap.crop_y;
            smeta.crop_w = ssnap.crop_w;
            smeta.crop_h = ssnap.crop_h;
            smeta.current_fps = (ssnap.fps_max >= 15 && ssnap.fps_max <= 240)
                                    ? static_cast<uint32_t>(ssnap.fps_max)
                                    : 30u;
            smeta.exposure_us = __atomic_load_n(&shared_->last_exp_us, __ATOMIC_ACQUIRE);
            smeta.analog_gain_iso = __atomic_load_n(&shared_->last_iso_gain, __ATOMIC_ACQUIRE);
            smeta.applied_filter_type = ssnap.filter_type;
            smeta.applied_xmage_effect = ssnap.xmage_color_effect;
            smeta.applied_color_style_valid = ssnap.color_style_active;
            if (ssnap.color_style_active != 0u) {
                memcpy(smeta.applied_color_style, ssnap.color_style_params, sizeof(smeta.applied_color_style));
            }
            if (!effective_zoom_only) {
                DijunVi530xEvdevReader::Instance().EnrichRearFrameMeta(sensor_id_, smeta);
            } else {
                DijunVi530xEvdevReader::Instance().EnrichRearFrameMetaCachedOnly(sensor_id_, smeta);
            }
            float z_min = 1.0f, z_max = 10.0f;
            OhosMetadataCodec::ResolveSensorZoomRange(sensor_id_, z_min, z_max);
            std::vector<uint8_t> res_blob;
            OhosMetadataCodec::BuildCaptureResult(smeta, res_blob, z100, ssnap.video_stab_mode, z_min, z_max);
            EmitDeviceResult(dev_cb_, now_ns, res_blob);
            if (emit_zoom_now) {
                __atomic_store_n(&shared_->last_zoom_emit_ns, now_ns, __ATOMIC_RELEASE);
            }
            pthread_mutex_unlock(&shared_->result_emit_lock);
        }
        return rc;
    }

    /* [slot 4: +0x020] V1_0::SetResultMode */
    virtual int32_t SetResultMode(int32_t mode)
    {
        result_mode_ = mode;
        return 0;
    }

    /* [slot 5: +0x028] V1_0::GetEnabledResults */
    virtual int32_t GetEnabledResults(std::vector<int32_t> &results)
    {
        pthread_mutex_lock(&shared_->settings_lock);
        results = enabled_results_;
        pthread_mutex_unlock(&shared_->settings_lock);
        return 0;
    }

    /* [slot 6: +0x030] V1_0::EnableResult */
    virtual int32_t EnableResult(const std::vector<int32_t> &results)
    {
        pthread_mutex_lock(&shared_->settings_lock);
        for (size_t i = 0; i < results.size(); ++i) {
            bool exists = false;
            for (size_t j = 0; j < enabled_results_.size(); ++j) {
                if (enabled_results_[j] == results[i]) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                enabled_results_.push_back(results[i]);
            }
        }
        pthread_mutex_unlock(&shared_->settings_lock);
        return 0;
    }

    /* [slot 7: +0x038] V1_0::DisableResult */
    virtual int32_t DisableResult(const std::vector<int32_t> &results)
    {
        pthread_mutex_lock(&shared_->settings_lock);
        if (results.empty()) {
            enabled_results_.clear();
        } else {
            for (size_t i = 0; i < results.size(); ++i) {
                for (size_t j = 0; j < enabled_results_.size();) {
                    if (enabled_results_[j] == results[i]) {
                        enabled_results_.erase(enabled_results_.begin() + static_cast<ptrdiff_t>(j));
                    } else {
                        ++j;
                    }
                }
            }
        }
        pthread_mutex_unlock(&shared_->settings_lock);
        return 0;
    }

    /* [slot 8: +0x040] V1_0::Close */
    virtual int32_t Close()
    {
        const bool is_superseded_pre = (__atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) != 0);
        CAM_LOGW("Close camera sensor=%u superseded=%d", sensor_id_, is_superseded_pre ? 1 : 0);
        bool was_closed = __atomic_exchange_n(&shared_->closed, true, __ATOMIC_ACQ_REL);
        StopActiveStreams();
        pthread_mutex_lock(&session_ctrl_->mu);
        const bool still_owner =
            (__atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) == 0) &&
            (shared_->device_gen == 0ULL || session_ctrl_->active_gen == shared_->device_gen);
        if (!still_owner) {
            /* W43-CAM + b000028-T2: Re-checked under session_ctrl_->mu AFTER StopActiveStreams().
             * A stale/superseded device proxy closing concurrently with or after OpenCamera()/
             * EntireCloseDevice() MUST NEVER release the new camera's live session or clear camera_busy! */
            pthread_mutex_unlock(&session_ctrl_->mu);
            return 0;
        }
        /* W37-P1-1b: 必须在释放 camera_busy 互斥锁之前强制熄灭相机内闪光，确保零残留 */
        DijunInCamFlashController::Instance().ForceOff("device_close");
        const uint64_t sid = __atomic_exchange_n(&shared_->owned_session_id, 0ULL, __ATOMIC_ACQ_REL);
        int rc = 0;
        if (cam_client_) {
            if (sid != 0ULL) {
                rc = cam_client_->ReleaseSessionIfMatches(sid, 0);
            }
            /* b000028-T2: Fallback guarantee — while holding session_ctrl_->mu as verified
             * active owner, if cam_client_ still holds ANY active session (e.g. reconnected S2),
             * release it unconditionally so camera_active.state="1" never blocks torch with -16. */
            const uint64_t rem_sid = cam_client_->session_id();
            if (rem_sid != 0ULL) {
                CAM_LOGW("Close sensor=%u fallback releasing active session=0x%llx (owned_was=0x%llx)",
                         sensor_id_, (unsigned long long)rem_sid, (unsigned long long)sid);
                int frc = cam_client_->ReleaseSession(0);
                if (rc == 0) rc = frc;
            }
        }
        if (!was_closed) {
            DijunTorchDynApi::Instance().SetCameraBusy(0);
        }
        /* Wave C4 R1 P0-1/P1-1: Defer UDS disconnect if Stage-2 DPS is in flight; otherwise
         * cleanly close idle UDS only when zero concurrent RPCs remain (DisconnectIfIdle). */
        session_ctrl_->FinishCameraCloseAndUnlock();
        return rc;
    }

    /* [slot 9: +0x048] GetVersion */
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1u;
        minorVer = 7u;
        return 0;
    }

    /* [slot 10: +0x050] IsProxy */
    virtual bool IsProxy() { return false; }

    /* [slot 11: +0x058] GetDesc */
    virtual const std::u16string GetDesc() { return u"ohos.hdi.camera.v1_7.ICameraDevice"; }

    /* [slot 12: +0x060] V1_1::GetStreamOperator_V1_1 */
    virtual int32_t GetStreamOperator_V1_1(const sptr<HdiBase> &cb, sptr<HdiBase> &op)
    {
        return GetStreamOperatorImpl(cb, op, 1u);
    }

    /* [slot 13: +0x068] V1_1::GetDefaultSettings */
    virtual int32_t GetDefaultSettings(std::vector<uint8_t> &settings)
    {
        struct dijun_cam_sensor_desc desc{};
        DefaultSensorDesc(sensor_id_, desc);
        OhosMetadataCodec::BuildDefaultSettings(desc, settings);
        return 0;
    }

    /* [slot 14: +0x070] V1_2::GetStreamOperator_V1_2 */
    virtual int32_t GetStreamOperator_V1_2(const sptr<HdiBase> &cb, sptr<HdiBase> &op)
    {
        return GetStreamOperatorImpl(cb, op, 2u);
    }

    /* [slot 15: +0x078] V1_2::GetStatus */
    virtual int32_t GetStatus(const std::vector<uint8_t> &metaIn, std::vector<uint8_t> &metaOut)
    {
        (void)metaIn;
        struct dijun_cam_settings ssnap{};
        pthread_mutex_lock(&shared_->settings_lock);
        ssnap = shared_->settings;
        pthread_mutex_unlock(&shared_->settings_lock);

        struct dijun_cam_frame_meta meta{};
        meta.ae_mode = ssnap.ae_mode;
        meta.af_mode = ssnap.af_mode;
        meta.awb_mode = ssnap.awb_mode;
        meta.focus_state = 1u;
        meta.awb_state = 0u;
        meta.flash_mode = ssnap.flash_mode;
        meta.flash_state = DijunInCamFlashController::IsRearFlashSensor(sensor_id_) ? 1u : 0u;
        meta.exposure_state = 2u; /* CONVERGED */
        meta.light_status = (__atomic_load_n(&shared_->ambient_low_light, __ATOMIC_ACQUIRE) != 0u) ? 1u : 2u;
        meta.crop_x = ssnap.crop_x;
        meta.crop_y = ssnap.crop_y;
        meta.crop_w = ssnap.crop_w;
        meta.crop_h = ssnap.crop_h;
        meta.operation_mode = ssnap.operation_mode;
        meta.exposure_us = ((ssnap.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_EXP) != 0u &&
                            ssnap.manual_exposure_ns >= 1000ULL)
                               ? static_cast<uint32_t>(ssnap.manual_exposure_ns / 1000ULL)
                               : 16666u;
        meta.analog_gain_iso = ((ssnap.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_ISO) != 0u &&
                                ssnap.manual_iso > 0u)
                                   ? ssnap.manual_iso
                                   : 100u;
        meta.wb_kelvin = ssnap.manual_wb_kelvin;
        meta.focus_distance_diopters = ((ssnap.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_FOCUS) != 0u)
                                           ? ssnap.manual_focus_distance
                                           : 1.0f;
        if (ssnap.zoom_prepare_state != 0u) {
            DijunVi530xEvdevReader::Instance().EnrichRearFrameMetaCachedOnly(sensor_id_, meta);
        } else {
            DijunVi530xEvdevReader::Instance().EnrichRearFrameMeta(sensor_id_, meta);
        }
        meta.current_fps = (ssnap.fps_max >= 15 && ssnap.fps_max <= 240)
                               ? static_cast<uint32_t>(ssnap.fps_max)
                               : 30u;
        /* P0-2 + R3.5.5 F3: Include 0x10050005 (currentZoom), 0x10000021 (currentFps),
         * 0x10010003 (exMode), and full sensor zoom range [z_min, z_max]. */
        const uint32_t cur_zoom_x100 = __atomic_load_n(&shared_->zoom_ratio_x100, __ATOMIC_ACQUIRE);
        float z_min = 1.0f, z_max = 10.0f;
        OhosMetadataCodec::ResolveSensorZoomRange(sensor_id_, z_min, z_max);
        OhosMetadataCodec::BuildDeviceStatus(meta, cur_zoom_x100, metaOut, ssnap.video_stab_mode, z_min, z_max);
        return 0;
    }

    /* [slot 16: +0x080] V1_2::Reset */
    virtual int32_t Reset()
    {
        /* P0-4: NEVER call Close()/ReleaseSession(0) on Reset()!
         * Only stop active stream workers and reset session settings while preserving
         * cam_client_ and valid session_id_ so subsequent mode switches (Session 2)
         * reuse this device without -107 (-ENOTCONN). */
        CAM_LOGI("Reset camera sensor=%u (preserving session=0x%llx)",
                 sensor_id_,
                 cam_client_ ? (unsigned long long)cam_client_->session_id() : 0ULL);
        {
            DijunStreamOperatorImpl *cur_op = nullptr;
            sptr<HdiBase> cur_keep;
            pthread_mutex_lock(&shared_->settings_lock);
            cur_op = last_op_;
            cur_keep = last_op_holder_;
            pthread_mutex_unlock(&shared_->settings_lock);
            if (cur_op) {
                cur_op->ClearStreams();
            } else if (!__atomic_load_n(&shared_->closed, __ATOMIC_ACQUIRE) &&
                       __atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) == 0 &&
                       cam_client_ && cam_client_->is_connected()) {
                const uint64_t sid = __atomic_load_n(&shared_->owned_session_id, __ATOMIC_ACQUIRE);
                const uint64_t cur_sid = cam_client_->session_id();
                if (cur_sid != 0ULL && (sid == 0ULL || sid == cur_sid)) {
                    (void)cam_client_->StopStream(DIJUN_CAM_STOP_REASON_KEEP_WARM_HW);
                }
            }
        }
        DijunInCamFlashController::Instance().ForceOff("device_reset");
        ResetDefaultSettings();
        /* b000034: If cam_client_ is already disconnected or has no active session (whether dropped
         * before Reset() during ReleaseStreams or during ClearStreams), NEVER block 15s calling
         * EnsureSessionActive() inside Reset(); defer reconnect until next CommitStreams/OpenCamera. */
        if (!__atomic_load_n(&shared_->closed, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) == 0 &&
            cam_client_ && cam_client_->is_connected() && cam_client_->session_id() != 0ULL) {
            /* W42-P1: Preserve healthy warm hardware session across same-camera mode switches
             * (NIGHT <-> QUICK_SHOT <-> CAPTURE <-> PORTRAIT <-> PRO) to eliminate flush()
             * ERROR_REQUEST(2) storms, ~450ms reopen black frames, and cold AWB resets.
             * Incompatible switches (VIDEO<->PHOTO, larger resolution, broken stream, or
             * Close()/sensor switch) still cleanly tear down and rebuild on the host side. */
            struct dijun_cam_settings rsnap{};
            pthread_mutex_lock(&shared_->settings_lock);
            rsnap = shared_->settings;
            pthread_mutex_unlock(&shared_->settings_lock);
            (void)cam_client_->UpdateSettings(rsnap);
        }
        return 0;
    }

    /* [slot 17: +0x088] V1_3::GetStreamOperator_V1_3 */
    virtual int32_t GetStreamOperator_V1_3(const sptr<HdiBase> &cb, sptr<HdiBase> &op)
    {
        return GetStreamOperatorImpl(cb, op, 3u);
    }

    /* [slot 18: +0x090] V1_3::GetSecureCameraSeq */
    virtual int32_t GetSecureCameraSeq(uint64_t &seqId)
    {
        seqId = 0ULL;
        return 0;
    }

    /* [slot 19: +0x098] V1_4::GetStreamOperator_V1_4 */
    virtual int32_t GetStreamOperator_V1_4(const sptr<HdiBase> &cb, sptr<HdiBase> &op)
    {
        return GetStreamOperatorImpl(cb, op, 4u);
    }

    /* [slot 20: +0x0a0] V1_5::GetStreamOperator_V1_5 */
    virtual int32_t GetStreamOperator_V1_5(const sptr<HdiBase> &cb, sptr<HdiBase> &op)
    {
        return GetStreamOperatorImpl(cb, op, 5u);
    }

    /* [slot 21: +0x0a8] V1_7::SetColorCube */
    virtual int32_t SetColorCube(int32_t fd, uint32_t size, bool enable)
    {
        int32_t rc = 0;
        const bool inactive = __atomic_load_n(&shared_->closed, __ATOMIC_ACQUIRE) ||
                              (__atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) != 0);
        if (cam_client_ && !inactive) {
            if (!enable && (!cam_client_->is_connected() || cam_client_->session_id() == 0ULL)) {
                /* DisableColorCube on an already disconnected/released session is a no-op;
                 * never block 15s-33s re-acquiring a dead peer during teardown! */
                rc = 0;
            } else {
                EnsureSessionActive();
                if (cam_client_->is_connected() && cam_client_->session_id() != 0ULL) {
                    rc = cam_client_->SetColorCube(fd, size, enable);
                }
            }
        }
        if (fd >= 0) {
            close(fd);
        }
        return rc;
    }
#if defined(DIJUN_HOST_UNITTEST)
    uint32_t TestActivePhysLens() const noexcept
    {
        pthread_mutex_lock(&shared_->settings_lock);
        const uint32_t v = shared_->active_phys_lens;
        pthread_mutex_unlock(&shared_->settings_lock);
        return v;
    }
    uint32_t TestSettingsZoomX100() const noexcept
    {
        pthread_mutex_lock(&shared_->settings_lock);
        const uint32_t v = shared_->settings.zoom_ratio_x100;
        pthread_mutex_unlock(&shared_->settings_lock);
        return v;
    }
    uint64_t TestOwnedSessionId() const noexcept
    {
        return __atomic_load_n(&shared_->owned_session_id, __ATOMIC_ACQUIRE);
    }
    bool TestIsSuperseded() const noexcept
    {
        return __atomic_load_n(&shared_->superseded, __ATOMIC_ACQUIRE) != 0;
    }
#endif

private:
    int32_t GetStreamOperatorImpl(const sptr<HdiBase> &cb, sptr<HdiBase> &streamOperator, uint32_t minor_ver)
    {
        StopActiveStreams();
        auto *op = new DijunStreamOperatorImpl(
            cam_client_, sensor_id_, dev_cb_, cb, &shared_->settings, &shared_->zoom_ratio_x100,
            &shared_->closed, minor_ver, &shared_->result_emit_lock, &shared_->ambient_low_light,
            &shared_->settings_lock, shared_, &shared_->committed_stream_w, &shared_->committed_stream_h,
            &shared_->explicit_fps_gen);
        op->SetSharedTelemetryPtrs(
            &shared_->last_exp_us,
            &shared_->last_iso_gain,
            &shared_->owned_session_id,
            &shared_->superseded,
            session_ctrl_,
            shared_->device_gen);
        sptr<HdiBase> new_holder(op);
        pthread_mutex_lock(&shared_->settings_lock);
        last_op_ = op;
        last_op_holder_ = new_holder;
        pthread_mutex_unlock(&shared_->settings_lock);
        streamOperator = new_holder;
        CAM_LOGI("GetStreamOperator_V1_%u sensor=%u has_op=%d has_cb=%d",
                 minor_ver, sensor_id_, op ? 1 : 0, cb.GetRefPtr() ? 1 : 0);
        return 0;
    }
    DijunCamClientSession *cam_client_;
    uint32_t sensor_id_;
    sptr<HdiBase> dev_cb_;
    int32_t result_mode_;
    std::shared_ptr<DijunCamSessionCtrl> session_ctrl_;
    std::shared_ptr<DeviceSharedState> shared_;
    std::vector<int32_t> enabled_results_;
    DijunStreamOperatorImpl *last_op_;
    sptr<HdiBase> last_op_holder_;
};

/* Binary-exact `.115` `V1_3::ImageBufferInfoExt` (0x70 B) / `V1_2::ImageBufferInfo` (0x30 B) */
struct ImageBufferInfoExtLite {
    sptr<HdiBase> metadata;
    sptr<HdiBase> imageHandle;
    bool          isGainMapValid;
    uint8_t       pad11[7];
    sptr<HdiBase> gainMapHandle;
    bool          isDepthMapValid;
    uint8_t       pad21[7];
    sptr<HdiBase> depthMapHandle;
    bool          isUnrefocusImageValid;
    uint8_t       pad31[7];
    sptr<HdiBase> unrefocusImage;
    bool          isHighBitDepthLinearImageValid;
    uint8_t       pad41[7];
    sptr<HdiBase> highBitDepthLinearImage;
    bool          isExifMetadataValid;
    uint8_t       pad51[7];
    sptr<HdiBase> exifMetadata;
    bool          isMakerInfoValid;
    uint8_t       pad61[7];
    sptr<HdiBase> makerInfo;
};
typedef char check_img_buf_ext_sz_[(sizeof(ImageBufferInfoExtLite) == 0x70) ? 1 : -1];

/* ============================================================================
 * Binary-Exact `V1_8::IImageProcessSession` Implementation (+0x000..+0x070)
 * ============================================================================ */
class DijunImageProcessSessionImpl : public HdiBase {
public:
    DijunImageProcessSessionImpl(
        DijunCamClientSession *cam_client,
        const sptr<HdiBase> &cb,
        std::shared_ptr<DijunCamSessionCtrl> session_ctrl = nullptr)
        : cam_client_(cam_client),
          cb_(cb),
          session_ctrl_(std::move(session_ctrl)),
          exec_mode_(0),
          completed_count_(0u)
    {
        pthread_mutex_init(&mu_, nullptr);
        memset(&last_done_, 0, sizeof(last_done_));
    }

    ~DijunImageProcessSessionImpl() override
    {
        pthread_mutex_destroy(&mu_);
    }

    void EnqueuePendingImage(const std::string &imageId)
    {
        if (imageId.empty()) {
            return;
        }
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < pending_ids_.size(); ++i) {
            if (pending_ids_[i] == imageId) {
                pthread_mutex_unlock(&mu_);
                if (session_ctrl_) {
                    session_ctrl_->RegisterPendingDps(imageId);
                }
                return;
            }
        }
        if (pending_ids_.size() >= 64u) {
            pending_ids_.erase(pending_ids_.begin());
        }
        pending_ids_.push_back(imageId);
        pthread_mutex_unlock(&mu_);
        if (session_ctrl_) {
            session_ctrl_->RegisterPendingDps(imageId);
        }
    }

    /* [slot 2: +0x010] GetCoucurrency */
    virtual int32_t GetCoucurrency(int32_t mode, int32_t &taskCount)
    {
        (void)mode;
        taskCount = 4;
        return 0;
    }

    /* [slot 3: +0x018] GetPendingImages */
    virtual int32_t GetPendingImages(std::vector<std::string> &imageIds)
    {
        pthread_mutex_lock(&mu_);
        imageIds = pending_ids_;
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    /* [slot 4: +0x020] SetExecutionMode */
    virtual int32_t SetExecutionMode(int32_t mode)
    {
        exec_mode_ = mode;
        return 0;
    }

    /* [slot 5: +0x028] ProcessImage */
    virtual int32_t ProcessImage(const std::string &imageId)
    {
        if (!cam_client_ || imageId.empty()) {
            return -1;
        }
        if (session_ctrl_) {
            session_ctrl_->RegisterPendingDps(imageId);
        }
        int hq_fd = -1, rel_fence = -1;
        struct dijun_cam_dps_done_msg done{};
        int rc = cam_client_->ProcessImageStage2(imageId.c_str(), &hq_fd, &rel_fence, &done);
        daemon_wait_close_fence(rel_fence);

        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < pending_ids_.size(); ++i) {
            if (pending_ids_[i] == imageId) {
                pending_ids_.erase(pending_ids_.begin() + static_cast<ptrdiff_t>(i));
                break;
            }
        }
        if (rc == 0) {
            last_done_ = done;
            ++completed_count_;
        }
        sptr<HdiBase> cb_snap = cb_;
        pthread_mutex_unlock(&mu_);

        /* Notify DPS completion (success or failure) so deferred Close() can reclaim idle UDS */
        if (session_ctrl_) {
            session_ctrl_->CompletePendingDps(imageId);
        }

        HdiBase *raw_cb = cb_snap.GetRefPtr();
        if (raw_cb) {
            void **vtbl = *reinterpret_cast<void ***>(raw_cb);
            if (vtbl) {
                if (rc == 0) {
                    /* Emit V1_3::OnProcessDoneExt (slot 8) or V1_2::OnProcessDone (slot 2) + OnStatusChanged(IDLE=0, slot 3) */
                    uint32_t maj = 1u, min = 2u;
                    if (vtbl[5]) {
                        typedef int32_t (*GetVerFn)(HdiBase *, uint32_t &, uint32_t &);
                        (void)reinterpret_cast<GetVerFn>(vtbl[5])(raw_cb, maj, min);
                    }
                    ImageBufferInfoExtLite binfo{};
                    if ((maj > 1u || (maj == 1u && min >= 3u)) && vtbl[8]) {
                        typedef int32_t (*OnDoneExtFn)(HdiBase *, const std::string &, const ImageBufferInfoExtLite &);
                        (void)reinterpret_cast<OnDoneExtFn>(vtbl[8])(raw_cb, imageId, binfo);
                    } else if (vtbl[2]) {
                        typedef int32_t (*OnDoneFn)(HdiBase *, const std::string &, const ImageBufferInfoExtLite &);
                        (void)reinterpret_cast<OnDoneFn>(vtbl[2])(raw_cb, imageId, binfo);
                    }
                    if (vtbl[3]) {
                        typedef int32_t (*OnStatusFn)(HdiBase *, int32_t);
                        (void)reinterpret_cast<OnStatusFn>(vtbl[3])(raw_cb, 0 /* SESSION_STATUS_IDLE */);
                    }
                } else if (vtbl[4]) {
                    typedef int32_t (*OnErrFn)(HdiBase *, const std::string &, int32_t);
                    (void)reinterpret_cast<OnErrFn>(vtbl[4])(raw_cb, imageId, 1 /* ERROR_INVALID_ID */);
                }
            }
        }
        if (hq_fd >= 0) {
            close(hq_fd);
        }
        return rc;
    }

    /* [slot 6: +0x030] RemoveImage */
    virtual int32_t RemoveImage(const std::string &imageId)
    {
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < pending_ids_.size(); ++i) {
            if (pending_ids_[i] == imageId) {
                pending_ids_.erase(pending_ids_.begin() + static_cast<ptrdiff_t>(i));
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        if (session_ctrl_) {
            session_ctrl_->CompletePendingDps(imageId);
        }
        return 0;
    }

    /* [slot 7: +0x038] Interrupt */
    virtual int32_t Interrupt()
    {
        HdiBase *raw_cb = cb_.GetRefPtr();
        if (raw_cb) {
            void **vtbl = *reinterpret_cast<void ***>(raw_cb);
            if (vtbl && vtbl[3]) {
                typedef int32_t (*OnStatusFn)(HdiBase *, int32_t);
                (void)reinterpret_cast<OnStatusFn>(vtbl[3])(raw_cb, 0 /* SESSION_STATUS_IDLE */);
            }
        }
        return 0;
    }

    /* [slot 8: +0x040] Reset */
    virtual int32_t Reset()
    {
        pthread_mutex_lock(&mu_);
        pending_ids_.clear();
        pthread_mutex_unlock(&mu_);
        if (session_ctrl_) {
            session_ctrl_->ClearAllPendingDps();
        }
        return 0;
    }

    /* [slot 9: +0x048] GetVersion */
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1u;
        minorVer = 8u;
        return 0;
    }

    /* [slot 10: +0x050] IsProxy */
    virtual bool IsProxy() { return false; }

    /* [slot 11: +0x058] GetDesc */
    virtual const std::u16string GetDesc() { return u"ohos.hdi.camera.v1_8.IImageProcessSession"; }

    /* [slot 12: +0x060] ProcessImage_V1_8 */
    virtual int32_t ProcessImage_V1_8(const std::string &imageId, const sptr<HdiBase> &meta)
    {
        (void)meta;
        return ProcessImage(imageId);
    }

    /* [slot 13: +0x068] GetPendingImages_V1_8 */
    virtual int32_t GetPendingImages_V1_8(const sptr<HdiBase> &meta, std::vector<std::string> &imageIds)
    {
        (void)meta;
        return GetPendingImages(imageIds);
    }

    /* [slot 14: +0x070] RemoveImage_V1_8 */
    virtual int32_t RemoveImage_V1_8(const std::string &imageId, const sptr<HdiBase> &meta)
    {
        (void)meta;
        return RemoveImage(imageId);
    }

    uint32_t completed_count() const
    {
        pthread_mutex_lock(&mu_);
        uint32_t c = completed_count_;
        pthread_mutex_unlock(&mu_);
        return c;
    }

    struct dijun_cam_dps_done_msg last_done() const
    {
        pthread_mutex_lock(&mu_);
        struct dijun_cam_dps_done_msg d = last_done_;
        pthread_mutex_unlock(&mu_);
        return d;
    }

private:
    DijunCamClientSession *cam_client_;
    sptr<HdiBase> cb_;
    std::shared_ptr<DijunCamSessionCtrl> session_ctrl_;
    int32_t exec_mode_;
    mutable pthread_mutex_t mu_;
    std::vector<std::string> pending_ids_;
    uint32_t completed_count_;
    struct dijun_cam_dps_done_msg last_done_;
};

/* ============================================================================
 * Exact 36-slot `V1_7::ICameraHost` Implementation (+0x000..+0x118)
 * ============================================================================ */
class DijunCameraHostImpl : public HdiBase {
public:
    explicit DijunCameraHostImpl(DijunCamClientSession *cam_client)
        : cam_client_(cam_client),
          host_cb_ver_(0u),
          last_torch_cam_id_("device/0"),
          torch_on_(false),
          session_ctrl_(std::make_shared<DijunCamSessionCtrl>()),
          active_dev_(nullptr)
    {
        pthread_mutex_init(&cb_mu_, nullptr);
        session_ctrl_->AttachClient(cam_client_);
        DijunTorchDynApi::Instance().SetCallback(&DijunCameraHostImpl::OnTorchBridgeEvent, this);
    }

    std::shared_ptr<DijunCamSessionCtrl> session_ctrl() const noexcept
    {
        return session_ctrl_;
    }

    ~DijunCameraHostImpl() override
    {
        DijunTorchDynApi::Instance().SetCallback(nullptr, nullptr);
        DijunInCamFlashController::Instance().ForceOff("host_dtor");
        DijunCameraDeviceImpl *old_dev = nullptr;
        sptr<HdiBase> old_holder;
        pthread_mutex_lock(&session_ctrl_->mu);
        old_dev = active_dev_;
        old_holder = active_dev_holder_;
        active_dev_ = nullptr;
        active_dev_holder_ = nullptr;
        pthread_mutex_unlock(&session_ctrl_->mu);
        if (old_dev) {
            old_dev->StopActiveStreams();
            DijunTorchDynApi::Instance().SetCameraBusy(0);
        }
        old_holder = nullptr;
        session_ctrl_->DetachClient();
        pthread_mutex_destroy(&cb_mu_);
    }

    /* [slot 2: +0x010] V1_0::SetCallback */
    virtual int32_t SetCallback(const sptr<HdiBase> &cbObj)
    {
        pthread_mutex_lock(&cb_mu_);
        host_cb_ = cbObj;
        host_cb_ver_ = 10u;
        last_emitted_torch_status_ = -1;
        last_emitted_torch_cid_.clear();
        pthread_mutex_unlock(&cb_mu_);
        DijunTorchDynApi::Instance().SetCallback(&DijunCameraHostImpl::OnTorchBridgeEvent, this);
        return 0;
    }

    /* [slot 3: +0x018] V1_0::GetCameraIds */
    virtual int32_t GetCameraIds(std::vector<std::string> &ids)
    {
        ids.clear();
        struct dijun_cam_enum_resp eresp{};
        if (cam_client_ && cam_client_->EnumCameras(&eresp) == 0 && eresp.count > 0u) {
            uint32_t n = (eresp.count <= DIJUN_CAM_MAX_SENSORS) ? eresp.count : DIJUN_CAM_MAX_SENSORS;
            for (uint32_t i = 0; i < n; ++i) {
                ids.emplace_back(eresp.sensors[i].camera_id);
            }
        } else {
            ids.emplace_back("device/0"); /* 后置逻辑主摄 (DEFAULT) */
            ids.emplace_back("device/1"); /* 前置默认 (OV32B) */
            ids.emplace_back("device/2"); /* 后置超广角 14mm (S5KJN1) */
            ids.emplace_back("device/3"); /* 后置长焦 120mm (IMX858) */
        }
        bool has_wide = false;
        bool has_front_wide = false;
        for (size_t i = 0; i < ids.size(); ++i) {
            if (ids[i] == "device/4") {
                has_wide = true;
            } else if (ids[i] == "device/5") {
                has_front_wide = true;
            }
        }
        if (!has_wide) {
            /* 暴露后置 24mm 广角物理镜头供 ChoosePhysicalCameras 与 getCameraDevices(BACK) 使用 */
            ids.emplace_back("device/4");
        }
        if (!has_front_wide) {
            /* W42-CAM: 暴露前置 26mm 广角物理镜头供 `.115` 新 API getCameraDevices(FRONT, [WIDE_ANGLE]) 使用，
             * 彻底根除 `front cameras new API failed: cameraDeviceList is null [7400201]`！ */
            ids.emplace_back("device/5");
        }
        session_ctrl_->MaybeDisconnectIdleAfterQuery();
        return 0;
    }

    /* [slot 4: +0x020] V1_0::GetCameraAbility */
    virtual int32_t GetCameraAbility(const std::string &cameraId, std::vector<uint8_t> &cameraAbility)
    {
        int sid = ParseCameraSensorId(cameraId);
        uint32_t u_sid = (sid >= 0) ? static_cast<uint32_t>(sid) : 0u;
        const uint32_t query_sid = (u_sid == 4u) ? 0u : ((u_sid == 5u) ? 1u : u_sid);
        struct dijun_cam_sensor_desc desc{};
        if (!cam_client_ || cam_client_->GetCameraAbility(query_sid, cameraId.c_str(), &desc) != 0) {
            DefaultSensorDesc(u_sid, desc);
        } else if (u_sid == 4u) {
            desc.sensor_id = 4u;
            snprintf(desc.camera_id, sizeof(desc.camera_id), "device/4");
            snprintf(desc.sensor_name, sizeof(desc.sensor_name), "ovx9100_wide");
        } else if (u_sid == 5u) {
            desc.sensor_id = 5u;
            desc.facing = DIJUN_CAM_FACING_FRONT;
            snprintf(desc.camera_id, sizeof(desc.camera_id), "device/5");
            snprintf(desc.sensor_name, sizeof(desc.sensor_name), "ov32b_wide");
        }
        OhosMetadataCodec::BuildCameraAbility(desc, cameraAbility);
        session_ctrl_->MaybeDisconnectIdleAfterQuery();
        return 0;
    }

    /* [slot 5: +0x028] V1_0::OpenCamera */
    virtual int32_t OpenCamera(const std::string &cameraId, const sptr<HdiBase> &callbackObj, sptr<HdiBase> &device)
    {
        return OpenCameraInternal(cameraId, callbackObj, device);
    }

    /* [slot 6: +0x030] V1_0::SetFlashlight */
    virtual int32_t SetFlashlight(const std::string &cameraId, bool isEnable)
    {
        pthread_mutex_lock(&cb_mu_);
        if (!cameraId.empty()) {
            last_torch_cam_id_ = cameraId;
        }
        std::string cid = last_torch_cam_id_;
        const uint32_t mem_ma = last_nonzero_torch_ma_;
        pthread_mutex_unlock(&cb_mu_);

        DijunTorchDynApi::Instance().SetCallback(&DijunCameraHostImpl::OnTorchBridgeEvent, this);
        /* Flush any pending debounced camera-release so tapping Torch right after Camera close
         * never fails with transient -EBUSY. */
        DijunTorchDynApi::Instance().FlushPendingRelease();

        uint32_t req_per_ch_ma = 0u;
        uint32_t cap_per_ch_ma = kDijunTorchPerChMaxMa;
        bool conf_loaded = false;
        if (isEnable) {
            bool thermal_shutoff = false;
            req_per_ch_ma = ResolveRememberedTorchPerChMa(mem_ma, &thermal_shutoff, &cap_per_ch_ma, &conf_loaded);
            if (thermal_shutoff || req_per_ch_ma == 0u) {
                CAM_LOGW("SetFlashlight(%s, on) blocked by thermal shutoff (conf_loaded=%d cap_per_ch=%u)",
                         cid.c_str(), conf_loaded ? 1 : 0, cap_per_ch_ma);
                EmitTorchSnapshot(2, cid, true, true);
                return -EBUSY;
            }
        }
        int rc = DijunTorchDynApi::Instance().Set(isEnable ? 1 : 0, req_per_ch_ma);
        CAM_LOGW("SetFlashlight(%s, en=%d) conf_loaded=%d remembered_per_ch_ma=%u req_per_ch_ma=%u cap_per_ch_ma=%u rc=%d",
                 cid.c_str(), isEnable ? 1 : 0, conf_loaded ? 1 : 0,
                 req_per_ch_ma, req_per_ch_ma, cap_per_ch_ma, rc);
        if (rc == -EBUSY) {
            EmitTorchSnapshot(2, cid, true, true);
            return rc;
        }
        if (rc != 0) {
            return rc;
        }
        if (isEnable && req_per_ch_ma >= kDijunTorchPerChMinMa) {
            pthread_mutex_lock(&cb_mu_);
            last_nonzero_torch_ma_ = req_per_ch_ma;
            pthread_mutex_unlock(&cb_mu_);
        }
        __atomic_store_n(&torch_on_, isEnable, __ATOMIC_RELEASE);
        {
            char ext_path[256];
            if (dijun_torch_resolve_ext_power_path(ext_path, sizeof(ext_path))) {
                int wrc = dijun_torch_atomic_write_ext_power_state_ex(
                    ext_path, isEnable ? 1 : 0, isEnable ? 255u : 0u, isEnable ? 1 : 0);
                if (wrc != 0) {
                    CAM_LOGW("SetFlashlight: atomic write %s failed rc=%d", ext_path, wrc);
                }
            }
        }
        EmitTorchSnapshot(isEnable ? 1 : 0, cid, true, true);
        return 0;
    }

    /* [slot 7: +0x038] V1_0::GetVersion */
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1u;
        minorVer = 7u;
        return 0;
    }

    /* [slot 8: +0x040] ICameraHost::IsProxy */
    virtual bool IsProxy() { return false; }

    /* [slot 9: +0x048] ICameraHost::AsObject */
    virtual sptr<IRemoteObject> AsObject() { return nullptr; }

    /* [slot 10: +0x050] V1_1::OpenCamera_V1_1 */
    virtual int32_t OpenCamera_V1_1(const std::string &cameraId, const sptr<HdiBase> &cb, sptr<HdiBase> &device)
    {
        return OpenCameraInternal(cameraId, cb, device);
    }

    /* [slot 11: +0x058] V1_1::Prelaunch */
    virtual int32_t Prelaunch(const void *config)
    {
        (void)config;
        if (cam_client_) {
            (void)cam_client_->PrelaunchWarmup(0u, 0u, 0u);
            if (session_ctrl_) {
                session_ctrl_->MaybeDisconnectIdleAfterQuery();
            }
        }
        CAM_LOGI("Prelaunch warm-up ok");
        return 0;
    }

    /* [slot 12: +0x060] V1_2::OpenCamera_V1_2 */
    virtual int32_t OpenCamera_V1_2(const std::string &cameraId, const sptr<HdiBase> &cb, sptr<HdiBase> &device)
    {
        return OpenCameraInternal(cameraId, cb, device);
    }

    /* [slot 13: +0x068] V1_2::NotifyDeviceStateChangeInfo */
    virtual int32_t NotifyDeviceStateChangeInfo(int notifyType, int deviceState)
    {
        (void)notifyType;
        (void)deviceState;
        return 0;
    }

    /* [slot 14: +0x070] V1_2::SetCallback_V1_2 */
    virtual int32_t SetCallback_V1_2(const sptr<HdiBase> &cbObj)
    {
        pthread_mutex_lock(&cb_mu_);
        host_cb_ = cbObj;
        host_cb_ver_ = 12u;
        last_emitted_torch_status_ = -1;
        last_emitted_torch_cid_.clear();
        pthread_mutex_unlock(&cb_mu_);
        DijunTorchDynApi::Instance().SetCallback(&DijunCameraHostImpl::OnTorchBridgeEvent, this);
        return 0;
    }

    /* [slot 15: +0x078] V1_2::SetFlashlight_V1_2 */
    virtual int32_t SetFlashlight_V1_2(float level)
    {
        DijunTorchDynApi::Instance().SetCallback(&DijunCameraHostImpl::OnTorchBridgeEvent, this);
        DijunTorchDynApi::Instance().FlushPendingRelease();
        pthread_mutex_lock(&cb_mu_);
        const uint32_t mem_ma = last_nonzero_torch_ma_;
        pthread_mutex_unlock(&cb_mu_);
        const bool was_on = __atomic_load_n(&torch_on_, __ATOMIC_ACQUIRE);

        bool thermal_shutoff = false;
        bool conf_loaded = false;
        uint32_t cap_per_ch_ma = kDijunTorchPerChMaxMa;
        const uint32_t rem_per_ch_ma =
            ResolveRememberedTorchPerChMa(mem_ma, &thermal_shutoff, &cap_per_ch_ma, &conf_loaded);
        const DijunTorchV12Decision dec = dijun_torch_decide_v12_transition(
            level, was_on, thermal_shutoff, rem_per_ch_ma, cap_per_ch_ma,
            kDijunTorchPerChMinMa, kDijunTorchPerChMaxMa);

        if (dec.turn_on && (dec.blocked_shutoff || dec.eff_per_ch_ma == 0u)) {
            CAM_LOGW("SetFlashlight_V1_2 level=%.3f blocked by thermal shutoff (conf_loaded=%d remembered_per_ch_ma=%u cap_per_ch=%u)",
                     static_cast<double>(level), conf_loaded ? 1 : 0, rem_per_ch_ma, cap_per_ch_ma);
            EmitTorchSnapshot(2, "", false, true);
            return -EBUSY;
        }
        int rc = DijunTorchDynApi::Instance().Set(dec.turn_on ? 1 : 0, dec.eff_per_ch_ma);
        CAM_LOGW("SetFlashlight_V1_2 level=%.3f was_on=%d opaque_restore=%d conf_loaded=%d remembered_per_ch_ma=%u eff_per_ch_ma=%u cap_per_ch_ma=%u rc=%d",
                 static_cast<double>(level), was_on ? 1 : 0, dec.opaque_click_restored ? 1 : 0,
                 conf_loaded ? 1 : 0, rem_per_ch_ma, dec.eff_per_ch_ma, cap_per_ch_ma, rc);
        if (rc == -EBUSY) {
            EmitTorchSnapshot(2, "", false, true);
            return rc;
        }
        if (rc != 0) {
            return rc;
        }
        if (dec.turn_on && dec.update_mem_ma && dec.eff_per_ch_ma >= kDijunTorchPerChMinMa) {
            pthread_mutex_lock(&cb_mu_);
            last_nonzero_torch_ma_ = dec.eff_per_ch_ma;
            pthread_mutex_unlock(&cb_mu_);
        }
        __atomic_store_n(&torch_on_, dec.turn_on, __ATOMIC_RELEASE);
        {
            /* Never overwrite torch_state.conf; emit atomic torch_ext_power.state to drive
             * Track-6 dijun_ctrl_agent zero-polling inotify watcher (59% restore + thermal). */
            char ext_path[256];
            if (dijun_torch_resolve_ext_power_path(ext_path, sizeof(ext_path))) {
                int wrc = dijun_torch_atomic_write_ext_power_state_ex(
                    ext_path, dec.turn_on ? 1 : 0, dec.ext_level_0_255,
                    dec.opaque_click_restored ? 1 : 0);
                if (wrc != 0) {
                    CAM_LOGW("SetFlashlight_V1_2: atomic write %s failed rc=%d", ext_path, wrc);
                }
            }
        }
        EmitTorchSnapshot(dec.turn_on ? 1 : 0, "", false, true);
        return 0;
    }

    /* [slot 16: +0x080] V1_2::PreCameraSwitch */
    virtual int32_t PreCameraSwitch(const std::string &cameraId)
    {
        (void)cameraId;
        return 0;
    }

    /* [slot 17: +0x088] V1_2::PrelaunchWithOpMode */
    virtual int32_t PrelaunchWithOpMode(const void *config, int32_t operationMode)
    {
        (void)config;
        uint32_t eff_op_mode = 0u;
        if (operationMode >= 0 && operationMode <= 64) {
            __atomic_store_n(&prelaunch_op_mode_, operationMode, __ATOMIC_RELEASE);
            eff_op_mode = static_cast<uint32_t>(operationMode);
        }
        if (cam_client_) {
            (void)cam_client_->PrelaunchWarmup(0u, eff_op_mode, 0u);
            if (session_ctrl_) {
                session_ctrl_->MaybeDisconnectIdleAfterQuery();
            }
        }
        CAM_LOGI("PrelaunchWithOpMode mode=%d warm-up ok", operationMode);
        return 0;
    }

    /* [slot 18: +0x090] V1_3::OpenCamera_V1_3 */
    virtual int32_t OpenCamera_V1_3(const std::string &cameraId, const sptr<HdiBase> &cb, sptr<HdiBase> &device)
    {
        return OpenCameraInternal(cameraId, cb, device);
    }

    /* [slot 19: +0x098] V1_3::OpenSecureCamera */
    virtual int32_t OpenSecureCamera(const std::string &cameraId, const sptr<HdiBase> &cb, sptr<HdiBase> &device)
    {
        return OpenCameraInternal(cameraId, cb, device);
    }

    /* [slot 20: +0x0a0] V1_3::GetResourceCost */
    virtual int32_t GetResourceCost(const std::string &cameraId, CameraResourceCostLite &cost)
    {
        (void)cameraId;
        cost.resourceCost = 50u;
        cost.mutuallyExclusiveCameraIds.clear();
        return 0;
    }

    /* [slot 21: +0x0a8] V1_4::OpenCamera_V1_4 */
    virtual int32_t OpenCamera_V1_4(const std::string &cameraId, const sptr<HdiBase> &cb, sptr<HdiBase> &device)
    {
        return OpenCameraInternal(cameraId, cb, device);
    }

    /* [slot 22: +0x0b0] V1_4::OpenSecureCamera_V1_4 */
    virtual int32_t OpenSecureCamera_V1_4(const std::string &cameraId, const sptr<HdiBase> &cb, sptr<HdiBase> &device)
    {
        return OpenCameraInternal(cameraId, cb, device);
    }

    /* [slot 23: +0x0b8] V1_4::EntireCloseDevice */
    virtual int32_t EntireCloseDevice()
    {
        DijunCameraDeviceImpl *old_dev = nullptr;
        sptr<HdiBase> old_holder;
        uint64_t close_gen = 0ULL;
        pthread_mutex_lock(&session_ctrl_->mu);
        close_gen = ++session_ctrl_->active_gen;
        if (active_dev_) {
            /* Mark superseded BEFORE releasing lock so lingering Close()/dtor on old_dev
             * can NEVER kill a subsequent camera opened right after EntireCloseDevice(). */
            active_dev_->MarkSuperseded();
            old_dev = active_dev_;
            old_holder = active_dev_holder_;
            active_dev_ = nullptr;
            active_dev_holder_ = nullptr;
        }
        pthread_mutex_unlock(&session_ctrl_->mu);
        if (old_dev) {
            old_dev->StopActiveStreams();
        }
        old_holder = nullptr;
        int rc = 0;
        pthread_mutex_lock(&session_ctrl_->mu);
        if (session_ctrl_->active_gen == close_gen) {
            DijunInCamFlashController::Instance().ForceOff("entire_close_device");
            rc = cam_client_ ? cam_client_->ReleaseSession(0) : 0;
            DijunTorchDynApi::Instance().SetCameraBusy(0, true);
            session_ctrl_->FinishCameraCloseAndUnlock();
            return rc;
        }
        pthread_mutex_unlock(&session_ctrl_->mu);
        return rc;
    }

    /* [slot 24: +0x0c0] V1_4::GetCameraStorageSize */
    virtual int32_t GetCameraStorageSize(int64_t &size)
    {
        size = 0;
        return 0;
    }

    /* [slot 25: +0x0c8] V1_5::OpenCamera_V1_5 */
    virtual int32_t OpenCamera_V1_5(const std::string &cameraId, const sptr<HdiBase> &cb, sptr<HdiBase> &device)
    {
        return OpenCameraInternal(cameraId, cb, device);
    }

    /* [slot 26: +0x0d0] V1_5::OpenSecureCamera_V1_5 */
    virtual int32_t OpenSecureCamera_V1_5(const std::string &cameraId, const sptr<HdiBase> &cb, sptr<HdiBase> &device)
    {
        return OpenCameraInternal(cameraId, cb, device);
    }

    /* [slot 27: +0x0d8] V1_6::NotifyStorageLevel */
    virtual int32_t NotifyStorageLevel(int32_t storageLevel)
    {
        (void)storageLevel;
        return 0;
    }

    /* [slot 28: +0x0e0] V1_7::SetCallback_V1_7 */
    virtual int32_t SetCallback_V1_7(const sptr<HdiBase> &cbObj)
    {
        pthread_mutex_lock(&cb_mu_);
        host_cb_ = cbObj;
        host_cb_ver_ = 17u;
        last_emitted_torch_status_ = -1;
        last_emitted_torch_cid_.clear();
        pthread_mutex_unlock(&cb_mu_);
        DijunTorchDynApi::Instance().SetCallback(&DijunCameraHostImpl::OnTorchBridgeEvent, this);
        return 0;
    }

    /* [slot 29: +0x0e8] V1_7::SendCommand */
    virtual int32_t SendCommand(int32_t cmd, const std::vector<int8_t> &param)
    {
        (void)cmd;
        (void)param;
        return 0;
    }

    /* [slot 30: +0x0f0] V1_7::QueryCommand */
    virtual int32_t QueryCommand(int32_t cmd, const std::vector<int8_t> &inParam, std::vector<int8_t> &outParam)
    {
        (void)cmd;
        (void)inParam;
        outParam.clear();
        return 0;
    }

    /* [slot 31: +0x0f8] V1_7::GetFirmwareInfo */
    virtual int32_t GetFirmwareInfo(int32_t type, std::vector<int8_t> &info)
    {
        (void)type;
        info.clear();
        return 0;
    }

    /* [slot 32: +0x100] V1_7::UpdateFirmware */
    virtual int32_t UpdateFirmware(int32_t type)
    {
        (void)type;
        return 0;
    }

    /* [slot 33: +0x108] V1_7::GetPluggableCameraSN */
    virtual int32_t GetPluggableCameraSN(const std::string &cameraId, std::string &sn)
    {
        (void)cameraId;
        sn = "DIJUN-XRING-O1-ISP";
        return 0;
    }

    /* [slot 34: +0x110] V1_7::OpenCamera_V1_7 */
    virtual int32_t OpenCamera_V1_7(const std::string &cameraId, const sptr<HdiBase> &cb, sptr<HdiBase> &device)
    {
        return OpenCameraInternal(cameraId, cb, device);
    }

    /* [slot 35: +0x118] V1_7::OpenSecureCamera_V1_7 */
    virtual int32_t OpenSecureCamera_V1_7(const std::string &cameraId, const sptr<HdiBase> &cb, sptr<HdiBase> &device)
    {
        return OpenCameraInternal(cameraId, cb, device);
    }

    /* Wave C1 Pillar 2 (P0-2 fix): Receive cam_ext_ctrl.v1 state mutations, cache them for
     * subsequent OpenCamera() calls, and immediately push to active DijunCameraDeviceImpl
     * strictly OUTSIDE session_ctrl_->mu to guarantee zero lock inversion or UAF. */
    void ApplyExtCtrlState(const struct dijun_cam_ext_state &st)
    {
        if (!dijun_cam_ext_validate_state(&st)) return;
        pthread_mutex_lock(&cb_mu_);
        ext_ctrl_state_ = st;
        has_ext_ctrl_state_ = true;
        pthread_mutex_unlock(&cb_mu_);

        DijunCameraDeviceImpl *dev = nullptr;
        sptr<HdiBase> dev_keep;
        pthread_mutex_lock(&session_ctrl_->mu);
        dev = active_dev_;
        dev_keep = active_dev_holder_;
        pthread_mutex_unlock(&session_ctrl_->mu);
        if (dev) {
            (void)dev->ApplyExtCtrlState(st);
        }
    }

    static void OnExtCtrlStateChanged(const struct dijun_cam_ext_state *st, void *ctx)
    {
        auto *self = static_cast<DijunCameraHostImpl *>(ctx);
        if (self && st) {
            self->ApplyExtCtrlState(*st);
        }
    }

private:
    int32_t OpenCameraInternal(const std::string &cameraId, const sptr<HdiBase> &cb, sptr<HdiBase> &device)
    {
        device = nullptr;
        if (!cam_client_) {
            return -1;
        }
        int sid = ParseCameraSensorId(cameraId);
        if (sid < 0) {
            return -2;
        }
        DijunCameraDeviceImpl *old_dev = nullptr;
        sptr<HdiBase> old_holder;
        bool had_active_dev = false;
        uint64_t old_owned_sid = 0ULL;
        uint64_t new_gen = 0ULL;
        pthread_mutex_lock(&session_ctrl_->mu);
        ++session_ctrl_->opening_in_progress;
        had_active_dev = (active_dev_ != nullptr);
        new_gen = ++session_ctrl_->active_gen;
        if (active_dev_) {
            old_owned_sid = active_dev_->TakeOwnedSessionId();
            active_dev_->MarkSuperseded();
            old_dev = active_dev_;
            old_holder = active_dev_holder_;
            active_dev_ = nullptr;
            active_dev_holder_ = nullptr;
        }
        pthread_mutex_unlock(&session_ctrl_->mu);
        if (old_dev) {
            /* b000037 Track A: Wake any blocked CaptureStill (8000ms) / QueueFrame (3001ms) on the
             * superseded device immediately so synchronous teardown completes without triggering
             * OHOS camera_service OnError(type=3 -> 12 "Camera in use") on rapid reopen/preemption! */
            cam_client_->SetAbortStillWait(true);
            cam_client_->SetAbortFrameWait(true, false);
            old_dev->StopActiveStreams();
        }
        old_holder = nullptr;

        /* device/4 为后置 24mm 广角物理镜头路由至主摄 sensor 0；device/5 为前置 26mm 广角物理镜头路由至前摄 sensor 1 */
        uint32_t sensor_idx = (sid == 4) ? 0u : ((sid == 5) ? 1u : static_cast<uint32_t>(sid));
        uint32_t req_prio = DIJUN_CAM_PRIO_HMOS_A;
        const char *call_env = getenv("DIJUN_CAM_CELLULAR_CALL_ACTIVE");
        if (call_env && call_env[0] == '1') {
            req_prio = DIJUN_CAM_PRIO_CELLULAR_CALL;
        } else {
            const char *call_path = getenv("DIJUN_CAM_CELLULAR_CALL_STATE_FILE");
            if (!call_path || !call_path[0]) {
                call_path = "/data/vendor/dijun/cellular_call_active.state";
            }
            int cfd = open(call_path, O_RDONLY | O_CLOEXEC);
            if (cfd >= 0) {
                char ch = '0';
                if (read(cfd, &ch, 1) == 1 && ch == '1') {
                    req_prio = DIJUN_CAM_PRIO_CELLULAR_CALL;
                }
                close(cfd);
            }
        }

        pthread_mutex_lock(&session_ctrl_->mu);
        if (session_ctrl_->active_gen != new_gen) {
            --session_ctrl_->opening_in_progress;
            pthread_mutex_unlock(&session_ctrl_->mu);
            return -ECANCELED;
        }
        if (old_dev) {
            cam_client_->SetAbortStillWait(false);
            cam_client_->SetAbortFrameWait(false, false);
        }
        /* Synchronously stop any leftover streams from the superseded device BEFORE acquiring
         * the new session (preserving warm provider lease & glitch-free camera_active.state="1"),
         * and drop stale/dead sockets immediately on -EPIPE/-ETIMEDOUT so rapid preemption
         * never stalls or triggers OHOS OnError(type=3 -> 12 "Camera in use"). */
        if (had_active_dev && cam_client_->is_connected()) {
            int stop_rc = cam_client_->StopStream(DIJUN_CAM_STOP_REASON_KEEP_WARM_HW);
            if (stop_rc == -EPIPE || stop_rc == -ETIMEDOUT || stop_rc == -ECONNRESET || stop_rc == -ENOTCONN) {
                CAM_LOGW("OpenCamera(%s) stale superseded stream stop rc=%d (old_sid=0x%llx) -> disconnecting stale socket",
                         cameraId.c_str(), stop_rc, (unsigned long long)old_owned_sid);
                cam_client_->Disconnect();
            }
        }
        const bool was_busy_before = DijunTorchDynApi::Instance().IsCameraBusyActive();
        DijunInCamFlashController::Instance().ForceOff("open_camera_switch");
        DijunTorchDynApi::Instance().SetCameraBusy(1);

        struct dijun_cam_acquire_resp resp{};
        int rc = cam_client_->AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, cameraId.c_str(), sensor_idx, &resp, req_prio);
        if ((rc == -EPIPE || rc == -ETIMEDOUT || rc == -ECONNRESET || rc == -ENOTCONN) && had_active_dev) {
            CAM_LOGW("OpenCamera(%s) acquire hit stale transport rc=%d -> clean reconnect retry",
                     cameraId.c_str(), rc);
            cam_client_->Disconnect();
            rc = cam_client_->AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, cameraId.c_str(), sensor_idx, &resp, req_prio);
        }
        if (rc == -EBUSY && req_prio < DIJUN_CAM_PRIO_CELLULAR_CALL) {
            /* Post-W48 Anti-7400201 Handover Wait: if Route B (MiuiCamera) is mid-release (<120ms),
             * wait briefly for DIJUN_CAM_EVT_DEVICE_AVAILABLE (0x8401) and retry cleanly! */
            int wait_budget_ms = 160;
            const char *env_hw = getenv("DIJUN_CAM_HANDOVER_WAIT_MS");
            if (env_hw && env_hw[0]) {
                int v = atoi(env_hw);
                if (v >= 0 && v <= 2000) {
                    wait_budget_ms = v;
                }
            }
            int waited_ms = 0;
            while (rc == -EBUSY && waited_ms < wait_budget_ms) {
                (void)cam_client_->PumpAsyncEvents(10);
                waited_ms += 10;
                rc = cam_client_->AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, cameraId.c_str(), sensor_idx, &resp, req_prio);
            }
        }
        if (rc != 0) {
            if (had_active_dev && cam_client_->session_id() != 0ULL) {
                CAM_LOGW("OpenCamera(%s) failed rc=%d after superseding old dev -> releasing orphaned session=0x%llx",
                         cameraId.c_str(), rc, (unsigned long long)cam_client_->session_id());
                (void)cam_client_->ReleaseSession(0);
            }
            DijunTorchDynApi::Instance().SetCameraBusy(0, !was_busy_before);
            --session_ctrl_->opening_in_progress;
            session_ctrl_->FinishCameraCloseAndUnlock();
            CAM_LOGE("OpenCamera(%s) rejected by CameraSessionArbiter: %d", cameraId.c_str(), rc);
            return rc;
        }
        auto *dev = new DijunCameraDeviceImpl(cam_client_, sensor_idx, cb, resp.session_id, session_ctrl_, new_gen);
        const int32_t pre_op = __atomic_load_n(&prelaunch_op_mode_, __ATOMIC_ACQUIRE);
        if (pre_op > 0) {
            dev->SetInitialOperationMode(static_cast<uint32_t>(pre_op));
        }
        active_dev_ = dev;
        active_dev_holder_ = sptr<HdiBase>(dev);
        device = active_dev_holder_;
        --session_ctrl_->opening_in_progress;
        session_ctrl_->OnCameraOpenedLocked();
        pthread_mutex_unlock(&session_ctrl_->mu);

        /* Inherit any previously applied cam_ext_ctrl.v1 extended settings on newly opened device */
        struct dijun_cam_ext_state ext_snap{};
        bool has_ext = false;
        pthread_mutex_lock(&cb_mu_);
        if (has_ext_ctrl_state_) {
            ext_snap = ext_ctrl_state_;
            has_ext = true;
        }
        pthread_mutex_unlock(&cb_mu_);
        if (has_ext) {
            (void)dev->ApplyExtCtrlState(ext_snap);
        }
        CAM_LOGW("OpenCamera(%s) acquired session=0x%llx sensors=0x%x backend=%u gen=%llu",
                 cameraId.c_str(), (unsigned long long)resp.session_id, resp.sensor_mask, resp.reserved,
                 (unsigned long long)new_gen);
        return 0;
    }

    static void OnTorchBridgeEvent(int status_evt, const char *reason, void *ctx)
    {
        auto *self = static_cast<DijunCameraHostImpl *>(ctx);
        if (!self || !reason) {
            return;
        }
        if (strcmp(reason, "watchdog_timeout") == 0 ||
            strcmp(reason, "camera_active") == 0 ||
            strcmp(reason, "camera_preempt") == 0 ||
            strcmp(reason, "camera_released") == 0) {
            __atomic_store_n(&self->torch_on_, (status_evt == 1), __ATOMIC_RELEASE);
            self->EmitTorchSnapshot(status_evt, "", true, false);
        }
    }

    void EmitTorchSnapshot(int32_t status, const std::string &override_cid, bool also_v10, bool force = false)
    {
        pthread_mutex_lock(&cb_mu_);
        sptr<HdiBase> cb = host_cb_;
        uint32_t ver = host_cb_ver_;
        std::string cid = !override_cid.empty() ? override_cid : last_torch_cam_id_;
        if (cid.empty()) {
            cid = "device/0";
        }
        if (!force && status == last_emitted_torch_status_ && cid == last_emitted_torch_cid_) {
            pthread_mutex_unlock(&cb_mu_);
            return;
        }
        last_emitted_torch_status_ = status;
        last_emitted_torch_cid_ = cid;
        pthread_mutex_unlock(&cb_mu_);
        EmitFlashlightStatus(cb, ver, cid, status, also_v10);
    }

    DijunCamClientSession *cam_client_;
    pthread_mutex_t cb_mu_;
    sptr<HdiBase> host_cb_;
    uint32_t host_cb_ver_;
    std::string last_torch_cam_id_;
    bool torch_on_;
    std::shared_ptr<DijunCamSessionCtrl> session_ctrl_;
    DijunCameraDeviceImpl *active_dev_;
    sptr<HdiBase> active_dev_holder_;
    int32_t prelaunch_op_mode_ = 0;
    uint32_t last_nonzero_torch_ma_ = 0u;
    int32_t last_emitted_torch_status_ = -1;
    std::string last_emitted_torch_cid_;
    bool has_ext_ctrl_state_ = false;
    struct dijun_cam_ext_state ext_ctrl_state_{};
};

/* ============================================================================
 * Exact 11-slot `V1_8::IImageProcessService` Implementation (+0x000..+0x050)
 * ============================================================================ */
class DijunImageProcessServiceImpl : public HdiBase {
public:
    explicit DijunImageProcessServiceImpl(
        DijunCamClientSession *cam_client,
        std::shared_ptr<DijunCamSessionCtrl> session_ctrl = nullptr)
        : cam_client_(cam_client), session_ctrl_(std::move(session_ctrl))
    {
    }

    ~DijunImageProcessServiceImpl() override = default;

    /* [slot 2: +0x010] V1_2::CreateImageProcessSession */
    virtual int32_t CreateImageProcessSession(int32_t userId, const sptr<HdiBase> &cb, sptr<HdiBase> &session)
    {
        (void)userId;
        session = sptr<HdiBase>(new DijunImageProcessSessionImpl(cam_client_, cb, session_ctrl_));
        return 0;
    }

    /* [slot 3: +0x018] V1_2::GetVersion */
    virtual int32_t GetVersion(uint32_t &majorVer, uint32_t &minorVer)
    {
        majorVer = 1u;
        minorVer = 8u;
        return 0;
    }

    /* [slot 4: +0x020] IsProxy */
    virtual bool IsProxy() { return false; }

    /* [slot 5: +0x028] AsObject */
    virtual sptr<IRemoteObject> AsObject() { return nullptr; }

    /* [slot 6: +0x030] V1_3::CreateImageProcessSessionExt */
    virtual int32_t CreateImageProcessSessionExt(int32_t userId, const sptr<HdiBase> &cb, sptr<HdiBase> &session)
    {
        return CreateImageProcessSession(userId, cb, session);
    }

    /* [slot 7: +0x038] V1_4::CreateImageProcessSession_V1_4 */
    virtual int32_t CreateImageProcessSession_V1_4(int32_t userId, const sptr<HdiBase> &cb, sptr<HdiBase> &session)
    {
        return CreateImageProcessSession(userId, cb, session);
    }

    /* [slot 8: +0x040] V1_6::CreateImageProcessSession_V1_6 */
    virtual int32_t CreateImageProcessSession_V1_6(int32_t userId, const sptr<HdiBase> &cb, sptr<HdiBase> &session)
    {
        return CreateImageProcessSession(userId, cb, session);
    }

    /* [slot 9: +0x048] V1_7::CreateImageProcessSession_V1_7 */
    virtual int32_t CreateImageProcessSession_V1_7(int32_t userId, const sptr<HdiBase> &cb, sptr<HdiBase> &session)
    {
        return CreateImageProcessSession(userId, cb, session);
    }

    /* [slot 10: +0x050] V1_8::CreateImageProcessSession_V1_8 */
    virtual int32_t CreateImageProcessSession_V1_8(int32_t userId, const sptr<HdiBase> &cb, sptr<HdiBase> &session)
    {
        return CreateImageProcessSession(userId, cb, session);
    }

private:
    DijunCamClientSession *cam_client_;
    std::shared_ptr<DijunCamSessionCtrl> session_ctrl_;
};

} // namespace Camera
} // namespace HDI
} // namespace OHOS

#ifndef DIJUN_HOST_UNITTEST
namespace {

extern "C" {
struct HdfRemoteService *HdfRemoteServiceGet(int32_t serviceId);
bool HdfRemoteServiceSetInterfaceDesc(struct HdfRemoteService *service, const char *descriptor);
bool HdfRemoteServiceWriteInterfaceToken(struct HdfRemoteService *service, struct HdfSBuf *data);
void HdfRemoteServiceRecycle(struct HdfRemoteService *service);

struct HdfSBuf *HdfSbufTypedObtain(uint32_t type);
void HdfSbufRecycle(struct HdfSBuf *sbuf);
bool HdfSbufWriteString(struct HdfSBuf *sbuf, const char *value);
bool HdfSbufWriteUint16(struct HdfSBuf *sbuf, uint16_t value);
bool HdfSbufWriteUint32(struct HdfSBuf *sbuf, uint32_t value);
int HdfSbufWriteRemoteService(struct HdfSBuf *sbuf, struct HdfRemoteService *service);
}

static void dijun_cam_sleep_us(uint32_t usec)
{
    (void)usleep(usec);
}

static_assert(sizeof(struct HdfRemoteService) == offsetof(DijunHdfRemoteHolder, remote),
              "HdfRemoteService layout must end right at DijunHdfRemoteHolder::remote (+0x20)");

int RegisterServiceWithHdfDevmgr(
    const char *svc_name,
    uint16_t dev_class,
    const OHOS::sptr<OHOS::IRemoteObject> &stub)
{
    if (!svc_name || stub == nullptr) {
        return -1;
    }
    DijunHdfRemoteHolder holder{};
    holder.remote = stub;

    static const struct DijunHdfDevmgrApi kApi = {
        HdfRemoteServiceGet,
        HdfRemoteServiceSetInterfaceDesc,
        HdfRemoteServiceWriteInterfaceToken,
        HdfRemoteServiceRecycle,
        HdfSbufTypedObtain,
        HdfSbufRecycle,
        HdfSbufWriteString,
        HdfSbufWriteUint16,
        HdfSbufWriteUint32,
        HdfSbufWriteRemoteService,
        dijun_cam_sleep_us,
    };
    return dijun_hdf_devmgr_register_service(
        &kApi,
        svc_name,
        dev_class,
        reinterpret_cast<struct HdfRemoteService *>(&holder),
        600, /* up to 30s waiting for hdf_devmgr (SA 5100) during coldboot */
        10,
        50000u,
        nullptr);
}

void OnRouteAPreempted(uint64_t victim_sid, uint32_t new_route, void *)
{
    OHOS::HDI::Camera::DijunInCamFlashController::Instance().ForceOff("route_preempted");
    CAM_LOGI("Route A session 0x%llx preempted by route=%u; ISP yielded cleanly & flash forced off",
             (unsigned long long)victim_sid, new_route);
}

void EmergencyFlashOffSignalHandler(int sig)
{
    OHOS::HDI::Camera::DijunInCamFlashController::EmergencyFlashOffAsyncSafe();
    signal(sig, SIG_DFL);
    raise(sig);
}

int RunSelfVerifyProbe(const char *sock_path)
{
    DijunCamClientSession sess;
    sess.SetPreemptCallback(OnRouteAPreempted, nullptr);
    if (sess.Connect(sock_path) != 0) {
        return 1;
    }

    struct dijun_cam_enum_resp eresp{};
    if (sess.EnumCameras(&eresp) != 0 || eresp.count != DIJUN_CAM_MAX_SENSORS) {
        return 2;
    }

    /* Exercise id=0 (ovx9100) and id=1 (ov32b) preview + still JPEG paths */
    const uint32_t test_ids[2] = {0u, 1u};
    for (size_t k = 0; k < 2; ++k) {
        uint32_t sid = test_ids[k];
        char cam_id[16];
        snprintf(cam_id, sizeof(cam_id), "device/%u", sid);

        struct dijun_cam_acquire_resp acq{};
        if (sess.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, cam_id, sid, &acq) != 0) {
            return 3;
        }
        if (sess.ConfigureStreams(1920, 1080, 4096, 3072, true) != 0) {
            return 4;
        }

        uint32_t sz = 64u * 48u * 3u / 2u;
        int mfd = static_cast<int>(syscall(SYS_memfd_create, "dijun_cam_probe", MFD_CLOEXEC));
        int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        if (mfd < 0 || efd < 0 || ftruncate(mfd, sz) != 0) {
            if (mfd >= 0) close(mfd);
            if (efd >= 0) close(efd);
            return 5;
        }
        int out_dmabuf = -1, out_fence = -1;
        struct dijun_cam_frame_meta meta{};
        int rc = sess.QueueFrameZeroCopy(1u, 64u, 48u, sz, mfd, efd, &out_dmabuf, &out_fence, &meta);
        close(mfd);
        close(efd);
        if (out_dmabuf >= 0) close(out_dmabuf);
        if (out_fence >= 0) close(out_fence);
        if (rc != 0) {
            return 6;
        }

        int jfd = -1;
        struct dijun_cam_still_resp sresp{};
        rc = sess.CaptureStill(10u + sid, 128u, 96u, 85u, false, nullptr, &jfd, &sresp);
        if (jfd >= 0) close(jfd);
        if (rc != 0 || sresp.jpeg_bytes < 100u) {
            return 7;
        }
        (void)sess.ReleaseSession(0);
    }
    return 0;
}

} // namespace

int main(int argc, char **argv, char **)
{
    {
        const char *cur_tz = getenv("TZ");
        if (!cur_tz || !cur_tz[0]) {
            (void)setenv("TZ", "CST-8", 0);
        }
        tzset();
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, EmergencyFlashOffSignalHandler);
    signal(SIGINT, EmergencyFlashOffSignalHandler);
    signal(SIGHUP, EmergencyFlashOffSignalHandler);
    signal(SIGQUIT, EmergencyFlashOffSignalHandler);

    if (g_anchor_camera_stubs[0] == nullptr) {
        return 99;
    }

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--self-verify-socket") == 0 && i + 1 < argc) {
            return RunSelfVerifyProbe(argv[i + 1]);
        }
    }

    CAM_LOGW("dijun_camera_daemon (M5) starting (argc=%d, board=%s, exp_tag=%s)",
             argc, (argc > 1) ? argv[1] : "dijun", dijun_cam_build_tag());

    DijunCamClientSession cam_client;
    cam_client.SetPreemptCallback(OnRouteAPreempted, nullptr);
    /* Wave C4 R1 P1-1: Stay at 0 idle UDS connections at boot; lazy connect on first RPC. */

    auto *cam_host_raw = new OHOS::HDI::Camera::DijunCameraHostImpl(&cam_client);
    OHOS::sptr<OHOS::HDI::HdiBase> cam_host_impl(cam_host_raw);
    OHOS::sptr<OHOS::HDI::HdiBase> img_proc_impl(
        new OHOS::HDI::Camera::DijunImageProcessServiceImpl(&cam_client, cam_host_raw->session_ctrl()));

    /* Wave C1 Pillar 2 (P0-2 fixed): Start least-privilege fallback control-plane UDS
     * (`cam_ext_ctrl.v1`) wired directly into DijunCameraHostImpl::OnExtCtrlStateChanged ->
     * DijunCameraDeviceImpl::ApplyExtCtrlState -> cam_client.UpdateSettings -> Os4AidlHalBackend. */
    DijunCamExtCtrlServer ext_ctrl_srv;
    {
        struct dijun_cam_ext_server_cfg ext_cfg{};
        dijun_cam_ext_server_cfg_init(&ext_cfg);
        ext_cfg.on_state_changed = &OHOS::HDI::Camera::DijunCameraHostImpl::OnExtCtrlStateChanged;
        ext_cfg.on_state_changed_ctx = cam_host_raw;
        int erc = ext_ctrl_srv.Start(&ext_cfg);
        if (erc != 0) {
            CAM_LOGW("cam_ext_ctrl.v1 optional UDS server not started (rc=%d), continuing on primary OHOS metadata channel", erc);
        } else {
            CAM_LOGW("cam_ext_ctrl.v1 least-privilege UDS server started on %s (wired to CameraHost)", ext_cfg.socket_path);
        }
    }

    OHOS::sptr<OHOS::IRemoteObject> cam_host_stub =
        OHOS::HDI::ObjectCollector::GetInstance().GetOrNewObject(
            cam_host_impl, u"ohos.hdi.camera.v1_7.ICameraHost");
    OHOS::sptr<OHOS::IRemoteObject> img_proc_stub =
        OHOS::HDI::ObjectCollector::GetInstance().GetOrNewObject(
            img_proc_impl, u"ohos.hdi.camera.v1_8.IImageProcessService");

    int r1 = RegisterServiceWithHdfDevmgr("camera_service", DIJUN_DEVICE_CLASS_CAMERA, cam_host_stub);
    int r2 = RegisterServiceWithHdfDevmgr(
        "camera_image_process_service", DIJUN_DEVICE_CLASS_DEFAULT, img_proc_stub);
    CAM_LOGW("Registered camera_service(rc=%d) and camera_image_process_service(rc=%d)", r1, r2);

    OHOS::IPCSkeleton::SetMaxWorkThreadNum(8);
    OHOS::IPCSkeleton::JoinWorkThread();
    ext_ctrl_srv.Stop();
    if (cam_client.session_id() != 0ULL) {
        (void)cam_client.ReleaseSession(0);
    }
    cam_client.Disconnect();
    OHOS::HDI::Camera::DijunInCamFlashController::Instance().Shutdown();
    OHOS::HDI::Camera::DijunTorchDynApi::Instance().Shutdown();
    return 0;
}
#endif /* !DIJUN_HOST_UNITTEST */
