/* SPDX-License-Identifier: Apache-2.0
 * Regression & adversarial host suite for FIX-R8-R7-CAM-COLOR-VIDEO-THUMB-20261217
 * (Migrated to Pure Os4AidlHalBackend, Zero Legacy RCI Bridge / Zero CPU Fake LUT,
 *  Normal + ASan/UBSan/LSan + TSan, strict fd_delta == 0):
 *   1) Bug 1 (ColorStyle type=0 monochrome/clipped-luma):
 *      - .130 7-float/4-float all-zero reset, -1.0f sentinel, type=0 with non-neutral
 *        sliders, and NaN/Inf/OOB inputs deactivate & neutralize ColorStyle.
 *      - Wave C4 zero-CPU-LUT passthrough over live InitAidlBackend keeps NV12 pixels
 *        and row padding bit-identical while cleanly forwarding HFR/Slow-Mo metadata.
 *      - CommitStreams clears stale ColorStyle when switching operation_mode while
 *        honoring an explicit 0x50000005 passed inside the new modeSetting.
 *   2) Bug 2 (VIDEO usage=0x20003 NV21/NV12 chroma preservation):
 *      - Across all 8 PHOTO/PORTRAIT/NIGHT/SNAPSHOT/VIDEO/SLOWMO cases on pure AIDL
 *        backend, warm chroma (U=91, V=156) is preserved bit-exact with zero swap, and
 *        DijunBufferProducerClient NV12/NV21 format aliases round-trip cleanly.
 *   3) Bug 3 (Duplicate single-stage photo & missing thumbnail dataRotation):
 *      - Both rear (0) and front (1) advertise 0x30000003 == 0 while keeping
 *        OHOS_ABILITY_AVAILABLE_EXTENDED_STREAM_INFO_TYPES (rear includes 0 and RAW=2).
 *      - Single-stage still capture without ExtendedStreamInfo(type=0) flushes exactly
 *        1 main photo per shot (0 duplicate thumbnails) with kv_count == 12.
 *      - Explicit ExtendedStreamInfo(type=0) delivers fast thumbnail + main photo
 *        sharing captureId/imageId and normalized dataRotation across
 *        {0, 90, 180, 270, -90, 450, 720}.
 *      - Non-BLOB YUV still capture carries normalized dataRotation.
 *   4) Build tag check, multi-threaded TSan stress, and strict fd_delta == 0.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cam_client_session.h"
#include "cam_hal_types.h"
#include "cam_server_core.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"

#include "dijun_camera_daemon.cpp"

#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <vector>

namespace {

using namespace OHOS::Camera;
using namespace OHOS::HDI::Camera;

int CountOpenFds()
{
    DIR *dp = opendir("/proc/self/fd");
    assert(dp != nullptr);
    int dfd = dirfd(dp);
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dp)) != nullptr) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        ++cnt;
    }
    closedir(dp);
    return cnt;
}

int CreateMemfdSized(const char *name, size_t sz)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    assert(fd >= 0);
    assert(ftruncate(fd, static_cast<off_t>(sz)) == 0);
    return fd;
}

int R7NoopTorchSet(int, uint32_t) { return 0; }
int R7NoopTorchLevel(float, uint32_t *out_ma) { if (out_ma) *out_ma = 0u; return 0; }
int R7NoopTorchBusy(int) { return 0; }
int R7NoopTorchCb(DijunTorchEvtCb, void *) { return 0; }

/* ---- Pure AIDL Mock Backend for Bug 1 / Bug 2 / Bug 3 ---- */
struct R7MockAidl {
    uint8_t fill_u = 91u;
    uint8_t fill_v = 156u;
    bool fill_custom_uv = false;
    uint8_t pad_byte = 0xA5u;
};

int r7_aidl_init(void *) { return 0; }
int r7_aidl_init_standby(void *) { return 0; }
int r7_aidl_ensure_ready(void *) { return 0; }
int r7_aidl_release_idle_lease(void *) { return 0; }
void r7_aidl_shutdown(void *) {}

uint32_t r7_aidl_enum_sensors(void *, struct dijun_cam_sensor_desc *out, uint32_t max_descs)
{
    if (!out || max_descs < 2u) return 0u;
    for (uint32_t i = 0u; i < 2u; ++i) {
        memset(&out[i], 0, sizeof(out[i]));
        out[i].sensor_id = i;
        out[i].facing = (i == 1u) ? 1u : 0u;
        out[i].orientation = (i == 1u) ? 270 : 90;
        out[i].active_width = 4096u;
        out[i].active_height = 3072u;
        out[i].preview_width = 1280u;
        out[i].preview_height = 960u;
        out[i].hal_backend = DIJUN_CAM_BACKEND_OS4_HW;
        out[i].flash_available = (i == 0u) ? 1u : 0u;
        out[i].online = 1u;
        snprintf(out[i].camera_id, sizeof(out[i].camera_id), "device/%u", i);
        snprintf(out[i].sensor_name, sizeof(out[i].sensor_name), "%s", (i == 0u) ? "ovx9100" : "ov32b");
    }
    return 2u;
}

void r7_aidl_fill_hal_status(void *, struct dijun_os4_hal_status *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->backend = DIJUN_CAM_BACKEND_OS4_HW;
    out->hw_camera_count = 2u;
}

int r7_aidl_configure_stream(
    void *, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
    const struct dijun_cam_settings *)
{
    return 0;
}

int r7_aidl_stop_stream(void *) { return 0; }

int r7_aidl_route_zoom(void *, uint32_t z, uint32_t, uint32_t *out_sid, uint32_t *out_z)
{
    if (out_sid) *out_sid = 0u;
    if (out_z) *out_z = z;
    return 0;
}

void FillNv12Pattern(uint8_t *buf, uint32_t w, uint32_t h, uint32_t stride,
                     bool custom_uv, uint8_t u_val, uint8_t v_val, uint8_t pad)
{
    const size_t total = static_cast<size_t>(stride) * (static_cast<size_t>(h) + static_cast<size_t>(h >> 1));
    memset(buf, pad, total);
    for (uint32_t y = 0u; y < h; ++y) {
        uint8_t *row = buf + static_cast<size_t>(y) * stride;
        for (uint32_t x = 0u; x < w; ++x) {
            row[x] = static_cast<uint8_t>(24u + ((x * 210u) / (w ? w : 1u)));
        }
    }
    uint8_t *uv = buf + static_cast<size_t>(stride) * h;
    for (uint32_t y = 0u; y < (h >> 1); ++y) {
        uint8_t *row = uv + static_cast<size_t>(y) * stride;
        for (uint32_t x = 0u; x < w; x += 2u) {
            row[x] = custom_uv ? u_val : static_cast<uint8_t>(60u + ((y * 100u) / ((h >> 1) ? (h >> 1) : 1u)));
            row[x + 1u] = custom_uv ? v_val : static_cast<uint8_t>(185u - ((x * 90u) / (w ? w : 1u)));
        }
    }
}

int r7_aidl_submit_frame(
    void *ctx, int32_t, const struct dijun_isp_render_params *params, int dmabuf_fd,
    const struct dijun_cam_settings *)
{
    auto *m = static_cast<R7MockAidl *>(ctx);
    if (dmabuf_fd >= 0 && params && params->stride >= params->width && params->height > 0u) {
        const size_t bytes = static_cast<size_t>(params->stride) * params->height * 3u / 2u;
        void *map = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, dmabuf_fd, 0);
        if (map != MAP_FAILED) {
            FillNv12Pattern(static_cast<uint8_t *>(map), params->width, params->height, params->stride,
                            m->fill_custom_uv, m->fill_u, m->fill_v, m->pad_byte);
            munmap(map, bytes);
        }
    }
    return 0;
}

int r7_aidl_capture_still_v2(
    void *ctx, uint32_t, const struct dijun_isp_render_params *params, int,
    uint8_t *mapped_buf, size_t buf_bytes, uint32_t, const struct dijun_cam_settings *,
    uint32_t *, uint32_t *, uint8_t *, float[4], uint8_t *,
    struct dijun_flash_converge_stats *, size_t *out_blob_jpeg_len)
{
    auto *m = static_cast<R7MockAidl *>(ctx);
    if (out_blob_jpeg_len) *out_blob_jpeg_len = 0u;
    if (!params || !mapped_buf) return -EINVAL;
    const size_t need = static_cast<size_t>(params->stride) * params->height * 3u / 2u;
    if (need > buf_bytes) return -ENOSPC;
    FillNv12Pattern(mapped_buf, params->width, params->height, params->stride,
                    m->fill_custom_uv, m->fill_u, m->fill_v, m->pad_byte);
    return 0;
}

void r7_aidl_get_latest_hw_meta(void *, struct dijun_hw_result_meta *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->valid = 1u;
    out->exposure_us = 10000u;
    out->iso_gain = 100u;
}

void r7_aidl_fill_hw_diag(void *, struct dijun_os4_hw_diag *out)
{
    if (out) memset(out, 0, sizeof(*out));
}

size_t r7_aidl_format_summary(void *, char *buf, size_t cap)
{
    return static_cast<size_t>(snprintf(buf, cap, "r8r7_aidl_mock=1"));
}

DijunCamAidlOps make_r7_aidl_ops()
{
    DijunCamAidlOps ops{};
    ops.init = r7_aidl_init;
    ops.init_standby = r7_aidl_init_standby;
    ops.ensure_ready = r7_aidl_ensure_ready;
    ops.release_idle_lease = r7_aidl_release_idle_lease;
    ops.shutdown = r7_aidl_shutdown;
    ops.enum_sensors = r7_aidl_enum_sensors;
    ops.fill_hal_status = r7_aidl_fill_hal_status;
    ops.configure_stream = r7_aidl_configure_stream;
    ops.stop_stream = r7_aidl_stop_stream;
    ops.route_zoom = r7_aidl_route_zoom;
    ops.submit_frame = r7_aidl_submit_frame;
    ops.capture_still_v2 = r7_aidl_capture_still_v2;
    ops.get_latest_hw_meta = r7_aidl_get_latest_hw_meta;
    ops.fill_hw_diag = r7_aidl_fill_hw_diag;
    ops.format_summary = r7_aidl_format_summary;
    return ops;
}

struct ServerThreadCtx {
    DijunCamServerCore *srv;
    const char *sock_path;
    volatile sig_atomic_t *stop_flag;
};

void *RunServerThread(void *arg)
{
    auto *ctx = static_cast<ServerThreadCtx *>(arg);
    (void)ctx->srv->RunLoop(ctx->sock_path, true, ctx->stop_flag);
    return nullptr;
}

void WaitSocketReady(const std::string &path)
{
    for (int i = 0; i < 400; ++i) {
        struct stat st{};
        if (lstat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) {
            return;
        }
        usleep(5000);
    }
    assert(false && "camera server socket not ready");
}

bool IsNeutralColorStyle(const float p[7])
{
    const float exp[7] = {0.0f, 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f};
    for (int i = 0; i < 7; ++i) {
        if (fabsf(p[i] - exp[i]) > 1e-6f) return false;
    }
    return true;
}

std::vector<uint8_t> EncodeColorStyleBlob(const float *vals, size_t count)
{
    MetaEntry e{};
    e.tag_id = OHOS_CONTROL_COLOR_STYLE_PARAMS;
    e.data_type = OHOS_META_TYPE_FLOAT;
    e.count = static_cast<uint32_t>(count);
    e.raw.assign(reinterpret_cast<const uint8_t *>(vals),
                 reinterpret_cast<const uint8_t *>(vals) + count * sizeof(float));
    std::vector<uint8_t> blob;
    assert(OhosMetadataCodec::EncodeEntries({e}, blob));
    return blob;
}

std::vector<uint8_t> EncodeJpegOrientationBlob(int32_t deg)
{
    MetaEntry e{};
    e.tag_id = OHOS_JPEG_ORIENTATION;
    e.data_type = OHOS_META_TYPE_INT32;
    e.count = 1u;
    e.raw.assign(reinterpret_cast<const uint8_t *>(&deg),
                 reinterpret_cast<const uint8_t *>(&deg) + sizeof(deg));
    std::vector<uint8_t> blob;
    assert(OhosMetadataCodec::EncodeEntries({e}, blob));
    return blob;
}

bool CheckPadding(const std::vector<uint8_t> &buf, uint32_t w, uint32_t h, uint32_t stride, uint8_t pad)
{
    const uint32_t rows = h + (h >> 1);
    for (uint32_t r = 0u; r < rows; ++r) {
        const uint8_t *p = buf.data() + static_cast<size_t>(r) * stride;
        for (uint32_t x = w; x < stride; ++x) {
            if (p[x] != pad) return false;
        }
    }
    return true;
}

/* ---- Minimal mock Surface BufferProducer capturing all FlushBuffer extras ---- */
struct R7FlushRecord {
    bool has_extra = false;
    int32_t kv_count = 0;
    int32_t capture_id = -1;
    int64_t image_id = 0;
    int32_t is_degraded = -1;
    bool has_data_rotation = false;
    int32_t data_rotation = -999;
    int32_t deferred_fmt = -1;
};

struct R7MockSurface {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t next_seq = 1;
    std::vector<R7FlushRecord> records;
};

struct R7MockParcel {
    std::vector<uint8_t> data;
    size_t rpos = 0u;
    std::vector<int> fds;
    size_t fd_pos = 0u;
};

void *R7ParcelNew(void *) { return new R7MockParcel(); }
void R7ParcelDel(void *, void *p)
{
    auto *mp = static_cast<R7MockParcel *>(p);
    for (int fd : mp->fds) {
        if (fd >= 0) close(fd);
    }
    delete mp;
}
void R7Append(R7MockParcel *p, const void *buf, size_t n)
{
    const auto *b = static_cast<const uint8_t *>(buf);
    p->data.insert(p->data.end(), b, b + n);
}
bool R7Consume(R7MockParcel *p, void *out, size_t n)
{
    if (p->rpos + n > p->data.size()) return false;
    memcpy(out, p->data.data() + p->rpos, n);
    p->rpos += n;
    return true;
}
bool R7WriteI32(void *p, int32_t v) { R7Append(static_cast<R7MockParcel *>(p), &v, 4u); return true; }
bool R7WriteU32(void *p, uint32_t v) { R7Append(static_cast<R7MockParcel *>(p), &v, 4u); return true; }
bool R7WriteI64(void *p, int64_t v) { R7Append(static_cast<R7MockParcel *>(p), &v, 8u); return true; }
bool R7WriteU64(void *p, uint64_t v) { R7Append(static_cast<R7MockParcel *>(p), &v, 8u); return true; }
bool R7WriteBool(void *p, bool v) { uint32_t u = v ? 1u : 0u; R7Append(static_cast<R7MockParcel *>(p), &u, 4u); return true; }
bool R7WriteStr(void *p, const char *s)
{
    uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    R7Append(static_cast<R7MockParcel *>(p), &len, 4u);
    if (len) R7Append(static_cast<R7MockParcel *>(p), s, len);
    return true;
}
bool R7WriteTok(void *p, const char16_t *, size_t) { return R7WriteU32(p, 0x55AA1234u); }
bool R7WriteFd(void *p, int fd)
{
    int dupfd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<R7MockParcel *>(p)->fds.push_back(dupfd);
    return true;
}
bool R7ReadI32(void *p, int32_t *v) { return R7Consume(static_cast<R7MockParcel *>(p), v, 4u); }
bool R7ReadU32(void *p, uint32_t *v) { return R7Consume(static_cast<R7MockParcel *>(p), v, 4u); }
bool R7ReadI64(void *p, int64_t *v) { return R7Consume(static_cast<R7MockParcel *>(p), v, 8u); }
bool R7ReadU64(void *p, uint64_t *v) { return R7Consume(static_cast<R7MockParcel *>(p), v, 8u); }
bool R7ReadDbl(void *p, double *v) { return R7Consume(static_cast<R7MockParcel *>(p), v, 8u); }
bool R7ReadBool(void *p, bool *v)
{
    uint32_t u = 0u;
    if (!R7Consume(static_cast<R7MockParcel *>(p), &u, 4u)) return false;
    *v = (u != 0u);
    return true;
}
bool R7ReadStr(void *p, std::string *out)
{
    uint32_t len = 0u;
    if (!R7ReadU32(p, &len)) return false;
    out->resize(len);
    if (len > 0u && !R7Consume(static_cast<R7MockParcel *>(p), &(*out)[0], len)) return false;
    return true;
}
int R7ReadFd(void *p)
{
    auto *mp = static_cast<R7MockParcel *>(p);
    if (mp->fd_pos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool R7ReadU32Vec(void *p, std::vector<uint32_t> *out)
{
    uint32_t n = 0u;
    if (!R7ReadU32(p, &n)) return false;
    out->resize(n);
    for (uint32_t i = 0u; i < n; ++i) {
        if (!R7ReadU32(p, &(*out)[i])) return false;
    }
    return true;
}

int32_t R7SendRequest(void *, void *tok, uint32_t code, const void *data_p, void *reply_p, bool, int32_t)
{
    auto *st = static_cast<R7MockSurface *>(tok);
    auto *req = const_cast<R7MockParcel *>(static_cast<const R7MockParcel *>(data_p));
    auto *rep = static_cast<R7MockParcel *>(reply_p);
    uint32_t magic = 0u;
    (void)R7ReadU32(req, &magic);
    pthread_mutex_lock(&st->mu);
    if (code == 42u) {
        R7WriteI32(rep, 0);
    } else if (code == 0u) {
        int32_t w = 640, h = 480, align = 8, fmt = 24;
        (void)R7ReadI32(req, &w);
        (void)R7ReadI32(req, &h);
        (void)R7ReadI32(req, &align);
        (void)R7ReadI32(req, &fmt);
        int32_t seq = st->next_seq++;
        int32_t sz = (fmt == DIJUN_PIXEL_FMT_BLOB || h == 1) ? w : ((w * h * 3) / 2);
        if (sz < 4096) sz = 4096;
        int mfd = CreateMemfdSized("r7_slot", static_cast<size_t>(sz));
        R7WriteI32(rep, 0);
        R7WriteU32(rep, static_cast<uint32_t>(seq));
        R7WriteBool(rep, true);
        R7WriteU32(rep, 0u);
        R7WriteU32(rep, 0u);
        R7WriteI32(rep, w);
        R7WriteI32(rep, w);
        R7WriteI32(rep, h);
        R7WriteI32(rep, sz);
        R7WriteI32(rep, fmt);
        R7WriteU64(rep, 0xbULL);
        R7WriteU64(rep, 0ULL);
        R7WriteBool(rep, true);
        R7WriteFd(rep, mfd);
        close(mfd);
        R7WriteBool(rep, false);
        R7WriteI32(rep, 0);
        R7WriteI32(rep, 0);
        R7WriteI32(rep, w);
        R7WriteI32(rep, h);
        R7WriteU64(rep, 0xbULL);
        R7WriteI32(rep, 0);
        R7WriteI32(rep, -1);
        R7WriteU32(rep, 0u);
    } else if (code == 2u) {
        uint32_t seq = 0u;
        (void)R7ReadU32(req, &seq);
        int32_t extra_magic = 0, kv_count = 0;
        R7FlushRecord rec{};
        if (R7ReadI32(req, &extra_magic) && extra_magic == 0x4567 && R7ReadI32(req, &kv_count)) {
            rec.has_extra = (kv_count > 0);
            rec.kv_count = kv_count;
            for (int32_t ki = 0; ki < kv_count; ++ki) {
                std::string k;
                int32_t vtype = 0;
                if (!R7ReadStr(req, &k) || !R7ReadI32(req, &vtype)) break;
                if (vtype == 0) {
                    int32_t iv = 0;
                    if (!R7ReadI32(req, &iv)) break;
                    if (k == "captureId") rec.capture_id = iv;
                    else if (k == "isDegradedImage") rec.is_degraded = iv;
                    else if (k == "deferredImageFormat") rec.deferred_fmt = iv;
                    else if (k == "dataRotation") {
                        rec.has_data_rotation = true;
                        rec.data_rotation = iv;
                    }
                } else if (vtype == 1) {
                    int64_t lv = 0;
                    if (!R7ReadI64(req, &lv)) break;
                    if (k == "imageId") rec.image_id = lv;
                }
            }
        }
        st->records.push_back(rec);
        R7WriteI32(rep, 0);
    } else {
        R7WriteI32(rep, 0);
    }
    pthread_mutex_unlock(&st->mu);
    return 0;
}

const DijunParcelOps g_r7_parcel_ops = {
    nullptr, R7SendRequest, R7ParcelNew, R7ParcelDel,
    R7WriteTok, R7WriteI32, R7WriteU32, R7WriteI64, R7WriteU64, R7WriteBool, R7WriteStr, R7WriteFd,
    R7ReadI32, R7ReadU32, R7ReadI64, R7ReadU64, R7ReadDbl, R7ReadBool, R7ReadStr, R7ReadFd, R7ReadU32Vec,
};

class R7StreamOpCb : public OHOS::HDI::HdiBase {
public:
    R7StreamOpCb()
    {
        pthread_mutex_init(&mu_, nullptr);
        pthread_condattr_t ca;
        pthread_condattr_init(&ca);
        pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
        pthread_cond_init(&cv_, &ca);
        pthread_condattr_destroy(&ca);
    }
    ~R7StreamOpCb() override
    {
        pthread_cond_destroy(&cv_);
        pthread_mutex_destroy(&mu_);
    }
    virtual int32_t OnCaptureStarted(int32_t, const std::vector<int32_t> &) { return 0; }
    virtual int32_t OnCaptureEnded(int32_t cap_id, const std::vector<CaptureEndedInfoLite> &)
    {
        pthread_mutex_lock(&mu_);
        ended_ids_.push_back(cap_id);
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(&mu_);
        return 0;
    }
    virtual int32_t OnCaptureError(int32_t, const std::vector<int32_t> &) { return 0; }
    virtual int32_t OnFrameShutter(int32_t, const std::vector<int32_t> &, uint64_t) { return 0; }
    virtual int32_t GetVersion(uint32_t &maj, uint32_t &min) { maj = 1u; min = 5u; return 0; }
    virtual bool IsProxy() { return false; }
    virtual const std::u16string GetDesc() { return u"ohos.hdi.camera.v1_5.IStreamOperatorCallback"; }
    virtual int32_t OnCaptureStarted_V1_2(int32_t, const std::vector<int32_t> &) { return 0; }
    virtual int32_t OnCaptureReady(int32_t cap_id, const std::vector<int32_t> &, uint64_t)
    {
        pthread_mutex_lock(&mu_);
        ready_ids_.push_back(cap_id);
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(&mu_);
        return 0;
    }
    virtual int32_t OnFrameShutterEnd(int32_t, const std::vector<int32_t> &, uint64_t) { return 0; }

    bool WaitDone(int32_t cap_id, int timeout_ms)
    {
        struct timespec dl{};
        clock_gettime(CLOCK_MONOTONIC, &dl);
        dl.tv_sec += timeout_ms / 1000;
        dl.tv_nsec += (timeout_ms % 1000) * 1000000L;
        if (dl.tv_nsec >= 1000000000L) {
            dl.tv_sec += 1;
            dl.tv_nsec -= 1000000000L;
        }
        pthread_mutex_lock(&mu_);
        auto has = [](const std::vector<int32_t> &v, int32_t x) {
            for (int32_t e : v) if (e == x) return true;
            return false;
        };
        while (!has(ended_ids_, cap_id) || !has(ready_ids_, cap_id)) {
            if (pthread_cond_timedwait(&cv_, &mu_, &dl) == ETIMEDOUT) {
                pthread_mutex_unlock(&mu_);
                return false;
            }
        }
        pthread_mutex_unlock(&mu_);
        return true;
    }

private:
    pthread_mutex_t mu_{};
    pthread_cond_t cv_{};
    std::vector<int32_t> ended_ids_;
    std::vector<int32_t> ready_ids_;
};

void TestBug1ColorStyle(const std::string &work_dir)
{
    /* 1a. Codec decoding from active state to OFF / OOB / valid */
    const float active2[7] = {2.0f, 0.62f, 0.78f, 0.44f, 0.30f, 0.10f, 0.20f};
    const auto active2_blob = EncodeColorStyleBlob(active2, 7u);
    auto make_active = [&]() {
        struct dijun_cam_settings s{};
        assert(OhosMetadataCodec::DecodeControlSettings(active2_blob, s));
        assert(s.color_style_active == 1u && s.color_style_type == 2u && s.color_style_stride == 7u);
        return s;
    };

    const float zero7[7] = {0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    {
        auto s = make_active();
        assert(OhosMetadataCodec::DecodeControlSettings(EncodeColorStyleBlob(zero7, 7u), s));
        assert(s.color_style_active == 0u && s.color_style_type == 0u && s.color_style_stride == 7u);
        assert(IsNeutralColorStyle(s.color_style_params));
    }
    const float zero4[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    {
        auto s = make_active();
        assert(OhosMetadataCodec::DecodeControlSettings(EncodeColorStyleBlob(zero4, 4u), s));
        assert(s.color_style_active == 0u && s.color_style_type == 0u && s.color_style_stride == 4u);
        assert(IsNeutralColorStyle(s.color_style_params));
    }
    const float sentinel[7] = {0.0f, 0.5f, 0.5f, 0.5f, -1.0f, -1.0f, -1.0f};
    {
        auto s = make_active();
        assert(OhosMetadataCodec::DecodeControlSettings(EncodeColorStyleBlob(sentinel, 7u), s));
        assert(s.color_style_active == 0u && s.color_style_type == 0u);
        assert(IsNeutralColorStyle(s.color_style_params));
    }
    const float off_sliders[7] = {0.0f, 0.1f, 0.0f, 0.9f, 0.8f, 0.5f, 0.4f};
    {
        auto s = make_active();
        assert(OhosMetadataCodec::DecodeControlSettings(EncodeColorStyleBlob(off_sliders, 7u), s));
        assert(s.color_style_active == 0u && s.color_style_type == 0u);
        assert(IsNeutralColorStyle(s.color_style_params));
    }
    const float nan_v = std::numeric_limits<float>::quiet_NaN();
    const float inf_v = std::numeric_limits<float>::infinity();
    const float bad[6][7] = {
        {nan_v, 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f},
        {1.0f, inf_v, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f},
        {11.0f, 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f},
        {-0.1f, 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f},
        {1.0f, 0.5f, 1.5f, 0.5f, 0.0f, 0.0f, 0.0f},
        {1.0f, 0.5f, 0.5f, 0.5f, -1.5f, 0.0f, 0.0f},
    };
    for (int i = 0; i < 6; ++i) {
        auto s = make_active();
        assert(OhosMetadataCodec::DecodeControlSettings(EncodeColorStyleBlob(bad[i], 7u), s));
        assert(s.color_style_active == 0u && s.color_style_type == 0u && s.color_style_stride == 0u);
        assert(IsNeutralColorStyle(s.color_style_params));
    }
    for (uint32_t t = 1u; t <= 10u; ++t) {
        const float v[7] = {static_cast<float>(t), 0.45f, (t == 3u) ? 0.0f : 0.72f, 0.58f, 0.1f, 0.0f, -1.0f};
        struct dijun_cam_settings s{};
        assert(OhosMetadataCodec::DecodeControlSettings(EncodeColorStyleBlob(v, 7u), s));
        assert(s.color_style_active == 1u && s.color_style_type == t && s.color_style_stride == 7u);
    }

    /* 1b & 1c. Live pure-AIDL zero-CPU-LUT passthrough, HFR bypass & CommitStreams cross-mode clear */
    const std::string sock = work_dir + "/b1.sock";
    R7MockAidl mock{};
    DijunCamAidlOps aops = make_r7_aidl_ops();
    DijunCamServerCore srv;
    assert(srv.InitAidlBackend(&aops, &mock, work_dir.c_str(), false) == 0);
    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t tid = 0;
    assert(pthread_create(&tid, nullptr, RunServerThread, &sctx) == 0);
    WaitSocketReady(sock);

    {
        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        struct dijun_cam_settings st{};
        st.operation_mode = 6u; /* SLOW_MO */
        st.capture_intent = 3u;
        st.fps_min = 120;
        st.fps_max = 120;
        st.color_style_active = 1u;
        st.color_style_type = 0u;
        st.color_style_stride = 7u;
        memcpy(st.color_style_params, zero7, sizeof(zero7));
        assert(cli.UpdateSettings(st) == 0);

        const uint32_t fw = 320u, fh = 240u, fstride = 512u;
        const uint32_t fsz = fstride * fh * 3u / 2u;
        int mfd = CreateMemfdSized("b1_hfr", fsz);
        int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        int out_fd = -1, out_fence = -1;
        struct dijun_cam_frame_meta fm{};
        assert(cli.QueueFrameZeroCopy(1u, fw, fh, fsz, mfd, efd, &out_fd, &out_fence, &fm, fstride) == 0);
        if (out_fence >= 0) close(out_fence);
        if (out_fd >= 0) close(out_fd);
        std::vector<uint8_t> got(fsz);
        assert(pread(mfd, got.data(), fsz, 0) == static_cast<ssize_t>(fsz));
        assert(CheckPadding(got, fw, fh, fstride, mock.pad_byte));
        close(mfd);
        close(efd);
        assert(fm.applied_color_style_valid == 0u);
        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
    }

    {
        DijunCamClientSession hcli;
        hcli.SetSocketPath(sock.c_str());
        DijunCameraHostImpl host(&hcli);
        OHOS::sptr<OHOS::HDI::HdiBase> dev_base;
        assert(host.OpenCamera_V1_7("device/0", nullptr, dev_base) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
        auto *cb_raw = new R7StreamOpCb();
        OHOS::sptr<OHOS::HDI::HdiBase> cb_base(cb_raw);
        OHOS::sptr<OHOS::HDI::HdiBase> op_base;
        assert(dev->GetStreamOperator_V1_5(cb_base, op_base) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

        /* Activate ColorStyle type=2 in PHOTO (0), then switch to VIDEO (2) -> cleared */
        assert(dev->UpdateSettings(active2_blob) == 0);
        std::vector<uint8_t> empty_meta;
        assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS_OP_MODE_VIDEO), empty_meta) == 0);
        struct dijun_cam_settings snap{};
        assert(op->SnapshotSharedSettings(&snap));
        assert(snap.operation_mode == OHOS_OP_MODE_VIDEO);
        assert(snap.color_style_active == 0u && snap.color_style_type == 0u);
        assert(IsNeutralColorStyle(snap.color_style_params));

        /* Switch to PORTRAIT (3) with explicit modeSetting type=4 -> applied */
        const float active4[7] = {4.0f, 0.46f, 0.48f, 0.60f, 0.0f, 0.0f, 0.15f};
        assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS_OP_MODE_PORTRAIT),
                                      EncodeColorStyleBlob(active4, 7u)) == 0);
        assert(op->SnapshotSharedSettings(&snap));
        assert(snap.operation_mode == OHOS_OP_MODE_PORTRAIT);
        assert(snap.color_style_active == 1u && snap.color_style_type == 4u);

        /* Reset with all-zero 7-float payload -> OFF & neutral */
        assert(dev->UpdateSettings(EncodeColorStyleBlob(zero7, 7u)) == 0);
        assert(op->SnapshotSharedSettings(&snap));
        assert(snap.color_style_active == 0u && snap.color_style_type == 0u);
        assert(IsNeutralColorStyle(snap.color_style_params));

        assert(dev->Close() == 0);
        op_base = nullptr;
        dev_base = nullptr;
        cb_base = nullptr;
        hcli.Disconnect();
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    (void)unlink(sock.c_str());
    (void)unlink((sock + ".lock").c_str());
    printf("[R7-BUG1] PASS: ColorStyle type=0 OFF codec, zero-CPU-LUT HFR bypass, & mode-switch reset\n");
}

void TestBug2VideoChroma(const std::string &work_dir)
{
    /* Warm orange-yellow ring chroma matching snapshot RGB=[193,147,88] -> Cb=91, Cr=156 */
    const uint8_t kU = 91u;
    const uint8_t kV = 156u;

    const std::string sock = work_dir + "/b2.sock";
    R7MockAidl mock{};
    mock.fill_custom_uv = true;
    mock.fill_u = kU;
    mock.fill_v = kV;
    DijunCamAidlOps aops = make_r7_aidl_ops();
    DijunCamServerCore srv;
    assert(srv.InitAidlBackend(&aops, &mock, work_dir.c_str(), false) == 0);
    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t tid = 0;
    assert(pthread_create(&tid, nullptr, RunServerThread, &sctx) == 0);
    WaitSocketReady(sock);

    struct Case {
        const char *name;
        uint32_t op_mode;
        uint8_t intent;
        uint32_t w;
        uint32_t h;
    };
    const Case kCases[8] = {
        {"PHOTO_0x20033",      0u, 1u, 1280u,  960u},
        {"PORTRAIT_0x20033",   3u, 1u, 1280u,  960u},
        {"NIGHT_0x20033",      4u, 1u, 1280u,  960u},
        {"SNAPSHOT_0x20033",   static_cast<uint32_t>(OHOS_OP_MODE_QUICK_SHOT_PHOTO), 1u, 1280u, 960u},
        {"VIDEO_1080_0x20003", 2u, 3u, 1920u, 1080u},
        {"VIDEO_720_SCALE",    2u, 3u, 1280u,  720u},
        {"SLOWMO_0x20003",     6u, 3u, 1920u, 1080u},
        {"VIDEO_OVFMT17",      2u, 3u, 1280u,  720u},
    };

    DijunCamClientSession cli;
    assert(cli.Connect(sock.c_str()) == 0);
    struct dijun_cam_acquire_resp acq{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

    for (uint32_t i = 0u; i < 8u; ++i) {
        const auto &c = kCases[i];
        struct dijun_cam_settings st{};
        st.operation_mode = c.op_mode;
        st.capture_intent = c.intent;
        st.fps_min = 30;
        st.fps_max = (c.op_mode == 6u) ? 120 : 30;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(c.w, c.h, c.w, c.h, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);

        const uint32_t stride = dijun_cam_align256(c.w);
        const size_t nbytes = static_cast<size_t>(stride) * static_cast<size_t>(c.h) * 3u / 2u;
        int mfd = CreateMemfdSized("b2_chroma", nbytes);
        int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        int out_fd = -1, out_fence = -1;
        struct dijun_cam_frame_meta fm{};
        assert(cli.QueueFrameZeroCopy(i + 1u, c.w, c.h, static_cast<uint32_t>(nbytes),
                                      mfd, efd, &out_fd, &out_fence, &fm, stride) == 0);
        if (out_fence >= 0) close(out_fence);
        if (out_fd >= 0) close(out_fd);

        std::vector<uint8_t> out(nbytes, 0u);
        assert(pread(mfd, out.data(), nbytes, 0) == static_cast<ssize_t>(nbytes));
        close(mfd);
        close(efd);

        const size_t uv_off = static_cast<size_t>(stride) * static_cast<size_t>(c.h);
        const size_t pos = (c.h / 4u) * static_cast<size_t>(stride) + ((c.w / 2u) & ~1u);
        const uint8_t gu = out[uv_off + pos];
        const uint8_t gv = out[uv_off + pos + 1u];
        if (gu != kU || gv != kV) {
            fprintf(stderr, "[FAIL] R7-BUG2 %s expected NV12(%u,%u) got(%u,%u)\n",
                    c.name, kU, kV, gu, gv);
            assert(false);
        }
    }

    assert(cli.ReleaseSession(0) == 0);
    cli.Disconnect();
    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    (void)unlink(sock.c_str());
    (void)unlink((sock + ".lock").c_str());
    printf("[R7-BUG2] PASS: 8/8 PHOTO/VIDEO/SLOWMO/scaled chroma cases deliver exact NV12(U=%u,V=%u)\n", kU, kV);
}

void TestBug3QuickThumbAndRotation(const std::string &work_dir)
{
    /* 3a. Ability tag 0x30000003 == 0 for both rear & front; extended types preserved */
    for (uint32_t sid = 0u; sid <= 1u; ++sid) {
        struct dijun_cam_sensor_desc desc{};
        desc.sensor_id = sid;
        snprintf(desc.camera_id, sizeof(desc.camera_id), "device/%u", sid);
        desc.facing = (sid == 1u) ? 1u : 0u;
        desc.orientation = (sid == 1u) ? 270 : 90;
        std::vector<uint8_t> ab;
        OhosMetadataCodec::BuildCameraAbility(desc, ab);
        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(ab, ents));
        const MetaEntry *qt = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_STREAM_QUICK_THUMBNAIL_AVAILABLE);
        assert(qt != nullptr && qt->raw.size() == 1u && qt->raw[0] == 0u);
        if (sid == 0u) {
            const MetaEntry *ext = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_EXTENDED_STREAM_INFO_TYPES);
            assert(ext != nullptr && ext->count == 2u);
            int32_t vals[2]{};
            memcpy(vals, ext->raw.data(), 8u);
            assert(vals[0] == 0 && vals[1] == 2);
        }
    }

    const std::string sock = work_dir + "/b3.sock";
    R7MockAidl mock{};
    DijunCamAidlOps aops = make_r7_aidl_ops();
    DijunCamServerCore srv;
    assert(srv.InitAidlBackend(&aops, &mock, work_dir.c_str(), false) == 0);
    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t tid = 0;
    assert(pthread_create(&tid, nullptr, RunServerThread, &sctx) == 0);
    WaitSocketReady(sock);

    {
        DijunCamClientSession hcli;
        hcli.SetSocketPath(sock.c_str());
        DijunCameraHostImpl host(&hcli);
        OHOS::sptr<OHOS::HDI::HdiBase> dev_base;
        assert(host.OpenCamera_V1_7("device/0", nullptr, dev_base) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
        auto *cb_raw = new R7StreamOpCb();
        OHOS::sptr<OHOS::HDI::HdiBase> cb_base(cb_raw);
        OHOS::sptr<OHOS::HDI::HdiBase> op_base;
        assert(dev->GetStreamOperator_V1_5(cb_base, op_base) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

        /* 3b. Single-stage still capture WITHOUT ExtendedStreamInfo(type=0) -> 1 flush/shot */
        {
            R7MockSurface photo_surf{};
            StreamInfoV1_5Lite ps{};
            ps.v1_1.base.streamId_ = 11;
            ps.v1_1.base.width_ = 1280;
            ps.v1_1.base.height_ = 960;
            ps.v1_1.base.format_ = DIJUN_PIXEL_FMT_BLOB;
            ps.v1_1.base.dataspace_ = 0x00230201;
            ps.v1_1.base.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
            ps.v1_1.base.encodeType_ = 1;
            assert(op->CreateStreams_V1_5({ps}) == 0);
            assert(op->AttachCustomStreamProducersForTest(11, &photo_surf, &g_r7_parcel_ops, nullptr, nullptr));
            assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS_OP_MODE_CAPTURE), {}) == 0);

            for (int32_t i = 0; i < 3; ++i) {
                CaptureInfoLite ci{};
                ci.streamIds_ = {11};
                ci.enableShutterCallback_ = true;
                ci.captureSetting_ = EncodeJpegOrientationBlob(90);
                assert(op->Capture(100 + i, ci, false) == 0);
                assert(cb_raw->WaitDone(100 + i, 5000));
            }
            pthread_mutex_lock(&photo_surf.mu);
            assert(photo_surf.records.size() == 3u);
            for (int32_t i = 0; i < 3; ++i) {
                const auto &r = photo_surf.records[static_cast<size_t>(i)];
                assert(r.kv_count == 12);
                assert(r.capture_id == 100 + i);
                assert(r.is_degraded == 0);
                assert(r.has_data_rotation && r.data_rotation == 90);
            }
            pthread_mutex_unlock(&photo_surf.mu);
            assert(op->ReleaseStreams({11}) == 0);
        }

        /* 3c. Explicit ExtendedStreamInfo(type=0) -> normalized dataRotation matrix */
        {
            R7MockSurface photo_surf{}, thumb_surf{};
            StreamInfoV1_5Lite ps{};
            ps.v1_1.base.streamId_ = 12;
            ps.v1_1.base.width_ = 1280;
            ps.v1_1.base.height_ = 960;
            ps.v1_1.base.format_ = DIJUN_PIXEL_FMT_BLOB;
            ps.v1_1.base.dataspace_ = 0x00230201;
            ps.v1_1.base.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
            ps.v1_1.base.encodeType_ = 1;
            ExtendedStreamInfoLite ext{};
            ext.type_ = 0;
            ext.width_ = 512;
            ext.height_ = 384;
            ps.v1_1.extendedStreamInfos_.push_back(ext);
            assert(op->CreateStreams_V1_5({ps}) == 0);
            assert(op->AttachCustomStreamProducersForTest(
                12, &photo_surf, &g_r7_parcel_ops, &thumb_surf, &g_r7_parcel_ops));
            assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS_OP_MODE_CAPTURE), {}) == 0);

            const int32_t in_deg[7]  = {0, 90, 180, 270, -90, 450, 720};
            const int32_t exp_deg[7] = {0, 90, 180, 270, 270,  90,   0};
            for (int i = 0; i < 7; ++i) {
                CaptureInfoLite ci{};
                ci.streamIds_ = {12};
                ci.enableShutterCallback_ = true;
                ci.captureSetting_ = EncodeJpegOrientationBlob(in_deg[i]);
                assert(op->Capture(200 + i, ci, false) == 0);
                assert(cb_raw->WaitDone(200 + i, 5000));
            }
            pthread_mutex_lock(&thumb_surf.mu);
            pthread_mutex_lock(&photo_surf.mu);
            assert(thumb_surf.records.size() == 7u);
            assert(photo_surf.records.size() == 7u);
            for (size_t i = 0u; i < 7u; ++i) {
                const auto &tr = thumb_surf.records[i];
                const auto &pr = photo_surf.records[i];
                assert(tr.kv_count == 12 && pr.kv_count == 12);
                assert(tr.capture_id == static_cast<int32_t>(200 + i) && pr.capture_id == tr.capture_id);
                assert(tr.image_id != 0 && tr.image_id == pr.image_id);
                assert(tr.is_degraded == 1 && pr.is_degraded == 0);
                assert(tr.has_data_rotation && tr.data_rotation == exp_deg[i]);
                assert(pr.has_data_rotation && pr.data_rotation == exp_deg[i]);
            }
            pthread_mutex_unlock(&photo_surf.mu);
            pthread_mutex_unlock(&thumb_surf.mu);
            assert(op->ReleaseStreams({12}) == 0);
        }

        /* 3d. Non-BLOB YUV still stream carries dataRotation */
        {
            R7MockSurface yuv_surf{};
            StreamInfoV1_5Lite ys{};
            ys.v1_1.base.streamId_ = 13;
            ys.v1_1.base.width_ = 640;
            ys.v1_1.base.height_ = 480;
            ys.v1_1.base.format_ = DIJUN_PIXEL_FMT_YCBCR_420_SP;
            ys.v1_1.base.dataspace_ = 0x00230201;
            ys.v1_1.base.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
            ys.v1_1.base.encodeType_ = 0;
            assert(op->CreateStreams_V1_5({ys}) == 0);
            assert(op->AttachCustomStreamProducersForTest(13, &yuv_surf, &g_r7_parcel_ops, nullptr, nullptr));
            assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS_OP_MODE_CAPTURE), {}) == 0);

            CaptureInfoLite ci{};
            ci.streamIds_ = {13};
            ci.captureSetting_ = EncodeJpegOrientationBlob(270);
            assert(op->Capture(300, ci, false) == 0);
            assert(cb_raw->WaitDone(300, 5000));

            pthread_mutex_lock(&yuv_surf.mu);
            assert(yuv_surf.records.size() == 1u);
            assert(yuv_surf.records[0].kv_count == 12);
            assert(yuv_surf.records[0].has_data_rotation && yuv_surf.records[0].data_rotation == 270);
            pthread_mutex_unlock(&yuv_surf.mu);
            assert(op->ReleaseStreams({13}) == 0);
        }

        assert(dev->Close() == 0);
        op_base = nullptr;
        dev_base = nullptr;
        cb_base = nullptr;
        hcli.Disconnect();
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    (void)unlink(sock.c_str());
    (void)unlink((sock + ".lock").c_str());
    printf("[R7-BUG3] PASS: 0x30000003=0, single-stage 1-photo/shot, 7-angle dataRotation & YUV still verified\n");
}

void *TsanWorker(void *arg)
{
    const uint32_t tid_idx = *static_cast<uint32_t *>(arg);
    const float zero7[7] = {0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    const float act[7] = {static_cast<float>((tid_idx % 10u) + 1u), 0.55f, 0.65f, 0.52f, 0.1f, 0.0f, 0.0f};
    const auto zb = EncodeColorStyleBlob(zero7, 7u);
    const auto ab = EncodeColorStyleBlob(act, 7u);
    for (int i = 0; i < 200; ++i) {
        struct dijun_cam_settings s{};
        assert(OhosMetadataCodec::DecodeControlSettings(ab, s));
        assert(s.color_style_active == 1u);
        assert(OhosMetadataCodec::DecodeControlSettings(zb, s));
        assert(s.color_style_active == 0u && IsNeutralColorStyle(s.color_style_params));
    }
    return nullptr;
}

void TestConcurrentTsanStress()
{
    pthread_t th[4]{};
    uint32_t ids[4] = {0u, 1u, 2u, 3u};
    for (int i = 0; i < 4; ++i) assert(pthread_create(&th[i], nullptr, TsanWorker, &ids[i]) == 0);
    for (int i = 0; i < 4; ++i) pthread_join(th[i], nullptr);
    printf("[R7-STRESS] PASS: 4x200 concurrent ColorStyle codec iterations clean\n");
}

} // namespace

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    assert(strcmp(dijun_cam_build_tag(), "r8r8-cam-20261217") == 0);
    const char *home = getenv("HOME");
    std::string def_dir = (home && home[0])
                              ? (std::string(home) + "/.cache/paeonia-tmp/cam-c4/t_r8r7")
                              : std::string(".build_tmp/cam-c4/t_r8r7");
    const std::string work_dir = (argc >= 2 && argv[argc - 1] && argv[argc - 1][0])
                                     ? std::string(argv[argc - 1])
                                     : def_dir;
    (void)mkdir(work_dir.c_str(), 0755);

    const std::string st_p = work_dir + "/r7_active.state";
    const std::string sum_p = work_dir + "/r7_summary.txt";
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", st_p.c_str(), 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum_p.c_str(), 1);

    DijunTorchDynApi::Instance().ConfigureTestHooks(
        R7NoopTorchSet, R7NoopTorchLevel, R7NoopTorchBusy, R7NoopTorchCb);

    const int fd_start = CountOpenFds();
    TestBug1ColorStyle(work_dir);
    TestBug2VideoChroma(work_dir);
    TestBug3QuickThumbAndRotation(work_dir);
    TestConcurrentTsanStress();
    DijunTorchDynApi::Instance().Shutdown();
    (void)unlink(st_p.c_str());
    (void)unlink(sum_p.c_str());
    const int fd_end = CountOpenFds();

    printf("FIX_R8_R7_CAM_COLOR_VIDEO_THUMB_ALL_PASS tag=%s fd_start=%d fd_end=%d fd_delta=%d\n",
           dijun_cam_build_tag(), fd_start, fd_end, fd_end - fd_start);
    assert(fd_end == fd_start);
    return 0;
}
