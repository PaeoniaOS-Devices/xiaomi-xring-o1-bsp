/* SPDX-License-Identifier: Apache-2.0
 * Regression & adversarial host suite for FIX-R8-R7-CAM-COLOR-VIDEO-THUMB-20261217:
 *   1) Bug 1 (ColorStyle type=0 monochrome/clipped-luma):
 *      - .130 7-float/4-float all-zero reset, -1.0f sentinel, type=0 with non-neutral
 *        sliders, and NaN/Inf/OOB inputs deactivate & neutralize ColorStyle.
 *      - dijun_nv12_apply_filter_and_color_style returns 0 with zero pixel writes when
 *        type=0 and ftype=0, keeps FilterType(1..8) intact without monochrome wash when
 *        type=0, preserves valid ColorStyle(1..10) & monochrome(type=3/10, ftype=7), and
 *        never touches right-hand row padding.
 *      - HFR/Slow-Mo bypass stays active on active=1, type=0, p={0..0}, and
 *        applied_color_style_valid stays 0.
 *      - CommitStreams clears stale ColorStyle when switching operation_mode while
 *        honoring an explicit 0x50000005 passed inside the new modeSetting.
 *   2) Bug 2 (VIDEO usage=0x20003 NV21/NV12 chroma swap):
 *      - With DIJUN_MOCK_OS4_REAL_USAGE_FMT=1 (overrideFormat=0; 0x20033 for PHOTO/
 *        PORTRAIT/NIGHT/SNAPSHOT, 0x20003 for VIDEO/SLOW_MO) and explicit ovfmt=17,
 *        all modes decode real OS4 NV21 (35->6->17) into exact NV12 (U=91, V=156).
 *      - WriteNv12FrameToSlot handles all NV12/NV21 format aliases (24/4/1004, 25/3/1003).
 *   3) Bug 3 (Duplicate single-stage photo & missing thumbnail dataRotation):
 *      - Both rear (0) and front (1) advertise 0x30000003 == 0 while keeping
 *        OHOS_ABILITY_AVAILABLE_EXTENDED_STREAM_INFO_TYPES (rear includes 0 and RAW=2).
 *      - Single-stage still capture without ExtendedStreamInfo(type=0) flushes exactly
 *        1 main photo per shot (0 duplicate thumbnails) with kv_count == 12.
 *      - Explicit ExtendedStreamInfo(type=0) still delivers fast thumbnail + main photo
 *        sharing captureId/imageId and normalized dataRotation across
 *        {0, 90, 180, 270, -90, 450, 720}.
 *      - Non-BLOB YUV still capture also carries normalized dataRotation.
 *   4) Build tag check, multi-threaded TSan stress, and strict fd_delta == 0.
 */

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "hald8_color_lut_pipeline.h"
#include "ohos_metadata_codec.h"
#include "os4_hal_bridge.h"

#include "dijun_camera_daemon.cpp"

#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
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

void FillColorNv12(std::vector<uint8_t> &buf, uint32_t w, uint32_t h, uint32_t stride, uint8_t pad)
{
    const size_t total = static_cast<size_t>(stride) * (static_cast<size_t>(h) + static_cast<size_t>(h >> 1));
    buf.assign(total, pad);
    for (uint32_t y = 0u; y < h; ++y) {
        uint8_t *row = buf.data() + static_cast<size_t>(y) * stride;
        for (uint32_t x = 0u; x < w; ++x) {
            row[x] = static_cast<uint8_t>(24u + ((x * 210u) / w));
        }
    }
    uint8_t *uv = buf.data() + static_cast<size_t>(stride) * h;
    for (uint32_t y = 0u; y < (h >> 1); ++y) {
        uint8_t *row = uv + static_cast<size_t>(y) * stride;
        for (uint32_t x = 0u; x < w; x += 2u) {
            row[x] = static_cast<uint8_t>(60u + ((y * 100u) / (h >> 1)));      /* U != 128 */
            row[x + 1u] = static_cast<uint8_t>(185u - ((x * 90u) / w));       /* V != 128 */
        }
    }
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

bool HasNonGrayChroma(const std::vector<uint8_t> &buf, uint32_t w, uint32_t h, uint32_t stride)
{
    const uint8_t *uv = buf.data() + static_cast<size_t>(stride) * h;
    for (uint32_t y = 0u; y < (h >> 1); ++y) {
        const uint8_t *row = uv + static_cast<size_t>(y) * stride;
        for (uint32_t x = 0u; x < w; ++x) {
            if (row[x] != 128u) return true;
        }
    }
    return false;
}

bool IsStrictMonoChroma(const std::vector<uint8_t> &buf, uint32_t w, uint32_t h, uint32_t stride)
{
    return !HasNonGrayChroma(buf, w, h, stride);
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

    /* 1b. Pixel-level pipeline */
    const uint32_t w = 320u, h = 240u, stride = 512u;
    std::vector<uint8_t> base, work;
    FillColorNv12(base, w, h, stride, 0xA5u);

    for (const float *off_p : {zero7, sentinel, off_sliders}) {
        work = base;
        assert(dijun_nv12_apply_filter_and_color_style(work.data(), w, h, stride, 0u, 1u, off_p) == 0);
        assert(work == base);
    }
    /* Filter active + ColorStyle OFF zero payload must match Filter-only byte-for-byte */
    std::vector<uint8_t> f_only = base;
    work = base;
    assert(dijun_nv12_apply_filter_and_color_style(f_only.data(), w, h, stride, 5u, 0u, nullptr) == 1);
    assert(dijun_nv12_apply_filter_and_color_style(work.data(), w, h, stride, 5u, 1u, zero7) == 1);
    assert(work == f_only);
    assert(HasNonGrayChroma(work, w, h, stride));
    assert(CheckPadding(work, w, h, stride, 0xA5u));

    /* True monochrome modes remain strict Cb=Cr=128 */
    {
        const float mono10[7] = {10.0f, 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f};
        work = base;
        assert(dijun_nv12_apply_filter_and_color_style(work.data(), w, h, stride, 0u, 1u, mono10) == 1);
        assert(IsStrictMonoChroma(work, w, h, stride));
        assert(CheckPadding(work, w, h, stride, 0xA5u));

        const float mono3[7] = {3.0f, 0.5f, 0.0f, 0.5f, 0.0f, 0.0f, 0.0f};
        work = base;
        assert(dijun_nv12_apply_filter_and_color_style(work.data(), w, h, stride, 0u, 1u, mono3) == 1);
        assert(IsStrictMonoChroma(work, w, h, stride));

        work = base;
        assert(dijun_nv12_apply_filter_and_color_style(work.data(), w, h, stride, 7u, 0u, nullptr) == 1);
        assert(IsStrictMonoChroma(work, w, h, stride));
    }

    /* 1c. End-to-end server HFR bypass & CommitStreams cross-mode clear */
    const std::string sock = work_dir + "/b1.sock";
    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.enable_hw_probe = 0u;
    srv.Init(&pcfg, work_dir.c_str());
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

        const uint32_t fw = 640u, fh = 480u, fsz = fw * fh * 3u / 2u;
        int mfd = CreateMemfdSized("b1_hfr", fsz);
        int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        int out_fd = -1, out_fence = -1;
        struct dijun_cam_frame_meta fm{};
        const uint32_t g0 = srv.hald8_color_lut().stats().frames_graded;
        assert(cli.QueueFrameZeroCopy(1u, fw, fh, fsz, mfd, efd, &out_fd, &out_fence, &fm) == 0);
        if (out_fence >= 0) close(out_fence);
        if (out_fd >= 0) close(out_fd);
        close(mfd);
        close(efd);
        assert(fm.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_BYPASS);
        assert(srv.hald8_color_lut().stats().frames_graded == g0);
        assert(fm.applied_color_style_valid == 0u);
        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
    }

    {
        DijunCamClientSession hcli;
        assert(hcli.Connect(sock.c_str()) == 0);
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
    (void)unlink((sock + ".lock").c_str());
    printf("[R7-BUG1] PASS: ColorStyle type=0 OFF passthrough, HFR bypass, monochrome, & mode-switch reset\n");
}

void TestBug2VideoChroma(const std::string &mock_so)
{
    using SetCustomUvFn = void (*)(uint32_t, int, uint8_t, uint8_t, int);
    void *dl = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_GLOBAL);
    assert(dl != nullptr);
    auto fn_set_uv = reinterpret_cast<SetCustomUvFn>(dlsym(dl, "dijun_mock_w42p1_set_plan"));
    assert(fn_set_uv != nullptr);

    /* Warm orange-yellow ring chroma matching snapshot RGB=[193,147,88] -> Cb=91, Cr=156 */
    const uint8_t kU = 91u;
    const uint8_t kV = 156u;
    fn_set_uv(0u, 1, kU, kV, 0);

    setenv("DIJUN_CAM_DISABLE_HALD8_COLOR_LUT", "1", 1);
    setenv("DIJUN_CAM_AIAWB_DISABLE", "1", 1);
    setenv("DIJUN_CAM_AWB_GUARD", "0", 1);

    Os4HalBridge bridge;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    bridge.Init(&pcfg);
    assert(bridge.status_snapshot().backend == DIJUN_CAM_BACKEND_OS4_HW);

    struct Case {
        const char *name;
        uint32_t op_mode;
        uint8_t intent;
        uint32_t hal_w;
        uint32_t hal_h;
        uint32_t req_w;
        uint32_t req_h;
        bool real_uf;
    };
    const Case kCases[8] = {
        {"PHOTO_0x20033",     0u, 1u, 1280u,  960u, 1280u,  960u, true},
        {"PORTRAIT_0x20033",  3u, 1u, 1280u,  960u, 1280u,  960u, true},
        {"NIGHT_0x20033",     4u, 1u, 1280u,  960u, 1280u,  960u, true},
        {"SNAPSHOT_0x20033",  static_cast<uint32_t>(OHOS_OP_MODE_QUICK_SHOT_PHOTO), 1u, 1280u, 960u, 1280u, 960u, true},
        {"VIDEO_1080_0x20003",2u, 3u, 1920u, 1080u, 1920u, 1080u, true},
        {"VIDEO_720_SCALE",   2u, 3u, 1920u, 1080u, 1280u,  720u, true},
        {"SLOWMO_0x20003",    6u, 3u, 1920u, 1080u, 1920u, 1080u, true},
        {"VIDEO_OVFMT17",     2u, 3u, 1280u,  720u, 1280u,  720u, false},
    };
    for (const auto &c : kCases) {
        if (c.real_uf) setenv("DIJUN_MOCK_OS4_REAL_USAGE_FMT", "1", 1);
        else unsetenv("DIJUN_MOCK_OS4_REAL_USAGE_FMT");

        struct dijun_cam_settings st{};
        st.operation_mode = c.op_mode;
        st.capture_intent = c.intent;
        st.fps_min = 30;
        st.fps_max = (c.op_mode == 6u) ? 120 : 30;
        bridge.Update3ASettings(st);
        (void)bridge.UpdateFpsRange(st.fps_min, st.fps_max);
        assert(bridge.ConfigureStream(0u, c.hal_w, c.hal_h, c.hal_w, c.hal_h) == 0);

        const size_t nbytes = static_cast<size_t>(c.req_w) * static_cast<size_t>(c.req_h) * 3u / 2u;
        std::vector<uint8_t> out(nbytes, 0u);
        struct dijun_isp_render_params rp{};
        rp.sensor_id = 0u;
        rp.frame_number = 1u;
        rp.width = c.req_w;
        rp.height = c.req_h;
        rp.stride = c.req_w;
        assert(bridge.RenderOrCaptureFrame(&rp, out.data(), out.size(), -1) == 0);

        const size_t uv_off = static_cast<size_t>(c.req_w) * static_cast<size_t>(c.req_h);
        const size_t pos = (c.req_h / 4u) * static_cast<size_t>(c.req_w) + ((c.req_w / 2u) & ~1u);
        const uint8_t gu = out[uv_off + pos];
        const uint8_t gv = out[uv_off + pos + 1u];
        if (gu != kU || gv != kV) {
            fprintf(stderr, "[FAIL] R7-BUG2 %s expected NV12(%u,%u) got(%u,%u)\n",
                    c.name, kU, kV, gu, gv);
            assert(false);
        }
    }

    bridge.Shutdown();
    fn_set_uv(0u, 0, 128u, 128u, 0);
    unsetenv("DIJUN_MOCK_OS4_REAL_USAGE_FMT");
    unsetenv("DIJUN_CAM_DISABLE_HALD8_COLOR_LUT");
    unsetenv("DIJUN_CAM_AIAWB_DISABLE");
    unsetenv("DIJUN_CAM_AWB_GUARD");
    dlclose(dl);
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
    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.enable_hw_probe = 0u;
    srv.Init(&pcfg, work_dir.c_str());
    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t tid = 0;
    assert(pthread_create(&tid, nullptr, RunServerThread, &sctx) == 0);
    WaitSocketReady(sock);

    {
        DijunCamClientSession hcli;
        assert(hcli.Connect(sock.c_str()) == 0);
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
    (void)unlink((sock + ".lock").c_str());
    printf("[R7-BUG3] PASS: 0x30000003=0, single-stage 1-photo/shot, 7-angle dataRotation & YUV still verified\n");
}

void *TsanWorker(void *arg)
{
    const uint32_t tid_idx = *static_cast<uint32_t *>(arg);
    const uint32_t w = 64u, h = 48u, stride = 96u;
    std::vector<uint8_t> base, work;
    FillColorNv12(base, w, h, stride, 0x3Cu);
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
        work = base;
        assert(dijun_nv12_apply_filter_and_color_style(work.data(), w, h, stride, 0u, 1u, zero7) == 0);
        assert(work == base);
    }
    return nullptr;
}

void TestConcurrentTsanStress()
{
    pthread_t th[4]{};
    uint32_t ids[4] = {0u, 1u, 2u, 3u};
    for (int i = 0; i < 4; ++i) assert(pthread_create(&th[i], nullptr, TsanWorker, &ids[i]) == 0);
    for (int i = 0; i < 4; ++i) pthread_join(th[i], nullptr);
    printf("[R7-STRESS] PASS: 4x200 concurrent codec + LUT iterations clean\n");
}

} // namespace

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <libmock_rcam_live_provider.so> <work_dir>\n", argv[0]);
        return 2;
    }
    assert(strcmp(dijun_cam_build_tag(), "r8r8-cam-20261217") == 0);
    const std::string mock_so = argv[1];
    const std::string work_dir = argv[2];
    mkdir(work_dir.c_str(), 0755);

    const int fd_start = CountOpenFds();
    TestBug1ColorStyle(work_dir);
    TestBug2VideoChroma(mock_so);
    TestBug3QuickThumbAndRotation(work_dir);
    TestConcurrentTsanStress();
    const int fd_end = CountOpenFds();

    printf("FIX_R8_R7_CAM_COLOR_VIDEO_THUMB_ALL_PASS tag=%s fd_start=%d fd_end=%d fd_delta=%d\n",
           dijun_cam_build_tag(), fd_start, fd_end, fd_end - fd_start);
    assert(fd_end == fd_start);
    return 0;
}
