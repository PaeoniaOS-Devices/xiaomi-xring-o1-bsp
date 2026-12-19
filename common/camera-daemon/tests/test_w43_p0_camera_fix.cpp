/* SPDX-License-Identifier: Apache-2.0
 * P0-3 Camera Fix Host Adversarial Timing & Fault-Injection Suite:
 *   W43-T1: Adversarial camera_service `isCaptureReady_` ordering simulator +
 *           4-mode flash (OFF/OPEN/AUTO/ALWAYS_OPEN) 24+ consecutive still shots +
 *           interleaved front/rear switches + Night mode switches (0 x 7400201,
 *           0 sync-callback-before-return violations, 0 hangs).
 *   W43-T2: Concurrent still captureId queueing + CancelCapture (queued & in-flight) +
 *           mid-capture ReleaseStreams / DetachBufferQueue lifetime safety & flash OFF.
 *   W43-T3: Kernel-faithful SGM37864 xrisp_flash contract (0200 write-only power node,
 *           TORCH_MIN_CURRENT=1 mA never writing "0" to torch_curr, strict
 *           torch_en="1 0 2 0" -> power="0", rc==0 with 0 x -EINVAL across all
 *           normal/cancel/EPOLLHUP/dtor/emergency paths, <= 500 mA clamp).
 *   W43-T4: CAMERA_QUICK_THUMBNAIL_TIMEOUT (11200002) elimination: verifies ability
 *           tag 0x30000003 == 1 and ExtendedStreamInfo(type=0) thumbnail delivery
 *           within < 500 ms with matching captureId/imageId and isDegradedImage=1.
 *   W43-T5: Rear-switch black-screen elimination: superseded front device delayed
 *           Close()/dtor isolation + transient dev_open(0) -EBUSY single retry +
 *           cross-sensor last_valid_nv12_ isolation.
 *   W43-T6: Night mode (op=4) smooth transition (FAST NR/Edge/Tonemap on single-stream
 *           opMode=0, 33.3ms frame duration) + bounded async TearDown timeout self-healing
 *           against wedged vendor flush().
 *   Global: FD leak invariance (fd_delta == 0), ASan+UBSan+LSan + TSan clean.
 */

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"
#include "os4_hal_bridge.h"

#include "dijun_camera_daemon.cpp"

#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <vector>

namespace {

using namespace OHOS::HDI::Camera;

struct MockW38R4StatsView {
    int32_t  last_construct_template;
    int32_t  last_cfg_op_mode;
    uint32_t vendor_op_reject_count;
    int64_t  last_frame_duration_ns;
    int64_t  last_exp_time_ns;
    int32_t  last_sensor_iso;
    float    last_focus_distance;
    float    last_wb_gains[4];
    uint8_t  last_ae_mode;
    uint8_t  last_af_mode;
    uint8_t  last_awb_mode;
    uint8_t  last_nr_mode;
    uint32_t injected_buf_err_count;
    uint32_t injected_req_err_count;
};

typedef void (*MockResetStatsFn)(void);
typedef void (*MockSetSceneBrightFn)(int);
typedef void (*MockW42SetFaultFn)(uint32_t, uint32_t, int);
typedef void (*MockW43SetFaultsFn)(uint32_t flush_hang_ms, int32_t fail_open_cam_id, uint32_t fail_open_count);
typedef void (*MockGetW38R4StatsFn)(MockW38R4StatsView *);

uint64_t MonoMs()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

int CountOpenFds()
{
    DIR *d = opendir("/proc/self/fd");
    assert(d != nullptr);
    int cnt = 0;
    struct dirent *e = nullptr;
    while ((e = readdir(d)) != nullptr) {
        if (e->d_name[0] != '.') ++cnt;
    }
    closedir(d);
    return cnt;
}

void WriteFileStr(const std::string &path, const char *s)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    const size_t n = strlen(s);
    ssize_t w = write(fd, s, n);
    assert(w == static_cast<ssize_t>(n));
    close(fd);
}

std::string ReadFileAll(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    std::string out;
    char buf[1024];
    for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r <= 0) break;
        out.append(buf, static_cast<size_t>(r));
    }
    close(fd);
    return out;
}

std::string ReadFileTrim(const std::string &path)
{
    std::string out = ReadFileAll(path);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' ')) {
        out.pop_back();
    }
    return out;
}

/* Encode single-tag OHOS metadata blob matching OhosMetadataCodec wire layout */
std::vector<uint8_t> BuildU8SettingBlob(uint32_t tag_id, uint8_t val)
{
    std::vector<uint8_t> out(12u + 16u + 1u, 0u);
    int32_t hdr[3] = {1, 1, 1};
    memcpy(out.data(), hdr, 12u);
    uint32_t ehdr[4] = {0u, tag_id, OHOS::Camera::OHOS_META_TYPE_BYTE, 1u};
    memcpy(out.data() + 12u, ehdr, 16u);
    out[28] = val;
    return out;
}

bool FindU8TagInMetadataBlob(const std::vector<uint8_t> &blob, uint32_t target_tag, uint8_t *out_val)
{
    if (blob.size() < 12u) return false;
    int32_t item_cnt = 0;
    memcpy(&item_cnt, blob.data(), sizeof(item_cnt));
    if (item_cnt <= 0) return false;
    size_t pos = 12u;
    for (int32_t i = 0; i < item_cnt; ++i) {
        if (pos + 16u > blob.size()) return false;
        uint32_t idx = 0, tag = 0, dtype = 0, cnt = 0;
        memcpy(&idx, blob.data() + pos, 4u);
        memcpy(&tag, blob.data() + pos + 4u, 4u);
        memcpy(&dtype, blob.data() + pos + 8u, 4u);
        memcpy(&cnt, blob.data() + pos + 12u, 4u);
        pos += 16u;
        size_t esz = 1u;
        if (dtype == 0u) esz = 1u;
        else if (dtype == 1u || dtype == 2u || dtype == 3u) esz = 4u;
        else if (dtype == 4u || dtype == 5u || dtype == 6u) esz = 8u;
        else return false;
        const size_t bytes = static_cast<size_t>(cnt) * esz;
        if (pos + bytes > blob.size()) return false;
        if (tag == target_tag && dtype == 0u && cnt >= 1u) {
            if (out_val) *out_val = blob[pos];
            return true;
        }
        pos += bytes;
    }
    return false;
}

struct ServerThreadCtx {
    DijunCamServerCore core;
    std::string sock_path;
    volatile sig_atomic_t stop_flag = 0;
};

void *ServerThreadMain(void *arg)
{
    auto *ctx = static_cast<ServerThreadCtx *>(arg);
    ctx->core.RunLoop(ctx->sock_path.c_str(), true, &ctx->stop_flag);
    return nullptr;
}

bool WaitForSocketReady(const std::string &path, int timeout_ms)
{
    for (int i = 0; i < timeout_ms; ++i) {
        struct stat st{};
        if (stat(path.c_str(), &st) == 0) {
            int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            if (fd >= 0) {
                struct sockaddr_un addr{};
                addr.sun_family = AF_UNIX;
                snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path.c_str());
                if (connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0) {
                    close(fd);
                    return true;
                }
                close(fd);
            }
        }
        usleep(1000);
    }
    return false;
}

/* Mock Surface BufferProducer capturing FlushBuffer photo/thumbnail ExtraMeta */
struct FlushMetaRecord {
    bool has_extra = false;
    int32_t capture_id = -1;
    int64_t image_id = 0;
    int32_t data_size = 0;
    int32_t data_width = 0;
    int32_t data_height = 0;
    int32_t data_stride = 0;
    int32_t is_degraded = -1;
    bool has_data_rotation = false;
    int32_t data_rotation = -1;
    uint64_t mono_ms = 0ULL;
};

struct MockSurfaceState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t next_seq = 1;
    uint32_t flushed_frames = 0u;
    std::vector<int32_t> active_seqs;
    std::vector<FlushMetaRecord> records;
};

struct MockParcel {
    std::vector<uint8_t> data;
    size_t rpos = 0;
    std::vector<int> fds;
    size_t fd_pos = 0;
};

void *MockParcelNew(void *) { return new MockParcel(); }
void MockParcelDel(void *, void *p)
{
    auto *mp = static_cast<MockParcel *>(p);
    for (int fd : mp->fds) {
        if (fd >= 0) close(fd);
    }
    delete mp;
}
void MockAppend(MockParcel *p, const void *buf, size_t n)
{
    const auto *b = static_cast<const uint8_t *>(buf);
    p->data.insert(p->data.end(), b, b + n);
}
bool MockConsume(MockParcel *p, void *out, size_t n)
{
    if (p->rpos + n > p->data.size()) return false;
    memcpy(out, p->data.data() + p->rpos, n);
    p->rpos += n;
    return true;
}
bool MockWriteI32(void *p, int32_t v) { MockAppend(static_cast<MockParcel *>(p), &v, 4); return true; }
bool MockWriteU32(void *p, uint32_t v) { MockAppend(static_cast<MockParcel *>(p), &v, 4); return true; }
bool MockWriteI64(void *p, int64_t v) { MockAppend(static_cast<MockParcel *>(p), &v, 8); return true; }
bool MockWriteU64(void *p, uint64_t v) { MockAppend(static_cast<MockParcel *>(p), &v, 8); return true; }
bool MockWriteBool(void *p, bool v) { uint32_t u = v ? 1u : 0u; MockAppend(static_cast<MockParcel *>(p), &u, 4); return true; }
bool MockWriteStr(void *p, const char *s)
{
    uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    MockAppend(static_cast<MockParcel *>(p), &len, 4);
    if (len) MockAppend(static_cast<MockParcel *>(p), s, len);
    return true;
}
bool MockWriteTok(void *p, const char16_t *, size_t) { return MockWriteU32(p, 0x55AA1234u); }
bool MockWriteFd(void *p, int fd)
{
    int dupfd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<MockParcel *>(p)->fds.push_back(dupfd);
    return true;
}
bool MockReadI32(void *p, int32_t *v) { return MockConsume(static_cast<MockParcel *>(p), v, 4); }
bool MockReadU32(void *p, uint32_t *v) { return MockConsume(static_cast<MockParcel *>(p), v, 4); }
bool MockReadI64(void *p, int64_t *v) { return MockConsume(static_cast<MockParcel *>(p), v, 8); }
bool MockReadU64(void *p, uint64_t *v) { return MockConsume(static_cast<MockParcel *>(p), v, 8); }
bool MockReadDbl(void *p, double *v) { return MockConsume(static_cast<MockParcel *>(p), v, 8); }
bool MockReadBool(void *p, bool *v)
{
    uint32_t u = 0;
    if (!MockConsume(static_cast<MockParcel *>(p), &u, 4)) return false;
    *v = (u != 0);
    return true;
}
bool MockReadStr(void *p, std::string *out)
{
    uint32_t len = 0;
    if (!MockReadU32(p, &len)) return false;
    out->resize(len);
    if (len > 0u && !MockConsume(static_cast<MockParcel *>(p), &(*out)[0], len)) return false;
    return true;
}
int MockReadFd(void *p)
{
    auto *mp = static_cast<MockParcel *>(p);
    if (mp->fd_pos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool MockReadU32Vec(void *p, std::vector<uint32_t> *out)
{
    uint32_t n = 0;
    if (!MockReadU32(p, &n)) return false;
    out->resize(n);
    for (uint32_t i = 0; i < n; ++i) {
        if (!MockReadU32(p, &(*out)[i])) return false;
    }
    return true;
}

int32_t MockSendRequest(
    void *,
    void *tok,
    uint32_t code,
    const void *data_p,
    void *reply_p,
    bool,
    int32_t)
{
    auto *st = static_cast<MockSurfaceState *>(tok);
    auto *req = const_cast<MockParcel *>(static_cast<const MockParcel *>(data_p));
    auto *rep = static_cast<MockParcel *>(reply_p);
    uint32_t magic = 0;
    (void)MockReadU32(req, &magic);

    pthread_mutex_lock(&st->mu);
    if (code == 42u) { /* CONNECT */
        MockWriteI32(rep, 0);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (code == 0u) { /* REQUEST_BUFFER */
        int32_t w = 640, h = 480, align = 8, fmt = 24;
        (void)MockReadI32(req, &w);
        (void)MockReadI32(req, &h);
        (void)MockReadI32(req, &align);
        (void)MockReadI32(req, &fmt);
        if (w <= 0) w = 640;
        if (h <= 0) h = 480;
        int32_t seq = st->next_seq++;
        st->active_seqs.push_back(seq);

        int mfd = static_cast<int>(syscall(SYS_memfd_create, "w43_surf_slot", MFD_CLOEXEC));
        assert(mfd >= 0);
        int32_t sz = (fmt == 19 || h == 1) ? w : ((w * h * 3) / 2);
        if (sz < 4096) sz = 4096;
        assert(ftruncate(mfd, sz) == 0);

        MockWriteI32(rep, 0);
        MockWriteU32(rep, static_cast<uint32_t>(seq));
        MockWriteBool(rep, true);
        MockWriteU32(rep, 0u);
        MockWriteU32(rep, 0u);
        MockWriteI32(rep, w);
        MockWriteI32(rep, w);
        MockWriteI32(rep, h);
        MockWriteI32(rep, sz);
        MockWriteI32(rep, fmt);
        MockWriteU64(rep, 0xbULL);
        MockWriteU64(rep, 0ULL);
        MockWriteBool(rep, true);
        MockWriteFd(rep, mfd);
        close(mfd);
        MockWriteBool(rep, false);
        MockWriteI32(rep, 0);
        MockWriteI32(rep, 0);
        MockWriteI32(rep, w);
        MockWriteI32(rep, h);
        MockWriteU64(rep, 0xbULL);
        MockWriteI32(rep, 0);
        MockWriteI32(rep, -1);
        MockWriteU32(rep, 0u);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (code == 1u) { /* CANCEL_BUFFER */
        uint32_t seq = 0;
        (void)MockReadU32(req, &seq);
        for (size_t i = 0; i < st->active_seqs.size(); ++i) {
            if (st->active_seqs[i] == static_cast<int32_t>(seq)) {
                st->active_seqs.erase(st->active_seqs.begin() + static_cast<ptrdiff_t>(i));
                break;
            }
        }
        MockWriteI32(rep, 0);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (code == 2u) { /* FLUSH_BUFFER */
        uint32_t seq = 0;
        (void)MockReadU32(req, &seq);
        int32_t extra_magic = 0;
        int32_t kv_count = 0;
        FlushMetaRecord rec{};
        rec.mono_ms = MonoMs();
        if (MockReadI32(req, &extra_magic) && extra_magic == 0x4567 && MockReadI32(req, &kv_count) && kv_count > 0) {
            rec.has_extra = true;
            for (int32_t ki = 0; ki < kv_count; ++ki) {
                std::string k;
                int32_t vtype = 0;
                if (!MockReadStr(req, &k) || !MockReadI32(req, &vtype)) break;
                if (vtype == 0) {
                    int32_t iv = 0;
                    if (!MockReadI32(req, &iv)) break;
                    if (k == "captureId") rec.capture_id = iv;
                    else if (k == "dataSize") rec.data_size = iv;
                    else if (k == "dataWidth") rec.data_width = iv;
                    else if (k == "dataHeight") rec.data_height = iv;
                    else if (k == "dataStride") rec.data_stride = iv;
                    else if (k == "isDegradedImage") rec.is_degraded = iv;
                    else if (k == "dataRotation") {
                        rec.has_data_rotation = true;
                        rec.data_rotation = iv;
                    }
                } else if (vtype == 1) {
                    int64_t lv = 0;
                    if (!MockReadI64(req, &lv)) break;
                    if (k == "imageId") rec.image_id = lv;
                }
            }
        }
        st->flushed_frames++;
        st->records.push_back(rec);
        for (size_t i = 0; i < st->active_seqs.size(); ++i) {
            if (st->active_seqs[i] == static_cast<int32_t>(seq)) {
                st->active_seqs.erase(st->active_seqs.begin() + static_cast<ptrdiff_t>(i));
                break;
            }
        }
        MockWriteI32(rep, 0);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    MockWriteI32(rep, 0);
    pthread_mutex_unlock(&st->mu);
    return 0;
}

const OHOS::Camera::DijunParcelOps g_mock_parcel_ops = {
    nullptr,
    MockSendRequest,
    MockParcelNew,
    MockParcelDel,
    MockWriteTok,
    MockWriteI32,
    MockWriteU32,
    MockWriteI64,
    MockWriteU64,
    MockWriteBool,
    MockWriteStr,
    MockWriteFd,
    MockReadI32,
    MockReadU32,
    MockReadI64,
    MockReadU64,
    MockReadDbl,
    MockReadBool,
    MockReadStr,
    MockReadFd,
    MockReadU32Vec,
};

/* ============================================================================
 * Binary-Exact `.115` `V1_3+ IStreamOperatorCallback` + Adversarial
 * `camera_service` (`HStreamCapture`) Timing Simulator:
 *   Models exact disassembled sequence from `.115 libcamera_service.z.so`:
 *     1. `HStreamCapture::Capture` checks `isCaptureReady_` -> fails 7400201 if false (`{965}`).
 *     2. Calls `streamOperator->Capture(capId, info, false)` (`0x21d98c`).
 *     3. AFTER return == 0, injects adversarial scheduler window (`post_return_delay_us`),
 *        then executes `{1077} set capture not ready` (`isCaptureReady_ = false`, `0x21e478`).
 *     4. Any `OnCaptureReady` received BEFORE step 3 completes gets overwritten by `false`
 *        AND trips `sync_before_return_violations`!
 *     5. Asynchronous `OnCaptureReady` received AFTER step 3 flips `isCaptureReady_ = true`
 *        (`0x231130`) and unblocks the next shot!
 * ============================================================================ */
struct CaptureTrace {
    int32_t capture_id = -1;
    int started_seq = 0;
    int shutter_seq = 0;
    int shutter_end_seq = 0;
    int ready_seq = 0;
    int ended_seq = 0;
    int ended_frames = 0;
    bool ready_while_in_ipc = false;
};

class AdversarialStreamOpCallback : public OHOS::HDI::HdiBase {
public:
    AdversarialStreamOpCallback()
    {
        pthread_mutex_init(&mu_, nullptr);
        pthread_condattr_t ca;
        pthread_condattr_init(&ca);
        pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
        pthread_cond_init(&cv_, &ca);
        pthread_condattr_destroy(&ca);
    }

    ~AdversarialStreamOpCallback() override
    {
        pthread_cond_destroy(&cv_);
        pthread_mutex_destroy(&mu_);
    }

    /* [slot 2] OnCaptureStarted */
    virtual int32_t OnCaptureStarted(int32_t captureId, const std::vector<int32_t> &streamIds)
    {
        (void)streamIds;
        pthread_mutex_lock(&mu_);
        CaptureTrace &tr = FindOrAddLocked(captureId);
        tr.started_seq = ++seq_counter_;
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    /* [slot 3] OnCaptureEnded */
    virtual int32_t OnCaptureEnded(int32_t captureId, const std::vector<CaptureEndedInfoLite> &infos)
    {
        pthread_mutex_lock(&mu_);
        CaptureTrace &tr = FindOrAddLocked(captureId);
        tr.ended_seq = ++seq_counter_;
        int total_f = 0;
        for (size_t i = 0; i < infos.size(); ++i) total_f += infos[i].frameCount_;
        tr.ended_frames = total_f;
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    /* [slot 4] OnCaptureError */
    virtual int32_t OnCaptureError(int32_t captureId, const std::vector<int32_t> &err)
    {
        (void)captureId;
        (void)err;
        return 0;
    }

    /* [slot 5] OnFrameShutter */
    virtual int32_t OnFrameShutter(int32_t captureId, const std::vector<int32_t> &streamIds, uint64_t ts)
    {
        (void)streamIds;
        (void)ts;
        pthread_mutex_lock(&mu_);
        CaptureTrace &tr = FindOrAddLocked(captureId);
        tr.shutter_seq = ++seq_counter_;
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    /* [slot 6] GetVersion */
    virtual int32_t GetVersion(uint32_t &maj, uint32_t &min)
    {
        maj = 1u;
        min = 5u;
        return 0;
    }

    /* [slot 7] IsProxy */
    virtual bool IsProxy() { return false; }

    /* [slot 8] GetDesc */
    virtual const std::u16string GetDesc() { return u"ohos.hdi.camera.v1_5.IStreamOperatorCallback"; }

    /* [slot 9] OnCaptureStarted_V1_2 */
    virtual int32_t OnCaptureStarted_V1_2(int32_t captureId, const std::vector<int32_t> &infos)
    {
        return OnCaptureStarted(captureId, infos);
    }

    /* [slot 10] OnCaptureReady */
    virtual int32_t OnCaptureReady(int32_t captureId, const std::vector<int32_t> &streamIds, uint64_t ts)
    {
        (void)streamIds;
        (void)ts;
        pthread_mutex_lock(&mu_);
        CaptureTrace &tr = FindOrAddLocked(captureId);
        tr.ready_seq = ++seq_counter_;
        if (in_capture_ipc_) {
            tr.ready_while_in_ipc = true;
            sync_before_return_violations_++;
        }
        /* Exact HStreamCapture::OnCaptureReady (0x231130): stlrb w9(#1), [this+0x8bd] */
        is_capture_ready_ = true;
        ready_callbacks_++;
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    /* [slot 11] OnFrameShutterEnd */
    virtual int32_t OnFrameShutterEnd(int32_t captureId, const std::vector<int32_t> &streamIds, uint64_t ts)
    {
        (void)streamIds;
        (void)ts;
        pthread_mutex_lock(&mu_);
        CaptureTrace &tr = FindOrAddLocked(captureId);
        tr.shutter_end_seq = ++seq_counter_;
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    /* Simulated HStreamCapture::Capture() with explicit `{965}` check & `{1077}` post-return clear */
    int32_t InvokeStillCaptureLikeCameraService(
        DijunStreamOperatorImpl *op,
        int32_t captureId,
        const CaptureInfoLite &cinfo,
        uint32_t adversarial_post_return_delay_us = 1500u)
    {
        pthread_mutex_lock(&mu_);
        if (!is_capture_ready_) {
            err_7400201_count_++;
            pthread_mutex_unlock(&mu_);
            return 7400201; /* CAMERA_SERVICE_FATAL_ERROR / capture not ready */
        }
        in_capture_ipc_ = true;
        pthread_mutex_unlock(&mu_);

        int32_t rc = op->Capture(captureId, cinfo, false);

        /* Adversarial scheduler preemption window between Capture() returning 0
         * and camera_service executing `{1077} set capture not ready` (`0x21e478`)! */
        if (rc == 0 && adversarial_post_return_delay_us > 0u) {
            usleep(adversarial_post_return_delay_us);
        }

        pthread_mutex_lock(&mu_);
        if (rc == 0) {
            /* Exact `{1077}` behavior: unconditionally overwrites isCaptureReady_ = false! */
            is_capture_ready_ = false;
        }
        in_capture_ipc_ = false;
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(&mu_);
        return rc;
    }

    bool WaitStillComplete(int32_t captureId, int timeout_ms, CaptureTrace *out_tr = nullptr)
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
        for (;;) {
            const CaptureTrace *tr = FindLocked(captureId);
            if (tr && tr->ready_seq > 0 && tr->ended_seq > 0 && is_capture_ready_) {
                if (out_tr) *out_tr = *tr;
                pthread_mutex_unlock(&mu_);
                return true;
            }
            if (pthread_cond_timedwait(&cv_, &mu_, &dl) == ETIMEDOUT) {
                if (tr && out_tr) *out_tr = *tr;
                pthread_mutex_unlock(&mu_);
                return false;
            }
        }
    }

    bool WaitCaptureEndedOnly(int32_t captureId, int timeout_ms, CaptureTrace *out_tr = nullptr)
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
        for (;;) {
            const CaptureTrace *tr = FindLocked(captureId);
            if (tr && tr->ended_seq > 0) {
                if (out_tr) *out_tr = *tr;
                pthread_mutex_unlock(&mu_);
                return true;
            }
            if (pthread_cond_timedwait(&cv_, &mu_, &dl) == ETIMEDOUT) {
                if (tr && out_tr) *out_tr = *tr;
                pthread_mutex_unlock(&mu_);
                return false;
            }
        }
    }

    void ForceReadyForNextMode()
    {
        pthread_mutex_lock(&mu_);
        is_capture_ready_ = true;
        pthread_mutex_unlock(&mu_);
    }

    bool IsCaptureReady()
    {
        pthread_mutex_lock(&mu_);
        bool r = is_capture_ready_;
        pthread_mutex_unlock(&mu_);
        return r;
    }

    uint32_t SyncBeforeReturnViolations()
    {
        pthread_mutex_lock(&mu_);
        uint32_t v = sync_before_return_violations_;
        pthread_mutex_unlock(&mu_);
        return v;
    }

    uint32_t Err7400201Count()
    {
        pthread_mutex_lock(&mu_);
        uint32_t v = err_7400201_count_;
        pthread_mutex_unlock(&mu_);
        return v;
    }

    uint32_t ReadyCallbacks()
    {
        pthread_mutex_lock(&mu_);
        uint32_t v = ready_callbacks_;
        pthread_mutex_unlock(&mu_);
        return v;
    }

private:
    const CaptureTrace *FindLocked(int32_t cap_id) const
    {
        for (size_t i = 0; i < traces_.size(); ++i) {
            if (traces_[i].capture_id == cap_id) return &traces_[i];
        }
        return nullptr;
    }

    CaptureTrace &FindOrAddLocked(int32_t cap_id)
    {
        for (size_t i = 0; i < traces_.size(); ++i) {
            if (traces_[i].capture_id == cap_id) return traces_[i];
        }
        CaptureTrace nt{};
        nt.capture_id = cap_id;
        traces_.push_back(nt);
        return traces_.back();
    }

    pthread_mutex_t mu_;
    pthread_cond_t cv_;
    bool is_capture_ready_ = true;
    bool in_capture_ipc_ = false;
    int seq_counter_ = 0;
    uint32_t sync_before_return_violations_ = 0u;
    uint32_t err_7400201_count_ = 0u;
    uint32_t ready_callbacks_ = 0u;
    std::vector<CaptureTrace> traces_;
};

} // namespace

int main(int argc, char **argv)
{
    assert(argc >= 3);
    const std::string mock_so_path = argv[1];
    const std::string work_dir = argv[2];

    mkdir(work_dir.c_str(), 0755);
    /* AF_UNIX sun_path max is 108 bytes; use short /tmp socket dir and clean up on exit */
    char sock_dir_tmpl[] = "/tmp/w43_cam_ut_XXXXXX";
    char *raw_sdir = mkdtemp(sock_dir_tmpl);
    assert(raw_sdir != nullptr);
    const std::string sock_dir(raw_sdir);

    const std::string flash_dir = work_dir + "/xrisp_flash";
    mkdir(flash_dir.c_str(), 0755);

    /* Initialize mock SGM37864 sysfs nodes with kernel-faithful initial values */
    const std::string p_pow = flash_dir + "/xrisp_flash_power";
    const std::string p_cur = flash_dir + "/xrisp_flash_torch_curr";
    const std::string p_en  = flash_dir + "/xrisp_flash_torch_en";
    WriteFileStr(p_pow, "0\n");
    WriteFileStr(p_cur, "120\n");
    WriteFileStr(p_en,  "1 0 2 0\n");

    const std::string diag_log = work_dir + "/w43_diag.log";
    const std::string host_log = work_dir + "/w43_host.log";
    const std::string flash_diag = work_dir + "/w43_flash_diag.log";
    const std::string torch_lock = work_dir + "/w43_torch.lock";
    const std::string status_file = work_dir + "/cam.host.status";
    const std::string fake_xrisp = work_dir + "/fake_xrisp_node";
    const std::string fake_fw = work_dir + "/isp_firmware";
    WriteFileStr(fake_xrisp, "ok");
    WriteFileStr(fake_fw, "fw");

    const std::string main_sock = sock_dir + "/w43_cam.sock";
    unlink(main_sock.c_str());

    setenv("DIJUN_CAM_SOCKET", main_sock.c_str(), 1);
    setenv("DIJUN_CAM_DIAG_LOG", diag_log.c_str(), 1);
    setenv("DIJUN_CAM_HOST_LOG", host_log.c_str(), 1);
    setenv("DIJUN_CAM_HOST_STATUS_FILE", status_file.c_str(), 1);
    setenv("DIJUN_TORCH_DIAG_LOG", flash_diag.c_str(), 1);
    setenv("DIJUN_TORCH_LOCK_PATH", torch_lock.c_str(), 1);
    setenv("DIJUN_TORCH_SYSFS_DIR", flash_dir.c_str(), 1);
    setenv("DIJUN_CAM_DEBUG_COLORBAR", "0", 1);
    setenv("DIJUN_CAM_STILL_PREFLASH_MS", "15", 1);
    setenv("DIJUN_CAM_STILL_FLASH_MS", "20", 1);
    setenv("DIJUN_STILL_ASYNC_HANDOFF_US", "4000", 1);
    setenv("DIJUN_CAM_SWITCH_RETRY_MS", "10", 1);
    setenv("DIJUN_CAM_TEARDOWN_TIMEOUT_MS", "60", 1);
    setenv("DIJUN_CAM_FIRST_FRAME_TIMEOUT_MS", "200", 1);
    setenv("DIJUN_CAM_STEADY_FRAME_TIMEOUT_MS", "120", 1);
    setenv("DIJUN_CAM_RECOVER_WAIT_MS", "200", 1);
    setenv("DIJUN_CAM_RECOVER_COOLDOWN_MS", "0", 1);
    unsetenv("DIJUN_FORCE_DISABLE_AIAWB");
    unsetenv("DIJUN_ENABLE_EXPERIMENTAL_NPU_AIAWB");

    void *mock_dl = dlopen(mock_so_path.c_str(), RTLD_NOW | RTLD_GLOBAL);
    assert(mock_dl != nullptr);
    auto fn_reset = reinterpret_cast<MockResetStatsFn>(dlsym(mock_dl, "dijun_mock_rcam_reset_stats"));
    auto fn_bright = reinterpret_cast<MockSetSceneBrightFn>(dlsym(mock_dl, "dijun_mock_rcam_set_scene_bright"));
    auto fn_w42_fault = reinterpret_cast<MockW42SetFaultFn>(dlsym(mock_dl, "dijun_mock_w42_set_fault_plan"));
    auto fn_w43_fault = reinterpret_cast<MockW43SetFaultsFn>(dlsym(mock_dl, "dijun_mock_w43_set_faults"));
    auto fn_w38_stats = reinterpret_cast<MockGetW38R4StatsFn>(dlsym(mock_dl, "dijun_mock_rcam_get_w38r4_stats"));
    assert(fn_reset && fn_bright && fn_w42_fault && fn_w43_fault && fn_w38_stats);

    /* Warm up singletons prior to FD baseline snapshot */
    DijunInCamFlashController::Instance().ForceOff("w43_warmup");
    const int fd_baseline = CountOpenFds();

    auto *srv = new ServerThreadCtx();
    srv->sock_path = main_sock;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so_path.c_str();
    pcfg.mapper_so_path = mock_so_path.c_str();
    pcfg.xrisp_dev_path = fake_xrisp.c_str();
    pcfg.isp_fw_path = fake_fw.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    pcfg.preflight_timeout_ms = 2000u;
    /* Use short sock_dir (< 80 B) for jpeg_dump_dir so %.80s in HandleCaptureStill fits cleanly */
    srv->core.InitAsync(&pcfg, sock_dir.c_str());

    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, ServerThreadMain, srv) == 0);
    assert(WaitForSocketReady(main_sock, 4000));

    {
        DijunCamClientSession probe_cli;
        bool hw_ready = false;
        for (int w = 0; w < 200; ++w) {
            struct dijun_cam_enum_resp eresp{};
            if (probe_cli.EnumCameras(&eresp) == 0 && eresp.count > 0u &&
                eresp.sensors[0].hal_backend == DIJUN_CAM_BACKEND_OS4_HW) {
                hw_ready = true;
                break;
            }
            usleep(10000);
        }
        assert(hw_ready);
    }

    /* ======================================================================
     * W43-T1: Adversarial `isCaptureReady_` Ordering Simulator +
     *         4 Flash Modes (OFF / OPEN / AUTO / ALWAYS_OPEN) x 6 = 24+ Shots
     *         + Front/Rear Switch + Night Mode Switch
     * ====================================================================== */
    {
        fn_reset();
        fn_w42_fault(0u, 0u, 1);
        fn_w43_fault(0u, -1, 0u);
        fn_bright(0); /* low-light so AUTO flash actually pulses! */

        DijunCamClientSession host_cli;
        DijunCameraHostImpl host(&host_cli);
        MockSurfaceState preview_surf{};
        MockSurfaceState photo_surf{};
        MockSurfaceState thumb_surf{};

        OHOS::sptr<OHOS::HDI::HdiBase> dev_base;
        assert(host.OpenCamera_V1_7("device/0", nullptr, dev_base) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());

        auto *cb_raw = new AdversarialStreamOpCallback();
        OHOS::sptr<OHOS::HDI::HdiBase> cb_base(cb_raw);
        OHOS::sptr<OHOS::HDI::HdiBase> op_base;
        assert(dev->GetStreamOperator_V1_5(cb_base, op_base) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

        StreamInfoLite prev_s{};
        prev_s.streamId_ = 10;
        prev_s.width_ = 1280;
        prev_s.height_ = 960;
        prev_s.format_ = OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP;
        prev_s.dataspace_ = 0x00230201;
        prev_s.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        prev_s.tunneledMode_ = true;

        StreamInfoV1_5Lite photo_s{};
        photo_s.v1_1.base.streamId_ = 11;
        photo_s.v1_1.base.width_ = 1280;
        photo_s.v1_1.base.height_ = 960;
        photo_s.v1_1.base.format_ = OHOS::Camera::DIJUN_PIXEL_FMT_BLOB;
        photo_s.v1_1.base.dataspace_ = 0x00230201;
        photo_s.v1_1.base.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
        photo_s.v1_1.base.tunneledMode_ = true;
        photo_s.v1_1.base.encodeType_ = 1; /* JPEG */
        ExtendedStreamInfoLite ext_thumb{};
        ext_thumb.type_ = 0; /* EXTENDED_STREAM_INFO_QUICK_THUMBNAIL */
        ext_thumb.width_ = 0;
        ext_thumb.height_ = 0;
        photo_s.v1_1.extendedStreamInfos_.push_back(ext_thumb);

        assert(op->CreateStreams({prev_s}) == 0);
        assert(op->CreateStreams_V1_5({photo_s}) == 0);
        assert(op->AttachCustomStreamProducersForTest(10, &preview_surf, &g_mock_parcel_ops, nullptr, nullptr));
        assert(op->AttachCustomStreamProducersForTest(11, &photo_surf, &g_mock_parcel_ops, &thumb_surf, &g_mock_parcel_ops));
        std::vector<uint8_t> empty_meta;
        assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_CAPTURE), empty_meta) == 0);

        /* Start live streaming preview concurrently with still captures */
        CaptureInfoLite prev_cap{};
        prev_cap.streamIds_ = {10};
        prev_cap.enableShutterCallback_ = true;
        assert(op->Capture(100, prev_cap, true) == 0);
        for (int w = 0; w < 200; ++w) {
            pthread_mutex_lock(&preview_surf.mu);
            uint32_t pf = preview_surf.flushed_frames;
            pthread_mutex_unlock(&preview_surf.mu);
            if (pf >= 3u) break;
            usleep(5000);
        }

        /* 4 flash modes x 6 consecutive shots = 24 shots */
        const uint8_t flash_modes[4] = {0u, 1u, 2u, 3u}; /* CLOSE, OPEN, AUTO, ALWAYS_OPEN */
        int32_t next_cap_id = 1000;
        uint32_t total_still_shots = 0u;

        for (int mi = 0; mi < 4; ++mi) {
            const uint8_t fm = flash_modes[mi];
            auto fblob = BuildU8SettingBlob(OHOS::Camera::OHOS_CONTROL_FLASH_MODE, fm);
            assert(dev->UpdateSettings(fblob) == 0);
            if (fm == 3u) {
                assert(ReadFileTrim(p_en) == "1 1 2 1");
                assert(ReadFileTrim(p_pow) == "1");
            }
            for (int shot = 0; shot < 6; ++shot) {
                const int32_t cid = next_cap_id++;
                CaptureInfoLite sc{};
                sc.streamIds_ = {11};
                sc.enableShutterCallback_ = true;
                sc.captureSetting_ = fblob;
                int32_t crc = cb_raw->InvokeStillCaptureLikeCameraService(op, cid, sc, 1500u);
                assert(crc == 0);

                CaptureTrace tr{};
                assert(cb_raw->WaitStillComplete(cid, 3000, &tr));
                assert(!tr.ready_while_in_ipc);
                assert(tr.started_seq > 0);
                assert(tr.shutter_seq > tr.started_seq);
                assert(tr.shutter_end_seq > tr.shutter_seq);
                assert(tr.ready_seq > tr.shutter_end_seq);
                assert(tr.ended_seq > tr.ready_seq);
                assert(tr.ended_frames == 1);
                assert(cb_raw->IsCaptureReady());
                total_still_shots++;
            }
            if (fm == 3u) {
                /* ALWAYS_OPEN stays lit after shot until mode changed to 0 */
                assert(ReadFileTrim(p_en) == "1 1 2 1");
                auto off_blob = BuildU8SettingBlob(OHOS::Camera::OHOS_CONTROL_FLASH_MODE, 0u);
                assert(dev->UpdateSettings(off_blob) == 0);
                assert(ReadFileTrim(p_en) == "1 0 2 0");
                assert(ReadFileTrim(p_pow) == "0");
            } else {
                /* Non-ALWAYS_OPEN flash MUST be OFF after every shot! */
                assert(ReadFileTrim(p_en) == "1 0 2 0");
                assert(ReadFileTrim(p_pow) == "0");
            }
        }

        /* Interleaved Night mode switch + 3 Night still captures */
        assert(op->CancelCapture(100) == 0);
        assert(op->ReleaseStreams({10, 11}) == 0);
        assert(dev->Reset() == 0);
        assert(dev->GetStreamOperator_V1_5(cb_base, op_base) == 0);
        op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());
        assert(op->CreateStreams({prev_s}) == 0);
        assert(op->CreateStreams_V1_5({photo_s}) == 0);
        assert(op->AttachCustomStreamProducersForTest(10, &preview_surf, &g_mock_parcel_ops, nullptr, nullptr));
        assert(op->AttachCustomStreamProducersForTest(11, &photo_surf, &g_mock_parcel_ops, &thumb_surf, &g_mock_parcel_ops));
        assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_NIGHT), empty_meta) == 0);
        assert(op->Capture(101, prev_cap, true) == 0);
        for (int shot = 0; shot < 3; ++shot) {
            const int32_t cid = next_cap_id++;
            CaptureInfoLite sc{};
            sc.streamIds_ = {11};
            sc.enableShutterCallback_ = true;
            assert(cb_raw->InvokeStillCaptureLikeCameraService(op, cid, sc, 1500u) == 0);
            CaptureTrace tr{};
            assert(cb_raw->WaitStillComplete(cid, 3000, &tr));
            assert(!tr.ready_while_in_ipc && tr.ended_frames == 1);
            total_still_shots++;
        }
        assert(op->CancelCapture(101) == 0);
        assert(op->ReleaseStreams({10, 11}) == 0);

        /* Interleaved Front -> Rear camera switch + 3 more still captures */
        for (int sw = 0; sw < 2; ++sw) {
            const char *cid_str = (sw == 0) ? "device/1" : "device/0";
            OHOS::sptr<OHOS::HDI::HdiBase> next_dev_base;
            assert(host.OpenCamera_V1_7(cid_str, nullptr, next_dev_base) == 0);
            assert(dev->Close() == 0);
            dev_base = next_dev_base;
            dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());

            assert(dev->GetStreamOperator_V1_5(cb_base, op_base) == 0);
            op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());
            assert(op->CreateStreams({prev_s}) == 0);
            assert(op->CreateStreams_V1_5({photo_s}) == 0);
            assert(op->AttachCustomStreamProducersForTest(10, &preview_surf, &g_mock_parcel_ops, nullptr, nullptr));
            assert(op->AttachCustomStreamProducersForTest(11, &photo_surf, &g_mock_parcel_ops, &thumb_surf, &g_mock_parcel_ops));
            assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_CAPTURE), empty_meta) == 0);
            assert(op->Capture(102 + sw, prev_cap, true) == 0);
            for (int shot = 0; shot < 2; ++shot) {
                const int32_t cid = next_cap_id++;
                CaptureInfoLite sc{};
                sc.streamIds_ = {11};
                sc.enableShutterCallback_ = true;
                sc.captureSetting_ = BuildU8SettingBlob(OHOS::Camera::OHOS_CONTROL_FLASH_MODE, (sw == 1) ? 1u : 0u);
                assert(cb_raw->InvokeStillCaptureLikeCameraService(op, cid, sc, 1500u) == 0);
                CaptureTrace tr{};
                assert(cb_raw->WaitStillComplete(cid, 3000, &tr));
                assert(!tr.ready_while_in_ipc && tr.ended_frames == 1);
                total_still_shots++;
            }
            assert(op->CancelCapture(102 + sw) == 0);
            assert(op->ReleaseStreams({10, 11}) == 0);
        }

        assert(total_still_shots == 31u);
        assert(cb_raw->Err7400201Count() == 0u);
        assert(cb_raw->SyncBeforeReturnViolations() == 0u);
        assert(cb_raw->ReadyCallbacks() == total_still_shots);

        /* Verify W43-T4 Quick Thumbnail delivery alongside every BLOB shot in T1! */
        pthread_mutex_lock(&photo_surf.mu);
        const size_t n_photo = photo_surf.records.size();
        const FlushMetaRecord last_photo = photo_surf.records.back();
        pthread_mutex_unlock(&photo_surf.mu);
        pthread_mutex_lock(&thumb_surf.mu);
        const size_t n_thumb = thumb_surf.records.size();
        const FlushMetaRecord last_thumb = thumb_surf.records.back();
        pthread_mutex_unlock(&thumb_surf.mu);
        assert(n_photo == total_still_shots);
        assert(n_thumb == total_still_shots);
        assert(last_thumb.has_extra);
        assert(last_thumb.capture_id == last_photo.capture_id);
        assert(last_thumb.image_id != 0 && last_thumb.image_id == last_photo.image_id);
        assert(last_thumb.is_degraded == 1);
        assert(last_photo.is_degraded == 0);
        assert(last_thumb.data_width >= 64 && last_thumb.data_height >= 64);
        assert(last_thumb.data_size == (last_thumb.data_width * last_thumb.data_height * 3) / 2);

        assert(dev->Close() == 0);
        op_base = nullptr;
        dev_base = nullptr;
        cb_base = nullptr;
        printf("[W43-T1] PASS: %u/31 consecutive still shots across 4 flash modes + Night + Front/Rear (0x 7400201, 0x sync-inversion)\n",
               total_still_shots);
    }

    /* ======================================================================
     * W43-T2: Concurrent CaptureId Queueing + CancelCapture (Queued & In-Flight)
     *         + Mid-Capture ReleaseStreams / DetachBufferQueue Lifetime Safety
     * ====================================================================== */
    {
        DijunCamClientSession host_cli;
        DijunCameraHostImpl host(&host_cli);
        MockSurfaceState photo_surf{};

        OHOS::sptr<OHOS::HDI::HdiBase> dev_base;
        assert(host.OpenCamera_V1_7("device/0", nullptr, dev_base) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());

        auto *cb_raw = new AdversarialStreamOpCallback();
        OHOS::sptr<OHOS::HDI::HdiBase> cb_base(cb_raw);
        OHOS::sptr<OHOS::HDI::HdiBase> op_base;
        assert(dev->GetStreamOperator_V1_5(cb_base, op_base) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

        StreamInfoLite photo_s{};
        photo_s.streamId_ = 21;
        photo_s.width_ = 1280;
        photo_s.height_ = 960;
        photo_s.format_ = OHOS::Camera::DIJUN_PIXEL_FMT_BLOB;
        photo_s.dataspace_ = 0x00230201;
        photo_s.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
        photo_s.tunneledMode_ = true;
        photo_s.encodeType_ = 1;
        assert(op->CreateStreams({photo_s}) == 0);
        assert(op->AttachCustomStreamProducersForTest(21, &photo_surf, &g_mock_parcel_ops, nullptr, nullptr));
        std::vector<uint8_t> empty_meta;
        assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_CAPTURE), empty_meta) == 0);

        /* Enqueue 3 back-to-back flash-ON captures concurrently; cancel queued #2 and in-flight #1! */
        CaptureInfoLite sc{};
        sc.streamIds_ = {21};
        sc.enableShutterCallback_ = true;
        sc.captureSetting_ = BuildU8SettingBlob(OHOS::Camera::OHOS_CONTROL_FLASH_MODE, 1u);

        assert(op->Capture(2001, sc, false) == 0);
        assert(op->Capture(2002, sc, false) == 0);
        assert(op->Capture(2003, sc, false) == 0);

        /* Cancel queued 2002 immediately, then wait slightly and cancel in-flight 2001 */
        assert(op->CancelCapture(2002) == 0);
        usleep(5000);
        assert(op->CancelCapture(2001) == 0);

        CaptureTrace tr1{}, tr2{}, tr3{};
        assert(cb_raw->WaitCaptureEndedOnly(2002, 2000, &tr2));
        assert(tr2.ended_frames == 0);
        assert(cb_raw->WaitCaptureEndedOnly(2001, 2000, &tr1));
        assert(cb_raw->WaitStillComplete(2003, 3000, &tr3));
        assert(tr3.ended_frames == 1);
        assert(ReadFileTrim(p_en) == "1 0 2 0");
        assert(ReadFileTrim(p_pow) == "0");

        /* Mid-capture DetachBufferQueue + ReleaseStreams safety (no UAF/hang, flash forced OFF) */
        assert(op->Capture(2004, sc, false) == 0);
        assert(op->Capture(2005, sc, false) == 0);
        usleep(4000);
        assert(op->DetachBufferQueue(21) == 0);
        assert(op->ReleaseStreams({21}) == 0);
        assert(cb_raw->WaitCaptureEndedOnly(2004, 2000));
        assert(cb_raw->WaitCaptureEndedOnly(2005, 2000));
        assert(ReadFileTrim(p_en) == "1 0 2 0");
        assert(ReadFileTrim(p_pow) == "0");

        assert(dev->Close() == 0);
        op_base = nullptr;
        dev_base = nullptr;
        cb_base = nullptr;
        printf("[W43-T2] PASS: Concurrent captureId queueing, CancelCapture (queued+inflight), and mid-capture ReleaseStreams safe\n");
    }

    /* ======================================================================
     * W43-T3: Kernel-Faithful SGM37864 `xrisp_flash` Contract & `-EINVAL` Fix
     *         (0200 write-only `xrisp_flash_power`, TORCH_MIN_CURRENT=1 mA,
     *          rc==0 everywhere, 0 occurrences of `rc=-22` in diag log)
     * ====================================================================== */
    {
        /* Truncate flash diag log so we audit clean W43 transitions */
        WriteFileStr(flash_diag, "");
        /* Match real kernel permissions: xrisp_flash_power is S_IWUSR (0200, show==NULL)! */
        assert(chmod(p_pow.c_str(), 0200) == 0);
        /* Verify read indeed fails with EACCES as on real kernel sysfs */
        int ro_fd = open(p_pow.c_str(), O_RDONLY | O_CLOEXEC);
        if (geteuid() != 0) {
            assert(ro_fd < 0 && errno == EACCES);
        } else if (ro_fd >= 0) {
            close(ro_fd);
        }

        auto &fc = DijunInCamFlashController::Instance();
        /* Exercise SetTorchFill ON/OFF + BeginStillPulse/EndStillPulse + Clamp(9999->500) + ForceOff */
        for (int i = 0; i < 10; ++i) {
            assert(fc.SetTorchFill(true, "w43_t3_torch_on") == 0);
            assert(ReadFileTrim(p_en) == "1 1 2 1");
            int cur_ma = atoi(ReadFileTrim(p_cur).c_str());
            assert(cur_ma >= 1 && cur_ma <= 500);

            assert(fc.SetTorchFill(false, "w43_t3_torch_off") == 0);
            assert(ReadFileTrim(p_en) == "1 0 2 0");
            /* CRITICAL SGM37864 invariant: NEVER write "0" to xrisp_flash_torch_curr! */
            assert(ReadFileTrim(p_cur) != "0");

            setenv("DIJUN_CAM_FLASH_PULSE_MA", "9999", 1);
            assert(fc.BeginStillPulse("w43_t3_pulse_clamp") == 0);
            assert(atoi(ReadFileTrim(p_cur).c_str()) == 500);
            assert(ReadFileTrim(p_en) == "1 1 2 1");

            fc.EndStillPulse("w43_t3_pulse_off");
            unsetenv("DIJUN_CAM_FLASH_PULSE_MA");
            assert(ReadFileTrim(p_en) == "1 0 2 0");
            assert(ReadFileTrim(p_cur) != "0");
        }

        /* Verify write-only 0200 xrisp_flash_power received "0\n" */
        assert(chmod(p_pow.c_str(), 0644) == 0);
        assert(ReadFileTrim(p_pow) == "0");

        /* Also test xring_cam_host ForceEmergencyFlashOff on EPOLLHUP with 0200 write-only power node! */
        {
            int cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            assert(cfd >= 0);
            struct sockaddr_un addr{};
            addr.sun_family = AF_UNIX;
            snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", main_sock.c_str());
            assert(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);

            struct dijun_cam_acquire_req areq{};
            areq.route = DIJUN_CAM_ROUTE_HMOS_A;
            areq.priority = 50u;
            areq.client_pid = getpid();
            areq.sensor_id = 0u;
            snprintf(areq.camera_id, sizeof(areq.camera_id), "device/0");

            struct dijun_sc_hdr40 hdr{};
            hdr.subsys = DIJUN_SC_SUBSYS_CAM;
            hdr.opcode = DIJUN_CAM_OP_ACQUIRE_SESSION;
            hdr.flags = DIJUN_SC_FLAG_REQ;
            hdr.seq_id = 901u;
            hdr.payload_len = sizeof(areq);
            assert(dijun_sc_send(cfd, &hdr, &areq, nullptr, 0) == 0);

            struct dijun_sc_hdr40 rhdr{};
            struct dijun_cam_acquire_resp aresp{};
            int rxfds[DIJUN_SC_MAX_FDS];
            assert(dijun_sc_recv(cfd, &rhdr, &aresp, sizeof(aresp), rxfds, nullptr) == 0);
            assert(rhdr.status == 0 && aresp.session_id != 0ULL);

            WriteFileStr(p_pow, "1\n");
            WriteFileStr(p_cur, "240\n");
            WriteFileStr(p_en, "1 1 2 1\n");
            assert(chmod(p_pow.c_str(), 0200) == 0);

            /* Abrupt client crash! */
            close(cfd);

            bool off_ok = false;
            for (int w = 0; w < 200; ++w) {
                if (ReadFileTrim(p_en) == "1 0 2 0") {
                    off_ok = true;
                    break;
                }
                usleep(2000);
            }
            assert(off_ok);
            assert(chmod(p_pow.c_str(), 0644) == 0);
            assert(ReadFileTrim(p_pow) == "0");
            assert(ReadFileTrim(p_cur) == "240");
        }

        const std::string fdiag = ReadFileAll(flash_diag);
        assert(fdiag.find("rc=-22") == std::string::npos);
        assert(fdiag.find("rc=-") == std::string::npos);
        printf("[W43-T3] PASS: SGM37864 xrisp_flash contract verified (0200 power node, 0x rc=-22, never wrote torch_curr=0, clamp=500mA)\n");
    }

    /* ======================================================================
     * W43-T4: CAMERA_QUICK_THUMBNAIL_TIMEOUT (11200002) Metadata Ability Check
     *         + Fast Thumbnail Delivery (< 500 ms << 1000 ms)
     * ====================================================================== */
    {
        struct dijun_cam_sensor_desc desc{};
        DefaultSensorDesc(0u, desc);
        std::vector<uint8_t> ab;
        OHOS::Camera::OhosMetadataCodec::BuildCameraAbility(desc, ab);
        /* Single-stage mode without deferred asset merging advertises 0x30000003 == 0
         * to prevent Camera.hap + camera_service from saving duplicate photos per shot;
         * explicit ExtendedStreamInfo(type=0) callers still receive fast thumbnails + dataRotation. */
        uint8_t qt_avail = 1u;
        assert(FindU8TagInMetadataBlob(ab, OHOS::Camera::OHOS_ABILITY_STREAM_QUICK_THUMBNAIL_AVAILABLE, &qt_avail));
        assert(qt_avail == 0u);

        DijunCamClientSession host_cli;
        DijunCameraHostImpl host(&host_cli);
        MockSurfaceState photo_surf{};
        MockSurfaceState thumb_surf{};

        OHOS::sptr<OHOS::HDI::HdiBase> dev_base;
        assert(host.OpenCamera_V1_7("device/0", nullptr, dev_base) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
        auto *cb_raw = new AdversarialStreamOpCallback();
        OHOS::sptr<OHOS::HDI::HdiBase> cb_base(cb_raw);
        OHOS::sptr<OHOS::HDI::HdiBase> op_base;
        assert(dev->GetStreamOperator_V1_5(cb_base, op_base) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

        StreamInfoV1_5Lite ps{};
        ps.v1_1.base.streamId_ = 41;
        ps.v1_1.base.width_ = 1280;
        ps.v1_1.base.height_ = 960;
        ps.v1_1.base.format_ = OHOS::Camera::DIJUN_PIXEL_FMT_BLOB;
        ps.v1_1.base.dataspace_ = 0x00230201;
        ps.v1_1.base.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
        ps.v1_1.base.tunneledMode_ = true;
        ps.v1_1.base.encodeType_ = 1;
        ExtendedStreamInfoLite ext{};
        ext.type_ = 0;
        ps.v1_1.extendedStreamInfos_.push_back(ext);
        assert(op->CreateStreams_V1_5({ps}) == 0);
        assert(op->AttachCustomStreamProducersForTest(41, &photo_surf, &g_mock_parcel_ops, &thumb_surf, &g_mock_parcel_ops));
        std::vector<uint8_t> empty_meta;
        assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_CAPTURE), empty_meta) == 0);

        const uint64_t t0_ms = MonoMs();
        CaptureInfoLite sc{};
        sc.streamIds_ = {41};
        sc.enableShutterCallback_ = true;
        assert(cb_raw->InvokeStillCaptureLikeCameraService(op, 4001, sc, 1500u) == 0);
        assert(cb_raw->WaitStillComplete(4001, 3000));

        pthread_mutex_lock(&thumb_surf.mu);
        assert(thumb_surf.records.size() == 1u);
        const FlushMetaRecord tr = thumb_surf.records[0];
        pthread_mutex_unlock(&thumb_surf.mu);
        pthread_mutex_lock(&photo_surf.mu);
        assert(photo_surf.records.size() == 1u);
        const FlushMetaRecord pr = photo_surf.records[0];
        pthread_mutex_unlock(&photo_surf.mu);

        const uint64_t thumb_latency_ms = (tr.mono_ms >= t0_ms) ? (tr.mono_ms - t0_ms) : 0ULL;
        assert(thumb_latency_ms < 500ULL);
        assert(tr.capture_id == 4001 && pr.capture_id == 4001);
        assert(tr.image_id != 0 && tr.image_id == pr.image_id);
        assert(tr.is_degraded == 1 && pr.is_degraded == 0);
        assert(tr.has_data_rotation && pr.has_data_rotation);
        assert(tr.data_rotation == pr.data_rotation);

        assert(op->ReleaseStreams({41}) == 0);
        assert(dev->Close() == 0);
        op_base = nullptr;
        dev_base = nullptr;
        cb_base = nullptr;
        printf("[W43-T4] PASS: QuickThumbnail ability=0 (single-stage dedup), explicit ext delivered in %llu ms (<500ms) with matching captureId=4001 imageId=%lld rot=%d\n",
               static_cast<unsigned long long>(thumb_latency_ms),
               static_cast<long long>(tr.image_id),
               tr.data_rotation);
    }

    /* ======================================================================
     * W43-T5: Rear-Switch Black-Screen Elimination:
     *   (a) Superseded front device delayed Close() / dtor NEVER kills new rear session
     *   (b) Transient first dev_open(0) -EBUSY on front->rear switch auto-retries once
     *   (c) Cross-sensor last_valid_nv12_ isolation (no front frame bleed to rear)
     * ====================================================================== */
    {
        fn_reset();
        fn_w42_fault(0u, 0u, 1);
        fn_w43_fault(0u, -1, 0u);

        DijunCamClientSession host_cli;
        DijunCameraHostImpl host(&host_cli);
        MockSurfaceState front_surf{};
        MockSurfaceState rear_surf{};

        /* Open front camera (device/1) and stream frames */
        OHOS::sptr<OHOS::HDI::HdiBase> front_dev_base;
        assert(host.OpenCamera_V1_7("device/1", nullptr, front_dev_base) == 0);
        auto *front_dev = static_cast<DijunCameraDeviceImpl *>(front_dev_base.GetRefPtr());
        OHOS::sptr<OHOS::HDI::HdiBase> fop_base;
        assert(front_dev->GetStreamOperator_V1_5(nullptr, fop_base) == 0);
        auto *fop = static_cast<DijunStreamOperatorImpl *>(fop_base.GetRefPtr());

        StreamInfoLite sinfo{};
        sinfo.streamId_ = 51;
        sinfo.width_ = 640;
        sinfo.height_ = 480;
        sinfo.format_ = OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_420_SP;
        sinfo.dataspace_ = 0x00230201;
        sinfo.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        sinfo.tunneledMode_ = true;
        assert(fop->CreateStreams({sinfo}) == 0);
        assert(fop->AttachCustomStreamProducersForTest(51, &front_surf, &g_mock_parcel_ops, nullptr, nullptr));
        std::vector<uint8_t> empty_meta;
        assert(fop->CommitStreams_V1_1(static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_CAPTURE), empty_meta) == 0);
        CaptureInfoLite fcap{};
        fcap.streamIds_ = {51};
        assert(fop->Capture(5001, fcap, true) == 0);
        for (int w = 0; w < 200; ++w) {
            pthread_mutex_lock(&front_surf.mu);
            uint32_t nf = front_surf.flushed_frames;
            pthread_mutex_unlock(&front_surf.mu);
            if (nf >= 3u) break;
            usleep(5000);
        }
        assert(front_surf.flushed_frames >= 3u);

        /* Inject transient first dev_open(0) -EBUSY right before switching to rear (device/0)! */
        fn_w43_fault(0u, 0, 1u);

        /* Open rear camera WITHOUT closing front_dev first (exact real-world CameraApp race!) */
        OHOS::sptr<OHOS::HDI::HdiBase> rear_dev_base;
        assert(host.OpenCamera_V1_7("device/0", nullptr, rear_dev_base) == 0);
        auto *rear_dev = static_cast<DijunCameraDeviceImpl *>(rear_dev_base.GetRefPtr());
        const uint64_t rear_sid = host_cli.session_id();
        assert(rear_sid != 0ULL);

        /* Delayed Close() & destruction of superseded front_dev MUST NOT release rear_sid! */
        assert(front_dev->Close() == 0);
        fop_base = nullptr;
        front_dev_base = nullptr;
        assert(host_cli.session_id() == rear_sid);

        /* Rear stream MUST immediately deliver live hardware frames despite transient dev_open -EBUSY! */
        OHOS::sptr<OHOS::HDI::HdiBase> rop_base;
        assert(rear_dev->GetStreamOperator_V1_5(nullptr, rop_base) == 0);
        auto *rop = static_cast<DijunStreamOperatorImpl *>(rop_base.GetRefPtr());
        sinfo.streamId_ = 52;
        assert(rop->CreateStreams({sinfo}) == 0);
        assert(rop->AttachCustomStreamProducersForTest(52, &rear_surf, &g_mock_parcel_ops, nullptr, nullptr));
        assert(rop->CommitStreams_V1_1(static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_CAPTURE), empty_meta) == 0);
        CaptureInfoLite rcap{};
        rcap.streamIds_ = {52};
        assert(rop->Capture(5002, rcap, true) == 0);
        for (int w = 0; w < 200; ++w) {
            pthread_mutex_lock(&rear_surf.mu);
            uint32_t nr = rear_surf.flushed_frames;
            pthread_mutex_unlock(&rear_surf.mu);
            if (nr >= 4u) break;
            usleep(5000);
        }
        assert(rear_surf.flushed_frames >= 4u);
        assert(srv->core.hal_bridge().hw_diag().colorbar_debug_frames == 0u);

        assert(rop->CancelCapture(5002) == 0);
        assert(rop->ReleaseStreams({52}) == 0);
        assert(rear_dev->Close() == 0);
        rop_base = nullptr;
        rear_dev_base = nullptr;
        printf("[W43-T5] PASS: Superseded front Close()/dtor isolated + transient dev_open(0) -EBUSY auto-retried -> live rear frames\n");
    }

    /* ======================================================================
     * W43-T6: Night Mode (op=4) Smooth Transition + Bounded TearDown Timeout
     *         Self-Healing Against Wedged Vendor flush()
     * ====================================================================== */
    {
        fn_reset();
        fn_w42_fault(0u, 0u, 1);
        fn_w43_fault(0u, -1, 0u);

        DijunCamClientSession rcli;
        struct dijun_cam_acquire_resp acq{};
        assert(rcli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
        assert(rcli.ConfigureStreams(640u, 480u, 1280u, 960u, true) == 0);

        const uint32_t w = 640u, h = 480u, sz = (w * h * 3u) / 2u;
        int mfd = static_cast<int>(syscall(SYS_memfd_create, "w43_t6_night", MFD_CLOEXEC));
        int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        assert(mfd >= 0 && efd >= 0 && ftruncate(mfd, sz) == 0);

        /* Pull initial live frames */
        for (uint32_t f = 1u; f <= 3u; ++f) {
            uint64_t one = 1ULL;
            (void)write(efd, &one, sizeof(one));
            int out_fd = -1, out_fence = -1;
            struct dijun_cam_frame_meta meta{};
            assert(rcli.QueueFrameZeroCopy(f, w, h, sz, mfd, efd, &out_fd, &out_fence, &meta) == 0);
            if (out_fence >= 0) close(out_fence);
            if (out_fd >= 0) close(out_fd);
            assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        }

        /* Inject wedged vendor session->flush() (260 ms > 60 ms DIJUN_CAM_TEARDOWN_TIMEOUT_MS)! */
        const uint32_t td_before = srv->core.hal_bridge().hw_diag().hw_teardown_timeouts;
        fn_w43_fault(260u, -1, 0u);

        const uint64_t t_td0 = MonoMs();
        assert(rcli.ReleaseSession(0) == 0);
        const uint64_t td_ms = MonoMs() - t_td0;
        const uint32_t td_after = srv->core.hal_bridge().hw_diag().hw_teardown_timeouts;
        assert(td_after == td_before + 1u);
        assert(td_ms < 220ULL); /* Bounded teardown unblocked well before 260ms hung flush! */

        /* Immediately enter Night mode (operation_mode=4) and verify smooth live frames */
        assert(rcli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
        struct dijun_cam_settings night_st{};
        night_st.ae_mode = 1u;
        night_st.af_mode = 3u;
        night_st.awb_mode = 1u;
        night_st.fps_min = 15;
        night_st.fps_max = 30;
        night_st.jpeg_quality = 90u;
        night_st.operation_mode = OHOS::Camera::OHOS_OP_MODE_NIGHT;
        assert(rcli.UpdateSettings(night_st) == 0);
        assert(rcli.ConfigureStreams(640u, 480u, 1280u, 960u, true) == 0);

        for (uint32_t f = 1u; f <= 4u; ++f) {
            uint64_t one = 1ULL;
            (void)write(efd, &one, sizeof(one));
            int out_fd = -1, out_fence = -1;
            struct dijun_cam_frame_meta meta{};
            assert(rcli.QueueFrameZeroCopy(f, w, h, sz, mfd, efd, &out_fd, &out_fence, &meta) == 0);
            if (out_fence >= 0) close(out_fence);
            if (out_fd >= 0) close(out_fd);
            assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        }

        MockW38R4StatsView w38{};
        fn_w38_stats(&w38);
        assert(w38.last_nr_mode == 1u); /* FAST NR on single-stream opMode=0 (prevents ERROR_REQUEST(2) burst) */
        assert(w38.last_frame_duration_ns <= 34000000LL);

        assert(rcli.ReleaseSession(0) == 0);
        close(mfd);
        close(efd);

        /* Wait for detached mock teardown thread (260ms) to finish cleanly before LSan check */
        usleep(350000);
        printf("[W43-T6] PASS: Bounded TearDown unblocked wedged flush(260ms) in %llu ms (timeouts=%u) + Night op=4 live (nr=%u dur=%lld)\n",
               static_cast<unsigned long long>(td_ms),
               td_after,
               static_cast<unsigned>(w38.last_nr_mode),
               static_cast<long long>(w38.last_frame_duration_ns));
    }

    __atomic_store_n(&srv->stop_flag, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    delete srv;

    DijunInCamFlashController::Instance().Shutdown();
    dlclose(mock_dl);
    {
        DIR *sd = opendir(sock_dir.c_str());
        if (sd) {
            struct dirent *de = nullptr;
            while ((de = readdir(sd)) != nullptr) {
                if (de->d_name[0] != '.') {
                    std::string fp = sock_dir + "/" + de->d_name;
                    unlink(fp.c_str());
                }
            }
            closedir(sd);
        }
    }
    rmdir(sock_dir.c_str());

    const int fd_after = CountOpenFds();
    const int fd_delta = fd_after - fd_baseline;
    printf("[W43-FD] baseline=%d after=%d delta=%d\n", fd_baseline, fd_after, fd_delta);
    assert(fd_delta == 0);
    printf("W43_P0_CAMERA_FIX_ALL_PASS\n");
    return 0;
}
