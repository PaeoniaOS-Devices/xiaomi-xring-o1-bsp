// SPDX-License-Identifier: Apache-2.0
/*
 * b000026 Track-5 (P1-B) Host Regression Suite (Migrated to Pure Os4AidlHalBackend,
 * Normal + ASan/UBSan/LSan + TSan, fd_delta == 0):
 *   T1: Torch SetFlashlight remembered gamma=2.2 mA from torch_state.conf, thermal cap,
 *       shutoff_latched -EBUSY fail-closed, safe non-500mA default, SetFlashlight_V1_2.
 *   T2: Torch debounced SetCameraBusy(0) grace window eliminating 12ms Close->OpenCamera
 *       unavailable jitter, synchronous FlushPendingRelease on immediate Torch tap,
 *       EmitTorchSnapshot deduplication, and TSan serialized busy_fn(0/1) dispatch.
 *   T3: Preview dynamic FPS defaults (BuildDefaultSettings [24,30], Os4AidlHalBackend
 *       ResolveSessionFpsRange HFR 240/120 & Video 60fps & Pro manual exposure settings
 *       propagation) + EXIF 2.32 tags (0x8827, 0x8830, 0x8832, 0x8833, 0xA403 Auto/Manual)
 *       in strict ascending TIFF tag order.
 *   T4: DijunBufferProducerClient persistent per-slot mmap cache + combined single-sync
 *       DMTA update + 64-bit SWAR NV21/P010 UV swap + deletingBuffers/Reset TSan stress.
 *   T5: Zoom full-parcel delta fastpath, physical multi-sensor routing (device/2 s5kjn1
 *       + device/3 imx858 + device/0 ovx9100), and first-launch unattached surface parking.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <map>
#include <string>
#include <vector>

#include "cam_client_session.h"
#include "cam_hal_types.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "ohos_metadata_codec.h"
#include "os4_aidl_hal_backend.h"

#include "dijun_camera_daemon.cpp"

using OHOS::sptr;

namespace {

using namespace OHOS::Camera;
using namespace OHOS::HDI;
using namespace OHOS::HDI::Camera;

int count_open_fds()
{
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) return -1;
    const int dfd = dirfd(dp);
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

void write_text_file(const std::string &path, const std::string &content)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    ssize_t wr = write(fd, content.data(), content.size());
    assert(wr == static_cast<ssize_t>(content.size()));
    close(fd);
}

int create_memfd_sized(const char *name, size_t sz)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    assert(fd >= 0);
    assert(ftruncate(fd, static_cast<off_t>(sz)) == 0);
    return fd;
}

/* ============================================================================
 * Pure AIDL Mock Backend for DijunCamServerCore (Zero Legacy Bridge)
 * ============================================================================ */
struct T5MockAidlBackend {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    struct dijun_cam_settings last_settings{};
    uint32_t last_op_mode = 0u;
    uint32_t last_phys_sid = 0u;
    uint32_t configure_calls = 0u;
    uint32_t frame_calls = 0u;
};

int t5_aidl_init(void *) { return 0; }
int t5_aidl_init_standby(void *) { return 0; }
int t5_aidl_ensure_ready(void *) { return 0; }
int t5_aidl_release_idle_lease(void *) { return 0; }
void t5_aidl_shutdown(void *) {}

uint32_t t5_aidl_enum_sensors(void *, struct dijun_cam_sensor_desc *out, uint32_t max_descs)
{
    if (!out || max_descs < 4u) return 0u;
    const char *names[4] = {"ovx9100", "ov32b", "s5kjn1", "imx858"};
    for (uint32_t i = 0u; i < 4u; ++i) {
        memset(&out[i], 0, sizeof(out[i]));
        out[i].sensor_id = i;
        out[i].facing = (i == 1u) ? 1u : 0u;
        out[i].orientation = (i == 1u) ? 270 : 90;
        out[i].active_width = 4096u;
        out[i].active_height = 3072u;
        out[i].preview_width = 1920u;
        out[i].preview_height = 1440u;
        out[i].hal_backend = DIJUN_CAM_BACKEND_OS4_HW;
        out[i].flash_available = (i == 1u) ? 0u : 1u;
        out[i].online = 1u;
        snprintf(out[i].camera_id, sizeof(out[i].camera_id), "device/%u", i);
        snprintf(out[i].sensor_name, sizeof(out[i].sensor_name), "%s", names[i]);
    }
    return 4u;
}

void t5_aidl_fill_hal_status(void *, struct dijun_os4_hal_status *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->backend = DIJUN_CAM_BACKEND_OS4_HW;
    out->hw_camera_count = 4u;
}

int t5_aidl_configure_stream(
    void *ctx, uint32_t sensor_id, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
    const struct dijun_cam_settings *settings)
{
    auto *m = static_cast<T5MockAidlBackend *>(ctx);
    pthread_mutex_lock(&m->mu);
    ++m->configure_calls;
    m->last_phys_sid = sensor_id;
    if (settings) {
        m->last_settings = *settings;
        m->last_op_mode = settings->operation_mode;
    }
    pthread_mutex_unlock(&m->mu);
    return 0;
}

int t5_aidl_stop_stream(void *) { return 0; }

int t5_aidl_route_zoom(void *ctx, uint32_t zoom_x100, uint32_t op_mode, uint32_t *out_sid, uint32_t *out_z)
{
    auto *m = static_cast<T5MockAidlBackend *>(ctx);
    uint32_t sid = 0u;
    uint32_t rz = zoom_x100;
    if (zoom_x100 < 95u) {
        sid = 2u; /* s5kjn1 ultra-wide */
        rz = (zoom_x100 * 100u) / 60u;
    } else if (zoom_x100 >= 490u) {
        sid = 3u; /* imx858 5x tele */
        rz = (zoom_x100 * 100u) / 500u;
    } else {
        sid = 0u; /* ovx9100 main */
    }
    pthread_mutex_lock(&m->mu);
    m->last_phys_sid = sid;
    m->last_op_mode = op_mode;
    pthread_mutex_unlock(&m->mu);
    if (out_sid) *out_sid = sid;
    if (out_z) *out_z = rz;
    return 0;
}

int t5_aidl_submit_frame(
    void *ctx, int32_t, const struct dijun_isp_render_params *params, int dmabuf_fd,
    const struct dijun_cam_settings *settings)
{
    auto *m = static_cast<T5MockAidlBackend *>(ctx);
    pthread_mutex_lock(&m->mu);
    ++m->frame_calls;
    if (settings) {
        m->last_settings = *settings;
        m->last_op_mode = settings->operation_mode;
    }
    pthread_mutex_unlock(&m->mu);
    if (dmabuf_fd >= 0 && params && params->stride >= params->width && params->height > 0u) {
        const size_t bytes = static_cast<size_t>(params->stride) * params->height * 3u / 2u;
        void *map = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, dmabuf_fd, 0);
        if (map != MAP_FAILED) {
            memset(map, 128, bytes);
            munmap(map, bytes);
        }
    }
    return 0;
}

void t5_aidl_get_latest_hw_meta(void *, struct dijun_hw_result_meta *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->valid = 1u;
    out->exposure_us = 16666u;
    out->iso_gain = 100u;
}

void t5_aidl_fill_hw_diag(void *, struct dijun_os4_hw_diag *out)
{
    if (out) memset(out, 0, sizeof(*out));
}

size_t t5_aidl_format_summary(void *, char *buf, size_t cap)
{
    return static_cast<size_t>(snprintf(buf, cap, "b26_t5_aidl_mock=1"));
}

DijunCamAidlOps make_t5_aidl_ops()
{
    DijunCamAidlOps ops{};
    ops.init = t5_aidl_init;
    ops.init_standby = t5_aidl_init_standby;
    ops.ensure_ready = t5_aidl_ensure_ready;
    ops.release_idle_lease = t5_aidl_release_idle_lease;
    ops.shutdown = t5_aidl_shutdown;
    ops.enum_sensors = t5_aidl_enum_sensors;
    ops.fill_hal_status = t5_aidl_fill_hal_status;
    ops.configure_stream = t5_aidl_configure_stream;
    ops.stop_stream = t5_aidl_stop_stream;
    ops.route_zoom = t5_aidl_route_zoom;
    ops.submit_frame = t5_aidl_submit_frame;
    ops.get_latest_hw_meta = t5_aidl_get_latest_hw_meta;
    ops.fill_hw_diag = t5_aidl_fill_hw_diag;
    ops.format_summary = t5_aidl_format_summary;
    return ops;
}

/* ============================================================================
 * Mock Torch Bridge + Mock Host Callback for T1 & T2
 * ============================================================================ */
struct MockTorchBridgeState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int busy = 0;
    int set_calls = 0;
    int last_en = -1;
    uint32_t last_req_ma = 9999u;
    int busy_on_calls = 0;
    int busy_off_calls = 0;
    int busy_delay_us = 0;
    int active_busy_dispatch = 0;
    int max_concurrent_busy_dispatch = 0;
    DijunTorchEvtCb cb = nullptr;
    void *cb_ctx = nullptr;
};

static MockTorchBridgeState g_mock_torch{};

int mock_torch_set(int en, uint32_t req_ma)
{
    pthread_mutex_lock(&g_mock_torch.mu);
    if (en != 0 && g_mock_torch.busy != 0) {
        pthread_mutex_unlock(&g_mock_torch.mu);
        return -EBUSY;
    }
    ++g_mock_torch.set_calls;
    g_mock_torch.last_en = en;
    g_mock_torch.last_req_ma = req_ma;
    pthread_mutex_unlock(&g_mock_torch.mu);
    return 0;
}

int mock_torch_set_level(float level, uint32_t *out_ma)
{
    if (out_ma) *out_ma = (level > 0.0f) ? 250u : 0u;
    return mock_torch_set(level > 0.0f ? 1 : 0, (level > 0.0f) ? 250u : 0u);
}

int mock_torch_set_camera_busy(int busy)
{
    const int cur = __atomic_add_fetch(&g_mock_torch.active_busy_dispatch, 1, __ATOMIC_ACQ_REL);
    int prev_max = __atomic_load_n(&g_mock_torch.max_concurrent_busy_dispatch, __ATOMIC_RELAXED);
    while (cur > prev_max &&
           !__atomic_compare_exchange_n(&g_mock_torch.max_concurrent_busy_dispatch, &prev_max, cur,
                                        false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
    }
    const int delay_us = __atomic_load_n(&g_mock_torch.busy_delay_us, __ATOMIC_ACQUIRE);
    if (delay_us > 0) {
        usleep(static_cast<useconds_t>(delay_us));
    }
    DijunTorchEvtCb cb_snap = nullptr;
    void *ctx_snap = nullptr;
    pthread_mutex_lock(&g_mock_torch.mu);
    g_mock_torch.busy = busy ? 1 : 0;
    if (busy) {
        ++g_mock_torch.busy_on_calls;
    } else {
        ++g_mock_torch.busy_off_calls;
    }
    cb_snap = g_mock_torch.cb;
    ctx_snap = g_mock_torch.cb_ctx;
    pthread_mutex_unlock(&g_mock_torch.mu);
    __atomic_sub_fetch(&g_mock_torch.active_busy_dispatch, 1, __ATOMIC_ACQ_REL);
    if (cb_snap) {
        cb_snap(busy ? 2 : 0, busy ? "camera_active" : "camera_released", ctx_snap);
    }
    return 0;
}

int mock_torch_set_cb(DijunTorchEvtCb cb, void *ctx)
{
    pthread_mutex_lock(&g_mock_torch.mu);
    g_mock_torch.cb = cb;
    g_mock_torch.cb_ctx = ctx;
    pthread_mutex_unlock(&g_mock_torch.mu);
    return 0;
}

class MockHostCallback : public HdiBase {
public:
    MockHostCallback() { pthread_mutex_init(&mu_, nullptr); }
    ~MockHostCallback() override { pthread_mutex_destroy(&mu_); }

    virtual int32_t Slot2_OnCameraStatus() { return 0; }
    virtual int32_t Slot3_OnFlashlightStatus(const std::string &cid, int32_t status)
    {
        pthread_mutex_lock(&mu_);
        v10_events_.push_back({cid, status});
        pthread_mutex_unlock(&mu_);
        return 0;
    }
    virtual int32_t Slot4_OnCameraEvent() { return 0; }
    virtual int32_t Slot5_Pad() { return 0; }
    virtual int32_t Slot6_Pad() { return 0; }
    virtual int32_t Slot7_Pad() { return 0; }
    virtual int32_t Slot8_OnFlashlightStatusV12(int32_t status)
    {
        pthread_mutex_lock(&mu_);
        v12_events_.push_back(status);
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    size_t CountV12Status(int32_t st)
    {
        pthread_mutex_lock(&mu_);
        size_t c = 0u;
        for (int32_t v : v12_events_) {
            if (v == st) ++c;
        }
        pthread_mutex_unlock(&mu_);
        return c;
    }

    void Clear()
    {
        pthread_mutex_lock(&mu_);
        v10_events_.clear();
        v12_events_.clear();
        pthread_mutex_unlock(&mu_);
    }

private:
    pthread_mutex_t mu_{};
    std::vector<std::pair<std::string, int32_t>> v10_events_;
    std::vector<int32_t> v12_events_;
};

/* ============================================================================
 * Mock 4-Slot BufferQueue + DMTA Tail Page for T4
 * ============================================================================ */
struct MockParcel {
    std::vector<uint8_t> data;
    size_t rpos = 0u;
    std::vector<int> fds;
    size_t fd_pos = 0u;
};

void *mp_new(void *) { return new MockParcel(); }
void mp_del(void *, void *p)
{
    auto *mp = static_cast<MockParcel *>(p);
    for (int fd : mp->fds) {
        if (fd >= 0) close(fd);
    }
    delete mp;
}
void mp_put(MockParcel *p, const void *b, size_t n)
{
    const auto *u = static_cast<const uint8_t *>(b);
    p->data.insert(p->data.end(), u, u + n);
}
bool mp_get(MockParcel *p, void *out, size_t n)
{
    if (p->rpos + n > p->data.size()) return false;
    memcpy(out, p->data.data() + p->rpos, n);
    p->rpos += n;
    return true;
}
bool mp_wi32(void *p, int32_t v) { mp_put(static_cast<MockParcel *>(p), &v, 4); return true; }
bool mp_wu32(void *p, uint32_t v) { mp_put(static_cast<MockParcel *>(p), &v, 4); return true; }
bool mp_wi64(void *p, int64_t v) { mp_put(static_cast<MockParcel *>(p), &v, 8); return true; }
bool mp_wu64(void *p, uint64_t v) { mp_put(static_cast<MockParcel *>(p), &v, 8); return true; }
bool mp_wbool(void *p, bool v) { uint32_t u = v ? 1u : 0u; mp_put(static_cast<MockParcel *>(p), &u, 4); return true; }
bool mp_wstr(void *p, const char *s)
{
    uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    mp_put(static_cast<MockParcel *>(p), &len, 4);
    if (len) mp_put(static_cast<MockParcel *>(p), s, len);
    return true;
}
bool mp_wtok(void *p, const char16_t *, size_t) { return mp_wu32(p, 0x55AA1234u); }
bool mp_wfd(void *p, int fd)
{
    int dfd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<MockParcel *>(p)->fds.push_back(dfd);
    return true;
}
bool mp_ri32(void *p, int32_t *v) { return mp_get(static_cast<MockParcel *>(p), v, 4); }
bool mp_ru32(void *p, uint32_t *v) { return mp_get(static_cast<MockParcel *>(p), v, 4); }
bool mp_ri64(void *p, int64_t *v) { return mp_get(static_cast<MockParcel *>(p), v, 8); }
bool mp_ru64(void *p, uint64_t *v) { return mp_get(static_cast<MockParcel *>(p), v, 8); }
bool mp_rdbl(void *p, double *v) { return mp_get(static_cast<MockParcel *>(p), v, 8); }
bool mp_rbool(void *p, bool *v)
{
    uint32_t u = 0u;
    if (!mp_get(static_cast<MockParcel *>(p), &u, 4)) return false;
    *v = (u != 0u);
    return true;
}
bool mp_rstr(void *p, std::string *out)
{
    uint32_t len = 0u;
    if (!mp_ru32(p, &len)) return false;
    out->resize(len);
    return (len == 0u) || mp_get(static_cast<MockParcel *>(p), &(*out)[0], len);
}
int mp_rfd(void *p)
{
    auto *mp = static_cast<MockParcel *>(p);
    if (mp->fd_pos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool mp_ru32vec(void *p, std::vector<uint32_t> *out)
{
    uint32_t n = 0u;
    if (!mp_ru32(p, &n)) return false;
    out->resize(n);
    for (uint32_t i = 0; i < n; ++i) {
        if (!mp_ru32(p, &(*out)[i])) return false;
    }
    return true;
}

struct MockRingBq {
    static constexpr size_t kPoolSize = 4u;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t width = 64;
    int32_t height = 48;
    int32_t stride = 64;
    int32_t format = DIJUN_PIXEL_FMT_YCRCB_420_SP;
    int32_t pixel_size = 0;
    size_t total_size = 0u;
    int fds[kPoolSize] = {-1, -1, -1, -1};
    bool sent[kPoolSize] = {false, false, false, false};
    uint32_t cursor = 0u;
    uint32_t flush_count = 0u;
    std::vector<uint32_t> pending_delete;

    void Init(int32_t w, int32_t h, int32_t st, int32_t fmt, bool append_dmta_page)
    {
        Cleanup();
        width = w;
        height = h;
        stride = st;
        format = fmt;
        pixel_size = (stride * height * 3) / 2;
        size_t aligned_px = (static_cast<size_t>(pixel_size) + 4095u) & ~4095u;
        if (aligned_px < 4096u) aligned_px = 4096u;
        total_size = append_dmta_page ? (aligned_px + 4096u) : aligned_px;
        for (size_t i = 0; i < kPoolSize; ++i) {
            fds[i] = create_memfd_sized("t5_bq_slot", total_size);
            if (append_dmta_page) {
                void *m = mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, fds[i],
                               static_cast<off_t>(total_size - 4096u));
                assert(m != MAP_FAILED);
                memset(m, 0, 4096u);
                uint32_t magic = 0x444D5441u;
                uint32_t ver = 4u;
                memcpy(m, &magic, 4u);
                memcpy(static_cast<uint8_t *>(m) + 4u, &ver, 4u);
                munmap(m, 4096u);
            }
            sent[i] = false;
        }
        cursor = 0u;
        flush_count = 0u;
        pending_delete.clear();
    }

    void Cleanup()
    {
        for (size_t i = 0; i < kPoolSize; ++i) {
            if (fds[i] >= 0) {
                close(fds[i]);
                fds[i] = -1;
            }
            sent[i] = false;
        }
    }

    ~MockRingBq()
    {
        Cleanup();
        pthread_mutex_destroy(&mu);
    }
};

int32_t mock_bq_send(void *, void *tok, uint32_t code, const void *, void *reply_p, bool, int32_t)
{
    auto *bq = static_cast<MockRingBq *>(tok);
    pthread_mutex_lock(&bq->mu);
    if (code == DIJUN_BP_CONNECT) {
        mp_wi32(reply_p, 0);
    } else if (code == DIJUN_BP_REQUEST_BUFFER) {
        const size_t idx = (bq->cursor++) % MockRingBq::kPoolSize;
        const uint32_t seq = static_cast<uint32_t>(idx + 1u);
        const bool send_buf = !bq->sent[idx];
        bq->sent[idx] = true;
        mp_wi32(reply_p, 0);
        mp_wu32(reply_p, seq);
        mp_wbool(reply_p, send_buf);
        if (send_buf) {
            mp_wu32(reply_p, 0u);
            mp_wu32(reply_p, 0u);
            mp_wi32(reply_p, bq->width);
            mp_wi32(reply_p, bq->stride);
            mp_wi32(reply_p, bq->height);
            mp_wi32(reply_p, bq->pixel_size);
            mp_wi32(reply_p, bq->format);
            mp_wu64(reply_p, 0x107ULL);
            mp_wu64(reply_p, 0ULL);
            mp_wbool(reply_p, true);
            mp_wfd(reply_p, bq->fds[idx]);
            mp_wbool(reply_p, false);
            mp_wi32(reply_p, 0);
            mp_wi32(reply_p, 0);
            mp_wi32(reply_p, bq->width);
            mp_wi32(reply_p, bq->height);
            mp_wu64(reply_p, 0x107ULL);
        }
        mp_wi32(reply_p, 0x4567);
        mp_wi32(reply_p, 0);
        mp_wi32(reply_p, -1);
        mp_wu32(reply_p, static_cast<uint32_t>(bq->pending_delete.size()));
        for (uint32_t dseq : bq->pending_delete) {
            mp_wu32(reply_p, dseq);
        }
        bq->pending_delete.clear();
    } else if (code == DIJUN_BP_FLUSH_BUFFER) {
        ++bq->flush_count;
        mp_wi32(reply_p, 0);
    } else if (code == DIJUN_BP_CLEAN_CACHE || code == DIJUN_BP_DISCONNECT) {
        for (size_t i = 0; i < MockRingBq::kPoolSize; ++i) {
            bq->sent[i] = false;
        }
        mp_wi32(reply_p, 0);
        mp_wu32(reply_p, 0u);
    } else if (code == DIJUN_BP_CANCEL_BUFFER) {
        mp_wi32(reply_p, 0);
        mp_wu32(reply_p, 0u);
    } else {
        mp_wi32(reply_p, -ENOSYS);
    }
    pthread_mutex_unlock(&bq->mu);
    return 0;
}

const DijunParcelOps kMockOps = {
    nullptr, mock_bq_send, mp_new, mp_del, mp_wtok,
    mp_wi32, mp_wu32, mp_wi64, mp_wu64, mp_wbool, mp_wstr, mp_wfd,
    mp_ri32, mp_ru32, mp_ri64, mp_ru64, mp_rdbl, mp_rbool, mp_rstr, mp_rfd, mp_ru32vec,
};

uint32_t read_dmta_u32_key(int fd, size_t total_sz, uint32_t target_key)
{
    void *m = mmap(nullptr, 4096u, PROT_READ, MAP_SHARED, fd, static_cast<off_t>(total_sz - 4096u));
    assert(m != MAP_FAILED);
    const auto *b = static_cast<const uint8_t *>(m);
    uint32_t magic = 0u, count = 0u;
    memcpy(&magic, b + 0u, 4u);
    memcpy(&count, b + 16u, 4u);
    assert(magic == 0x444D5441u);
    uint32_t result = 0xFFFFFFFFu;
    for (uint32_t i = 0u; i < count && i < 32u; ++i) {
        const size_t eoff = 32u + static_cast<size_t>(i) * 12u;
        uint32_t key = 0u, flags = 0u;
        uint16_t off = 0u, len = 0u;
        memcpy(&key, b + eoff + 0u, 4u);
        memcpy(&off, b + eoff + 4u, 2u);
        memcpy(&len, b + eoff + 6u, 2u);
        memcpy(&flags, b + eoff + 8u, 4u);
        if (flags == 1u && key == target_key && len == 4u) {
            memcpy(&result, b + 32u + 32u * 12u + off, 4u);
        }
    }
    munmap(m, 4096u);
    return result;
}

/* ============================================================================
 * EXIF APP1 Parser Helper for T3
 * ============================================================================ */
struct ParsedExif {
    bool found_app1 = false;
    bool strict_ascending = true;
    std::map<uint16_t, uint32_t> exif_tags;
};

ParsedExif parse_jpeg_exif(const uint8_t *jpg, size_t len)
{
    ParsedExif out{};
    assert(len > 32u && jpg[0] == 0xFFu && jpg[1] == 0xD8u);
    size_t pos = 2u;
    while (pos + 4u <= len && jpg[pos] == 0xFFu) {
        uint8_t marker = jpg[pos + 1u];
        uint16_t seg_len = static_cast<uint16_t>((jpg[pos + 2u] << 8) | jpg[pos + 3u]);
        if (marker == 0xE1u && seg_len >= 16u && pos + 2u + seg_len <= len &&
            memcmp(jpg + pos + 4u, "Exif\0\0", 6u) == 0) {
            out.found_app1 = true;
            const uint8_t *tiff = jpg + pos + 10u;
            const size_t tlen = seg_len - 8u;
            auto u16le = [&](size_t o) -> uint16_t {
                return static_cast<uint16_t>(tiff[o] | (static_cast<uint16_t>(tiff[o + 1u]) << 8));
            };
            auto u32le = [&](size_t o) -> uint32_t {
                return static_cast<uint32_t>(tiff[o]) |
                       (static_cast<uint32_t>(tiff[o + 1u]) << 8) |
                       (static_cast<uint32_t>(tiff[o + 2u]) << 16) |
                       (static_cast<uint32_t>(tiff[o + 3u]) << 24);
            };
            assert(tiff[0] == 'I' && tiff[1] == 'I' && u16le(2u) == 42u);
            uint32_t ifd0 = u32le(4u);
            uint16_t n0 = u16le(ifd0);
            uint32_t exif_off = 0u;
            for (uint16_t i = 0; i < n0; ++i) {
                size_t eo = ifd0 + 2u + static_cast<size_t>(i) * 12u;
                assert(eo + 12u <= tlen);
                if (u16le(eo) == 0x8769u) {
                    exif_off = u32le(eo + 8u);
                }
            }
            assert(exif_off > 0u && exif_off + 2u <= tlen);
            uint16_t ne = u16le(exif_off);
            uint16_t prev_tag = 0u;
            for (uint16_t i = 0; i < ne; ++i) {
                size_t eo = exif_off + 2u + static_cast<size_t>(i) * 12u;
                assert(eo + 12u <= tlen);
                uint16_t tag = u16le(eo);
                uint16_t type = u16le(eo + 2u);
                uint32_t val = (type == 3u) ? static_cast<uint32_t>(u16le(eo + 8u)) : u32le(eo + 8u);
                if (i > 0u && tag <= prev_tag) {
                    out.strict_ascending = false;
                }
                prev_tag = tag;
                out.exif_tags[tag] = val;
            }
            break;
        }
        pos += 2u + seg_len;
    }
    return out;
}

struct ServerThreadArg {
    DijunCamServerCore *srv;
    const char *sock;
    volatile sig_atomic_t *stop;
};

void *server_thread_fn(void *arg)
{
    auto *a = static_cast<ServerThreadArg *>(arg);
    (void)a->srv->RunLoop(a->sock, true, a->stop);
    return nullptr;
}

} // namespace

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const char *home = getenv("HOME");
    std::string def_dir = (home && home[0])
                              ? (std::string(home) + "/.cache/paeonia-tmp/cam-c4/t_b26_t5")
                              : std::string(".build_tmp/cam-c4/t_b26_t5");
    const std::string work_dir = (argc >= 2 && argv[argc - 1] && argv[argc - 1][0])
                                     ? std::string(argv[argc - 1])
                                     : def_dir;
    (void)mkdir(work_dir.c_str(), 0755);

    const std::string torch_conf = work_dir + "/torch_state.conf";
    const std::string sock_path = work_dir + "/t5_cam.sock";
    const std::string host_log = work_dir + "/t5_host.log";
    const std::string diag_log = work_dir + "/t5_diag.log";
    const std::string status_file = work_dir + "/t5_cam.status";
    const std::string state_file = work_dir + "/t5_active.state";
    const std::string summary_file = work_dir + "/t5_summary.txt";
    const std::string flash_dir = work_dir + "/flash_sysfs";
    const std::string torch_lock = work_dir + "/torch.lock";
    (void)mkdir(flash_dir.c_str(), 0755);
    write_text_file(flash_dir + "/xrisp_flash_power", "0\n");
    write_text_file(flash_dir + "/xrisp_flash_torch_curr", "118\n");
    write_text_file(flash_dir + "/xrisp_flash_torch_en", "1 0 2 0\n");

    setenv("DIJUN_CAM_HOST_LOG", host_log.c_str(), 1);
    setenv("DIJUN_CAM_DIAG_LOG", diag_log.c_str(), 1);
    setenv("DIJUN_CAM_HOST_STATUS_FILE", status_file.c_str(), 1);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", state_file.c_str(), 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", summary_file.c_str(), 1);
    setenv("DIJUN_TORCH_SYSFS_DIR", flash_dir.c_str(), 1);
    setenv("DIJUN_TORCH_LOCK_PATH", torch_lock.c_str(), 1);
    setenv("DIJUN_TORCH_STATE_CONF_PATH", torch_conf.c_str(), 1);
    setenv("DIJUN_TORCH_RELEASE_DEBOUNCE_MS", "120", 1);

    const int fds_start = count_open_fds();

    {
    T5MockAidlBackend mock_aidl{};
    DijunCamAidlOps aops = make_t5_aidl_ops();
    DijunCamServerCore srv;
    assert(srv.InitAidlBackend(&aops, &mock_aidl, work_dir.c_str(), false) == 0);
    volatile sig_atomic_t stop_srv = 0;
    ServerThreadArg sarg{&srv, sock_path.c_str(), &stop_srv};
    pthread_t srv_th{};
    assert(pthread_create(&srv_th, nullptr, server_thread_fn, &sarg) == 0);
    for (int i = 0; i < 80 && access(sock_path.c_str(), F_OK) != 0; ++i) usleep(10000);

    DijunCamClientSession cli;
    cli.SetSocketPath(sock_path.c_str());

    /* ========================================================================
     * T1: Torch SetFlashlight remembered gamma=2.2 mA, thermal cap, shutoff, non-500mA default
     * ======================================================================== */
    {
        DijunTorchDynApi::Instance().ConfigureTestHooks(
            mock_torch_set, mock_torch_set_level, mock_torch_set_camera_busy, mock_torch_set_cb);
        auto *cb = new MockHostCallback();
        sptr<HdiBase> cb_ref(cb);
        DijunCameraHostImpl host(&cli);
        assert(host.SetCallback_V1_2(cb_ref) == 0);

        /* 1a) Missing torch_state.conf -> safe per-ch default 59 mA (L=128 -> 118/2, NEVER 500u!) */
        (void)unlink(torch_conf.c_str());
        assert(host.SetFlashlight("device/0", true) == 0);
        assert(g_mock_torch.last_en == 1 && g_mock_torch.last_req_ma == 59u);
        assert(host.SetFlashlight("device/0", false) == 0);
        assert(g_mock_torch.last_en == 0 && g_mock_torch.last_req_ma == 0u);

        /* 1b) torch_remembered_level=200 (with torch_level=0) -> gamma=2.2 => 297 total => 148 mA per ch */
        write_text_file(torch_conf,
                        "torch_level=0\n"
                        "torch_remembered_level=200\n"
                        "thermal_cap_ma=500\n"
                        "thermal_state=0\n"
                        "shutoff_latched=0\n");
        assert(host.SetFlashlight("device/0", true) == 0);
        assert(g_mock_torch.last_en == 1 && g_mock_torch.last_req_ma == 148u);
        assert(host.SetFlashlight("device/0", false) == 0);

        /* 1b2) remembered_level=255 -> 250/ch; priority: per_ch(73) > ma/2(100) > level(250) */
        write_text_file(torch_conf,
                        "torch_level=0\n"
                        "remembered_level=255\n"
                        "thermal_cap_ma=500\n"
                        "shutoff_latched=0\n");
        assert(host.SetFlashlight("device/0", true) == 0);
        assert(g_mock_torch.last_en == 1 && g_mock_torch.last_req_ma == 250u);
        assert(host.SetFlashlight("device/0", false) == 0);

        write_text_file(torch_conf,
                        "torch_level=0\n"
                        "remembered_level=255\n"
                        "remembered_ma=200\n"
                        "remembered_per_ch_ma=73\n"
                        "thermal_cap_ma=500\n"
                        "shutoff_latched=0\n");
        assert(host.SetFlashlight("device/0", true) == 0);
        assert(g_mock_torch.last_req_ma == 73u);
        assert(host.SetFlashlight("device/0", false) == 0);

        write_text_file(torch_conf,
                        "torch_level=0\n"
                        "remembered_level=255\n"
                        "remembered_ma=200\n"
                        "thermal_cap_ma=500\n"
                        "shutoff_latched=0\n");
        assert(host.SetFlashlight("device/0", true) == 0);
        assert(g_mock_torch.last_req_ma == 100u);
        assert(host.SetFlashlight("device/0", false) == 0);

        /* 1c) Thermal cap clamp: level=220 clamped to 250/2 = 125 mA per ch */
        write_text_file(torch_conf,
                        "torch_level=220\n"
                        "thermal_cap_ma=250\n"
                        "thermal_state=1\n"
                        "shutoff_latched=0\n");
        assert(host.SetFlashlight("device/0", true) == 0);
        assert(g_mock_torch.last_en == 1 && g_mock_torch.last_req_ma == 125u);
        assert(host.SetFlashlight("device/0", false) == 0);

        /* 1d) Absolute 68 C LED CRIT clamp -> 60 mA per ch */
        write_text_file(torch_conf,
                        "torch_level=255\n"
                        "flash_therm_mc=68000\n"
                        "chassis_therm_mc=32000\n"
                        "shutoff_latched=0\n");
        assert(host.SetFlashlight("device/0", true) == 0);
        assert(g_mock_torch.last_en == 1 && g_mock_torch.last_req_ma == 60u);
        assert(host.SetFlashlight("device/0", false) == 0);

        /* 1d2) ZERO false derating: flash=61000 / effective=51000 -> full 250 mA per ch */
        write_text_file(torch_conf,
                        "torch_level=255\n"
                        "flash_therm_mc=61000\n"
                        "effective_therm_mc=51000\n"
                        "chassis_therm_mc=32000\n"
                        "thermal_cap_ma=500\n"
                        "shutoff_latched=0\n");
        assert(host.SetFlashlight("device/0", true) == 0);
        assert(g_mock_torch.last_en == 1 && g_mock_torch.last_req_ma == 250u);
        assert(host.SetFlashlight("device/0", false) == 0);

        write_text_file(torch_conf,
                        "torch_level=255\n"
                        "flash_therm_mc=61000\n"
                        "chassis_therm_mc=32000\n"
                        "shutoff_latched=0\n");
        assert(host.SetFlashlight("device/0", true) == 0);
        assert(g_mock_torch.last_req_ma == 250u);
        assert(host.SetFlashlight("device/0", false) == 0);

        /* Chassis >= 55 C shutoff -> fail-closed -EBUSY */
        int prev_calls = g_mock_torch.set_calls;
        write_text_file(torch_conf,
                        "torch_level=255\n"
                        "flash_therm_mc=40000\n"
                        "chassis_therm_mc=55000\n"
                        "shutoff_latched=0\n");
        assert(host.SetFlashlight("device/0", true) == -EBUSY);
        assert(g_mock_torch.set_calls == prev_calls);

        /* 1e) shutoff_latched=1 -> fail-closed -EBUSY */
        prev_calls = g_mock_torch.set_calls;
        write_text_file(torch_conf,
                        "torch_level=180\n"
                        "thermal_cap_ma=0\n"
                        "thermal_state=3\n"
                        "shutoff_latched=1\n");
        assert(host.SetFlashlight("device/0", true) == -EBUSY);
        assert(g_mock_torch.set_calls == prev_calls);

        /* 1f) SetFlashlight_V1_2 linear mapping without double-gamma */
        write_text_file(torch_conf, "torch_level=0\nthermal_cap_ma=500\nshutoff_latched=0\n");
        assert(host.SetFlashlight_V1_2(0.236f) == 0);
        assert(g_mock_torch.last_en == 1 && g_mock_torch.last_req_ma == 59u);
        assert(host.SetFlashlight_V1_2(0.01f) == 0);
        assert(g_mock_torch.last_req_ma == 6u);
        write_text_file(torch_conf, "torch_level=0\nthermal_cap_ma=250\nshutoff_latched=0\n");
        assert(host.SetFlashlight_V1_2(1.0f) == 0);
        assert(g_mock_torch.last_req_ma == 125u);
        write_text_file(torch_conf, "torch_level=0\nthermal_cap_ma=500\nshutoff_latched=0\n");
        assert(host.SetFlashlight_V1_2(0.236f) == 0);
        assert(g_mock_torch.last_req_ma == 59u);
        assert(host.SetFlashlight_V1_2(0.0f) == 0);
        assert(g_mock_torch.last_en == 0 && g_mock_torch.last_req_ma == 0u);
        assert(host.SetFlashlight("device/0", true) == 0);
        assert(g_mock_torch.last_req_ma == 59u);
        assert(host.SetFlashlight("device/0", false) == 0);
        printf("[B26-T5-T1] PASS: Per-ch mA (59/148/250/125/60), linear V1_2 (0.236->59), flash=61C/eff=51C zero false derate\n");

        /* ====================================================================
         * T2: Torch debounced SetCameraBusy(0) kills 12ms jitter + instant FlushPendingRelease
         * ==================================================================== */
        cb->Clear();
        pthread_mutex_lock(&g_mock_torch.mu);
        g_mock_torch.busy_on_calls = 0;
        g_mock_torch.busy_off_calls = 0;
        pthread_mutex_unlock(&g_mock_torch.mu);

        sptr<HdiBase> dev0, dev1, dev0b;
        assert(host.OpenCamera("device/0", nullptr, dev0) == 0);
        assert(static_cast<DijunCameraDeviceImpl *>(dev0.GetRefPtr())->Close() == 0);
        dev0 = nullptr;
        usleep(12000);
        assert(host.OpenCamera("device/1", nullptr, dev1) == 0);
        assert(static_cast<DijunCameraDeviceImpl *>(dev1.GetRefPtr())->Close() == 0);
        dev1 = nullptr;
        usleep(12000);
        assert(host.OpenCamera("device/0", nullptr, dev0b) == 0);

        pthread_mutex_lock(&g_mock_torch.mu);
        const int on_cnt = g_mock_torch.busy_on_calls;
        const int off_cnt = g_mock_torch.busy_off_calls;
        pthread_mutex_unlock(&g_mock_torch.mu);
        assert(on_cnt == 1);
        assert(off_cnt == 0);
        assert(cb->CountV12Status(2) == 1u);
        assert(cb->CountV12Status(0) == 0u);

        assert(static_cast<DijunCameraDeviceImpl *>(dev0b.GetRefPtr())->Close() == 0);
        dev0b = nullptr;
        usleep(10000);
        assert(host.SetFlashlight("device/0", true) == 0);
        assert(g_mock_torch.busy == 0 && g_mock_torch.last_en == 1);
        assert(host.SetFlashlight("device/0", false) == 0);

        sptr<HdiBase> dev_wait;
        assert(host.OpenCamera("device/0", nullptr, dev_wait) == 0);
        assert(static_cast<DijunCameraDeviceImpl *>(dev_wait.GetRefPtr())->Close() == 0);
        dev_wait = nullptr;
        for (int w = 0; w < 40; ++w) {
            pthread_mutex_lock(&g_mock_torch.mu);
            int b = g_mock_torch.busy;
            pthread_mutex_unlock(&g_mock_torch.mu);
            if (b == 0) break;
            usleep(10000);
        }
        assert(g_mock_torch.busy == 0);

        /* Deduplicate identical OnTorchBridgeEvent broadcasts */
        cb->Clear();
        DijunTorchEvtCb saved_cb = nullptr;
        void *saved_ctx = nullptr;
        pthread_mutex_lock(&g_mock_torch.mu);
        saved_cb = g_mock_torch.cb;
        saved_ctx = g_mock_torch.cb_ctx;
        pthread_mutex_unlock(&g_mock_torch.mu);
        assert(saved_cb != nullptr);
        for (int k = 0; k < 5; ++k) {
            saved_cb(2, "camera_active", saved_ctx);
        }
        assert(cb->CountV12Status(2) == 1u);

        /* T2b: Multi-threaded TSan stress for serialized busy_fn(0/1) dispatch */
        setenv("DIJUN_TORCH_RELEASE_DEBOUNCE_MS", "2", 1);
        __atomic_store_n(&g_mock_torch.max_concurrent_busy_dispatch, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_mock_torch.busy_delay_us, 250, __ATOMIC_RELEASE);
        auto busy_storm_fn = [](void *arg) -> void * {
            const int tid = *static_cast<int *>(arg);
            for (int i = 0; i < 60; ++i) {
                DijunTorchDynApi::Instance().SetCameraBusy(1, false);
                DijunTorchDynApi::Instance().SetCameraBusy(0, false);
                usleep(static_cast<useconds_t>((tid * 700 + (i % 5) * 600)));
                if ((i & 3) == 0) {
                    DijunTorchDynApi::Instance().FlushPendingRelease();
                } else {
                    DijunTorchDynApi::Instance().SetCameraBusy(1, false);
                }
            }
            return nullptr;
        };
        int tid0 = 0, tid1 = 1;
        pthread_t bt0{}, bt1{};
        assert(pthread_create(&bt0, nullptr, busy_storm_fn, &tid0) == 0);
        assert(pthread_create(&bt1, nullptr, busy_storm_fn, &tid1) == 0);
        pthread_join(bt0, nullptr);
        pthread_join(bt1, nullptr);
        assert(__atomic_load_n(&g_mock_torch.max_concurrent_busy_dispatch, __ATOMIC_ACQUIRE) == 1);

        for (int k = 0; k < 20; ++k) {
            DijunTorchDynApi::Instance().SetCameraBusy(1, false);
            DijunTorchDynApi::Instance().SetCameraBusy(0, false);
            usleep(static_cast<useconds_t>(1600 + (k % 5) * 150));
            DijunTorchDynApi::Instance().SetCameraBusy(1, false);
            usleep(4000);
            pthread_mutex_lock(&g_mock_torch.mu);
            const int b = g_mock_torch.busy;
            pthread_mutex_unlock(&g_mock_torch.mu);
            assert(b == 1);
        }
        __atomic_store_n(&g_mock_torch.busy_delay_us, 0, __ATOMIC_RELEASE);
        setenv("DIJUN_TORCH_RELEASE_DEBOUNCE_MS", "120", 1);
        DijunTorchDynApi::Instance().SetCameraBusy(0, true);
        pthread_mutex_lock(&g_mock_torch.mu);
        assert(g_mock_torch.busy == 0);
        pthread_mutex_unlock(&g_mock_torch.mu);
        printf("[B26-T5-T2] PASS: 12ms jitter eliminated, FlushPendingRelease, dedup, TSan busy_fn(0/1) serialization\n");
    }

    /* ========================================================================
     * T3: Preview FPS floor + AIDL FPS range resolution + Pro manual & Video 60fps
     *     + EXIF 2.32 ISO/REI/ISOSpeed & WhiteBalance
     * ======================================================================== */
    {
        struct dijun_cam_sensor_desc desc0{};
        desc0.sensor_id = 0u;
        desc0.active_width = 4096u;
        desc0.active_height = 3072u;
        desc0.flash_available = 1u;
        std::vector<uint8_t> def_blob;
        OhosMetadataCodec::BuildDefaultSettings(desc0, def_blob);
        int32_t dfmin = 0, dfmax = 0;
        assert(OhosMetadataCodec::ExtractControlFpsRange(def_blob, dfmin, dfmax));
        assert(dfmin == 24 && dfmax == 30);

        /* Direct Os4AidlHalBackend::ResolveSessionFpsRange verification */
        int32_t out_fps[2] = {0, 0};
        Os4AidlHalBackend::ResolveSessionFpsRange(0u, 24, 30, out_fps);
        assert(out_fps[0] == 24 && out_fps[1] == 30);
        Os4AidlHalBackend::ResolveSessionFpsRange(0u, 20, 30, out_fps);
        assert(out_fps[0] == 20 && out_fps[1] == 30);
        Os4AidlHalBackend::ResolveSessionFpsRange(0u, 60, 60, out_fps);
        assert(out_fps[0] == 60 && out_fps[1] == 60);
        Os4AidlHalBackend::ResolveSessionFpsRange(DIJUN_OS4_OPMODE_HFR_SLOWMO, 120, 120, out_fps);
        assert(out_fps[0] == 120 && out_fps[1] == 120);
        Os4AidlHalBackend::ResolveSessionFpsRange(DIJUN_OS4_OPMODE_HFR_SLOWMO, 240, 240, out_fps);
        assert(out_fps[0] == 240 && out_fps[1] == 240);

        /* Live settings propagation over cam.v1 -> pure AIDL backend */
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
        struct dijun_cam_settings st{};
        st.ae_mode = 1u; st.af_mode = 4u; st.awb_mode = 1u;
        st.capture_intent = 1u; st.operation_mode = OHOS_OP_MODE_CAPTURE;
        st.fps_min = 24; st.fps_max = 30;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1440u, 4096u, 3072u, false) == 0);
        pthread_mutex_lock(&mock_aidl.mu);
        assert(mock_aidl.last_settings.fps_min == 24 && mock_aidl.last_settings.fps_max == 30);
        pthread_mutex_unlock(&mock_aidl.mu);

        /* PRO manual exposure 250ms & manual WB 4500K preserved */
        st.operation_mode = OHOS_OP_MODE_PROFESSIONAL_PHOTO;
        st.pro_manual_flags = DIJUN_PRO_FLAG_MANUAL_EXP | DIJUN_PRO_FLAG_MANUAL_WB;
        st.manual_exposure_ns = 250000000ULL;
        st.manual_wb_kelvin = 4500;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1440u, 4096u, 3072u, false) == 0);
        pthread_mutex_lock(&mock_aidl.mu);
        assert(mock_aidl.last_settings.manual_exposure_ns == 250000000ULL);
        assert(mock_aidl.last_settings.manual_wb_kelvin == 4500);
        pthread_mutex_unlock(&mock_aidl.mu);

        /* VIDEO 60fps preserved */
        st.pro_manual_flags = 0u;
        st.manual_exposure_ns = 0ULL;
        st.capture_intent = 3u;
        st.operation_mode = OHOS_OP_MODE_VIDEO;
        st.fps_min = 60; st.fps_max = 60;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
        pthread_mutex_lock(&mock_aidl.mu);
        assert(mock_aidl.last_settings.fps_min == 60 && mock_aidl.last_settings.fps_max == 60);
        pthread_mutex_unlock(&mock_aidl.mu);

        /* EXIF 2.32 check: Auto WB (0) and Manual WB (1) + ISO 1877/3200 */
        const uint32_t jw = 64u, jh = 48u;
        std::vector<uint8_t> nv12(jw * jh * 3u / 2u, 128u);
        std::vector<uint8_t> jpg(65536u, 0u);
        size_t jlen = 0u;
        struct dijun_jpeg_exif_info exif{};
        exif.orientation_deg = 90;
        exif.exposure_us = 33333u;
        exif.iso_speed = 1877u;
        exif.sensor_id = 0u;
        exif.white_balance_mode = 0u;
        assert(dijun_nv12_encode_jpeg_with_exif(nv12.data(), jw, jh, jw, 90u, &exif, jpg.data(), jpg.size(), &jlen) == 0);
        ParsedExif pe0 = parse_jpeg_exif(jpg.data(), jlen);
        assert(pe0.found_app1 && pe0.strict_ascending);
        assert(pe0.exif_tags[0x8827u] == 1877u);
        assert(pe0.exif_tags[0x8830u] == 3u);
        assert(pe0.exif_tags[0x8832u] == 1877u);
        assert(pe0.exif_tags[0x8833u] == 1877u);
        assert(pe0.exif_tags.count(0xA403u) == 1u && pe0.exif_tags[0xA403u] == 0u);

        exif.white_balance_mode = 1u;
        exif.iso_speed = 3200u;
        jlen = 0u;
        assert(dijun_nv12_encode_jpeg_with_exif(nv12.data(), jw, jh, jw, 90u, &exif, jpg.data(), jpg.size(), &jlen) == 0);
        ParsedExif pe1 = parse_jpeg_exif(jpg.data(), jlen);
        assert(pe1.found_app1 && pe1.strict_ascending);
        assert(pe1.exif_tags[0x8827u] == 3200u);
        assert(pe1.exif_tags[0x8832u] == 3200u);
        assert(pe1.exif_tags[0x8833u] == 3200u);
        assert(pe1.exif_tags[0xA403u] == 1u);

        assert(cli.ReleaseSession(0) == 0);
        cli.Disconnect();
        printf("[B26-T5-T3] PASS: Preview FPS [24,30]/HFR240/Video60/Pro250ms + EXIF 0x8827/0x8830/0x8832/0x8833/0xA403 verified\n");
    }

    /* ========================================================================
     * T4: DijunBufferProducerClient cached persistent mmap + SWAR UV swap + DMTA + TSan
     * ======================================================================== */
    {
        MockRingBq bq;
        const uint32_t w = 64u, h = 48u, st = 80u;
        bq.Init(static_cast<int32_t>(w), static_cast<int32_t>(h), static_cast<int32_t>(st),
                DIJUN_PIXEL_FMT_YCRCB_420_SP, true);

        DijunBufferProducerClient bp;
        bp.AttachCustomTransport(&bq, &kMockOps);
        assert(bp.Connect() == 0);

        std::vector<uint8_t> src_nv12(st * h * 3u / 2u, 0u);
        for (uint32_t y = 0; y < h; ++y) {
            for (uint32_t x = 0; x < w; ++x) {
                src_nv12[y * st + x] = static_cast<uint8_t>((y * 3u + x) & 0xFFu);
            }
        }
        uint8_t *src_uv = src_nv12.data() + st * h;
        for (uint32_t y = 0; y < h / 2u; ++y) {
            for (uint32_t x = 0; x < w; x += 2u) {
                src_uv[y * st + x] = static_cast<uint8_t>(0x30u + (x & 0x3Fu));
                src_uv[y * st + x + 1u] = static_cast<uint8_t>(0xB0u + (y & 0x3Fu));
            }
        }

        DijunSurfaceRequestCfg cfg{};
        cfg.width = static_cast<int32_t>(w);
        cfg.height = static_cast<int32_t>(h);
        cfg.stride_alignment = 16;
        cfg.format = DIJUN_PIXEL_FMT_YCRCB_420_SP;
        cfg.color_gamut = 7;

        for (int f = 0; f < 40; ++f) {
            int32_t out_fmt = 0;
            assert(bp.SubmitNv12Frame(cfg, src_nv12.data(), w, h, st, 1000000LL * (f + 1), &out_fmt) == 0);
            assert(out_fmt == DIJUN_PIXEL_FMT_YCRCB_420_SP);
        }
        assert(bp.CachedSlotCount() == 4u);
        assert(bp.CachedMmapMisses() == 4u);
        assert(bp.CachedMmapHits() == 36u);

        {
            void *m = mmap(nullptr, bq.total_size, PROT_READ, MAP_SHARED, bq.fds[0], 0);
            assert(m != MAP_FAILED);
            const auto *d = static_cast<const uint8_t *>(m);
            for (uint32_t y = 0; y < h; ++y) {
                assert(memcmp(d + y * st, src_nv12.data() + y * st, w) == 0);
                assert(d[y * st + st - 1u] == src_nv12[y * st + w - 1u]);
            }
            const uint8_t *duv = d + st * h;
            for (uint32_t y = 0; y < h / 2u; ++y) {
                for (uint32_t x = 0; x < w; x += 2u) {
                    assert(duv[y * st + x] == src_uv[y * st + x + 1u]);
                    assert(duv[y * st + x + 1u] == src_uv[y * st + x]);
                }
            }
            munmap(m, bq.total_size);
            assert(read_dmta_u32_key(bq.fds[0], bq.total_size, 2u) == 0x00230206u);
        }

        bq.pending_delete.push_back(2u);
        bq.sent[0] = false;
        int32_t out_fmt = 0;
        assert(bp.SubmitNv12Frame(cfg, src_nv12.data(), w, h, st, 50000000LL, &out_fmt) == 0);
        assert(bp.CachedSlotCount() == 3u);
        assert(bp.CachedMmapMisses() == 5u);
        bp.Reset();
        assert(bp.CachedSlotCount() == 0u);

        /* 4b) 20 P010->YCRCB_P010 frames */
        MockRingBq bq10;
        const uint32_t pw = 32u, ph = 24u, pst = 64u;
        bq10.Init(static_cast<int32_t>(pw), static_cast<int32_t>(ph), static_cast<int32_t>(pst),
                  DIJUN_PIXEL_FMT_YCRCB_P010, true);
        DijunBufferProducerClient bp10;
        bp10.AttachCustomTransport(&bq10, &kMockOps);
        assert(bp10.Connect() == 0);

        std::vector<uint8_t> src_p010(pst * ph * 3u / 2u, 0u);
        for (uint32_t i = 0; i < (pst * ph) / 2u; ++i) {
            uint16_t y16 = static_cast<uint16_t>(((i & 0x3FFu) << 6));
            memcpy(src_p010.data() + i * 2u, &y16, 2u);
        }
        uint8_t *p10_uv = src_p010.data() + pst * ph;
        for (uint32_t y = 0; y < ph / 2u; ++y) {
            for (uint32_t px = 0; px < pw / 2u; ++px) {
                uint16_t u16 = static_cast<uint16_t>((0x120u + px) << 6);
                uint16_t v16 = static_cast<uint16_t>((0x2A0u + y) << 6);
                memcpy(p10_uv + y * pst + px * 4u + 0u, &u16, 2u);
                memcpy(p10_uv + y * pst + px * 4u + 2u, &v16, 2u);
            }
        }
        DijunSurfaceRequestCfg cfg10{};
        cfg10.width = static_cast<int32_t>(pw);
        cfg10.height = static_cast<int32_t>(ph);
        cfg10.stride_alignment = 64;
        cfg10.format = DIJUN_PIXEL_FMT_YCRCB_P010;
        cfg10.color_gamut = 10;

        for (int f = 0; f < 20; ++f) {
            int32_t ofmt = 0;
            assert(bp10.SubmitP010Frame(cfg10, src_p010.data(), pw, ph, pst, 2000000LL * (f + 1), &ofmt, false) == 0);
            assert(ofmt == DIJUN_PIXEL_FMT_YCRCB_P010);
        }
        assert(bp10.CachedMmapMisses() == 4u);
        assert(bp10.CachedMmapHits() == 16u);
        {
            void *m = mmap(nullptr, bq10.total_size, PROT_READ, MAP_SHARED, bq10.fds[0], 0);
            assert(m != MAP_FAILED);
            const uint8_t *duv = static_cast<const uint8_t *>(m) + pst * ph;
            for (uint32_t y = 0; y < ph / 2u; ++y) {
                for (uint32_t px = 0; px < pw / 2u; ++px) {
                    uint16_t got0 = 0u, got1 = 0u;
                    memcpy(&got0, duv + y * pst + px * 4u + 0u, 2u);
                    memcpy(&got1, duv + y * pst + px * 4u + 2u, 2u);
                    assert(got0 == static_cast<uint16_t>((0x2A0u + y) << 6));
                    assert(got1 == static_cast<uint16_t>((0x120u + px) << 6));
                }
            }
            munmap(m, bq10.total_size);
            assert(read_dmta_u32_key(bq10.fds[0], bq10.total_size, 2u) == 0x00440504u);
            assert(read_dmta_u32_key(bq10.fds[0], bq10.total_size, 3u) == 2u);
        }
        bp10.Reset();

        /* 4c) Multi-threaded TSan/ASan stress for persistent cached mmap concurrent with Reset/CleanCache */
        {
            MockRingBq bq_race;
            bq_race.Init(static_cast<int32_t>(w), static_cast<int32_t>(h), static_cast<int32_t>(st),
                         DIJUN_PIXEL_FMT_YCRCB_420_SP, true);
            DijunBufferProducerClient bp_race;
            bp_race.AttachCustomTransport(&bq_race, &kMockOps);
            assert(bp_race.Connect() == 0);

            struct BpRaceCtx {
                DijunBufferProducerClient *bp;
                MockRingBq *bq;
                const DijunSurfaceRequestCfg *cfg;
                const std::vector<uint8_t> *src;
                uint32_t w;
                uint32_t h;
                uint32_t st;
                int stop;
                int submitted_ok;
            };
            BpRaceCtx rctx{&bp_race, &bq_race, &cfg, &src_nv12, w, h, st, 0, 0};

            auto churn_fn = [](void *arg) -> void * {
                auto *c = static_cast<BpRaceCtx *>(arg);
                for (int i = 0; i < 60; ++i) {
                    if ((i & 1) == 0) {
                        (void)c->bp->CleanCache(true);
                    } else {
                        c->bp->Reset(false);
                        c->bp->AttachCustomTransport(c->bq, &kMockOps);
                        (void)c->bp->Connect();
                    }
                    usleep(200);
                }
                __atomic_store_n(&c->stop, 1, __ATOMIC_RELEASE);
                return nullptr;
            };

            pthread_t cth{};
            assert(pthread_create(&cth, nullptr, churn_fn, &rctx) == 0);
            int iter = 0;
            while (__atomic_load_n(&rctx.stop, __ATOMIC_ACQUIRE) == 0 || iter < 150) {
                int32_t ofmt = 0;
                if (bp_race.SubmitNv12Frame(cfg, src_nv12.data(), w, h, st, 3000000LL * (iter + 1), &ofmt) == 0) {
                    ++rctx.submitted_ok;
                }
                ++iter;
                if (iter > 1200) break;
            }
            pthread_join(cth, nullptr);

            bp_race.AttachCustomTransport(&bq_race, &kMockOps);
            assert(bp_race.Connect() == 0);
            for (int f = 0; f < 8; ++f) {
                int32_t ofmt = 0;
                assert(bp_race.SubmitNv12Frame(cfg, src_nv12.data(), w, h, st, 9000000LL + f * 1000LL, &ofmt) == 0);
                assert(ofmt == DIJUN_PIXEL_FMT_YCRCB_420_SP);
            }
            assert(read_dmta_u32_key(bq_race.fds[0], bq_race.total_size, 2u) == 0x00230206u);
            bp_race.Reset();
            assert(bp_race.CachedSlotCount() == 0u);
        }
        printf("[B26-T5-T4] PASS: Persistent per-slot mmap cache (4 misses / 36+16 hits), SWAR NV21/P010 UV swap, DMTA, TSan Reset/CleanCache race\n");
    }

    /* ========================================================================
     * T5: Full-parcel zoom fastpath + physical multi-sensor (cam=2 s5kjn1 & cam=3 imx858)
     *     on pure AIDL backend + first-launch unattached parking
     * ======================================================================== */
    {
        DijunCameraHostImpl host(&cli);
        sptr<HdiBase> dev_holder;
        assert(host.OpenCamera("device/0", nullptr, dev_holder) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_holder.GetRefPtr());

        sptr<HdiBase> op_holder;
        assert(dev->GetStreamOperator(nullptr, op_holder) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_holder.GetRefPtr());

        StreamInfoLite pv{};
        pv.streamId_ = 2; pv.width_ = 1920; pv.height_ = 1440;
        pv.format_ = DIJUN_PIXEL_FMT_YCRCB_420_SP;
        pv.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        StreamInfoLite cap{};
        cap.streamId_ = 3; cap.width_ = 4096; cap.height_ = 3072;
        cap.format_ = DIJUN_PIXEL_FMT_BLOB; cap.encodeType_ = 1;
        cap.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
        assert(op->CreateStreams({pv, cap}) == 0);
        assert(op->CommitStreams(static_cast<int32_t>(OHOS_OP_MODE_CAPTURE), {}) == 0);

        auto make_full_zoom_blob = [](float z) {
            std::vector<MetaEntry> ents;
            MetaEntry e_ae{}; e_ae.tag_id = OHOS_CONTROL_AE_MODE; e_ae.data_type = 0u; e_ae.count = 1u; e_ae.raw = {1u};
            MetaEntry e_af{}; e_af.tag_id = OHOS_CONTROL_AF_MODE; e_af.data_type = 0u; e_af.count = 1u; e_af.raw = {3u};
            MetaEntry e_z{}; e_z.tag_id = OHOS_CONTROL_ZOOM_RATIO; e_z.data_type = 3u; e_z.count = 1u;
            e_z.raw.resize(4u); memcpy(e_z.raw.data(), &z, 4u);
            ents.push_back(e_ae); ents.push_back(e_af); ents.push_back(e_z);
            std::vector<uint8_t> blob;
            assert(OhosMetadataCodec::EncodeEntries(ents, blob));
            return blob;
        };

        auto query_active_sid = [&srv]() -> uint32_t {
            DijunCamServerCore::ZoomRoutingDiag zd{};
            srv.GetZoomRoutingDiag(&zd);
            return zd.active_sensor_id;
        };

        assert(dev->UpdateSettings(make_full_zoom_blob(0.6f)) == 0);
        assert(query_active_sid() == 2u);

        assert(dev->UpdateSettings(make_full_zoom_blob(5.0f)) == 0);
        assert(query_active_sid() == 3u);

        assert(dev->UpdateSettings(make_full_zoom_blob(1.0f)) == 0);
        assert(query_active_sid() == 0u);

        /* First-launch unattached surface parking */
        setenv("DIJUN_CAM_ATTACH_WAIT_MS", "40", 1);
        CaptureInfoLite ci{};
        ci.streamIds_ = {2};
        ci.enableShutterCallback_ = true;
        assert(op->Capture(1, ci, true) == 0);
        usleep(260000);
        const uint32_t parked_seq = op->frame_seq_for_test();
        assert(parked_seq <= 2u);

        assert(op->CancelCapture(1) == 0);
        assert(op->ReleaseStreams({2, 3}) == 0);
        assert(dev->Close() == 0);
        op_holder = nullptr;
        dev_holder = nullptr;
        printf("[B26-T5-T5] PASS: Full-parcel zoom fastpath (cam=2/3/0), unattached park (seq=%u)\n",
               parked_seq);
    }

    DijunTorchDynApi::Instance().Shutdown();
    cli.Disconnect();
    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_th, nullptr);
    (void)unlink(sock_path.c_str());
    (void)unlink((sock_path + ".lock").c_str());
    }

    const int fds_end = count_open_fds();
    assert(fds_end == fds_start);
    printf("B000026_T5_CAMERA_ALL_PASS (fds=%d->%d fd_delta=%d)\n", fds_start, fds_end, fds_end - fds_start);
    return 0;
}
