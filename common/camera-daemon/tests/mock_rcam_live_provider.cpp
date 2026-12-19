/* SPDX-License-Identifier: Apache-2.0 */
/* Host Mock for OS4 `librcam_rci_provider_wrapper.so` + `mapper.xring.so`:
 *   - Exact Bionic ABI vtables:
 *       CameraProvider     [4]=getCameraIdList, [5]=getDeviceInterface
 *       CameraDevice       [3]=getCameraCharacteristics, [5]=open
 *       CameraDeviceSession [2]=constructDefault, [3]=configureStreams,
 *                           [4]=processCaptureRequest, [5]=flush, [6]=close
 *   - Exact IMicamDeviceCallback dispatch:
 *       [2]=processCaptureResult, [3]=notify, [4]=requestStreamBuffers, [5]=returnStreamBuffers
 *   - Exact `mapper.xring.so` `_Z28mali_gralloc_buffer_allocateP19buffer_descriptor_t` sret ABI
 *   - Modes via DIJUN_MOCK_RCAM_MODE:
 *       "normal" (default), "buffer_mgmt", "fail_configure", "notify_error", "zero_frame"
 */

#include "os4_hal_bridge.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

uint32_t g_w42_err_dev_countdown = 0u;
uint32_t g_w42_drop_to_countdown = 0u;
int g_w42_stall_vendor_op = 0;
uint32_t g_w42p1_err_req_burst = 0u;
int g_w42p1_custom_uv_enable = 0;
uint8_t g_w42p1_custom_u = 128u;
uint8_t g_w42p1_custom_v = 128u;
uint32_t g_w42p1_last_req_cc_mode = 0u;
uint32_t g_w42p1_last_req_shading_mode = 0u;
uint32_t g_w42p1_last_req_scene_mode = 0xFFu;
int g_w42p1_flush_emits_err2 = 0;
uint32_t g_w43_flush_hang_ms = 0u;
int32_t g_w43_fail_next_open_cam_id = -1;
uint32_t g_w43_fail_next_open_count = 0u;
uint32_t g_w49b_cold_unconverged_frames = 0u;
int32_t g_w49b_last_cfg_stream_fmt = 0;
int32_t g_w49b_last_cfg_dataspace = 0;
int32_t g_w49b_last_cfg_hdr_profile = 0;
uint32_t g_w49b_warmup_skipped_count = 0u;

namespace {

template <typename T>
struct Os4Vec {
    T *begin;
    T *end;
    T *end_cap;
};

struct Os4SharedPtr {
    void *ptr;
    void *cntrl;
};

struct MockCtrlBlock {
    void **vptr;
    long shared_owners;
    long shared_weak_owners;
};

struct MicamStream {
    int32_t  id;
    int32_t  streamType;
    int32_t  width;
    int32_t  height;
    int32_t  format;
    int32_t  pad14;
    uint64_t usage;
    int32_t  bufferSize;
    int32_t  dataSpace;
    int32_t  rotation;
    int32_t  physicalCameraId;
    int32_t  groupId;
    int32_t  pad34;
    Os4Vec<int32_t> sensorPixelModesUsed;
    int32_t  dynamicRangeProfile;
    int32_t  pad54;
    int64_t  streamUseCase;
    int32_t  colorSpace;
    uint8_t  tail_zero[0xa8 - 0x64];
};
static_assert(sizeof(MicamStream) == 0xa8, "MicamStream size");

struct MicamStreamConfiguration {
    Os4Vec<MicamStream> streams;
    int32_t      operationMode;
    int32_t      pad1c;
    Os4SharedPtr sessionParams;
    uint32_t     streamConfigCounter;
    uint8_t      multiResolutionInputImage;
    uint8_t      pad35[11];
};
static_assert(sizeof(MicamStreamConfiguration) == 0x40, "MicamStreamConfiguration size");

struct MicamHalStream {
    int32_t  id;
    int32_t  overrideFormat;
    uint64_t producerUsage;
    uint64_t consumerUsage;
    int32_t  maxBuffers;
    int32_t  overrideDataSpace;
    int32_t  physicalCameraId;
    uint8_t  supportOffline;
    uint8_t  pad25[3];
};
static_assert(sizeof(MicamHalStream) == 0x28, "MicamHalStream size");

struct MicamHalStreamConfiguration {
    Os4Vec<MicamHalStream> streams;
    uint8_t pad18[40];
};

struct MicamStreamBuffer {
    int32_t      streamId;
    int32_t      pad04;
    const void *const *buffer;
    uint64_t     pad10[4];
    uint64_t     bufferId;
    uint32_t     status;
    int32_t      acquireFence;
    uint32_t     pad40;
    int32_t      releaseFence;
    uint64_t     pad48[2];
};
static_assert(sizeof(MicamStreamBuffer) == 0x58, "MicamStreamBuffer size");

struct MicamCaptureRequest {
    uint32_t     frameNumber;
    uint32_t     pad04;
    MicamStreamBuffer inputBuffer;
    Os4Vec<MicamStreamBuffer> outputBuffers;
    Os4SharedPtr settings;
    Os4Vec<uint8_t> physicalCameraSettings;
    uint32_t     inputWidth;
    uint32_t     inputHeight;
};
static_assert(sizeof(MicamCaptureRequest) == 0xa8, "MicamCaptureRequest size");

struct MicamCaptureResult {
    uint32_t     frameNumber;
    uint32_t     pad04;
    Os4Vec<MicamStreamBuffer> outputBuffers;
    MicamStreamBuffer inputBuffer;
    uint32_t     partialResult;
    uint32_t     pad7c;
    Os4SharedPtr result;
    Os4Vec<uint8_t> physicalCameraMetadata;
};
static_assert(sizeof(MicamCaptureResult) == 0xa8, "MicamCaptureResult size");

struct MicamNotifyMsg {
    int32_t  type;
    int32_t  pad04;
    uint32_t frameNumber;
    int32_t  errorStreamId;
    int64_t  arg0;
    int64_t  arg1;
};

struct MicamBufferRequest {
    int32_t  streamId;
    uint32_t numBuffersRequested;
};

struct MicamStreamBufferRet {
    int32_t streamId;
    int32_t pad04;
    int32_t status;
    int32_t pad0c;
    Os4Vec<MicamStreamBuffer> val;
};

struct Os4StdFuncRaw {
    uint64_t buf[4];
    void    *f_ptr;
    uint64_t pad28;
};

struct MaliBufferDescriptor {
    uint32_t reserved0;
    uint32_t width;
    uint32_t height;
    uint32_t reservedc;
    uint64_t producer_usage;
    uint64_t consumer_usage;
    uint64_t hal_format;
    uint32_t layer_count;
    char     name[128];
    uint8_t  derived[512 - 0xac];
};
static_assert(sizeof(MaliBufferDescriptor) == 512, "MaliBufferDescriptor size");

struct MockStats {
    uint32_t get_cam_ids_calls;
    uint32_t get_dev_iface_calls;
    uint32_t dev_open_calls;
    uint32_t config_streams_calls;
    uint32_t capture_req_calls;
    uint32_t flush_calls;
    uint32_t close_calls;
    uint32_t mali_alloc_calls;
    uint32_t req_buf_cb_calls;
    int32_t  last_cam_id;
    uint32_t last_width;
    uint32_t last_height;
    uint32_t total_reqs_submitted;
    uint32_t max_batch_n_reqs;
    uint32_t current_inflight_reqs;
    uint32_t max_inflight_reqs;
};

struct MockMetaStats {
    uint32_t session_params_nonnull_calls;
    uint32_t session_params_null_calls;
    uint32_t last_session_tag_cnt;
    uint32_t last_meta_awb_mode;
    uint32_t last_meta_cc_mode;
    uint32_t last_meta_af_mode;
    uint32_t last_meta_shading_mode;
    uint32_t last_meta_capture_intent;
    uint32_t af_trigger_start_seen;
    uint32_t req_settings_update_calls;
    int32_t  last_fps_min;
    int32_t  last_fps_max;
    uint32_t ae_precapture_start_seen;
    int32_t  last_ae_exp_comp;
    uint32_t last_flash_mode;
};

struct MockW38R4Stats {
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

struct MockAIMapperV5 {
    uint32_t version;
    uint32_t pad04;
    int32_t (*importBuffer)(const void *raw_handle, const void **out_imported);
    int32_t (*freeBuffer)(const void *imported_handle);
    void *pad18[13];
};

pthread_mutex_t g_stat_lock = PTHREAD_MUTEX_INITIALIZER;
MockStats g_stats{};
MockMetaStats g_meta_stats{};
MockW38R4Stats g_w38r4_stats{};
uint32_t g_import_buf_calls = 0u;
uint32_t g_free_buf_calls = 0u;
uint32_t g_awb_init_calls = 0u;
uint32_t g_ccm_preserved_calls = 0u;
int32_t g_mod05_last_crop_rect[4] = {0, 0, 0, 0};
int32_t g_mod05_last_pixel_mode = -1;
int g_mock_scene_bright_atomic = 0;
uint32_t g_mock_reject_op_mask_atomic = 0u;
uint32_t g_mock_stall_op_mask_atomic = 0u;
uint64_t g_r3p2_last_cfg_usage = 0ULL;
uint8_t  g_r3p2_last_session_vstab = 0xFFu;
uint8_t  g_r3p2_last_req_vstab = 0xFFu;

struct MockRUtilsCtrlMem {
    alignas(16) uint8_t buf[0xcc0];
    MockRUtilsCtrlMem()
    {
        memset(buf, 0, sizeof(buf));
        uint32_t one = 1u;
        memcpy(buf + 0xcb0u, &one, sizeof(one));
    }
} g_mock_rutils_ctrl_mem;

struct MockRUtilsSettingObj {
    uint8_t *settings;
};
MockRUtilsSettingObj g_mock_rutils_inst{g_mock_rutils_ctrl_mem.buf};

struct MockMetaSlot {
    uint32_t tag;
    uint32_t type;
    uint64_t count;
    union {
        uint8_t u8[16];
        int32_t i32[8];
        float   f32[8];
        int64_t i64[2];
    } val;
};

struct MockMiMeta {
    uint32_t magic;
    pthread_mutex_t mu;
    MockMetaSlot slots[48];
    size_t count;
};

void destroy_mock_meta(void *p)
{
    auto *m = static_cast<MockMiMeta *>(p);
    if (m) {
        pthread_mutex_destroy(&m->mu);
        free(m);
    }
}

MockMiMeta *alloc_mock_meta()
{
    auto *m = static_cast<MockMiMeta *>(calloc(1, sizeof(MockMiMeta)));
    if (m) {
        m->magic = 0x4D494D54u; /* 'MIMT' */
        pthread_mutex_init(&m->mu, nullptr);
    }
    return m;
}

int32_t upsert_mock_meta(MockMiMeta *m, uint32_t tag, uint32_t type, const void *data, size_t count, size_t elem_sz)
{
    if (!m || m->magic != 0x4D494D54u || !data || count == 0u) return -EINVAL;
    pthread_mutex_lock(&m->mu);
    MockMetaSlot *slot = nullptr;
    for (size_t i = 0; i < m->count; ++i) {
        if (m->slots[i].tag == tag) {
            slot = &m->slots[i];
            break;
        }
    }
    if (!slot) {
        if (m->count >= 48u) {
            pthread_mutex_unlock(&m->mu);
            return -ENOSPC;
        }
        slot = &m->slots[m->count++];
        memset(slot, 0, sizeof(*slot));
        slot->tag = tag;
    }
    slot->type = type;
    size_t max_elems = sizeof(slot->val) / elem_sz;
    size_t cp_cnt = (count <= max_elems) ? count : max_elems;
    slot->count = cp_cnt;
    memcpy(&slot->val, data, cp_cnt * elem_sz);
    pthread_mutex_unlock(&m->mu);
    return 0;
}

const MockMetaSlot *find_mock_meta_locked(const MockMiMeta *m, uint32_t tag)
{
    for (size_t i = 0; i < m->count; ++i) {
        if (m->slots[i].tag == tag) {
            return &m->slots[i];
        }
    }
    return nullptr;
}

int32_t mock_aimapper_import_buffer(const void *raw_handle, const void **out_imported)
{
    if (!raw_handle || !out_imported) return -EINVAL;
    const auto *ph = static_cast<const struct dijun_xring_private_handle *>(raw_handle);
    uint64_t attr_sz = 0ULL;
    memcpy(&attr_sz, reinterpret_cast<const uint8_t *>(raw_handle) + 0xb0, sizeof(attr_sz));
    if (ph->version != DIJUN_XRING_HANDLE_VERSION ||
        ph->numFds != DIJUN_XRING_HANDLE_NUM_FDS ||
        ph->numInts != DIJUN_XRING_HANDLE_NUM_INTS ||
        ph->magic != DIJUN_XRING_HANDLE_MAGIC ||
        ph->share_fd < 0 ||
        ph->attr_fd < 0 ||
        attr_sz < 0x4178ULL) {
        return 2;
    }
    auto *cloned = static_cast<struct dijun_xring_private_handle *>(
        malloc(sizeof(struct dijun_xring_private_handle)));
    if (!cloned) return -ENOMEM;
    memcpy(cloned, ph, sizeof(*cloned));
    cloned->share_fd = dup(ph->share_fd);
    cloned->attr_fd = dup(ph->attr_fd);
    if (cloned->share_fd < 0 || cloned->attr_fd < 0) {
        if (cloned->share_fd >= 0) close(cloned->share_fd);
        if (cloned->attr_fd >= 0) close(cloned->attr_fd);
        free(cloned);
        return -EBADF;
    }
    __atomic_add_fetch(&g_import_buf_calls, 1u, __ATOMIC_RELAXED);
    *out_imported = cloned;
    return 0;
}

int32_t mock_aimapper_free_buffer(const void *imported_handle)
{
    if (!imported_handle) return 2;
    auto *ph = const_cast<struct dijun_xring_private_handle *>(
        static_cast<const struct dijun_xring_private_handle *>(imported_handle));
    if (ph->share_fd >= 0) {
        close(ph->share_fd);
        ph->share_fd = -1;
    }
    if (ph->attr_fd >= 0) {
        close(ph->attr_fd);
        ph->attr_fd = -1;
    }
    free(ph);
    __atomic_add_fetch(&g_free_buf_calls, 1u, __ATOMIC_RELAXED);
    return 0;
}

MockAIMapperV5 g_mock_aimapper_v5{
    5u,
    0u,
    mock_aimapper_import_buffer,
    mock_aimapper_free_buffer,
    {},
};

const char *get_mode()
{
    const char *m = getenv("DIJUN_MOCK_RCAM_MODE");
    return (m && m[0]) ? m : "normal";
}

void maybe_delay_once()
{
    const char *d = getenv("DIJUN_MOCK_DELAY_US");
    if (d && d[0]) {
        long us = strtol(d, nullptr, 10);
        if (us > 0 && us < 2000000) {
            usleep(static_cast<useconds_t>(us));
        }
    }
}

void add_shared_ref(void *cntrl)
{
    if (!cntrl) return;
    auto *c = static_cast<MockCtrlBlock *>(cntrl);
    __atomic_add_fetch(&c->shared_owners, 1L, __ATOMIC_RELAXED);
}

void rel_shared_ref(void *cntrl)
{
    if (!cntrl) return;
    typedef void (*RelFn)(void *);
    auto *c = static_cast<MockCtrlBlock *>(cntrl);
    long prev = __atomic_fetch_sub(&c->shared_owners, 1L, __ATOMIC_ACQ_REL);
    if (prev == 0L) {
        if (c->vptr && c->vptr[2]) {
            reinterpret_cast<RelFn>(c->vptr[2])(c);
        }
        long prev_w = __atomic_fetch_sub(&c->shared_weak_owners, 1L, __ATOMIC_ACQ_REL);
        if (prev_w == 0L && c->vptr && c->vptr[4]) {
            reinterpret_cast<RelFn>(c->vptr[4])(c);
        }
    }
}

/* Mocked shared control block for objects returned by mock provider */
struct OwnedBoxCtrl {
    void **vptr;
    long shared_owners;
    long shared_weak_owners;
    void *obj;
    void (*dtor_fn)(void *);
};

void box_noop(void *) {}
void box_on_zero_shared(void *self)
{
    auto *c = static_cast<OwnedBoxCtrl *>(self);
    if (c && c->dtor_fn && c->obj) {
        c->dtor_fn(c->obj);
        c->obj = nullptr;
    }
}
const void *box_get_deleter(void *, const void *) { return nullptr; }
void box_on_zero_weak(void *self)
{
    free(self);
}

void *g_box_ctrl_vtbl[5] = {
    reinterpret_cast<void *>(box_noop),
    reinterpret_cast<void *>(box_noop),
    reinterpret_cast<void *>(box_on_zero_shared),
    reinterpret_cast<void *>(box_get_deleter),
    reinterpret_cast<void *>(box_on_zero_weak),
};

Os4SharedPtr make_box_sp(void *obj, void (*dtor_fn)(void *))
{
    auto *c = static_cast<OwnedBoxCtrl *>(calloc(1, sizeof(OwnedBoxCtrl)));
    c->vptr = g_box_ctrl_vtbl;
    c->shared_owners = 0; /* 1 owner (libc++ convention: 0 == 1 ref) */
    c->shared_weak_owners = 0;
    c->obj = obj;
    c->dtor_fn = dtor_fn;
    return Os4SharedPtr{obj, c};
}

/* ---------------- Mock Session ---------------- */
struct PendingMockReq {
    uint32_t frame_num;
    MicamStreamBuffer ob;
    const struct dijun_xring_private_handle *ph;
    bool write_zero_only;
    bool flash_ae_sim;
    bool led_on_at_submit;
    uint32_t post_led_step;
    int32_t sim_exp_us;
    int32_t sim_iso;
    uint8_t sim_ae_state;
};

struct MockR2T4Stats {
    uint32_t p010_override_zero_cfgs;
    uint32_t p010_valid_buf_reqs;
    uint32_t p010_mismatch_stalls;
    uint32_t concurrent_open_collisions;
    uint32_t last_rx_buf_fmt;
    uint32_t last_rx_buf_stride;
    uint32_t last_rx_buf_size;
    uint32_t active_sessions_peak;
    uint32_t close_buf_alive_checks;
    uint32_t close_buf_alive_failures;
};

MockR2T4Stats g_r2t4_stats{};
uint32_t g_active_cam_sessions[16]{};

struct MockSession {
    void **vptr;
    int32_t cam_id;
    Os4SharedPtr cb_sp;
    uint32_t width;
    uint32_t height;
    int32_t req_fmt;
    int32_t override_fmt;
    bool real_usage_nv21;
    bool closed;
    int closing;
    pthread_mutex_t q_lock;
    pthread_cond_t q_cond;
    pthread_t worker;
    bool worker_started;
    bool stop_worker;
    PendingMockReq q_ring[64];
    size_t q_head;
    size_t q_count;
    uint32_t post_led_counter;
    uint32_t cold_frames_emitted;
    const struct dijun_xring_private_handle *last_rx_ph;
};

/* Helper fake std::function for requestStreamBuffers callback */
struct FakeFuncState {
    void **vptr;
    int32_t got_status;
    MicamStreamBuffer got_buf;
    MicamStreamBuffer got_bufs[4];
    uint32_t got_count;
    bool has_buf;
};

void fake_func_d1(void *) {}
void fake_func_d0(void *) {}
void fake_func_noop(void *) {}
void fake_func_invoke(void *self, int32_t *status, const Os4Vec<MicamStreamBufferRet> *rets)
{
    auto *st = static_cast<FakeFuncState *>(self);
    st->got_status = status ? *status : -1;
    st->got_count = 0;
    if (rets && rets->begin && rets->end > rets->begin &&
        rets->begin[0].val.begin && rets->begin[0].val.end > rets->begin[0].val.begin) {
        st->got_buf = rets->begin[0].val.begin[0];
        uint32_t n = static_cast<uint32_t>(rets->begin[0].val.end - rets->begin[0].val.begin);
        if (n > 4u) n = 4u;
        for (uint32_t i = 0; i < n; ++i) {
            st->got_bufs[i] = rets->begin[0].val.begin[i];
        }
        st->got_count = n;
        st->has_buf = true;
    }
}

void *g_fake_func_vtbl[7] = {
    reinterpret_cast<void *>(fake_func_d1),
    reinterpret_cast<void *>(fake_func_d0),
    reinterpret_cast<void *>(fake_func_noop),
    reinterpret_cast<void *>(fake_func_noop),
    reinterpret_cast<void *>(fake_func_noop),
    reinterpret_cast<void *>(fake_func_noop),
    reinterpret_cast<void *>(fake_func_invoke), /* [6] operator() */
};

bool mock_sysfs_led_is_lit()
{
    const char *sdir = getenv("DIJUN_TORCH_SYSFS_DIR");
    if (!sdir || !sdir[0]) return false;
    int lfd = -1;
    const char *lp = getenv("DIJUN_TORCH_LOCK_PATH");
    if (lp && lp[0]) {
        lfd = open(lp, O_CREAT | O_RDWR | O_CLOEXEC, 0660);
        if (lfd >= 0 && flock(lfd, LOCK_EX) != 0) {
            close(lfd);
            lfd = -1;
        }
    }
    char p[320];
    snprintf(p, sizeof(p), "%s/xrisp_flash_power", sdir);
    struct stat st{};
    const bool had_stat = (stat(p, &st) == 0);
    if (had_stat && (st.st_mode & S_IRUSR) == 0) {
        (void)chmod(p, (st.st_mode & 0777) | S_IRUSR);
    }
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    char buf[16]{};
    ssize_t n = -1;
    if (fd >= 0) {
        n = read(fd, buf, sizeof(buf) - 1u);
        close(fd);
    }
    if (had_stat && (st.st_mode & S_IRUSR) == 0) {
        (void)chmod(p, st.st_mode & 0777);
    }
    if (lfd >= 0) {
        (void)flock(lfd, LOCK_UN);
        close(lfd);
    }
    return (n > 0 && buf[0] == '1');
}

void write_hw_pattern_to_handle(
    const struct dijun_xring_private_handle *ph,
    uint32_t frame_num,
    int32_t cam_id,
    bool write_zero_only,
    const PendingMockReq *sim_req = nullptr,
    bool force_nv12_order = false)
{
    if (!ph || ph->share_fd < 0 || ph->width < 4u || ph->height < 4u) return;
    size_t sz = ph->size ? ph->size : (static_cast<size_t>(ph->width) * ph->height * 3u / 2u);
    void *m = mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED, ph->share_fd, 0);
    if (m == MAP_FAILED) return;
    auto *p = static_cast<uint8_t *>(m);
    if (sim_req && sim_req->flash_ae_sim) {
        const uint32_t w = ph->width;
        const uint32_t h = ph->height;
        const uint32_t stride = ph->stride ? ph->stride : w;
        const bool led_now = mock_sysfs_led_is_lit();
        const bool scene_bright = (__atomic_load_n(&g_mock_scene_bright_atomic, __ATOMIC_ACQUIRE) != 0);
        const char *cblow = getenv("DIJUN_MOCK_FLASH_CENTER_BLOWOUT");
        const bool center_blowout = (cblow && strcmp(cblow, "1") == 0);
        if (center_blowout && (led_now || sim_req->led_on_at_submit)) {
            const uint32_t cx0 = w / 4u, cx1 = w - cx0;
            const uint32_t cy0 = h / 4u, cy1 = h - cy0;
            for (uint32_t y = 0; y < h; ++y) {
                uint8_t *row = p + static_cast<size_t>(y) * stride;
                const bool in_y = (y >= cy0 && y < cy1);
                for (uint32_t x = 0; x < w; ++x) {
                    row[x] = (in_y && x >= cx0 && x < cx1) ? 252u : 24u;
                }
            }
            uint8_t *uv = p + static_cast<size_t>(stride) * h;
            memset(uv, 132u, static_cast<size_t>(stride) * (h / 2u));
            munmap(m, sz);
            return;
        }
        uint8_t base_y = scene_bright ? 124u : 30u;
        if (led_now || sim_req->led_on_at_submit) {
            if (!sim_req->led_on_at_submit || sim_req->post_led_step < 2u) {
                /* Stale dark-AE / mid-transition frame hit by 500mA LED -> blown-out whiteout! */
                base_y = 252u;
            } else {
                /* ISP 3A converged under active flash -> balanced natural exposure! */
                base_y = 122u;
            }
        }
        for (uint32_t y = 0; y < h; ++y) {
            uint8_t *row = p + static_cast<size_t>(y) * stride;
            if (base_y >= 248u) {
                memset(row, base_y, w);
            } else {
                uint8_t v = static_cast<uint8_t>(base_y + ((y + frame_num * 3u) % 24u));
                memset(row, v, w);
            }
        }
        uint8_t *uv = p + static_cast<size_t>(stride) * h;
        memset(uv, (base_y >= 248u) ? 128u : 134u, static_cast<size_t>(stride) * (h / 2u));
        munmap(m, sz);
        return;
    }
    if (strcmp(get_mode(), "dark_uv_frame") == 0) {
        const uint32_t w = ph->width;
        const uint32_t h = ph->height;
        const uint32_t stride = ph->stride ? ph->stride : w;
        memset(p, 0, static_cast<size_t>(stride) * h);
        memset(p + static_cast<size_t>(stride) * h, 0x80, static_cast<size_t>(stride) * (h / 2u));
        munmap(m, sz);
        return;
    }
    const char *pbox = getenv("DIJUN_MOCK_PATTERN_BOX");
    if (!write_zero_only && pbox && strcmp(pbox, "1") == 0) {
        const uint32_t w = ph->width;
        const uint32_t h = ph->height;
        const uint32_t stride = ph->stride ? ph->stride : w;
        const uint32_t band_y0 = (h / 8u) & ~1u;
        const uint32_t band_y1 = h - band_y0;
        for (uint32_t y = 0; y < h; ++y) {
            uint8_t *row = p + static_cast<size_t>(y) * stride;
            const uint8_t luma = (y >= band_y0 && y < band_y1) ? 200u : 16u;
            memset(row, luma, w);
        }
        uint8_t *uv = p + static_cast<size_t>(stride) * h;
        memset(uv, 128u, static_cast<size_t>(stride) * (h / 2u));
        munmap(m, sz);
        return;
    }
    if (write_zero_only) {
        memset(p, 0, sz);
        munmap(m, sz);
        return;
    }
    const uint32_t w = ph->width;
    const uint32_t h = ph->height;
    const uint32_t stride = ph->stride ? ph->stride : w;
    if (ph->format == 32 /* HAL_PIXEL_FORMAT_RAW16 */) {
        const uint32_t stride_b = (ph->stride >= w * 2u) ? ph->stride : (w * 2u);
        if (static_cast<size_t>(stride_b) * h <= sz) {
            for (uint32_t y = 0; y < h; ++y) {
                uint8_t *row = p + static_cast<size_t>(y) * stride_b;
                for (uint32_t x = 0; x < w; ++x) {
                    uint16_t v = static_cast<uint16_t>(1200u + ((y * 131u + x * 73u + frame_num * 17u) % 15000u));
                    if (y == 0u && x == 0u) v = 16383u;
                    else if (y == 0u && x == 1u) v = 12345u;
                    else if (y == 0u && x == 2u) v = 4096u;
                    else if (y == 0u && x == 3u) v = 1024u;
                    row[x * 2u + 0u] = static_cast<uint8_t>(v & 0xFFu);
                    row[x * 2u + 1u] = static_cast<uint8_t>(v >> 8u);
                }
            }
        }
        munmap(m, sz);
        return;
    }
    if (ph->format == 54 /* 0x36 HAL_PIXEL_FORMAT_YCBCR_P010 */) {
        const uint32_t stride_b = (ph->stride >= w * 2u) ? ph->stride : (w * 2u);
        for (uint32_t y = 0; y < h; ++y) {
            auto *row16 = reinterpret_cast<uint16_t *>(p + static_cast<size_t>(y) * stride_b);
            for (uint32_t x = 0; x < w; ++x) {
                uint32_t u10 = 160u + ((y * 7u + x * 3u + frame_num * 11u + static_cast<uint32_t>(cam_id) * 53u) % 760u);
                row16[x] = static_cast<uint16_t>(u10 << 6);
            }
        }
        uint8_t *uv = p + static_cast<size_t>(stride_b) * h;
        for (uint32_t y = 0; y < h / 2u; ++y) {
            auto *uv16 = reinterpret_cast<uint16_t *>(uv + static_cast<size_t>(y) * stride_b);
            uint16_t cb10 = static_cast<uint16_t>(380u + ((frame_num * 13u + y * 3u) % 240u));
            uint16_t cr10 = static_cast<uint16_t>(620u - ((frame_num * 7u + y * 5u) % 200u));
            for (uint32_t px = 0; px < w / 2u; ++px) {
                uv16[px * 2u] = static_cast<uint16_t>((cb10 + (px & 3u)) << 6);
                uv16[px * 2u + 1u] = static_cast<uint16_t>((cr10 + ((px + 1u) & 3u)) << 6);
            }
        }
        munmap(m, sz);
        return;
    }
    int cust_en = 0;
    uint8_t cust_u = 128u, cust_v = 128u;
    pthread_mutex_lock(&g_stat_lock);
    cust_en = g_w42p1_custom_uv_enable;
    cust_u = g_w42p1_custom_u;
    cust_v = g_w42p1_custom_v;
    pthread_mutex_unlock(&g_stat_lock);
    if (cust_en != 0) {
        for (uint32_t y = 0; y < h; ++y) {
            uint8_t *row = p + static_cast<size_t>(y) * stride;
            uint8_t luma = static_cast<uint8_t>(100u + ((y + frame_num * 3u) % 60u));
            memset(row, luma, w);
        }
        uint8_t *uv = p + static_cast<size_t>(stride) * h;
        for (uint32_t y = 0; y < h / 2u; ++y) {
            uint8_t *row = uv + static_cast<size_t>(y) * stride;
            for (uint32_t x = 0; x + 1u < w; x += 2u) {
                if (ph->format == 17 /* NV21 */ && !force_nv12_order) {
                    row[x] = cust_v;
                    row[x + 1u] = cust_u;
                } else {
                    row[x] = cust_u;
                    row[x + 1u] = cust_v;
                }
            }
        }
        munmap(m, sz);
        return;
    }
    const char *grad_x = getenv("DIJUN_MOCK_GRADIENT_X");
    if (grad_x && strcmp(grad_x, "1") == 0) {
        for (uint32_t y = 0; y < h; ++y) {
            uint8_t *row = p + static_cast<size_t>(y) * stride;
            for (uint32_t x = 0; x < w; ++x) {
                row[x] = static_cast<uint8_t>(32u + ((x * 5u + y * 3u + frame_num * 7u) % 192u));
            }
        }
        uint8_t *uv = p + static_cast<size_t>(stride) * h;
        for (uint32_t y = 0; y < h / 2u; ++y) {
            uint8_t *row = uv + static_cast<size_t>(y) * stride;
            for (uint32_t x = 0; x + 1u < w; x += 2u) {
                row[x] = static_cast<uint8_t>(64u + (((x >> 1) * 7u + y * 3u) % 128u));
                row[x + 1u] = static_cast<uint8_t>(64u + (((x >> 1) * 11u + y * 5u) % 128u));
            }
        }
        munmap(m, sz);
        return;
    }
    for (uint32_t y = 0; y < h; ++y) {
        uint8_t *row = p + static_cast<size_t>(y) * stride;
        uint8_t luma = static_cast<uint8_t>(40u + ((y + frame_num * 9u + static_cast<uint32_t>(cam_id) * 31u) % 180u));
        memset(row, luma, w);
        /* Moving bright marker stripe to prove frame progression */
        uint32_t bar_y = (frame_num * 7u) % h;
        if (y >= bar_y && y < bar_y + 8u) {
            memset(row, 235u, w);
        }
    }
    uint8_t *uv = p + static_cast<size_t>(stride) * h;
    for (uint32_t y = 0; y < h / 2u; ++y) {
        uint8_t *row = uv + static_cast<size_t>(y) * stride;
        uint8_t u_v = (cam_id == 0) ? static_cast<uint8_t>(90u + (frame_num * 5u) % 110u)
                                    : static_cast<uint8_t>(180u - (frame_num * 5u) % 90u);
        uint8_t v_v = (cam_id == 0) ? 175u : 95u;
        for (uint32_t x = 0; x + 1u < w; x += 2u) {
            if (ph->format == 17 /* NV21 */) {
                row[x] = v_v;
                row[x + 1u] = u_v;
            } else {
                row[x] = u_v;
                row[x + 1u] = v_v;
            }
        }
    }
    munmap(m, sz);
}

void sess_d1(void *) {}
void sess_d0(void *) {}

int32_t sess_construct_default(void *self, int32_t tmpl, Os4SharedPtr *out_meta)
{
    (void)self;
    pthread_mutex_lock(&g_stat_lock);
    g_w38r4_stats.last_construct_template = tmpl;
    pthread_mutex_unlock(&g_stat_lock);
    if (out_meta) {
        MockMiMeta *m = alloc_mock_meta();
        *out_meta = make_box_sp(m, destroy_mock_meta);
    }
    return 0;
}

int g_allow_sat_0x9002 = 1;
int g_sticky_singleton_inited = 0;
int g_sticky_video0_fd = -1;

int32_t sess_configure_streams(void *self, const MicamStreamConfiguration *cfg, MicamHalStreamConfiguration *out)
{
    auto *s = static_cast<MockSession *>(self);
    const char *sticky_env = getenv("DIJUN_MOCK_RCAM_STICKY_SINGLETON");
    if (sticky_env && strcmp(sticky_env, "1") == 0) {
        const char *xrisp_lock_path = getenv("DIJUN_MOCK_XRISP_LOCK_FILE");
        if (xrisp_lock_path && xrisp_lock_path[0]) {
            pthread_mutex_lock(&g_stat_lock);
            const int sfd = g_sticky_video0_fd;
            pthread_mutex_unlock(&g_stat_lock);
            struct stat st_fd{}, st_path{};
            if (sfd < 0 || fstat(sfd, &st_fd) != 0 || stat(xrisp_lock_path, &st_path) != 0 ||
                st_fd.st_ino != st_path.st_ino || st_fd.st_dev != st_path.st_dev) {
                /* Reproduces Live-2B2 P0: Bionic dlclose() cannot unload static singleton,
                 * so closing /dev/video0 in-process leaves stale fd -> configureStreams -ENODEV (-19)! */
                return -ENODEV;
            }
        }
    }
    if (cfg) {
        const char *rej_vop = getenv("DIJUN_MOCK_REJECT_VENDOR_OPMODE");
        const int allow_sat = __atomic_load_n(&g_allow_sat_0x9002, __ATOMIC_ACQUIRE);
        if ((rej_vop && strcmp(rej_vop, "1") == 0 && cfg->operationMode != 0) ||
            (cfg->operationMode == 0x9002 && allow_sat == 0)) {
            pthread_mutex_lock(&g_stat_lock);
            g_w38r4_stats.vendor_op_reject_count++;
            pthread_mutex_unlock(&g_stat_lock);
            return -EINVAL;
        }
    }
    pthread_mutex_lock(&g_stat_lock);
    g_stats.config_streams_calls++;
    if (cfg) {
        g_w38r4_stats.last_cfg_op_mode = cfg->operationMode;
        if (cfg->streams.begin && cfg->streams.end > cfg->streams.begin) {
            g_r3p2_last_cfg_usage = cfg->streams.begin[0].usage;
        }
    }
    if (cfg && cfg->sessionParams.ptr) {
        auto *sp_meta = static_cast<MockMiMeta *>(cfg->sessionParams.ptr);
        if (sp_meta->magic == 0x4D494D54u) {
            g_meta_stats.session_params_nonnull_calls++;
            pthread_mutex_lock(&sp_meta->mu);
            g_meta_stats.last_session_tag_cnt = static_cast<uint32_t>(sp_meta->count);
            if (const auto *e = find_mock_meta_locked(sp_meta, 0x0001000Bu)) g_meta_stats.last_meta_awb_mode = e->val.u8[0];
            if (const auto *e = find_mock_meta_locked(sp_meta, 0x00000000u)) g_meta_stats.last_meta_cc_mode = e->val.u8[0];
            if (const auto *e = find_mock_meta_locked(sp_meta, 0x00010007u)) g_meta_stats.last_meta_af_mode = e->val.u8[0];
            if (const auto *e = find_mock_meta_locked(sp_meta, 0x00100000u)) g_meta_stats.last_meta_shading_mode = e->val.u8[0];
            if (const auto *e = find_mock_meta_locked(sp_meta, 0x0001000Du)) g_meta_stats.last_meta_capture_intent = e->val.u8[0];
            if (const auto *e = find_mock_meta_locked(sp_meta, 0x00010012u)) g_r3p2_last_session_vstab = e->val.u8[0];
            if (const auto *e = find_mock_meta_locked(sp_meta, 0x00010005u)) {
                g_meta_stats.last_fps_min = e->val.i32[0];
                g_meta_stats.last_fps_max = e->val.i32[1];
            }
            pthread_mutex_unlock(&sp_meta->mu);
        }
    } else {
        g_meta_stats.session_params_null_calls++;
    }
    pthread_mutex_unlock(&g_stat_lock);

    if (!s || !cfg || !out || !cfg->streams.begin || cfg->streams.end <= cfg->streams.begin) {
        return -EINVAL;
    }
    if (const char *op_log_path = getenv("DIJUN_MOCK_CFG_OP_LOG_PATH"); op_log_path && op_log_path[0]) {
        int lfd = open(op_log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (lfd >= 0) {
            char line[96]{};
            int n = snprintf(line, sizeof(line), "%d 0x%x %d\n",
                             static_cast<int>(getpid()),
                             static_cast<unsigned>(cfg->operationMode),
                             s->cam_id);
            if (n > 0) {
                (void)write(lfd, line, static_cast<size_t>(n));
            }
            close(lfd);
        }
    }
    if (const char *hang_env = getenv("DIJUN_MOCK_HANG_CFG_OP_MASK"); hang_env && hang_env[0]) {
        const unsigned long hmask = strtoul(hang_env, nullptr, 0);
        const bool match_hang =
            ((hmask & 0x1UL) && (cfg->operationMode == 0x0001 || cfg->operationMode == 0x800D)) ||
            ((hmask & 0x2UL) && cfg->operationMode == 0x8004) ||
            ((hmask & 0x4UL) && cfg->operationMode == 0) ||
            ((hmask & 0x8UL) != 0UL) ||
            ((hmask & 0x10UL) && cfg->operationMode == 0x0001);
        if (match_hang) {
            long hang_ms = 5000L;
            if (const char *hms_env = getenv("DIJUN_MOCK_HANG_CFG_MS"); hms_env && hms_env[0]) {
                const long v = strtol(hms_env, nullptr, 10);
                if (v >= 50L && v <= 20000L) hang_ms = v;
            }
            for (long rem = hang_ms; rem > 0L; rem -= 20L) {
                usleep(static_cast<useconds_t>((rem > 20L ? 20L : rem) * 1000L));
            }
            return -ETIMEDOUT;
        }
    }
    if (const char *cfg_delay_env = getenv("DIJUN_MOCK_CONFIGURE_DELAY_MS"); cfg_delay_env && cfg_delay_env[0]) {
        const long dms = strtol(cfg_delay_env, nullptr, 10);
        if (dms > 0L) {
            const long clamped = (dms > 5000L) ? 5000L : dms;
            for (long rem = clamped; rem > 0L; rem -= 10L) {
                usleep(static_cast<useconds_t>((rem > 10L ? 10L : rem) * 1000L));
            }
        }
    }
    if (const char *fc = getenv("DIJUN_MOCK_FAIL_CAM_ID"); fc && fc[0]) {
        if (s->cam_id == atoi(fc)) {
            return -ENODEV;
        }
    }
    if (s->cam_id == 1 && (cfg->operationMode == 0x0001 || cfg->operationMode == 0x800D)) {
        const char *r8d = getenv("DIJUN_MOCK_REJECT_FRONT_OP_0x800D");
        const char *r01 = getenv("DIJUN_MOCK_REJECT_FRONT_OP_0x0001");
        if ((r8d && strcmp(r8d, "1") == 0) || (r01 && strcmp(r01, "1") == 0)) {
            return -EINVAL;
        }
    }
    {
        const uint32_t rmask = __atomic_load_n(&g_mock_reject_op_mask_atomic, __ATOMIC_ACQUIRE);
        if (((rmask & 0x1u) && (cfg->operationMode == 0x0001 || cfg->operationMode == 0x800D)) ||
            ((rmask & 0x2u) && cfg->operationMode == 0x8004) ||
            ((rmask & 0x10u) && cfg->operationMode == 0x0001)) {
            return -EINVAL;
        }
    }
    if (strcmp(get_mode(), "fail_configure") == 0) {
        return -ENODEV;
    }
    {
        const uint32_t aiawb_en = __atomic_load_n(
            reinterpret_cast<const uint32_t *>(g_mock_rutils_ctrl_mem.buf + 0xcb0u), __ATOMIC_ACQUIRE);
        const char *enf = getenv("DIJUN_MOCK_ENFORCE_AIAWB_OFF");
        if (enf && strcmp(enf, "1") == 0 && aiawb_en != 0u) {
            return -ECANCELED;
        }
        pthread_mutex_lock(&g_stat_lock);
        g_awb_init_calls++;
        if (aiawb_en == 0u) {
            g_ccm_preserved_calls++;
        }
        pthread_mutex_unlock(&g_stat_lock);
    }

    s->width = static_cast<uint32_t>(cfg->streams.begin[0].width);
    s->height = static_cast<uint32_t>(cfg->streams.begin[0].height);
    const char *rej_uw = getenv("DIJUN_MOCK_REJECT_ULTRAWIDE");
    if (rej_uw && strcmp(rej_uw, "1") == 0 &&
        static_cast<uint64_t>(s->width) * 10ULL > static_cast<uint64_t>(s->height) * 19ULL) {
        return -EINVAL;
    }
    const char *fov = getenv("DIJUN_MOCK_FORCE_HAL_SIZE");
    if (fov && strcmp(fov, "1440x1080") == 0) {
        s->width = 1440u;
        s->height = 1080u;
    }
    const int32_t req_fmt = cfg->streams.begin[0].format;
    s->req_fmt = req_fmt;
    const char *rej_p010 = getenv("DIJUN_MOCK_REJECT_P010");
    const char *front_rej_p010 = getenv("DIJUN_MOCK_FRONT_REJECT_P010");
    const char *p010_ov_zero = getenv("DIJUN_MOCK_P010_OVERRIDE_ZERO");
    if (req_fmt == 32 /* HAL_PIXEL_FORMAT_RAW16 */) {
        const char *rej_r16 = getenv("DIJUN_MOCK_REJECT_RAW16");
        const char *allow_r16 = getenv("DIJUN_MOCK_ALLOW_RAW16");
        const char *down_r16 = getenv("DIJUN_MOCK_DOWNGRADE_RAW16");
        if (rej_r16 && strcmp(rej_r16, "1") == 0) {
            return -EINVAL;
        }
        const bool force_off = (allow_r16 && strcmp(allow_r16, "0") == 0);
        const bool force_down = (down_r16 && strcmp(down_r16, "1") == 0);
        if (!force_off && !force_down) {
            s->override_fmt = 32; /* Authentic 14-bit Bayer RAW16 (default in MOD05) */
        } else {
            s->override_fmt = 17; /* Injected silent NV21 downgrade for Fail-Closed testing */
        }
    } else if (req_fmt == 54 /* 0x36 HAL_PIXEL_FORMAT_YCBCR_P010 */) {
        if ((rej_p010 && strcmp(rej_p010, "1") == 0) ||
            (s->cam_id == 1 && front_rej_p010 && strcmp(front_rej_p010, "1") == 0)) {
            return -EINVAL;
        }
        if (p010_ov_zero && strcmp(p010_ov_zero, "1") == 0) {
            /* Exact OS4 librcam_buffermanager::OverrideUsageAndFormat contract:
             * leave overrideFormat=0 when keeping concrete requested P010(54). */
            s->override_fmt = 0;
            pthread_mutex_lock(&g_stat_lock);
            g_r2t4_stats.p010_override_zero_cfgs++;
            pthread_mutex_unlock(&g_stat_lock);
        } else {
            s->override_fmt = 54;
        }
    } else {
        const char *real_uf = getenv("DIJUN_MOCK_OS4_REAL_USAGE_FMT");
        if (real_uf && strcmp(real_uf, "1") == 0 && req_fmt == 35) {
            /* Verified OS4 librcam_buffermanager contract:
             * OverrideUsageAndFormat leaves overrideFormat=0; TranslateHalToRCamImageFormat(35)
             * maps 35 -> 6 -> HAL 17 (NV21) for both VIDEO (usage=0x20003) and PHOTO (0x20033). */
            s->override_fmt = 0;
            s->real_usage_nv21 = ((cfg->streams.begin[0].usage & 0x10000ULL) == 0ULL);
        } else {
            s->override_fmt = 17; /* HAL_FMT_NV21 to exercise NV21->NV12 conversion too */
            s->real_usage_nv21 = true;
        }
    }

    pthread_mutex_lock(&g_stat_lock);
    g_stats.last_width = s->width;
    g_stats.last_height = s->height;
    g_w49b_last_cfg_stream_fmt = req_fmt;
    g_w49b_last_cfg_dataspace = cfg->streams.begin[0].dataSpace;
    g_w49b_last_cfg_hdr_profile = cfg->streams.begin[0].dynamicRangeProfile;
    pthread_mutex_unlock(&g_stat_lock);

    auto *hs = static_cast<MicamHalStream *>(::operator new(sizeof(MicamHalStream)));
    memset(hs, 0, sizeof(MicamHalStream));
    hs[0].id = cfg->streams.begin[0].id;
    hs[0].overrideFormat = s->override_fmt;
    {
        const char *real_uf = getenv("DIJUN_MOCK_OS4_REAL_USAGE_FMT");
        if (real_uf && strcmp(real_uf, "1") == 0 && req_fmt == 35) {
            hs[0].producerUsage = s->real_usage_nv21 ? 0x20033ULL : 0x20003ULL;
        } else {
            hs[0].producerUsage = (1ULL << 17) | 0x3ULL;
        }
    }
    hs[0].consumerUsage = 0x33ULL;
    hs[0].maxBuffers = 3;
    hs[0].physicalCameraId = -1;

    out->streams.begin = hs;
    out->streams.end = hs + 1;
    out->streams.end_cap = hs + 1;
    return 0;
}

typedef int32_t (*CbResultFn)(void *cb, const Os4Vec<MicamCaptureResult> *vec);
typedef int32_t (*CbNotifyFn)(void *cb, const Os4Vec<MicamNotifyMsg> *vec);
typedef int32_t (*CbReqBufsFn)(void *cb, const Os4Vec<MicamBufferRequest> *reqs, const Os4StdFuncRaw *fn);
typedef int32_t (*CbRetBufsFn)(void *cb, const Os4Vec<MicamStreamBuffer> *bufs);

int32_t get_async_pipeline_ms()
{
    const char *v = getenv("DIJUN_MOCK_ASYNC_PIPELINE_MS");
    if (!v || !v[0]) return 0;
    long ms = strtol(v, nullptr, 10);
    if (ms < 0) return 0;
    if (ms > 500) return 500;
    return static_cast<int32_t>(ms);
}

void dec_inflight_stats(uint32_t n)
{
    pthread_mutex_lock(&g_stat_lock);
    if (g_stats.current_inflight_reqs >= n) {
        g_stats.current_inflight_reqs -= n;
    } else {
        g_stats.current_inflight_reqs = 0u;
    }
    pthread_mutex_unlock(&g_stat_lock);
}

void dispatch_single_mock_result(
    MockSession *s,
    const PendingMockReq &item,
    const MicamStreamBuffer *ret_orig_ob,
    bool use_dyn_buf)
{
    const uint32_t cold_idx = s->cold_frames_emitted++;
    uint32_t want_unconv = 0u;
    pthread_mutex_lock(&g_stat_lock);
    want_unconv = g_w49b_cold_unconverged_frames;
    pthread_mutex_unlock(&g_stat_lock);
    const bool sim_cold_unconv = (cold_idx < want_unconv);

    if (sim_cold_unconv && item.ph && item.ph->share_fd >= 0 && item.ph->format != 54 && item.ph->format != 32) {
        /* Simulate unconverged cold-switch purple/dark flash frame (Y=12, U=182, V=196) */
        const uint32_t w = item.ph->width;
        const uint32_t h = item.ph->height;
        const uint32_t st = item.ph->stride ? item.ph->stride : w;
        const size_t msz = item.ph->size ? item.ph->size : (static_cast<size_t>(st) * h * 3u / 2u);
        void *mp = mmap(nullptr, msz, PROT_READ | PROT_WRITE, MAP_SHARED, item.ph->share_fd, 0);
        if (mp != MAP_FAILED) {
            auto *bp = static_cast<uint8_t *>(mp);
            memset(bp, 12u, static_cast<size_t>(st) * h);
            uint8_t *uv = bp + static_cast<size_t>(st) * h;
            for (size_t i = 0; i + 1u < static_cast<size_t>(st) * (h / 2u); i += 2u) {
                uv[i] = 196u;
                uv[i + 1u] = 182u;
            }
            munmap(mp, msz);
        }
        pthread_mutex_lock(&g_stat_lock);
        ++g_w49b_warmup_skipped_count;
        pthread_mutex_unlock(&g_stat_lock);
    } else {
        /* Real OS4 ISP outputs NV21 (ImageBufferFormat 6) for both 0x20033 and 0x20003
         * when req_fmt == 35 and overrideFormat == 0. */
        const bool force_nv12 = false;
        write_hw_pattern_to_handle(item.ph, item.frame_num, s->cam_id, item.write_zero_only, &item, force_nv12);
    }

    const void *local_ph_ptr = item.ph;
    MicamStreamBuffer out_buf = item.ob;
    out_buf.buffer = &local_ph_ptr;
    out_buf.status = 0u;
    out_buf.acquireFence = -1;
    out_buf.releaseFence = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);

    MicamCaptureResult res{};
    res.frameNumber = item.frame_num;
    res.outputBuffers.begin = &out_buf;
    res.outputBuffers.end = &out_buf + 1;
    res.outputBuffers.end_cap = &out_buf + 1;
    res.partialResult = 1u;

    MockMiMeta *rmeta = alloc_mock_meta();
    Os4SharedPtr rmeta_sp{};
    if (rmeta) {
        int64_t exp_ns = 8333000LL;
        int32_t iso_val = 250;
        uint8_t ae_state = 2u;
        if (item.flash_ae_sim) {
            exp_ns = static_cast<int64_t>(item.sim_exp_us) * 1000LL;
            iso_val = item.sim_iso;
            ae_state = item.sim_ae_state;
        } else {
            if (const char *env_exp = getenv("DIJUN_MOCK_EXP_NS")) {
                long long ev = strtoll(env_exp, nullptr, 10);
                if (ev > 0LL) exp_ns = static_cast<int64_t>(ev);
            }
            if (const char *env_iso = getenv("DIJUN_MOCK_ISO")) {
                long iv = strtol(env_iso, nullptr, 10);
                if (iv > 0L) iso_val = static_cast<int32_t>(iv);
            }
        }
        const uint8_t af_state = 2u;  /* ANDROID_CONTROL_AF_STATE_PASSIVE_FOCUSED -> FOCUSED (1) */
        const uint8_t awb_state = sim_cold_unconv ? 1u /* SEARCHING */ : 2u /* CONVERGED */;
        if (sim_cold_unconv) {
            ae_state = 1u; /* ANDROID_CONTROL_AE_STATE_SEARCHING */
        }
        const float cc_gains[4] = {1.92f, 1.00f, 1.00f, 1.62f};
        (void)upsert_mock_meta(rmeta, 0x000E0000u, 3u, &exp_ns, 1u, sizeof(int64_t));
        (void)upsert_mock_meta(rmeta, 0x000E0002u, 1u, &iso_val, 1u, sizeof(int32_t));
        (void)upsert_mock_meta(rmeta, 0x0001001Fu, 0u, &ae_state, 1u, sizeof(uint8_t));
        (void)upsert_mock_meta(rmeta, 0x00010020u, 0u, &af_state, 1u, sizeof(uint8_t));
        (void)upsert_mock_meta(rmeta, 0x00010022u, 0u, &awb_state, 1u, sizeof(uint8_t));
        (void)upsert_mock_meta(rmeta, 0x00000002u, 2u, cc_gains, 4u, sizeof(float));
        rmeta_sp = make_box_sp(rmeta, destroy_mock_meta);
        res.result = rmeta_sp;
    }

    void **cb_vtbl = s->cb_sp.ptr ? *reinterpret_cast<void ***>(s->cb_sp.ptr) : nullptr;
    Os4Vec<MicamCaptureResult> res_vec{&res, &res + 1, &res + 1};
    if (cb_vtbl && cb_vtbl[2]) {
        reinterpret_cast<CbResultFn>(cb_vtbl[2])(s->cb_sp.ptr, &res_vec);
    }
    rel_shared_ref(rmeta_sp.cntrl);

    if (use_dyn_buf && ret_orig_ob && cb_vtbl && cb_vtbl[5]) {
        MicamStreamBuffer ret_b = *ret_orig_ob;
        ret_b.acquireFence = -1;
        ret_b.releaseFence = -1;
        Os4Vec<MicamStreamBuffer> ret_vec{&ret_b, &ret_b + 1, &ret_b + 1};
        reinterpret_cast<CbRetBufsFn>(cb_vtbl[5])(s->cb_sp.ptr, &ret_vec);
    }
}

void *mock_async_worker_fn(void *arg)
{
    auto *s = static_cast<MockSession *>(arg);
    while (true) {
        pthread_mutex_lock(&s->q_lock);
        while (!s->stop_worker && s->q_count == 0u) {
            pthread_cond_wait(&s->q_cond, &s->q_lock);
        }
        if (s->stop_worker) {
            const uint32_t rem = static_cast<uint32_t>(s->q_count);
            s->q_count = 0u;
            pthread_mutex_unlock(&s->q_lock);
            if (rem > 0u) {
                dec_inflight_stats(rem);
            }
            break;
        }
        PendingMockReq item = s->q_ring[s->q_head];
        s->q_head = (s->q_head + 1u) % 64u;
        --s->q_count;
        pthread_mutex_unlock(&s->q_lock);

        int32_t delay_ms = get_async_pipeline_ms();
        while (delay_ms > 0 && !__atomic_load_n(&s->closing, __ATOMIC_ACQUIRE)) {
            int32_t step = (delay_ms > 5) ? 5 : delay_ms;
            usleep(static_cast<useconds_t>(step * 1000));
            delay_ms -= step;
        }

        if (!__atomic_load_n(&s->closing, __ATOMIC_ACQUIRE)) {
            dispatch_single_mock_result(s, item, nullptr, false);
        }
        dec_inflight_stats(1u);
    }
    return nullptr;
}

int32_t sess_process_capture_req(
    void *self,
    const Os4Vec<MicamCaptureRequest> *reqs,
    const Os4Vec<uint8_t> *caches,
    uint32_t *num_req)
{
    (void)caches;
    auto *s = static_cast<MockSession *>(self);
    if (!s || !reqs || !reqs->begin || reqs->end <= reqs->begin || !num_req) {
        return -EINVAL;
    }
    const uint32_t n_reqs = static_cast<uint32_t>(reqs->end - reqs->begin);
    *num_req = n_reqs;

    pthread_mutex_lock(&g_stat_lock);
    g_stats.capture_req_calls++;
    g_stats.total_reqs_submitted += n_reqs;
    if (n_reqs > g_stats.max_batch_n_reqs) {
        g_stats.max_batch_n_reqs = n_reqs;
    }
    g_stats.current_inflight_reqs += n_reqs;
    if (g_stats.current_inflight_reqs > g_stats.max_inflight_reqs) {
        g_stats.max_inflight_reqs = g_stats.current_inflight_reqs;
    }
    pthread_mutex_unlock(&g_stat_lock);

    const char *mode = get_mode();
    if (!s->cb_sp.ptr) {
        dec_inflight_stats(n_reqs);
        return -EINVAL;
    }
    void **cb_vtbl = *reinterpret_cast<void ***>(s->cb_sp.ptr);

    for (uint32_t ri = 0; ri < n_reqs; ++ri) {
        const MicamCaptureRequest &rq = reqs->begin[ri];
        if (rq.settings.ptr) {
            auto *rm = static_cast<MockMiMeta *>(rq.settings.ptr);
            if (rm->magic == 0x4D494D54u) {
                pthread_mutex_lock(&rm->mu);
                const auto *e_awb = find_mock_meta_locked(rm, 0x0001000Bu);
                const auto *e_af = find_mock_meta_locked(rm, 0x00010007u);
                const auto *e_trig = find_mock_meta_locked(rm, 0x00010009u);
                const auto *e_aepre = find_mock_meta_locked(rm, 0x00010006u);
                const auto *e_evc = find_mock_meta_locked(rm, 0x00010001u);
                const auto *e_flm = find_mock_meta_locked(rm, 0x00020002u);
                const auto *e_int = find_mock_meta_locked(rm, 0x0001000Du);
                const auto *e_fps = find_mock_meta_locked(rm, 0x00010005u);
                const auto *e_ae_m = find_mock_meta_locked(rm, 0x00010003u);
                const auto *e_nr_m = find_mock_meta_locked(rm, 0x000A0000u);
                const auto *e_fdur = find_mock_meta_locked(rm, 0x000E0001u);
                const auto *e_expt = find_mock_meta_locked(rm, 0x000E0000u);
                const auto *e_siso = find_mock_meta_locked(rm, 0x000E0002u);
                const auto *e_fdist = find_mock_meta_locked(rm, 0x00080002u);
                const auto *e_wbg = find_mock_meta_locked(rm, 0x00000002u);
                const auto *e_ccm = find_mock_meta_locked(rm, 0x00000000u);
                const auto *e_shm = find_mock_meta_locked(rm, 0x00100000u);
                const auto *e_scm = find_mock_meta_locked(rm, 0x00010010u);
                const auto *e_vst = find_mock_meta_locked(rm, 0x00010012u);
                const uint32_t ccm_v = e_ccm ? e_ccm->val.u8[0] : 0u;
                const uint32_t shm_v = e_shm ? e_shm->val.u8[0] : 0u;
                const uint32_t scm_v = e_scm ? e_scm->val.u8[0] : 0xFFu;
                const uint8_t  vst_v = e_vst ? e_vst->val.u8[0] : 0xFFu;
                const uint32_t awb_v = e_awb ? e_awb->val.u8[0] : 0u;
                const uint32_t af_v = e_af ? e_af->val.u8[0] : 0u;
                const uint32_t trig_v = e_trig ? e_trig->val.u8[0] : 0u;
                const uint32_t aepre_v = e_aepre ? e_aepre->val.u8[0] : 0u;
                const int32_t evc_v = e_evc ? e_evc->val.i32[0] : 0;
                const uint32_t flm_v = e_flm ? e_flm->val.u8[0] : 0u;
                const uint32_t int_v = e_int ? e_int->val.u8[0] : 0u;
                const int32_t fmin_v = e_fps ? e_fps->val.i32[0] : 0;
                const int32_t fmax_v = e_fps ? e_fps->val.i32[1] : 0;
                const uint8_t aem_v = e_ae_m ? e_ae_m->val.u8[0] : 0u;
                const uint8_t nrm_v = e_nr_m ? e_nr_m->val.u8[0] : 0u;
                const int64_t fdur_v = e_fdur ? e_fdur->val.i64[0] : 0LL;
                const int64_t expt_v = e_expt ? e_expt->val.i64[0] : 0LL;
                const int32_t siso_v = e_siso ? e_siso->val.i32[0] : 0;
                const float fdist_v = e_fdist ? e_fdist->val.f32[0] : 0.0f;
                float wbg_v[4]{};
                if (e_wbg && e_wbg->count >= 4u) {
                    memcpy(wbg_v, e_wbg->val.f32, sizeof(wbg_v));
                }
                pthread_mutex_unlock(&rm->mu);

                pthread_mutex_lock(&g_stat_lock);
                g_meta_stats.req_settings_update_calls++;
                if (e_ccm) {
                    g_meta_stats.last_meta_cc_mode = ccm_v;
                    g_w42p1_last_req_cc_mode = ccm_v;
                }
                if (e_shm) {
                    g_meta_stats.last_meta_shading_mode = shm_v;
                    g_w42p1_last_req_shading_mode = shm_v;
                }
                if (e_scm) {
                    g_w42p1_last_req_scene_mode = scm_v;
                }
                if (e_vst) {
                    g_r3p2_last_req_vstab = vst_v;
                }
                if (e_awb) {
                    g_meta_stats.last_meta_awb_mode = awb_v;
                    g_w38r4_stats.last_awb_mode = static_cast<uint8_t>(awb_v);
                }
                if (e_af) {
                    g_meta_stats.last_meta_af_mode = af_v;
                    g_w38r4_stats.last_af_mode = static_cast<uint8_t>(af_v);
                }
                if (e_ae_m) g_w38r4_stats.last_ae_mode = aem_v;
                if (e_nr_m) g_w38r4_stats.last_nr_mode = nrm_v;
                if (e_fdur) g_w38r4_stats.last_frame_duration_ns = fdur_v;
                if (e_expt) g_w38r4_stats.last_exp_time_ns = expt_v;
                if (e_siso) g_w38r4_stats.last_sensor_iso = siso_v;
                if (e_fdist) g_w38r4_stats.last_focus_distance = fdist_v;
                if (e_wbg && e_wbg->count >= 4u) {
                    memcpy(g_w38r4_stats.last_wb_gains, wbg_v, sizeof(wbg_v));
                }
                if (e_int) g_meta_stats.last_meta_capture_intent = int_v;
                if (trig_v == 1u) g_meta_stats.af_trigger_start_seen++;
                if (aepre_v == 1u) g_meta_stats.ae_precapture_start_seen++;
                if (e_evc) g_meta_stats.last_ae_exp_comp = evc_v;
                if (e_flm) g_meta_stats.last_flash_mode = flm_v;
                if (e_fps) {
                    g_meta_stats.last_fps_min = fmin_v;
                    g_meta_stats.last_fps_max = fmax_v;
                }
                pthread_mutex_unlock(&g_stat_lock);
            }
        }
        if (rq.outputBuffers.begin && rq.outputBuffers.end > rq.outputBuffers.begin) {
            const MicamStreamBuffer &ob = rq.outputBuffers.begin[0];
            if (ob.acquireFence >= 0) {
                close(ob.acquireFence);
            }
        }
    }

    if (strcmp(mode, "notify_error") == 0) {
        const MicamCaptureRequest &req = reqs->begin[0];
        MicamNotifyMsg msg{};
        msg.type = 1; /* ERROR */
        msg.frameNumber = req.frameNumber;
        msg.errorStreamId = 0;
        msg.arg0 = 0;
        msg.arg1 = -EIO;
        Os4Vec<MicamNotifyMsg> nvec{&msg, &msg + 1, &msg + 1};
        if (cb_vtbl && cb_vtbl[3]) {
            reinterpret_cast<CbNotifyFn>(cb_vtbl[3])(s->cb_sp.ptr, &nvec);
        }
        dec_inflight_stats(n_reqs);
        return 0;
    }

    /* W42-CAM targeted fault injection:
     *   1) Stall 0-FPS if single-stream session was configured with unsupported vendor opMode (except 0x9002 SAT when allowed)
     *   2) Deterministic CAMERA3_MSG_ERROR_DEVICE (ecode=1) countdown (reproduces ~1s stream drop)
     *   3) Deterministic callback drop countdown (reproduces transient recovery timeout -> hold-last-frame) */
    {
        bool do_stall_vop = false;
        bool do_err_device = false;
        uint32_t do_err_req_count = 0u;
        bool do_drop_to = false;
        pthread_mutex_lock(&g_stat_lock);
        const uint32_t smask = __atomic_load_n(&g_mock_stall_op_mask_atomic, __ATOMIC_ACQUIRE);
        const int32_t cur_op = g_w38r4_stats.last_cfg_op_mode;
        const bool masked_stall =
            ((smask & 0x1u) != 0u && (cur_op == 0x0001 || cur_op == 0x800D)) ||
            ((smask & 0x2u) != 0u && cur_op == 0x8004) ||
            ((smask & 0x4u) != 0u && cur_op == 0) ||
            ((smask & 0x8u) != 0u && cur_op == 0x9002) ||
            ((smask & 0x10u) != 0u && cur_op == 0x0001);
        const bool is_allowed_sat_op = (cur_op == 0x9002);
        if (masked_stall || (g_w42_stall_vendor_op != 0 && cur_op != 0 && !is_allowed_sat_op)) {
            do_stall_vop = true;
        } else if (g_w42_err_dev_countdown > 0u) {
            --g_w42_err_dev_countdown;
            if (g_w42_err_dev_countdown == 0u) {
                do_err_device = true;
            }
        } else if (g_w42p1_err_req_burst > 0u) {
            do_err_req_count = (g_w42p1_err_req_burst >= n_reqs) ? n_reqs : g_w42p1_err_req_burst;
            g_w42p1_err_req_burst -= do_err_req_count;
        } else if (g_w42_drop_to_countdown > 0u) {
            if (g_w42_drop_to_countdown >= n_reqs) {
                g_w42_drop_to_countdown -= n_reqs;
            } else {
                g_w42_drop_to_countdown = 0u;
            }
            do_drop_to = true;
        }
        pthread_mutex_unlock(&g_stat_lock);

        if (do_stall_vop || do_drop_to) {
            dec_inflight_stats(n_reqs);
            return 0;
        }
        if (do_err_req_count > 0u) {
            for (uint32_t ei = 0u; ei < do_err_req_count; ++ei) {
                const MicamCaptureRequest &req = reqs->begin[ei];
                MicamNotifyMsg msg{};
                msg.type = 1; /* ERROR */
                msg.frameNumber = req.frameNumber;
                msg.errorStreamId = 0;
                msg.arg0 = 0;
                msg.arg1 = 2; /* CAMERA3_MSG_ERROR_REQUEST */
                Os4Vec<MicamNotifyMsg> nvec{&msg, &msg + 1, &msg + 1};
                if (cb_vtbl && cb_vtbl[3]) {
                    reinterpret_cast<CbNotifyFn>(cb_vtbl[3])(s->cb_sp.ptr, &nvec);
                }
            }
            dec_inflight_stats(n_reqs);
            return 0;
        }
        if (do_err_device) {
            const MicamCaptureRequest &req = reqs->begin[0];
            MicamNotifyMsg msg{};
            msg.type = 1; /* ERROR */
            msg.frameNumber = req.frameNumber;
            msg.errorStreamId = 0;
            msg.arg0 = 0;
            msg.arg1 = 1; /* CAMERA3_MSG_ERROR_DEVICE */
            Os4Vec<MicamNotifyMsg> nvec{&msg, &msg + 1, &msg + 1};
            if (cb_vtbl && cb_vtbl[3]) {
                reinterpret_cast<CbNotifyFn>(cb_vtbl[3])(s->cb_sp.ptr, &nvec);
            }
            dec_inflight_stats(n_reqs);
            return 0;
        }
    }

    /* Post-W48: OV32B (cam=1) supports up to 3840x2160@60fps with 256B DMA row-stride;
     * still drops on >3840 or >60fps or explicit fault injection env vars. */
    if (s->override_fmt == 32) {
        const char *rto = getenv("DIJUN_MOCK_RAW16_TIMEOUT");
        if (rto && strcmp(rto, "1") == 0) {
            dec_inflight_stats(n_reqs);
            return 0;
        }
        const char *rbe = getenv("DIJUN_MOCK_RAW16_BUF_ERR");
        if (rbe && strcmp(rbe, "1") == 0) {
            void **cb_vtbl = s->cb_sp.ptr ? *reinterpret_cast<void ***>(s->cb_sp.ptr) : nullptr;
            for (uint32_t ri = 0u; ri < n_reqs; ++ri) {
                const MicamCaptureRequest &rq = reqs->begin[ri];
                MicamStreamBuffer ob{};
                ob.streamId = 0;
                if (rq.outputBuffers.begin && rq.outputBuffers.end > rq.outputBuffers.begin) {
                    ob = rq.outputBuffers.begin[0];
                }
                ob.status = 1u; /* CAMERA3_BUFFER_STATUS_ERROR */
                ob.acquireFence = -1;
                ob.releaseFence = -1;
                MicamCaptureResult res{};
                res.frameNumber = rq.frameNumber;
                res.outputBuffers.begin = &ob;
                res.outputBuffers.end = &ob + 1;
                res.outputBuffers.end_cap = &ob + 1;
                res.partialResult = 1u;
                Os4Vec<MicamCaptureResult> rvec{&res, &res + 1, &res + 1};
                if (cb_vtbl && cb_vtbl[2]) {
                    reinterpret_cast<CbResultFn>(cb_vtbl[2])(s->cb_sp.ptr, &rvec);
                }
            }
            dec_inflight_stats(n_reqs);
            return 0;
        }
        const char *rre = getenv("DIJUN_MOCK_RAW16_REQ_ERR");
        const char *rde = getenv("DIJUN_MOCK_RAW16_DEV_ERR");
        if ((rre && strcmp(rre, "1") == 0) || (rde && strcmp(rde, "1") == 0)) {
            const int32_t ecode = (rde && strcmp(rde, "1") == 0) ? 1 : 2;
            void **cb_vtbl = s->cb_sp.ptr ? *reinterpret_cast<void ***>(s->cb_sp.ptr) : nullptr;
            for (uint32_t ri = 0u; ri < n_reqs; ++ri) {
                const MicamCaptureRequest &rq = reqs->begin[ri];
                MicamNotifyMsg nm{};
                nm.type = 1; /* CAMERA3_MSG_ERROR */
                nm.frameNumber = rq.frameNumber;
                nm.errorStreamId = 0;
                nm.arg0 = 0;
                nm.arg1 = ecode;
                Os4Vec<MicamNotifyMsg> nvec{&nm, &nm + 1, &nm + 1};
                if (cb_vtbl && cb_vtbl[3]) {
                    reinterpret_cast<CbNotifyFn>(cb_vtbl[3])(s->cb_sp.ptr, &nvec);
                }
            }
            dec_inflight_stats(n_reqs);
            return 0;
        }
    }
    if (s->cam_id == 1) {
        const char *enf_ov32b = getenv("DIJUN_MOCK_ENFORCE_OV32B_LIMITS");
        const char *to_4160 = getenv("DIJUN_MOCK_FORCE_CAM1_4160_TIMEOUT");
        const char *to_all = getenv("DIJUN_MOCK_FORCE_CAM1_ALL_TIMEOUT");
        bool drop_no_cb = false;
        if (to_all && strcmp(to_all, "1") == 0) {
            drop_no_cb = true;
        } else if (to_4160 && strcmp(to_4160, "1") == 0 && s->width == 4160u) {
            drop_no_cb = true;
        } else if (enf_ov32b && strcmp(enf_ov32b, "1") == 0) {
            int32_t cur_fmax = 0;
            pthread_mutex_lock(&g_stat_lock);
            cur_fmax = g_meta_stats.last_fps_max;
            pthread_mutex_unlock(&g_stat_lock);
            const char *allow120 = getenv("DIJUN_MOCK_ALLOW_FRONT_120");
            const int32_t max_ok = (allow120 && strcmp(allow120, "1") == 0 && s->width <= 1920u && s->height <= 1080u) ? 120 : 60;
            if (s->width > 3840u || s->height > 2160u || cur_fmax > max_ok) {
                drop_no_cb = true;
            }
        }
        {
            int32_t cur_op = 0;
            int32_t cur_fmax = 0;
            pthread_mutex_lock(&g_stat_lock);
            cur_op = g_w38r4_stats.last_cfg_op_mode;
            cur_fmax = g_meta_stats.last_fps_max;
            pthread_mutex_unlock(&g_stat_lock);
            const char *st_op = getenv("DIJUN_MOCK_STALL_FRONT_OP_NONZERO");
            const char *st_4k = getenv("DIJUN_MOCK_STALL_FRONT_4K");
            const char *st_hi = getenv("DIJUN_MOCK_STALL_FRONT_HIGHFPS");
            if (st_op && strcmp(st_op, "1") == 0 && cur_op != 0) drop_no_cb = true;
            if (st_4k && strcmp(st_4k, "1") == 0 && s->width == 3840u && s->height == 2160u) drop_no_cb = true;
            if (st_hi && strcmp(st_hi, "1") == 0 && (s->width > 1920u || cur_fmax > 30)) drop_no_cb = true;
        }
        if (drop_no_cb) {
            dec_inflight_stats(n_reqs);
            return 0; /* No processCaptureResult callback -> triggers wait_capture_result -110 */
        }
    }

    auto populate_flash_ae_sim = [&](PendingMockReq &slot) {
        if (strcmp(mode, "flash_ae_sim") != 0) {
            slot.flash_ae_sim = false;
            return;
        }
        slot.flash_ae_sim = true;
        const bool led_on = mock_sysfs_led_is_lit();
        const bool scene_bright = (__atomic_load_n(&g_mock_scene_bright_atomic, __ATOMIC_ACQUIRE) != 0);
        slot.led_on_at_submit = led_on;
        if (!led_on) {
            s->post_led_counter = 0u;
            slot.post_led_step = 0u;
            if (scene_bright) {
                /* 50Hz indoor daylight: 1/50s = 20000 us @ ISO 180 -> NORMAL light, CONVERGED */
                slot.sim_exp_us = 20000;
                slot.sim_iso = 180;
                slot.sim_ae_state = 2u;
            } else {
                /* Dark scene: 1/30s = 33333 us @ ISO 1200 -> FLASH_REQUIRED (4) */
                slot.sim_exp_us = 33333;
                slot.sim_iso = 1200;
                slot.sim_ae_state = 4u;
            }
        } else {
            const uint32_t step = s->post_led_counter++;
            slot.post_led_step = step;
            if (step == 0u) {
                slot.sim_exp_us = 22000;
                slot.sim_iso = 650;
                slot.sim_ae_state = 5u; /* PRECAPTURE */
            } else if (step == 1u) {
                slot.sim_exp_us = 11000;
                slot.sim_iso = 280;
                slot.sim_ae_state = 1u; /* SEARCHING */
            } else {
                /* Converged under <=500mA flash + -2 EV bias: 6200 us @ ISO 120 */
                slot.sim_exp_us = 6200;
                slot.sim_iso = 120;
                slot.sim_ae_state = 2u; /* CONVERGED */
            }
        }
    };

    const int32_t async_ms = get_async_pipeline_ms();
    if (async_ms > 0 && strcmp(mode, "buffer_mgmt") != 0) {
        pthread_mutex_lock(&s->q_lock);
        if (!s->worker_started && !s->stop_worker) {
            if (pthread_create(&s->worker, nullptr, mock_async_worker_fn, s) == 0) {
                s->worker_started = true;
            }
        }
        uint32_t queued = 0u;
        for (uint32_t ri = 0; ri < n_reqs; ++ri) {
            const MicamCaptureRequest &req = reqs->begin[ri];
            if (!req.outputBuffers.begin || req.outputBuffers.end <= req.outputBuffers.begin) {
                continue;
            }
            const MicamStreamBuffer &ob = req.outputBuffers.begin[0];
            const auto *ph = ob.buffer
                                 ? static_cast<const struct dijun_xring_private_handle *>(*ob.buffer)
                                 : nullptr;
            if (!ph || ph->share_fd < 0) {
                continue;
            }
            if (s->q_count < 64u) {
                const size_t tail = (s->q_head + s->q_count) % 64u;
                PendingMockReq &slot = s->q_ring[tail];
                slot.frame_num = req.frameNumber;
                slot.ob = ob;
                slot.ph = ph;
                slot.write_zero_only = (strcmp(mode, "zero_frame") == 0);
                populate_flash_ae_sim(slot);
                ++s->q_count;
                ++queued;
            }
        }
        pthread_cond_signal(&s->q_cond);
        pthread_mutex_unlock(&s->q_lock);
        if (queued < n_reqs) {
            dec_inflight_stats(n_reqs - queued);
        }
        return 0;
    }

    for (uint32_t ri = 0; ri < n_reqs; ++ri) {
        const MicamCaptureRequest &req = reqs->begin[ri];
        MicamStreamBuffer active_ob{};
        bool use_dyn_buf = false;
        const bool hbm_mode = (strcmp(mode, "buffer_mgmt") == 0);
        const bool hbm_want3 = (strcmp(mode, "buffer_mgmt_want3") == 0);
        if ((hbm_mode || hbm_want3) && cb_vtbl && cb_vtbl[4]) {
            MicamBufferRequest breq{0, hbm_want3 ? 3u : 1u};
            Os4Vec<MicamBufferRequest> rvec{&breq, &breq + 1, &breq + 1};
            FakeFuncState fstate{};
            fstate.vptr = g_fake_func_vtbl;
            fstate.got_status = -1;
            Os4StdFuncRaw cb_fn{};
            cb_fn.f_ptr = &fstate;

            pthread_mutex_lock(&g_stat_lock);
            g_stats.req_buf_cb_calls++;
            pthread_mutex_unlock(&g_stat_lock);

            reinterpret_cast<CbReqBufsFn>(cb_vtbl[4])(s->cb_sp.ptr, &rvec, &cb_fn);
            if (hbm_want3 && (fstate.got_status != 0 || fstate.got_count < 3u)) {
                dec_inflight_stats(n_reqs - ri);
                return -ENOSPC;
            }
            if (fstate.has_buf) {
                active_ob = fstate.got_buf;
                use_dyn_buf = true;
                if (fstate.got_count > 1u && cb_vtbl[5]) {
                    Os4Vec<MicamStreamBuffer> ret_v{
                        &fstate.got_bufs[1],
                        &fstate.got_bufs[fstate.got_count],
                        &fstate.got_bufs[fstate.got_count],
                    };
                    reinterpret_cast<CbRetBufsFn>(cb_vtbl[5])(s->cb_sp.ptr, &ret_v);
                }
            }
        }

        if (!use_dyn_buf) {
            if (!req.outputBuffers.begin || req.outputBuffers.end <= req.outputBuffers.begin) {
                dec_inflight_stats(n_reqs - ri);
                return -EINVAL;
            }
            active_ob = req.outputBuffers.begin[0];
        }

        const auto *ph = active_ob.buffer
                             ? static_cast<const struct dijun_xring_private_handle *>(*active_ob.buffer)
                             : nullptr;
        if (!ph || ph->share_fd < 0) {
            dec_inflight_stats(n_reqs - ri);
            return -EINVAL;
        }
        pthread_mutex_lock(&s->q_lock);
        s->last_rx_ph = ph;
        pthread_mutex_unlock(&s->q_lock);
        if (ph->attr_fd >= 0) {
            uint64_t attr_sz = 0ULL;
            memcpy(&attr_sz, reinterpret_cast<const uint8_t *>(ph) + 0xb0, sizeof(attr_sz));
            if (attr_sz < 0x10d24ULL) {
                dec_inflight_stats(n_reqs - ri);
                return -EINVAL;
            }
        }
        {
            pthread_mutex_lock(&g_stat_lock);
            g_r2t4_stats.last_rx_buf_fmt = ph->format;
            g_r2t4_stats.last_rx_buf_stride = ph->stride;
            g_r2t4_stats.last_rx_buf_size = ph->size;
            pthread_mutex_unlock(&g_stat_lock);
            const char *p010_strict = getenv("DIJUN_MOCK_P010_OVERRIDE_ZERO");
            if (s->req_fmt == 54 && p010_strict && strcmp(p010_strict, "1") == 0) {
                const uint32_t min_p010_stride = s->width * 2u;
                const uint64_t min_p010_bytes =
                    (static_cast<uint64_t>(ph->stride >= min_p010_stride ? ph->stride : min_p010_stride) *
                     static_cast<uint64_t>(s->height) * 3ULL) / 2ULL;
                if (ph->format != 54u || ph->stride < min_p010_stride || ph->size < min_p010_bytes) {
                    /* Reproduces exact OS4 silicon failure: wrong fmt=17 NV21 buffer on P010 stream
                     * produces 0 callbacks -> -110 timeout! */
                    pthread_mutex_lock(&g_stat_lock);
                    g_r2t4_stats.p010_mismatch_stalls++;
                    pthread_mutex_unlock(&g_stat_lock);
                    dec_inflight_stats(1u);
                    continue;
                }
                pthread_mutex_lock(&g_stat_lock);
                g_r2t4_stats.p010_valid_buf_reqs++;
                pthread_mutex_unlock(&g_stat_lock);
            }
        }

        PendingMockReq item{};
        item.frame_num = req.frameNumber;
        item.ob = active_ob;
        item.ph = ph;
        item.write_zero_only = (strcmp(mode, "zero_frame") == 0);
        populate_flash_ae_sim(item);
        const char *berr_mod_env = getenv("DIJUN_MOCK_INJECT_BUF_ERR_MOD");
        const long berr_mod = (berr_mod_env && berr_mod_env[0]) ? strtol(berr_mod_env, nullptr, 10) : 0L;
        if (berr_mod > 0L && (req.frameNumber % static_cast<uint32_t>(berr_mod)) == 0u) {
            const bool is_req_err = (((req.frameNumber / static_cast<uint32_t>(berr_mod)) & 1u) != 0u);
            MicamNotifyMsg nmsg{};
            nmsg.type = 1; /* ERROR */
            nmsg.frameNumber = req.frameNumber;
            nmsg.errorStreamId = 0;
            nmsg.arg0 = 0;
            nmsg.arg1 = is_req_err ? 2 /* ERROR_REQUEST */ : 4 /* ERROR_BUFFER */;
            Os4Vec<MicamNotifyMsg> nvec{&nmsg, &nmsg + 1, &nmsg + 1};
            if (cb_vtbl && cb_vtbl[3]) {
                reinterpret_cast<CbNotifyFn>(cb_vtbl[3])(s->cb_sp.ptr, &nvec);
            }
            /* Exact CamX failure signature: processCaptureResult with status=1 (BUFFER_STATUS_ERROR) and bufferId=0 */
            MicamStreamBuffer err_ob{};
            err_ob.streamId = 0;
            err_ob.buffer = nullptr;
            err_ob.bufferId = 0ULL;
            err_ob.status = 1u;
            err_ob.acquireFence = -1;
            err_ob.releaseFence = -1;
            MicamCaptureResult err_res{};
            err_res.frameNumber = req.frameNumber;
            err_res.outputBuffers.begin = &err_ob;
            err_res.outputBuffers.end = &err_ob + 1;
            err_res.outputBuffers.end_cap = &err_ob + 1;
            err_res.partialResult = 0u;
            Os4Vec<MicamCaptureResult> ervec{&err_res, &err_res + 1, &err_res + 1};
            if (cb_vtbl && cb_vtbl[2]) {
                reinterpret_cast<CbResultFn>(cb_vtbl[2])(s->cb_sp.ptr, &ervec);
            }
            pthread_mutex_lock(&g_stat_lock);
            if (is_req_err) g_w38r4_stats.injected_req_err_count++;
            else g_w38r4_stats.injected_buf_err_count++;
            pthread_mutex_unlock(&g_stat_lock);
            dec_inflight_stats(1u);
            continue;
        }
        const MicamStreamBuffer *ret_orig =
            (use_dyn_buf && req.outputBuffers.begin && req.outputBuffers.end > req.outputBuffers.begin)
                ? &req.outputBuffers.begin[0]
                : nullptr;
        dispatch_single_mock_result(s, item, ret_orig, use_dyn_buf);
        dec_inflight_stats(1u);
    }
    return 0;
}

int32_t sess_flush(void *self)
{
    auto *s = static_cast<MockSession *>(self);
    int emit_err2 = 0;
    uint32_t hang_ms = 0u;
    pthread_mutex_lock(&g_stat_lock);
    g_stats.flush_calls++;
    emit_err2 = g_w42p1_flush_emits_err2;
    if (g_w43_flush_hang_ms > 0u) {
        hang_ms = g_w43_flush_hang_ms;
        g_w43_flush_hang_ms = 0u;
    }
    pthread_mutex_unlock(&g_stat_lock);
    if (hang_ms == 0u) {
        const char *env_fh = getenv("DIJUN_MOCK_FLUSH_HANG_MS");
        if (!env_fh || !env_fh[0]) {
            env_fh = getenv("DIJUN_MOCK_TEARDOWN_DELAY_MS");
        }
        if (env_fh && env_fh[0]) {
            long v = strtol(env_fh, nullptr, 10);
            if (v > 0L && v <= 5000L) {
                hang_ms = static_cast<uint32_t>(v);
            }
        }
    }
    if (hang_ms > 0u) {
        uint32_t slept = 0u;
        while (slept < hang_ms) {
            usleep(5000);
            slept += 5u;
        }
    }
    if (emit_err2 && s && s->cb_sp.ptr) {
        void **cb_vtbl = *reinterpret_cast<void ***>(s->cb_sp.ptr);
        if (cb_vtbl && cb_vtbl[3]) {
            MicamNotifyMsg msg{};
            msg.type = 1;
            msg.frameNumber = 0u;
            msg.errorStreamId = 0;
            msg.arg1 = 2; /* ERROR_REQUEST during flush */
            Os4Vec<MicamNotifyMsg> nvec{&msg, &msg + 1, &msg + 1};
            reinterpret_cast<CbNotifyFn>(cb_vtbl[3])(s->cb_sp.ptr, &nvec);
        }
    }
    return 0;
}

int32_t sess_close(void *self)
{
    auto *s = static_cast<MockSession *>(self);
    pthread_mutex_lock(&g_stat_lock);
    g_stats.close_calls++;
    pthread_mutex_unlock(&g_stat_lock);
    if (s && !s->closed) {
        s->closed = true;
        __atomic_store_n(&s->closing, 1, __ATOMIC_RELEASE);
        pthread_mutex_lock(&s->q_lock);
        s->stop_worker = true;
        const struct dijun_xring_private_handle *check_ph = s->last_rx_ph;
        s->last_rx_ph = nullptr;
        pthread_cond_broadcast(&s->q_cond);
        pthread_mutex_unlock(&s->q_lock);
        const char *chk_alive = getenv("DIJUN_MOCK_VERIFY_BUF_ALIVE_ON_CLOSE");
        if (check_ph && chk_alive && strcmp(chk_alive, "1") == 0) {
            /* Simulates real OS4 librcam/XRISP touching queued private_handle_t buffers
             * inside Close() after a slow Flush(). Premature FreeBufferSlotsLocked() on
             * teardown timeout triggers immediate ASan heap-use-after-free or EBADF here! */
            const int sfd = check_ph->share_fd;
            const uint32_t fmt = check_ph->format;
            struct stat st{};
            const bool alive = (sfd >= 0 && fmt != 0u && fstat(sfd, &st) == 0 && st.st_size > 0);
            pthread_mutex_lock(&g_stat_lock);
            g_r2t4_stats.close_buf_alive_checks++;
            if (!alive) {
                g_r2t4_stats.close_buf_alive_failures++;
            }
            pthread_mutex_unlock(&g_stat_lock);
        }
        if (s->worker_started) {
            pthread_join(s->worker, nullptr);
            s->worker_started = false;
        }
        rel_shared_ref(s->cb_sp.cntrl);
        s->cb_sp = Os4SharedPtr{};
        if (s->cam_id >= 0 && s->cam_id < 16) {
            pthread_mutex_lock(&g_stat_lock);
            if (g_active_cam_sessions[s->cam_id] > 0u) {
                g_active_cam_sessions[s->cam_id]--;
            }
            pthread_mutex_unlock(&g_stat_lock);
        }
    }
    return 0;
}

void destroy_session(void *p)
{
    auto *s = static_cast<MockSession *>(p);
    if (s) {
        sess_close(s);
        pthread_cond_destroy(&s->q_cond);
        pthread_mutex_destroy(&s->q_lock);
        free(s);
    }
}

void *g_session_vtbl[7] = {
    reinterpret_cast<void *>(sess_d1),
    reinterpret_cast<void *>(sess_d0),
    reinterpret_cast<void *>(sess_construct_default), /* [2] */
    reinterpret_cast<void *>(sess_configure_streams), /* [3] */
    reinterpret_cast<void *>(sess_process_capture_req), /* [4] */
    reinterpret_cast<void *>(sess_flush), /* [5] */
    reinterpret_cast<void *>(sess_close), /* [6] */
};

/* ---------------- Mock Device ---------------- */
struct MockDevice {
    void **vptr;
    int32_t cam_id;
};

void dev_d1(void *) {}
void dev_d0(void *) {}

int32_t dev_get_characteristics(void *self, Os4SharedPtr *out_meta)
{
    (void)self;
    if (out_meta) {
        void *dummy = calloc(1, 32);
        *out_meta = make_box_sp(dummy, free);
    }
    return 0;
}

int32_t dev_open(void *self, const Os4SharedPtr *cb, Os4SharedPtr *out_sess)
{
    auto *d = static_cast<MockDevice *>(self);
    bool fail_transient_open = false;
    pthread_mutex_lock(&g_stat_lock);
    g_stats.dev_open_calls++;
    g_stats.last_cam_id = d ? d->cam_id : -1;
    if (d && g_w43_fail_next_open_count > 0u && d->cam_id == g_w43_fail_next_open_cam_id) {
        g_w43_fail_next_open_count--;
        fail_transient_open = true;
    }
    pthread_mutex_unlock(&g_stat_lock);

    if (!d || !cb || !cb->ptr || !out_sess) return -EINVAL;
    if (fail_transient_open) {
        return -EBUSY;
    }
    if (d->cam_id == 3) {
        const char *fail3 = getenv("DIJUN_MOCK_FAIL_CAM3_OPEN");
        if (fail3 && strcmp(fail3, "1") == 0) {
            return -ENODEV;
        }
    }
    if (d->cam_id == 2) {
        const char *fail2 = getenv("DIJUN_MOCK_FAIL_CAM2_OPEN");
        if (fail2 && strcmp(fail2, "1") == 0) {
            return -ENODEV;
        }
    }
    auto *s = static_cast<MockSession *>(calloc(1, sizeof(MockSession)));
    if (!s) return -ENOMEM;
    if (d->cam_id >= 0 && d->cam_id < 16) {
        bool trap_collision = false;
        pthread_mutex_lock(&g_stat_lock);
        if (g_active_cam_sessions[d->cam_id] > 0u) {
            g_r2t4_stats.concurrent_open_collisions++;
            const char *trap_env = getenv("DIJUN_MOCK_TRAP_CONCURRENT_OPEN");
            if (trap_env && strcmp(trap_env, "1") == 0) {
                trap_collision = true;
            }
        }
        if (!trap_collision) {
            g_active_cam_sessions[d->cam_id]++;
            if (g_active_cam_sessions[d->cam_id] > g_r2t4_stats.active_sessions_peak) {
                g_r2t4_stats.active_sessions_peak = g_active_cam_sessions[d->cam_id];
            }
        }
        pthread_mutex_unlock(&g_stat_lock);
        if (trap_collision) {
            free(s);
            return -EFAULT; /* Trapped concurrent open while prior Flush/Close active (simulates RCam::EdrImpl crash) */
        }
    }
    s->vptr = g_session_vtbl;
    s->cam_id = d->cam_id;
    s->cb_sp = *cb;
    pthread_mutex_init(&s->q_lock, nullptr);
    pthread_cond_init(&s->q_cond, nullptr);
    add_shared_ref(s->cb_sp.cntrl);
    *out_sess = make_box_sp(s, destroy_session);
    return 0;
}

void *g_device_vtbl[6] = {
    reinterpret_cast<void *>(dev_d1),
    reinterpret_cast<void *>(dev_d0),
    nullptr,
    reinterpret_cast<void *>(dev_get_characteristics), /* [3] */
    nullptr,
    reinterpret_cast<void *>(dev_open), /* [5] */
};

/* ---------------- Mock Provider ---------------- */
struct MockProvider {
    void **vptr;
};

int g_mock_xrisp_fd = -1;

void close_mock_xrisp_fd_locked()
{
    if (g_mock_xrisp_fd >= 0) {
        (void)flock(g_mock_xrisp_fd, LOCK_UN);
        close(g_mock_xrisp_fd);
        g_mock_xrisp_fd = -1;
    }
}

void prov_d1(void *)
{
    pthread_mutex_lock(&g_stat_lock);
    close_mock_xrisp_fd_locked();
    pthread_mutex_unlock(&g_stat_lock);
}

void prov_d0(void *)
{
    pthread_mutex_lock(&g_stat_lock);
    close_mock_xrisp_fd_locked();
    pthread_mutex_unlock(&g_stat_lock);
}

int32_t prov_get_cam_ids(void *self, Os4Vec<int32_t> *out_ids)
{
    (void)self;
    maybe_delay_once();
    const char *mode = get_mode();
    if (strcmp(mode, "abort_in_get_ids") == 0) {
        abort();
    }
    pthread_mutex_lock(&g_stat_lock);
    g_stats.get_cam_ids_calls++;
    pthread_mutex_unlock(&g_stat_lock);

    if (!out_ids) return -EINVAL;
    if (strcmp(mode, "zero_cameras") == 0) {
        out_ids->begin = nullptr;
        out_ids->end = nullptr;
        out_ids->end_cap = nullptr;
        return 0;
    }
    auto *ids = static_cast<int32_t *>(::operator new(4 * sizeof(int32_t)));
    ids[0] = 0;
    ids[1] = 1;
    ids[2] = 2;
    ids[3] = 3;
    out_ids->begin = ids;
    out_ids->end = ids + 4;
    out_ids->end_cap = ids + 4;
    return 0;
}

int32_t prov_get_device_interface(void *self, int32_t cam_id, Os4SharedPtr *out_dev)
{
    (void)self;
    pthread_mutex_lock(&g_stat_lock);
    g_stats.get_dev_iface_calls++;
    pthread_mutex_unlock(&g_stat_lock);

    if (!out_dev || cam_id < 0 || cam_id > 3) return -ENODEV;
    auto *d = static_cast<MockDevice *>(calloc(1, sizeof(MockDevice)));
    d->vptr = g_device_vtbl;
    d->cam_id = cam_id;
    *out_dev = make_box_sp(d, free);
    return 0;
}

void *g_provider_vtbl[6] = {
    reinterpret_cast<void *>(prov_d1),
    reinterpret_cast<void *>(prov_d0),
    nullptr,
    nullptr,
    reinterpret_cast<void *>(prov_get_cam_ids), /* [4] */
    reinterpret_cast<void *>(prov_get_device_interface), /* [5] */
};

MockProvider g_provider_instance{g_provider_vtbl};

} // namespace

extern "C" {

void dijun_mock_rcam_set_allow_sat(int allow)
{
    __atomic_store_n(&g_allow_sat_0x9002, allow ? 1 : 0, __ATOMIC_RELEASE);
}

void dijun_mock_w42_set_fault_plan(uint32_t err_dev_remaining, uint32_t drop_to_remaining, int stall_vendor_op)
{
    pthread_mutex_lock(&g_stat_lock);
    g_w42_err_dev_countdown = err_dev_remaining;
    g_w42_drop_to_countdown = drop_to_remaining;
    g_w42_stall_vendor_op = stall_vendor_op;
    pthread_mutex_unlock(&g_stat_lock);
}

void dijun_mock_w43_set_faults(uint32_t flush_hang_ms, int32_t fail_open_cam_id, uint32_t fail_open_count)
{
    pthread_mutex_lock(&g_stat_lock);
    g_w43_flush_hang_ms = flush_hang_ms;
    g_w43_fail_next_open_cam_id = fail_open_cam_id;
    g_w43_fail_next_open_count = fail_open_count;
    pthread_mutex_unlock(&g_stat_lock);
}

void dijun_mock_w42p1_set_plan(
    uint32_t err_req_burst,
    int custom_uv_enable,
    uint8_t custom_u,
    uint8_t custom_v,
    int flush_emits_err2)
{
    pthread_mutex_lock(&g_stat_lock);
    g_w42p1_err_req_burst = err_req_burst;
    g_w42p1_custom_uv_enable = custom_uv_enable;
    g_w42p1_custom_u = custom_u;
    g_w42p1_custom_v = custom_v;
    g_w42p1_flush_emits_err2 = flush_emits_err2;
    pthread_mutex_unlock(&g_stat_lock);
}

void dijun_mock_w42p1_get_checks(
    uint32_t *out_cc_mode,
    uint32_t *out_shading_mode,
    uint32_t *out_scene_mode,
    uint32_t *out_awb_mode,
    uint32_t *out_intent,
    uint32_t *out_cfg_calls,
    uint32_t *out_flush_calls,
    int32_t *out_tmpl)
{
    pthread_mutex_lock(&g_stat_lock);
    if (out_cc_mode) *out_cc_mode = g_w42p1_last_req_cc_mode;
    if (out_shading_mode) *out_shading_mode = g_w42p1_last_req_shading_mode;
    if (out_scene_mode) *out_scene_mode = g_w42p1_last_req_scene_mode;
    if (out_awb_mode) *out_awb_mode = g_meta_stats.last_meta_awb_mode;
    if (out_intent) *out_intent = g_meta_stats.last_meta_capture_intent;
    if (out_cfg_calls) *out_cfg_calls = g_stats.config_streams_calls;
    if (out_flush_calls) *out_flush_calls = g_stats.flush_calls;
    if (out_tmpl) *out_tmpl = g_w38r4_stats.last_construct_template;
    pthread_mutex_unlock(&g_stat_lock);
}

void *getRciCameraProviderInstance(void)
{
    const char *mode = get_mode();
    if (strcmp(mode, "abort_in_provider") == 0) {
        /* Emulate OS4 librcam_rci_module.so RciModule.cpp:476 unconditional abort() */
        static const char kMsg[] = "RciModule.cpp:476 GetInstance():RciModule initialize failed (injected SIGABRT)\n";
        (void)write(STDERR_FILENO, kMsg, sizeof(kMsg) - 1u);
        abort();
    }
    if (strcmp(mode, "segv_in_provider") == 0) {
        /* Emulate deterministic SIGSEGV inside getRciCameraProviderInstance() using a PROT_NONE page */
        void *guard = mmap(nullptr, 4096u, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        volatile uint8_t *fault_p =
            (guard != MAP_FAILED)
                ? reinterpret_cast<volatile uint8_t *>(reinterpret_cast<uintptr_t>(guard) + 0x40u)
                : reinterpret_cast<volatile uint8_t *>(static_cast<uintptr_t>(0x1040u));
        *fault_p = 0x5au;
        return nullptr;
    }
    if (strcmp(mode, "null_provider") == 0) {
        return nullptr;
    }
    unsigned long call_seq = 0UL;
    const char *seq_file = getenv("DIJUN_MOCK_CALL_SEQ_FILE");
    if (seq_file && seq_file[0]) {
        int sfd = open(seq_file, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
        if (sfd >= 0) {
            (void)flock(sfd, LOCK_EX);
            char sbuf[32]{};
            ssize_t nr = pread(sfd, sbuf, sizeof(sbuf) - 1u, 0);
            if (nr > 0) {
                sbuf[nr] = '\0';
                call_seq = strtoul(sbuf, nullptr, 10);
            }
            ++call_seq;
            char wbuf[32]{};
            int wn = snprintf(wbuf, sizeof(wbuf), "%lu\n", call_seq);
            if (wn > 0) {
                (void)ftruncate(sfd, 0);
                (void)pwrite(sfd, wbuf, static_cast<size_t>(wn), 0);
            }
            (void)flock(sfd, LOCK_UN);
            close(sfd);
        }
    }
    const char *fail_until_str = getenv("DIJUN_MOCK_FAIL_UNTIL_CALL");
    if (fail_until_str && fail_until_str[0] && call_seq > 0UL) {
        unsigned long fail_until = strtoul(fail_until_str, nullptr, 10);
        if (call_seq <= fail_until) {
            return nullptr;
        }
    }
    const char *abort_flag_file = getenv("DIJUN_MOCK_ABORT_WHILE_FILE_EXISTS");
    if (abort_flag_file && abort_flag_file[0] && access(abort_flag_file, F_OK) == 0) {
        static const char kAbortMsg[] = "RciModule.cpp:476 GetInstance(): injected file-gated SIGABRT\n";
        (void)write(STDERR_FILENO, kAbortMsg, sizeof(kAbortMsg) - 1u);
        abort();
    }
    const char *fail_flag_file = getenv("DIJUN_MOCK_FAIL_WHILE_FILE_EXISTS");
    if (fail_flag_file && fail_flag_file[0] && access(fail_flag_file, F_OK) == 0) {
        return nullptr;
    }
    int block_ms = 0;
    const char *pf_blk = getenv("DIJUN_MOCK_PREFLIGHT_BLOCK_MS");
    const char *main_blk = getenv("DIJUN_MOCK_MAIN_INIT_BLOCK_MS");
    if (call_seq > 0UL && (pf_blk || main_blk)) {
        const char *chosen = ((call_seq % 2UL) == 1UL) ? pf_blk : main_blk;
        if (chosen && chosen[0]) {
            block_ms = atoi(chosen);
        }
    } else {
        const char *block_ms_str = getenv("DIJUN_MOCK_PROVIDER_BLOCK_MS");
        if (block_ms_str && block_ms_str[0]) {
            block_ms = atoi(block_ms_str);
        }
    }
    if (block_ms > 0 && block_ms <= 30000) {
        int waited = 0;
        while (waited < block_ms) {
            usleep(10000);
            waited += 10;
        }
    }
    const char *xrisp_lock_path = getenv("DIJUN_MOCK_XRISP_LOCK_FILE");
    const char *sticky_env = getenv("DIJUN_MOCK_RCAM_STICKY_SINGLETON");
    if (sticky_env && strcmp(sticky_env, "1") == 0) {
        pthread_mutex_lock(&g_stat_lock);
        if (!g_sticky_singleton_inited) {
            /* Pin DSO with RTLD_NODELETE so dlclose() genuinely never unloads globals! */
            Dl_info dli{};
            if (dladdr(reinterpret_cast<void *>(&getRciCameraProviderInstance), &dli) != 0 && dli.dli_fname) {
                (void)dlopen(dli.dli_fname, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
            }
            if (xrisp_lock_path && xrisp_lock_path[0]) {
                int xfd = open(xrisp_lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0664);
                if (xfd < 0) {
                    pthread_mutex_unlock(&g_stat_lock);
                    return nullptr;
                }
                if (flock(xfd, LOCK_EX | LOCK_NB) != 0) {
                    close(xfd);
                    pthread_mutex_unlock(&g_stat_lock);
                    errno = EBUSY;
                    return nullptr;
                }
                g_sticky_video0_fd = xfd;
            }
            g_sticky_singleton_inited = 1;
        }
        pthread_mutex_unlock(&g_stat_lock);
        return &g_provider_instance;
    }
    if (xrisp_lock_path && xrisp_lock_path[0]) {
        pthread_mutex_lock(&g_stat_lock);
        if (g_mock_xrisp_fd < 0) {
            int xfd = open(xrisp_lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0664);
            if (xfd < 0) {
                pthread_mutex_unlock(&g_stat_lock);
                return nullptr;
            }
            if (flock(xfd, LOCK_EX | LOCK_NB) != 0) {
                close(xfd);
                pthread_mutex_unlock(&g_stat_lock);
                errno = EBUSY;
                return nullptr; /* Simulates kernel xrisp_cdm_open atomic_cmpxchg EBUSY! */
            }
            g_mock_xrisp_fd = xfd;
        }
        pthread_mutex_unlock(&g_stat_lock);
    }
    return &g_provider_instance;
}

int32_t AIMapper_loadIMapper(void **out_mapper)
{
    if (!out_mapper) return -EINVAL;
    *out_mapper = &g_mock_aimapper_v5;
    return 0;
}

int native_handle_close(void *h)
{
    auto *ph = static_cast<struct dijun_xring_private_handle *>(h);
    if (!ph) return -EINVAL;
    if (ph->share_fd >= 0) {
        close(ph->share_fd);
        ph->share_fd = -1;
    }
    if (ph->attr_fd >= 0) {
        close(ph->attr_fd);
        ph->attr_fd = -1;
    }
    return 0;
}

int native_handle_delete(void *h)
{
    free(h);
    return 0;
}

void dijun_mock_rcam_reset_stats(void)
{
    pthread_mutex_lock(&g_stat_lock);
    memset(&g_stats, 0, sizeof(g_stats));
    memset(&g_meta_stats, 0, sizeof(g_meta_stats));
    memset(&g_w38r4_stats, 0, sizeof(g_w38r4_stats));
    g_awb_init_calls = 0u;
    g_ccm_preserved_calls = 0u;
    g_w43_flush_hang_ms = 0u;
    g_w43_fail_next_open_cam_id = -1;
    g_w43_fail_next_open_count = 0u;
    g_w49b_cold_unconverged_frames = 0u;
    g_w49b_last_cfg_stream_fmt = 0;
    g_w49b_last_cfg_dataspace = 0;
    g_w49b_last_cfg_hdr_profile = 0;
    g_w49b_warmup_skipped_count = 0u;
    g_r3p2_last_cfg_usage = 0ULL;
    g_r3p2_last_session_vstab = 0xFFu;
    g_r3p2_last_req_vstab = 0xFFu;
    pthread_mutex_unlock(&g_stat_lock);
    __atomic_store_n(&g_import_buf_calls, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&g_free_buf_calls, 0u, __ATOMIC_RELAXED);
}

void dijun_mock_rcam_get_w38r4_stats(MockW38R4Stats *out)
{
    if (!out) return;
    pthread_mutex_lock(&g_stat_lock);
    *out = g_w38r4_stats;
    pthread_mutex_unlock(&g_stat_lock);
}

void dijun_mock_rutils_set_aiawb(uint32_t val)
{
    __atomic_store_n(reinterpret_cast<uint32_t *>(g_mock_rutils_ctrl_mem.buf + 0xcb0u),
                     val, __ATOMIC_RELEASE);
}

uint32_t dijun_mock_rutils_get_aiawb(void)
{
    return __atomic_load_n(reinterpret_cast<uint32_t *>(g_mock_rutils_ctrl_mem.buf + 0xcb0u),
                           __ATOMIC_ACQUIRE);
}

void dijun_mock_get_awb_init_stats(uint32_t *awb_calls, uint32_t *ccm_preserved)
{
    pthread_mutex_lock(&g_stat_lock);
    if (awb_calls) *awb_calls = g_awb_init_calls;
    if (ccm_preserved) *ccm_preserved = g_ccm_preserved_calls;
    pthread_mutex_unlock(&g_stat_lock);
}

void dijun_mock_rcam_get_meta_stats(MockMetaStats *out)
{
    if (!out) return;
    pthread_mutex_lock(&g_stat_lock);
    *out = g_meta_stats;
    pthread_mutex_unlock(&g_stat_lock);
}

void dijun_mock_rcam_get_r3p2_hfr_stats(
    uint64_t *out_cfg_usage,
    int32_t *out_cfg_op,
    uint8_t *out_session_vstab,
    uint8_t *out_req_vstab,
    int32_t *out_tmpl,
    int32_t *out_fps_min,
    int32_t *out_fps_max)
{
    pthread_mutex_lock(&g_stat_lock);
    if (out_cfg_usage) *out_cfg_usage = g_r3p2_last_cfg_usage;
    if (out_cfg_op) *out_cfg_op = g_w38r4_stats.last_cfg_op_mode;
    if (out_session_vstab) *out_session_vstab = g_r3p2_last_session_vstab;
    if (out_req_vstab) *out_req_vstab = g_r3p2_last_req_vstab;
    if (out_tmpl) *out_tmpl = g_w38r4_stats.last_construct_template;
    if (out_fps_min) *out_fps_min = g_meta_stats.last_fps_min;
    if (out_fps_max) *out_fps_max = g_meta_stats.last_fps_max;
    pthread_mutex_unlock(&g_stat_lock);
}

void dijun_mock_rcam_get_stats(MockStats *out)
{
    if (!out) return;
    pthread_mutex_lock(&g_stat_lock);
    *out = g_stats;
    pthread_mutex_unlock(&g_stat_lock);
}

void dijun_mock_rcam_set_scene_bright(int bright)
{
    __atomic_store_n(&g_mock_scene_bright_atomic, bright ? 1 : 0, __ATOMIC_RELEASE);
}

void dijun_mock_rcam_set_reject_op_mask(uint32_t mask)
{
    __atomic_store_n(&g_mock_reject_op_mask_atomic, mask, __ATOMIC_RELEASE);
}

void dijun_mock_rcam_set_stall_op_mask(uint32_t mask)
{
    __atomic_store_n(&g_mock_stall_op_mask_atomic, mask, __ATOMIC_RELEASE);
}

void dijun_mock_w49b_set_cold_unconverged(uint32_t frames)
{
    pthread_mutex_lock(&g_stat_lock);
    g_w49b_cold_unconverged_frames = frames;
    g_w49b_warmup_skipped_count = 0u;
    pthread_mutex_unlock(&g_stat_lock);
}

void dijun_mock_w49b_get_hdr_and_warmup(
    int32_t *out_fmt,
    int32_t *out_dataspace,
    int32_t *out_hdr_profile,
    uint32_t *out_warmup_emitted)
{
    pthread_mutex_lock(&g_stat_lock);
    if (out_fmt) *out_fmt = g_w49b_last_cfg_stream_fmt;
    if (out_dataspace) *out_dataspace = g_w49b_last_cfg_dataspace;
    if (out_hdr_profile) *out_hdr_profile = g_w49b_last_cfg_hdr_profile;
    if (out_warmup_emitted) *out_warmup_emitted = g_w49b_warmup_skipped_count;
    pthread_mutex_unlock(&g_stat_lock);
}

void _ZNSt3__119__shared_weak_count16__release_sharedEv(void *cntrl)
{
    rel_shared_ref(cntrl);
}

} // extern "C"

struct MaliUniquePtrSret {
    void *ptr;
    MaliUniquePtrSret() : ptr(nullptr) {}
    ~MaliUniquePtrSret() {}
};

extern __attribute__((visibility("default")))
MaliUniquePtrSret mock_mali_alloc(const void *desc_ptr)
    __asm__("_Z28mali_gralloc_buffer_allocateP19buffer_descriptor_t");

MaliUniquePtrSret mock_mali_alloc(const void *desc_ptr)
{
    MaliUniquePtrSret ret;
    const auto *desc = static_cast<const MaliBufferDescriptor *>(desc_ptr);
    if (!desc || desc->width < 2u || desc->height < 2u) {
        return ret;
    }
    pthread_mutex_lock(&g_stat_lock);
    g_stats.mali_alloc_calls++;
    pthread_mutex_unlock(&g_stat_lock);

    const uint32_t w = desc->width;
    const uint32_t h = desc->height;
    const uint32_t bpp = (desc->hal_format == 54ULL || desc->hal_format == 32ULL) ? 2u : 1u;
    const uint32_t stride = dijun_cam_align256(w * bpp);
    const uint32_t sz = (desc->hal_format == 32ULL) ? (stride * h) : (stride * h * 3u / 2u);
    int mfd = static_cast<int>(syscall(SYS_memfd_create, "mock_mali_dmabuf", MFD_CLOEXEC));
    if (mfd < 0) return ret;
    if (ftruncate(mfd, static_cast<off_t>(sz)) != 0) {
        close(mfd);
        return ret;
    }

    auto *ph = static_cast<struct dijun_xring_private_handle *>(
        malloc(sizeof(struct dijun_xring_private_handle)));
    if (!ph) {
        close(mfd);
        return ret;
    }
    dijun_xring_init_private_handle(ph, mfd, -1, w, h, stride, static_cast<uint32_t>(desc->hal_format), sz);
    ret.ptr = ph;
    return ret;
}

extern __attribute__((visibility("default")))
int32_t mock_mi_meta_update_u8(void *self, uint32_t tag, const uint8_t *data, size_t count)
    __asm__("_ZN10MiMetadata6updateEjPKhm");
int32_t mock_mi_meta_update_u8(void *self, uint32_t tag, const uint8_t *data, size_t count)
{
    if (tag == 0x000E001Fu && data && count >= 1u) {
        pthread_mutex_lock(&g_stat_lock);
        g_mod05_last_pixel_mode = static_cast<int32_t>(data[0]);
        pthread_mutex_unlock(&g_stat_lock);
    }
    return upsert_mock_meta(static_cast<MockMiMeta *>(self), tag, 0u, data, count, sizeof(uint8_t));
}

extern __attribute__((visibility("default")))
int32_t mock_mi_meta_update_i32(void *self, uint32_t tag, const int32_t *data, size_t count)
    __asm__("_ZN10MiMetadata6updateEjPKim");
int32_t mock_mi_meta_update_i32(void *self, uint32_t tag, const int32_t *data, size_t count)
{
    if (tag == 0x000D0000u && data && count >= 4u) {
        pthread_mutex_lock(&g_stat_lock);
        for (int k = 0; k < 4; ++k) g_mod05_last_crop_rect[k] = data[k];
        pthread_mutex_unlock(&g_stat_lock);
    } else if (tag == 0x000E001Fu && data && count >= 1u) {
        pthread_mutex_lock(&g_stat_lock);
        g_mod05_last_pixel_mode = data[0];
        pthread_mutex_unlock(&g_stat_lock);
    } else if (tag == 0x00010005u && data && count >= 2u) {
        pthread_mutex_lock(&g_stat_lock);
        g_meta_stats.last_fps_min = data[0];
        g_meta_stats.last_fps_max = data[1];
        pthread_mutex_unlock(&g_stat_lock);
    }
    return upsert_mock_meta(static_cast<MockMiMeta *>(self), tag, 1u, data, count, sizeof(int32_t));
}

extern __attribute__((visibility("default")))
int32_t mock_mi_meta_update_f32(void *self, uint32_t tag, const float *data, size_t count)
    __asm__("_ZN10MiMetadata6updateEjPKfm");
int32_t mock_mi_meta_update_f32(void *self, uint32_t tag, const float *data, size_t count)
{
    return upsert_mock_meta(static_cast<MockMiMeta *>(self), tag, 2u, data, count, sizeof(float));
}

extern __attribute__((visibility("default")))
int32_t mock_mi_meta_update_i64(void *self, uint32_t tag, const int64_t *data, size_t count)
    __asm__("_ZN10MiMetadata6updateEjPKlm");
int32_t mock_mi_meta_update_i64(void *self, uint32_t tag, const int64_t *data, size_t count)
{
    return upsert_mock_meta(static_cast<MockMiMeta *>(self), tag, 3u, data, count, sizeof(int64_t));
}

struct MockMiMetaRoEntry {
    uint32_t tag;
    uint32_t pad04;
    uint32_t type;   /* 0=BYTE, 1=INT32, 2=FLOAT, 3=INT64, 6=NOT_FOUND */
    uint32_t pad0c;
    uint64_t count;
    union {
        const uint8_t *u8;
        const int32_t *i32;
        const float   *f32;
        const int64_t *i64;
        const void    *ptr;
    } data;
};
static_assert(sizeof(MockMiMetaRoEntry) == 32u, "MockMiMetaRoEntry size");

extern __attribute__((visibility("default")))
MockMiMetaRoEntry mock_mi_meta_find(const void *self, uint32_t tag)
    __asm__("_ZNK10MiMetadata4findEj");
MockMiMetaRoEntry mock_mi_meta_find(const void *self, uint32_t tag)
{
    MockMiMetaRoEntry out{};
    out.tag = tag;
    out.type = 6u; /* NOT_FOUND */
    auto *m = const_cast<MockMiMeta *>(static_cast<const MockMiMeta *>(self));
    if (!m || m->magic != 0x4D494D54u) {
        return out;
    }
    pthread_mutex_lock(&m->mu);
    const MockMetaSlot *slot = find_mock_meta_locked(m, tag);
    if (slot) {
        out.tag = slot->tag;
        out.type = slot->type;
        out.count = slot->count;
        out.data.ptr = &slot->val;
    }
    pthread_mutex_unlock(&m->mu);
    return out;
}

extern __attribute__((visibility("default")))
void *mock_rutils_get_instance(void)
    __asm__("_ZN4RCam13RUtilsSetting11GetInstanceEv");
void *mock_rutils_get_instance(void)
{
    return &g_mock_rutils_inst;
}

extern "C" __attribute__((visibility("default"))) int mock_mod05_supports_raw16(void) { return 1; }
extern "C" __attribute__((visibility("default"))) void mock_mod05_get_last_crop_region(int32_t out_rect[4])
{
    if (!out_rect) return;
    pthread_mutex_lock(&g_stat_lock);
    for (int k = 0; k < 4; ++k) out_rect[k] = g_mod05_last_crop_rect[k];
    pthread_mutex_unlock(&g_stat_lock);
}
extern "C" __attribute__((visibility("default"))) int32_t mock_mod05_get_last_pixel_mode(void)
{
    pthread_mutex_lock(&g_stat_lock);
    int32_t v = g_mod05_last_pixel_mode;
    pthread_mutex_unlock(&g_stat_lock);
    return v;
}
extern "C" __attribute__((visibility("default"))) void dijun_mock_get_r2t4_stats(MockR2T4Stats *out)
{
    if (!out) return;
    pthread_mutex_lock(&g_stat_lock);
    *out = g_r2t4_stats;
    pthread_mutex_unlock(&g_stat_lock);
}
extern "C" __attribute__((visibility("default"))) void dijun_mock_reset_r2t4_stats(void)
{
    pthread_mutex_lock(&g_stat_lock);
    memset(&g_r2t4_stats, 0, sizeof(g_r2t4_stats));
    pthread_mutex_unlock(&g_stat_lock);
}
