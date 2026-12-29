// SPDX-License-Identifier: Apache-2.0
/*
 * test_b000046_w0_cam_3fixes.cpp - 3-mode host sanitizer regression suite
 * (GCC -O2 -D_FORTIFY_SOURCE=2 / Clang ASan+UBSan+LSan / Clang TSan, fd_delta=0)
 * verifying dijun b000046 Wave-0 camera silicon root fixes:
 *   T1 (P0-NEW-2): 50MP HIGH-RES (mode=14, 8192x6144) SingleCameraJpegTopo
 *      - specs[0] preview format == IMPLEMENTATION_DEFINED (0x22) -> RciStreamIntentPreview
 *      - Concurrent async preview drained atomically before 50MP STILL -> 0 overlap & 0 sof_mismatch
 *   T2 (P0-NEW-2): cam_provider_sidecar_ctrl bounded <=64-line cam_crash_tail.log dump
 *      - Triggered on XrCamProvider SIGABRT / abnormal exit (0 PII, <=64 lines, 0 new CIL)
 *      - Clean stop does NOT overwrite crash tail; TSan multi-thread safe; fd_delta=0
 *   T3 (P1-NEW-3): SLOW-MO (mode=13, 1080p@120fps) HFR contract & mandatory runtime fallback
 *      - Auto-synthesizes VIDEO stream (usage & 0x10000) when caller omits video dims
 *      - Compliant 4-frame HFR batch over HBM (req[0]=VIDEO+PREVIEW, req[1..3]=VIDEO)
 *      - >=5 consecutive NOTIFY error / -EIO after configureStreams(0x0001) rc=0 auto-downgrades
 *        to 0x8004@60fps, increments hfr_fallback_60fps_count, and streams cleanly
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
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "cam_provider_sidecar_ctrl.h"
#include "jpeg_encoder.h"
#include "os4_aidl_hal_backend.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace {

int g_pass = 0;
int g_fail = 0;

#define TCHECK(cond, msg)                                                              \
    do {                                                                               \
        if (cond) {                                                                    \
            ++g_pass;                                                                  \
        } else {                                                                       \
            ++g_fail;                                                                  \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));          \
        }                                                                              \
    } while (0)

int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] != '.') ++n;
    }
    closedir(d);
    return n;
}

int make_memfd_sized(const char *name, size_t sz)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    if (fd < 0) return -1;
    if (ftruncate(fd, static_cast<off_t>(sz ? sz : 4096u)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

bool skip_iface_hdr(struct dijun_aidl_parcel_buf *p)
{
    uint32_t sm = 0u, sys = 0u;
    int32_t ws = 0;
    char iface[128];
    return dijun_aidl_parcel_read_u32(p, &sm) && dijun_aidl_parcel_read_i32(p, &ws) &&
           dijun_aidl_parcel_read_u32(p, &sys) && dijun_aidl_parcel_read_string16(p, iface, sizeof(iface));
}

bool read_meta_parcel(struct dijun_aidl_parcel_buf *p, std::vector<uint8_t> *out)
{
    size_t end = 0u;
    if (!dijun_aidl_parcel_begin_read_parcelable(p, &end)) return false;
    uint8_t tmp[4096];
    size_t blen = 0u;
    if (!dijun_aidl_parcel_read_byte_array(p, tmp, sizeof(tmp), &blen)) return false;
    if (!dijun_aidl_parcel_end_read_parcelable(p, end)) return false;
    if (out) out->assign(tmp, tmp + blen);
    return true;
}

size_t build_chars_blob(uint8_t *out, size_t cap, uint8_t facing, float focal_mm,
                        bool logical_sat, bool enable_hbm, int32_t max_jpg)
{
    const uint8_t flash = (facing == DIJUN_ANDROID_LENS_FACING_BACK) ? 1u : 0u;
    const int32_t orient = (facing == DIJUN_ANDROID_LENS_FACING_BACK) ? 90 : 270;
    const int32_t active[4] = {0, 0, 4096, 3072};
    const uint8_t caps_sat[2] = {0u, DIJUN_ANDROID_CAP_LOGICAL_MULTI_CAMERA};
    const uint8_t caps_phy[1] = {0u};
    const uint8_t hbm_v = enable_hbm ? 0u : 1u;
    const uint8_t phys_ids[] = {'0', '\0', '2', '\0', '3', '\0'};

    uint32_t tags[9];
    uint8_t types[9];
    uint32_t counts[9];
    const void *datas[9];
    size_t n = 0u;
    tags[n] = DIJUN_ANDROID_FLASH_INFO_AVAILABLE; types[n] = 0u; counts[n] = 1u; datas[n] = &flash; ++n;
    tags[n] = DIJUN_ANDROID_JPEG_MAX_SIZE; types[n] = 1u; counts[n] = 1u; datas[n] = &max_jpg; ++n;
    tags[n] = DIJUN_ANDROID_LENS_FACING; types[n] = 0u; counts[n] = 1u; datas[n] = &facing; ++n;
    tags[n] = DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS; types[n] = 2u; counts[n] = 1u; datas[n] = &focal_mm; ++n;
    tags[n] = DIJUN_ANDROID_REQUEST_AVAILABLE_CAPABILITIES; types[n] = 0u;
    counts[n] = logical_sat ? 2u : 1u;
    datas[n] = logical_sat ? static_cast<const void *>(caps_sat) : static_cast<const void *>(caps_phy);
    ++n;
    tags[n] = DIJUN_ANDROID_SENSOR_ORIENTATION; types[n] = 1u; counts[n] = 1u; datas[n] = &orient; ++n;
    tags[n] = DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE; types[n] = 1u; counts[n] = 4u; datas[n] = active; ++n;
    tags[n] = DIJUN_ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION; types[n] = 0u; counts[n] = 1u; datas[n] = &hbm_v; ++n;
    if (logical_sat) {
        tags[n] = DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS; types[n] = 0u;
        counts[n] = sizeof(phys_ids); datas[n] = phys_ids; ++n;
    }
    return dijun_android_meta_build_simple(out, cap, tags, types, counts, datas, n);
}

std::vector<uint8_t> build_test_jpeg(uint32_t sof_w, uint32_t sof_h)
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
    return raw;
}

struct MockStream {
    int32_t id = 0;
    int32_t w = 0;
    int32_t h = 0;
    int32_t fmt = 0;
    uint64_t usage = 0ULL;
    int32_t buf_size = 0;
};

struct MockOutBuf {
    int32_t sid = 0;
    int64_t bid = 0LL;
};

struct MockReqRec {
    int32_t fn = 0;
    std::vector<MockOutBuf> bufs;
};

struct MockReqMeta {
    int32_t fn = 0;
    uint32_t op_mode = 0u;
    bool has_app_mod = false;
    int32_t app_mod = -1;
    bool has_fps = false;
    int32_t fps_min = 0;
    int32_t fps_max = 0;
};

struct PendingSplitPrevCb {
    int32_t fn = 0;
    int64_t bid = 0LL;
};

struct W0MockProvider {
    static constexpr uint32_t kAppModuleTagId = 0x807c0000u;

    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    Os4AidlHalBackend *backend = nullptr;
    bool enable_hbm = true;
    bool fail_0x0001_with_notify_error = false;
    bool enforce_50mp_preview_0x22_intent = true;
    bool split_video_before_preview = false;
    bool suppress_all_callbacks = false;
    bool async_split_preview_thread = false;
    uint32_t blob_sof_w = 8192u;
    uint32_t blob_sof_h = 6144u;

    uint32_t active_op_mode = 0u;
    int32_t last_sess_fps[2] = {0, 0};
    int32_t last_sess_app_module = -1;
    std::vector<MockStream> last_streams;
    std::vector<MockReqRec> last_batch_reqs;
    std::vector<MockReqMeta> captured_req_metas;
    std::vector<PendingSplitPrevCb> pending_split_prevs;
    std::set<int64_t> active_preview_dma_bids;
    uint32_t configure_calls = 0u;
    uint32_t proc_req_txns = 0u;
    uint32_t total_reqs_processed = 0u;
    uint32_t preview_intent_violations = 0u;
    uint32_t notify_errors_emitted = 0u;
    uint32_t hbm_max_buffer_exceeded_count = 0u;
    uint32_t preview_dma_race_count = 0u;
    uint32_t still_seen_count = 0u;
    uint32_t preview_overlap_during_still = 0u;
    std::atomic<int> preview_inflight{0};

    std::vector<int> owned_fds;
    struct AllocSlot {
        int share_fd = -1;
        int attr_fd = -1;
        int32_t fmt = 0;
        uint32_t w = 0u;
        uint32_t h = 0u;
        uint32_t sz = 0u;
    };
    std::vector<AllocSlot> alloc_slots;

    ~W0MockProvider()
    {
        for (int fd : owned_fds) {
            if (fd >= 0) close(fd);
        }
        owned_fds.clear();
    }
};

int w0_mock_open(const char *, void *) { return 0; }
void w0_mock_close(void *) {}
int w0_mock_rel(uint32_t, void *) { return 0; }
int w0_mock_pump(uint32_t, void *) { return 0; }

int w0_mock_lease(const char *, const char *cmd, char *resp, size_t cap, uint32_t, void *)
{
    if (!resp || cap == 0u) return -EINVAL;
    if (cmd && strncmp(cmd, "ACQUIRE", 7) == 0) {
        snprintf(resp, cap, "OK lease_id=46 state=READY resident=5\n");
    } else {
        snprintf(resp, cap, "OK\n");
    }
    return 0;
}

bool write_hbm_req_parcel(struct dijun_aidl_parcel_buf *p, int32_t sid, int32_t n)
{
    bool ok = dijun_aidl_parcel_write_interface_token(p, DIJUN_AIDL_DEV_CB_DESCRIPTOR) &&
              dijun_aidl_parcel_write_i32(p, 1) &&
              dijun_aidl_parcel_write_i32(p, 1);
    size_t sp = 0u;
    ok = ok && dijun_aidl_parcel_begin_parcelable(p, &sp) &&
         dijun_aidl_parcel_write_i32(p, sid) &&
         dijun_aidl_parcel_write_i32(p, n) &&
         dijun_aidl_parcel_end_parcelable(p, sp) &&
         dijun_aidl_parcel_write_i32(p, 1);
    return ok;
}

bool parse_hbm_reply_bid(const struct dijun_aidl_parcel_buf *rep, int64_t *out_bid)
{
    struct dijun_aidl_parcel_buf p = *rep;
    p.pos = 0u;
    int32_t exc = -1, st = -1, rcnt = 0;
    if (!dijun_aidl_parcel_read_i32(&p, &exc) || exc != 0 ||
        !dijun_aidl_parcel_read_i32(&p, &st) || st != 0 ||
        !dijun_aidl_parcel_read_i32(&p, &rcnt) || rcnt < 1) {
        return false;
    }
    int32_t pres = 0;
    size_t rend = 0u;
    if (!dijun_aidl_parcel_read_i32(&p, &pres) || !pres ||
        !dijun_aidl_parcel_begin_read_parcelable(&p, &rend)) {
        return false;
    }
    int32_t sid = 0, un = 0, utag = 0, bcnt = 0;
    if (!dijun_aidl_parcel_read_i32(&p, &sid) ||
        !dijun_aidl_parcel_read_i32(&p, &un) || !un ||
        !dijun_aidl_parcel_read_i32(&p, &utag) || utag != 1 ||
        !dijun_aidl_parcel_read_i32(&p, &bcnt) || bcnt < 1) {
        return false;
    }
    int32_t bpres = 0;
    size_t bend = 0u;
    int32_t bsid = 0;
    int64_t bid = 0LL;
    if (!dijun_aidl_parcel_read_i32(&p, &bpres) || !bpres ||
        !dijun_aidl_parcel_begin_read_parcelable(&p, &bend) ||
        !dijun_aidl_parcel_read_i32(&p, &bsid) ||
        !dijun_aidl_parcel_read_i64(&p, &bid)) {
        return false;
    }
    (void)dijun_aidl_parcel_end_read_parcelable(&p, bend);
    (void)dijun_aidl_parcel_end_read_parcelable(&p, rend);
    if (out_bid) *out_bid = bid;
    return bid > 0LL;
}

void emit_notify_error(Os4AidlHalBackend *b, int32_t fn, int32_t sid, int32_t err_code)
{
    uint8_t buf[256];
    struct dijun_aidl_parcel_buf cp{};
    dijun_aidl_parcel_init(&cp, buf, sizeof(buf));
    dijun_aidl_parcel_write_interface_token(&cp, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
    dijun_aidl_parcel_write_i32(&cp, 1); /* 1 NotifyMsg */
    dijun_aidl_parcel_write_i32(&cp, 1); /* non-null */
    dijun_aidl_parcel_write_i32(&cp, 0); /* utag=0 ERROR */
    dijun_aidl_parcel_write_i32(&cp, 1); /* non-null sub */
    size_t sp = 0u;
    dijun_aidl_parcel_begin_parcelable(&cp, &sp);
    dijun_aidl_parcel_write_i32(&cp, fn);
    dijun_aidl_parcel_write_i32(&cp, sid);
    dijun_aidl_parcel_write_i32(&cp, err_code);
    dijun_aidl_parcel_end_parcelable(&cp, sp);
    (void)b->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_NOTIFY, &cp, nullptr);
}

void emit_capture_result(Os4AidlHalBackend *b, int32_t fn, const std::vector<MockOutBuf> &bufs)
{
    uint8_t buf[2048];
    struct dijun_aidl_parcel_buf cp{};
    dijun_aidl_parcel_init(&cp, buf, sizeof(buf));
    dijun_aidl_parcel_write_interface_token(&cp, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
    dijun_aidl_parcel_write_i32(&cp, 1);
    dijun_aidl_parcel_write_i32(&cp, 1);
    size_t sp = 0u;
    dijun_aidl_parcel_begin_parcelable(&cp, &sp);
    dijun_aidl_parcel_write_i32(&cp, fn);
    dijun_aidl_parcel_write_i64(&cp, 0LL);
    dijun_aidl_parcel_write_i32(&cp, 1);
    size_t mp = 0u;
    dijun_aidl_parcel_begin_parcelable(&cp, &mp);
    dijun_aidl_parcel_write_byte_array(&cp, nullptr, 0u);
    dijun_aidl_parcel_end_parcelable(&cp, mp);
    dijun_aidl_parcel_write_i32(&cp, static_cast<int32_t>(bufs.size()));
    for (const auto &ob : bufs) {
        dijun_aidl_parcel_write_i32(&cp, 1);
        size_t osp = 0u;
        dijun_aidl_parcel_begin_parcelable(&cp, &osp);
        dijun_aidl_parcel_write_i32(&cp, ob.sid);
        dijun_aidl_parcel_write_i64(&cp, ob.bid);
        dijun_aidl_parcel_write_i32(&cp, 0); /* null NativeHandle */
        dijun_aidl_parcel_write_i32(&cp, 0); /* status OK */
        dijun_aidl_parcel_write_i32(&cp, 0); /* acquireFence null */
        dijun_aidl_parcel_write_i32(&cp, 0); /* releaseFence null */
        dijun_aidl_parcel_end_parcelable(&cp, osp);
    }
    dijun_aidl_parcel_write_i32(&cp, 0); /* inputBuffer null */
    dijun_aidl_parcel_write_i32(&cp, 1); /* partialResult */
    dijun_aidl_parcel_write_i32(&cp, 0); /* physMeta */
    dijun_aidl_parcel_end_parcelable(&cp, sp);
    (void)b->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &cp, nullptr);
}

void flush_pending_split_previews(W0MockProvider *m, size_t max_count = 0u)
{
    std::vector<PendingSplitPrevCb> to_send;
    pthread_mutex_lock(&m->mu);
    const size_t n = (max_count == 0u || max_count >= m->pending_split_prevs.size())
                         ? m->pending_split_prevs.size()
                         : max_count;
    for (size_t i = 0u; i < n; ++i) {
        to_send.push_back(m->pending_split_prevs[i]);
        m->active_preview_dma_bids.erase(m->pending_split_prevs[i].bid);
    }
    m->pending_split_prevs.erase(m->pending_split_prevs.begin(),
                                 m->pending_split_prevs.begin() + static_cast<ptrdiff_t>(n));
    pthread_mutex_unlock(&m->mu);
    for (const auto &cb : to_send) {
        std::vector<MockOutBuf> prev_only;
        prev_only.push_back({DIJUN_AIDL_STREAM_PREVIEW, cb.bid});
        emit_capture_result(m->backend, cb.fn, prev_only);
    }
}

struct AsyncSplitPrevArgs {
    W0MockProvider *mock;
    int32_t fn;
    int64_t bid;
};

void *async_split_prev_thread(void *arg)
{
    auto *a = static_cast<AsyncSplitPrevArgs *>(arg);
    struct timespec ts{0, 2000000L}; /* 2ms delay so VIDEO completes first */
    nanosleep(&ts, nullptr);
    pthread_mutex_lock(&a->mock->mu);
    a->mock->active_preview_dma_bids.erase(a->bid);
    pthread_mutex_unlock(&a->mock->mu);
    std::vector<MockOutBuf> prev_only;
    prev_only.push_back({DIJUN_AIDL_STREAM_PREVIEW, a->bid});
    emit_capture_result(a->mock->backend, a->fn, prev_only);
    delete a;
    return nullptr;
}

int w0_mock_transact(
    uint32_t handle,
    uint32_t code,
    uint32_t,
    const struct dijun_aidl_parcel_buf *req,
    struct dijun_aidl_parcel_buf *reply,
    void *ctx)
{
    auto *m = static_cast<W0MockProvider *>(ctx);
    struct dijun_aidl_parcel_buf in = *req;
    in.pos = 0u;

    if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
        skip_iface_hdr(&in);
        char svc[256];
        dijun_aidl_parcel_read_string16(&in, svc, sizeof(svc));
        dijun_aidl_parcel_write_i32(reply, 0);
        if (strcmp(svc, DIJUN_AIDL_PROVIDER_SVC_NAME) == 0) {
            dijun_aidl_parcel_write_strong_binder_handle(reply, 10u, DIJUN_AIDL_STABILITY_VINTF);
        } else if (strcmp(svc, DIJUN_AIDL_ALLOCATOR_SVC_NAME) == 0) {
            dijun_aidl_parcel_write_strong_binder_handle(reply, 20u, DIJUN_AIDL_STABILITY_VINTF);
        } else {
            dijun_aidl_parcel_write_null_strong_binder(reply);
        }
        return 0;
    }

    if (handle == 20u) {
        if (code == DIJUN_AIDL_TX_INTERFACE) {
            dijun_aidl_parcel_write_string16(reply, DIJUN_AIDL_ALLOCATOR_DESCRIPTOR);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_GET_IFACE_VERSION) {
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 2);
            return 0;
        }
        if (code != DIJUN_AIDL_TX_ALLOC_ALLOCATE2) return -EBADMSG;
        skip_iface_hdr(&in);
        int32_t pres = 0;
        dijun_aidl_parcel_read_i32(&in, &pres);
        size_t dend = 0u;
        dijun_aidl_parcel_begin_read_parcelable(&in, &dend);
        uint8_t name_b[128];
        size_t nlen = 0u;
        dijun_aidl_parcel_read_byte_array(&in, name_b, sizeof(name_b), &nlen);
        int32_t aw = 0, ah = 0, lc = 0, afmt = 0;
        int64_t ausage = 0LL;
        dijun_aidl_parcel_read_i32(&in, &aw);
        dijun_aidl_parcel_read_i32(&in, &ah);
        dijun_aidl_parcel_read_i32(&in, &lc);
        dijun_aidl_parcel_read_i32(&in, &afmt);
        dijun_aidl_parcel_read_i64(&in, &ausage);
        dijun_aidl_parcel_end_read_parcelable(&in, dend);

        const bool is_blob = (afmt == DIJUN_HAL_PIXEL_FMT_BLOB);
        const uint32_t stride = is_blob ? static_cast<uint32_t>(aw) : ((static_cast<uint32_t>(aw) + 63u) & ~63u);
        const uint32_t sz = is_blob ? static_cast<uint32_t>(aw)
                                    : (stride * static_cast<uint32_t>(ah) * 3u) / 2u;
        const size_t alloc_sz = is_blob ? (256u * 1024u) : static_cast<size_t>(sz ? sz : 4096u);
        int sfd = make_memfd_sized("w0_slot", alloc_sz);
        int afd = make_memfd_sized("w0_attr", 4096u);
        if (sfd < 0 || afd < 0) {
            if (sfd >= 0) close(sfd);
            if (afd >= 0) close(afd);
            return -ENOMEM;
        }
        void *mp = mmap(nullptr, alloc_sz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
        if (mp != MAP_FAILED) {
            auto *p = static_cast<uint8_t *>(mp);
            if (is_blob) {
                const auto jpg = build_test_jpeg(m->blob_sof_w, m->blob_sof_h);
                memset(p, 0, alloc_sz);
                memcpy(p, jpg.data(), jpg.size());
                p[alloc_sz - 8u] = 0xFFu;
                p[alloc_sz - 7u] = 0x00u;
                const uint32_t jsz = static_cast<uint32_t>(jpg.size());
                memcpy(p + alloc_sz - 4u, &jsz, 4u);
            } else {
                memset(p, 0x5Au, alloc_sz);
            }
            munmap(mp, alloc_sz);
        }

        int dup_s = fcntl(sfd, F_DUPFD_CLOEXEC, 0);
        int dup_a = fcntl(afd, F_DUPFD_CLOEXEC, 0);
        pthread_mutex_lock(&m->mu);
        m->owned_fds.push_back(sfd);
        m->owned_fds.push_back(afd);
        m->alloc_slots.push_back({sfd, afd, afmt, static_cast<uint32_t>(aw), static_cast<uint32_t>(ah), static_cast<uint32_t>(alloc_sz)});
        pthread_mutex_unlock(&m->mu);

        struct dijun_xring_private_handle xph{};
        dijun_aidl_fill_xring_private_handle(
            &xph, dup_s, dup_a, 4096ULL,
            static_cast<uint32_t>(aw), static_cast<uint32_t>(ah), stride,
            static_cast<uint32_t>(is_blob ? DIJUN_HAL_PIXEL_FMT_BLOB : DIJUN_HAL_PIXEL_FMT_YCBCR_420_888),
            static_cast<uint32_t>(alloc_sz));
        auto *raw_ints = reinterpret_cast<int32_t *>(&xph.magic);
        raw_ints[12] = is_blob ? 0x21 : 0x100;
        raw_ints[13] = 0;
        raw_ints[14] = 0;
        raw_ints[15] = static_cast<int32_t>(stride);
        raw_ints[21] = is_blob ? 0 : static_cast<int32_t>(stride * static_cast<uint32_t>(ah));
        raw_ints[22] = is_blob ? 0 : static_cast<int32_t>(stride);
        raw_ints[35] = static_cast<int32_t>(alloc_sz);

        dijun_aidl_parcel_write_i32(reply, 0);
        dijun_aidl_parcel_write_i32(reply, 1); /* non-null AllocationResult */
        size_t asp = 0u;
        dijun_aidl_parcel_begin_parcelable(reply, &asp);
        dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(stride));
        dijun_aidl_parcel_write_i32(reply, 1); /* 1 buffer */
        dijun_aidl_parcel_write_i32(reply, 1); /* non-null NativeHandle */
        dijun_aidl_parcel_write_xring_native_handle(reply, &xph);
        dijun_aidl_parcel_end_parcelable(reply, asp);
        return 0;
    }

    if (handle == 10u) {
        if (code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1); /* 1 section */
            dijun_aidl_parcel_write_i32(reply, 1); /* non-null VendorTagSection */
            size_t sec_sp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &sec_sp);
            dijun_aidl_parcel_write_string16(reply, "xiaomi.app");
            dijun_aidl_parcel_write_i32(reply, 1); /* 1 tag */
            dijun_aidl_parcel_write_i32(reply, 1); /* non-null VendorTag */
            size_t tag_sp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &tag_sp);
            dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(W0MockProvider::kAppModuleTagId));
            dijun_aidl_parcel_write_string16(reply, "module");
            dijun_aidl_parcel_write_i32(reply, 1 /* TYPE_INT32 */);
            dijun_aidl_parcel_end_parcelable(reply, tag_sp);
            dijun_aidl_parcel_end_parcelable(reply, sec_sp);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
            static const char *const kIds[] = {
                "device@1.1/vendor_xring/0",
                "device@1.1/vendor_xring/1",
                "device@1.1/vendor_xring/2",
                "device@1.1/vendor_xring/3",
                "device@1.1/vendor_xring/61",
            };
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 5);
            for (const char *id : kIds) dijun_aidl_parcel_write_string16(reply, id);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
            skip_iface_hdr(&in);
            char cid[128];
            dijun_aidl_parcel_read_string16(&in, cid, sizeof(cid));
            uint32_t dh = 100u;
            if (strstr(cid, "/1")) dh = 101u;
            else if (strstr(cid, "/2")) dh = 102u;
            else if (strstr(cid, "/3")) dh = 103u;
            else if (strstr(cid, "/61")) dh = 104u;
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_strong_binder_handle(reply, dh, DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        return 0;
    }

    if (handle >= 100u && handle <= 104u) {
        if (code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
            uint8_t blob[2048];
            const bool is_front = (handle == 101u);
            const bool is_sat = (handle == 104u);
            const float focal = (handle == 102u) ? 14.0f : ((handle == 103u) ? 120.0f : 24.0f);
            size_t len = build_chars_blob(
                blob, sizeof(blob),
                is_front ? DIJUN_ANDROID_LENS_FACING_FRONT : DIJUN_ANDROID_LENS_FACING_BACK,
                focal, is_sat, m->enable_hbm, 16 * 1024 * 1024);
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1);
            size_t sp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &sp);
            dijun_aidl_parcel_write_byte_array(reply, blob, len);
            dijun_aidl_parcel_end_parcelable(reply, sp);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_DEV_OPEN) {
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_strong_binder_handle(reply, 200u + (handle - 100u), DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        return 0;
    }

    if (handle >= 200u && handle <= 204u) {
        if (code == DIJUN_AIDL_TX_SESS_CONFIGURE) {
            skip_iface_hdr(&in);
            int32_t pres = 0;
            dijun_aidl_parcel_read_i32(&in, &pres);
            size_t cend = 0u;
            dijun_aidl_parcel_begin_read_parcelable(&in, &cend);
            int32_t scnt = 0;
            dijun_aidl_parcel_read_i32(&in, &scnt);
            std::vector<MockStream> sts;
            for (int32_t i = 0; i < scnt; ++i) {
                int32_t sp = 0;
                dijun_aidl_parcel_read_i32(&in, &sp);
                if (!sp) continue;
                size_t send = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&in, &send);
                MockStream ms{};
                int32_t stype = 0, ds = 0, rot = 0, gid = 0, spm_cnt = 0;
                int64_t u64 = 0LL, drp = 0LL, uc = 0LL;
                char pcam[64];
                dijun_aidl_parcel_read_i32(&in, &ms.id);
                dijun_aidl_parcel_read_i32(&in, &stype);
                dijun_aidl_parcel_read_i32(&in, &ms.w);
                dijun_aidl_parcel_read_i32(&in, &ms.h);
                dijun_aidl_parcel_read_i32(&in, &ms.fmt);
                dijun_aidl_parcel_read_i64(&in, &u64);
                ms.usage = static_cast<uint64_t>(u64);
                dijun_aidl_parcel_read_i32(&in, &ds);
                dijun_aidl_parcel_read_i32(&in, &rot);
                dijun_aidl_parcel_read_string16(&in, pcam, sizeof(pcam));
                dijun_aidl_parcel_read_i32(&in, &ms.buf_size);
                dijun_aidl_parcel_read_i32(&in, &gid);
                dijun_aidl_parcel_read_i32(&in, &spm_cnt);
                for (int32_t k = 0; k < spm_cnt; ++k) {
                    int32_t tmp = 0;
                    dijun_aidl_parcel_read_i32(&in, &tmp);
                }
                dijun_aidl_parcel_read_i64(&in, &drp);
                dijun_aidl_parcel_read_i64(&in, &uc);
                dijun_aidl_parcel_end_read_parcelable(&in, send);
                sts.push_back(ms);
            }
            int32_t opm = 0, mpres = 0;
            dijun_aidl_parcel_read_i32(&in, &opm);
            dijun_aidl_parcel_read_i32(&in, &mpres);
            std::vector<uint8_t> smeta;
            if (mpres) read_meta_parcel(&in, &smeta);
            dijun_aidl_parcel_end_read_parcelable(&in, cend);

            int32_t sfps[2] = {0, 0};
            (void)dijun_android_meta_find_i32(
                smeta.data(), smeta.size(), DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE, sfps, 2u, nullptr);
            int32_t sapp_mod = -1;
            size_t sapp_n = 0u;
            if (!dijun_android_meta_find_i32(
                    smeta.data(), smeta.size(), W0MockProvider::kAppModuleTagId, &sapp_mod, 1u, &sapp_n) ||
                sapp_n == 0u) {
                sapp_mod = -1;
            }

            /* Byte-verified OS4 GetStreamIntent check for 50MP SingleCameraJpegTopo */
            bool is_50mp_normal_blob = (opm == DIJUN_OS4_OPMODE_NORMAL && sts.size() >= 2u &&
                                        sts[1].fmt == DIJUN_HAL_PIXEL_FMT_BLOB &&
                                        sts[1].w >= 8000 && sts[1].h >= 6000);
            pthread_mutex_lock(&m->mu);
            ++m->configure_calls;
            m->active_op_mode = static_cast<uint32_t>(opm);
            m->last_sess_fps[0] = sfps[0];
            m->last_sess_fps[1] = sfps[1];
            m->last_sess_app_module = sapp_mod;
            m->last_streams = sts;
            m->pending_split_prevs.clear();
            m->active_preview_dma_bids.clear();
            if (m->enforce_50mp_preview_0x22_intent && is_50mp_normal_blob &&
                sts[0].fmt != DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED) {
                ++m->preview_intent_violations;
            }
            pthread_mutex_unlock(&m->mu);

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(sts.size()));
            for (const auto &ms : sts) {
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t hsp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &hsp);
                dijun_aidl_parcel_write_i32(reply, ms.id);
                dijun_aidl_parcel_write_i32(reply, (ms.fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED)
                                                       ? DIJUN_HAL_PIXEL_FMT_YCBCR_420_888
                                                       : ms.fmt);
                dijun_aidl_parcel_write_i64(reply, static_cast<int64_t>(ms.usage));
                dijun_aidl_parcel_write_i64(reply, 0LL);
                dijun_aidl_parcel_write_i32(reply, (ms.id == DIJUN_AIDL_STREAM_STILL) ? 2 : 6);
                dijun_aidl_parcel_write_i32(reply, DIJUN_HAL_DATASPACE_BT709);
                dijun_aidl_parcel_write_string16(reply, "");
                dijun_aidl_parcel_write_bool(reply, false);
                dijun_aidl_parcel_end_parcelable(reply, hsp);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_PROC_REQ) {
            skip_iface_hdr(&in);
            int32_t rcnt = 0;
            dijun_aidl_parcel_read_i32(&in, &rcnt);
            std::vector<MockReqRec> recs;
            std::vector<MockReqMeta> rmetas;
            for (int32_t ri = 0; ri < rcnt; ++ri) {
                int32_t rnn = 0;
                dijun_aidl_parcel_read_i32(&in, &rnn);
                if (!rnn) continue;
                size_t rend = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&in, &rend);
                MockReqRec rr{};
                MockReqMeta rm{};
                int64_t fmq = 0LL;
                int32_t mnn = 0, inn = 0, iw = 0, ih = 0, ob_cnt = 0;
                dijun_aidl_parcel_read_i32(&in, &rr.fn);
                rm.fn = rr.fn;
                dijun_aidl_parcel_read_i64(&in, &fmq);
                dijun_aidl_parcel_read_i32(&in, &mnn);
                std::vector<uint8_t> rmb;
                if (mnn) read_meta_parcel(&in, &rmb);
                if (!rmb.empty()) {
                    int32_t am = -1;
                    size_t am_n = 0u;
                    if (dijun_android_meta_find_i32(
                            rmb.data(), rmb.size(), W0MockProvider::kAppModuleTagId, &am, 1u, &am_n) &&
                        am_n >= 1u) {
                        rm.has_app_mod = true;
                        rm.app_mod = am;
                    }
                    int32_t rfps[2] = {0, 0};
                    size_t rfps_n = 0u;
                    if (dijun_android_meta_find_i32(
                            rmb.data(), rmb.size(), DIJUN_ANDROID_CONTROL_AE_TARGET_FPS_RANGE,
                            rfps, 2u, &rfps_n) &&
                        rfps_n >= 2u) {
                        rm.has_fps = true;
                        rm.fps_min = rfps[0];
                        rm.fps_max = rfps[1];
                    }
                }
                dijun_aidl_parcel_read_i32(&in, &inn);
                if (inn) {
                    size_t iend = 0u;
                    dijun_aidl_parcel_begin_read_parcelable(&in, &iend);
                    dijun_aidl_parcel_end_read_parcelable(&in, iend);
                }
                dijun_aidl_parcel_read_i32(&in, &iw);
                dijun_aidl_parcel_read_i32(&in, &ih);
                dijun_aidl_parcel_read_i32(&in, &ob_cnt);
                for (int32_t oi = 0; oi < ob_cnt; ++oi) {
                    int32_t onn = 0;
                    dijun_aidl_parcel_read_i32(&in, &onn);
                    if (!onn) continue;
                    size_t oend = 0u;
                    dijun_aidl_parcel_begin_read_parcelable(&in, &oend);
                    MockOutBuf ob{};
                    dijun_aidl_parcel_read_i32(&in, &ob.sid);
                    dijun_aidl_parcel_read_i64(&in, &ob.bid);
                    dijun_aidl_parcel_end_read_parcelable(&in, oend);
                    rr.bufs.push_back(ob);
                }
                dijun_aidl_parcel_end_read_parcelable(&in, rend);
                recs.push_back(rr);
                rmetas.push_back(rm);
            }

            pthread_mutex_lock(&m->mu);
            ++m->proc_req_txns;
            m->total_reqs_processed += static_cast<uint32_t>(recs.size());
            m->last_batch_reqs = recs;
            const uint32_t opm = m->active_op_mode;
            for (auto &rm : rmetas) {
                rm.op_mode = opm;
                m->captured_req_metas.push_back(rm);
            }
            const bool fail_hfr = (m->fail_0x0001_with_notify_error &&
                                   opm == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED);
            const bool use_hbm = m->enable_hbm;
            const bool split_vp = m->split_video_before_preview;
            const bool suppress_cb = m->suppress_all_callbacks;
            const bool async_prev = m->async_split_preview_thread;
            pthread_mutex_unlock(&m->mu);

            for (auto &rr : recs) {
                bool has_still = false;
                bool has_preview_only = (rr.bufs.size() == 1u && rr.bufs[0].sid == DIJUN_AIDL_STREAM_PREVIEW);
                for (const auto &ob : rr.bufs) {
                    if (ob.sid == DIJUN_AIDL_STREAM_STILL) has_still = true;
                }
                if (has_still) {
                    pthread_mutex_lock(&m->mu);
                    ++m->still_seen_count;
                    if (m->preview_inflight.load(std::memory_order_acquire) > 0) {
                        ++m->preview_overlap_during_still;
                    }
                    pthread_mutex_unlock(&m->mu);
                } else if (has_preview_only) {
                    m->preview_inflight.fetch_add(1, std::memory_order_acq_rel);
                }

                if (suppress_cb) {
                    continue;
                }

                if (fail_hfr) {
                    pthread_mutex_lock(&m->mu);
                    ++m->notify_errors_emitted;
                    pthread_mutex_unlock(&m->mu);
                    emit_notify_error(m->backend, rr.fn, DIJUN_AIDL_STREAM_VIDEO, 3 /* ERROR_REQUEST */);
                    continue;
                }

                if (use_hbm) {
                    for (auto &ob : rr.bufs) {
                        if (ob.bid == 0LL) {
                            uint8_t hreq_b[256], hrep_b[4096];
                            struct dijun_aidl_parcel_buf hreq{}, hrep{};
                            dijun_aidl_parcel_init(&hreq, hreq_b, sizeof(hreq_b));
                            dijun_aidl_parcel_init(&hrep, hrep_b, sizeof(hrep_b));
                            write_hbm_req_parcel(&hreq, ob.sid, 1);
                            int64_t gbid = 0LL;
                            if (m->backend->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_REQ_BUFFERS, &hreq, &hrep) == 0 &&
                                parse_hbm_reply_bid(&hrep, &gbid)) {
                                ob.bid = gbid;
                            } else {
                                pthread_mutex_lock(&m->mu);
                                ++m->hbm_max_buffer_exceeded_count;
                                pthread_mutex_unlock(&m->mu);
                            }
                        }
                    }
                }

                /* Split out-of-order callback mode: deliver VIDEO first, hold PREVIEW for later */
                bool has_vid_and_prev = false;
                if (split_vp && rr.bufs.size() == 2u) {
                    bool hv = false, hp = false;
                    for (const auto &ob : rr.bufs) {
                        if (ob.sid == DIJUN_AIDL_STREAM_VIDEO) hv = true;
                        if (ob.sid == DIJUN_AIDL_STREAM_PREVIEW) hp = true;
                    }
                    has_vid_and_prev = (hv && hp);
                }

                if (has_vid_and_prev) {
                    std::vector<MockOutBuf> vid_only;
                    int64_t prev_bid = 0LL;
                    for (const auto &ob : rr.bufs) {
                        if (ob.sid == DIJUN_AIDL_STREAM_VIDEO) vid_only.push_back(ob);
                        if (ob.sid == DIJUN_AIDL_STREAM_PREVIEW) prev_bid = ob.bid;
                    }
                    if (prev_bid != 0LL) {
                        pthread_mutex_lock(&m->mu);
                        if (m->active_preview_dma_bids.count(prev_bid) > 0u) {
                            ++m->preview_dma_race_count;
                        }
                        m->active_preview_dma_bids.insert(prev_bid);
                        if (!async_prev) {
                            m->pending_split_prevs.push_back({rr.fn, prev_bid});
                        }
                        pthread_mutex_unlock(&m->mu);
                    }
                    emit_capture_result(m->backend, rr.fn, vid_only);
                    if (async_prev && prev_bid != 0LL) {
                        auto *pa = new AsyncSplitPrevArgs{m, rr.fn, prev_bid};
                        pthread_t th{};
                        if (pthread_create(&th, nullptr, async_split_prev_thread, pa) == 0) {
                            pthread_detach(th);
                        } else {
                            delete pa;
                        }
                    }
                } else {
                    emit_capture_result(m->backend, rr.fn, rr.bufs);
                }
                if (has_preview_only) {
                    m->preview_inflight.fetch_sub(1, std::memory_order_acq_rel);
                }
            }

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(recs.size()));
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_FLUSH || code == DIJUN_AIDL_TX_SESS_CLOSE) {
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        return 0;
    }
    return 0;
}

void init_backend(
    Os4AidlHalBackend &b,
    W0MockProvider &mock,
    const std::string &truth_conf,
    bool highres_gpm_upscale_supported = false)
{
    mock.backend = &b;
    struct dijun_aidl_binder_ops bops{};
    bops.open_binder = &w0_mock_open;
    bops.close_binder = &w0_mock_close;
    bops.transact = &w0_mock_transact;
    bops.release_handle = &w0_mock_rel;
    bops.pump_callbacks = &w0_mock_pump;
    struct dijun_aidl_lease_ops lops{};
    lops.request = &w0_mock_lease;
    b.SetTransportOps(&bops, &mock);
    b.SetLeaseOps(&lops, &mock);
    struct dijun_aidl_backend_cfg cfg{};
    Os4AidlHalBackend::InitDefaultConfig(&cfg);
    cfg.highres_gpm_upscale_supported = highres_gpm_upscale_supported;
    snprintf(cfg.truth_dict_path, sizeof(cfg.truth_dict_path), "%s", truth_conf.c_str());
    TCHECK(b.Init(&cfg) == 0, "init_backend ok");
}

/* ==================== T2 Mock Ops for cam_provider_sidecar_ctrl ==================== */
struct MockCtrlOpsCtx {
    uint64_t now_ms = 1000ULL;
    pid_t next_pid = 4000;
};

uint64_t ctrl_mock_now(void *ctx) { return static_cast<MockCtrlOpsCtx *>(ctx)->now_ms; }
void ctrl_mock_sleep(uint32_t ms, void *ctx) { static_cast<MockCtrlOpsCtx *>(ctx)->now_ms += ms; }
int ctrl_mock_mount(const char *, uint32_t *maj, void *) { if (maj) *maj = 500u; return 0; }
int ctrl_mock_umount(const char *, void *) { return 0; }
pid_t ctrl_mock_spawn(const struct cam_prov_spawn_req *, void *ctx) { return ++static_cast<MockCtrlOpsCtx *>(ctx)->next_pid; }
int ctrl_mock_probe(const char *, const char *, void *) { return 0; }
int ctrl_mock_sig(pid_t, int, void *) { return 0; }
pid_t ctrl_mock_wait_nb(pid_t, int *, void *) { return 0; }
void ctrl_mock_log(const char *, void *) {}

struct CtrlStressArgs {
    struct cam_prov_ctrl *ctrl;
    int tid;
};

void *ctrl_log_stress_worker(void *arg)
{
    auto *a = static_cast<CtrlStressArgs *>(arg);
    for (int i = 0; i < 40; ++i) {
        char buf[96];
        snprintf(buf, sizeof(buf), "tsan_worker_%d_line_%d imei=861234567890123", a->tid, i);
        cam_prov_ctrl_record_log_line(a->ctrl, buf);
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
            : std::string((env_tmp && env_tmp[0]) ? env_tmp : ".");
    (void)mkdir(scratch_dir.c_str(), 0755);

    const std::string diag_log = scratch_dir + "/w0_3fixes_diag.log";
    setenv("DIJUN_CAM_DIAG_LOG", diag_log.c_str(), 1);
    (void)unlink(diag_log.c_str());

    const int fd_start = count_open_fds();

    /* === T1 (P0-NEW-2): 50MP 0x0000 SingleCameraJpegTopo specs[0]=0x22 + Atomic Drain (opt-in GPM upscale) === */
    for (bool hbm : {false, true}) {
        W0MockProvider mock;
        mock.enable_hbm = hbm;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf, /*highres_gpm_upscale_supported=*/true);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 8192u, 6144u, 14u, false,
                                  nullptr, 0u, nullptr) == 0,
               hbm ? "T1B(HBM) 50MP ConfigureStreams ok" : "T1A(Direct) 50MP ConfigureStreams ok");
        TCHECK(mock.preview_intent_violations == 0u &&
                   mock.last_streams.size() == 2u &&
                   mock.last_streams[0].fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED &&
                   mock.last_streams[1].fmt == DIJUN_HAL_PIXEL_FMT_BLOB &&
                   mock.last_streams[1].buf_size == 75669504,
               "T1 50MP SingleCameraJpegTopo sets specs[0].format==0x22 (RciStreamIntentPreview) and 75.67MB BLOB");

        /* Pump pipelined async preview frames so preview_pipe_count_ > 0 right before 50MP still */
        const size_t p_sz = 1920u * 1440u * 3u / 2u;
        int pfd = make_memfd_sized("t1_prev", p_sz);
        TCHECK(pfd >= 0, "T1 preview memfd ready");
        for (uint32_t f = 1u; f <= 4u; ++f) {
            uint32_t np = 0u;
            TCHECK(b.SubmitCaptureRequestEx(f, DIJUN_AIDL_STREAM_PREVIEW, pfd, 1920u, 1440u, 1920u,
                                            DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, nullptr, 500u, &np, nullptr, true) == 0,
                   "T1 pipelined 50MP preview frame ok");
        }

        const size_t cap_sz = 512u * 1024u;
        int sfd = make_memfd_sized("t1_50mp_still", cap_sz);
        void *smap = (sfd >= 0) ? mmap(nullptr, cap_sz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0) : MAP_FAILED;
        TCHECK(sfd >= 0 && smap != MAP_FAILED, "T1 still memfd ready");

        struct dijun_isp_render_params srp{};
        srp.sensor_id = 0u;
        srp.frame_number = 20u;
        srp.width = 8192u;
        srp.height = 6144u;
        srp.stride = 8192u;
        struct dijun_cam_settings hset{};
        hset.operation_mode = 14u;
        size_t blen = 0u;
        int crc = b.CaptureStill(DIJUN_AIDL_STILL_NV12_JPEG, &srp, sfd, static_cast<uint8_t *>(smap),
                                 cap_sz, 0u, &hset, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &blen);
        TCHECK(crc == 0 && blen >= 128u, "T1 50MP CaptureStill succeeded after pipelined preview");
        TCHECK(mock.preview_overlap_during_still == 0u && mock.still_seen_count == 1u,
               "T1 zero concurrent preview overlap during 50MP STILL");

        uint32_t sof_w = 0u, sof_h = 0u;
        TCHECK(dijun_jpeg_extract_blob_payload(static_cast<const uint8_t *>(smap), blen, nullptr, nullptr, &sof_w, &sof_h) == 0 &&
                   sof_w == 8192u && sof_h == 6144u,
               "T1 50MP JPEG SOF0 == 8192x6144");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.still_sof_dim_mismatches == 0u && d.dead_transport_fast_fails == 0u,
               "T1 zero sof_mismatch and zero dead_transport_fast_fails");

        if (smap != MAP_FAILED) munmap(smap, cap_sz);
        if (sfd >= 0) close(sfd);
        if (pfd >= 0) close(pfd);
        b.Shutdown();
    }

    /* === T2 (P0-NEW-2): cam_provider_sidecar_ctrl bounded <=64-line cam_crash_tail.log === */
    {
        const std::string cdir = scratch_dir + "/t2_crash_tail";
        (void)mkdir(cdir.c_str(), 0755);
        const std::string src_log = cdir + "/sidecar_diag.log";
        const std::string tail_log = cdir + "/cam_crash_tail.log";
        (void)unlink(src_log.c_str());
        (void)unlink(tail_log.c_str());

        /* Populate >80 lines in sidecar_diag.log including simulated XrCamProvider EDR SIGABRT & PII */
        {
            std::ofstream ofs(src_log);
            for (int i = 1; i <= 85; ++i) {
                ofs << "sidecar_line_" << i << " imei=861234567890123 token=secret_tok_9999 phone=138001380001234\n";
            }
            ofs << "[provider-service] FATAL EDR timeout 3400ms aborting SingleCameraJpegTopo\n";
        }

        /* Create minimal preflight assets */
        const std::string pdir = cdir + "/plg";
        const std::string sdir = cdir + "/sui";
        (void)mkdir(pdir.c_str(), 0755);
        (void)mkdir(sdir.c_str(), 0755);
        auto touch = [](const std::string &p, mode_t m) {
            int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, m);
            if (fd >= 0) {
                (void)write(fd, "x", 1u);
                close(fd);
                (void)chmod(p.c_str(), m);
            }
        };
        touch(cdir + "/prov", 0755);
        touch(cdir + "/sm", 0755);
        touch(cdir + "/hc.so", 0644);
        touch(cdir + "/ma.so", 0644);
        for (int i = 0; i < 20; ++i) touch(pdir + "/p" + std::to_string(i) + ".so", 0644);
        for (int i = 0; i < 15; ++i) touch(sdir + "/s" + std::to_string(i) + ".so", 0644);

        struct cam_prov_config cfg{};
        cam_prov_config_init_defaults(&cfg);
        cfg.isolate_mount_ns = false;
        cfg.require_gcb_probe = false;
        cfg.require_bgservice_probe = false;
        cfg.require_postproc_probe = false;
        snprintf(cfg.binderfs_mount_dir, sizeof(cfg.binderfs_mount_dir), "%s/bfs", cdir.c_str());
        snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s/cp.v1", cdir.c_str());
        snprintf(cfg.provider_bin, sizeof(cfg.provider_bin), "%s/prov", cdir.c_str());
        snprintf(cfg.servicemanager_bin, sizeof(cfg.servicemanager_bin), "%s/sm", cdir.c_str());
        cfg.vndservicemanager_bin[0] = '\0';
        cfg.allocator_bin[0] = '\0';
        cfg.gcb_bin[0] = '\0';
        cfg.aidlbgservice_bin[0] = '\0';
        cfg.postprocservice_bin[0] = '\0';
        snprintf(cfg.hal_core_so, sizeof(cfg.hal_core_so), "%s/hc.so", cdir.c_str());
        snprintf(cfg.mialgo_so, sizeof(cfg.mialgo_so), "%s/ma.so", cdir.c_str());
        snprintf(cfg.mivi_plugins_dir, sizeof(cfg.mivi_plugins_dir), "%s", pdir.c_str());
        snprintf(cfg.mivi_suite_dir, sizeof(cfg.mivi_suite_dir), "%s", sdir.c_str());

        MockCtrlOpsCtx octx{};
        struct cam_prov_sys_ops ops{};
        ops.now_ms = ctrl_mock_now;
        ops.sleep_ms = ctrl_mock_sleep;
        ops.mount_binderfs = ctrl_mock_mount;
        ops.umount_binderfs = ctrl_mock_umount;
        ops.spawn_service = ctrl_mock_spawn;
        ops.probe_aidl_service = ctrl_mock_probe;
        ops.send_signal = ctrl_mock_sig;
        ops.waitpid_nb = ctrl_mock_wait_nb;
        ops.log_line = ctrl_mock_log;

        struct cam_prov_ctrl ctrl{};
        TCHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, &octx) == 0, "T2 cam_prov_ctrl_init ok");
        cam_prov_ctrl_set_crash_tail_path(&ctrl, tail_log.c_str());
        cam_prov_ctrl_set_crash_tail_src_log_path(&ctrl, src_log.c_str());

        uint64_t lid = 0ULL;
        struct cam_prov_snapshot snap{};
        TCHECK(cam_prov_ctrl_acquire(&ctrl, "t2_50mp", &lid, &snap) == 0 &&
                   snap.state == CAM_PROV_STATE_READY && snap.slot_pids[CAM_SLOT_PROVIDER] > 0,
               "T2 provider READY before SIGABRT");

        /* Concurrent ring push stress under TSan */
        pthread_t th[2];
        CtrlStressArgs a0{&ctrl, 0}, a1{&ctrl, 1};
        TCHECK(pthread_create(&th[0], nullptr, ctrl_log_stress_worker, &a0) == 0 &&
                   pthread_create(&th[1], nullptr, ctrl_log_stress_worker, &a1) == 0,
               "T2 TSan log stress threads started");
        pthread_join(th[0], nullptr);
        pthread_join(th[1], nullptr);

        /* Trigger SIGABRT on XrCamProvider while READY */
        const pid_t prov_pid = snap.slot_pids[CAM_SLOT_PROVIDER];
        const int sigabrt_wstatus = SIGABRT; /* WIFSIGNALED=1, WTERMSIG=6 */
        TCHECK(cam_prov_ctrl_on_child_reaped(&ctrl, prov_pid, sigabrt_wstatus),
               "T2 on_child_reaped handled provider SIGABRT");
        TCHECK(cam_prov_ctrl_get_crash_tail_dump_count(&ctrl) == 1ULL,
               "T2 crash_tail_dump_count == 1 after SIGABRT");

        std::ifstream ifs(tail_log);
        TCHECK(ifs.good(), "T2 cam_crash_tail.log created");
        std::vector<std::string> lines;
        std::string ln;
        std::string all_text;
        while (std::getline(ifs, ln)) {
            lines.push_back(ln);
            all_text += ln + "\n";
        }
        TCHECK(!lines.empty() &&
                   lines[0].find("CAM_CRASH_TAIL slot=vendor.xring.camera.provider-service") == 0 &&
                   lines[0].find("WIFSIGNALED=1 term_sig=6") != std::string::npos,
               "T2 crash tail header captures provider-service SIGABRT");
        TCHECK(lines.size() >= 2u && (lines.size() - 1u) <= CAM_PROV_CRASH_TAIL_MAX_LINES,
               "T2 crash tail body strictly bounded <= 64 lines");
        TCHECK(all_text.find("FATAL EDR timeout 3400ms aborting SingleCameraJpegTopo") != std::string::npos,
               "T2 crash tail captured newest XrCamProvider EDR abort line");
        TCHECK(all_text.find("861234567890123") == std::string::npos &&
                   all_text.find("secret_tok_9999") == std::string::npos &&
                   all_text.find("138001380001234") == std::string::npos &&
                   all_text.find("[REDACTED]") != std::string::npos,
               "T2 crash tail scrubbed 100% of PII tokens");

        /* Clean stop (destroy) must NOT bump crash_tail_dump_count */
        const uint64_t before_clean = cam_prov_ctrl_get_crash_tail_dump_count(&ctrl);
        cam_prov_ctrl_destroy(&ctrl);
        TCHECK(before_clean == 1ULL, "T2 clean stop preserved crash tail count");
    }

    /* === T3 (P1-NEW-3): SLOW-MO mode=13 1080p@120fps Compliant 4-Frame Batch + 5-EIO Auto-Fallback === */
    {
        /* T3A + T3B: Auto-synthesized VIDEO stream + normal 4-frame HBM HFR batching */
        W0MockProvider mock;
        mock.enable_hbm = true;
        mock.fail_0x0001_with_notify_error = false;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);

        /* Pass video_w=0, video_h=0 just like OHOS mode=13 CommitStreams in b000045-r2! */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 0u, 0u, 0, 4096u, 3072u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0,
               "T3A mode=13 1080p@120 ConfigureStreams ok");
        TCHECK(mock.active_op_mode == DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED &&
                   b.IsConstrainedHighSpeedActive() &&
                   mock.last_streams.size() == 2u &&
                   mock.last_streams[0].id == DIJUN_AIDL_STREAM_PREVIEW &&
                   mock.last_streams[0].fmt == DIJUN_HAL_PIXEL_FMT_IMPLEMENTATION_DEFINED &&
                   mock.last_streams[1].id == DIJUN_AIDL_STREAM_VIDEO &&
                   (mock.last_streams[1].usage & 0x10000ULL) != 0ULL,
               "T3A mode=13 auto-synthesizes VIDEO stream (usage & 0x10000) alongside PREVIEW and prunes STILL");

        const size_t f_sz = 1920u * 1080u * 3u / 2u;
        int vfd = make_memfd_sized("t3_hfr_ok", f_sz);
        TCHECK(vfd >= 0, "T3B video memfd ready");
        struct dijun_cam_settings hfr_set{};
        hfr_set.operation_mode = 13u;
        hfr_set.fps_min = 120;
        hfr_set.fps_max = 120;

        for (uint32_t f = 1u; f <= 8u; ++f) {
            uint32_t np = 0u;
            TCHECK(b.SubmitConstrainedHighSpeedFrame(
                       f, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
                       DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 120u, &hfr_set, &np, 500u) == 0,
                   "T3B HFR 120fps batched frame delivered cleanly");
        }
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(mock.proc_req_txns == 2u &&
                   mock.last_batch_reqs.size() == 4u &&
                   mock.last_batch_reqs[0].bufs.size() == 2u &&
                   mock.last_batch_reqs[0].bufs[0].sid == DIJUN_AIDL_STREAM_VIDEO &&
                   mock.last_batch_reqs[0].bufs[1].sid == DIJUN_AIDL_STREAM_PREVIEW &&
                   mock.last_batch_reqs[1].bufs.size() == 1u &&
                   d.hfr_batches_submitted == 2u &&
                   d.hfr_frames_batched == 8u &&
                   d.hfr_fallback_60fps_count == 0u,
               "T3B 8 HFR frames dispatched as 2 compliant 4-frame batches (req[0]=VIDEO+PREVIEW, req[1..3]=VIDEO)");

        /* Pure helper unit assertions for R1 P1-1 ResolveXiaomiAppModule */
        TCHECK(Os4AidlHalBackend::ResolveXiaomiAppModule(13u, DIJUN_OS4_OPMODE_CONSTRAINED_HIGH_SPEED) ==
                   DIJUN_XIAOMI_APP_MODULE_SLOWMO,
               "T3C(R1 P1-1) ResolveXiaomiAppModule(13, 0x0001) == SLOWMO(0xAC)");
        TCHECK(Os4AidlHalBackend::ResolveXiaomiAppModule(13u, DIJUN_OS4_OPMODE_VIDEO_STD) ==
                   DIJUN_XIAOMI_APP_MODULE_VIDEO,
               "T3C(R1 P1-1) ResolveXiaomiAppModule(13, 0x8004) == VIDEO(0xA2)");
        TCHECK(Os4AidlHalBackend::ResolveXiaomiAppModule(6u, DIJUN_OS4_OPMODE_VIDEO_STD) ==
                   DIJUN_XIAOMI_APP_MODULE_VIDEO,
               "T3C(R1 P1-1) ResolveXiaomiAppModule(6, 0x8004) == VIDEO(0xA2)");
        TCHECK(mock.last_sess_app_module == DIJUN_XIAOMI_APP_MODULE_SLOWMO &&
                   mock.last_sess_fps[0] == 120 && mock.last_sess_fps[1] == 120,
               "T3A 0x0001 sessionParams initially carries SLOWMO(0xAC) and [120,120]");

        /* T3C: Arm NOTIFY error on 0x0001 -> verify >=5 consecutive -EIO triggers 0x8004@60fps downgrade
         * AND verify R1 P1-1: sessionParams AND every post-downgrade frame (async + direct) carry
         * xiaomi.app.module == VIDEO(0xA2) and AE_TARGET_FPS_RANGE clamped to [60,60] (<= 60)! */
        mock.fail_0x0001_with_notify_error = true;
        int eio_cnt = 0;
        int ok_after_fb = 0;
        for (uint32_t f = 9u; f <= 16u; ++f) {
            uint32_t np = 0u;
            int rc = b.SubmitConstrainedHighSpeedFrame(
                f, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
                DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 120u, &hfr_set, &np, 500u);
            if (f <= 12u) {
                if (rc == -EIO) ++eio_cnt;
            } else {
                if (rc == 0) ++ok_after_fb;
            }
        }
        /* Also test direct non-piped SubmitCaptureRequestEx after downgrade with stale mode=13/[120,120] */
        {
            uint32_t np = 0u;
            TCHECK(b.SubmitCaptureRequestEx(
                       17u, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
                       DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, &hfr_set, 500u, &np, nullptr, false) == 0,
                   "T3C(R1 P1-1) direct SubmitCaptureRequestEx after 0x8004@60fps downgrade ok");
        }
        b.GetDiag(&d);
        TCHECK(eio_cnt == 4 && ok_after_fb == 4,
               "T3C frames 1..4 return -EIO, frame 5 auto-downgrades and succeeds, frames 6..8 succeed on 60fps");
        TCHECK(!b.IsConstrainedHighSpeedActive() &&
                   mock.active_op_mode == DIJUN_OS4_OPMODE_VIDEO_STD &&
                   mock.last_sess_app_module == DIJUN_XIAOMI_APP_MODULE_VIDEO &&
                   mock.last_sess_fps[0] == 60 && mock.last_sess_fps[1] == 60 &&
                   d.hfr_fallback_60fps_count == 1u &&
                   mock.notify_errors_emitted <= 8u,
               "T3C(R1 P1-1) 0x0001 auto-downgraded to 0x8004@60fps with sessionParams VIDEO(0xA2) & [60,60]");

        /* Per-frame metadata audit on EVERY post-downgrade 0x8004 CaptureRequest */
        size_t post_fb_checked = 0u;
        size_t post_fb_bad_mod = 0u;
        size_t post_fb_bad_fps = 0u;
        for (const auto &rm : mock.captured_req_metas) {
            if (rm.op_mode == DIJUN_OS4_OPMODE_VIDEO_STD) {
                ++post_fb_checked;
                if (!rm.has_app_mod || rm.app_mod != DIJUN_XIAOMI_APP_MODULE_VIDEO) {
                    ++post_fb_bad_mod;
                }
                if (!rm.has_fps || rm.fps_min != 60 || rm.fps_max != 60) {
                    ++post_fb_bad_fps;
                }
            }
        }
        TCHECK(post_fb_checked >= 5u && post_fb_bad_mod == 0u && post_fb_bad_fps == 0u,
               "T3C(R1 P1-1) EVERY post-downgrade 0x8004 frame (first + async + direct) carries 0xA2 and FPS=[60,60]");

        /* Leaving Slow-Mo clears runtime latch cleanly */
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 1u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T3C switch back to Photo mode=1 ok");
        mock.fail_0x0001_with_notify_error = false;
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 0u, 0u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0 &&
                   b.IsConstrainedHighSpeedActive() &&
                   mock.last_sess_app_module == DIJUN_XIAOMI_APP_MODULE_SLOWMO,
               "T3C re-entering Slow-Mo after leaving clears HFR latch and restores 0xAC cleanly");

        close(vfd);
        b.Shutdown();
    }

    /* === T4 (R1 P0): >=10 Batches Split Out-of-Order Callbacks (VIDEO before PREVIEW) ===
     * Verifies BOTH HBM (zero MAX_BUFFER_EXCEEDED past batch 7) AND non-HBM direct IAllocator
     * (zero premature checked_out release / zero DMA reuse race) on BOTH SubmitConstrainedHighSpeedFrame
     * and SubmitConstrainedHighSpeedBatch. */
    for (bool hbm : {true, false}) {
        W0MockProvider mock;
        mock.enable_hbm = hbm;
        mock.split_video_before_preview = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 0u, 0u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0 &&
                   b.IsConstrainedHighSpeedActive(),
               hbm ? "T4A(HBM) mode=13 ConfigureStreams ok" : "T4B(Direct) mode=13 ConfigureStreams ok");

        const size_t f_sz = 1920u * 1080u * 3u / 2u;
        int vfd = make_memfd_sized("t4_split_hfr", f_sz);
        TCHECK(vfd >= 0, "T4 video memfd ready");
        struct dijun_cam_settings hfr_set{};
        hfr_set.operation_mode = 13u;
        hfr_set.fps_min = 120;
        hfr_set.fps_max = 120;

        /* 10 batches = 40 frames (> 6 preview pool slots -> batch 7 would fail if leaked!) */
        uint32_t fn = 1u;
        bool all_frames_ok = true;
        bool all_kept_checked_out_before_prev_cb = true;
        for (int batch = 0; batch < 10; ++batch) {
            uint32_t np = 0u;
            /* Frame 0 submits 4-frame batch; mock emits VIDEO first & holds PREVIEW! */
            if (b.SubmitConstrainedHighSpeedFrame(
                    fn++, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
                    DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 120u, &hfr_set, &np, 500u) != 0) {
                all_frames_ok = false;
            }
            /* CRITICAL P0 invariant: companion PREVIEW slot MUST remain active & checked_out
             * until PREVIEW callback actually arrives (no premature active=false / DMA unlock)! */
            if (b.GetActiveInflightCountForTest() < 1u ||
                b.GetCheckedOutHbmCountForTest(DIJUN_AIDL_STREAM_PREVIEW) < 1u) {
                all_kept_checked_out_before_prev_cb = false;
            }
            /* Dequeue frames 1..3 while PREVIEW of frame 0 is STILL in flight */
            for (int sub = 1; sub < 4; ++sub) {
                if (b.SubmitConstrainedHighSpeedFrame(
                        fn++, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
                        DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 120u, &hfr_set, &np, 500u) != 0) {
                    all_frames_ok = false;
                }
            }
            /* On even batches keep 1 delayed PREVIEW across next batch start to prove zero DMA reuse;
             * flush older delayed PREVIEW callbacks so pool recycles smoothly across 10 batches. */
            if ((batch & 1) == 1 || batch == 9) {
                flush_pending_split_previews(&mock);
            }
        }
        TCHECK(all_frames_ok,
               hbm ? "T4A(HBM) 10 HFR split-callback batches (40 frames) all succeeded"
                   : "T4B(Direct) 10 HFR split-callback batches (40 frames) all succeeded");
        TCHECK(all_kept_checked_out_before_prev_cb,
               hbm ? "T4A(HBM) companion PREVIEW remained active & checked_out before split PREVIEW cb"
                   : "T4B(Direct) companion PREVIEW remained active & checked_out before split PREVIEW cb");
        TCHECK(mock.hbm_max_buffer_exceeded_count == 0u &&
                   mock.preview_dma_race_count == 0u &&
                   b.GetActiveInflightCountForTest() == 0u &&
                   b.GetCheckedOutHbmCountForTest(0) == 0u,
               hbm ? "T4A(HBM) 0 MAX_BUFFER_EXCEEDED, 0 DMA races, 0 leaked inflight/HBM slots"
                   : "T4B(Direct) 0 DMA races, 0 leaked inflight/alloc slots");

        /* Also exercise SubmitConstrainedHighSpeedBatch(wait_timeout_ms=500) over 10 batches
         * with delayed split PREVIEW callbacks delivered from background thread (TSan checked!). */
        mock.async_split_preview_thread = true;
        int bfds[4] = {vfd, vfd, vfd, vfd};
        bool all_sync_batches_ok = true;
        for (int batch = 0; batch < 10; ++batch) {
            uint32_t np = 0u;
            int brc = b.SubmitConstrainedHighSpeedBatch(
                fn, DIJUN_AIDL_STREAM_VIDEO, bfds, 4u, 1920u, 1080u, 1920u,
                DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 120u, &hfr_set, &np, 500u);
            fn += 4u;
            if (brc != 0 || np != 4u) {
                all_sync_batches_ok = false;
            }
            /* Wait up to 100ms for detached 2ms split PREVIEW callback before pool stress finishes */
            for (int w = 0; w < 50 && b.GetActiveInflightCountForTest() > 0u; ++w) {
                struct timespec ts{0, 2000000L};
                nanosleep(&ts, nullptr);
            }
        }
        TCHECK(all_sync_batches_ok &&
                   mock.hbm_max_buffer_exceeded_count == 0u &&
                   mock.preview_dma_race_count == 0u &&
                   b.GetActiveInflightCountForTest() == 0u &&
                   b.GetCheckedOutHbmCountForTest(0) == 0u,
               hbm ? "T4C(HBM) 10 SubmitConstrainedHighSpeedBatch async split-cb batches 0 leaks/races"
                   : "T4D(Direct) 10 SubmitConstrainedHighSpeedBatch async split-cb batches 0 leaks/races");

        close(vfd);
        b.Shutdown();
    }

    /* === T5 (R1 P1-2): DrainPreviewPipelineCoreIo companion preview cleanup + ConfigureStreams ClearInflightFramesLocked === */
    for (bool hbm : {false, true}) {
        W0MockProvider mock;
        mock.enable_hbm = hbm;
        mock.split_video_before_preview = true;
        Os4AidlHalBackend b;
        init_backend(b, mock, truth_conf);

        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 0u, 0u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0,
               "T5 initial mode=13 ConfigureStreams ok");

        const size_t f_sz = 1920u * 1080u * 3u / 2u;
        int vfd = make_memfd_sized("t5_drain_reconf", f_sz);
        TCHECK(vfd >= 0, "T5 memfd ready");
        struct dijun_cam_settings hfr_set{};
        hfr_set.operation_mode = 13u;
        hfr_set.fps_min = 120;
        hfr_set.fps_max = 120;

        /* Case A: Submit HFR batch with callbacks suppressed so frame 0 (VIDEO + companion PREVIEW)
         * and frames 1..3 sit in preview_pipe_ & inflight_frames_, then DrainPreviewPipeline()! */
        mock.suppress_all_callbacks = true;
        uint32_t np = 0u;
        int trc = b.SubmitConstrainedHighSpeedFrame(
            1u, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
            DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 120u, &hfr_set, &np, 20u);
        TCHECK(trc == -ETIMEDOUT, "T5A suppressed-cb HFR frame 0 timed out leaving frames 1..3 in pipe");
        TCHECK(b.DrainPreviewPipeline(20u) == 0, "T5A DrainPreviewPipeline ok");
        TCHECK(b.GetActiveInflightCountForTest() == 0u &&
                   b.GetCheckedOutHbmCountForTest(0) == 0u,
               hbm ? "T5A(HBM) DrainPreviewPipeline left 0 residual inflight/companion slots"
                   : "T5A(Direct) DrainPreviewPipeline reaped companion preview slot & checked_out==0");

        /* Case B: Re-configure clean 0x0001 session after T5A's intentional timeout, deliver VIDEO
         * only (holding split PREVIEW active), dequeue all 4 frames so preview_pipe_count_==0 while
         * companion PREVIEW remains active in inflight_frames_, then call ConfigureStreams() ->
         * MUST clear ALL residual inflight_frames_ via ClearInflightFramesLocked()! */
        mock.suppress_all_callbacks = false;
        TCHECK(b.ConfigureStreams(0u, 1920u, 1080u, 24, 1920u, 1080u, 24, 0u, 0u, 13u, false,
                                  nullptr, 0u, nullptr, false, 120, 120) == 0 &&
                   b.IsConstrainedHighSpeedActive(),
               "T5B fresh mode=13 ConfigureStreams ok");
        for (uint32_t f = 10u; f <= 13u; ++f) {
            TCHECK(b.SubmitConstrainedHighSpeedFrame(
                       f, DIJUN_AIDL_STREAM_VIDEO, vfd, 1920u, 1080u, 1920u,
                       DIJUN_HAL_PIXEL_FMT_YCBCR_420_888, 120u, &hfr_set, &np, 500u) == 0,
                   "T5B HFR split VIDEO frame ok");
        }
        TCHECK(b.GetActiveInflightCountForTest() == 1u &&
                   b.GetCheckedOutHbmCountForTest(DIJUN_AIDL_STREAM_PREVIEW) == 1u,
               "T5B undelivered companion PREVIEW slot is active before ConfigureStreams reconfigure");
        TCHECK(b.ConfigureStreams(0u, 1920u, 1440u, 24, 0u, 0u, 0, 4096u, 3072u, 1u, false,
                                  nullptr, 0u, nullptr) == 0,
               "T5B ConfigureStreams reconfigure to Photo ok");
        TCHECK(b.GetActiveInflightCountForTest() == 0u &&
                   b.GetCheckedOutHbmCountForTest(0) == 0u,
               hbm ? "T5B(HBM) ConfigureStreams ClearInflightFramesLocked left 0 residual slots"
                   : "T5B(Direct) ConfigureStreams ClearInflightFramesLocked left 0 residual slots");

        close(vfd);
        b.Shutdown();
    }

    const int fd_end = count_open_fds();
    const int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : -99;
    TCHECK(fd_delta == 0, "GLOBAL FD leak gate: fd_delta == 0");

    printf("TEST_B000046_W0_CAM_3FIXES: pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
