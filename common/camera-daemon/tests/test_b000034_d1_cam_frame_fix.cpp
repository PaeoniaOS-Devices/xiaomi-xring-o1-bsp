// SPDX-License-Identifier: Apache-2.0
/*
 * b000034 Track-A (D1 Camera Last-Hop Frame Closure) Adversarial Regression Suite
 * Runs under Normal, ASan+UBSan+LSan, and TSan with strict fail=0 and fd_delta=0.
 *
 * Covers all 4 real-silicon b000033 defects & edge cases:
 *   T1: Front sensor=1 + PORTRAIT(mode=3) + UpdateSettings-before-ConfigureStreams
 *       must open vendor_xring/1 (active_ohos_sensor==1, NEVER 4 / vendor_xring/0);
 *       Rear logical sensor=0 must preserve 0x9002 SAT (NEVER downgrade to wide 4);
 *       All 4 lenses (uw06/wide1/tele5/front) switch cleanly;
 *       OHOS_CONTROL_CAPTURE_MIRROR_SUPPORTED (0x10000018) matches .130 PhotoOutput::IsMirrorSupported
 *       for PORTRAIT(3), CAPTURE(1), NORMAL(0), VIDEO(2), NIGHT(4).
 *   T2: Real IAllocator/default::allocate2 over Binder -> genuine XRING 2fd+45int DMA-BUF pool
 *       + auto HBM registration + NV21(0x11)->NV12(0x23) VU->UV chroma alignment + multi-mode
 *       continuous frame delivery (Preview/Portrait/Still/Video x 4 lenses) with
 *       requests_sent>0 & frames_delivered>0 & real-time cam_aidl_backend_diag.txt flush;
 *       plus HBM requestStreamBuffers/returnStreamBuffers using genuine IAllocator buffers.
 *   T3: DefaultTransact strictly bounded timeout on hung Binder peer (no 15s/33s deadlock),
 *       concurrent DefaultCloseBinder non-blocking slice handoff (TSan-verified),
 *       CloseActiveSessionIo skips FLUSH/CLOSE on transport_dead_,
 *       DijunCameraDeviceImpl Reset/SetColorCube(disable)/Close fast teardown without 15s cascade,
 *       and full reclaim to cam_s1 resident=0 + camera_active.state="0\n" + subsequent recovery.
 *   T4: cam_provider_sidecar_ctrl default_spawn_service enforces chdir("/") in child before execve
 *       even when parent CWD is a nested temp directory (ensures relative
 *       "odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json" resolves inside chroot root).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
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
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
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
    return cnt - 1;
}

uint64_t mono_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

std::string read_text_file(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    char buf[8192];
    std::string out;
    for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r <= 0) break;
        out.append(buf, static_cast<size_t>(r));
    }
    close(fd);
    return out;
}

int make_memfd(const char *name, size_t sz)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    if (fd < 0) return -1;
    if (ftruncate(fd, static_cast<off_t>(sz)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* ==================== Mock 11-Camera AIDL Provider + Real IAllocator/default ==================== */

struct AllocMemfdRecord {
    int64_t  buffer_id;
    int      share_fd;
    int      attr_fd;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    int32_t  format;
    uint32_t size;
};

struct CachedPeerBuf {
    int      share_fd;
    uint32_t width;
    uint32_t height;
    uint32_t p0_off;
    uint32_t p0_stride;
    uint32_t p1_off;
    uint32_t p1_stride;
    bool     is_nv21;
};

struct MockSiliconAidlPeer {
    Os4AidlHalBackend *backend = nullptr;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

    bool allocator_enabled = true;
    bool allocator_wrong_iface = false;
    bool use_nv21_override = false;
    bool use_alloc_nv21_with_0x23_override = false;
    bool simulate_afbc_fallback = false;
    bool use_nonzero_p0_off = false;
    bool use_hbm_mode = false;
    bool inject_proc_req_timeout = false;
    bool inject_async_release_fence = false;
    int32_t configure_max_buffers = 4;

    uint32_t provider_handle = 100u;
    uint32_t allocator_handle = 200u;
    uint32_t open_device_calls = 0u;
    uint32_t configure_calls = 0u;
    uint32_t allocate2_calls = 0u;
    uint32_t allocate2_afbc_rejects = 0u;
    uint32_t proc_req_calls = 0u;
    uint32_t cache_reuse_hits = 0u;
    uint32_t hbm_cache_reuse_hits = 0u;
    uint32_t hbm_empty_req_hits = 0u;
    uint32_t metadata_crop_valid_hits = 0u;
    uint32_t release_fence_emitted = 0u;
    uint32_t flush_calls = 0u;
    uint32_t close_calls = 0u;
    uint32_t last_configured_op_mode = 0u;
    std::string last_opened_aidl_id;
    std::string opened_cam_by_handle[16];

    /* Real stock BufferHandleCache::importBuffer simulation (libmicamera_aidl_utils.so @ 0x241d4):
     * first use of bufferId MUST send 2fd+45int; reuse MUST send empty NativeHandle (0fd+0int)! */
    std::unordered_map<int64_t, CachedPeerBuf> cached_bufs;

    /* Background async fence signaller threads (joined cleanly before Cleanup/dtor) */
    std::vector<pthread_t> fence_threads;

    /* Keep peer's own dup'd FDs for allocated buffers so mock provider can render pixels into them
     * (just like real ISP/VEU writes into the imported DMA-BUF fd!), closed cleanly in Cleanup(). */
    std::vector<AllocMemfdRecord> alloc_records;

    void ClearCacheLocked()
    {
        for (auto &kv : cached_bufs) {
            if (kv.second.share_fd >= 0) close(kv.second.share_fd);
        }
        cached_bufs.clear();
    }

    void JoinFenceThreads()
    {
        std::vector<pthread_t> tids;
        pthread_mutex_lock(&mu);
        tids.swap(fence_threads);
        pthread_mutex_unlock(&mu);
        for (size_t i = 0; i < tids.size(); ++i) {
            pthread_join(tids[i], nullptr);
        }
    }

    void Cleanup()
    {
        JoinFenceThreads();
        pthread_mutex_lock(&mu);
        ClearCacheLocked();
        for (size_t i = 0; i < alloc_records.size(); ++i) {
            if (alloc_records[i].share_fd >= 0) close(alloc_records[i].share_fd);
            if (alloc_records[i].attr_fd >= 0) close(alloc_records[i].attr_fd);
        }
        alloc_records.clear();
        pthread_mutex_unlock(&mu);
    }

    ~MockSiliconAidlPeer()
    {
        Cleanup();
        pthread_mutex_destroy(&mu);
    }
};

static void write_vtag(struct dijun_aidl_parcel_buf *p, int32_t tag_id, const char *name, int32_t type)
{
    dijun_aidl_parcel_write_i32(p, 1);
    size_t sp = 0u;
    dijun_aidl_parcel_begin_parcelable(p, &sp);
    dijun_aidl_parcel_write_i32(p, tag_id);
    dijun_aidl_parcel_write_string16(p, name);
    dijun_aidl_parcel_write_i32(p, type);
    dijun_aidl_parcel_end_parcelable(p, sp);
}

static size_t build_cam_chars(
    uint8_t *buf, size_t cap,
    uint8_t facing, float focal_mm, int32_t active_w, int32_t active_h,
    int32_t role_id, const char *phys_ids_z, size_t phys_ids_len,
    bool advertise_hbm = false)
{
    int32_t arr[4] = {0, 0, active_w, active_h};
    uint8_t hbm_ver = 0u; /* HIDL_DEVICE_3_5 */
    uint32_t tags[7];
    uint8_t types[7];
    uint32_t counts[7];
    const void *datas[7];
    size_t n = 0u;

    tags[n] = DIJUN_ANDROID_LENS_FACING; types[n] = 0u; counts[n] = 1u; datas[n++] = &facing;
    tags[n] = DIJUN_ANDROID_LENS_INFO_AVAILABLE_FOCAL_LENGTHS; types[n] = 2u; counts[n] = 1u; datas[n++] = &focal_mm;
    tags[n] = DIJUN_ANDROID_SENSOR_INFO_ACTIVE_ARRAY_SIZE; types[n] = 1u; counts[n] = 4u; datas[n++] = arr;
    tags[n] = 0x80010001u; /* com.xiaomi.cameraid.role.cameraId */
    types[n] = 1u; counts[n] = 1u; datas[n++] = &role_id;
    if (advertise_hbm) {
        tags[n] = DIJUN_ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION;
        types[n] = 0u;
        counts[n] = 1u;
        datas[n++] = &hbm_ver;
    }
    if (phys_ids_z && phys_ids_len > 0u) {
        tags[n] = DIJUN_ANDROID_LOGICAL_MULTI_CAMERA_PHYSICAL_IDS;
        types[n] = 0u;
        counts[n] = static_cast<uint32_t>(phys_ids_len);
        datas[n++] = phys_ids_z;
    }
    return dijun_android_meta_build_simple(buf, cap, tags, types, counts, datas, n);
}

static void render_deterministic_yuv(
    int fd, uint32_t w, uint32_t h, uint32_t p0_off, uint32_t stride, uint32_t p1_off, uint32_t p1_stride,
    bool is_nv21, uint32_t frame_num)
{
    if (fd < 0 || w < 2u || h < 2u) return;
    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size <= 0) return;
    const size_t sz = static_cast<size_t>(st.st_size);
    void *m = mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) return;
    auto *p = static_cast<uint8_t *>(m);
    const uint8_t y_base = static_cast<uint8_t>(0x30u + (frame_num & 0x3fu));
    const uint8_t u_val = static_cast<uint8_t>(0x52u);
    const uint8_t v_val = static_cast<uint8_t>(0xA7u);
    for (uint32_t y = 0u; y < h; ++y) {
        size_t off = static_cast<size_t>(p0_off) + static_cast<size_t>(y) * stride;
        if (off + w <= sz) {
            memset(p + off, static_cast<int>(static_cast<uint8_t>(y_base + (y & 7u))), w);
        }
    }
    for (uint32_t y = 0u; y < h / 2u; ++y) {
        size_t off = static_cast<size_t>(p1_off) + static_cast<size_t>(y) * p1_stride;
        if (off + w <= sz) {
            for (uint32_t x = 0u; x + 1u < w; x += 2u) {
                if (is_nv21) {
                    p[off + x] = v_val;      /* V first (NV21) */
                    p[off + x + 1u] = u_val; /* U second */
                } else {
                    p[off + x] = u_val;      /* U first (NV12) */
                    p[off + x + 1u] = v_val; /* V second */
                }
            }
        }
    }
    munmap(m, sz);
}

struct AsyncFenceRenderArg {
    int      render_fd_dup;
    int      fence_wr_fd;
    uint32_t w, h, p0_off, p0_stride, p1_off, p1_stride;
    bool     is_nv21;
    uint32_t frame_num;
};

static void *async_fence_render_thread(void *arg)
{
    auto *a = static_cast<AsyncFenceRenderArg *>(arg);
    /* Sleep 25ms BEFORE writing real pixels and signalling releaseFence -> proves backend waits! */
    usleep(25000);
    render_deterministic_yuv(a->render_fd_dup, a->w, a->h, a->p0_off, a->p0_stride,
                             a->p1_off, a->p1_stride, a->is_nv21, a->frame_num);
    uint8_t sig = 1u;
    (void)write(a->fence_wr_fd, &sig, 1u);
    close(a->fence_wr_fd);
    close(a->render_fd_dup);
    delete a;
    return nullptr;
}

static bool mock_read_interface_token(struct dijun_aidl_parcel_buf *in, char *iface, size_t cap)
{
    uint32_t sm = 0u, sys = 0u;
    int32_t ws = 0;
    return dijun_aidl_parcel_read_u32(in, &sm) &&
           dijun_aidl_parcel_read_i32(in, &ws) &&
           dijun_aidl_parcel_read_u32(in, &sys) &&
           dijun_aidl_parcel_read_string16(in, iface, cap);
}

static int mock_silicon_transact(
    uint32_t handle,
    uint32_t code,
    uint32_t /*flags*/,
    const struct dijun_aidl_parcel_buf *req,
    struct dijun_aidl_parcel_buf *reply,
    void *ctx)
{
    auto *m = static_cast<MockSiliconAidlPeer *>(ctx);
    if (!m || !req || !reply || !reply->data) return -EINVAL;

    reply->size = 0u;
    reply->pos = 0u;
    reply->offset_count = 0u;
    reply->fd_count = 0u;

    /* Helper: skip strict-mode + work-source + SYST header + interface token from req */
    struct dijun_aidl_parcel_buf in = *req;
    in.pos = 0u;

    /* Handle 0: IServiceManager */
    if (handle == 0u && code == DIJUN_AIDL_TX_ISM_CHECK_SERVICE) {
        char iface[128], svc[128];
        if (!mock_read_interface_token(&in, iface, sizeof(iface)) ||
            !dijun_aidl_parcel_read_string16(&in, svc, sizeof(svc))) {
            return -EBADMSG;
        }
        dijun_aidl_parcel_write_i32(reply, 0); /* EX_NONE */
        if (strcmp(svc, DIJUN_AIDL_PROVIDER_SVC_NAME) == 0) {
            dijun_aidl_parcel_write_strong_binder_handle(reply, m->provider_handle, DIJUN_AIDL_STABILITY_VINTF);
        } else if (strcmp(svc, DIJUN_AIDL_ALLOCATOR_SVC_NAME) == 0 && m->allocator_enabled) {
            dijun_aidl_parcel_write_strong_binder_handle(reply, m->allocator_handle, DIJUN_AIDL_STABILITY_VINTF);
        } else {
            dijun_aidl_parcel_write_null_strong_binder(reply);
        }
        return 0;
    }

    /* Handle 200: android.hardware.graphics.allocator.IAllocator/default */
    if (handle == m->allocator_handle) {
        if (code == DIJUN_AIDL_TX_INTERFACE) {
            dijun_aidl_parcel_write_string16(
                reply, m->allocator_wrong_iface ? "wrong.iface.Fake" : DIJUN_AIDL_ALLOCATOR_DESCRIPTOR);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_ALLOC_ALLOCATE2) {
            int32_t nn = 0, w = 0, h = 0, layers = 0, fmt = 0, opt_cnt = 0, req_cnt = 0;
            int64_t usage = 0, rsv = 0;
            char iface[128];
            uint8_t name128[128];
            size_t name_len = 0u, bdi_end = 0u;
            bool ok = mock_read_interface_token(&in, iface, sizeof(iface)) &&
                      strcmp(iface, DIJUN_AIDL_ALLOCATOR_DESCRIPTOR) == 0 &&
                      dijun_aidl_parcel_read_i32(&in, &nn) && nn == 1 &&
                      dijun_aidl_parcel_begin_read_parcelable(&in, &bdi_end) &&
                      dijun_aidl_parcel_read_byte_array(&in, name128, sizeof(name128), &name_len) &&
                      name_len == 128u &&
                      dijun_aidl_parcel_read_i32(&in, &w) &&
                      dijun_aidl_parcel_read_i32(&in, &h) &&
                      dijun_aidl_parcel_read_i32(&in, &layers) && layers == 1 &&
                      dijun_aidl_parcel_read_i32(&in, &fmt) &&
                      dijun_aidl_parcel_read_i64(&in, &usage) &&
                      dijun_aidl_parcel_read_i64(&in, &rsv) && rsv == 0 &&
                      dijun_aidl_parcel_read_i32(&in, &opt_cnt) && opt_cnt == 0 &&
                      dijun_aidl_parcel_end_read_parcelable(&in, bdi_end) &&
                      dijun_aidl_parcel_read_i32(&in, &req_cnt) && req_cnt == 1;
            const bool is_blob_alloc = (fmt == DIJUN_HAL_PIXEL_FMT_BLOB);
            if (!ok || w < 2 || (is_blob_alloc ? (h != 1) : (h < 2)) || (usage & 0x20003LL) != 0x20003LL) {
                dijun_aidl_parcel_write_i32(reply, -8);
                dijun_aidl_parcel_write_string16(reply, "bad_bdi");
                dijun_aidl_parcel_write_i32(reply, 0);
                dijun_aidl_parcel_write_i32(reply, -EINVAL);
                return 0;
            }
            pthread_mutex_lock(&m->mu);
            const bool sim_afbc = m->simulate_afbc_fallback;
            const bool nonz_p0 = m->use_nonzero_p0_off;
            const bool alloc_nv21 = m->use_nv21_override || m->use_alloc_nv21_with_0x23_override;
            pthread_mutex_unlock(&m->mu);

            const bool has_vendor_usage = ((static_cast<uint64_t>(usage) & 0x20000000ULL) != 0ULL);
            const bool emit_afbc = (sim_afbc && has_vendor_usage && !is_blob_alloc);
            const bool is_16b = (fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010 || fmt == DIJUN_HAL_PIXEL_FMT_RAW16);
            const uint32_t row_b = is_16b ? (static_cast<uint32_t>(w) * 2u) : static_cast<uint32_t>(w);
            const uint32_t padded_stride = is_blob_alloc ? static_cast<uint32_t>(w) : ((row_b + 255u) & ~255u);
            const uint32_t p0_off = (nonz_p0 && fmt != DIJUN_HAL_PIXEL_FMT_RAW16 && !is_blob_alloc) ? 256u : 0u;
            const uint32_t p1_off = (fmt == DIJUN_HAL_PIXEL_FMT_RAW16 || is_blob_alloc)
                                        ? 0u
                                        : (p0_off + padded_stride * static_cast<uint32_t>(h));
            const uint32_t buf_sz = (fmt == DIJUN_HAL_PIXEL_FMT_RAW16 || is_blob_alloc)
                                        ? (padded_stride * static_cast<uint32_t>(h))
                                        : (p0_off + (padded_stride * static_cast<uint32_t>(h) * 3u) / 2u);

            int peer_sfd = make_memfd("mock_xring_dmabuf", buf_sz);
            uint64_t asz = 0ULL;
            int peer_afd = dijun_aidl_create_xring_attr_fd("mock_xring_attr", static_cast<uint64_t>(usage), &asz);
            int client_sfd = (peer_sfd >= 0) ? fcntl(peer_sfd, F_DUPFD_CLOEXEC, 0) : -1;
            int client_afd = (peer_afd >= 0) ? fcntl(peer_afd, F_DUPFD_CLOEXEC, 0) : -1;
            if (peer_sfd < 0 || peer_afd < 0 || client_sfd < 0 || client_afd < 0) {
                if (peer_sfd >= 0) close(peer_sfd);
                if (peer_afd >= 0) close(peer_afd);
                if (client_sfd >= 0) close(client_sfd);
                if (client_afd >= 0) close(client_afd);
                return -ENOMEM;
            }

            pthread_mutex_lock(&m->mu);
            ++m->allocate2_calls;
            if (emit_afbc) ++m->allocate2_afbc_rejects;
            AllocMemfdRecord rec{};
            rec.buffer_id = 0LL;
            rec.share_fd = peer_sfd;
            rec.attr_fd = peer_afd;
            rec.width = static_cast<uint32_t>(w);
            rec.height = static_cast<uint32_t>(h);
            rec.stride = padded_stride;
            rec.format = fmt;
            rec.size = buf_sz;
            m->alloc_records.push_back(rec);
            pthread_mutex_unlock(&m->mu);

            /* Emit TRUE binary-verified XRING private_handle_t offsets (make_private_handle @ 0x22158,
             * mapper.xring.so::get_metadata @ 0x29c48..0x2a1b4) — including vendor usage bits at +0x28
             * (nh_ints[5]) to prove AllocateGrallocSlotIo NEVER misreads usage as allocation size! */
            struct dijun_xring_private_handle xph{};
            memset(&xph, 0, sizeof(xph));
            xph.version = DIJUN_XRING_HANDLE_VERSION;
            xph.numFds = DIJUN_XRING_HANDLE_NUM_FDS;
            xph.numInts = DIJUN_XRING_HANDLE_NUM_INTS;
            xph.share_fd = client_sfd;
            xph.attr_fd = client_afd;
            int32_t *xi = reinterpret_cast<int32_t *>(&xph.magic);
            xi[0] = static_cast<int32_t>(DIJUN_XRING_HANDLE_MAGIC); /* +0x14 magic */
            xi[1] = w;                                              /* +0x18 width */
            xi[2] = h;                                              /* +0x1c height */
            xi[3] = fmt;                                            /* +0x20 req_format (NOT stride!) */
            const uint64_t pu64 = static_cast<uint64_t>(usage) | 0x20000000ULL; /* +0x28 producer_usage (512 MiB bit!) */
            memcpy(&xi[5], &pu64, sizeof(pu64));
            xi[10] = static_cast<int32_t>(is_16b ? (padded_stride / 2u) : padded_stride); /* +0x3c stride in px */
            const uint32_t base_ifmt = is_blob_alloc
                                           ? 0x21u
                                           : ((fmt == DIJUN_HAL_PIXEL_FMT_RAW16)
                                                  ? 0x20u
                                                  : ((fmt == DIJUN_HAL_PIXEL_FMT_YCBCR_P010)
                                                         ? 0x104u
                                                         : (alloc_nv21 ? 0x101u : 0x100u)));
            xi[11] = 0;                                             /* +0x40 alloc_format low */
            xi[12] = static_cast<int32_t>(base_ifmt);               /* +0x44 alloc_format high (base fmt) */
            xi[13] = emit_afbc ? 0x200 : 0x1;                       /* +0x48 compression (0x200=AFBC, 0x1=non-AFBC flag!) */
            xi[14] = static_cast<int32_t>(p0_off);                  /* +0x4c plane_info[0].offset */
            xi[15] = static_cast<int32_t>(padded_stride);           /* +0x50 plane_info[0].byte_stride */
            xi[16] = static_cast<int32_t>(w);
            xi[17] = static_cast<int32_t>(h);
            xi[21] = static_cast<int32_t>(p1_off);                  /* +0x68 plane_info[1].offset */
            xi[22] = static_cast<int32_t>(padded_stride);           /* +0x6c plane_info[1].byte_stride */
            xi[35] = static_cast<int32_t>(buf_sz);                  /* +0xa0 ALLOCATION_SIZE */
            xi[36] = 1;                                             /* +0xa4 layer_count */
            memcpy(&xi[39], &asz, sizeof(asz));                     /* +0xb0 attr_size */

            /* Write AllocationResult reply matching BpAllocator::allocate2 (@ allocator_v2_ndk.so) */
            dijun_aidl_parcel_write_i32(reply, 0); /* EX_NONE */
            dijun_aidl_parcel_write_i32(reply, 1); /* non-null AllocationResult */
            size_t ar_sp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &ar_sp);
            dijun_aidl_parcel_write_i32(reply, static_cast<int32_t>(padded_stride));
            dijun_aidl_parcel_write_i32(reply, 1); /* buffers.size() == 1 */
            dijun_aidl_parcel_write_i32(reply, 1); /* non-null element 0 */
            dijun_aidl_parcel_write_xring_native_handle(reply, &xph);
            dijun_aidl_parcel_end_parcelable(reply, ar_sp);
            return 0;
        }
        return -EBADMSG;
    }

    /* Handle 100: ICameraProvider (stock b000033 11-camera topology!) */
    if (handle == m->provider_handle) {
        if (code == DIJUN_AIDL_TX_PROV_SET_CALLBACK) {
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_VENDOR_TAGS) {
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1);
            dijun_aidl_parcel_write_i32(reply, 1);
            size_t sp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &sp);
            dijun_aidl_parcel_write_string16(reply, "com.xiaomi.cameraid.role");
            dijun_aidl_parcel_write_i32(reply, 1);
            write_vtag(reply, static_cast<int32_t>(0x80010001u), "cameraId", 1);
            dijun_aidl_parcel_end_parcelable(reply, sp);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_IDS) {
            static const char *const kIds[11] = {
                "device@1.1/vendor_xring/0", /* wide role 0 */
                "device@1.1/vendor_xring/1", /* front role 1 */
                "device@1.1/vendor_xring/2", /* uw role 21 */
                "device@1.1/vendor_xring/3", /* tele role 23 */
                "device@1.1/vendor_xring/4", /* rear logical SAT role 60 */
                "device@1.1/vendor_xring/5", /* rear bokeh logical role 61 */
                "device@1.1/vendor_xring/6", /* street snapshot role 65 */
                "device@1.1/vendor_xring/7", /* front AON role 201 */
                "device@1.1/vendor_xring/8", /* front SecFace role 202 */
                "device@1.1/vendor_xring/9", /* front NSFace role 203 */
                "device@1.1/vendor_xring/10", /* rear macro aux role 22 */
            };
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 11);
            for (int i = 0; i < 11; ++i) {
                dijun_aidl_parcel_write_string16(reply, kIds[i]);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_PROV_GET_CAM_DEV) {
            char iface[128], cid[64];
            if (!mock_read_interface_token(&in, iface, sizeof(iface)) ||
                !dijun_aidl_parcel_read_string16(&in, cid, sizeof(cid))) {
                return -EBADMSG;
            }
            int idx = 0;
            const char *slash = strrchr(cid, '/');
            if (slash && slash[1]) idx = atoi(slash + 1);
            if (idx < 0 || idx >= 11) idx = 0;
            uint32_t dev_h = 110u + static_cast<uint32_t>(idx);
            pthread_mutex_lock(&m->mu);
            m->opened_cam_by_handle[idx] = cid;
            pthread_mutex_unlock(&m->mu);
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_strong_binder_handle(reply, dev_h, DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        return -EBADMSG;
    }

    /* Handles 110..120: ICameraDevice */
    if (handle >= 110u && handle < 121u) {
        const uint32_t idx = handle - 110u;
        if (code == DIJUN_AIDL_TX_DEV_GET_CHARS) {
            uint8_t mbuf[512];
            size_t mlen = 0u;
            const char sat_phys[] = "0\0" "2\0" "3\0";
            const char bokeh_phys[] = "0\0" "3\0";
            if (idx == 0u)      mlen = build_cam_chars(mbuf, sizeof(mbuf), 1u, 6.80f, 4096, 3072, 0, nullptr, 0u);
            else if (idx == 1u) mlen = build_cam_chars(mbuf, sizeof(mbuf), 0u, 2.40f, 3264, 2448, 1, nullptr, 0u);
            else if (idx == 2u) mlen = build_cam_chars(mbuf, sizeof(mbuf), 1u, 2.02f, 4096, 3072, 21, nullptr, 0u);
            else if (idx == 3u) mlen = build_cam_chars(mbuf, sizeof(mbuf), 1u, 19.60f, 4096, 3072, DIJUN_XIAOMI_ROLE_REAR_TELE, nullptr, 0u);
            else if (idx == 4u) mlen = build_cam_chars(mbuf, sizeof(mbuf), 1u, 6.80f, 4096, 3072, 60, sat_phys, sizeof(sat_phys), /*advertise_hbm=*/true);
            else if (idx == 5u) mlen = build_cam_chars(mbuf, sizeof(mbuf), 1u, 6.80f, 4096, 3072, 61, bokeh_phys, sizeof(bokeh_phys));
            else if (idx == 6u) mlen = build_cam_chars(mbuf, sizeof(mbuf), 1u, 6.80f, 4096, 3072, 65, sat_phys, sizeof(sat_phys));
            else if (idx == 7u) mlen = build_cam_chars(mbuf, sizeof(mbuf), 0u, 2.40f, 640, 480, 201, nullptr, 0u);
            else if (idx == 8u) mlen = build_cam_chars(mbuf, sizeof(mbuf), 0u, 2.40f, 640, 480, 202, nullptr, 0u);
            else if (idx == 9u) mlen = build_cam_chars(mbuf, sizeof(mbuf), 0u, 2.40f, 640, 480, 203, nullptr, 0u);
            else                mlen = build_cam_chars(mbuf, sizeof(mbuf), 1u, 6.80f, 4096, 3072, 22, nullptr, 0u);

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1);
            size_t msp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &msp);
            dijun_aidl_parcel_write_byte_array(reply, mbuf, mlen);
            dijun_aidl_parcel_end_parcelable(reply, msp);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_DEV_OPEN) {
            pthread_mutex_lock(&m->mu);
            ++m->open_device_calls;
            m->ClearCacheLocked();
            m->last_opened_aidl_id = m->opened_cam_by_handle[idx];
            pthread_mutex_unlock(&m->mu);
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_strong_binder_handle(reply, 300u + idx, DIJUN_AIDL_STABILITY_VINTF);
            return 0;
        }
        return -EBADMSG;
    }

    /* Handles 300..310: ICameraDeviceSession */
    if (handle >= 300u && handle < 320u) {
        if (code == DIJUN_AIDL_TX_SESS_CONFIGURE) {
            int32_t nn = 0, scnt = 0;
            char iface[128];
            size_t cfg_end = 0u;
            mock_read_interface_token(&in, iface, sizeof(iface));
            dijun_aidl_parcel_read_i32(&in, &nn);
            dijun_aidl_parcel_begin_read_parcelable(&in, &cfg_end);
            dijun_aidl_parcel_read_i32(&in, &scnt);
            int32_t sids[8]{};
            int32_t sfmts[8]{};
            int32_t valid_s = 0;
            for (int32_t i = 0; i < scnt && i < 8; ++i) {
                int32_t pres = 0;
                dijun_aidl_parcel_read_i32(&in, &pres);
                if (!pres) continue;
                size_t send = 0u;
                dijun_aidl_parcel_begin_read_parcelable(&in, &send);
                int32_t id = 0, stype = 0, w = 0, h = 0, fmt = 0;
                dijun_aidl_parcel_read_i32(&in, &id);
                dijun_aidl_parcel_read_i32(&in, &stype);
                dijun_aidl_parcel_read_i32(&in, &w);
                dijun_aidl_parcel_read_i32(&in, &h);
                dijun_aidl_parcel_read_i32(&in, &fmt);
                dijun_aidl_parcel_end_read_parcelable(&in, send);
                sids[valid_s] = id;
                sfmts[valid_s] = fmt;
                ++valid_s;
            }
            int32_t op_mode = 0;
            dijun_aidl_parcel_read_i32(&in, &op_mode);
            dijun_aidl_parcel_end_read_parcelable(&in, cfg_end);

            pthread_mutex_lock(&m->mu);
            ++m->configure_calls;
            m->ClearCacheLocked();
            m->last_configured_op_mode = static_cast<uint32_t>(op_mode);
            const bool ovr_nv21 = m->use_nv21_override;
            const bool sim_afbc = m->simulate_afbc_fallback;
            const int32_t ret_max_bufs = (m->configure_max_buffers > 0) ? m->configure_max_buffers : 4;
            pthread_mutex_unlock(&m->mu);

            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, valid_s);
            for (int32_t i = 0; i < valid_s; ++i) {
                dijun_aidl_parcel_write_i32(reply, 1);
                size_t hsp = 0u;
                dijun_aidl_parcel_begin_parcelable(reply, &hsp);
                dijun_aidl_parcel_write_i32(reply, sids[i]);
                int32_t ret_fmt = (ovr_nv21 && sfmts[i] == DIJUN_HAL_PIXEL_FMT_YCBCR_420_888)
                                      ? DIJUN_HAL_PIXEL_FMT_YCRCB_420_SP
                                      : sfmts[i];
                dijun_aidl_parcel_write_i32(reply, ret_fmt);
                dijun_aidl_parcel_write_i64(reply, sim_afbc ? 0x20020103LL : 0x20103LL);
                dijun_aidl_parcel_write_i64(reply, 0LL);
                dijun_aidl_parcel_write_i32(reply, ret_max_bufs); /* maxBuffers */
                dijun_aidl_parcel_write_i32(reply, DIJUN_HAL_DATASPACE_BT709);
                dijun_aidl_parcel_write_string16(reply, "");
                dijun_aidl_parcel_write_bool(reply, false);
                dijun_aidl_parcel_end_parcelable(reply, hsp);
            }
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_PROC_REQ) {
            const uint32_t cam_idx = handle - 300u;
            pthread_mutex_lock(&m->mu);
            ++m->proc_req_calls;
            const bool do_timeout = m->inject_proc_req_timeout;
            const bool hbm_mode = m->use_hbm_mode || (cam_idx == 4u && m->allocator_enabled);
            const bool is_nv21 = m->use_nv21_override || m->use_alloc_nv21_with_0x23_override;
            const bool do_async_fence = m->inject_async_release_fence;
            pthread_mutex_unlock(&m->mu);

            if (do_timeout) {
                return -ETIMEDOUT;
            }

            /* Parse CaptureRequest[0] to obtain frameNumber, settings metadata, streamId, bufferId, NativeHandle */
            int32_t rcnt = 0, rnn = 0, fn = 0;
            int64_t fmq = 0;
            char iface[128];
            size_t rend = 0u, mend = 0u;
            mock_read_interface_token(&in, iface, sizeof(iface));
            dijun_aidl_parcel_read_i32(&in, &rcnt);
            dijun_aidl_parcel_read_i32(&in, &rnn);
            dijun_aidl_parcel_begin_read_parcelable(&in, &rend);
            dijun_aidl_parcel_read_i32(&in, &fn);
            dijun_aidl_parcel_read_i64(&in, &fmq);
            int32_t mnn = 0;
            dijun_aidl_parcel_read_i32(&in, &mnn);
            uint8_t req_meta[768]{};
            size_t req_meta_len = 0u;
            if (mnn) {
                dijun_aidl_parcel_begin_read_parcelable(&in, &mend);
                dijun_aidl_parcel_read_byte_array(&in, req_meta, sizeof(req_meta), &req_meta_len);
                dijun_aidl_parcel_end_read_parcelable(&in, mend);
            }
            /* Verify Fix 8: SCALER_CROP_REGION + CONTROL_MODE + CONTROL_AE_MODE present in request metadata! */
            int32_t crop_r[4]{};
            size_t crop_n = 0u;
            uint8_t cmode = 0u, aem = 0u;
            if (req_meta_len > 0u &&
                dijun_android_meta_find_i32(req_meta, req_meta_len, DIJUN_ANDROID_SCALER_CROP_REGION, crop_r, 4u, &crop_n) &&
                crop_n == 4u && crop_r[2] > 0 && crop_r[3] > 0 &&
                dijun_android_meta_find_u8(req_meta, req_meta_len, DIJUN_ANDROID_CONTROL_MODE, &cmode, 1u, nullptr) &&
                cmode == 1u &&
                dijun_android_meta_find_u8(req_meta, req_meta_len, DIJUN_ANDROID_CONTROL_AE_MODE, &aem, 1u, nullptr) &&
                aem >= 1u) {
                pthread_mutex_lock(&m->mu);
                ++m->metadata_crop_valid_hits;
                pthread_mutex_unlock(&m->mu);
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
            int64_t bid = 0;
            int nh_fds[4]{-1, -1, -1, -1};
            size_t nh_fcnt = 0u;
            int32_t nh_ints[64]{};
            size_t nh_icnt = 0u;
            dijun_aidl_parcel_begin_read_parcelable(&in, &ob_end);
            dijun_aidl_parcel_read_i32(&in, &sid);
            dijun_aidl_parcel_read_i64(&in, &bid);
            int32_t buf_nn = 0;
            dijun_aidl_parcel_read_i32(&in, &buf_nn);
            if (buf_nn) {
                dijun_aidl_parcel_read_native_handle(&in, nh_fds, 4u, &nh_fcnt, nh_ints, 64u, &nh_icnt);
            }
            dijun_aidl_parcel_end_read_parcelable(&in, ob_end);
            dijun_aidl_parcel_end_read_parcelable(&in, rend);

            int render_fd = -1;
            uint32_t rw = 0u, rh = 0u, rp0_off = 0u, rstride = 0u, rp1_off = 0u, rp1_st = 0u;
            bool r_is_nv21 = is_nv21;
            int64_t deliver_bid = bid;

            if (cam_idx == 4u && m->allocator_enabled) {
                /* True HBM camera (0x150002=0): CaptureRequest MUST carry bufferId==0 + empty NativeHandle! */
                if (bid != 0LL || nh_fcnt != 0u || nh_icnt != 0u) {
                    dijun_aidl_parcel_write_i32(reply, -8);
                    dijun_aidl_parcel_write_string16(reply, "hbm_camera_expected_empty_req_buffer");
                    dijun_aidl_parcel_write_i32(reply, 0);
                    dijun_aidl_parcel_write_i32(reply, -EINVAL);
                    return 0;
                }
                pthread_mutex_lock(&m->mu);
                ++m->hbm_empty_req_hits;
                pthread_mutex_unlock(&m->mu);
            } else {
                /* Strict stock BufferHandleCache::importBuffer check (@ libmicamera_aidl_utils.so 0x241d4):
                 * - First use of bid: MUST carry 2fd + 45int valid XRING handle -> cache it!
                 * - Subsequent reuse of bid: MUST carry empty NativeHandle (0fd + 0int), else REJECT! */
                pthread_mutex_lock(&m->mu);
                auto it = m->cached_bufs.find(bid);
                if (it != m->cached_bufs.end()) {
                    if (nh_fcnt != 0u || nh_icnt != 0u) {
                        pthread_mutex_unlock(&m->mu);
                        dijun_aidl_parcel_write_i32(reply, -8);
                        dijun_aidl_parcel_write_string16(reply, "has_a_cached_buffer_handle");
                        dijun_aidl_parcel_write_i32(reply, 0);
                        dijun_aidl_parcel_write_i32(reply, -EINVAL);
                        return 0;
                    }
                    ++m->cache_reuse_hits;
                    render_fd = it->second.share_fd;
                    rw = it->second.width;
                    rh = it->second.height;
                    rp0_off = it->second.p0_off;
                    rstride = it->second.p0_stride;
                    rp1_off = it->second.p1_off;
                    rp1_st = it->second.p1_stride;
                    r_is_nv21 = it->second.is_nv21;
                    pthread_mutex_unlock(&m->mu);
                } else {
                    pthread_mutex_unlock(&m->mu);
                    if (nh_fcnt != 2u || nh_icnt != 45u ||
                        static_cast<uint32_t>(nh_ints[0]) != DIJUN_XRING_HANDLE_MAGIC ||
                        nh_fds[0] < 0 || nh_fds[1] < 0) {
                        dijun_aidl_parcel_write_i32(reply, -8);
                        dijun_aidl_parcel_write_string16(reply, "invalid_xring_handle");
                        dijun_aidl_parcel_write_i32(reply, 0);
                        dijun_aidl_parcel_write_i32(reply, -EINVAL);
                        return 0;
                    }
                    int dup_sfd = fcntl(nh_fds[0], F_DUPFD_CLOEXEC, 0);
                    CachedPeerBuf cb{};
                    cb.share_fd = dup_sfd;
                    cb.width = static_cast<uint32_t>(nh_ints[1]);
                    cb.height = static_cast<uint32_t>(nh_ints[2]);
                    cb.p0_off = static_cast<uint32_t>(nh_ints[14]);
                    cb.p0_stride = static_cast<uint32_t>(nh_ints[15]) ? static_cast<uint32_t>(nh_ints[15])
                                                                      : static_cast<uint32_t>(nh_ints[10]);
                    cb.p1_off = static_cast<uint32_t>(nh_ints[21]) ? static_cast<uint32_t>(nh_ints[21])
                                                                   : (cb.p0_off + cb.p0_stride * cb.height);
                    cb.p1_stride = static_cast<uint32_t>(nh_ints[22]) ? static_cast<uint32_t>(nh_ints[22]) : cb.p0_stride;
                    cb.is_nv21 = ((static_cast<uint32_t>(nh_ints[12]) & 0x1ffu) == 0x101u) || is_nv21;
                    pthread_mutex_lock(&m->mu);
                    m->cached_bufs[bid] = cb;
                    pthread_mutex_unlock(&m->mu);
                    render_fd = dup_sfd;
                    rw = cb.width; rh = cb.height; rp0_off = cb.p0_off;
                    rstride = cb.p0_stride; rp1_off = cb.p1_off; rp1_st = cb.p1_stride;
                    r_is_nv21 = cb.is_nv21;
                }
            }

            /* HBM path: issue ICameraDeviceCallback::requestStreamBuffers with strict BufferHandleCache check */
            if (hbm_mode && m->backend) {
                uint8_t hreq_b[512]{}, hrep_b[4096]{};
                struct dijun_aidl_parcel_buf hreq{}, hrep{};
                dijun_aidl_parcel_init(&hreq, hreq_b, sizeof(hreq_b));
                dijun_aidl_parcel_init(&hrep, hrep_b, sizeof(hrep_b));
                dijun_aidl_parcel_write_interface_token(&hreq, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
                dijun_aidl_parcel_write_i32(&hreq, 1); /* 1 BufferRequest */
                dijun_aidl_parcel_write_i32(&hreq, 1);
                size_t br_sp = 0u;
                dijun_aidl_parcel_begin_parcelable(&hreq, &br_sp);
                dijun_aidl_parcel_write_i32(&hreq, sid);
                dijun_aidl_parcel_write_i32(&hreq, 1);
                dijun_aidl_parcel_end_parcelable(&hreq, br_sp);
                dijun_aidl_parcel_write_i32(&hreq, 1);

                bool hbm_grant_ok = false;
                if (m->backend->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_REQ_BUFFERS, &hreq, &hrep) == 0) {
                    int32_t hex = 0, hst = 0, hrcnt = 0, hrnn = 0;
                    size_t hrend = 0u;
                    dijun_aidl_parcel_read_i32(&hrep, &hex);
                    dijun_aidl_parcel_read_i32(&hrep, &hst);
                    dijun_aidl_parcel_read_i32(&hrep, &hrcnt);
                    if (hex == 0 && hst == 0 && hrcnt == 1 &&
                        dijun_aidl_parcel_read_i32(&hrep, &hrnn) && hrnn == 1 &&
                        dijun_aidl_parcel_begin_read_parcelable(&hrep, &hrend)) {
                        int32_t rsid = 0, unn = 0, utag = 0, bcnt = 0, bnn = 0;
                        dijun_aidl_parcel_read_i32(&hrep, &rsid);
                        dijun_aidl_parcel_read_i32(&hrep, &unn);
                        dijun_aidl_parcel_read_i32(&hrep, &utag);
                        dijun_aidl_parcel_read_i32(&hrep, &bcnt);
                        if (utag == 1 && bcnt >= 1 && dijun_aidl_parcel_read_i32(&hrep, &bnn) && bnn == 1) {
                            size_t sb_end = 0u;
                            int32_t gsid = 0, gnh_nn = 0;
                            int64_t gbid = 0;
                            int gfds[4]{-1, -1, -1, -1};
                            size_t gfcnt = 0u, gicnt = 0u;
                            int32_t gints[64]{};
                            dijun_aidl_parcel_begin_read_parcelable(&hrep, &sb_end);
                            dijun_aidl_parcel_read_i32(&hrep, &gsid);
                            dijun_aidl_parcel_read_i64(&hrep, &gbid);
                            dijun_aidl_parcel_read_i32(&hrep, &gnh_nn);
                            if (gnh_nn &&
                                dijun_aidl_parcel_read_native_handle(&hrep, gfds, 4u, &gfcnt, gints, 64u, &gicnt)) {
                                pthread_mutex_lock(&m->mu);
                                auto hit = m->cached_bufs.find(gbid);
                                if (hit != m->cached_bufs.end()) {
                                    /* Reused HBM buffer MUST carry empty NativeHandle! */
                                    if (gfcnt == 0u && gicnt == 0u) {
                                        ++m->hbm_cache_reuse_hits;
                                        render_fd = hit->second.share_fd;
                                        deliver_bid = gbid;
                                        rw = hit->second.width; rh = hit->second.height;
                                        rp0_off = hit->second.p0_off; rstride = hit->second.p0_stride;
                                        rp1_off = hit->second.p1_off; rp1_st = hit->second.p1_stride;
                                        r_is_nv21 = hit->second.is_nv21;
                                        hbm_grant_ok = true;
                                    }
                                    pthread_mutex_unlock(&m->mu);
                                } else {
                                    pthread_mutex_unlock(&m->mu);
                                    if (gfcnt == 2u && gicnt == 45u &&
                                        static_cast<uint32_t>(gints[0]) == DIJUN_XRING_HANDLE_MAGIC &&
                                        gfds[0] >= 0) {
                                        int dup_gfd = fcntl(gfds[0], F_DUPFD_CLOEXEC, 0);
                                        CachedPeerBuf cb{};
                                        cb.share_fd = dup_gfd;
                                        cb.width = static_cast<uint32_t>(gints[1]);
                                        cb.height = static_cast<uint32_t>(gints[2]);
                                        cb.p0_off = static_cast<uint32_t>(gints[14]);
                                        cb.p0_stride = static_cast<uint32_t>(gints[15]) ? static_cast<uint32_t>(gints[15])
                                                                                        : static_cast<uint32_t>(gints[10]);
                                        cb.p1_off = static_cast<uint32_t>(gints[21]) ? static_cast<uint32_t>(gints[21])
                                                                                     : (cb.p0_off + cb.p0_stride * cb.height);
                                        cb.p1_stride = static_cast<uint32_t>(gints[22]) ? static_cast<uint32_t>(gints[22]) : cb.p0_stride;
                                        cb.is_nv21 = ((static_cast<uint32_t>(gints[12]) & 0x1ffu) == 0x101u) || is_nv21;
                                        pthread_mutex_lock(&m->mu);
                                        m->cached_bufs[gbid] = cb;
                                        pthread_mutex_unlock(&m->mu);
                                        render_fd = dup_gfd;
                                        deliver_bid = gbid;
                                        rw = cb.width; rh = cb.height; rp0_off = cb.p0_off;
                                        rstride = cb.p0_stride; rp1_off = cb.p1_off; rp1_st = cb.p1_stride;
                                        r_is_nv21 = cb.is_nv21;
                                        hbm_grant_ok = true;
                                    }
                                }
                            }
                            dijun_aidl_parcel_end_read_parcelable(&hrep, sb_end);
                        }
                        dijun_aidl_parcel_end_read_parcelable(&hrep, hrend);
                    }
                }
                if (!hbm_grant_ok) {
                    dijun_aidl_parcel_write_i32(reply, -8);
                    dijun_aidl_parcel_write_string16(reply, "hbm_import_failed");
                    dijun_aidl_parcel_write_i32(reply, 0);
                    dijun_aidl_parcel_write_i32(reply, -EINVAL);
                    return 0;
                }
            }

            /* Optional async releaseFence test: poison buffer with 0xEE, spawn thread to render after 25ms
             * and signal releaseFence pipe, verifying Os4AidlHalBackend waits on releaseFence BEFORE copy! */
            int fence_rd_fd = -1;
            if (do_async_fence && render_fd >= 0) {
                int fpipe[2] = {-1, -1};
                if (pipe2(fpipe, O_CLOEXEC) == 0) {
                    struct stat pst{};
                    if (fstat(render_fd, &pst) == 0 && pst.st_size > 0) {
                        void *pm = mmap(nullptr, static_cast<size_t>(pst.st_size), PROT_READ | PROT_WRITE, MAP_SHARED, render_fd, 0);
                        if (pm != MAP_FAILED) {
                            memset(pm, 0xEE, static_cast<size_t>(pst.st_size));
                            munmap(pm, static_cast<size_t>(pst.st_size));
                        }
                    }
                    int dup_r = fcntl(render_fd, F_DUPFD_CLOEXEC, 0);
                    if (dup_r >= 0) {
                        auto *arg = new AsyncFenceRenderArg{
                            dup_r, fpipe[1], rw, rh, rp0_off, rstride, rp1_off, rp1_st, r_is_nv21, static_cast<uint32_t>(fn)};
                        pthread_t ft{};
                        if (pthread_create(&ft, nullptr, async_fence_render_thread, arg) == 0) {
                            fence_rd_fd = fpipe[0];
                            pthread_mutex_lock(&m->mu);
                            m->fence_threads.push_back(ft);
                            ++m->release_fence_emitted;
                            pthread_mutex_unlock(&m->mu);
                        } else {
                            delete arg;
                            close(dup_r);
                            close(fpipe[0]);
                            close(fpipe[1]);
                        }
                    } else {
                        close(fpipe[0]);
                        close(fpipe[1]);
                    }
                }
            }
            if (fence_rd_fd < 0) {
                if (rh == 1u && render_fd >= 0) {
                    struct stat bst{};
                    if (fstat(render_fd, &bst) == 0 && bst.st_size >= 128) {
                        const size_t bsz = static_cast<size_t>(bst.st_size);
                        void *bmp = mmap(nullptr, bsz, PROT_READ | PROT_WRITE, MAP_SHARED, render_fd, 0);
                        if (bmp != MAP_FAILED) {
                            auto *bp = static_cast<uint8_t *>(bmp);
                            memset(bp, 0, bsz);
                            const uint32_t jw = 160u, jh = 120u;
                            std::vector<uint8_t> tmp_nv(static_cast<size_t>(jw) * (jh + jh / 2u), 0x70u);
                            size_t jlen = 0u;
                            if (dijun_nv12_encode_baseline_jpeg(tmp_nv.data(), jw, jh, jw, 90u, bp, bsz - 16u, &jlen) == 0 &&
                                jlen > 0u && jlen <= bsz - 8u) {
                                const uint16_t bid_id = DIJUN_CAMERA3_JPEG_BLOB_ID;
                                const uint32_t jsz = static_cast<uint32_t>(jlen);
                                memcpy(bp + bsz - 8u, &bid_id, 2u);
                                memcpy(bp + bsz - 4u, &jsz, 4u);
                            }
                            munmap(bmp, bsz);
                        }
                    }
                } else {
                    render_deterministic_yuv(render_fd, rw, rh, rp0_off, rstride, rp1_off, rp1_st, r_is_nv21, static_cast<uint32_t>(fn));
                }
            }

            /* Deliver processCaptureResult callback synchronously */
            if (m->backend) {
                uint8_t cb_b[1024]{}, cb_rep_b[128]{};
                struct dijun_aidl_parcel_buf cbp{}, cbrep{};
                dijun_aidl_parcel_init(&cbp, cb_b, sizeof(cb_b));
                dijun_aidl_parcel_init(&cbrep, cb_rep_b, sizeof(cb_rep_b));
                dijun_aidl_parcel_write_interface_token(&cbp, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
                dijun_aidl_parcel_write_i32(&cbp, 1); /* 1 CaptureResult */
                dijun_aidl_parcel_write_i32(&cbp, 1);
                size_t cr_sp = 0u;
                dijun_aidl_parcel_begin_parcelable(&cbp, &cr_sp);
                dijun_aidl_parcel_write_i32(&cbp, fn);
                dijun_aidl_parcel_write_i64(&cbp, 0LL);
                dijun_aidl_parcel_write_i32(&cbp, 1);
                size_t cm_sp = 0u;
                dijun_aidl_parcel_begin_parcelable(&cbp, &cm_sp);
                dijun_aidl_parcel_write_byte_array(&cbp, nullptr, 0u);
                dijun_aidl_parcel_end_parcelable(&cbp, cm_sp);
                /* outputBuffers[1] */
                dijun_aidl_parcel_write_i32(&cbp, 1);
                dijun_aidl_parcel_write_i32(&cbp, 1);
                size_t sb_sp = 0u;
                dijun_aidl_parcel_begin_parcelable(&cbp, &sb_sp);
                dijun_aidl_parcel_write_i32(&cbp, sid);
                dijun_aidl_parcel_write_i64(&cbp, deliver_bid);
                dijun_aidl_parcel_write_i32(&cbp, 0); /* null NativeHandle in result */
                dijun_aidl_parcel_write_i32(&cbp, 0); /* BufferStatus::OK */
                dijun_aidl_parcel_write_i32(&cbp, 0); /* acquireFence null */
                if (fence_rd_fd >= 0) {
                    dijun_aidl_parcel_write_i32(&cbp, 1); /* releaseFence non-null NativeHandle */
                    size_t rf_sp = 0u;
                    dijun_aidl_parcel_begin_parcelable(&cbp, &rf_sp);
                    dijun_aidl_parcel_write_i32(&cbp, 1); /* 1 PFD */
                    dijun_aidl_parcel_write_pfd(&cbp, fence_rd_fd);
                    dijun_aidl_parcel_write_i32_array(&cbp, nullptr, 0u);
                    dijun_aidl_parcel_end_parcelable(&cbp, rf_sp);
                } else {
                    dijun_aidl_parcel_write_i32(&cbp, 0); /* releaseFence null */
                }
                dijun_aidl_parcel_end_parcelable(&cbp, sb_sp);
                /* inputBuffer null + partialResult=1 */
                dijun_aidl_parcel_write_i32(&cbp, 0);
                dijun_aidl_parcel_write_i32(&cbp, 1);
                dijun_aidl_parcel_end_parcelable(&cbp, cr_sp);
                (void)m->backend->HandleCallbackTransaction(DIJUN_AIDL_TX_CB_CAPTURE_RESULT, &cbp, &cbrep);
            }
            if (fence_rd_fd >= 0) {
                close(fence_rd_fd);
                fence_rd_fd = -1;
            }

            dijun_aidl_parcel_write_i32(reply, 0); /* EX_NONE */
            dijun_aidl_parcel_write_i32(reply, 1); /* numProcessed = 1 */
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_DEFAULT_REQ) {
            dijun_aidl_parcel_write_i32(reply, 0);
            dijun_aidl_parcel_write_i32(reply, 1);
            size_t msp = 0u;
            dijun_aidl_parcel_begin_parcelable(reply, &msp);
            dijun_aidl_parcel_write_byte_array(reply, nullptr, 0u);
            dijun_aidl_parcel_end_parcelable(reply, msp);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_FLUSH) {
            pthread_mutex_lock(&m->mu);
            ++m->flush_calls;
            pthread_mutex_unlock(&m->mu);
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
        if (code == DIJUN_AIDL_TX_SESS_CLOSE) {
            pthread_mutex_lock(&m->mu);
            ++m->close_calls;
            m->ClearCacheLocked();
            pthread_mutex_unlock(&m->mu);
            dijun_aidl_parcel_write_i32(reply, 0);
            return 0;
        }
    }
    return -EBADMSG;
}

static struct dijun_aidl_binder_ops make_mock_binder_ops()
{
    struct dijun_aidl_binder_ops ops{};
    ops.open_binder = [](const char *, void *) -> int { return 0; };
    ops.close_binder = [](void *) {};
    ops.transact = &mock_silicon_transact;
    ops.acquire_handle = [](uint32_t, void *) -> int { return 0; };
    ops.release_handle = [](uint32_t, void *) -> int { return 0; };
    ops.pump_callbacks = [](uint32_t, void *) -> int { return 0; };
    ops.now_us = nullptr;
    return ops;
}

/* ==================== Real Unix SEQPACKET Mock cam_s1 Control Socket (Tracks resident=0/5) ==================== */

struct MockCamS1Server {
    std::string sock_path;
    int listen_fd = -1;
    std::atomic<bool> stop{false};
    std::atomic<int> resident{0};
    std::atomic<int> lease_acquires{0};
    std::atomic<int> lease_releases{0};
    pthread_t tid{};
    bool started = false;

    static void *ThreadFn(void *arg)
    {
        auto *s = static_cast<MockCamS1Server *>(arg);
        int active_cfd = -1;
        uint64_t next_lid = 1ULL;
        while (!s->stop.load(std::memory_order_acquire)) {
            struct pollfd pfds[2];
            nfds_t nf = 0;
            pfds[nf].fd = s->listen_fd;
            pfds[nf].events = POLLIN;
            pfds[nf].revents = 0;
            ++nf;
            if (active_cfd >= 0) {
                pfds[nf].fd = active_cfd;
                pfds[nf].events = POLLIN;
                pfds[nf].revents = 0;
                ++nf;
            }
            int pr = poll(pfds, nf, 15);
            if (pr <= 0) continue;
            if (pfds[0].revents & POLLIN) {
                int cfd = accept4(s->listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
                if (cfd >= 0) {
                    if (active_cfd >= 0) {
                        close(active_cfd);
                        s->resident.store(0, std::memory_order_release);
                        s->lease_releases.fetch_add(1, std::memory_order_acq_rel);
                    }
                    active_cfd = cfd;
                }
            }
            if (nf == 2 && active_cfd >= 0 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
                char buf[256]{};
                ssize_t n = recv(active_cfd, buf, sizeof(buf) - 1u, MSG_DONTWAIT);
                if (n <= 0) {
                    close(active_cfd);
                    active_cfd = -1;
                    if (s->resident.exchange(0, std::memory_order_acq_rel) > 0) {
                        s->lease_releases.fetch_add(1, std::memory_order_acq_rel);
                    }
                } else {
                    buf[n] = '\0';
                    char rep[128]{};
                    if (strncmp(buf, "ACQUIRE", 7) == 0 || strncmp(buf, "START", 5) == 0) {
                        uint64_t lid = next_lid++;
                        s->resident.store(5, std::memory_order_release);
                        s->lease_acquires.fetch_add(1, std::memory_order_acq_rel);
                        snprintf(rep, sizeof(rep), "OK LEASE=%llu PID=11427 STATE=READY RESIDENT=5",
                                 static_cast<unsigned long long>(lid));
                    } else if (strncmp(buf, "HEARTBEAT", 9) == 0) {
                        snprintf(rep, sizeof(rep), "OK STATE=READY RESIDENT=%d", s->resident.load());
                    } else if (strncmp(buf, "RELEASE", 7) == 0) {
                        if (s->resident.exchange(0, std::memory_order_acq_rel) > 0) {
                            s->lease_releases.fetch_add(1, std::memory_order_acq_rel);
                        }
                        snprintf(rep, sizeof(rep), "OK STATE=IDLE RESIDENT=0");
                    } else {
                        snprintf(rep, sizeof(rep), "OK STATE=READY RESIDENT=%d", s->resident.load());
                    }
                    (void)send(active_cfd, rep, strlen(rep), MSG_NOSIGNAL);
                }
            }
        }
        if (active_cfd >= 0) {
            close(active_cfd);
            s->resident.store(0, std::memory_order_release);
        }
        return nullptr;
    }

    bool Start(const std::string &path)
    {
        sock_path = path;
        unlink(path.c_str());
        listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (listen_fd < 0) return false;
        struct sockaddr_un sa{};
        sa.sun_family = AF_UNIX;
        strncpy(sa.sun_path, path.c_str(), sizeof(sa.sun_path) - 1u);
        if (bind(listen_fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) != 0 ||
            listen(listen_fd, 4) != 0) {
            close(listen_fd);
            listen_fd = -1;
            return false;
        }
        stop.store(false, std::memory_order_release);
        if (pthread_create(&tid, nullptr, ThreadFn, this) != 0) {
            close(listen_fd);
            listen_fd = -1;
            return false;
        }
        started = true;
        return true;
    }

    void Stop()
    {
        stop.store(true, std::memory_order_release);
        if (started) {
            pthread_join(tid, nullptr);
            started = false;
        }
        if (listen_fd >= 0) {
            close(listen_fd);
            listen_fd = -1;
        }
        if (!sock_path.empty()) {
            unlink(sock_path.c_str());
        }
    }
};

struct CamServerRunner {
    DijunCamServerCore *core = nullptr;
    std::string sock_path;
    volatile sig_atomic_t stop_flag = 0;
    pthread_t tid{};
    bool running = false;

    static void *Entry(void *arg)
    {
        auto *r = static_cast<CamServerRunner *>(arg);
        (void)r->core->RunLoop(r->sock_path.c_str(), true, &r->stop_flag);
        return nullptr;
    }

    bool Start(DijunCamServerCore *c, const std::string &sp)
    {
        core = c;
        sock_path = sp;
        stop_flag = 0;
        unlink(sp.c_str());
        if (pthread_create(&tid, nullptr, Entry, this) != 0) return false;
        running = true;
        for (int i = 0; i < 100; ++i) {
            if (access(sp.c_str(), F_OK) == 0) break;
            usleep(5000);
        }
        return access(sp.c_str(), F_OK) == 0;
    }

    void Stop()
    {
        if (running && core) {
            __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
            pthread_join(tid, nullptr);
            running = false;
        }
    }
};

/* Binary-exact simulation of .130 libcamera_framework.z.so PhotoOutput::IsMirrorSupported (@ 0x1ed658..0x1ed684) */
bool sim_130_is_mirror_supported(const std::vector<uint8_t> &blob, uint8_t scene_mode)
{
    std::vector<MetaEntry> entries;
    if (!OhosMetadataCodec::DecodeEntries(blob, entries)) return false;
    for (const auto &e : entries) {
        if (e.tag_id == OHOS_CONTROL_CAPTURE_MIRROR_SUPPORTED && e.data_type == 0u) {
            if (e.count == 1u && !e.raw.empty()) {
                return e.raw[0] == 1u || e.raw[0] == 2u;
            }
            for (size_t i = 0u; i + 1u < e.raw.size(); i += 2u) {
                if (e.raw[i] == scene_mode) {
                    const uint8_t flag = e.raw[i + 1u];
                    return (flag == 1u || flag == 2u);
                }
            }
            return false;
        }
    }
    return false;
}

/* ==================== T1 + T2: Sensor Routing, SAT 0x9002, Mirror, IAllocator DMA-BUF, HBM, 4-Lens ==================== */

void run_t1_and_t2(const std::string &scratch)
{
    printf("=== [T1+T2] Front sensor=1 PORTRAIT, Rear 0x9002 SAT, 4-Lens, IAllocator DMA-BUF & HBM ===\n");

    /* T1b: Verify .130 PhotoOutput::IsMirrorSupported across all 6 sensors and key modes incl. PORTRAIT(3) */
    for (uint32_t sid = 0u; sid <= 5u; ++sid) {
        struct dijun_cam_sensor_desc desc{};
        desc.sensor_id = sid;
        desc.facing = (sid == 1u || sid == 5u) ? DIJUN_CAM_FACING_FRONT : DIJUN_CAM_FACING_BACK;
        desc.active_width = (sid == 1u || sid == 5u) ? 3264u : 4096u;
        desc.active_height = (sid == 1u || sid == 5u) ? 2448u : 3072u;
        desc.orientation = (sid == 1u || sid == 5u) ? 270 : 90;
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(desc, blob);
        TCHECK(blob.size() < 58000u, "T1b camera ability stays under 58000 B soft budget");
        TCHECK(sim_130_is_mirror_supported(blob, 0u), "T1b IsMirrorSupported(NORMAL=0) == true");
        TCHECK(sim_130_is_mirror_supported(blob, 1u), "T1b IsMirrorSupported(CAPTURE=1) == true");
        TCHECK(sim_130_is_mirror_supported(blob, 2u), "T1b IsMirrorSupported(VIDEO=2) == true");
        TCHECK(sim_130_is_mirror_supported(blob, 3u), "T1b IsMirrorSupported(PORTRAIT=3) == true (fixes setMirror err: 11)");
        TCHECK(sim_130_is_mirror_supported(blob, 4u), "T1b IsMirrorSupported(NIGHT=4) == true");
    }

    const std::string cam_sock = scratch + "/t12_cam.sock";
    const std::string s1_sock = scratch + "/t12_s1.sock";
    const std::string active_state = scratch + "/t12_active.state";
    const std::string diag_path = scratch + "/t12_aidl_diag.txt";
    const std::string conf_path = scratch + "/t12_prov.conf";
    setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_path.c_str(), 1);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);
    /* Disable preview 3D LUT during bit-exact DMA-BUF copy-back & NV21->NV12 chroma swap check */
    setenv("DIJUN_HALD8_COLOR_LIVE_PREVIEW", "0", 1);

    {
        FILE *fp = fopen(conf_path.c_str(), "w");
        TCHECK(fp != nullptr, "T12 write prov.conf");
        if (fp) {
            fprintf(fp,
                    "enable=1\n"
                    "backend_mode=aidl_dual\n"
                    "isolate_mount_ns=0\n"
                    "binderfs_mount_dir=/dev/cam_binderfs\n"
                    "control_sock_path=%s\n"
                    "start_timeout_ms=3000\n",
                    s1_sock.c_str());
            fclose(fp);
        }
    }

    MockCamS1Server s1;
    TCHECK(s1.Start(s1_sock), "T12 mock cam_s1 server started");

    MockSiliconAidlPeer peer;
    CamBackendRouter router;
    peer.backend = &router.aidl_backend();
    TCHECK(router.LoadConfigFile(conf_path.c_str()) == 0, "T12 router LoadConfigFile ok");

    struct dijun_aidl_binder_ops bops = make_mock_binder_ops();
    router.aidl_backend().SetTransportOps(&bops, &peer);
    TCHECK(router.InitAidlStandby() == 0, "T12 router InitAidlStandby (0 resident) ok");
    TCHECK(s1.resident.load() == 0, "T12 standby resident == 0 before first open");

    DijunCamServerCore server;
    TCHECK(server.InitAidlBackend(CamBackendRouter::ServerOps(), &router, scratch.c_str(), false) == 0,
           "T12 server InitAidlBackend standby ok");

    CamServerRunner runner;
    TCHECK(runner.Start(&server, cam_sock), "T12 server RunLoop started");

    /* --- T1A EXACT b000033 REPRODUCER: Front sensor=1 + PORTRAIT(mode=3) + UpdateSettings BEFORE ConfigureStreams --- */
    {
        DijunCamClientSession cli;
        TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T1A client Connect ok");
        struct dijun_cam_acquire_resp aresp{};
        TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &aresp) == 0,
               "T1A AcquireSession(device/1, sensor=1) ok");
        for (int i = 0; i < 60 && s1.resident.load() != 5; ++i) {
            usleep(5000);
        }
        TCHECK(s1.resident.load() == 5, "T1A cam_s1 spawned on demand resident=5");

        /* Exact b000033 CommitStreams sequence: UpdateSettings(zoom=100, mode=3 PORTRAIT) BEFORE ConfigureStreams! */
        struct dijun_cam_settings st{};
        st.ae_mode = 1u;
        st.af_mode = 3u;
        st.awb_mode = 1u;
        st.fps_min = 24;
        st.fps_max = 30;
        st.jpeg_quality = 90u;
        st.capture_intent = 1u;
        st.operation_mode = 3u; /* PORTRAIT */
        st.zoom_ratio_x100 = 100u;
        TCHECK(cli.UpdateSettings(st) == 0, "T1A UpdateSettings(PORTRAIT, zoom=100) before ConfigureStreams ok");

        /* ConfigureStreams with override_format=0x23 BUT IAllocator selecting internal_format=0x101 (NV21),
         * non-zero p0_off=256, vendor producer_usage 0x20020103 triggering AFBC retry -> clean linear fallback! */
        peer.use_nv21_override = false;
        peer.use_alloc_nv21_with_0x23_override = true;
        peer.simulate_afbc_fallback = true;
        peer.use_nonzero_p0_off = true;
        TCHECK(cli.ConfigureStreams(160u, 120u, 320u, 240u, true, DIJUN_CAM_WIRE_FMT_NV12) == 0,
               "T1A ConfigureStreams(front sensor=1 PORTRAIT) ok");

        struct dijun_aidl_backend_diag d{};
        router.aidl_backend().GetDiag(&d);
        TCHECK(d.active_ohos_sensor_id == 1u, "T1A active_ohos_sensor == 1 (NOT corrupted to 4!)");
        TCHECK(d.active_physical_sensor_id == 1u, "T1A active_physical_sensor == 1 (front ov32b)");
        TCHECK(strcmp(d.active_aidl_id, "device@1.1/vendor_xring/1") == 0,
               "T1A active_aidl_id == device@1.1/vendor_xring/1 (NOT vendor_xring/0 wide!)");
        TCHECK(d.allocator_handle == peer.allocator_handle, "T2A IAllocator/default discovered & verified");
        TCHECK(d.alloc_buffers_active >= 2u, "T2A genuine XRING DMA-BUF slots pre-allocated via IAllocator::allocate2");
        TCHECK(peer.allocate2_afbc_rejects >= 2u,
               "T2A AllocateGrallocSlotIo rejected AFBC compressed handle & retried with clean linear fallback usage");

        /* Deliver 7 continuous frames across 3-slot pool (forces BufferHandleCache slot reuse!),
         * with async releaseFence wait on frame 2 proving backend polls releaseFence BEFORE copying pixels! */
        const uint32_t w = 160u, h = 120u, stride = 256u;
        const uint32_t fsz = (stride * h * 3u) / 2u;
        int stage_mfd = make_memfd("t2_front_stage", fsz);
        int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        TCHECK(stage_mfd >= 0 && efd >= 0, "T2A stage memfd & eventfd ok");

        for (uint32_t fn = 1u; fn <= 7u; ++fn) {
            peer.inject_async_release_fence = (fn == 2u);
            uint64_t one = 1ULL;
            (void)write(efd, &one, sizeof(one));
            int out_dma = -1, out_rel = -1;
            struct dijun_cam_frame_meta fmeta{};
            int qrc = cli.QueueFrameZeroCopy(fn, w, h, fsz, stage_mfd, efd, &out_dma, &out_rel, &fmeta, stride);
            TCHECK(qrc == 0, "T2A QueueFrameZeroCopy front PORTRAIT frame delivered rc==0");
            if (out_rel >= 0) close(out_rel);
            if (out_dma >= 0) close(out_dma);

            void *mp = mmap(nullptr, fsz, PROT_READ, MAP_SHARED, stage_mfd, 0);
            TCHECK(mp != MAP_FAILED, "T2A mmap stage_mfd ok");
            if (mp != MAP_FAILED) {
                const auto *px = static_cast<const uint8_t *>(mp);
                const uint8_t exp_y0 = static_cast<uint8_t>(0x30u + (fn & 0x3fu));
                const uint8_t got_u = px[stride * h + 0u];
                const uint8_t got_v = px[stride * h + 1u];
                TCHECK(px[0] == exp_y0 && px[stride * 10u + 20u] == static_cast<uint8_t>(exp_y0 + (10u & 7u)),
                       "T2A Y-plane pixels copied accurately across p0_off=256 + padded stride + releaseFence wait");
                TCHECK(got_u == 0x52u && got_v == 0xA7u,
                       "T2A alloc_format=0x101 (NV21 under 0x23 override) VU chroma swapped cleanly to OHOS NV12(UV)");
                munmap(mp, fsz);
            }
        }
        peer.inject_async_release_fence = false;
        peer.JoinFenceThreads();
        close(stage_mfd);
        close(efd);

        router.aidl_backend().GetDiag(&d);
        TCHECK(d.capture_requests_sent >= 7u && d.frames_delivered_ok >= 7u,
               "T2A requests_sent>=7 && frames_delivered>=7");
        TCHECK(peer.cache_reuse_hits >= 4u,
               "T2A BufferHandleCache reused cached bufferIds with empty NativeHandle on frames 2..7");
        TCHECK(peer.release_fence_emitted >= 1u,
               "T2A async releaseFence waited cleanly before DMA-BUF pixel copy");
        TCHECK(peer.metadata_crop_valid_hits >= 7u,
               "T2A request metadata carried valid SCALER_CROP_REGION + CONTROL_MODE + CONTROL_AE_MODE");

        std::string diag_txt = read_text_file(diag_path);
        TCHECK(diag_txt.find("requests_sent=") != std::string::npos &&
               diag_txt.find("requests_sent=0\n") == std::string::npos,
               "T2A cam_aidl_backend_diag.txt updated live with requests_sent > 0");
        TCHECK(diag_txt.find("frames_delivered=") != std::string::npos &&
               diag_txt.find("frames_delivered=0\n") == std::string::npos,
               "T2A cam_aidl_backend_diag.txt updated live with frames_delivered > 0");
        TCHECK(diag_txt.find("active_ohos_sensor=1\n") != std::string::npos,
               "T1A diag file records active_ohos_sensor=1");

        TCHECK(cli.ReleaseSession(0) == 0, "T1A ReleaseSession ok");
        cli.Disconnect();
    }

    /* Wait briefly for idle lease release to settle to resident=0 */
    for (int i = 0; i < 40 && s1.resident.load() != 0; ++i) usleep(10000);
    TCHECK(s1.resident.load() == 0, "T1A cam_s1 reclaimed to resident=0 after front session release");
    TCHECK(read_text_file(active_state) == "0\n", "T1A camera_active.state == 0 after release");

    /* --- T1B + T2B: Rear logical sensor=0 preserves 0x9002 SAT + TRUE HBM (0x150002=0) + Video + Still --- */
    {
        peer.use_nv21_override = false;
        peer.use_alloc_nv21_with_0x23_override = false;
        peer.simulate_afbc_fallback = false;
        peer.use_nonzero_p0_off = false;
        peer.use_hbm_mode = true;

        DijunCamClientSession cli;
        TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T1B rear connect ok");
        struct dijun_cam_acquire_resp aresp{};
        TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0,
               "T1B AcquireSession(device/0 rear logical SAT) ok");

        struct dijun_cam_settings st{};
        st.ae_mode = 1u; st.af_mode = 3u; st.awb_mode = 1u;
        st.fps_min = 24; st.fps_max = 30; st.jpeg_quality = 90u;
        st.capture_intent = 1u; st.operation_mode = 1u; st.zoom_ratio_x100 = 100u;
        TCHECK(cli.UpdateSettings(st) == 0, "T1B UpdateSettings(rear zoom=100) before ConfigureStreams ok");
        TCHECK(cli.ConfigureStreams(160u, 120u, 320u, 240u, true, DIJUN_CAM_WIRE_FMT_NV12) == 0,
               "T1B ConfigureStreams(rear sensor=0) ok");

        struct dijun_aidl_backend_diag d{};
        router.aidl_backend().GetDiag(&d);
        TCHECK(d.active_ohos_sensor_id == 0u, "T1B rear logical sensor=0 NOT corrupted to 4");
        TCHECK(strcmp(d.active_aidl_id, "device@1.1/vendor_xring/4") == 0,
               "T1B rear logical opens RoleId=60 3-cam SAT device@1.1/vendor_xring/4");
        TCHECK(d.active_op_mode == DIJUN_OS4_OPMODE_SAT_MULTI_CAM,
               "T1B rear logical preserves 0x9002 SAT (NEVER downgraded to 0x0000!)");
        TCHECK(d.active_hbm_enabled,
               "T2B auto-detected HBM (ANDROID_INFO_SUPPORTED_BUFFER_MANAGEMENT_VERSION==0) on SAT camera");

        /* Zoom routing on rear logical 0x9002 SAT: 0.6x -> UW(2), 1x -> Wide(4), 5x -> Tele(3) */
        st.zoom_ratio_x100 = 60u;
        TCHECK(cli.UpdateSettings(st) == 0, "T1B SAT zoom 0.6x ok");
        router.aidl_backend().GetDiag(&d);
        TCHECK(d.active_ohos_sensor_id == 0u && d.active_physical_sensor_id == 2u, "T1B SAT 0.6x routes UW phys=2");
        st.zoom_ratio_x100 = 500u;
        TCHECK(cli.UpdateSettings(st) == 0, "T1B SAT zoom 5.0x ok");
        router.aidl_backend().GetDiag(&d);
        TCHECK(d.active_ohos_sensor_id == 0u && d.active_physical_sensor_id == 3u, "T1B SAT 5.0x routes Tele phys=3");

        /* Submit 6 frames through TRUE HBM path (bufferId=0 in req + requestStreamBuffers cache reuse + async fence)! */
        const uint32_t w = 160u, h = 120u, stride = 256u;
        const uint32_t fsz = (stride * h * 3u) / 2u;
        int stage_mfd = make_memfd("t2b_hbm_stage", fsz);
        int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        for (uint32_t fn = 10u; fn <= 15u; ++fn) {
            peer.inject_async_release_fence = (fn == 11u);
            uint64_t one = 1ULL;
            (void)write(efd, &one, sizeof(one));
            int out_dma = -1, out_rel = -1;
            struct dijun_cam_frame_meta fmeta{};
            int qrc = cli.QueueFrameZeroCopy(fn, w, h, fsz, stage_mfd, efd, &out_dma, &out_rel, &fmeta, stride);
            TCHECK(qrc == 0, "T2B HBM requestStreamBuffers frame delivered rc==0");
            if (out_rel >= 0) close(out_rel);
            if (out_dma >= 0) close(out_dma);
            void *mp = mmap(nullptr, fsz, PROT_READ, MAP_SHARED, stage_mfd, 0);
            if (mp != MAP_FAILED) {
                const auto *px = static_cast<const uint8_t *>(mp);
                const uint8_t exp_y = static_cast<uint8_t>(0x30u + (fn & 0x3fu));
                TCHECK(px[0] == exp_y && px[stride * h] == 0x52u && px[stride * h + 1u] == 0xA7u,
                       "T2B HBM delivered_buffer_id pixels copied back accurately");
                munmap(mp, fsz);
            }
        }
        peer.inject_async_release_fence = false;
        peer.JoinFenceThreads();
        router.aidl_backend().GetDiag(&d);
        TCHECK(d.hbm_buffer_requests >= 6u, "T2B HBM requestStreamBuffers handled 6 frames");
        TCHECK(peer.hbm_empty_req_hits >= 6u, "T2B HBM sent bufferId=0 + empty NativeHandle in CaptureRequest");
        TCHECK(peer.hbm_cache_reuse_hits >= 3u, "T2B HBM reused cached bufferIds with empty NativeHandle");

        /* Video mode (mode=2, intent=3) continuous frames on stream 2 */
        st.operation_mode = 2u;
        st.capture_intent = 3u;
        st.zoom_ratio_x100 = 100u;
        TCHECK(cli.UpdateSettings(st) == 0, "T2C Video mode UpdateSettings ok");
        TCHECK(cli.ConfigureStreams(160u, 120u, 320u, 240u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0,
               "T2C Video mode ConfigureStreams ok");
        uint64_t one = 1ULL;
        (void)write(efd, &one, sizeof(one));
        int vdma = -1, vrel = -1;
        struct dijun_cam_frame_meta vmeta{};
        TCHECK(cli.QueueFrameZeroCopy(20u, w, h, fsz, stage_mfd, efd, &vdma, &vrel, &vmeta, stride) == 0,
               "T2C Video stream 2 frame delivered rc==0");
        if (vrel >= 0) close(vrel);
        if (vdma >= 0) close(vdma);

        /* Still capture on stream 3 via CaptureStill */
        int still_fd = -1;
        struct dijun_cam_still_resp sresp{};
        int src_rc = cli.CaptureStill(1u, 320u, 240u, 90u, false, nullptr, &still_fd, &sresp);
        TCHECK(src_rc == 0 && sresp.jpeg_bytes > 100u && still_fd >= 0,
               "T2C Still capture produces valid JPEG");
        if (still_fd >= 0) close(still_fd);

        close(stage_mfd);
        close(efd);
        TCHECK(cli.ReleaseSession(0) == 0, "T1B ReleaseSession ok");
        cli.Disconnect();
    }

    /* --- T2D: Switch explicitly across all 4 lenses (uw06=2, wide1 via SAT 0/4, tele5=3, front=1) --- */
    peer.use_hbm_mode = false;
    struct LensCase { uint32_t req_sid; uint32_t exp_ohos; uint32_t exp_phys; const char *cam_id; const char *exp_aidl; };
    const LensCase kLenses[4] = {
        {2u, 2u, 2u, "device/2", "device@1.1/vendor_xring/2"}, /* 0.6x UW physical */
        {4u, 0u, 4u, "device/4", "device@1.1/vendor_xring/4"}, /* 1x Wide canonicalized to SAT logical 0 (phys=4) */
        {3u, 3u, 3u, "device/3", "device@1.1/vendor_xring/3"}, /* 5x Tele physical */
        {1u, 1u, 1u, "device/1", "device@1.1/vendor_xring/1"}, /* Front ov32b physical */
    };
    for (size_t li = 0u; li < 4u; ++li) {
        DijunCamClientSession cli;
        TCHECK(cli.Connect(cam_sock.c_str()) == 0, "T2D lens connect ok");
        struct dijun_cam_acquire_resp aresp{};
        TCHECK(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, kLenses[li].cam_id, kLenses[li].req_sid, &aresp) == 0,
               "T2D AcquireSession lens ok");
        struct dijun_cam_settings st{};
        st.ae_mode = 1u; st.af_mode = 3u; st.awb_mode = 1u;
        st.fps_min = 24; st.fps_max = 30; st.jpeg_quality = 90u;
        st.capture_intent = 1u; st.operation_mode = 1u; st.zoom_ratio_x100 = 100u;
        TCHECK(cli.UpdateSettings(st) == 0, "T2D lens UpdateSettings ok");
        TCHECK(cli.ConfigureStreams(160u, 120u, 320u, 240u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0,
               "T2D lens ConfigureStreams ok");

        struct dijun_aidl_backend_diag d{};
        router.aidl_backend().GetDiag(&d);
        TCHECK(d.active_ohos_sensor_id == kLenses[li].exp_ohos &&
               d.active_physical_sensor_id == kLenses[li].exp_phys,
               "T2D active_ohos_sensor & active_physical_sensor match requested lens");
        TCHECK(strcmp(d.active_aidl_id, kLenses[li].exp_aidl) == 0, "T2D active_aidl_id matches exact target lens");

        const uint32_t stride = 256u, fsz = (stride * 120u * 3u) / 2u;
        int mfd = make_memfd("t2d_lens", fsz);
        int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        int od = -1, orf = -1;
        struct dijun_cam_frame_meta fm{};
        TCHECK(cli.QueueFrameZeroCopy(30u + static_cast<uint32_t>(li), 160u, 120u, fsz, mfd, efd, &od, &orf, &fm, stride) == 0,
               "T2D lens delivers frame rc==0");
        if (orf >= 0) close(orf);
        if (od >= 0) close(od);
        close(mfd);
        close(efd);
        TCHECK(cli.ReleaseSession(0) == 0, "T2D lens ReleaseSession ok");
        cli.Disconnect();
    }

    /* Verify bogus IAllocator descriptor is cleanly rejected (fallback works without crash) */
    {
        MockSiliconAidlPeer bogus_peer;
        bogus_peer.allocator_enabled = true;
        bogus_peer.allocator_wrong_iface = true;
        Os4AidlHalBackend b2;
        bogus_peer.backend = &b2;
        struct dijun_aidl_binder_ops bops2 = make_mock_binder_ops();
        b2.SetTransportOps(&bops2, &bogus_peer);
        struct dijun_aidl_lease_ops lops2{
            [](const char *, const char *, char *rb, size_t rcap, uint32_t, void *) -> int {
                snprintf(rb, rcap, "OK LEASE=77 PID=777");
                return 0;
            }
        };
        b2.SetLeaseOps(&lops2, nullptr);
        struct dijun_aidl_backend_cfg cfg2{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg2);
        TCHECK(b2.Init(&cfg2) == 0, "T2E wrong IAllocator iface still boots AIDL cleanly");
        struct dijun_aidl_backend_diag d2{};
        b2.GetDiag(&d2);
        TCHECK(d2.allocator_handle == 0u, "T2E wrong IAllocator interface rejected (allocator_handle==0)");
        b2.Shutdown();
    }

    /* --- T2F: PopulateStreamAllocPoolIo scales with HalStream.maxBuffers (Preview<=6, Video<=4, Still<=2 <= 16)
     *          and satisfies concurrent requestStreamBuffers(want=6) without MAX_BUFFER_EXCEEDED! --- */
    {
        MockSiliconAidlPeer hbm6_peer;
        hbm6_peer.allocator_enabled = true;
        hbm6_peer.configure_max_buffers = 8; /* Real XRING MIVI maxBuffers in [4..8] */
        Os4AidlHalBackend b6;
        hbm6_peer.backend = &b6;
        struct dijun_aidl_binder_ops bops6 = make_mock_binder_ops();
        b6.SetTransportOps(&bops6, &hbm6_peer);
        struct dijun_aidl_lease_ops lops6{
            [](const char *, const char *, char *rb, size_t rcap, uint32_t, void *) -> int {
                snprintf(rb, rcap, "OK LEASE=78 PID=778");
                return 0;
            }
        };
        b6.SetLeaseOps(&lops6, nullptr);
        struct dijun_aidl_backend_cfg cfg6{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg6);
        TCHECK(b6.Init(&cfg6) == 0, "T2F HBM-6 backend init ok");

        /* Configure Preview + Video + Still + RAW16 simultaneously -> 6 + 6 + 2 + 2 = 16 <= 16 slots */
        struct dijun_aidl_hal_stream_info hinfo[4]{};
        size_t hcnt = 0u;
        TCHECK(b6.ConfigureStreams(
                   0u /* Rear SAT HBM camera */,
                   160u, 120u, DIJUN_CAM_WIRE_FMT_NV12,
                   160u, 120u, DIJUN_CAM_WIRE_FMT_NV12,
                   320u, 240u,
                   1u /* ohos_op_mode */,
                   false /* hdr_vivid_p010 */,
                   hinfo, 4u, &hcnt,
                   true /* include_raw16_stream */) == 0 && hcnt == 4u,
               "T2F ConfigureStreams(4 streams, maxBuffers=8) ok");

        struct dijun_aidl_backend_diag d6{};
        b6.GetDiag(&d6);
        TCHECK(d6.active_hbm_enabled, "T2F HBM enabled on rear SAT camera");
        TCHECK(d6.alloc_buffers_active == 16u,
               "T2F PopulateStreamAllocPoolIo allocated exact 6+6+2+2=16 slots (<= DIJUN_AIDL_MAX_HBM_POOL=16)");

        auto request_and_verify_batch = [&](int32_t target_sid, int32_t want_cnt, bool expect_cached_empty,
                                            std::vector<int64_t> *out_bids) {
            uint8_t hreq_b[512]{}, hrep_b[8192]{};
            struct dijun_aidl_parcel_buf hreq{}, hrep{};
            dijun_aidl_parcel_init(&hreq, hreq_b, sizeof(hreq_b));
            dijun_aidl_parcel_init(&hrep, hrep_b, sizeof(hrep_b));
            dijun_aidl_parcel_write_interface_token(&hreq, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&hreq, 1); /* 1 BufferRequest */
            dijun_aidl_parcel_write_i32(&hreq, 1);
            size_t br_sp = 0u;
            dijun_aidl_parcel_begin_parcelable(&hreq, &br_sp);
            dijun_aidl_parcel_write_i32(&hreq, target_sid);
            dijun_aidl_parcel_write_i32(&hreq, want_cnt);
            dijun_aidl_parcel_end_parcelable(&hreq, br_sp);
            dijun_aidl_parcel_write_i32(&hreq, 1);

            TCHECK(b6.HandleCallbackTransaction(DIJUN_AIDL_TX_CB_REQ_BUFFERS, &hreq, &hrep) == 0,
                   "T2F requestStreamBuffers callback rc==0");
            int32_t hex = -1, hst = -1, hrcnt = 0, hrnn = 0;
            size_t hrend = 0u;
            TCHECK(dijun_aidl_parcel_read_i32(&hrep, &hex) && hex == 0, "T2F requestStreamBuffers AIDL status OK");
            TCHECK(dijun_aidl_parcel_read_i32(&hrep, &hst) && hst == 0,
                   "T2F requestStreamBuffers BufferRequestStatus==OK (no MAX_BUFFER_EXCEEDED!)");
            TCHECK(dijun_aidl_parcel_read_i32(&hrep, &hrcnt) && hrcnt == 1, "T2F 1 StreamBufferRet");
            TCHECK(dijun_aidl_parcel_read_i32(&hrep, &hrnn) && hrnn == 1 &&
                   dijun_aidl_parcel_begin_read_parcelable(&hrep, &hrend), "T2F StreamBufferRet parcelable ok");
            int32_t rsid = 0, unn = 0, utag = -1, bcnt = 0;
            dijun_aidl_parcel_read_i32(&hrep, &rsid);
            dijun_aidl_parcel_read_i32(&hrep, &unn);
            dijun_aidl_parcel_read_i32(&hrep, &utag);
            dijun_aidl_parcel_read_i32(&hrep, &bcnt);
            TCHECK(rsid == target_sid && utag == 1 && bcnt == want_cnt,
                   "T2F requestStreamBuffers returned exact requested buffer batch count");
            out_bids->clear();
            for (int32_t bi = 0; bi < bcnt; ++bi) {
                int32_t bnn = 0, gsid = 0, gnh_nn = 0;
                int64_t gbid = 0;
                size_t sb_end = 0u;
                int gfds[4]{-1, -1, -1, -1};
                size_t gfcnt = 0u, gicnt = 0u;
                int32_t gints[64]{};
                TCHECK(dijun_aidl_parcel_read_i32(&hrep, &bnn) && bnn == 1 &&
                       dijun_aidl_parcel_begin_read_parcelable(&hrep, &sb_end), "T2F StreamBuffer elem ok");
                dijun_aidl_parcel_read_i32(&hrep, &gsid);
                dijun_aidl_parcel_read_i64(&hrep, &gbid);
                dijun_aidl_parcel_read_i32(&hrep, &gnh_nn);
                if (gnh_nn) {
                    dijun_aidl_parcel_read_native_handle(&hrep, gfds, 4u, &gfcnt, gints, 64u, &gicnt);
                }
                dijun_aidl_parcel_end_read_parcelable(&hrep, sb_end);
                TCHECK(gsid == target_sid && gbid > 0LL, "T2F granted streamId & bufferId valid");
                if (expect_cached_empty) {
                    TCHECK(gfcnt == 0u && gicnt == 0u, "T2F round-2 reused HBM buffer carries empty NativeHandle");
                } else {
                    TCHECK(gfcnt == 2u && gicnt == 45u &&
                           static_cast<uint32_t>(gints[0]) == DIJUN_XRING_HANDLE_MAGIC,
                           "T2F round-1 HBM buffer carries valid 2fd+45int XRING handle");
                }
                out_bids->push_back(gbid);
            }
            dijun_aidl_parcel_end_read_parcelable(&hrep, hrend);
        };

        auto return_batch = [&](int32_t target_sid, const std::vector<int64_t> &bids) {
            uint8_t rreq_b[2048]{}, rrep_b[128]{};
            struct dijun_aidl_parcel_buf rreq{}, rrep{};
            dijun_aidl_parcel_init(&rreq, rreq_b, sizeof(rreq_b));
            dijun_aidl_parcel_init(&rrep, rrep_b, sizeof(rrep_b));
            dijun_aidl_parcel_write_interface_token(&rreq, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
            dijun_aidl_parcel_write_i32(&rreq, static_cast<int32_t>(bids.size()));
            for (size_t i = 0u; i < bids.size(); ++i) {
                dijun_aidl_parcel_write_i32(&rreq, 1);
                size_t sb_sp = 0u;
                dijun_aidl_parcel_begin_parcelable(&rreq, &sb_sp);
                dijun_aidl_parcel_write_i32(&rreq, target_sid);
                dijun_aidl_parcel_write_i64(&rreq, bids[i]);
                dijun_aidl_parcel_write_i32(&rreq, 0); /* null handle */
                dijun_aidl_parcel_write_i32(&rreq, 0); /* OK */
                dijun_aidl_parcel_write_i32(&rreq, 0); /* acquireFence null */
                dijun_aidl_parcel_write_i32(&rreq, 0); /* releaseFence null */
                dijun_aidl_parcel_end_parcelable(&rreq, sb_sp);
            }
            TCHECK(b6.HandleCallbackTransaction(DIJUN_AIDL_TX_CB_RET_BUFFERS, &rreq, &rrep) == 0,
                   "T2F returnStreamBuffers batch ok");
        };

        /* Request 6 concurrent Preview buffers (round 1 fresh, return, round 2 cached reuse, return) */
        std::vector<int64_t> prev_bids;
        request_and_verify_batch(DIJUN_AIDL_STREAM_PREVIEW, 6, false, &prev_bids);
        TCHECK(prev_bids.size() == 6u, "T2F Preview granted all 6 concurrent HBM buffers");
        bool prev_unique = true;
        for (size_t i = 0u; i < prev_bids.size(); ++i) {
            for (size_t j = i + 1u; j < prev_bids.size(); ++j) {
                if (prev_bids[i] == prev_bids[j]) prev_unique = false;
            }
        }
        TCHECK(prev_unique, "T2F Preview 6 concurrent HBM bufferIds are strictly unique");
        return_batch(DIJUN_AIDL_STREAM_PREVIEW, prev_bids);

        std::vector<int64_t> prev_bids_r2;
        request_and_verify_batch(DIJUN_AIDL_STREAM_PREVIEW, 6, true, &prev_bids_r2);
        TCHECK(prev_bids_r2.size() == 6u, "T2F Preview round-2 cached reuse granted all 6 concurrent HBM buffers");
        return_batch(DIJUN_AIDL_STREAM_PREVIEW, prev_bids_r2);

        /* Also verify Video stream concurrent requestStreamBuffers(want=6) matches 4-in-flight pipeline */
        std::vector<int64_t> vid_bids;
        request_and_verify_batch(DIJUN_AIDL_STREAM_VIDEO, 6, false, &vid_bids);
        TCHECK(vid_bids.size() == 6u, "T2F Video granted all 6 concurrent HBM buffers");
        return_batch(DIJUN_AIDL_STREAM_VIDEO, vid_bids);

        b6.Shutdown();
        hbm6_peer.Cleanup();
    }

    /* --- T2G: Concurrent FlushAndCloseSession() vs SubmitCaptureRequestEx() pixel copy-back
     *          adversarial test (deterministic post-wait reclaim + high-contention FD-reuse churn,
     *          TSan/ASan clean, zero FD use-after-close, fd_delta == 0)! --- */
    {
        for (int mode = 0; mode < 2; ++mode) {
            const bool test_hbm = (mode == 1);
            MockSiliconAidlPeer race_peer;
            race_peer.allocator_enabled = true;
            race_peer.use_hbm_mode = test_hbm;
            race_peer.inject_async_release_fence = true;

            Os4AidlHalBackend br;
            race_peer.backend = &br;
            struct dijun_aidl_binder_ops bopsr = make_mock_binder_ops();
            br.SetTransportOps(&bopsr, &race_peer);
            struct dijun_aidl_lease_ops lopsr{
                [](const char *, const char *, char *rb, size_t rcap, uint32_t, void *) -> int {
                    snprintf(rb, rcap, "OK LEASE=79 PID=779");
                    return 0;
                }
            };
            br.SetLeaseOps(&lopsr, nullptr);
            struct dijun_aidl_backend_cfg cfgr{};
            Os4AidlHalBackend::InitDefaultConfig(&cfgr);
            TCHECK(br.Init(&cfgr) == 0, "T2G race backend init ok");

            const uint32_t race_sid = test_hbm ? 0u : 1u;
            const uint32_t w = 160u, h = 120u, stride = 256u;
            const uint32_t fsz = (stride * h * 3u) / 2u;
            int dst_mfd = make_memfd("t2g_dst", fsz);
            TCHECK(dst_mfd >= 0, "T2G dst memfd ok");

            /* Part 1 (Deterministic): async releaseFence delays 25ms while FlushAndCloseSession()
             * closes all owned HBM slots at ~6ms -> SubmitCaptureRequestEx() MUST detect the
             * reclaimed slot under mu_ and return -ECANCELED (NEVER touch a closed/reused FD!). */
            TCHECK(br.ConfigureStreams(
                       race_sid, w, h, DIJUN_CAM_WIRE_FMT_NV12,
                       0u, 0u, 0, 0u, 0u, 1u, false, nullptr, 0u, nullptr, false) == 0,
                   "T2G deterministic ConfigureStreams ok");
            struct SubmitArg {
                Os4AidlHalBackend *b;
                uint32_t fn;
                int dst_fd;
                uint32_t w, h, stride;
                std::atomic<int> rc{0};
            } sarg{&br, 101u, dst_mfd, w, h, stride, {0}};
            pthread_t stid{};
            TCHECK(pthread_create(&stid, nullptr, [](void *arg) -> void * {
                auto *a = static_cast<SubmitArg *>(arg);
                struct dijun_cam_settings cs{};
                cs.ae_mode = 1u; cs.af_mode = 4u; cs.awb_mode = 1u;
                cs.fps_min = 24; cs.fps_max = 30;
                a->rc.store(a->b->SubmitCaptureRequestEx(
                                a->fn, DIJUN_AIDL_STREAM_PREVIEW, a->dst_fd,
                                a->w, a->h, a->stride, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                                &cs, 1000u, nullptr),
                            std::memory_order_release);
                return nullptr;
            }, &sarg) == 0, "T2G spawn deterministic submit thread ok");

            usleep(6000);
            TCHECK(br.FlushAndCloseSession() == 0, "T2G concurrent FlushAndCloseSession ok");
            /* Aggressively churn FDs to immediately occupy the closed slot FD numbers */
            int churn_fds[8];
            for (int ci = 0; ci < 8; ++ci) churn_fds[ci] = open("/dev/null", O_RDONLY | O_CLOEXEC);
            pthread_join(stid, nullptr);
            for (int ci = 0; ci < 8; ++ci) {
                if (churn_fds[ci] >= 0) close(churn_fds[ci]);
            }
            race_peer.JoinFenceThreads();
            TCHECK(sarg.rc.load(std::memory_order_acquire) == -ECANCELED,
                   "T2G deterministic FlushAndCloseSession during wait safely returns -ECANCELED (zero UAC)");
            {
                struct dijun_aidl_backend_diag dr{};
                br.GetDiag(&dr);
                TCHECK(dr.frames_delivered_ok == 0u,
                       "T2G deterministic -ECANCELED post-wait frame MUST NOT increment frames_delivered_ok");
            }

            /* Part 2 (Stress): 16 concurrent rounds racing SubmitCaptureRequestEx copy-back against
             * FlushAndCloseSession() and live FD-number recycling under ASan + TSan. */
            race_peer.inject_async_release_fence = false;
            std::atomic<bool> stop_churn{false};
            pthread_t ctid{};
            TCHECK(pthread_create(&ctid, nullptr, [](void *arg) -> void * {
                auto *st = static_cast<std::atomic<bool> *>(arg);
                while (!st->load(std::memory_order_acquire)) {
                    int f1 = open("/dev/null", O_RDONLY | O_CLOEXEC);
                    int f2 = open("/dev/null", O_RDONLY | O_CLOEXEC);
                    if (f1 >= 0) close(f1);
                    if (f2 >= 0) close(f2);
                    sched_yield();
                }
                return nullptr;
            }, &stop_churn) == 0, "T2G spawn FD-churn thread ok");

            bool all_rounds_safe = true;
            for (int r = 0; r < 16; ++r) {
                if (br.ConfigureStreams(
                        race_sid, w, h, DIJUN_CAM_WIRE_FMT_NV12,
                        0u, 0u, 0, 0u, 0u, 1u, false, nullptr, 0u, nullptr, false) != 0) {
                    all_rounds_safe = false;
                    break;
                }
                SubmitArg ra{&br, static_cast<uint32_t>(200 + r), dst_mfd, w, h, stride, {0}};
                pthread_t rtid{};
                pthread_t ftid{};
                if (pthread_create(&rtid, nullptr, [](void *arg) -> void * {
                        auto *a = static_cast<SubmitArg *>(arg);
                        struct dijun_cam_settings cs{};
                        cs.ae_mode = 1u; cs.af_mode = 4u; cs.awb_mode = 1u;
                        cs.fps_min = 24; cs.fps_max = 30;
                        a->rc.store(a->b->SubmitCaptureRequestEx(
                                        a->fn, DIJUN_AIDL_STREAM_PREVIEW, a->dst_fd,
                                        a->w, a->h, a->stride, DIJUN_HAL_PIXEL_FMT_YCBCR_420_888,
                                        &cs, 500u, nullptr),
                                    std::memory_order_release);
                        return nullptr;
                    }, &ra) != 0) {
                    all_rounds_safe = false;
                    break;
                }
                if (pthread_create(&ftid, nullptr, [](void *arg) -> void * {
                        auto *b = static_cast<Os4AidlHalBackend *>(arg);
                        sched_yield();
                        (void)b->FlushAndCloseSession();
                        return nullptr;
                    }, &br) != 0) {
                    pthread_join(rtid, nullptr);
                    all_rounds_safe = false;
                    break;
                }
                pthread_join(rtid, nullptr);
                pthread_join(ftid, nullptr);
                const int rrc = ra.rc.load(std::memory_order_acquire);
                if (rrc != 0 && rrc != -ECANCELED && rrc != -EPIPE && rrc != -EAGAIN) {
                    fprintf(stderr, "[T2G] unexpected race rc=%d (mode=%d round=%d)\n", rrc, mode, r);
                    all_rounds_safe = false;
                }
            }
            stop_churn.store(true, std::memory_order_release);
            pthread_join(ctid, nullptr);
            TCHECK(all_rounds_safe,
                   "T2G 16-round concurrent SubmitCaptureRequestEx vs FlushAndCloseSession + FD churn clean");

            close(dst_mfd);
            br.Shutdown();
            race_peer.Cleanup();
        }
    }

    /* --- T2H: Concurrent FlushAndCloseSession() vs ProcessBinderReadStream(DIJUN_AIDL_TX_CB_REQ_BUFFERS)
     *          adversarial FD Use-After-Close test!
     *          Proves HandleCallbackInternal(REQ_BUFFERS) duplicates dmabuf_fd & attr_fd under mu_
     *          into ProcessBinderReadStreamInternal owned_reply_fds[32] BEFORE unlocking mu_, so even
     *          if FlushAndCloseSession() closes the pool slots & recycles FD numbers BEFORE send_reply()
     *          transmits BC_REPLY to Binder kernel, every BINDER_TYPE_FD in cb_rep remains a live
     *          regular memfd (zero EBADF, zero /dev/null FD hijacking, zero FD leak)! --- */
    {
        struct HbmReqUacWireCtx {
            Os4AidlHalBackend *backend;
            bool trigger_flush_in_send_reply;
            int send_reply_calls;
            int verified_live_reg_fds;
            int bad_fds;
        };
        auto uac_send_reply = [](const struct dijun_aidl_parcel_buf *rep, void *ctx) -> int {
            auto *wc = static_cast<HbmReqUacWireCtx *>(ctx);
            ++wc->send_reply_calls;
            int churn[8];
            for (int i = 0; i < 8; ++i) churn[i] = -1;
            if (wc->trigger_flush_in_send_reply && wc->backend) {
                (void)wc->backend->FlushAndCloseSession();
                for (int i = 0; i < 8; ++i) {
                    churn[i] = open("/dev/null", O_RDONLY | O_CLOEXEC);
                }
            }
            if (rep) {
                for (size_t fi = 0u; fi < rep->fd_count; ++fi) {
                    struct stat st{};
                    if (rep->fds[fi] >= 0 && fstat(rep->fds[fi], &st) == 0 &&
                        S_ISREG(st.st_mode) && st.st_size > 0) {
                        ++wc->verified_live_reg_fds;
                    } else {
                        ++wc->bad_fds;
                    }
                }
            }
            for (int i = 0; i < 8; ++i) {
                if (churn[i] >= 0) close(churn[i]);
            }
            return 0;
        };
        auto uac_noop_write = [](const void *, size_t, void *) -> int { return 0; };
        auto uac_noop_free = [](uint64_t, void *) -> int { return 0; };
        auto uac_noop_acq = [](uint32_t, void *) -> int { return 0; };
        auto uac_noop_st = [](int32_t, void *) -> int { return 0; };

        struct LocalBinderTxnDataT2H {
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

        MockSiliconAidlPeer uac_peer;
        uac_peer.allocator_enabled = true;
        uac_peer.use_hbm_mode = true;
        uac_peer.configure_max_buffers = 6;
        Os4AidlHalBackend bu;
        uac_peer.backend = &bu;
        struct dijun_aidl_binder_ops bopsu = make_mock_binder_ops();
        bu.SetTransportOps(&bopsu, &uac_peer);
        struct dijun_aidl_lease_ops lopsu{
            [](const char *, const char *, char *rb, size_t rcap, uint32_t, void *) -> int {
                snprintf(rb, rcap, "OK LEASE=80 PID=780");
                return 0;
            }
        };
        bu.SetLeaseOps(&lopsu, nullptr);
        struct dijun_aidl_backend_cfg cfgu{};
        Os4AidlHalBackend::InitDefaultConfig(&cfgu);
        TCHECK(bu.Init(&cfgu) == 0, "T2H backend init ok");
        TCHECK(bu.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12,
                                   0u, 0u, 0, 0u, 0u, 1u, false, nullptr, 0u, nullptr, false) == 0,
               "T2H ConfigureStreams(HBM maxBuffers=6) ok");

        uint8_t hreq_b[256]{};
        struct dijun_aidl_parcel_buf hreq{};
        dijun_aidl_parcel_init(&hreq, hreq_b, sizeof(hreq_b));
        dijun_aidl_parcel_write_interface_token(&hreq, DIJUN_AIDL_DEV_CB_DESCRIPTOR);
        dijun_aidl_parcel_write_i32(&hreq, 1);
        dijun_aidl_parcel_write_i32(&hreq, 1);
        size_t br_sp = 0u;
        dijun_aidl_parcel_begin_parcelable(&hreq, &br_sp);
        dijun_aidl_parcel_write_i32(&hreq, DIJUN_AIDL_STREAM_PREVIEW);
        dijun_aidl_parcel_write_i32(&hreq, 6); /* all 6 preview buffers -> 12 FDs */
        dijun_aidl_parcel_end_parcelable(&hreq, br_sp);
        dijun_aidl_parcel_write_i32(&hreq, 1);

        uint8_t rstream[68]{};
        const uint32_t br_txn = 0x80407202u; /* BR_TRANSACTION */
        memcpy(rstream, &br_txn, 4u);
        LocalBinderTxnDataT2H tr{};
        tr.target_ptr = DIJUN_AIDL_LOCAL_DEV_CB_PTR;
        tr.code = DIJUN_AIDL_TX_CB_REQ_BUFFERS;
        tr.data_size = hreq.size;
        tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hreq.data));
        memcpy(rstream + 4u, &tr, sizeof(tr));

        HbmReqUacWireCtx wctx{&bu, true, 0, 0, 0};
        struct dijun_aidl_binder_wire_ops wops{
            uac_noop_write, uac_send_reply, uac_noop_free, uac_noop_acq, &wctx, uac_noop_st
        };
        const int fd_t2h_before = count_open_fds();
        TCHECK(bu.ProcessBinderReadStream(rstream, sizeof(rstream), nullptr, nullptr, &wops, false) == 0,
               "T2H ProcessBinderReadStream(REQ_BUFFERS want=6) rc==0");
        TCHECK(wctx.send_reply_calls == 1 && wctx.verified_live_reg_fds == 12 && wctx.bad_fds == 0,
               "T2H all 12 HBM reply FDs stayed live regular memfds after concurrent FlushAndCloseSession + /dev/null FD churn!");
        TCHECK(count_open_fds() == fd_t2h_before - 12,
               "T2H ProcessBinderReadStream closed all 12 dup reply FDs cleanly (pool's 12 original FDs freed by FlushAndCloseSession)");

        /* Part 2: 16-round multi-threaded TSan/ASan stress racing ProcessBinderReadStream(REQ_BUFFERS)
         * against concurrent FlushAndCloseSession() and live /dev/null FD-number churn! */
        std::atomic<bool> stop_t2h_churn{false};
        pthread_t t2h_ctid{};
        TCHECK(pthread_create(&t2h_ctid, nullptr, [](void *arg) -> void * {
            auto *st = static_cast<std::atomic<bool> *>(arg);
            while (!st->load(std::memory_order_acquire)) {
                int f1 = open("/dev/null", O_RDONLY | O_CLOEXEC);
                int f2 = open("/dev/null", O_RDONLY | O_CLOEXEC);
                if (f1 >= 0) close(f1);
                if (f2 >= 0) close(f2);
                sched_yield();
            }
            return nullptr;
        }, &stop_t2h_churn) == 0, "T2H Part2 spawn FD-churn thread ok");

        bool t2h_stress_ok = true;
        for (int r = 0; r < 16; ++r) {
            if (bu.ConfigureStreams(0u, 160u, 120u, DIJUN_CAM_WIRE_FMT_NV12,
                                    0u, 0u, 0, 0u, 0u, 1u, false, nullptr, 0u, nullptr, false) != 0) {
                t2h_stress_ok = false;
                break;
            }
            HbmReqUacWireCtx rctx{&bu, false, 0, 0, 0};
            struct dijun_aidl_binder_wire_ops rwops{
                uac_noop_write, uac_send_reply, uac_noop_free, uac_noop_acq, &rctx, uac_noop_st
            };
            struct StressReqArg {
                Os4AidlHalBackend *b;
                const uint8_t *rs;
                size_t rlen;
                const struct dijun_aidl_binder_wire_ops *wops;
                std::atomic<int> rc{0};
            } sra{&bu, rstream, sizeof(rstream), &rwops, {0}};
            pthread_t ptid{}, ftid{};
            if (pthread_create(&ptid, nullptr, [](void *arg) -> void * {
                    auto *a = static_cast<StressReqArg *>(arg);
                    a->rc.store(a->b->ProcessBinderReadStream(a->rs, a->rlen, nullptr, nullptr, a->wops, false),
                                std::memory_order_release);
                    return nullptr;
                }, &sra) != 0) {
                t2h_stress_ok = false;
                break;
            }
            if (pthread_create(&ftid, nullptr, [](void *arg) -> void * {
                    auto *b = static_cast<Os4AidlHalBackend *>(arg);
                    sched_yield();
                    (void)b->FlushAndCloseSession();
                    return nullptr;
                }, &bu) != 0) {
                pthread_join(ptid, nullptr);
                t2h_stress_ok = false;
                break;
            }
            pthread_join(ptid, nullptr);
            pthread_join(ftid, nullptr);
            if (sra.rc.load(std::memory_order_acquire) != 0 || rctx.bad_fds != 0) {
                fprintf(stderr, "[T2H stress] round=%d rc=%d bad_fds=%d live=%d\n",
                        r, sra.rc.load(), rctx.bad_fds, rctx.verified_live_reg_fds);
                t2h_stress_ok = false;
            }
        }
        stop_t2h_churn.store(true, std::memory_order_release);
        pthread_join(t2h_ctid, nullptr);
        TCHECK(t2h_stress_ok,
               "T2H Part2 16-round multi-threaded ProcessBinderReadStream(REQ_BUFFERS) vs FlushAndCloseSession + FD churn zero UAC");

        bu.Shutdown();
        uac_peer.Cleanup();
    }

    runner.Stop();
    router.Shutdown();
    s1.Stop();
    peer.Cleanup();
    unlink(cam_sock.c_str());
    unlink(active_state.c_str());
    unlink(diag_path.c_str());
    unlink(conf_path.c_str());
    unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
    unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
    unsetenv("DIJUN_HALD8_COLOR_LIVE_PREVIEW");
}

/* ==================== T3: DefaultTransact Bounded Timeout + Concurrent Close + Zero 15s Cascade + resident=0 ==================== */

struct HostBinderWriteReadLocal {
    uint64_t write_size;
    uint64_t write_consumed;
    uint64_t write_buffer;
    uint64_t read_size;
    uint64_t read_consumed;
    uint64_t read_buffer;
};

static constexpr unsigned long kHostIoctlWriteRead = _IOWR('b', 1, HostBinderWriteReadLocal);
static constexpr uint32_t kHostBrTxnComplete = static_cast<uint32_t>(_IO('r', 6));
static constexpr uint32_t kHostBrNoop = static_cast<uint32_t>(_IO('r', 12));

void run_t3_deadlock_and_reclaim(const std::string &scratch)
{
    printf("=== [T3] DefaultTransact Bounded Timeout, Concurrent CloseBinder, Zero 15s Cascade & resident=0 ===\n");

    /* T3A: Real DefaultTransact against a hung peer (returns BR_TRANSACTION_COMPLETE, then NEVER sends BR_REPLY) */
    {
        struct HungIoctlCtx {
            std::atomic<int> calls{0};
        } hctx{};
        auto hung_ioctl = [](int, unsigned long req, void *arg, void *ctx) -> int {
            auto *c = static_cast<HungIoctlCtx *>(ctx);
            if (req != kHostIoctlWriteRead || !arg) return 0;
            auto *bwr = static_cast<HostBinderWriteReadLocal *>(arg);
            int n = c->calls.fetch_add(1, std::memory_order_acq_rel);
            bwr->write_consumed = bwr->write_size;
            if (n == 0 && bwr->read_size >= 4u) {
                uint32_t br = kHostBrTxnComplete;
                memcpy(reinterpret_cast<void *>(static_cast<uintptr_t>(bwr->read_buffer)), &br, 4u);
                bwr->read_consumed = 4u;
                return 0;
            }
            /* Subsequent non-blocking reads return EAGAIN -> enters <=20ms poll() slice loop until deadline */
            bwr->read_consumed = 0u;
            errno = EAGAIN;
            return -1;
        };

        Os4AidlHalBackend::SetHostBinderIoctlHook(hung_ioctl, &hctx);
        int pfd[2] = {-1, -1};
        TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T3A pipe2 ok");

        Os4AidlHalBackend b;
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        cfg.transact_timeout_ms = 120u;
        TCHECK(b.ConfigureStandby(&cfg) == 0, "T3A ConfigureStandby with transact_timeout_ms=120");
        TCHECK(b.AttachHostBinderFdForTest(pfd[0], true) == 0, "T3A AttachHostBinderFdForTest ok");

        uint8_t qbuf[64]{}, rbuf[64]{};
        struct dijun_aidl_parcel_buf qp{}, rp{};
        dijun_aidl_parcel_init(&qp, qbuf, sizeof(qbuf));
        dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));
        dijun_aidl_parcel_write_i32(&qp, 1);

        const uint64_t t0 = mono_ms();
        int trc = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0x10u, &qp, &rp);
        const uint64_t dt = mono_ms() - t0;

        TCHECK(trc == -ETIMEDOUT, "T3A hung DefaultTransact returns -ETIMEDOUT");
        TCHECK(dt >= 100ULL && dt < 800ULL, "T3A hung DefaultTransact returns within bounded deadline (not 15s!)");

        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.transact_timeouts == 1u, "T3A diag.transact_timeouts incremented to 1");

        /* Binder fd was already closed on timeout; calling InvokeDefaultCloseBinderForTest is safe idempotent */
        b.InvokeDefaultCloseBinderForTest();
        close(pfd[1]);
        Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
    }

    /* T3A2: BR_NOOP storm regression -> must NOT busy-spin exit early skipping timed_out/CloseBinder! */
    {
        auto noop_ioctl = [](int, unsigned long req, void *arg, void *) -> int {
            if (req != kHostIoctlWriteRead || !arg) return 0;
            auto *bwr = static_cast<HostBinderWriteReadLocal *>(arg);
            bwr->write_consumed = bwr->write_size;
            if (bwr->read_size >= 4u) {
                uint32_t br = kHostBrNoop;
                memcpy(reinterpret_cast<void *>(static_cast<uintptr_t>(bwr->read_buffer)), &br, 4u);
                bwr->read_consumed = 4u;
            }
            return 0;
        };

        Os4AidlHalBackend::SetHostBinderIoctlHook(noop_ioctl, nullptr);
        int pfd[2] = {-1, -1};
        TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T3A2 pipe2 ok");

        Os4AidlHalBackend b;
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        cfg.transact_timeout_ms = 100u;
        b.ConfigureStandby(&cfg);
        b.AttachHostBinderFdForTest(pfd[0], true);

        uint8_t qbuf[64]{}, rbuf[64]{};
        struct dijun_aidl_parcel_buf qp{}, rp{};
        dijun_aidl_parcel_init(&qp, qbuf, sizeof(qbuf));
        dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));
        dijun_aidl_parcel_write_i32(&qp, 1);

        const uint64_t t0 = mono_ms();
        int trc = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0x10u, &qp, &rp);
        const uint64_t dt = mono_ms() - t0;

        TCHECK(trc == -ETIMEDOUT, "T3A2 BR_NOOP storm returns -ETIMEDOUT");
        TCHECK(dt >= 80ULL && dt < 700ULL, "T3A2 BR_NOOP storm honored real poll deadline (did NOT busy-spin exit in 2ms!)");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.transact_timeouts == 1u, "T3A2 BR_NOOP storm incremented transact_timeouts and closed binder fd");
        b.InvokeDefaultCloseBinderForTest();
        close(pfd[1]);
        Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
    }

    /* T3A3: Persistent EAGAIN while write_rem > 0u MUST still enforce deadline_us and never bypass timeout! */
    {
        auto write_eagain_ioctl = [](int, unsigned long req, void *arg, void *) -> int {
            if (req != kHostIoctlWriteRead || !arg) return 0;
            auto *bwr = static_cast<HostBinderWriteReadLocal *>(arg);
            bwr->write_consumed = 0u;
            bwr->read_consumed = 0u;
            errno = EAGAIN;
            return -1;
        };

        Os4AidlHalBackend::SetHostBinderIoctlHook(write_eagain_ioctl, nullptr);
        int pfd[2] = {-1, -1};
        TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T3A3 pipe2 ok");

        Os4AidlHalBackend b;
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        cfg.transact_timeout_ms = 100u;
        b.ConfigureStandby(&cfg);
        b.AttachHostBinderFdForTest(pfd[0], true);

        uint8_t qbuf[64]{}, rbuf[64]{};
        struct dijun_aidl_parcel_buf qp{}, rp{};
        dijun_aidl_parcel_init(&qp, qbuf, sizeof(qbuf));
        dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));
        dijun_aidl_parcel_write_i32(&qp, 1);

        const uint64_t t0 = mono_ms();
        int trc = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0x10u, &qp, &rp);
        const uint64_t dt = mono_ms() - t0;

        TCHECK(trc == -ETIMEDOUT, "T3A3 write_rem>0 persistent EAGAIN returns -ETIMEDOUT");
        TCHECK(dt >= 80ULL && dt < 700ULL,
               "T3A3 write_rem>0 persistent EAGAIN honored deadline_us (neither spun out nor hung!)");
        struct dijun_aidl_backend_diag d{};
        b.GetDiag(&d);
        TCHECK(d.transact_timeouts == 1u, "T3A3 write_rem>0 EAGAIN timeout incremented transact_timeouts & closed fd");
        b.InvokeDefaultCloseBinderForTest();
        close(pfd[1]);
        Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
    }

    /* T3A4: Edge cases in DefaultTransact / DefaultPumpCallbacks / binder_write_raw_cmd:
     *   (a) ioctl returns -1 with EINTR/EAGAIN AFTER kernel already populated bwr.read_consumed
     *       with a valid BR_REPLY -> MUST process BR_REPLY instead of discarding rbuf!
     *   (b) binder_write_raw_cmd (BC_REPLY during DefaultPumpCallbacks) hits transient O_NONBLOCK
     *       EAGAIN twice before succeeding -> MUST retry boundedly and succeed!
     *   (c) write_rem > 0u with ioctl returning 0 and write_consumed==0, read_consumed==0 ->
     *       MUST enforce deadline_us (NOT tight-spin exit in 2ms)! */
    {
        /* (a) EINTR with populated BR_REPLY in rbuf */
        struct LocalBinderTxnDataT3 {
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
        static constexpr uint32_t kHostBrReply = static_cast<uint32_t>(_IOR('r', 3, LocalBinderTxnDataT3));
        struct EintrReplyCtx {
            int32_t payload;
            int err_to_return;
            int calls;
        };
        for (int ei = 0; ei < 2; ++ei) {
            EintrReplyCtx ectx{0x12345678, (ei == 0) ? EINTR : EAGAIN, 0};
            auto eintr_reply_ioctl = [](int, unsigned long req, void *arg, void *ctx) -> int {
                auto *c = static_cast<EintrReplyCtx *>(ctx);
                if (req != kHostIoctlWriteRead || !arg) return 0;
                auto *bwr = static_cast<HostBinderWriteReadLocal *>(arg);
                ++c->calls;
                bwr->write_consumed = bwr->write_size;
                if (bwr->read_size >= 4u + sizeof(LocalBinderTxnDataT3)) {
                    auto *rb = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(bwr->read_buffer));
                    const uint32_t br = kHostBrReply;
                    LocalBinderTxnDataT3 tr{};
                    tr.data_size = sizeof(c->payload);
                    tr.data_buffer = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&c->payload));
                    memcpy(rb, &br, 4u);
                    memcpy(rb + 4u, &tr, sizeof(tr));
                    bwr->read_consumed = 4u + sizeof(tr);
                    errno = c->err_to_return;
                    return -1;
                }
                return 0;
            };
            Os4AidlHalBackend::SetHostBinderIoctlHook(eintr_reply_ioctl, &ectx);
            int pfd[2] = {-1, -1};
            TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T3A4a pipe2 ok");
            uint8_t wake = 1u;
            TCHECK(write(pfd[1], &wake, 1u) == 1, "T3A4a prime pipe readable for post-write POLLIN");
            Os4AidlHalBackend b;
            struct dijun_aidl_backend_cfg cfg{};
            Os4AidlHalBackend::InitDefaultConfig(&cfg);
            cfg.transact_timeout_ms = 120u;
            b.ConfigureStandby(&cfg);
            b.AttachHostBinderFdForTest(pfd[0], true);

            uint8_t qbuf[32]{}, rbuf[32]{};
            struct dijun_aidl_parcel_buf qp{}, rp{};
            dijun_aidl_parcel_init(&qp, qbuf, sizeof(qbuf));
            dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));
            dijun_aidl_parcel_write_i32(&qp, 1);

            int trc = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0u, &qp, &rp);
            int32_t got_val = 0;
            TCHECK(trc == 0 && dijun_aidl_parcel_read_i32(&rp, &got_val) && got_val == 0x12345678,
                   "T3A4a DefaultTransact processes populated BR_REPLY even when ioctl returned EINTR/EAGAIN");
            b.InvokeDefaultCloseBinderForTest();
            close(pfd[1]);
            Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
        }

        /* (b) binder_write_raw_cmd transient O_NONBLOCK EAGAIN retry during BC_REPLY */
        {
            static constexpr uint32_t kHostBrTxn = 0x80407202u;
            struct EagainWriteReplyCtx {
                int read_calls;
                int reply_eagains_left;
                int reply_successes;
            } wctx{0, 2, 0};
            auto eagain_write_ioctl = [](int, unsigned long req, void *arg, void *ctx) -> int {
                auto *c = static_cast<EagainWriteReplyCtx *>(ctx);
                if (req != kHostIoctlWriteRead || !arg) return 0;
                auto *bwr = static_cast<HostBinderWriteReadLocal *>(arg);
                if (bwr->write_size > 0u && bwr->read_size == 0u) {
                    if (c->reply_eagains_left > 0) {
                        --c->reply_eagains_left;
                        bwr->write_consumed = 0u;
                        errno = EAGAIN;
                        return -1;
                    }
                    bwr->write_consumed = bwr->write_size;
                    ++c->reply_successes;
                    return 0;
                }
                if (bwr->read_size >= 4u + sizeof(LocalBinderTxnDataT3) && c->read_calls == 0) {
                    ++c->read_calls;
                    auto *rb = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(bwr->read_buffer));
                    const uint32_t br = kHostBrTxn;
                    LocalBinderTxnDataT3 tr{};
                    tr.target_ptr = DIJUN_AIDL_LOCAL_DEV_CB_PTR;
                    tr.code = DIJUN_AIDL_TX_PING;
                    memcpy(rb, &br, 4u);
                    memcpy(rb + 4u, &tr, sizeof(tr));
                    bwr->read_consumed = 4u + sizeof(tr);
                    return 0;
                }
                bwr->read_consumed = 0u;
                return 0;
            };
            Os4AidlHalBackend::SetHostBinderIoctlHook(eagain_write_ioctl, &wctx);
            int pfd[2] = {-1, -1};
            TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T3A4b pipe2 ok");
            uint8_t wake = 1u;
            TCHECK(write(pfd[1], &wake, 1u) == 1, "T3A4b prime pipe readable");
            Os4AidlHalBackend b;
            struct dijun_aidl_backend_cfg cfg{};
            Os4AidlHalBackend::InitDefaultConfig(&cfg);
            b.ConfigureStandby(&cfg);
            b.AttachHostBinderFdForTest(pfd[0], true);
            TCHECK(b.InvokeDefaultPumpCallbacksForTest(50u) == 0, "T3A4b DefaultPumpCallbacks ok");
            /* Wait: AttachHostBinderFdForTest already wrote BC_ENTER_LOOPER (consumes 2 EAGAINs + 1 ok),
             * then PING sends BC_REPLY + BC_FREE_BUFFER -> test specifically reset reply_eagains_left=2 before pump! */
            wctx.read_calls = 0;
            wctx.reply_eagains_left = 2;
            wctx.reply_successes = 0;
            TCHECK(b.InvokeDefaultPumpCallbacksForTest(50u) == 0, "T3A4b DefaultPumpCallbacks with BC_REPLY EAGAIN ok");
            TCHECK(wctx.reply_eagains_left == 0 && wctx.reply_successes >= 2,
                   "T3A4b binder_write_raw_cmd retried transient O_NONBLOCK EAGAIN and completed BC_REPLY + BC_FREE_BUFFER");
            b.InvokeDefaultCloseBinderForTest();
            close(pfd[1]);
            Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
        }

        /* (c) write_rem > 0u with ioctl returning 0 & zero progress -> honors deadline_us, no tight-spin */
        {
            auto zero_prog_ioctl = [](int, unsigned long req, void *arg, void *) -> int {
                if (req != kHostIoctlWriteRead || !arg) return 0;
                auto *bwr = static_cast<HostBinderWriteReadLocal *>(arg);
                bwr->write_consumed = 0u;
                bwr->read_consumed = 0u;
                return 0;
            };
            Os4AidlHalBackend::SetHostBinderIoctlHook(zero_prog_ioctl, nullptr);
            int pfd[2] = {-1, -1};
            TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T3A4c pipe2 ok");
            Os4AidlHalBackend b;
            struct dijun_aidl_backend_cfg cfg{};
            Os4AidlHalBackend::InitDefaultConfig(&cfg);
            cfg.transact_timeout_ms = 100u;
            b.ConfigureStandby(&cfg);
            b.AttachHostBinderFdForTest(pfd[0], true);
            uint8_t qbuf[32]{}, rbuf[32]{};
            struct dijun_aidl_parcel_buf qp{}, rp{};
            dijun_aidl_parcel_init(&qp, qbuf, sizeof(qbuf));
            dijun_aidl_parcel_init(&rp, rbuf, sizeof(rbuf));
            dijun_aidl_parcel_write_i32(&qp, 1);
            const uint64_t t0 = mono_ms();
            int trc = b.InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0u, &qp, &rp);
            const uint64_t dt = mono_ms() - t0;
            TCHECK(trc == -ETIMEDOUT && dt >= 80ULL && dt < 700ULL,
                   "T3A4c write_rem>0 zero-progress honors deadline_us without premature spin-out");
            b.InvokeDefaultCloseBinderForTest();
            close(pfd[1]);
            Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
        }
    }
    {
        auto slow_ioctl = [](int, unsigned long req, void *arg, void *) -> int {
            if (req != kHostIoctlWriteRead || !arg) return 0;
            auto *bwr = static_cast<HostBinderWriteReadLocal *>(arg);
            bwr->write_consumed = bwr->write_size;
            bwr->read_consumed = 0u;
            return 0;
        };
        Os4AidlHalBackend::SetHostBinderIoctlHook(slow_ioctl, nullptr);
        int pfd[2] = {-1, -1};
        TCHECK(pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0, "T3B pipe2 ok");

        Os4AidlHalBackend b;
        struct dijun_aidl_backend_cfg cfg{};
        Os4AidlHalBackend::InitDefaultConfig(&cfg);
        cfg.transact_timeout_ms = 2000u;
        b.ConfigureStandby(&cfg);
        b.AttachHostBinderFdForTest(pfd[0], true);

        struct TxArg {
            Os4AidlHalBackend *b;
            std::atomic<int> rc{0};
        } targ{&b, {0}};
        pthread_t tx_tid{};
        TCHECK(pthread_create(&tx_tid, nullptr, [](void *arg) -> void * {
            auto *a = static_cast<TxArg *>(arg);
            uint8_t q[32]{}, r[32]{};
            struct dijun_aidl_parcel_buf qp{}, rp{};
            dijun_aidl_parcel_init(&qp, q, sizeof(q));
            dijun_aidl_parcel_init(&rp, r, sizeof(r));
            a->rc.store(a->b->InvokeDefaultTransactForTest(300u, DIJUN_AIDL_TX_SESS_PROC_REQ, 0u, &qp, &rp),
                        std::memory_order_release);
            return nullptr;
        }, &targ) == 0, "T3B spawn tx thread ok");

        usleep(40000);
        const uint64_t ct0 = mono_ms();
        b.InvokeDefaultCloseBinderForTest();
        const uint64_t cdt = mono_ms() - ct0;
        pthread_join(tx_tid, nullptr);

        TCHECK(cdt < 250ULL, "T3B DefaultCloseBinder preempts sliced DefaultTransact in <250ms (zero rwlock deadlock)");
        TCHECK(targ.rc.load() == -EINVAL || targ.rc.load() == -EBADF || targ.rc.load() == -ETIMEDOUT,
               "T3B interrupted DefaultTransact exited cleanly");
        close(pfd[1]);
        Os4AidlHalBackend::SetHostBinderIoctlHook(nullptr, nullptr);
    }

    /* T3C: End-to-End Server + DijunCameraDeviceImpl hung processCaptureRequest -> Reset/DisableColorCube/Close
     *      completes fast (no 15s/33s cascade), skips FLUSH/CLOSE on dead peer, reclaims cam_s1 resident=0 &
     *      camera_active.state="0\n", and recovers cleanly on the next open! */
    {
        const std::string cam_sock = scratch + "/t3c_cam.sock";
        const std::string s1_sock = scratch + "/t3c_s1.sock";
        const std::string active_state = scratch + "/t3c_active.state";
        const std::string diag_path = scratch + "/t3c_aidl_diag.txt";
        const std::string conf_path = scratch + "/t3c_prov.conf";
        setenv("DIJUN_CAM_SOCKET", cam_sock.c_str(), 1);
        setenv("DIJUN_CAM_AIDL_DIAG_PATH", diag_path.c_str(), 1);
        setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);

        {
            FILE *fp = fopen(conf_path.c_str(), "w");
            if (fp) {
                fprintf(fp,
                        "enable=1\n"
                        "backend_mode=aidl_dual\n"
                        "isolate_mount_ns=0\n"
                        "binderfs_mount_dir=/dev/cam_binderfs\n"
                        "control_sock_path=%s\n"
                        "start_timeout_ms=3000\n",
                        s1_sock.c_str());
                fclose(fp);
            }
        }

        MockCamS1Server s1;
        TCHECK(s1.Start(s1_sock), "T3C mock cam_s1 started");

        MockSiliconAidlPeer peer;
        CamBackendRouter router;
        peer.backend = &router.aidl_backend();
        TCHECK(router.LoadConfigFile(conf_path.c_str()) == 0, "T3C router config ok");
        struct dijun_aidl_binder_ops bops = make_mock_binder_ops();
        router.aidl_backend().SetTransportOps(&bops, &peer);
        TCHECK(router.InitAidlStandby() == 0, "T3C standby ok");

        DijunCamServerCore server;
        TCHECK(server.InitAidlBackend(CamBackendRouter::ServerOps(), &router, scratch.c_str(), false) == 0,
               "T3C server aidl init ok");
        CamServerRunner runner;
        TCHECK(runner.Start(&server, cam_sock), "T3C server started");

        uint32_t flush_before = 0u;
        uint32_t close_before = 0u;
        {
            auto sctrl = std::make_shared<DijunCamSessionCtrl>();
            DijunCamClientSession client;
            TCHECK(client.Connect(cam_sock.c_str()) == 0, "T3C daemon client connect ok");
            struct dijun_cam_acquire_resp aresp{};
            TCHECK(client.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &aresp) == 0,
                   "T3C AcquireSession(device/1) ok");
            sctrl->active_gen = 1ULL;

            sptr<DijunCameraDeviceImpl> dev(
                new DijunCameraDeviceImpl(&client, 1u, nullptr, 1ULL, sctrl, aresp.session_id));

            TCHECK(client.ConfigureStreams(160u, 120u, 320u, 240u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0,
                   "T3C ConfigureStreams(device/1) ok");
            TCHECK(s1.resident.load() == 5, "T3C resident=5 while active");
            TCHECK(read_text_file(active_state) == "1\n", "T3C camera_active.state == 1 while active");

            /* Inject hung provider timeout on processCaptureRequest! */
            peer.inject_proc_req_timeout = true;
            flush_before = peer.flush_calls;
            close_before = peer.close_calls;

            const uint32_t stride = 256u, fsz = (stride * 120u * 3u) / 2u;
            int mfd = make_memfd("t3c_hung", fsz);
            int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
            int od = -1, orf = -1;
            struct dijun_cam_frame_meta fm{};
            const uint64_t qt0 = mono_ms();
            int qrc = client.QueueFrameZeroCopy(1u, 160u, 120u, fsz, mfd, efd, &od, &orf, &fm, stride);
            const uint64_t qdt = mono_ms() - qt0;
            if (orf >= 0) close(orf);
            if (od >= 0) close(od);
            close(mfd);
            close(efd);
            TCHECK(qrc == -ETIMEDOUT, "T3C hung QueueFrameZeroCopy returns -ETIMEDOUT immediately");
            TCHECK(qdt < 1000ULL, "T3C hung QueueFrameZeroCopy did NOT retry/hang for 15s");

            /* Simulate daemon teardown sequence from b000033 hilog: Disconnect -> Reset -> DisableColorCube -> Close! */
            client.Disconnect();
            const uint64_t td0 = mono_ms();
            TCHECK(dev->Reset() == 0, "T3C Reset() after disconnect returns 0");
            int lut_fd = make_memfd("t3c_dummy_lut", 64u);
            TCHECK(dev->SetColorCube(lut_fd, 64u, false) == 0,
                   "T3C DisableColorCube(enable=false) on disconnected session returns 0 without 33s hang");
            TCHECK(dev->Close() == 0, "T3C Close() completes cleanly");
            const uint64_t tddt = mono_ms() - td0;
            TCHECK(tddt < 1000ULL, "T3C full Reset + DisableColorCube + Close teardown < 1000ms (zero 15s-33s cascade!)");
        }

        for (int i = 0; i < 60 && (s1.resident.load() != 0 || read_text_file(active_state) != "0\n"); ++i) {
            usleep(10000);
        }
        TCHECK(s1.resident.load() == 0, "T3C cam_s1 reclaimed cleanly to resident=0 after hung-peer disconnect");
        TCHECK(read_text_file(active_state) == "0\n", "T3C camera_active.state reset to 0 after hung-peer disconnect");
        /* Confirm CloseActiveSessionIo skipped sending FLUSH/CLOSE onto the dead peer */
        TCHECK(peer.flush_calls == flush_before && peer.close_calls == close_before,
               "T3C CloseActiveSessionIo skipped FLUSH/CLOSE on transport_dead_ peer");

        struct dijun_aidl_backend_diag d{};
        router.aidl_backend().GetDiag(&d);
        TCHECK(d.state == DIJUN_AIDL_STATE_STANDBY_IDLE && d.idle_lease_releases >= 1u,
               "T3C AIDL backend returned to STANDBY_IDLE with idle_lease_releases >= 1");

        /* Follow-up recovery open after hung peer heals must work and deliver frames! */
        peer.inject_proc_req_timeout = false;
        {
            DijunCamClientSession cli2;
            TCHECK(cli2.Connect(cam_sock.c_str()) == 0, "T3C recovery connect ok");
            struct dijun_cam_acquire_resp a2{};
            TCHECK(cli2.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &a2) == 0,
                   "T3C recovery AcquireSession ok");
            TCHECK(cli2.ConfigureStreams(160u, 120u, 320u, 240u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0,
                   "T3C recovery ConfigureStreams ok");
            const uint32_t stride = 256u, fsz = (stride * 120u * 3u) / 2u;
            int mfd = make_memfd("t3c_rec", fsz);
            int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
            int od = -1, orf = -1;
            struct dijun_cam_frame_meta fm{};
            TCHECK(cli2.QueueFrameZeroCopy(1u, 160u, 120u, fsz, mfd, efd, &od, &orf, &fm, stride) == 0,
                   "T3C recovery frame delivery succeeds rc==0");
            if (orf >= 0) close(orf);
            if (od >= 0) close(od);
            close(mfd);
            close(efd);
            TCHECK(cli2.ReleaseSession(0) == 0, "T3C recovery release ok");
            cli2.Disconnect();
        }
        for (int i = 0; i < 60 && s1.resident.load() != 0; ++i) usleep(10000);
        TCHECK(s1.resident.load() == 0, "T3C post-recovery resident=0");
        TCHECK(read_text_file(active_state) == "0\n", "T3C post-recovery camera_active.state == 0");

        runner.Stop();
        router.Shutdown();
        s1.Stop();
        peer.Cleanup();
        unlink(cam_sock.c_str());
        unlink(active_state.c_str());
        unlink(diag_path.c_str());
        unlink(conf_path.c_str());
        unsetenv("DIJUN_CAM_SOCKET");
        unsetenv("DIJUN_CAM_AIDL_DIAG_PATH");
        unsetenv("DIJUN_CAMERA_ACTIVE_STATE_PATH");
    }

    /* T3D: EXACT b000033 HUNG-PEER CASCADE REPRODUCER!
     * Real Unix socket server accepts connections and NEVER replies (simulates hung xring_cam_host).
     * After client is ALREADY disconnected (as after ReleaseStreams 500ms timeout in b000033),
     * Reset() -> UpdateSettings() -> SetColorCube(false) -> Close() MUST NOT call EnsureSessionActive()
     * (zero reconnect attempts, total elapsed < 500ms instead of 15s + 15s + 33s = 63s!). */
    {
        const std::string hung_sock = scratch + "/t3d_hung_cam.sock";
        unlink(hung_sock.c_str());
        int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        TCHECK(lfd >= 0, "T3D hung server socket ok");
        struct sockaddr_un sa{};
        sa.sun_family = AF_UNIX;
        strncpy(sa.sun_path, hung_sock.c_str(), sizeof(sa.sun_path) - 1u);
        TCHECK(bind(lfd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) == 0 &&
               listen(lfd, 4) == 0, "T3D hung server bind+listen ok");

        struct HungSrv {
            int lfd;
            std::atomic<bool> stop{false};
            std::atomic<int> accepts{0};
            std::vector<int> fds;
        } hsrv{lfd, {false}, {0}, {}};

        pthread_t stid{};
        TCHECK(pthread_create(&stid, nullptr, [](void *arg) -> void * {
            auto *s = static_cast<HungSrv *>(arg);
            while (!s->stop.load(std::memory_order_acquire)) {
                struct pollfd pfd{s->lfd, POLLIN, 0};
                if (poll(&pfd, 1, 15) > 0 && (pfd.revents & POLLIN)) {
                    int cfd = accept4(s->lfd, nullptr, nullptr, SOCK_CLOEXEC);
                    if (cfd >= 0) {
                        s->accepts.fetch_add(1, std::memory_order_acq_rel);
                        s->fds.push_back(cfd);
                    }
                }
            }
            for (size_t i = 0; i < s->fds.size(); ++i) close(s->fds[i]);
            return nullptr;
        }, &hsrv) == 0, "T3D hung server thread started");

        setenv("DIJUN_CAM_SOCKET", hung_sock.c_str(), 1);
        auto sctrl = std::make_shared<DijunCamSessionCtrl>();
        DijunCamClientSession client; /* Already disconnected (session_id == 0), matching post-ReleaseStreams! */
        sctrl->active_gen = 1ULL;
        sptr<DijunCameraDeviceImpl> dev(
            new DijunCameraDeviceImpl(&client, 1u, nullptr, 1ULL, sctrl, 0ULL));

        const uint64_t t0 = mono_ms();
        TCHECK(dev->Reset() == 0, "T3D Reset() on pre-disconnected client against hung server returns 0 immediately");
        std::vector<uint8_t> empty_settings;
        TCHECK(dev->UpdateSettings(empty_settings) == 0,
               "T3D UpdateSettings() on pre-disconnected client against hung server returns 0 immediately");
        int lfd_dummy = make_memfd("t3d_lut", 64u);
        TCHECK(dev->SetColorCube(lfd_dummy, 64u, false) == 0,
               "T3D DisableColorCube() on pre-disconnected client returns 0 immediately");
        TCHECK(dev->Close() == 0, "T3D Close() returns 0 immediately");
        const uint64_t dt = mono_ms() - t0;

        TCHECK(dt < 500ULL, "T3D full Reset+UpdateSettings+DisableColorCube+Close completed in <500ms against hung server");
        TCHECK(hsrv.accepts.load() == 0, "T3D ZERO reconnect attempts against hung server during teardown!");

        dev = nullptr;
        hsrv.stop.store(true, std::memory_order_release);
        pthread_join(stid, nullptr);
        close(lfd);
        unlink(hung_sock.c_str());
        unsetenv("DIJUN_CAM_SOCKET");
    }
}

/* ==================== T4: Sidecar Child Spawn Enforces chdir("/") Before execve ==================== */

void run_t4_sidecar_spawn_cwd_root(const std::string &scratch)
{
    printf("=== [T4] cam_provider_sidecar_ctrl Child Spawn Enforces CWD == \"/\" ===\n");

    char saved_cwd[512]{};
    TCHECK(getcwd(saved_cwd, sizeof(saved_cwd)) != nullptr, "T4 save parent cwd");

    const std::string nested_dir = scratch + "/nested_parent_cwd";
    (void)mkdir(nested_dir.c_str(), 0755);
    const std::string out_file = scratch + "/child_cwd.txt";
    const std::string helper_sh = scratch + "/print_cwd_helper.sh";
    unlink(out_file.c_str());

    {
        FILE *fp = fopen(helper_sh.c_str(), "w");
        TCHECK(fp != nullptr, "T4 write helper script");
        if (fp) {
            fprintf(fp, "#!/bin/sh\npwd > '%s'\nexec sleep 5\n", out_file.c_str());
            fclose(fp);
        }
        TCHECK(chmod(helper_sh.c_str(), 0755) == 0, "T4 chmod helper script 0755");
    }

    /* Change parent CWD away from "/" and verify spawned Sidecar child resets CWD strictly to "/"! */
    TCHECK(chdir(nested_dir.c_str()) == 0, "T4 chdir parent into nested dir");

    struct cam_prov_config cfg{};
    cam_prov_config_init_defaults(&cfg);
    cfg.enable = true;
    cfg.backend_mode = CAM_PROV_MODE_AIDL_DUAL;
    cfg.isolate_mount_ns = false;
    cfg.require_mivi_plugins = false;
    cfg.require_bgservice_probe = false;
    cfg.require_postproc_probe = false;
    cfg.require_gcb_probe = false;
    cfg.start_timeout_ms = 2000u;
    cfg.probe_interval_ms = 10u;
    cfg.stop_grace_ms = 500u;
    snprintf(cfg.provider_bin, sizeof(cfg.provider_bin), "%s", helper_sh.c_str());
    snprintf(cfg.servicemanager_bin, sizeof(cfg.servicemanager_bin), "%s", helper_sh.c_str());
    snprintf(cfg.vndservicemanager_bin, sizeof(cfg.vndservicemanager_bin), "%s", helper_sh.c_str());
    snprintf(cfg.allocator_bin, sizeof(cfg.allocator_bin), "%s", helper_sh.c_str());
    snprintf(cfg.gcb_bin, sizeof(cfg.gcb_bin), "%s", helper_sh.c_str());
    snprintf(cfg.hal_core_so, sizeof(cfg.hal_core_so), "%s", helper_sh.c_str());
    snprintf(cfg.mialgo_so, sizeof(cfg.mialgo_so), "%s", helper_sh.c_str());
    snprintf(cfg.binderfs_mount_dir, sizeof(cfg.binderfs_mount_dir), "%s", scratch.c_str());
    snprintf(cfg.control_sock_path, sizeof(cfg.control_sock_path), "%s/t4_ctrl.sock", scratch.c_str());

    struct cam_prov_sys_ops ops{};
    cam_prov_default_sys_ops(&ops);
    /* Keep ops.spawn_service as REAL default_spawn_service() with chdir("/")! */
    ops.mount_binderfs = [](const char *, uint32_t *out_major, void *) -> int {
        if (out_major) *out_major = 250u;
        return 0;
    };
    ops.umount_binderfs = [](const char *, void *) -> int { return 0; };
    ops.probe_aidl_service = [](const char *, const char *, void *) -> int { return 0; };

    struct cam_prov_ctrl ctrl{};
    TCHECK(cam_prov_ctrl_init(&ctrl, &cfg, &ops, nullptr) == 0, "T4 cam_prov_ctrl_init ok");
    uint64_t lid = 0ULL;
    struct cam_prov_snapshot snap{};
    TCHECK(cam_prov_ctrl_acquire(&ctrl, "t4_cwd_probe", &lid, &snap) == 0 && lid != 0ULL,
           "T4 cam_prov_ctrl_acquire spawned real child via default_spawn_service");

    std::string child_cwd;
    for (int i = 0; i < 100; ++i) {
        child_cwd = read_text_file(out_file);
        if (!child_cwd.empty()) break;
        usleep(10000);
    }
    TCHECK(child_cwd == "/\n", "T4 spawned Sidecar child CWD == \"/\" (relative odm/etc/camera/xiaomi/*.json safe)");

    TCHECK(cam_prov_ctrl_release(&ctrl, lid) == 0, "T4 release lease ok");
    TCHECK(cam_prov_ctrl_reclaim_now(&ctrl, true) == 0, "T4 reclaim spawned children ok");
    cam_prov_ctrl_destroy(&ctrl);

    (void)chdir(saved_cwd);
    unlink(out_file.c_str());
    unlink(helper_sh.c_str());
    rmdir(nested_dir.c_str());
}

} // namespace

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const char *home_env = getenv("HOME");
    const std::string default_scratch = (home_env && home_env[0])
                                            ? (std::string(home_env) + "/.cache/paeonia-tmp/b000034-cam-work/t_rt")
                                            : std::string(".build_tmp/b000034-cam-work/t_rt");
    const std::string scratch = (argc > 1 && argv[1] && argv[1][0])
                                    ? std::string(argv[1])
                                    : default_scratch;
    (void)mkdir(scratch.c_str(), 0755);

    const int fd_before = count_open_fds();
    /* Run T4 fork()-based child CWD check first while process is single-threaded (TSan-clean) */
    run_t4_sidecar_spawn_cwd_root(scratch);
    run_t1_and_t2(scratch);
    run_t3_deadlock_and_reclaim(scratch);
    const int fd_after = count_open_fds();
    const int fd_delta = fd_after - fd_before;

    TCHECK(fd_delta == 0, "GLOBAL zero FD leak (fd_delta == 0)");
    printf("TEST_B000034_D1_CAM_FRAME_FIX: pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
