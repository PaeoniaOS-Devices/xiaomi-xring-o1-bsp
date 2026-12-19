/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_fix_camera_video_cam_20261206.cpp - Regression & Adversarial Suite for:
 *   Defect 2A: Real-silicon OS4 librcam_buffermanager (TranslateHalToRCamImageFormat
 *              0x3ff10 + OverrideUsageAndFormat 0x40da0) UV chroma matrix:
 *              - PHOTO & PORTRAIT (overrideFormat=0, producerUsage=0x20033 -> NV21)
 *                swaps VU->UV so delivered NV12 has exact U=42, V=214.
 *              - VIDEO (overrideFormat=0, producerUsage=0x20003 -> NV21, since 35->6->17)
 *                also swaps VU->UV so delivered NV12 has exact U=42, V=214
 *                (eliminates cyan/magenta tint in VIDEO preview & recording).
 *              - Explicit overrideFormat=17 (NV21) still swaps VU->UV cleanly.
 *   Defect 2B: DijunBufferProducerClient::WriteNv12FrameToSlot pixel format
 *              normalization across OHOS GraphicPixelFormat (24/25), legacy (4/3),
 *              and Camera HDI format aliases (1004/1003).
 *   Defect 3A: CHANGE_ASPECT_RATIO full-screen 2336x1080@60 & 2400x1080@60 rear
 *              aspect guard (maps >17:9 onto native 1920x1080 so OS4 HAL never
 *              stalls/aborts while CopySlotToNv12 outputs full 2336x1080/2400x1080),
 *              SLOW-MO 2336x1080 240fps -> 60fps clamp preservation, and SAT 0x9002
 *              first-frame stall self-healing retry to op=0.
 *   Defect 3B: Isolated ISP worker SIGKILL (worker_unexpected_exit) mid-stream
 *              auto-reconfigure in RenderFrameSafe + zero StreamOperator 7400201
 *              deadlock + RunSingleProducerLoop transient IPC reconnect recovery.
 *
 * Verified under Normal, ASan+UBSan+LSan, and TSan with fd_delta == 0.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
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
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "ohos_metadata_codec.h"
#include "os4_hal_bridge.h"

namespace {

int count_open_fds()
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

uint64_t mono_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

int create_memfd_sized(const char *name, size_t sz)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    assert(fd >= 0);
    assert(ftruncate(fd, static_cast<off_t>(sz)) == 0);
    return fd;
}

struct MockStatsMirror {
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

struct MockMetaStatsMirror {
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

using SetCustomUvFn = void (*)(uint32_t, int, uint8_t, uint8_t, int);
using GetStatsFn = void (*)(MockStatsMirror *);
using GetMetaStatsFn = void (*)(MockMetaStatsMirror *);
using SetStallMaskFn = void (*)(uint32_t);
using SetAllowSatFn = void (*)(int);

struct ServerCtx {
    DijunCamServerCore *srv;
    const char *sock_path;
    volatile sig_atomic_t *stop_flag;
};

void *run_server_thread(void *arg)
{
    auto *ctx = static_cast<ServerCtx *>(arg);
    (void)ctx->srv->RunLoop(ctx->sock_path, true, ctx->stop_flag);
    return nullptr;
}

/* ---- Test 1 (Defect 2A): Real-silicon OS4 OverrideUsageAndFormat UV matrix ---- */
void test_d2a_os4_photo_portrait_vs_video_uv_matrix(const std::string &mock_so)
{
    void *dl = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_GLOBAL);
    assert(dl != nullptr);
    auto fn_set_uv = reinterpret_cast<SetCustomUvFn>(dlsym(dl, "dijun_mock_w42p1_set_plan"));
    assert(fn_set_uv != nullptr);

    const uint8_t kWantU = 42u;
    const uint8_t kWantV = 214u;
    fn_set_uv(0u, 1, kWantU, kWantV, 0);

    setenv("DIJUN_MOCK_OS4_REAL_USAGE_FMT", "1", 1);
    setenv("DIJUN_CAM_DISABLE_HALD8_COLOR_LUT", "1", 1);
    setenv("DIJUN_CAM_AIAWB_DISABLE", "1", 1);

    Os4HalBridge bridge;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    bridge.Init(&pcfg);
    assert(bridge.status_snapshot().backend == DIJUN_CAM_BACKEND_OS4_HW);

    struct ModeCase {
        const char *name;
        uint32_t op_mode;
        uint8_t intent;
        uint32_t w;
        uint32_t h;
        bool real_usage_env;
    };
    const ModeCase kCases[4] = {
        {"PHOTO_REAL_USAGE_0x20033_NV21",    0u, 1u, 1280u,  960u, true},
        {"PORTRAIT_REAL_USAGE_0x20033_NV21", 3u, 1u, 1280u,  960u, true},
        {"VIDEO_REAL_USAGE_0x20003_NV21",    2u, 3u, 1920u, 1080u, true},
        {"LEGACY_EXPLICIT_OVFMT17_NV21",     2u, 3u, 1280u,  720u, false},
    };

    for (const auto &mc : kCases) {
        if (mc.real_usage_env) {
            setenv("DIJUN_MOCK_OS4_REAL_USAGE_FMT", "1", 1);
        } else {
            unsetenv("DIJUN_MOCK_OS4_REAL_USAGE_FMT");
        }
        struct dijun_cam_settings st{};
        st.operation_mode = mc.op_mode;
        st.capture_intent = mc.intent;
        st.fps_min = 30;
        st.fps_max = (mc.op_mode == 2u) ? 60 : 30;
        bridge.Update3ASettings(st);
        (void)bridge.UpdateFpsRange(st.fps_min, st.fps_max);
        assert(bridge.ConfigureStream(0u, mc.w, mc.h, mc.w, mc.h) == 0);

        const size_t nbytes = static_cast<size_t>(mc.w) * static_cast<size_t>(mc.h) * 3u / 2u;
        std::vector<uint8_t> out_nv12(nbytes, 0u);
        struct dijun_isp_render_params rp{};
        rp.sensor_id = 0u;
        rp.frame_number = 1u;
        rp.width = mc.w;
        rp.height = mc.h;
        rp.stride = mc.w;
        int rrc = bridge.RenderOrCaptureFrame(&rp, out_nv12.data(), out_nv12.size(), -1);
        assert(rrc == 0);

        /* Sample center chroma pixel in delivered NV12 plane: byte0 MUST be U (42), byte1 MUST be V (214)! */
        const size_t uv_off = static_cast<size_t>(mc.w) * static_cast<size_t>(mc.h);
        const size_t cy = (mc.h / 4u) * static_cast<size_t>(mc.w) + ((mc.w / 2u) & ~1u);
        const uint8_t got_u = out_nv12[uv_off + cy];
        const uint8_t got_v = out_nv12[uv_off + cy + 1u];
        if (got_u != kWantU || got_v != kWantV) {
            fprintf(stderr, "[FAIL] D2A case=%s expected NV12(U=%u,V=%u) got(U=%u,V=%u)\n",
                    mc.name, kWantU, kWantV, got_u, got_v);
            assert(false);
        }
    }

    bridge.Shutdown();
    fn_set_uv(0u, 0, 128u, 128u, 0);
    unsetenv("DIJUN_MOCK_OS4_REAL_USAGE_FMT");
    unsetenv("DIJUN_CAM_DISABLE_HALD8_COLOR_LUT");
    unsetenv("DIJUN_CAM_AIAWB_DISABLE");
    dlclose(dl);
    printf("[FIX-D2A] PASS: PHOTO/PORTRAIT (0x20033 NV21), VIDEO (0x20003 NV21), & overrideFormat=17 all deliver exact NV12(U=%u,V=%u)\n",
           kWantU, kWantV);
}

/* ---- Test 2 (Defect 2B): WriteNv12FrameToSlot format alias normalization matrix ---- */
void test_d2b_buffer_producer_write_nv12_format_aliases()
{
    using namespace OHOS::Camera;
    const uint32_t W = 64u, H = 48u;
    const size_t sz = static_cast<size_t>(W) * static_cast<size_t>(H) * 3u / 2u;
    std::vector<uint8_t> src(sz, 0x80u);
    memset(src.data(), 120u, static_cast<size_t>(W) * H);
    uint8_t *suv = src.data() + static_cast<size_t>(W) * H;
    for (size_t i = 0; i < static_cast<size_t>(W) * (H / 2u); i += 2u) {
        suv[i] = 42u;      /* U */
        suv[i + 1u] = 214u; /* V */
    }

    struct AliasCase {
        int32_t slot_fmt;
        int32_t override_fmt;
        uint8_t expect_b0;
        uint8_t expect_b1;
    };
    const AliasCase kCases[6] = {
        {DIJUN_PIXEL_FMT_YCBCR_420_SP, 0,    42u,  214u}, /* 24 -> NV12 no swap */
        {4,                            0,    42u,  214u}, /* legacy NV12 (4) -> no swap */
        {1004,                         0,    42u,  214u}, /* CAMERA_FORMAT_YCBCR_420_SP (1004) -> no swap */
        {DIJUN_PIXEL_FMT_YCRCB_420_SP, 0,    214u,  42u}, /* 25 -> NV21 swap */
        {3,                            0,    214u,  42u}, /* legacy NV21 (3) -> swap */
        {0,                            1003, 214u,  42u}, /* slot=0, override=1003 -> NV21 swap */
    };

    for (const auto &c : kCases) {
        int mfd = create_memfd_sized("d2b_slot", sz);
        DijunSurfaceBufferSlot slot{};
        slot.in_use = true;
        slot.fd = mfd;
        slot.width = static_cast<int32_t>(W);
        slot.height = static_cast<int32_t>(H);
        slot.stride = static_cast<int32_t>(W);
        slot.size = static_cast<int32_t>(sz);
        slot.format = c.slot_fmt;

        assert(DijunBufferProducerClient::WriteNv12FrameToSlot(slot, src.data(), W, H, W, c.override_fmt) == 0);
        void *mp = mmap(nullptr, sz, PROT_READ, MAP_SHARED, mfd, 0);
        assert(mp != MAP_FAILED);
        const auto *dst = static_cast<const uint8_t *>(mp);
        const size_t off = static_cast<size_t>(W) * H;
        assert(dst[off] == c.expect_b0 && dst[off + 1u] == c.expect_b1);
        munmap(mp, sz);
        close(mfd);
    }
    printf("[FIX-D2B] PASS: WriteNv12FrameToSlot normalizes all 6 NV12/NV21 OHOS/legacy/HDI format aliases accurately\n");
}

/* ---- Test 3 (Defect 3A): Ultrawide 2336x1080/2400x1080 guard, SLOW-MO 60fps clamp, SAT 0x9002 self-heal ---- */
void test_d3a_rear_aspect_guard_slowmo_and_sat_selfheal(const std::string &mock_so)
{
    void *dl = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_GLOBAL);
    assert(dl != nullptr);
    auto fn_stats = reinterpret_cast<GetStatsFn>(dlsym(dl, "dijun_mock_rcam_get_stats"));
    auto fn_meta = reinterpret_cast<GetMetaStatsFn>(dlsym(dl, "dijun_mock_rcam_get_meta_stats"));
    auto fn_stall = reinterpret_cast<SetStallMaskFn>(dlsym(dl, "dijun_mock_rcam_set_stall_op_mask"));
    auto fn_allow_sat = reinterpret_cast<SetAllowSatFn>(dlsym(dl, "dijun_mock_rcam_set_allow_sat"));
    assert(fn_stats && fn_meta && fn_stall && fn_allow_sat);

    setenv("DIJUN_MOCK_REJECT_ULTRAWIDE", "1", 1);
    setenv("DIJUN_CAM_DISABLE_HALD8_COLOR_LUT", "1", 1);

    Os4HalBridge bridge;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    bridge.Init(&pcfg);
    assert(bridge.status_snapshot().backend == DIJUN_CAM_BACKEND_OS4_HW);

    /* Rapid CHANGE_ASPECT_RATIO sequence across 1080p full-screen 60fps, 2400x1080@60, 4K60, 1080p60 */
    struct AspectStep {
        uint32_t sid;
        uint32_t req_w;
        uint32_t req_h;
        uint32_t expect_hal_w;
        uint32_t expect_hal_h;
        int32_t fps;
    };
    const AspectStep kSteps[11] = {
        {0u, 1600u,  720u, 1280u,  720u, 30}, /* rear 720p full-screen maps to 1280x720 */
        {1u, 1600u,  720u, 1280u,  720u, 30}, /* front 720p full-screen maps to 1280x720 */
        {1u, 2336u, 1080u, 1920u, 1080u, 60}, /* front 1080p full-screen maps to 1920x1080 */
        {0u, 1920u, 1080u, 1920u, 1080u, 30},
        {0u, 2336u, 1080u, 1920u, 1080u, 60},
        {2u, 2400u, 1080u, 1920u, 1080u, 60},
        {0u, 3840u, 2160u, 3840u, 2160u, 60},
        {0u, 2336u, 1080u, 3840u, 2160u, 60}, /* reuses active 16:9 4K60 stream without teardown */
        {0u, 4096u, 2160u, 4096u, 2160u, 30}, /* DCI 4K (1.896:1 <= 19:10) preserved untouched */
        {2u, 2336u, 1080u, 1920u, 1080u, 60}, /* fresh cam=2 open maps 2336x1080 -> 1920x1080 */
        {0u, 4672u, 2164u, 3840u, 2160u, 30}, /* fresh cam=0 >2160p ultrawide clamps safely to 3840x2160 */
    };
    for (const auto &sp : kSteps) {
        struct dijun_cam_settings st{};
        st.operation_mode = 2u; /* VIDEO */
        st.capture_intent = 3u;
        st.fps_min = sp.fps;
        st.fps_max = sp.fps;
        bridge.Update3ASettings(st);
        (void)bridge.UpdateFpsRange(st.fps_min, st.fps_max);
        assert(bridge.ConfigureStream(sp.sid, sp.req_w, sp.req_h, sp.req_w, sp.req_h) == 0);

        MockStatsMirror ms{};
        fn_stats(&ms);
        assert(ms.last_width == sp.expect_hal_w && ms.last_height == sp.expect_hal_h);

        const size_t nbytes = static_cast<size_t>(sp.req_w) * static_cast<size_t>(sp.req_h) * 3u / 2u;
        std::vector<uint8_t> out(nbytes, 0u);
        struct dijun_isp_render_params rp{};
        rp.sensor_id = sp.sid;
        rp.frame_number = 1u;
        rp.width = sp.req_w;
        rp.height = sp.req_h;
        rp.stride = sp.req_w;
        assert(bridge.RenderOrCaptureFrame(&rp, out.data(), out.size(), -1) == 0);
        bool non_black = false;
        for (size_t k = 0; k < 2048u && k < out.size(); ++k) {
            if (out[k] != 0u && out[k] != 16u && out[k] != 128u) {
                non_black = true;
                break;
            }
        }
        assert(non_black);
    }

    /* Preserve SLOW-MO 2336x1080 raw 240fps -> 60fps clamp via hw_req_w_ tracking */
    {
        struct dijun_cam_settings st{};
        st.operation_mode = 6u; /* SLOW-MO */
        st.capture_intent = 3u;
        st.fps_min = 240;
        st.fps_max = 240;
        bridge.Update3ASettings(st);
        (void)bridge.UpdateFpsRange(st.fps_min, st.fps_max);
        assert(bridge.ConfigureStream(0u, 2336u, 1080u, 2336u, 1080u) == 0);

        const size_t nbytes = 2336u * 1080u * 3u / 2u;
        std::vector<uint8_t> out(nbytes, 0u);
        struct dijun_isp_render_params rp{};
        rp.sensor_id = 0u; rp.frame_number = 1u;
        rp.width = 2336u; rp.height = 1080u; rp.stride = 2336u;
        assert(bridge.RenderOrCaptureFrame(&rp, out.data(), out.size(), -1) == 0);

        MockMetaStatsMirror mm{};
        fn_meta(&mm);
        assert(mm.last_fps_max == 60);
    }

    /* SAT 0x9002 first-frame stall self-healing retry to op=0 */
    {
        setenv("DIJUN_CAM_ALLOW_SAT_OPMODE", "1", 1);
        setenv("DIJUN_CAM_FIRST_FRAME_WAIT_MS", "250", 1);
        fn_allow_sat(1);
        fn_stall(0x8u); /* Stall 0x9002 ONLY; op=0 delivers live frames! */

        struct dijun_cam_settings st{};
        st.operation_mode = 0u; /* PHOTO */
        st.capture_intent = 1u;
        st.fps_min = 15;
        st.fps_max = 30;
        st.sat_enable_hint = 1u;
        bridge.Update3ASettings(st);
        (void)bridge.UpdateFpsRange(st.fps_min, st.fps_max);
        assert(bridge.ConfigureStream(0u, 1280u, 960u, 1280u, 960u) == 0);

        const size_t nbytes = 1280u * 960u * 3u / 2u;
        std::vector<uint8_t> out(nbytes, 0u);
        struct dijun_isp_render_params rp{};
        rp.sensor_id = 0u; rp.frame_number = 1u;
        rp.width = 1280u; rp.height = 960u; rp.stride = 1280u;
        assert(bridge.RenderOrCaptureFrame(&rp, out.data(), out.size(), -1) == 0);
        bool non_black = false;
        for (size_t k = 0; k < 2048u; ++k) {
            if (out[k] != 0u && out[k] != 16u && out[k] != 128u) {
                non_black = true;
                break;
            }
        }
        assert(non_black);

        fn_stall(0u);
        fn_allow_sat(0);
        unsetenv("DIJUN_CAM_ALLOW_SAT_OPMODE");
        unsetenv("DIJUN_CAM_FIRST_FRAME_WAIT_MS");
    }

    bridge.Shutdown();
    unsetenv("DIJUN_MOCK_REJECT_ULTRAWIDE");
    unsetenv("DIJUN_CAM_DISABLE_HALD8_COLOR_LUT");
    dlclose(dl);
    printf("[FIX-D3A] PASS: Rear 2336x1080/2400x1080@60 aspect guard, SLOW-MO 60fps clamp, and SAT 0x9002->op0 self-heal verified\n");
}

/* ---- Test 4 (Defect 3B): Isolated ISP worker SIGKILL (worker_unexpected_exit) auto-reconfigure ---- */
void test_d3b_worker_unexpected_exit_auto_reconfigure(const std::string &mock_so, const std::string &work_dir)
{
    const std::string cam_sock = work_dir + "/d3b.sock";
    const std::string cap_dir = work_dir + "/caps";
    mkdir(cap_dir.c_str(), 0755);

    setenv("DIJUN_MOCK_REJECT_ULTRAWIDE", "1", 1);
    setenv("DIJUN_CAM_DISABLE_HALD8_COLOR_LUT", "1", 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.InitIsolatedWorker(&pcfg, cap_dir.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop_srv = 0;
    ServerCtx sctx{&srv, cam_sock.c_str(), &stop_srv};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, run_server_thread, &sctx) == 0);

    for (int i = 0; i < 100; ++i) {
        struct stat st{};
        if (lstat(cam_sock.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) break;
        usleep(5000);
    }

    DijunCamClientSession cli;
    assert(cli.Connect(cam_sock.c_str()) == 0);
    /* Wait bounded for isolated ISP worker child (especially under TSan) to publish OS4_HW */
    for (int wi = 0; wi < 100; ++wi) {
        struct dijun_cam_sensor_desc sd{};
        if (cli.GetCameraAbility(0u, "device/0", &sd) == 0 &&
            sd.hal_backend == DIJUN_CAM_BACKEND_OS4_HW) {
            break;
        }
        usleep(30000);
    }
    struct dijun_cam_acquire_resp acq{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
    assert(acq.reserved == DIJUN_CAM_BACKEND_OS4_HW);

    struct dijun_cam_settings st{};
    st.operation_mode = 2u; /* VIDEO */
    st.capture_intent = 3u;
    st.fps_min = 60;
    st.fps_max = 60;
    assert(cli.UpdateSettings(st) == 0);
    assert(cli.ConfigureStreams(2336u, 1080u, 1920u, 1080u, true) == 0);

    const uint32_t W = 2336u, H = 1080u;
    const uint32_t fsz = W * H * 3u / 2u;
    int mfd = create_memfd_sized("d3b_f", fsz);
    int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(efd >= 0);

    auto queue_one_check = [&](uint32_t seq) -> uint32_t {
        int out_dmabuf = -1, out_fence = -1;
        struct dijun_cam_frame_meta fmeta{};
        assert(cli.QueueFrameZeroCopy(seq, W, H, fsz, mfd, efd, &out_dmabuf, &out_fence, &fmeta) == 0);
        if (out_fence >= 0) close(out_fence);
        assert(out_dmabuf >= 0);
        void *fp = mmap(nullptr, 2048u, PROT_READ, MAP_SHARED, out_dmabuf, 0);
        assert(fp != MAP_FAILED);
        const auto *fb = static_cast<const uint8_t *>(fp);
        bool non_black = false;
        for (size_t k = 0; k < 2048u; ++k) {
            if (fb[k] != 0u && fb[k] != 16u && fb[k] != 128u) {
                non_black = true;
                break;
            }
        }
        munmap(fp, 2048u);
        close(out_dmabuf);
        assert(non_black);
        return fmeta.hal_backend;
    };

    /* Stream 3 live HW frames at 2336x1080@60 before injecting worker crash */
    for (uint32_t f = 1u; f <= 3u; ++f) {
        assert(queue_one_check(f) == DIJUN_CAM_BACKEND_OS4_HW);
    }

    struct dijun_cam_arbiter_diag_resp diag_before{};
    assert(cli.GetArbiterDiag(&diag_before) == 0);
    assert(diag_before.isp_worker_pid > 0);
    const pid_t victim_pid = diag_before.isp_worker_pid;
    const uint32_t gen_before = diag_before.isp_worker_generation;

    /* Inject worker_unexpected_exit (SIGKILL) directly into isolated ISP worker mid-stream! */
    assert(kill(victim_pid, SIGKILL) == 0);

    /* Continue streaming WITHOUT client re-configuring -> RenderFrameSafe MUST auto-reconfigure
     * respawned worker and recover back to live OS4_HW frames without breaking the session! */
    bool healed_to_hw = false;
    const uint64_t t0 = mono_ms();
    for (uint32_t seq = 4u; seq <= 25u && (mono_ms() - t0) < 10000ULL; ++seq) {
        uint32_t bk = queue_one_check(seq);
        struct dijun_cam_arbiter_diag_resp dnow{};
        assert(cli.GetArbiterDiag(&dnow) == 0);
        if (bk == DIJUN_CAM_BACKEND_OS4_HW &&
            dnow.isp_worker_pid > 0 &&
            dnow.isp_worker_pid != victim_pid &&
            dnow.isp_worker_generation > gen_before) {
            healed_to_hw = true;
            break;
        }
        usleep(30000);
    }
    assert(healed_to_hw);

    /* Verify 3 consecutive post-heal frames remain solid OS4_HW! */
    for (uint32_t seq = 30u; seq <= 32u; ++seq) {
        assert(queue_one_check(seq) == DIJUN_CAM_BACKEND_OS4_HW);
    }

    close(mfd);
    close(efd);
    assert(cli.ReleaseSession() == 0);
    cli.Disconnect();

    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    (void)unlink((cam_sock + ".lock").c_str());
    unsetenv("DIJUN_MOCK_REJECT_ULTRAWIDE");
    unsetenv("DIJUN_CAM_DISABLE_HALD8_COLOR_LUT");
    printf("[FIX-D3B] PASS: Isolated ISP worker SIGKILL (worker_unexpected_exit) auto-reconfigured & healed to OS4_HW at 2336x1080@60\n");
}

} // namespace

int main(int argc, char **argv)
{
    if (DijunCamServerCore::IsIspWorkerArgv(argc, argv)) {
        return DijunCamServerCore::RunIspWorkerMain(argc, argv);
    }
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <libmock_rcam_live_provider.so> <work_dir>\n", argv[0]);
        return 2;
    }
    const std::string mock_so = argv[1];
    const std::string work_dir = argv[2];
    mkdir(work_dir.c_str(), 0755);

    const int fd_start = count_open_fds();

    test_d2a_os4_photo_portrait_vs_video_uv_matrix(mock_so);
    test_d2b_buffer_producer_write_nv12_format_aliases();
    test_d3a_rear_aspect_guard_slowmo_and_sat_selfheal(mock_so);
    test_d3b_worker_unexpected_exit_auto_reconfigure(mock_so, work_dir);

    const int fd_end = count_open_fds();
    printf("FIX_CAMERA_VIDEO_CAM_20261206_ALL_PASS fd_start=%d fd_end=%d fd_delta=%d\n",
           fd_start, fd_end, fd_end - fd_start);
    assert(fd_end == fd_start);
    return 0;
}
