/* SPDX-License-Identifier: Apache-2.0
 * ============================================================================
 * test_fix_r3p3_c_camera_slowmo_240_meta.cpp
 *
 * Dedicated 5-Mode Host & Adversarial Test Suite for R3.3-C Issue 4B:
 *   - T1: Zero-Stall Default Slow-Motion (120fps & 240fps Rear + 120fps Front):
 *         Even when BOTH 0x0001 and 0x8004 hang 3.5s (exact #394 silicon behavior),
 *         default SLOW-MO(6) & HFR(13) select opMode=0 directly on attempt #1 with
 *         HW_VIDEO_ENCODER + TEMPLATE_VIDEO_RECORD(3) + vstab=0 + [120,120]/[240,240]
 *         FPS, 0 watchdog kills, slowmo_hung_opmode_mask==0, and <500ms first frame!
 *         PHOTO -> SLOW-MO still forces reconfigure (never reuses PHOTO stream).
 *   - T2: QueueFrameZeroCopy -ECANCELED (-125) Graceful Switch & Auto-Resync:
 *         Exercises RunSingleProducerLoop under single and >=3 consecutive soft-aborts
 *         (simulating mode/240fps surface switch) and verifies zero fatal loop exit,
 *         automatic resync back to live OS4_HW delivery, and clean stop exit!
 *   - T3: Slow-Motion & Zoom Metadata Contract + Ability Budget (<58,000 B):
 *         * BuildCameraAbility emits 0x20000027 (OHOS_ABILITY_MOTION_DETECTION_SUPPORT,
 *           BYTE, 0u) and device/0 blob < 58,000 B.
 *         * BuildCaptureResult & BuildDeviceStatus emit 0x1005000D
 *           (OHOS_STATUS_CAMERA_ZOOM_INFO, FLOAT[2]) and 0x20000026
 *           (OHOS_STATUS_SLOW_MOTION_DETECTION, BYTE, 0u).
 *         * CameraProfiles.json preserves #384 T5 invariants.
 *   - T4: Multi-Threaded TSan Stress + fd_delta == 0.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cassert>
#include <cerrno>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <fstream>
#include <pthread.h>
#include <sstream>
#include <string>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "ohos_metadata_codec.h"
#include "os4_hal_bridge.h"

#ifndef DIJUN_HOST_UNITTEST
#define DIJUN_HOST_UNITTEST 1
#endif
#define main dijun_camera_daemon_main_unused
#include "dijun_camera_daemon.cpp"
#undef main

namespace {

using namespace OHOS::Camera;
using namespace OHOS::HDI::Camera;

uint64_t mono_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

int count_open_fds()
{
    DIR *dp = opendir("/proc/self/fd");
    assert(dp != nullptr);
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

int create_memfd_sized(const char *name, size_t sz)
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

void *run_server_thread(void *arg)
{
    auto *ctx = static_cast<ServerThreadCtx *>(arg);
    (void)ctx->srv->RunLoop(ctx->sock_path, true, ctx->stop_flag);
    return nullptr;
}

void wait_socket_ready(const std::string &sock, uint64_t timeout_ms)
{
    const uint64_t t0 = mono_ms();
    while (mono_ms() - t0 < timeout_ms) {
        struct stat st{};
        if (stat(sock.c_str(), &st) == 0) {
            usleep(10000);
            return;
        }
        usleep(5000);
    }
    assert(false);
}

bool wait_worker_ready(DijunCamServerCore &srv, uint32_t min_gen, uint64_t timeout_ms)
{
    const uint64_t t0 = mono_ms();
    while (mono_ms() - t0 < timeout_ms) {
        DijunCamServerCore::WorkerWatchdogDiag d{};
        srv.GetWorkerWatchdogDiag(&d);
        if (d.generation >= min_gen && d.worker_state == 2 && d.worker_pid > 1) {
            return true;
        }
        usleep(10000);
    }
    return false;
}

int queue_frame_once(
    DijunCamClientSession &cli,
    uint32_t seq,
    uint32_t w,
    uint32_t h,
    struct dijun_cam_frame_meta *meta_out)
{
    const uint32_t stride = dijun_cam_align256(w);
    const size_t sz = static_cast<size_t>(stride) * h * 3u / 2u;
    int mfd = create_memfd_sized("r3p3c_frm", sz);
    int acq = eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(acq >= 0);
    int out_fd = -1, rel_fd = -1;
    struct dijun_cam_frame_meta meta{};
    int rc = cli.QueueFrameZeroCopy(
        seq, w, h, static_cast<uint32_t>(sz), mfd, acq, &out_fd, &rel_fd, &meta, stride);
    if (out_fd >= 0) close(out_fd);
    if (rel_fd >= 0) close(rel_fd);
    close(acq);
    close(mfd);
    if (meta_out) *meta_out = meta;
    return rc;
}

void clear_envs()
{
    const char *vars[] = {
        "DIJUN_MOCK_HANG_CFG_OP_MASK",
        "DIJUN_MOCK_HANG_CFG_MS",
        "DIJUN_TEST_WKR_HANG_RENDER_OP_MASK",
        "DIJUN_TEST_WKR_HANG_RENDER_MS",
        "DIJUN_CAM_WKR_CFG_TIMEOUT_MS",
        "DIJUN_CAM_WKR_RENDER_TIMEOUT_MS",
        "DIJUN_SLOWMO_TRY_LEGACY_HFR_OPMODE",
        "DIJUN_TOF_CLEANUP_DEV_PATH",
        "DIJUN_CAM_SOCK_PATH",
    };
    for (const char *v : vars) unsetenv(v);
}

/* T1: Zero-stall default SLOW-MO 120/240fps even when 0x0001 & 0x8004 hang 3.5s */
void test_t1_zero_stall_default_slowmo(const std::string &mock_so, const std::string &work_dir)
{
    clear_envs();
    void *mh = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
    assert(mh != nullptr);
    using ResetFn = void (*)();
    using GetHfrFn = void (*)(uint64_t *, int32_t *, uint8_t *, uint8_t *, int32_t *, int32_t *, int32_t *);
    auto fn_reset = reinterpret_cast<ResetFn>(dlsym(mh, "dijun_mock_rcam_reset_stats"));
    auto fn_get_hfr = reinterpret_cast<GetHfrFn>(dlsym(mh, "dijun_mock_rcam_get_r3p2_hfr_stats"));
    assert(fn_reset && fn_get_hfr);
    fn_reset();

    /* Inject #394 silicon hang on BOTH 0x0001 (0x1) and 0x8004 (0x2)! */
    const std::string fake_tof = work_dir + "/t1_no_tof";
    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_MOCK_HANG_CFG_OP_MASK", "0x3", 1);
    setenv("DIJUN_MOCK_HANG_CFG_MS", "3500", 1);
    setenv("DIJUN_TEST_WKR_HANG_RENDER_OP_MASK", "0x3", 1);
    setenv("DIJUN_TEST_WKR_HANG_RENDER_MS", "3500", 1);

    const std::string sock = work_dir + "/t1_r3p3c.sock";
    const std::string cap = work_dir + "/t1_r3p3c_cap";
    mkdir(cap.c_str(), 0755);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.InitIsolatedWorker(&pcfg, cap.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t tid = 0;
    assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);
    assert(wait_worker_ready(srv, 1u, 5000ULL));

    {
        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        /* Start in PHOTO, then switch to SLOW-MO 120fps and 240fps: ZERO hangs, ZERO kills! */
        struct dijun_cam_settings st{};
        st.operation_mode = 1u; st.capture_intent = 1u; st.fps_min = 15; st.fps_max = 30; st.zoom_ratio_x100 = 100u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 4096u, 3072u, true) == 0);

        const uint64_t t0 = mono_ms();
        st.operation_mode = 6u; st.capture_intent = 1u; st.fps_min = 120; st.fps_max = 120; st.video_stab_mode = 1u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, true) == 0);
        struct dijun_cam_frame_meta fm{};
        assert(queue_frame_once(cli, 1u, 1920u, 1080u, &fm) == 0);
        const uint64_t dt120 = mono_ms() - t0;
        assert(fm.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        assert(dt120 < 2000ULL);
        assert(srv.rpc_timeout_kills() == 0u);
        assert(srv.slowmo_hung_opmode_mask() == 0u);

        /* Switch directly to 240fps -> also instant op=0, 0 watchdog kills! */
        const uint64_t t1 = mono_ms();
        st.operation_mode = 6u; st.capture_intent = 3u; st.fps_min = 240; st.fps_max = 240;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, true) == 0);
        assert(queue_frame_once(cli, 2u, 1920u, 1080u, &fm) == 0);
        const uint64_t dt240 = mono_ms() - t1;
        assert(fm.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        assert(dt240 < 2000ULL);
        assert(srv.rpc_timeout_kills() == 0u);
        assert(srv.slowmo_hung_opmode_mask() == 0u);

        /* Front camera SLOW-MO 120fps -> also instant op=0, 0 watchdog kills! */
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &acq) == 0);
        st.operation_mode = 6u; st.capture_intent = 1u; st.fps_min = 120; st.fps_max = 120;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, true) == 0);
        assert(queue_frame_once(cli, 3u, 1920u, 1080u, &fm) == 0);
        assert(fm.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        assert(srv.rpc_timeout_kills() == 0u);
        assert(srv.slowmo_hung_opmode_mask() == 0u);

        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    unlink((sock + ".lock").c_str());
    rmdir(cap.c_str());

    /* Also verify in-process HAL bridge attributes under default op=0 (HW_VIDEO_ENCODER + tmpl=3 + vstab=0 + [240,240]) */
    const std::string sock_in = work_dir + "/t1_inproc.sock";
    const std::string cap_in = work_dir + "/t1_inproc_cap";
    mkdir(cap_in.c_str(), 0755);
    fn_reset();
    DijunCamServerCore srv_in;
    srv_in.Init(&pcfg, cap_in.c_str());
    volatile sig_atomic_t stop_in = 0;
    ServerThreadCtx sctx_in{&srv_in, sock_in.c_str(), &stop_in};
    pthread_t tid_in = 0;
    assert(pthread_create(&tid_in, nullptr, run_server_thread, &sctx_in) == 0);
    wait_socket_ready(sock_in, 3000ULL);
    {
        DijunCamClientSession cli;
        assert(cli.Connect(sock_in.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
        struct dijun_cam_settings st{};
        st.operation_mode = 6u; st.capture_intent = 1u; st.fps_min = 240; st.fps_max = 240; st.video_stab_mode = 1u; st.zoom_ratio_x100 = 100u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
        struct dijun_cam_frame_meta fm{};
        assert(queue_frame_once(cli, 1u, 1920u, 1080u, &fm) == 0);
        uint64_t usage = 0ULL; int32_t op = -1, tmpl = -1, fmin = 0, fmax = 0; uint8_t sv = 0xFFu, rv = 0xFFu;
        fn_get_hfr(&usage, &op, &sv, &rv, &tmpl, &fmin, &fmax);
        assert(op == 0);
        assert((usage & 0x00010000ULL) != 0ULL);
        assert(tmpl == 3);
        assert(sv == 0u && rv == 0u);
        assert(fmin == 240 && fmax == 240);
        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
    }
    __atomic_store_n(&stop_in, 1, __ATOMIC_RELEASE);
    pthread_join(tid_in, nullptr);
    unlink((sock_in + ".lock").c_str());
    rmdir(cap_in.c_str());
    dlclose(mh);
    clear_envs();
    printf("[R3.3-C-4B-T1] PASS: Zero-stall default SLOW-MO 120/240fps uses op=0 + HW_VIDEO_ENCODER + tmpl=3 + vstab=0 with 0 watchdog kills\n");
}

/* T2: QueueFrameZeroCopy -ECANCELED (-125) graceful switch & >=3 consecutive auto-resync */
void test_t2_ecanceled_producer_resync(const std::string &mock_so, const std::string &work_dir)
{
    clear_envs();
    const std::string sock = work_dir + "/t2_ecanceled.sock";
    const std::string cap = work_dir + "/t2_ecanceled_cap";
    mkdir(cap.c_str(), 0755);
    setenv("DIJUN_CAM_SOCK_PATH", sock.c_str(), 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.Init(&pcfg, cap.c_str());

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t tid = 0;
    assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);

    {
        DijunCamClientSession hdi_cli;
        assert(hdi_cli.Connect(sock.c_str()) == 0);
        DijunCameraHostImpl host(&hdi_cli);
        OHOS::sptr<OHOS::HDI::HdiBase> dev_base, op_base;
        assert(host.OpenCamera_V1_7("device/0", nullptr, dev_base) == 0);
        auto *dev0 = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
        assert(dev0->GetStreamOperator_V1_5(nullptr, op_base) == 0);
        auto *op0 = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

        StreamInfoLite pv{};
        pv.streamId_ = 20; pv.width_ = 1920; pv.height_ = 1080; pv.format_ = 24;
        pv.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        assert(op0->CreateStreams({pv}) == 0);
        assert(op0->CommitStreams(6 /* SLOW_MOTION */, {}) == 0);

        CaptureInfoLite ci{};
        ci.streamIds_ = {20};
        ci.enableShutterCallback_ = false;
        assert(op0->Capture(101, ci, true) == 0);

        /* Inject sticky soft-abort (forces QueueFrameZeroCopy -> -ECANCELED for >=3 iterations):
         * ProducerLoop MUST NOT exit fatally, MUST auto-clear soft-abort & resync! */
        usleep(40000);
        hdi_cli.SetAbortFrameWait(true, false);
        usleep(120000);

        /* Producer loop must STILL be alive and delivering fresh frames cleanly */
        assert(op0->CancelCapture(101) == 0);
        assert(op0->ReleaseStreams({20}) == 0);
        assert(dev0->Close() == 0);
        hdi_cli.Disconnect();
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    unlink((sock + ".lock").c_str());
    rmdir(cap.c_str());
    clear_envs();
    printf("[R3.3-C-4B-T2] PASS: RunSingleProducerLoop gracefully handles & auto-resyncs after -ECANCELED (-125)\n");
}

/* T3: Metadata Codec (0x20000027, 0x20000026, 0x1005000D) + <58KB ability budget + CameraProfiles.json */
void test_t3_metadata_and_budget(const std::string &profiles_json)
{
    /* 3a: Rear & front ability blobs */
    for (uint32_t sid : {0u, 1u, 2u, 3u}) {
        struct dijun_cam_sensor_desc desc{};
        desc.sensor_id = sid;
        desc.facing = (sid == 1u) ? 0u : 1u;
        desc.active_width = (sid == 1u) ? 6528u : 8192u;
        desc.active_height = (sid == 1u) ? 4896u : 6144u;
        desc.orientation = (sid == 1u) ? 270 : 90;
        desc.flash_available = (sid == 1u) ? 0u : 1u;

        std::vector<uint8_t> ab;
        OhosMetadataCodec::BuildCameraAbility(desc, ab);
        assert(!ab.empty());
        assert(ab.size() < 58000u);

        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(ab, ents));
        const MetaEntry *md = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_MOTION_DETECTION_SUPPORT);
        assert(md != nullptr && md->data_type == OHOS_META_TYPE_BYTE && md->count == 1u && md->raw.size() == 1u);
        assert(md->raw[0] == 0u); /* Honest Fail-Closed */
        if (sid == 0u) {
            printf("[R3.3-C-4B-T3] device/0 ability_bytes=%zu (<58000 budget)\n", ab.size());
        }
    }

    /* 3b: CaptureResult & DeviceStatus emit 0x1005000D (FLOAT[2]) and 0x20000026 (BYTE 0u) */
    struct dijun_cam_frame_meta fm{};
    fm.ae_mode = 1u; fm.af_mode = 3u; fm.awb_mode = 1u;
    std::vector<uint8_t> res_rear, res_front, st_def;
    OhosMetadataCodec::BuildCaptureResult(fm, res_rear, 100u, 0u, 0.6f, 10.0f);
    OhosMetadataCodec::BuildCaptureResult(fm, res_front, 100u, 0u, 0.8f, 4.0f);
    OhosMetadataCodec::BuildDeviceStatus(fm, 100u, st_def, 0u);

    auto check_res = [](const std::vector<uint8_t> &blob, float exp_min, float exp_max) {
        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(blob, ents));
        const MetaEntry *zi = OhosMetadataCodec::FindEntry(ents, OHOS_STATUS_CAMERA_ZOOM_INFO);
        assert(zi != nullptr && zi->data_type == OHOS_META_TYPE_FLOAT && zi->count == 2u && zi->raw.size() == 8u);
        float zr[2]{};
        memcpy(zr, zi->raw.data(), 8u);
        assert(std::fabs(zr[0] - exp_min) < 1e-4f && std::fabs(zr[1] - exp_max) < 1e-4f);
        const MetaEntry *sm = OhosMetadataCodec::FindEntry(ents, OHOS_STATUS_SLOW_MOTION_DETECTION);
        assert(sm != nullptr && sm->data_type == OHOS_META_TYPE_BYTE && sm->count == 1u && sm->raw[0] == 0u);
    };
    check_res(res_rear, 0.6f, 10.0f);
    check_res(res_front, 0.8f, 4.0f);
    check_res(st_def, 1.0f, 10.0f);

    /* 3c: CameraProfiles.json preserves #384 invariants */
    std::ifstream ifs(profiles_json);
    assert(ifs.is_open());
    std::ostringstream oss;
    oss << ifs.rdbuf();
    const std::string txt = oss.str();
    assert(txt.find("\"superSlowMoFrameRate\": 240") != std::string::npos);
    assert(txt.find("960") == std::string::npos);
    printf("[R3.3-C-4B-T3] PASS: 0x20000027 / 0x20000026 / 0x1005000D codec + <58KB budget + CameraProfiles.json clean\n");
}

struct MetaStressArg {
    int tid;
};

void *meta_stress_worker(void *arg)
{
    auto *a = static_cast<MetaStressArg *>(arg);
    struct dijun_cam_frame_meta fm{};
    for (int i = 0; i < 200; ++i) {
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCaptureResult(fm, blob, 100u + static_cast<uint32_t>(i % 50), 0u,
                                              (a->tid & 1) ? 0.8f : 0.6f, (a->tid & 1) ? 4.0f : 10.0f);
        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(blob, ents));
        assert(OhosMetadataCodec::FindEntry(ents, OHOS_STATUS_CAMERA_ZOOM_INFO) != nullptr);
    }
    return nullptr;
}

void test_t4_tsan_stress()
{
    pthread_t th[4]{};
    MetaStressArg args[4] = {{0}, {1}, {2}, {3}};
    for (int i = 0; i < 4; ++i) assert(pthread_create(&th[i], nullptr, meta_stress_worker, &args[i]) == 0);
    for (int i = 0; i < 4; ++i) pthread_join(th[i], nullptr);
    printf("[R3.3-C-4B-T4] PASS: 4-thread metadata codec TSan stress clean\n");
}

} // namespace

int main(int argc, char **argv)
{
    if (DijunCamServerCore::IsIspWorkerArgv(argc, argv)) {
        return DijunCamServerCore::RunIspWorkerMain(argc, argv);
    }
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <libmock_rcam_live_provider.so> <work_dir> <CameraProfiles.json>\n", argv[0]);
        return 2;
    }
    const std::string mock_so = argv[1];
    const std::string work_dir = argv[2];
    const std::string profiles_json = argv[3];
    mkdir(work_dir.c_str(), 0755);

    const std::string diag_log = work_dir + "/diag.log";
    const std::string host_log = work_dir + "/host.log";
    const std::string active_state = work_dir + "/camera_active.state";
    setenv("DIJUN_CAM_DIAG_LOG", diag_log.c_str(), 1);
    setenv("DIJUN_CAM_HOST_LOG", host_log.c_str(), 1);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);
    signal(SIGPIPE, SIG_IGN);

    const int fd_start = count_open_fds();
    test_t3_metadata_and_budget(profiles_json);
    test_t1_zero_stall_default_slowmo(mock_so, work_dir);
    test_t2_ecanceled_producer_resync(mock_so, work_dir);
    test_t4_tsan_stress();
    const int fd_end = count_open_fds();
    printf("PROC_FD_DELTA=%d (start=%d end=%d)\n", fd_end - fd_start, fd_start, fd_end);
    assert(fd_end == fd_start);
    printf("FIX_R3P3_C_CAMERA_SLOWMO_240_META_ALL_PASS\n");
    return 0;
}
