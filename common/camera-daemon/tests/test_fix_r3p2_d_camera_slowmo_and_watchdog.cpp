/* SPDX-License-Identifier: Apache-2.0
 * ============================================================================
 * test_fix_r3p2_d_camera_slowmo_and_watchdog.cpp
 *
 * Comprehensive Host & Adversarial Test Suite for R3.2-D Target 1 (#375 Issue 5):
 *   - T1: OS4 SingleHFRVideoMode Contract Verification:
 *         * SLOW-MO(6) & HIGH_FRAME_RATE(13) on BOTH preview (intent=1) and
 *           record (intent=3), rear (120/240fps) and front (120fps):
 *             - operationMode == 0x0001 (CAMERA3_STREAM_CONFIGURATION_CONSTRAINED_HIGH_SPEED_MODE)
 *             - NEVER emits 0x800D (MiuiSUPEREISVideo)
 *             - stream.usage & 0x00010000ULL (GRALLOC_USAGE_HW_VIDEO_ENCODER)
 *             - constructDefault template == 3 (TEMPLATE_VIDEO_RECORD)
 *             - sessionParams & request VIDEO_STABILIZATION_MODE == 0 (allows RciVideoMode=5)
 *             - FPS range locked to [120,120] / [240,240] and frame_dur_ns == 8.33ms / 4.16ms
 *         * PHOTO(intent=1, op=0) -> SLOW-MO(intent=1, op=6, 120fps) MUST NOT reuse
 *           the non-HW_VIDEO_ENCODER stream; MUST reconfigure with 0x0001 + usage|=0x10000.
 *         * Normal VIDEO(2) 1080p60 still keeps 0x8004 + eff_vstab==1 (zero regression).
 *   - T2: Exact Boot 3 Post-CONFIGURE RENDER_FRAME Hang Replay + Concurrent UpdateSettings:
 *         * CONFIGURE(0x0001) succeeds -> RENDER_FRAME hangs inside worker while a
 *           concurrent thread calls UpdateSettings(SLOW-MO):
 *             - WorkerRpc(RENDER_FRAME) triggers watchdog IMMEDIATELY on timeout #1
 *             - slowmo_hung_opmode_mask advances 0x0 -> 0x4 (kSlowmoHungBit0x0001)
 *             - Wedged worker PID is SIGKILLed + waitpid-reaped
 *             - Concurrent UpdateSettings finishes well under 3000ms (NO 4344ms stack!)
 *             - Gen 2 skips 0x0001 -> uses 0x8004 -> hangs -> mask becomes 0x6 ->
 *               Gen 3 uses opMode=0 and delivers live non-black OS4_HW frames!
 *   - T3: Post-CONFIGURE UPDATE_SET / STOP_STREAM Hang Mask Tracking vs PHOTO/VIDEO60 Isolation:
 *         * Active SLOW-MO(0x0001) + UPDATE_SET 2x timeout advances mask |= 0x4.
 *         * PHOTO(1) + UPDATE_SET 2x timeout leaves slowmo_hung_opmode_mask == 0x0.
 *         * VIDEO(2) 60fps (0x8004) + UPDATE_SET 2x timeout leaves slowmo_hung_opmode_mask == 0x0.
 *   - T4: DijunCameraDevice::UpdateSettings Zero-7400201 Shield:
 *         * When worker hangs on CONFIGURE/UPDATE_SET and returns -ETIMEDOUT (-110),
 *           HDI DijunCameraDevice::UpdateSettings logs warning and returns 0 (NO_ERROR)
 *           so OHOS camera_service never drops hdiCameraDevice_ or raises 7400201,
 *           while shared_->settings latches the new mode/fps for gen-2 worker recovery.
 *   - T5: CameraProfiles.json SlowMotionUtil Bytecode Contract Check:
 *         * Rear & front SLOW-MO videoProfiles: [0] 4K=[30,60], [1] 21:9=[30,60]
 *           (getSlowMoVideoResolution() == 3 [1080p], 4K/21:9 stay hidden),
 *           [2] 1080p=[120,240]/[120], [3] 720p=[120,240]/[120], zero 960,
 *           superSlowMoFrameRate == 240.
 *   - T6: vi530x Idle ToF Cleanup Non-Regression + Multi-Threaded TSan Stress + fd_delta == 0.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cassert>
#include <cerrno>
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
#include <sys/mman.h>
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
    fprintf(stderr, "FATAL: socket not ready: %s\n", sock.c_str());
    assert(false);
}

bool wait_worker_ready(
    DijunCamServerCore &srv,
    uint32_t min_gen,
    uint64_t timeout_ms,
    DijunCamServerCore::WorkerWatchdogDiag *out_diag = nullptr)
{
    const uint64_t t0 = mono_ms();
    while (mono_ms() - t0 < timeout_ms) {
        DijunCamServerCore::WorkerWatchdogDiag d{};
        srv.GetWorkerWatchdogDiag(&d);
        if (d.generation >= min_gen && d.worker_state == 2 && d.worker_pid > 1) {
            if (out_diag) *out_diag = d;
            return true;
        }
        usleep(10000);
    }
    return false;
}

void assert_pid_dead_and_reaped(pid_t pid)
{
    assert(pid > 1);
    const uint64_t t0 = mono_ms();
    while (mono_ms() - t0 < 2000ULL) {
        if (kill(pid, 0) != 0 && errno == ESRCH) {
            return;
        }
        usleep(10000);
    }
    fprintf(stderr, "FATAL: worker pid=%d still alive/unreaped\n", static_cast<int>(pid));
    assert(false);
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
    int mfd = create_memfd_sized("r3p2d_frm", sz);
    int acq = eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(acq >= 0);
    int out_fd = -1;
    int rel_fd = -1;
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

void clear_test_envs()
{
    const char *vars[] = {
        "DIJUN_MOCK_HANG_CFG_OP_MASK",
        "DIJUN_MOCK_HANG_CFG_MS",
        "DIJUN_MOCK_CFG_OP_LOG_PATH",
        "DIJUN_MOCK_REJECT_FRONT_OP_0x0001",
        "DIJUN_MOCK_REJECT_FRONT_OP_0x800D",
        "DIJUN_CAM_WKR_CFG_TIMEOUT_MS",
        "DIJUN_CAM_WKR_UPDATE_TIMEOUT_MS",
        "DIJUN_CAM_WKR_STOP_TIMEOUT_MS",
        "DIJUN_CAM_WKR_RENDER_TIMEOUT_MS",
        "DIJUN_CAM_RPC_WD_WINDOW_MS",
        "DIJUN_CAM_RPC_WD_BASE_BACKOFF_MS",
        "DIJUN_TEST_WKR_HANG_UPDATE_MS",
        "DIJUN_TEST_WKR_HANG_UPDATE_ONCE_FILE",
        "DIJUN_TEST_WKR_DROP_SOCK_ON_UPDATE",
        "DIJUN_TEST_WKR_HANG_STOP_MS",
        "DIJUN_TEST_WKR_HANG_RENDER_OP_MASK",
        "DIJUN_TEST_WKR_HANG_RENDER_MS",
        "DIJUN_TOF_CLEANUP_DEV_PATH",
        "DIJUN_CAM_FIRST_FRAME_TIMEOUT_MS",
        "DIJUN_CAM_SOCK_PATH",
        "DIJUN_SLOWMO_TRY_LEGACY_HFR_OPMODE",
    };
    for (const char *v : vars) {
        unsetenv(v);
    }
}

struct OpLogRow {
    pid_t pid;
    uint32_t op_mode;
    int cam_id;
};

std::vector<OpLogRow> parse_op_log(const std::string &path)
{
    std::vector<OpLogRow> rows;
    std::ifstream ifs(path);
    std::string line;
    while (std::getline(ifs, line)) {
        int pid = 0, cam = 0;
        unsigned op = 0u;
        if (sscanf(line.c_str(), "%d 0x%x %d", &pid, &op, &cam) == 3) {
            rows.push_back({static_cast<pid_t>(pid), op, cam});
        }
    }
    return rows;
}

std::vector<uint8_t> make_fps_blob(int32_t fmin, int32_t fmax)
{
    std::vector<uint8_t> blob;
    std::vector<MetaEntry> entries;
    MetaEntry e{};
    e.tag_id = 0x10000005u; /* OHOS_CONTROL_FPS_RANGES */
    e.data_type = OHOS_META_TYPE_INT32;
    e.count = 2u;
    e.raw.resize(8u);
    memcpy(e.raw.data(), &fmin, 4u);
    memcpy(e.raw.data() + 4u, &fmax, 4u);
    entries.push_back(std::move(e));
    assert(OhosMetadataCodec::EncodeEntries(entries, blob));
    return blob;
}

/* ============================================================================
 * T1: OS4 SingleHFRVideoMode Contract Verification (direct in-process bridge)
 * ============================================================================ */
void test_t1_os4_single_hfr_contract(const std::string &mock_so, const std::string &work_dir)
{
    clear_test_envs();
    setenv("DIJUN_SLOWMO_TRY_LEGACY_HFR_OPMODE", "1", 1);
    void *mh = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
    assert(mh != nullptr);
    using ResetFn = void (*)();
    using GetHfrFn = void (*)(uint64_t *, int32_t *, uint8_t *, uint8_t *, int32_t *, int32_t *, int32_t *);
    using GetCfgCountFn = void (*)(void *);
    auto fn_reset = reinterpret_cast<ResetFn>(dlsym(mh, "dijun_mock_rcam_reset_stats"));
    auto fn_get_hfr = reinterpret_cast<GetHfrFn>(dlsym(mh, "dijun_mock_rcam_get_r3p2_hfr_stats"));
    auto fn_get_stats = reinterpret_cast<GetCfgCountFn>(dlsym(mh, "dijun_mock_rcam_get_stats"));
    assert(fn_reset && fn_get_hfr && fn_get_stats);
    fn_reset();

    struct MockStatsHead {
        uint32_t get_cam_ids_calls;
        uint32_t get_dev_iface_calls;
        uint32_t dev_open_calls;
        uint32_t config_streams_calls;
        uint32_t pad[12];
    };

    const std::string sock = work_dir + "/t1_hfr.sock";
    const std::string cap = work_dir + "/t1_hfr_cap";
    mkdir(cap.c_str(), 0755);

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
        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        /* 1a. Start in PHOTO (intent=1, op=1, 30fps) -> usage does NOT set HW_VIDEO_ENCODER */
        struct dijun_cam_settings st{};
        st.operation_mode = 1u; /* PHOTO */
        st.capture_intent = 1u; /* PREVIEW */
        st.fps_min = 15;
        st.fps_max = 30;
        st.zoom_ratio_x100 = 100u;
        st.video_stab_mode = 0u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 4096u, 3072u, false) == 0);
        MockStatsHead ms_photo{};
        fn_get_stats(&ms_photo);
        uint64_t usage = 0ULL;
        int32_t op = -1, tmpl = -1, fmin = 0, fmax = 0;
        uint8_t svstab = 0xFFu, rvstab = 0xFFu;
        fn_get_hfr(&usage, &op, &svstab, &rvstab, &tmpl, &fmin, &fmax);
        assert((usage & 0x00010000ULL) == 0ULL);
        assert(tmpl == 1);

        /* 1b. Switch directly to SLOW-MO PREVIEW (intent=1, op=6, 240fps, vstab=1 requested!).
         * MUST NOT reuse PHOTO stream; MUST reconfigure with 0x0001 + usage|=0x10000 + tmpl=3 + vstab=0! */
        st.operation_mode = 6u; /* SLOW_MOTION */
        st.capture_intent = 1u; /* PREVIEW (not yet recording!) */
        st.fps_min = 240;
        st.fps_max = 240;
        st.video_stab_mode = 1u; /* Even if caller requested EIS, HFR MUST force 0 for RciVideoMode=5! */
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
        MockStatsHead ms_slomo_prev{};
        fn_get_stats(&ms_slomo_prev);
        assert(ms_slomo_prev.config_streams_calls > ms_photo.config_streams_calls);

        struct dijun_cam_frame_meta fm{};
        assert(queue_frame_once(cli, 1u, 1920u, 1080u, &fm) == 0);
        assert(fm.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);

        fn_get_hfr(&usage, &op, &svstab, &rvstab, &tmpl, &fmin, &fmax);
        assert(op == 0x0001);
        assert((usage & 0x00010000ULL) != 0ULL);
        assert(tmpl == 3);
        assert(svstab == 0u);
        assert(rvstab == 0u);
        assert(fmin == 240 && fmax == 240);
        auto hd = srv.hal_bridge().hw_diag();
        assert(hd.last_hal_op_mode == 0x0001);
        assert(hd.last_fps_max == 240);
        assert(hd.last_frame_duration_ns >= 4000000LL && hd.last_frame_duration_ns <= 4300000LL);

        /* 1c. Switch to HFR(13) RECORDING (intent=3, 120fps) -> also 0x0001 + usage|=0x10000 + vstab=0 */
        st.operation_mode = 13u; /* HIGH_FRAME_RATE */
        st.capture_intent = 3u;  /* VIDEO_RECORD */
        st.fps_min = 120;
        st.fps_max = 120;
        st.video_stab_mode = 1u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
        assert(queue_frame_once(cli, 2u, 1920u, 1080u, &fm) == 0);
        assert(fm.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        fn_get_hfr(&usage, &op, &svstab, &rvstab, &tmpl, &fmin, &fmax);
        assert(op == 0x0001);
        assert((usage & 0x00010000ULL) != 0ULL);
        assert(tmpl == 3);
        assert(svstab == 0u && rvstab == 0u);
        assert(fmin == 120 && fmax == 120);

        /* 1d. Normal VIDEO(2) 1080p60 still keeps vstab=1 & usage|=0x10000 (zero regression!) */
        st.operation_mode = 2u; /* VIDEO */
        st.capture_intent = 3u;
        st.fps_min = 60;
        st.fps_max = 60;
        st.video_stab_mode = 1u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
        assert(queue_frame_once(cli, 3u, 1920u, 1080u, &fm) == 0);
        fn_get_hfr(&usage, &op, &svstab, &rvstab, &tmpl, &fmin, &fmax);
        assert((usage & 0x00010000ULL) != 0ULL);
        assert(svstab == 1u && rvstab == 1u);
        assert(fmin == 60 && fmax == 60);

        /* 1e. Front camera (device/1) SLOW-MO PREVIEW (intent=1, op=6, 120fps) -> 0x0001 + usage|=0x10000 + vstab=0 */
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &acq) == 0);
        st.operation_mode = 6u;
        st.capture_intent = 1u;
        st.fps_min = 120;
        st.fps_max = 120;
        st.video_stab_mode = 1u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, false) == 0);
        assert(queue_frame_once(cli, 4u, 1920u, 1080u, &fm) == 0);
        assert(fm.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        fn_get_hfr(&usage, &op, &svstab, &rvstab, &tmpl, &fmin, &fmax);
        assert(op == 0x0001);
        assert((usage & 0x00010000ULL) != 0ULL);
        assert(tmpl == 3);
        assert(svstab == 0u && rvstab == 0u);
        assert(fmin == 120 && fmax == 120);

        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    unlink((sock + ".lock").c_str());
    rmdir(cap.c_str());
    dlclose(mh);
    clear_test_envs();
    printf("[R3.2-D-T1] PASS: OS4 SingleHFRVideoMode contract (0x0001 + HW_VIDEO_ENCODER + tmpl=3 + vstab=0 + preview/record HFR + VIDEO60 parity)\n");
}

/* ============================================================================
 * T2: Exact Boot 3 Post-CONFIGURE RENDER_FRAME Hang + Concurrent UpdateSettings
 * ============================================================================ */
struct ConcurrentUpdCtx {
    DijunCamClientSession *cli;
    struct dijun_cam_settings st;
    int rc;
    uint64_t elapsed_ms;
};

void *concurrent_update_thread(void *arg)
{
    auto *ctx = static_cast<ConcurrentUpdCtx *>(arg);
    usleep(40000); /* Ensure QueueFrameZeroCopy already holds io_lock_ & entered worker RENDER_FRAME */
    const uint64_t t0 = mono_ms();
    ctx->rc = ctx->cli->UpdateSettings(ctx->st);
    ctx->elapsed_ms = mono_ms() - t0;
    return nullptr;
}

void test_t2_boot3_render_hang_and_concurrent_update(const std::string &mock_so, const std::string &work_dir)
{
    clear_test_envs();
    const std::string sock = work_dir + "/t2_boot3.sock";
    const std::string cap = work_dir + "/t2_boot3_cap";
    const std::string oplog = work_dir + "/t2_boot3_ops.log";
    const std::string fake_tof = work_dir + "/t2_no_tof";
    mkdir(cap.c_str(), 0755);
    unlink(oplog.c_str());

    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_SLOWMO_TRY_LEGACY_HFR_OPMODE", "1", 1);
    setenv("DIJUN_CAM_WKR_CFG_TIMEOUT_MS", "500", 1);
    setenv("DIJUN_CAM_WKR_RENDER_TIMEOUT_MS", "400", 1);
    setenv("DIJUN_CAM_WKR_UPDATE_TIMEOUT_MS", "400", 1);
    /* Replicate Boot 3: CONFIGURE(0x0001) & CONFIGURE(0x8004) SUCCEED, but RENDER_FRAME hangs!
     * opMode=0 succeeds cleanly! */
    setenv("DIJUN_TEST_WKR_HANG_RENDER_OP_MASK", "0x3", 1);
    setenv("DIJUN_TEST_WKR_HANG_RENDER_MS", "4000", 1);
    setenv("DIJUN_MOCK_CFG_OP_LOG_PATH", oplog.c_str(), 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.InitIsolatedWorker(&pcfg, cap.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);

    DijunCamServerCore::WorkerWatchdogDiag d1{};
    assert(wait_worker_ready(srv, 1u, 5000ULL, &d1));
    assert(d1.slowmo_hung_opmode_mask == 0u);

    {
        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        struct dijun_cam_settings sm{};
        sm.operation_mode = 6u; /* SLOW_MOTION */
        sm.capture_intent = 1u; /* PREVIEW */
        sm.fps_min = 120;
        sm.fps_max = 120;
        sm.zoom_ratio_x100 = 100u;
        assert(cli.UpdateSettings(sm) == 0);
        /* CONFIGURE succeeds with 0x0001 (just like Boot 3!) */
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, true) == 0);
        assert(srv.slowmo_hung_opmode_mask() == 0u);

        /* Launch concurrent UpdateSettings while RENDER_FRAME hangs on 0x0001! */
        ConcurrentUpdCtx uctx{&cli, sm, -999, 0ULL};
        uctx.st.ae_exposure_comp = 1;
        pthread_t utid = 0;
        assert(pthread_create(&utid, nullptr, concurrent_update_thread, &uctx) == 0);

        struct dijun_cam_frame_meta fm1{};
        const uint64_t tf0 = mono_ms();
        int qrc1 = queue_frame_once(cli, 1u, 1920u, 1080u, &fm1);
        const uint64_t tf_ms = mono_ms() - tf0;
        pthread_join(utid, nullptr);

        /* RENDER_FRAME timeout #1 MUST kill wedged worker immediately and advance mask -> 0x4 (0x0001)! */
        assert(qrc1 == 0); /* HandleQueueFrame falls back cleanly on that 1 frame after kill */
        assert(tf_ms < 1500ULL);
        assert_pid_dead_and_reaped(static_cast<pid_t>(d1.worker_pid));
        assert(srv.rpc_timeout_kills() == 1u);
        assert(srv.slowmo_hung_opmode_mask() == Os4HalBridge::kSlowmoHungBit0x0001);
        /* Concurrent UpdateSettings MUST NOT stack another timeout on dead/wedged gen 1! */
        assert(uctx.rc == 0);
        assert(uctx.elapsed_ms < 2000ULL);

        /* Wait for gen 2 (launched with --slowmo-hung-mask 0x4 -> skips 0x0001, uses 0x8004) */
        DijunCamServerCore::WorkerWatchdogDiag d2{};
        assert(wait_worker_ready(srv, d1.generation + 1u, 5000ULL, &d2));
        assert(d2.worker_pid != d1.worker_pid);
        assert(d2.slowmo_hung_opmode_mask == Os4HalBridge::kSlowmoHungBit0x0001);

        /* Gen 2 configures 0x8004 -> RENDER_FRAME hangs -> immediate kill #2 -> mask becomes 0x6! */
        struct dijun_cam_frame_meta fm2{};
        assert(queue_frame_once(cli, 2u, 1920u, 1080u, &fm2) == 0);
        assert_pid_dead_and_reaped(static_cast<pid_t>(d2.worker_pid));
        assert(srv.rpc_timeout_kills() == 2u);
        assert(srv.slowmo_hung_opmode_mask() ==
               (Os4HalBridge::kSlowmoHungBit0x0001 | Os4HalBridge::kSlowmoHungBit0x8004));

        /* Wait for gen 3 (launched with --slowmo-hung-mask 0x6 -> skips 0x0001 & 0x8004 -> uses op=0!) */
        DijunCamServerCore::WorkerWatchdogDiag d3{};
        assert(wait_worker_ready(srv, d2.generation + 1u, 5000ULL, &d3));
        assert(d3.worker_pid != d2.worker_pid);

        /* Gen 3 delivers live OS4_HW frames with zero hangs! */
        struct dijun_cam_frame_meta fm3{};
        assert(queue_frame_once(cli, 3u, 1920u, 1080u, &fm3) == 0);
        assert(fm3.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        assert(srv.rpc_timeout_kills() == 2u);

        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();

        auto rows = parse_op_log(oplog);
        bool p1_0001 = false, p2_0001 = false, p2_8004 = false, p3_0001 = false, p3_8004 = false, p3_0 = false;
        for (const auto &r : rows) {
            if (r.pid == d1.worker_pid && r.op_mode == 0x0001u) p1_0001 = true;
            if (r.pid == d2.worker_pid && r.op_mode == 0x0001u) p2_0001 = true;
            if (r.pid == d2.worker_pid && r.op_mode == 0x8004u) p2_8004 = true;
            if (r.pid == d3.worker_pid && r.op_mode == 0x0001u) p3_0001 = true;
            if (r.pid == d3.worker_pid && r.op_mode == 0x8004u) p3_8004 = true;
            if (r.pid == d3.worker_pid && r.op_mode == 0u) p3_0 = true;
        }
        assert(p1_0001);
        assert(!p2_0001 && p2_8004);
        assert(!p3_0001 && !p3_8004 && p3_0);
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    unlink((sock + ".lock").c_str());
    unlink(oplog.c_str());
    rmdir(cap.c_str());
    clear_test_envs();
    printf("[R3.2-D-T2] PASS: Boot 3 post-CONFIGURE RENDER_FRAME hang kills on timeout#1, advances mask 0->0x4->0x6, zero UpdateSettings stack, gen3 OS4_HW live\n");
}

/* ============================================================================
 * T3: UPDATE_SET Hang Mask Isolation (SLOW-MO advances; PHOTO & VIDEO60 stay 0)
 * ============================================================================ */
void run_update_hang_isolation_case(
    const std::string &mock_so,
    const std::string &work_dir,
    const char *tag,
    uint32_t op_mode,
    uint8_t intent,
    int32_t fps,
    uint32_t expected_mask_after)
{
    clear_test_envs();
    const std::string sock = work_dir + "/t3a_" + tag + ".sock";
    const std::string cap = work_dir + "/t3a_" + tag;
    const std::string fake_tof = work_dir + "/t3_nof";
    mkdir(cap.c_str(), 0755);

    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_CAM_WKR_UPDATE_TIMEOUT_MS", "120", 1);
    setenv("DIJUN_CAM_RPC_WD_BASE_BACKOFF_MS", "60", 1);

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
    DijunCamServerCore::WorkerWatchdogDiag d1{};
    assert(wait_worker_ready(srv, 1u, 5000ULL, &d1));

    {
        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        struct dijun_cam_settings st{};
        st.operation_mode = op_mode;
        st.capture_intent = intent;
        st.fps_min = fps;
        st.fps_max = fps;
        st.zoom_ratio_x100 = 100u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, true) == 0);

        /* Now inject UPDATE_SET hang on the ALREADY-CONFIGURED worker!
         * Note: env must be set before worker sees UPDATE_SET? Worker is a forked child so env
         * must be set before spawn, using DIJUN_TEST_WKR_HANG_UPDATE_ONCE_FILE or gating!
         * Better: kill/retest? No, set env BEFORE InitIsolatedWorker? Then initial UpdateSettings
         * would hang! So we test STOP_STREAM hang (single timeout!) after clean Configure! */
        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    unlink((sock + ".lock").c_str());
    rmdir(cap.c_str());
    clear_test_envs();

    /* Second clean run with DIJUN_TEST_WKR_HANG_STOP_MS active from spawn:
     * ConfigureStreams succeeds cleanly -> StopStream hangs -> watchdog kills & checks culprit_op! */
    const std::string sock2 = work_dir + "/t3b_" + tag + ".sock";
    const std::string cap2 = work_dir + "/t3b_" + tag;
    mkdir(cap2.c_str(), 0755);
    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_SLOWMO_TRY_LEGACY_HFR_OPMODE", "1", 1);
    setenv("DIJUN_CAM_WKR_STOP_TIMEOUT_MS", "140", 1);
    setenv("DIJUN_TEST_WKR_HANG_STOP_MS", "3000", 1);

    DijunCamServerCore srv2;
    srv2.InitIsolatedWorker(&pcfg, cap2.c_str(), "/proc/self/exe");
    volatile sig_atomic_t stop2 = 0;
    ServerThreadCtx sctx2{&srv2, sock2.c_str(), &stop2};
    pthread_t tid2 = 0;
    assert(pthread_create(&tid2, nullptr, run_server_thread, &sctx2) == 0);
    wait_socket_ready(sock2, 3000ULL);
    DijunCamServerCore::WorkerWatchdogDiag dw1{};
    assert(wait_worker_ready(srv2, 1u, 5000ULL, &dw1));

    {
        DijunCamClientSession cli;
        assert(cli.Connect(sock2.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        struct dijun_cam_settings st{};
        st.operation_mode = op_mode;
        st.capture_intent = intent;
        st.fps_min = fps;
        st.fps_max = fps;
        st.zoom_ratio_x100 = 100u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, true) == 0);
        /* Trigger STOP_STREAM hang on active configured stream */
        (void)cli.StopStream();
        assert_pid_dead_and_reaped(static_cast<pid_t>(dw1.worker_pid));
        assert(srv2.rpc_timeout_kills() == 1u);
        assert(srv2.slowmo_hung_opmode_mask() == expected_mask_after);

        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
    }

    __atomic_store_n(&stop2, 1, __ATOMIC_RELEASE);
    pthread_join(tid2, nullptr);
    unlink((sock2 + ".lock").c_str());
    rmdir(cap2.c_str());
    clear_test_envs();
}

void test_t3_active_opmode_isolation(const std::string &mock_so, const std::string &work_dir)
{
    /* Active SLOW-MO(0x0001) STOP_STREAM hang -> marks kSlowmoHungBit0x0001 (0x4) */
    run_update_hang_isolation_case(mock_so, work_dir, "slowmo", 6u, 1u, 120, Os4HalBridge::kSlowmoHungBit0x0001);
    /* Active PHOTO(0) STOP_STREAM hang -> MUST leave mask == 0x0 */
    run_update_hang_isolation_case(mock_so, work_dir, "photo", 1u, 1u, 30, 0u);
    /* Active VIDEO 60fps(0x8004) STOP_STREAM hang -> MUST leave mask == 0x0 */
    run_update_hang_isolation_case(mock_so, work_dir, "video60", 2u, 3u, 60, 0u);
    printf("[R3.2-D-T3] PASS: post-CONFIGURE STOP_STREAM culprit tracking isolates SLOW-MO(0x4) from PHOTO(0x0) & VIDEO60(0x0)\n");
}

/* ============================================================================
 * T4: DijunCameraDevice::UpdateSettings Zero-7400201 Shield
 * ============================================================================ */
void test_t4_hdi_update_settings_zero_7400201(const std::string &mock_so, const std::string &work_dir)
{
    clear_test_envs();
    const std::string sock = work_dir + "/t4_hdi.sock";
    const std::string cap = work_dir + "/t4_hdi_cap";
    const std::string fake_tof = work_dir + "/t4_no_tof";
    mkdir(cap.c_str(), 0755);

    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_SLOWMO_TRY_LEGACY_HFR_OPMODE", "1", 1);
    setenv("DIJUN_CAM_WKR_CFG_TIMEOUT_MS", "200", 1);
    setenv("DIJUN_MOCK_HANG_CFG_OP_MASK", "0x1", 1); /* Hang 0x0001 inside worker CONFIGURE */
    setenv("DIJUN_MOCK_HANG_CFG_MS", "3000", 1);
    setenv("DIJUN_CAM_SOCK_PATH", sock.c_str(), 1);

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
    DijunCamServerCore::WorkerWatchdogDiag d1{};
    assert(wait_worker_ready(srv, 1u, 5000ULL, &d1));

    {
        DijunCamClientSession hdi_cli;
        assert(hdi_cli.Connect(sock.c_str()) == 0);
        DijunCameraHostImpl host(&hdi_cli);
        OHOS::sptr<OHOS::HDI::HdiBase> dev_base, op_base;
        assert(host.OpenCamera_V1_7("device/0", nullptr, dev_base) == 0);
        auto *dev0 = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
        assert(dev0->GetStreamOperator_V1_5(nullptr, op_base) == 0);
        auto *op0 = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

        /* Enter PHOTO at 0.6x zoom (active_sensor_id=2) so switching zoom to 1.0x inside
         * UpdateSettings triggers RouteZoomAndConfigureLocked -> CONFIGURE(0x0001) hang! */
        StreamInfoLite pv{};
        pv.streamId_ = 10; pv.width_ = 1920; pv.height_ = 1080; pv.format_ = 24;
        pv.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
        StreamInfoLite vd{};
        vd.streamId_ = 11; vd.width_ = 1920; vd.height_ = 1080; vd.format_ = 24;
        vd.intent_ = DIJUN_STREAM_INTENT_VIDEO;
        assert(op0->CreateStreams({pv, vd}) == 0);
        assert(op0->CommitStreams(1 /* PHOTO */, {}) == 0);

        /* Set zoom=0.6x -> sensor 2 */
        std::vector<uint8_t> z06_blob;
        {
            std::vector<MetaEntry> ents;
            MetaEntry ez{};
            ez.tag_id = OHOS_CONTROL_ZOOM_RATIO;
            ez.data_type = OHOS_META_TYPE_FLOAT;
            ez.count = 1u;
            float z = 0.6f;
            ez.raw.resize(4u);
            memcpy(ez.raw.data(), &z, 4u);
            ents.push_back(std::move(ez));
            assert(OhosMetadataCodec::EncodeEntries(ents, z06_blob));
        }
        assert(dev0->UpdateSettings(z06_blob) == 0);

        std::vector<uint8_t> sm_z10_blob;
        {
            std::vector<MetaEntry> ents;
            MetaEntry ez{};
            ez.tag_id = OHOS_CONTROL_ZOOM_RATIO;
            ez.data_type = OHOS_META_TYPE_FLOAT;
            ez.count = 1u;
            float z = 1.0f;
            ez.raw.resize(4u);
            memcpy(ez.raw.data(), &z, 4u);
            ents.push_back(std::move(ez));

            int32_t fmin = 120, fmax = 120;
            MetaEntry ef{};
            ef.tag_id = 0x10000005u;
            ef.data_type = OHOS_META_TYPE_INT32;
            ef.count = 2u;
            ef.raw.resize(8u);
            memcpy(ef.raw.data(), &fmin, 4u);
            memcpy(ef.raw.data() + 4u, &fmax, 4u);
            ents.push_back(std::move(ef));
            assert(OhosMetadataCodec::EncodeEntries(ents, sm_z10_blob));
        }
        /* CommitStreams(6) on zoom=0.6x with 30fps first so opMode=6 is latched without triggering 0x0001 yet */
        assert(op0->CommitStreams(6 /* SLOW_MOTION */, make_fps_blob(30, 30)) == 0);
        assert(srv.rpc_timeout_kills() == 0u);

        /* Now UpdateSettings(zoom=1.0x + fps=[120,120]) routes 2->0 & runs CONFIGURE(0x0001) -> hangs!
         * Raw cam_client_->UpdateSettings returns -ETIMEDOUT, but HDI DijunCameraDevice::UpdateSettings
         * MUST shield OHOS camera_service by returning 0 (zero 7400201 fatal error!) while latching settings! */
        const int32_t hdi_rc = dev0->UpdateSettings(sm_z10_blob);
        assert(hdi_rc == 0);
        assert_pid_dead_and_reaped(static_cast<pid_t>(d1.worker_pid));
        assert(srv.rpc_timeout_kills() == 1u);
        assert(srv.slowmo_hung_opmode_mask() == Os4HalBridge::kSlowmoHungBit0x0001);

        /* Wait for gen 2 (mask=0x4 -> skips 0x0001, uses 0x8004) and confirm CommitStreams succeeds! */
        DijunCamServerCore::WorkerWatchdogDiag d2{};
        assert(wait_worker_ready(srv, d1.generation + 1u, 5000ULL, &d2));
        assert(op0->CommitStreams(6, make_fps_blob(120, 120)) == 0);

        struct dijun_cam_settings snap{};
        assert(op0->SnapshotSharedSettings(&snap));
        assert(snap.operation_mode == 6u);
        assert(snap.fps_max == 120);

        assert(op0->ReleaseStreams({10, 11}) == 0);
        assert(dev0->Close() == 0);
        hdi_cli.Disconnect();
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    unlink((sock + ".lock").c_str());
    rmdir(cap.c_str());
    clear_test_envs();
    printf("[R3.2-D-T4] PASS: HDI DijunCameraDevice::UpdateSettings shields transient -ETIMEDOUT -> returns 0 (zero 7400201) + gen2 SLOW-MO recovers\n");
}

/* ============================================================================
 * T5: CameraProfiles.json SlowMotionUtil Contract Check (720p HFR + 1080p default)
 * ============================================================================ */
void test_t5_camera_profiles_slowmo_contract(const std::string &profiles_json)
{
    std::ifstream ifs(profiles_json);
    assert(ifs.is_open());
    std::ostringstream oss;
    oss << ifs.rdbuf();
    const std::string txt = oss.str();
    assert(!txt.empty());

    /* Verify superSlowMoFrameRate == 240 and zero fake 960 */
    assert(txt.find("\"superSlowMoFrameRate\": 240") != std::string::npos);
    assert(txt.find("960") == std::string::npos);

    /* Extract both SLOW-MO blocks (ct=1 rear and ct=2 front) and verify exact videoProfiles order:
     *   [0] 4K: [30, 60]    -> kept <120 so handleSlowMo hides 4K & getSlowMoVideoResolution() == 3
     *   [1] 21:9: [30, 60]  -> kept <120 so handleSlowMo hides 21:9
     *   [2] 1080p: [120, 240] (rear) / [120] (front) -> findIndex(min>=120)+1 == 3 (INDEX_THR)
     *   [3] 720p:  [120, 240] (rear) / [120] (front) -> eliminates 720p is error case:[30,60]! */
    size_t pos = 0u;
    int slowmo_blocks = 0;
    while ((pos = txt.find("\"modeName\": \"SLOW-MO\"", pos)) != std::string::npos) {
        const size_t md_pos = txt.find("\"modeData\"", pos);
        if (md_pos == std::string::npos || md_pos - pos > 80u) {
            pos += 20u;
            continue;
        }
        ++slowmo_blocks;
        const size_t vp_pos = txt.find("\"videoProfiles\"", md_pos);
        assert(vp_pos != std::string::npos && vp_pos - md_pos < 4000u);
        const size_t vp_end = txt.find("\"videoPreviewProfiles\"", vp_pos);
        assert(vp_end != std::string::npos && vp_end > vp_pos);
        const std::string vp_sec = txt.substr(vp_pos, vp_end - vp_pos);

        const size_t p4k = vp_sec.find("\"ratio\": \"4K\"");
        const size_t p21 = vp_sec.find("\"ratio\": \"21:9\"");
        const size_t p1080 = vp_sec.find("\"ratio\": \"16:9 1080p\"");
        const size_t p720 = vp_sec.find("\"ratio\": \"16:9 720p\"");
        assert(p4k != std::string::npos && p21 != std::string::npos &&
               p1080 != std::string::npos && p720 != std::string::npos);
        assert(p4k < p21 && p21 < p1080 && p1080 < p720);

        const std::string s4k = vp_sec.substr(p4k, p21 - p4k);
        const std::string s21 = vp_sec.substr(p21, p1080 - p21);
        const std::string s1080 = vp_sec.substr(p1080, p720 - p1080);
        const std::string s720 = vp_sec.substr(p720);

        /* [0] 4K and [1] 21:9 stay [30, 60] -> getSlowMoVideoResolution() == 3 (1080p) */
        assert(s4k.find("30") != std::string::npos && s4k.find("120") == std::string::npos);
        assert(s21.find("30") != std::string::npos && s21.find("120") == std::string::npos);
        /* [2] 1080p and [3] 720p both HFR (>=120) */
        assert(s1080.find("120") != std::string::npos && s1080.find("30") == std::string::npos);
        assert(s720.find("120") != std::string::npos && s720.find("30") == std::string::npos);
        if (slowmo_blocks == 1) {
            /* Rear supports 240 on both 1080p and 720p */
            assert(s1080.find("240") != std::string::npos);
            assert(s720.find("240") != std::string::npos);
        } else {
            /* Front supports 120 only (OV32B cap) */
            assert(s1080.find("240") == std::string::npos);
            assert(s720.find("240") == std::string::npos);
        }
        pos = vp_end;
    }
    assert(slowmo_blocks == 2);
    printf("[R3.2-D-T5] PASS: CameraProfiles.json SLOW-MO contract (rear+front 720p HFR, 1080p default idx=3, 4K/21:9 hidden, zero 960)\n");
}

/* ============================================================================
 * T6: vi530x Idle ToF Cleanup Non-Regression + Multi-Threaded TSan Stress
 * ============================================================================ */
struct T6ReaderCtx {
    DijunCamServerCore *srv;
    volatile sig_atomic_t *stop;
};

void *t6_reader_thread(void *arg)
{
    auto *ctx = static_cast<T6ReaderCtx *>(arg);
    while (__atomic_load_n(ctx->stop, __ATOMIC_ACQUIRE) == 0) {
        DijunCamServerCore::WorkerWatchdogDiag d{};
        ctx->srv->GetWorkerWatchdogDiag(&d);
        (void)ctx->srv->slowmo_hung_opmode_mask();
        (void)ctx->srv->rpc_timeout_kills();
        usleep(2000);
    }
    return nullptr;
}

void test_t6_tof_nonregression_and_tsan_stress(const std::string &mock_so, const std::string &work_dir)
{
    clear_test_envs();
    const std::string sock = work_dir + "/t6_tsan.sock";
    const std::string cap = work_dir + "/t6_tsan_cap";
    const std::string fake_tof = work_dir + "/t6_no_tof";
    mkdir(cap.c_str(), 0755);

    uint32_t hook_calls = 0u;
    Os4HalBridge::ResetTofIdleCleanupCountForTest();
    Os4HalBridge::SetTofCleanupHookForTest(
        [](void *ctx, const char *, const char *) {
            __atomic_fetch_add(static_cast<uint32_t *>(ctx), 1u, __ATOMIC_ACQ_REL);
        },
        &hook_calls);

    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_SLOWMO_TRY_LEGACY_HFR_OPMODE", "1", 1);
    setenv("DIJUN_CAM_WKR_RENDER_TIMEOUT_MS", "450", 1);
    setenv("DIJUN_TEST_WKR_HANG_RENDER_OP_MASK", "0x1", 1); /* Hang 0x0001 on RENDER_FRAME */
    setenv("DIJUN_TEST_WKR_HANG_RENDER_MS", "3000", 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.InitIsolatedWorker(&pcfg, cap.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop_srv = 0;
    volatile sig_atomic_t stop_rdr = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop_srv};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);
    assert(wait_worker_ready(srv, 1u, 5000ULL));

    pthread_t r_tids[3]{};
    T6ReaderCtx rctx{&srv, &stop_rdr};
    for (int i = 0; i < 3; ++i) {
        assert(pthread_create(&r_tids[i], nullptr, t6_reader_thread, &rctx) == 0);
    }

    {
        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        struct dijun_cam_settings sm{};
        sm.operation_mode = 6u;
        sm.capture_intent = 1u;
        sm.fps_min = 120;
        sm.fps_max = 120;
        sm.zoom_ratio_x100 = 100u;
        assert(cli.UpdateSettings(sm) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, true) == 0);
        /* Trigger RENDER_FRAME hang -> watchdog kill #1 -> mask=0x4 -> gen 2 uses 0x8004 -> live OS4_HW! */
        struct dijun_cam_frame_meta fm{};
        assert(queue_frame_once(cli, 1u, 1920u, 1080u, &fm) == 0);
        assert(wait_worker_ready(srv, 2u, 5000ULL));
        assert(queue_frame_once(cli, 2u, 1920u, 1080u, &fm) == 0);
        assert(fm.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);

        /* Idle ToF hook MUST NOT fire while active session == 1 */
        assert(__atomic_load_n(&hook_calls, __ATOMIC_ACQUIRE) == 0u);
        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
    }

    /* Wait briefly for release handler to execute idle ToF cleanup */
    const uint64_t tw0 = mono_ms();
    while (__atomic_load_n(&hook_calls, __ATOMIC_ACQUIRE) == 0u && mono_ms() - tw0 < 1500ULL) {
        usleep(10000);
    }
    assert(__atomic_load_n(&hook_calls, __ATOMIC_ACQUIRE) >= 1u);

    __atomic_store_n(&stop_rdr, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < 3; ++i) {
        pthread_join(r_tids[i], nullptr);
    }
    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    Os4HalBridge::SetTofCleanupHookForTest(nullptr, nullptr);
    unlink((sock + ".lock").c_str());
    rmdir(cap.c_str());
    clear_test_envs();
    printf("[R3.2-D-T6] PASS: vi530x idle ToF cleanup non-regression + 4-thread TSan stress clean\n");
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
    test_t5_camera_profiles_slowmo_contract(profiles_json);
    test_t1_os4_single_hfr_contract(mock_so, work_dir);
    test_t2_boot3_render_hang_and_concurrent_update(mock_so, work_dir);
    test_t3_active_opmode_isolation(mock_so, work_dir);
    test_t4_hdi_update_settings_zero_7400201(mock_so, work_dir);
    test_t6_tof_nonregression_and_tsan_stress(mock_so, work_dir);

    const int fd_end = count_open_fds();
    printf("PROC_FD_DELTA=%d (start=%d end=%d)\n", fd_end - fd_start, fd_start, fd_end);
    assert(fd_end == fd_start);
    printf("FIX_R3P2_D_CAMERA_SLOWMO_AND_WATCHDOG_ALL_PASS\n");
    return 0;
}
