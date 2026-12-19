/* SPDX-License-Identifier: Apache-2.0
 * ============================================================================
 * test_fix_r3p1_f1_camera_slowmo_watchdog_tof.cpp
 *
 * Comprehensive Host & Adversarial Test Suite for Batch P1 / R3.1-F1:
 *   - #10-A: WorkerRpc timeout watchdog (CONFIGURE/STOP_STREAM 1x timeout,
 *            UPDATE_SET 2x consecutive timeout, half-dead POLLHUP recovery,
 *            SIGKILL + waitpid reap, respawn backoff anti-loop) &
 *            HandleUpdateSettings fatal-transport short-circuit (<3000ms).
 *   - #10-B: Cross-worker boot-volatile slowmo_hung_opmode_mask ladder
 *            (fresh boot still tries 0x800D -> hung -> 0x8004 -> hung -> 0,
 *            PHOTO unaffected) on both rear (device/0) and front (device/1).
 *   - #10-C: Metadata elimination of {30,60} from mode=6 (SLOW_MOTION) and
 *            mode=13 (HIGH_FRAME_RATE), retaining {30,60} in VIDEO (mode=2),
 *            strict < 58,000 B ability budget across 6 sensors + custom sizes.
 *   - #13-A: Laser ToF vi530x idle cleanup strictly at active==0 across normal
 *            Release, Configure/Stop failure, abnormal client disconnect,
 *            watchdog SIGKILL, multi-session A_SHARE (both release orders),
 *            Route B handover, server shutdown post-reap, plus FIFO/symlink
 *            rejection & conditional chip_enable "1"->"0" reset.
 *   - T8:    Multi-threaded TSan stress across watchdog diag / reprobe /
 *            client RPC / respawn + strict process fd_delta == 0.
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
#include <fcntl.h>
#include <fstream>
#include <map>
#include <pthread.h>
#include <set>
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

namespace {

using namespace OHOS::Camera;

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

std::string read_text_file(const std::string &path)
{
    std::ifstream ifs(path);
    if (!ifs.is_open()) return {};
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

void write_text_file(const std::string &path, const std::string &content)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    if (!content.empty()) {
        ssize_t n = write(fd, content.data(), content.size());
        assert(n == static_cast<ssize_t>(content.size()));
    }
    close(fd);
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

void wait_socket_ready(const std::string &sock_path, uint64_t max_ms)
{
    const uint64_t t0 = mono_ms();
    while (mono_ms() - t0 < max_ms) {
        struct stat st{};
        if (lstat(sock_path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) {
            return;
        }
        usleep(5000);
    }
    assert(false && "server socket did not appear in time");
}

bool wait_worker_ready(DijunCamServerCore &srv, uint32_t min_gen, uint64_t max_ms,
                       DijunCamServerCore::WorkerWatchdogDiag *out_diag = nullptr)
{
    const uint64_t t0 = mono_ms();
    DijunCamServerCore::WorkerWatchdogDiag d{};
    while (mono_ms() - t0 < max_ms) {
        srv.GetWorkerWatchdogDiag(&d);
        if (d.worker_state == 2 && d.worker_pid > 1 && d.generation >= min_gen) {
            if (out_diag) *out_diag = d;
            return true;
        }
        usleep(10000);
    }
    if (out_diag) *out_diag = d;
    return false;
}

void assert_pid_dead_and_reaped(pid_t pid)
{
    assert(pid > 1);
    const uint64_t t0 = mono_ms();
    while (mono_ms() - t0 < 1000ULL) {
        if (kill(pid, 0) != 0 && errno == ESRCH) {
            return;
        }
        usleep(5000);
    }
    fprintf(stderr, "ERROR: pid %d still exists (zombie or alive)\n", static_cast<int>(pid));
    assert(false && "worker pid was not reaped");
}

void clear_test_envs()
{
    unsetenv("DIJUN_CAM_WKR_CFG_TIMEOUT_MS");
    unsetenv("DIJUN_CAM_WKR_UPDATE_TIMEOUT_MS");
    unsetenv("DIJUN_CAM_WKR_STOP_TIMEOUT_MS");
    unsetenv("DIJUN_CAM_RPC_WD_WINDOW_MS");
    unsetenv("DIJUN_CAM_RPC_WD_BASE_BACKOFF_MS");
    unsetenv("DIJUN_MOCK_HANG_CFG_OP_MASK");
    unsetenv("DIJUN_MOCK_HANG_CFG_MS");
    unsetenv("DIJUN_MOCK_CFG_OP_LOG_PATH");
    unsetenv("DIJUN_TEST_WKR_HANG_UPDATE_MS");
    unsetenv("DIJUN_TEST_WKR_HANG_UPDATE_ONCE_FILE");
    unsetenv("DIJUN_TEST_WKR_DROP_SOCK_ON_UPDATE");
    unsetenv("DIJUN_TEST_WKR_HANG_STOP_MS");
    unsetenv("DIJUN_TOF_CLEANUP_DEV_PATH");
    unsetenv("DIJUN_TOF_INPUT_SYSFS_DIR");
    unsetenv("DIJUN_SLOWMO_HUNG_OPMODE_MASK");
}

uint32_t queue_frame_expect_nonblack(DijunCamClientSession &cli, uint32_t seq, uint32_t w, uint32_t h)
{
    const uint32_t fsz = w * h * 3u / 2u;
    int mfd = create_memfd_sized("r3p1_f", fsz);
    int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(efd >= 0);
    int out_fd = -1, rel_fd = -1;
    struct dijun_cam_frame_meta meta{};
    int rc = cli.QueueFrameZeroCopy(seq, w, h, fsz, mfd, efd, &out_fd, &rel_fd, &meta, w);
    close(efd);
    close(mfd);
    if (rel_fd >= 0) close(rel_fd);
    assert(rc == 0);
    assert(out_fd >= 0);
    void *p = mmap(nullptr, 2048u, PROT_READ, MAP_SHARED, out_fd, 0);
    assert(p != MAP_FAILED);
    const auto *b = static_cast<const uint8_t *>(p);
    bool non_black = false;
    for (size_t i = 0; i < 2048u; ++i) {
        if (b[i] != 0u && b[i] != 16u && b[i] != 128u) {
            non_black = true;
            break;
        }
    }
    munmap(p, 2048u);
    close(out_fd);
    assert(non_black);
    return meta.hal_backend;
}

/* ============================================================================
 * T1: Real 2800ms CONFIGURE hang -> HandleUpdateSettings short-circuits <3000ms
 *     (never stacks 1500ms UPDATE_SET -> 4300ms), SIGKILL + waitpid + gen++,
 *     clean respawn, and immediate PHOTO recovery (zero sticky blackscreen).
 * ============================================================================ */
void test_t1_configure_hang_2800ms_shortcircuit_and_photo_recovery(
    const std::string &mock_so, const std::string &work_dir)
{
    clear_test_envs();
    const std::string sock = work_dir + "/t1.sock";
    const std::string cap = work_dir + "/t1_cap";
    const std::string fake_tof = work_dir + "/t1_no_tof";
    mkdir(cap.c_str(), 0755);

    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_MOCK_HANG_CFG_OP_MASK", "0x1", 1); /* Hang 0x800D */
    setenv("DIJUN_MOCK_HANG_CFG_MS", "5000", 1);     /* Exceeds 2800ms default timeout */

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

    DijunCamServerCore::WorkerWatchdogDiag d0{};
    assert(wait_worker_ready(srv, 1u, 5000ULL, &d0));
    const pid_t pid0 = static_cast<pid_t>(d0.worker_pid);
    const uint32_t gen0 = d0.generation;

    {
        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        /* Step 1: Move active_sensor_id from 0 -> 2 (ultra-wide 0.6x) in PHOTO mode */
        struct dijun_cam_settings st{};
        st.operation_mode = 1u; /* PHOTO */
        st.capture_intent = 1u;
        st.fps_min = 15;
        st.fps_max = 30;
        st.zoom_ratio_x100 = 60u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 4096u, 3072u, true) == 0);

        /* Step 2: Switch to SLOW-MO 120fps + zoom=100 (triggers RouteZoomAndConfigureLocked ->
         * WorkerRpc(CONFIGURE, 2800ms) inside HandleUpdateSettings on sensor 0 with opMode=0x800D!). */
        st.operation_mode = 6u; /* SLOW_MOTION */
        st.capture_intent = 3u;
        st.fps_min = 120;
        st.fps_max = 120;
        st.zoom_ratio_x100 = 100u;

        const uint64_t t0 = mono_ms();
        const int urc = cli.UpdateSettings(st);
        const uint64_t elapsed_ms = mono_ms() - t0;

        printf("[T1-DEBUG] HandleUpdateSettings(SLOW-MO 0x800D hang) rc=%d elapsed_ms=%llu\n",
               urc, static_cast<unsigned long long>(elapsed_ms));
        assert(urc == -ETIMEDOUT);
        /* Strictly < 3000ms client timeout (proves NO stacked 1500ms UPDATE_SET -> 4300ms!) */
        assert(elapsed_ms >= 2300ULL && elapsed_ms < 3000ULL);

        assert_pid_dead_and_reaped(pid0);
        assert(srv.rpc_timeout_kills() == 1u);
        assert((srv.slowmo_hung_opmode_mask() & Os4HalBridge::kSlowmoHungBit0x0001) != 0u);

        /* Wait for respawned clean worker (gen > gen0, new pid) */
        DijunCamServerCore::WorkerWatchdogDiag d1{};
        assert(wait_worker_ready(srv, gen0 + 1u, 5000ULL, &d1));
        assert(d1.worker_pid != static_cast<int32_t>(pid0));
        assert(d1.rpc_timeout_kills == 1u);
        assert(d1.slowmo_hung_opmode_mask == Os4HalBridge::kSlowmoHungBit0x0001);

        /* Step 3: Immediately reopen PHOTO (mode=1) -> must succeed fast with real OS4_HW frame */
        struct dijun_cam_settings photo{};
        photo.operation_mode = 1u;
        photo.capture_intent = 1u;
        photo.fps_min = 15;
        photo.fps_max = 30;
        photo.zoom_ratio_x100 = 100u;
        const uint64_t tp0 = mono_ms();
        assert(cli.UpdateSettings(photo) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 4096u, 3072u, true) == 0);
        const uint64_t photo_ms = mono_ms() - tp0;
        assert(photo_ms < 1000ULL);
        assert(queue_frame_expect_nonblack(cli, 1u, 1920u, 1080u) == DIJUN_CAM_BACKEND_OS4_HW);

        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    unlink((sock + ".lock").c_str());
    rmdir(cap.c_str());
    clear_test_envs();
    printf("[R3P1-F1-T1] PASS: 2800ms CONFIGURE hang short-circuited (<3000ms), SIGKILL+reap, gen++, PHOTO instant recovery\n");
}

/* ============================================================================
 * T2: UPDATE_SET single timeout does NOT kill worker & resets on success;
 *     2 consecutive UPDATE_SET timeouts trigger watchdog;
 *     half-dead POLLHUP worker (drops sock while alive) is reaped & respawned.
 * ============================================================================ */
void test_t2_update_set_threshold_and_halfdead_hup(
    const std::string &mock_so, const std::string &work_dir)
{
    clear_test_envs();
    const std::string sock = work_dir + "/t2.sock";
    const std::string cap = work_dir + "/t2_cap";
    const std::string once_file = work_dir + "/t2_once.flag";
    const std::string fake_tof = work_dir + "/t2_no_tof";
    mkdir(cap.c_str(), 0755);
    unlink(once_file.c_str());

    /* Subcase 2A: Single UPDATE_SET timeout does NOT kill; next success resets streak to 0 */
    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_CAM_WKR_UPDATE_TIMEOUT_MS", "160", 1);
    setenv("DIJUN_TEST_WKR_HANG_UPDATE_MS", "320", 1);
    setenv("DIJUN_TEST_WKR_HANG_UPDATE_ONCE_FILE", once_file.c_str(), 1);

    {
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

        DijunCamServerCore::WorkerWatchdogDiag d0{};
        assert(wait_worker_ready(srv, 1u, 5000ULL, &d0));

        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        struct dijun_cam_settings st{};
        st.operation_mode = 1u;
        st.capture_intent = 1u;
        st.fps_min = 15;
        st.fps_max = 30;
        st.zoom_ratio_x100 = 100u;

        /* 1st UPDATE_SET times out -> MUST NOT kill worker! */
        assert(cli.UpdateSettings(st) == -ETIMEDOUT);
        DijunCamServerCore::WorkerWatchdogDiag d_mid{};
        srv.GetWorkerWatchdogDiag(&d_mid);
        assert(d_mid.rpc_timeout_kills == 0u);
        assert(d_mid.worker_pid == d0.worker_pid);
        assert(d_mid.generation == d0.generation);
        assert(d_mid.worker_consec_timeouts == 1u);

        /* Wait for worker's 320ms delay to finish, then send 2nd UPDATE_SET (succeeds, resets streak) */
        usleep(260000);
        assert(cli.UpdateSettings(st) == 0);
        DijunCamServerCore::WorkerWatchdogDiag d_ok{};
        srv.GetWorkerWatchdogDiag(&d_ok);
        assert(d_ok.rpc_timeout_kills == 0u);
        assert(d_ok.worker_pid == d0.worker_pid);
        assert(d_ok.worker_consec_timeouts == 0u);

        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
        __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
        pthread_join(tid, nullptr);
        unlink((sock + ".lock").c_str());
    }
    unlink(once_file.c_str());

    /* Subcase 2B: 2 consecutive UPDATE_SET timeouts trigger watchdog SIGKILL + respawn */
    clear_test_envs();
    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_CAM_WKR_UPDATE_TIMEOUT_MS", "150", 1);
    setenv("DIJUN_TEST_WKR_HANG_UPDATE_MS", "2500", 1);
    {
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

        DijunCamServerCore::WorkerWatchdogDiag d0{};
        assert(wait_worker_ready(srv, 1u, 5000ULL, &d0));

        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        struct dijun_cam_settings st{};
        st.operation_mode = 1u;
        st.capture_intent = 1u;
        st.fps_min = 15;
        st.fps_max = 30;
        st.zoom_ratio_x100 = 100u;

        assert(cli.UpdateSettings(st) == -ETIMEDOUT);
        assert(srv.rpc_timeout_kills() == 0u);

        assert(cli.UpdateSettings(st) == -ETIMEDOUT);
        assert_pid_dead_and_reaped(static_cast<pid_t>(d0.worker_pid));
        assert(srv.rpc_timeout_kills() == 1u);
        assert(srv.slowmo_hung_opmode_mask() == 0u); /* UPDATE_SET hang must NOT poison slowmo mask */

        DijunCamServerCore::WorkerWatchdogDiag d1{};
        assert(wait_worker_ready(srv, d0.generation + 1u, 5000ULL, &d1));
        assert(d1.worker_pid != d0.worker_pid);

        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
        __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
        pthread_join(tid, nullptr);
        unlink((sock + ".lock").c_str());
    }

    /* Subcase 2C (R2-F4): Half-dead worker closes IPC sock while staying alive -> must reap & respawn */
    clear_test_envs();
    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_TEST_WKR_DROP_SOCK_ON_UPDATE", "1", 1);
    {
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

        DijunCamServerCore::WorkerWatchdogDiag d0{};
        assert(wait_worker_ready(srv, 1u, 5000ULL, &d0));

        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        struct dijun_cam_settings st{};
        st.operation_mode = 1u;
        st.capture_intent = 1u;
        st.fps_min = 15;
        st.fps_max = 30;
        st.zoom_ratio_x100 = 100u;

        int urc = cli.UpdateSettings(st);
        assert(urc == -ECONNRESET || urc == -EPIPE || urc == -ENOTCONN);
        assert_pid_dead_and_reaped(static_cast<pid_t>(d0.worker_pid));
        assert(srv.rpc_timeout_kills() == 1u);
        assert(srv.slowmo_hung_opmode_mask() == 0u);

        DijunCamServerCore::WorkerWatchdogDiag d1{};
        assert(wait_worker_ready(srv, d0.generation + 1u, 5000ULL, &d1));
        assert(d1.worker_pid != d0.worker_pid);

        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
        __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
        pthread_join(tid, nullptr);
        unlink((sock + ".lock").c_str());
    }

    rmdir(cap.c_str());
    clear_test_envs();
    printf("[R3P1-F1-T2] PASS: UPDATE_SET 1x no-kill + success reset + 2x kill + half-dead POLLHUP recovery\n");
}

/* ============================================================================
 * T3: STOP_STREAM single timeout immediately triggers watchdog SIGKILL + respawn.
 * ============================================================================ */
void test_t3_stop_stream_single_timeout_watchdog(
    const std::string &mock_so, const std::string &work_dir)
{
    clear_test_envs();
    const std::string sock = work_dir + "/t3.sock";
    const std::string cap = work_dir + "/t3_cap";
    const std::string fake_tof = work_dir + "/t3_no_tof";
    mkdir(cap.c_str(), 0755);

    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_CAM_WKR_STOP_TIMEOUT_MS", "160", 1);
    setenv("DIJUN_TEST_WKR_HANG_STOP_MS", "3000", 1);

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

    DijunCamServerCore::WorkerWatchdogDiag d0{};
    assert(wait_worker_ready(srv, 1u, 5000ULL, &d0));

    {
        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 4096u, 3072u, true) == 0);

        /* ReleaseSession invokes ResetSessionLocked -> WorkerRpc(STOP_STREAM) -> hangs -> 1x kill! */
        const uint64_t t0 = mono_ms();
        assert(cli.ReleaseSession() == 0);
        const uint64_t rel_ms = mono_ms() - t0;
        assert(rel_ms >= 120ULL && rel_ms < 1500ULL);

        assert_pid_dead_and_reaped(static_cast<pid_t>(d0.worker_pid));
        assert(srv.rpc_timeout_kills() == 1u);

        DijunCamServerCore::WorkerWatchdogDiag d1{};
        assert(wait_worker_ready(srv, d0.generation + 1u, 5000ULL, &d1));
        assert(d1.worker_pid != d0.worker_pid);
        cli.Disconnect();
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    unlink((sock + ".lock").c_str());
    rmdir(cap.c_str());
    clear_test_envs();
    printf("[R3P1-F1-T3] PASS: STOP_STREAM single timeout triggered watchdog SIGKILL + waitpid + respawn\n");
}

/* ============================================================================
 * T4: Respawn rate-limit & exponential backoff防死循环 + TickWatchdog recovery.
 * ============================================================================ */
void test_t4_respawn_backoff_anti_loop(
    const std::string &mock_so, const std::string &work_dir)
{
    clear_test_envs();
    const std::string sock = work_dir + "/t4.sock";
    const std::string cap = work_dir + "/t4_cap";
    const std::string fake_tof = work_dir + "/t4_no_tof";
    mkdir(cap.c_str(), 0755);

    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_CAM_WKR_CFG_TIMEOUT_MS", "120", 1);
    setenv("DIJUN_CAM_RPC_WD_WINDOW_MS", "5000", 1);
    setenv("DIJUN_CAM_RPC_WD_BASE_BACKOFF_MS", "350", 1);
    setenv("DIJUN_MOCK_HANG_CFG_OP_MASK", "0x8", 1); /* Hang ALL opModes including PHOTO */
    setenv("DIJUN_MOCK_HANG_CFG_MS", "4000", 1);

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

    DijunCamServerCore::WorkerWatchdogDiag d0{};
    assert(wait_worker_ready(srv, 1u, 5000ULL, &d0));

    {
        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        /* 1st PHOTO hang -> allowed immediate respawn (respawns_in_window 0->1) */
        assert(cli.ConfigureStreams(1920u, 1080u, 4096u, 3072u, true) == -ETIMEDOUT);
        assert_pid_dead_and_reaped(static_cast<pid_t>(d0.worker_pid));
        DijunCamServerCore::WorkerWatchdogDiag d1{};
        assert(wait_worker_ready(srv, d0.generation + 1u, 5000ULL, &d1));

        /* 2nd PHOTO hang within window (mask_advanced == false) -> MUST defer via backoff! */
        assert(cli.ConfigureStreams(1920u, 1080u, 4096u, 3072u, true) == -ETIMEDOUT);
        assert_pid_dead_and_reaped(static_cast<pid_t>(d1.worker_pid));
        DijunCamServerCore::WorkerWatchdogDiag d2{};
        srv.GetWorkerWatchdogDiag(&d2);
        assert(d2.rpc_timeout_kills == 2u);
        assert(d2.worker_state == 3);
        assert(d2.worker_pid == 0);
        assert(d2.generation == d1.generation); /* NOT respawned immediately! */
        assert(strcmp(d2.reason, "rpc_timeout_backoff") == 0);

        /* During backoff window, EnumCameras / TryRequestOnDemandReprobe must NOT spawn storm */
        struct dijun_cam_enum_resp eresp{};
        assert(cli.EnumCameras(&eresp) == 0);
        assert(!srv.TryRequestOnDemandReprobe(DijunCamServerCore::ReprobeTrigger::kClientEnum));
        DijunCamServerCore::WorkerWatchdogDiag d2b{};
        srv.GetWorkerWatchdogDiag(&d2b);
        assert(d2b.generation == d1.generation);

        /* After backoff expires (~350ms), TickWatchdog automatically respawns clean worker */
        DijunCamServerCore::WorkerWatchdogDiag d3{};
        assert(wait_worker_ready(srv, d1.generation + 1u, 3000ULL, &d3));
        assert(d3.worker_pid > 1);

        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    unlink((sock + ".lock").c_str());
    rmdir(cap.c_str());
    clear_test_envs();
    printf("[R3P1-F1-T4] PASS: respawn backoff anti-loop defers repeat hangs & resumes cleanly after backoff\n");
}

/* ============================================================================
 * T5: Cross-worker slowmo_hung_opmode_mask ladder (0x800D -> 0x8004 -> 0)
 *     for both rear (device/0) and front (device/1); fresh boot ALWAYS tries
 *     0x800D first; PHOTO remains unaffected.
 * ============================================================================ */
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

void run_slowmo_ladder_for_camera(
    const std::string &mock_so,
    const std::string &work_dir,
    const char *tag,
    const char *cam_id_str,
    uint32_t sensor_id,
    int32_t fps_target)
{
    clear_test_envs();
    const std::string sock = work_dir + "/t5_" + tag + ".sock";
    const std::string cap = work_dir + "/t5_" + tag + "_cap";
    const std::string oplog = work_dir + "/t5_" + tag + "_ops.log";
    const std::string fake_tof = work_dir + "/t5_no_tof";
    mkdir(cap.c_str(), 0755);
    unlink(oplog.c_str());

    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_CAM_WKR_CFG_TIMEOUT_MS", "180", 1);
    setenv("DIJUN_MOCK_HANG_CFG_OP_MASK", "0x3", 1); /* Both 0x800D and 0x8004 hard-hang; 0 succeeds */
    setenv("DIJUN_MOCK_HANG_CFG_MS", "3000", 1);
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
    pthread_t tid = 0;
    assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);

    DijunCamServerCore::WorkerWatchdogDiag d1{};
    assert(wait_worker_ready(srv, 1u, 5000ULL, &d1));
    assert(d1.slowmo_hung_opmode_mask == 0u);

    {
        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, cam_id_str, sensor_id, &acq) == 0);

        struct dijun_cam_settings st{};
        st.operation_mode = 6u; /* SLOW_MOTION */
        st.capture_intent = 3u;
        st.fps_min = fps_target;
        st.fps_max = fps_target;
        st.zoom_ratio_x100 = 100u;
        assert(cli.UpdateSettings(st) == 0);

        /* Attempt 1 (fresh boot): MUST try 0x0001 first -> hangs -> watchdog kills pid1 & sets mask=0x4 */
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, true) == -ETIMEDOUT);
        assert_pid_dead_and_reaped(static_cast<pid_t>(d1.worker_pid));
        assert(srv.slowmo_hung_opmode_mask() == Os4HalBridge::kSlowmoHungBit0x0001);

        DijunCamServerCore::WorkerWatchdogDiag d2{};
        assert(wait_worker_ready(srv, d1.generation + 1u, 5000ULL, &d2));
        assert(d2.worker_pid != d1.worker_pid);

        /* Attempt 2 (gen 2): MUST skip 0x0001 and start at 0x8004 -> hangs -> watchdog kills pid2 & sets mask=0x6 */
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, true) == -ETIMEDOUT);
        assert_pid_dead_and_reaped(static_cast<pid_t>(d2.worker_pid));
        assert(srv.slowmo_hung_opmode_mask() ==
               (Os4HalBridge::kSlowmoHungBit0x0001 | Os4HalBridge::kSlowmoHungBit0x8004));

        DijunCamServerCore::WorkerWatchdogDiag d3{};
        assert(wait_worker_ready(srv, d2.generation + 1u, 5000ULL, &d3));
        assert(d3.worker_pid != d2.worker_pid);

        /* Attempt 3 (gen 3): MUST skip 0x0001 & 0x8004 and succeed with opMode=0 + live OS4_HW frame! */
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, true) == 0);
        assert(queue_frame_expect_nonblack(cli, 1u, 1920u, 1080u) == DIJUN_CAM_BACKEND_OS4_HW);

        /* PHOTO mode remains completely unaffected by slowmo_hung_opmode_mask */
        struct dijun_cam_settings photo{};
        photo.operation_mode = 1u;
        photo.capture_intent = 1u;
        photo.fps_min = 15;
        photo.fps_max = 30;
        photo.zoom_ratio_x100 = 100u;
        assert(cli.UpdateSettings(photo) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 4096u, 3072u, true) == 0);
        assert(queue_frame_expect_nonblack(cli, 2u, 1920u, 1080u) == DIJUN_CAM_BACKEND_OS4_HW);

        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();

        /* Verify exact cross-worker opMode sequence logged by mock librcam */
        auto rows = parse_op_log(oplog);
        bool saw_p1_0001 = false, saw_p2_0001 = false, saw_p2_8004 = false;
        bool saw_p3_0001 = false, saw_p3_8004 = false, saw_p3_0 = false;
        for (const auto &r : rows) {
            if (r.pid == d1.worker_pid && r.op_mode == 0x0001u) saw_p1_0001 = true;
            if (r.pid == d2.worker_pid && r.op_mode == 0x0001u) saw_p2_0001 = true;
            if (r.pid == d2.worker_pid && r.op_mode == 0x8004u) saw_p2_8004 = true;
            if (r.pid == d3.worker_pid && r.op_mode == 0x0001u) saw_p3_0001 = true;
            if (r.pid == d3.worker_pid && r.op_mode == 0x8004u) saw_p3_8004 = true;
            if (r.pid == d3.worker_pid && r.op_mode == 0u) saw_p3_0 = true;
        }
        assert(saw_p1_0001);
        assert(!saw_p2_0001 && saw_p2_8004);
        assert(!saw_p3_0001 && !saw_p3_8004 && saw_p3_0);
    }

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    unlink((sock + ".lock").c_str());
    unlink(oplog.c_str());
    rmdir(cap.c_str());
    clear_test_envs();
}

void test_t5_cross_worker_slowmo_ladder(const std::string &mock_so, const std::string &work_dir)
{
    run_slowmo_ladder_for_camera(mock_so, work_dir, "rear", "device/0", 0u, 240);
    run_slowmo_ladder_for_camera(mock_so, work_dir, "front", "device/1", 1u, 120);
    printf("[R3P1-F1-T5] PASS: cross-worker 0x800D -> 0x8004 -> 0 ladder verified on rear (240fps) & front (120fps) + PHOTO clean\n");
}

/* ============================================================================
 * T6: Metadata #10-C audit: ZERO {30,60} anywhere in mode=6 or mode=13 across
 *     all 6 sensors + custom sizes, legal HFR pairs intact, VIDEO(2) keeps
 *     {30,60}, ability size < 58,000 B.
 * ============================================================================ */
struct dijun_cam_sensor_desc mk_sensor(uint32_t sid)
{
    struct dijun_cam_sensor_desc d{};
    d.sensor_id = sid;
    d.preview_width = 1920u;
    d.preview_height = 1080u;
    if (sid == 1u || sid == 5u) {
        d.facing = DIJUN_CAM_FACING_FRONT;
        d.orientation = 270;
        d.active_width = 3264u;
        d.active_height = 2448u;
    } else if (sid == 2u) {
        d.facing = DIJUN_CAM_FACING_BACK;
        d.orientation = 90;
        d.active_width = 4080u;
        d.active_height = 3072u;
    } else {
        d.facing = DIJUN_CAM_FACING_BACK;
        d.orientation = 90;
        d.active_width = 4096u;
        d.active_height = 3072u;
        d.flash_available = (sid == 0u) ? 1u : 0u;
    }
    return d;
}

void check_extend_cfgs_no_30_60_in_slowmo(const std::vector<int32_t> &v, bool is_front)
{
    size_t pos = 0u;
    bool saw_mode6 = false, saw_mode13 = false, saw_video_30_60 = false;
    std::set<std::pair<int32_t, int32_t>> mode6_1080_fps, mode13_1080_fps;
    while (pos < v.size()) {
        const int32_t mode = v[pos++];
        if (mode == 6) saw_mode6 = true;
        if (mode == 13) saw_mode13 = true;
        while (pos < v.size() && v[pos] != -1) {
            const int32_t stype = v[pos++];
            while (pos < v.size() && v[pos] != -1) {
                size_t dend = pos;
                while (dend < v.size() && v[dend] != -1) ++dend;
                assert(dend - pos >= 6u);
                const int32_t w = v[pos + 1u];
                const int32_t h = v[pos + 2u];
                const int32_t fmin = v[pos + 4u];
                const int32_t fmax = v[pos + 5u];
                if (mode == 6 || mode == 13) {
                    /* ZERO {30, 60} allowed anywhere in SLOW_MOTION(6) or HIGH_FRAME_RATE(13)! */
                    assert(!(fmin == 30 && fmax == 60));
                    if (stype == 1 && w == 1920 && h == 1080) {
                        if (mode == 6) mode6_1080_fps.insert({fmin, fmax});
                        if (mode == 13) mode13_1080_fps.insert({fmin, fmax});
                    }
                }
                if (mode == 2 && stype == 1 && w == 1920 && h == 1080 && fmin == 30 && fmax == 60) {
                    saw_video_30_60 = true;
                }
                pos = dend + 1u;
            }
            assert(pos < v.size() && v[pos] == -1);
            ++pos;
        }
        assert(pos < v.size() && v[pos] == -1);
        ++pos;
    }
    assert(saw_mode6 && saw_mode13 && saw_video_30_60);
    const std::set<std::pair<int32_t, int32_t>> expected_rear = {
        {30, 120}, {120, 120}, {30, 240}, {60, 240}, {120, 240}, {240, 240}};
    const std::set<std::pair<int32_t, int32_t>> expected_front = {
        {30, 120}, {120, 120}};
    assert(mode6_1080_fps == (is_front ? expected_front : expected_rear));
    assert(mode13_1080_fps == (is_front ? expected_front : expected_rear));
}

void test_t6_metadata_no_30_60_and_budget()
{
    for (uint32_t sid = 0u; sid < 6u; ++sid) {
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(mk_sensor(sid), blob);
        assert(blob.size() < OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);
        std::vector<OHOS::Camera::MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(blob, ents));
        const auto *ext = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS);
        assert(ext != nullptr && ext->data_type == OHOS_META_TYPE_INT32);
        std::vector<int32_t> vals(ext->count);
        memcpy(vals.data(), ext->raw.data(), vals.size() * sizeof(int32_t));
        check_extend_cfgs_no_30_60_in_slowmo(vals, (sid == 1u || sid == 5u));
    }
    /* Custom non-standard preview & active sizes still stay strictly < 58,000 B */
    auto d_custom_prev = mk_sensor(0u);
    d_custom_prev.preview_width = 1600u;
    d_custom_prev.preview_height = 1200u;
    std::vector<uint8_t> bp, ba;
    OhosMetadataCodec::BuildCameraAbility(d_custom_prev, bp);
    assert(bp.size() < OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);

    auto d_custom_act = mk_sensor(0u);
    d_custom_act.active_width = 4080u;
    d_custom_act.active_height = 3072u;
    OhosMetadataCodec::BuildCameraAbility(d_custom_act, ba);
    assert(ba.size() < OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);

    printf("[R3P1-F1-T6] PASS: zero {30,60} in mode 6/13 across 6/6 sensors, VIDEO(2) keeps {30,60}, custom_prev=%zu custom_act=%zu < 58000 B\n",
           bp.size(), ba.size());
}

/* ============================================================================
 * T7: Laser ToF vi530x idle cleanup (#13-A) security, sysfs chip_enable reset,
 *     single/multi-session concurrency (both orders), abnormal close, Route B
 *     handover, and server shutdown post-reap.
 * ============================================================================ */
struct TofHookLog {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::string> reasons;
    void Record(const char *reason)
    {
        pthread_mutex_lock(&mu);
        reasons.emplace_back(reason ? reason : "");
        pthread_mutex_unlock(&mu);
    }
    size_t Count()
    {
        pthread_mutex_lock(&mu);
        size_t n = reasons.size();
        pthread_mutex_unlock(&mu);
        return n;
    }
    bool HasReason(const char *r)
    {
        pthread_mutex_lock(&mu);
        bool found = false;
        for (const auto &s : reasons) {
            if (s == r) {
                found = true;
                break;
            }
        }
        pthread_mutex_unlock(&mu);
        return found;
    }
    void Clear()
    {
        pthread_mutex_lock(&mu);
        reasons.clear();
        pthread_mutex_unlock(&mu);
    }
};

void tof_test_hook_cb(void *ctx, const char *reason, const char * /*dev_path*/)
{
    auto *log = static_cast<TofHookLog *>(ctx);
    if (log) log->Record(reason);
}

void test_t7_tof_vi530x_idle_cleanup(const std::string &mock_so, const std::string &work_dir)
{
    clear_test_envs();
    TofHookLog hlog;
    Os4HalBridge::SetTofCleanupHookForTest(tof_test_hook_cb, &hlog);
    Os4HalBridge::ResetTofIdleCleanupCountForTest();

    /* 7A: Reject regular file (-ENODEV), symlink (-ELOOP), and FIFO (-ENODEV non-blocking) */
    const std::string reg_f = work_dir + "/t7_reg";
    const std::string sym_f = work_dir + "/t7_sym";
    const std::string fifo_f = work_dir + "/t7_fifo";
    write_text_file(reg_f, "x");
    unlink(sym_f.c_str());
    assert(symlink(reg_f.c_str(), sym_f.c_str()) == 0);
    unlink(fifo_f.c_str());
    assert(mkfifo(fifo_f.c_str(), 0600) == 0);

    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", reg_f.c_str(), 1);
    assert(Os4HalBridge::EnsureVi530xTofPoweredOffIdle("test_reg") == -ENODEV);
    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", sym_f.c_str(), 1);
    assert(Os4HalBridge::EnsureVi530xTofPoweredOffIdle("test_sym") == -ELOOP);
    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fifo_f.c_str(), 1);
    const uint64_t tf0 = mono_ms();
    assert(Os4HalBridge::EnsureVi530xTofPoweredOffIdle("test_fifo") == -ENODEV);
    assert(mono_ms() - tf0 < 200ULL); /* Must NEVER block on FIFO! */

    /* 7B: Sysfs chip_enable conditional reset: "1\n" -> "0\n", "0\n" untouched */
    const std::string fake_sys = work_dir + "/t7_sys_input";
    const std::string fake_in7 = fake_sys + "/input7";
    mkdir(fake_sys.c_str(), 0755);
    mkdir(fake_in7.c_str(), 0755);
    write_text_file(fake_in7 + "/name", "vi530x\n");
    write_text_file(fake_in7 + "/chip_enable", "1\n");
    setenv("DIJUN_TOF_INPUT_SYSFS_DIR", fake_sys.c_str(), 1);
    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", reg_f.c_str(), 1);
    (void)Os4HalBridge::EnsureVi530xTofPoweredOffIdle("test_sysfs_on");
    assert(read_text_file(fake_in7 + "/chip_enable") == "0\n");

    /* When chip_enable is already "0\n", read-only file must NOT fail or be modified */
    assert(chmod((fake_in7 + "/chip_enable").c_str(), 0444) == 0);
    (void)Os4HalBridge::EnsureVi530xTofPoweredOffIdle("test_sysfs_already_off");
    assert(read_text_file(fake_in7 + "/chip_enable") == "0\n");
    assert(chmod((fake_in7 + "/chip_enable").c_str(), 0644) == 0);

    /* 7C..7G: Live isolated server lifecycle tests */
    clear_test_envs();
    hlog.Clear();
    Os4HalBridge::ResetTofIdleCleanupCountForTest();
    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", reg_f.c_str(), 1);
    setenv("DIJUN_TOF_INPUT_SYSFS_DIR", fake_sys.c_str(), 1);

    const std::string sock = work_dir + "/t7.sock";
    const std::string cap = work_dir + "/t7_cap";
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

    /* 7C: Normal Acquire -> Configure -> Release */
    {
        write_text_file(fake_in7 + "/chip_enable", "1\n");
        DijunCamClientSession c1;
        assert(c1.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(c1.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
        assert(c1.ConfigureStreams(1920u, 1080u, 4096u, 3072u, true) == 0);
        assert(hlog.Count() == 0u);
        assert(c1.ReleaseSession() == 0);
        assert(hlog.Count() == 1u);
        assert(read_text_file(fake_in7 + "/chip_enable") == "0\n");
        c1.Disconnect();
    }

    /* 7D: Abnormal client death (Disconnect without Release) triggers ToF cleanup */
    {
        write_text_file(fake_in7 + "/chip_enable", "1\n");
        const size_t before = hlog.Count();
        DijunCamClientSession c1;
        assert(c1.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(c1.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);
        assert(c1.ConfigureStreams(1920u, 1080u, 4096u, 3072u, true) == 0);
        c1.Disconnect(); /* Abrupt close -> OnClientClosed -> ResetSessionLocked -> active==0 */
        const uint64_t tw = mono_ms();
        while (mono_ms() - tw < 1000ULL && hlog.Count() == before) {
            usleep(5000);
        }
        assert(hlog.Count() == before + 1u);
        assert(read_text_file(fake_in7 + "/chip_enable") == "0\n");
    }

    /* 7E-1: Multi-session (owner + A_SHARE): owner exits FIRST -> NO cleanup; share exits -> cleanup! */
    {
        write_text_file(fake_in7 + "/chip_enable", "1\n");
        const size_t before = hlog.Count();
        DijunCamClientSession owner, share;
        assert(owner.Connect(sock.c_str()) == 0);
        assert(share.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq1{}, acq2{};
        assert(owner.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq1) == 0);
        assert(share.AcquireSession(DIJUN_CAM_ROUTE_A_SHARE, "device/0", 0u, &acq2) == 0);
        assert(srv.camera_active_refcount() == 2u);

        assert(owner.ReleaseSession() == 0);
        usleep(30000);
        assert(srv.camera_active_refcount() == 1u);
        assert(hlog.Count() == before); /* MUST NOT power off ToF while A_SHARE is still active! */
        assert(read_text_file(fake_in7 + "/chip_enable") == "1\n");

        assert(share.ReleaseSession() == 0);
        assert(srv.camera_active_refcount() == 0u);
        assert(hlog.Count() == before + 1u);
        assert(read_text_file(fake_in7 + "/chip_enable") == "0\n");
        owner.Disconnect();
        share.Disconnect();
    }

    /* 7E-2: Multi-session reverse order (A_SHARE exits FIRST -> NO cleanup; owner exits -> cleanup!) */
    {
        write_text_file(fake_in7 + "/chip_enable", "1\n");
        const size_t before = hlog.Count();
        DijunCamClientSession owner, share;
        assert(owner.Connect(sock.c_str()) == 0);
        assert(share.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq1{}, acq2{};
        assert(owner.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq1) == 0);
        assert(share.AcquireSession(DIJUN_CAM_ROUTE_A_SHARE, "device/0", 0u, &acq2) == 0);

        assert(share.ReleaseSession() == 0);
        usleep(30000);
        assert(srv.camera_active_refcount() == 1u);
        assert(hlog.Count() == before);
        assert(read_text_file(fake_in7 + "/chip_enable") == "1\n");

        assert(owner.ReleaseSession() == 0);
        assert(srv.camera_active_refcount() == 0u);
        assert(hlog.Count() == before + 1u);
        assert(read_text_file(fake_in7 + "/chip_enable") == "0\n");
        owner.Disconnect();
        share.Disconnect();
    }

    /* 7F: Route B preemption handover keeps refcount >= 1 (zero spurious ToF off during handover) */
    {
        write_text_file(fake_in7 + "/chip_enable", "1\n");
        const size_t before = hlog.Count();
        DijunCamClientSession route_a, route_b;
        assert(route_a.Connect(sock.c_str()) == 0);
        assert(route_b.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp aa{}, ab{};
        assert(route_a.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aa) == 0);
        assert(route_b.AcquireSession(DIJUN_CAM_ROUTE_ANCO_B, "device/0", 0u, &ab) == 0);
        assert(srv.camera_active_refcount() == 1u);
        assert(hlog.Count() == before); /* Handover MUST NOT fire ToF idle cleanup! */
        assert(read_text_file(fake_in7 + "/chip_enable") == "1\n");

        assert(route_b.ReleaseSession() == 0);
        assert(srv.camera_active_refcount() == 0u);
        assert(hlog.Count() == before + 1u);
        assert(read_text_file(fake_in7 + "/chip_enable") == "0\n");
        route_a.Disconnect();
        route_b.Disconnect();
    }

    /* 7G: Server shutdown runs post-worker-reap ToF cleanup */
    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    assert(hlog.HasReason("server_shutdown_post_worker_reap"));

    Os4HalBridge::SetTofCleanupHookForTest(nullptr, nullptr);
    unlink((sock + ".lock").c_str());
    unlink((fake_in7 + "/name").c_str());
    unlink((fake_in7 + "/chip_enable").c_str());
    rmdir(fake_in7.c_str());
    rmdir(fake_sys.c_str());
    unlink(reg_f.c_str());
    unlink(sym_f.c_str());
    unlink(fifo_f.c_str());
    rmdir(cap.c_str());
    clear_test_envs();
    printf("[R3P1-F1-T7] PASS: vi530x ToF idle cleanup security + sysfs + abnormal/multi-session/handover/shutdown verified\n");
}

/* ============================================================================
 * T8: Multi-threaded TSan stress across GetWorkerWatchdogDiag, Reprobe,
 *     watchdog getters, and live client RPC + watchdog respawn.
 * ============================================================================ */
struct T8ReaderCtx {
    DijunCamServerCore *srv;
    volatile sig_atomic_t *done;
};

void *t8_diag_reader_thread(void *arg)
{
    auto *ctx = static_cast<T8ReaderCtx *>(arg);
    while (!__atomic_load_n(ctx->done, __ATOMIC_ACQUIRE)) {
        DijunCamServerCore::WorkerWatchdogDiag d{};
        ctx->srv->GetWorkerWatchdogDiag(&d);
        (void)ctx->srv->slowmo_hung_opmode_mask();
        (void)ctx->srv->rpc_timeout_kills();
        (void)ctx->srv->tof_idle_cleanup_count();
        (void)ctx->srv->TryRequestOnDemandReprobe(DijunCamServerCore::ReprobeTrigger::kPeriodicTick);
        usleep(2000);
    }
    return nullptr;
}

void test_t8_concurrent_watchdog_tsan_stress(const std::string &mock_so, const std::string &work_dir)
{
    clear_test_envs();
    const std::string sock = work_dir + "/t8.sock";
    const std::string cap = work_dir + "/t8_cap";
    const std::string fake_tof = work_dir + "/t8_no_tof";
    mkdir(cap.c_str(), 0755);

    setenv("DIJUN_TOF_CLEANUP_DEV_PATH", fake_tof.c_str(), 1);
    setenv("DIJUN_CAM_WKR_CFG_TIMEOUT_MS", "150", 1);
    setenv("DIJUN_MOCK_HANG_CFG_OP_MASK", "0x1", 1);
    setenv("DIJUN_MOCK_HANG_CFG_MS", "3000", 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.InitIsolatedWorker(&pcfg, cap.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop_srv = 0;
    volatile sig_atomic_t stop_readers = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop_srv};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);
    assert(wait_worker_ready(srv, 1u, 5000ULL));

    pthread_t r_tids[3]{};
    T8ReaderCtx rctx{&srv, &stop_readers};
    for (int i = 0; i < 3; ++i) {
        assert(pthread_create(&r_tids[i], nullptr, t8_diag_reader_thread, &rctx) == 0);
    }

    {
        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        struct dijun_cam_acquire_resp acq{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

        struct dijun_cam_settings sm{};
        sm.operation_mode = 6u;
        sm.capture_intent = 3u;
        sm.fps_min = 120;
        sm.fps_max = 120;
        sm.zoom_ratio_x100 = 100u;
        assert(cli.UpdateSettings(sm) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, true) == -ETIMEDOUT);

        assert(wait_worker_ready(srv, 2u, 5000ULL));
        assert(cli.ConfigureStreams(1920u, 1080u, 1920u, 1080u, true) == 0);
        assert(queue_frame_expect_nonblack(cli, 1u, 1920u, 1080u) == DIJUN_CAM_BACKEND_OS4_HW);
        assert(cli.ReleaseSession() == 0);
        cli.Disconnect();
    }

    __atomic_store_n(&stop_readers, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < 3; ++i) {
        pthread_join(r_tids[i], nullptr);
    }
    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    unlink((sock + ".lock").c_str());
    rmdir(cap.c_str());
    clear_test_envs();
    printf("[R3P1-F1-T8] PASS: multi-threaded TSan stress across watchdog diag, reprobe, kill & respawn\n");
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

    const std::string diag_log = work_dir + "/diag.log";
    const std::string host_log = work_dir + "/host.log";
    const std::string active_state = work_dir + "/camera_active.state";
    setenv("DIJUN_CAM_DIAG_LOG", diag_log.c_str(), 1);
    setenv("DIJUN_CAM_HOST_LOG", host_log.c_str(), 1);
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);
    signal(SIGPIPE, SIG_IGN);

    const int fd_start = count_open_fds();
    test_t6_metadata_no_30_60_and_budget();
    test_t1_configure_hang_2800ms_shortcircuit_and_photo_recovery(mock_so, work_dir);
    test_t2_update_set_threshold_and_halfdead_hup(mock_so, work_dir);
    test_t3_stop_stream_single_timeout_watchdog(mock_so, work_dir);
    test_t4_respawn_backoff_anti_loop(mock_so, work_dir);
    test_t5_cross_worker_slowmo_ladder(mock_so, work_dir);
    test_t7_tof_vi530x_idle_cleanup(mock_so, work_dir);
    test_t8_concurrent_watchdog_tsan_stress(mock_so, work_dir);

    const int fd_end = count_open_fds();
    printf("PROC_FD_DELTA=%d (start=%d end=%d)\n", fd_end - fd_start, fd_start, fd_end);
    assert(fd_end == fd_start);
    printf("FIX_R3P1_F1_CAMERA_SLOWMO_WATCHDOG_TOF_ALL_PASS\n");
    return 0;
}
