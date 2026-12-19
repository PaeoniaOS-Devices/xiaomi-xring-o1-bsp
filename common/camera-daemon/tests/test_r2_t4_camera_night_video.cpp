/* SPDX-License-Identifier: Apache-2.0 */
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
#include <time.h>
#include <unistd.h>

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "cam_client_session.h"
#include "cam_server_core.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "ohos_metadata_codec.h"
#include "os4_hal_bridge.h"

#include "dijun_camera_daemon.cpp"

namespace {

struct MockR2T4StatsView {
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

typedef void (*MockGetR2T4StatsFn)(MockR2T4StatsView *);
typedef void (*MockResetR2T4StatsFn)(void);

int count_open_fds()
{
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) return -1;
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dp)) != nullptr) {
        if (de->d_name[0] != '.') ++cnt;
    }
    closedir(dp);
    return cnt;
}

uint64_t mono_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

int create_memfd_sized(const char *name, size_t sz)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    assert(fd >= 0);
    assert(ftruncate(fd, static_cast<off_t>(sz)) == 0);
    return fd;
}

int qframe_sync(
    DijunCamClientSession &cli,
    uint32_t fn,
    uint32_t w,
    uint32_t h,
    uint32_t sz,
    int dmabuf_fd,
    int *out_fd,
    int *rel_fd,
    struct dijun_cam_frame_meta *meta,
    uint32_t stride)
{
    int acq = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(acq >= 0);
    int rc = cli.QueueFrameZeroCopy(fn, w, h, sz, dmabuf_fd, acq, out_fd, rel_fd, meta, stride);
    close(acq);
    return rc;
}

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

struct MockHandlePair {
    void *dl;
    MockGetR2T4StatsFn get_stats;
    MockResetR2T4StatsFn reset_stats;
};

MockHandlePair open_mock_stats(const char *mock_so)
{
    MockHandlePair p{};
    p.dl = dlopen(mock_so, RTLD_NOW | RTLD_LOCAL);
    assert(p.dl != nullptr);
    p.get_stats = reinterpret_cast<MockGetR2T4StatsFn>(dlsym(p.dl, "dijun_mock_get_r2t4_stats"));
    p.reset_stats = reinterpret_cast<MockResetR2T4StatsFn>(dlsym(p.dl, "dijun_mock_reset_r2t4_stats"));
    assert(p.get_stats != nullptr && p.reset_stats != nullptr);
    return p;
}

/* ============================================================================
 * T1: Real OS4 10-bit P010 (fmt=54, overrideFormat=0) Video & Cinema Contract
 * ============================================================================ */
void test_t1_p010_override_zero_contract(const char *mock_so, const std::string &work_dir)
{
    setenv("DIJUN_MOCK_P010_OVERRIDE_ZERO", "1", 1);
    setenv("DIJUN_MOCK_TRAP_CONCURRENT_OPEN", "1", 1);
    unsetenv("DIJUN_MOCK_TEARDOWN_DELAY_MS");
    unsetenv("DIJUN_CAM_TEARDOWN_TIMEOUT_MS");
    unsetenv("DIJUN_CAM_TEARDOWN_BARRIER_MS");

    MockHandlePair mh = open_mock_stats(mock_so);
    mh.reset_stats();

    const std::string sock = work_dir + "/r2t4_t1.sock";
    const std::string diag = work_dir + "/r2t4_t1_diag.log";
    const std::string xrisp = work_dir + "/xrisp_t1";
    const std::string fw = work_dir + "/isp_fw_t1";
    {
        int f1 = open(xrisp.c_str(), O_CREAT | O_RDWR, 0600);
        assert(f1 >= 0);
        close(f1);
        int f2 = open(fw.c_str(), O_CREAT | O_RDWR, 0600);
        assert(f2 >= 0);
        close(f2);
    }

    setenv("DIJUN_CAM_DIAG_LOG", diag.c_str(), 1);
    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg cfg{};
    cfg.enable_hw_probe = 1u;
    cfg.provider_so_path = mock_so;
    cfg.mapper_so_path = mock_so;
    cfg.xrisp_dev_path = xrisp.c_str();
    cfg.isp_fw_path = fw.c_str();
    cfg.skip_fork_preflight = 1u;
    srv.Init(&cfg, work_dir.c_str());
    assert(srv.hal_status().backend == DIJUN_CAM_BACKEND_OS4_HW);

    volatile sig_atomic_t stop_srv = 0;
    ServerCtx sctx{&srv, sock.c_str(), &stop_srv};
    pthread_t stid = 0;
    assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
    usleep(15000);

    DijunCamClientSession cli;
    assert(cli.Connect(sock.c_str()) == 0);

    struct dijun_cam_acquire_resp acq{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &acq) == 0);

    /* Case 1a: Rear VIDEO (ohos=2) 1920x1080 10-bit P010 HLG10 */
    {
        struct dijun_cam_settings st{};
        st.ae_mode = 1u;
        st.af_mode = 3u;
        st.awb_mode = 1u;
        st.capture_intent = 3u;
        st.fps_min = 30;
        st.fps_max = 30;
        st.jpeg_quality = 90u;
        st.operation_mode = OHOS::Camera::OHOS_OP_MODE_VIDEO;
        st.hdr_vivid_enable = 1u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 4096u, 3072u, true, DIJUN_CAM_WIRE_FMT_P010) == 0);

        const uint32_t w = 1920u, h = 1080u;
        const uint32_t stride = dijun_cam_align256(w * 2u);
        const uint32_t sz = stride * h * 3u / 2u;
        int mfd = create_memfd_sized("t1_p010_1080", sz);

        uint16_t f1_y0 = 0u, f2_y0 = 0u;
        for (uint32_t f = 1u; f <= 3u; ++f) {
            int out_fd = -1, rel_fd = -1;
            struct dijun_cam_frame_meta meta{};
            assert(qframe_sync(cli, f, w, h, sz, mfd, &out_fd, &rel_fd, &meta, stride) == 0);
            if (rel_fd >= 0) close(rel_fd);
            if (out_fd >= 0) close(out_fd);
            assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
            assert(meta.hdr_vivid_p010 == 1u);

            void *mp = mmap(nullptr, sz, PROT_READ, MAP_SHARED, mfd, 0);
            assert(mp != MAP_FAILED);
            const auto *y16 = static_cast<const uint16_t *>(mp);
            uint32_t nz = 0u;
            for (uint32_t x = 0u; x < 64u; ++x) {
                assert((y16[x] & 0x3Fu) == 0u); /* Authentic 10-bit MSB-aligned [15:6] P010 */
                if (y16[x] != 0u) ++nz;
            }
            assert(nz == 64u);
            if (f == 1u) f1_y0 = y16[0];
            if (f == 2u) f2_y0 = y16[0];
            const auto *uv16 = reinterpret_cast<const uint16_t *>(
                static_cast<const uint8_t *>(mp) + static_cast<size_t>(stride) * h);
            assert((uv16[0] & 0x3Fu) == 0u && (uv16[1] & 0x3Fu) == 0u);
            assert((uv16[0] >> 6) >= 350u && (uv16[0] >> 6) <= 680u);
            munmap(mp, sz);
        }
        assert(f1_y0 != f2_y0); /* Frame-to-frame pixel progression */
        close(mfd);

        struct dijun_os4_hw_diag d = srv.hal_bridge().hw_diag();
        assert(d.hw_override_format == 54u);
    }

    /* Case 1b: Rear CINEMA_VIDEO (ohos=24) 2400x1352 non-256-aligned width P010 */
    {
        struct dijun_cam_settings st{};
        st.ae_mode = 1u;
        st.af_mode = 3u;
        st.awb_mode = 1u;
        st.capture_intent = 3u;
        st.fps_min = 30;
        st.fps_max = 30;
        st.jpeg_quality = 90u;
        st.operation_mode = OHOS::Camera::OHOS_OP_MODE_CINEMA_VIDEO;
        st.hdr_vivid_enable = 1u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(2400u, 1352u, 4096u, 3072u, true, DIJUN_CAM_WIRE_FMT_P010) == 0);

        const uint32_t w = 2400u, h = 1352u;
        const uint32_t stride = dijun_cam_align256(w * 2u); /* 4864 bytes */
        const uint32_t sz = stride * h * 3u / 2u;
        int mfd = create_memfd_sized("t1_p010_2400", sz);
        for (uint32_t f = 4u; f <= 6u; ++f) {
            int out_fd = -1, rel_fd = -1;
            struct dijun_cam_frame_meta meta{};
            assert(qframe_sync(cli, f, w, h, sz, mfd, &out_fd, &rel_fd, &meta, stride) == 0);
            if (rel_fd >= 0) close(rel_fd);
            if (out_fd >= 0) close(out_fd);
            assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
            assert(meta.hdr_vivid_p010 == 1u);
        }
        close(mfd);
    }

    /* Case 1c: Switch back to 8-bit PHOTO (ohos=1) and verify zero stalls */
    {
        struct dijun_cam_settings st{};
        st.ae_mode = 1u;
        st.af_mode = 3u;
        st.awb_mode = 1u;
        st.capture_intent = 1u;
        st.fps_min = 15;
        st.fps_max = 30;
        st.jpeg_quality = 90u;
        st.operation_mode = OHOS::Camera::OHOS_OP_MODE_CAPTURE;
        st.hdr_vivid_enable = 0u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1440u, 1080u, 4096u, 3072u, true, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        const uint32_t w = 1440u, h = 1080u;
        const uint32_t stride = dijun_cam_align256(w);
        const uint32_t sz = stride * h * 3u / 2u;
        int mfd = create_memfd_sized("t1_nv12", sz);
        int out_fd = -1, rel_fd = -1;
        struct dijun_cam_frame_meta meta{};
        assert(qframe_sync(cli, 7u, w, h, sz, mfd, &out_fd, &rel_fd, &meta, stride) == 0);
        if (rel_fd >= 0) close(rel_fd);
        if (out_fd >= 0) close(out_fd);
        assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        assert(meta.hdr_vivid_p010 == 0u);
        close(mfd);
    }

    /* Case 1d: Front camera (device/1) must stay 8-bit NV12 even if P010 requested */
    {
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &acq) == 0);
        struct dijun_cam_settings st{};
        st.ae_mode = 1u;
        st.af_mode = 3u;
        st.awb_mode = 1u;
        st.capture_intent = 3u;
        st.fps_min = 30;
        st.fps_max = 30;
        st.jpeg_quality = 90u;
        st.operation_mode = OHOS::Camera::OHOS_OP_MODE_VIDEO;
        st.hdr_vivid_enable = 1u;
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(1920u, 1080u, 3264u, 2448u, true, DIJUN_CAM_WIRE_FMT_P010) == 0);
        const uint32_t w = 1920u, h = 1080u;
        const uint32_t stride = dijun_cam_align256(w);
        const uint32_t sz = stride * h * 3u / 2u;
        int mfd = create_memfd_sized("t1_front", sz);
        int out_fd = -1, rel_fd = -1;
        struct dijun_cam_frame_meta meta{};
        assert(qframe_sync(cli, 8u, w, h, sz, mfd, &out_fd, &rel_fd, &meta, stride) == 0);
        if (rel_fd >= 0) close(rel_fd);
        if (out_fd >= 0) close(out_fd);
        assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        assert(meta.hdr_vivid_p010 == 0u);
        close(mfd);
    }

    assert(cli.ReleaseSession(0) == 0);
    cli.Disconnect();

    MockR2T4StatsView stv{};
    mh.get_stats(&stv);
    assert(stv.p010_override_zero_cfgs >= 2u);
    assert(stv.p010_valid_buf_reqs >= 6u);
    assert(stv.p010_mismatch_stalls == 0u);
    assert(stv.concurrent_open_collisions == 0u);

    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(stid, nullptr);
    dlclose(mh.dl);
    unlink(sock.c_str());
    unlink(diag.c_str());
    unlink(xrisp.c_str());
    unlink(fw.c_str());
    printf("[R2T4-T1] PASS: P010 overrideFormat=0 real 10-bit contract (1080p+2400x1352+NV12+Front): cfgs=%u valid_reqs=%u stalls=%u collisions=%u\n",
           stv.p010_override_zero_cfgs, stv.p010_valid_buf_reqs, stv.p010_mismatch_stalls, stv.concurrent_open_collisions);
}

/* ============================================================================
 * T2: Graceful Teardown (120ms > old 45ms) & Anti-RCam::EdrImpl Barrier
 * ============================================================================ */
void test_t2_teardown_barrier_and_edr_protection(const char *mock_so, const std::string &work_dir)
{
    setenv("DIJUN_MOCK_P010_OVERRIDE_ZERO", "1", 1);
    setenv("DIJUN_MOCK_TRAP_CONCURRENT_OPEN", "1", 1);
    unsetenv("DIJUN_CAM_TEARDOWN_TIMEOUT_MS");
    unsetenv("DIJUN_CAM_TEARDOWN_BARRIER_MS");

    MockHandlePair mh = open_mock_stats(mock_so);
    mh.reset_stats();

    const std::string diag = work_dir + "/r2t4_t2_diag.log";
    const std::string xrisp = work_dir + "/xrisp_t2";
    const std::string fw = work_dir + "/isp_fw_t2";
    {
        int f1 = open(xrisp.c_str(), O_CREAT | O_RDWR, 0600);
        assert(f1 >= 0);
        close(f1);
        int f2 = open(fw.c_str(), O_CREAT | O_RDWR, 0600);
        assert(f2 >= 0);
        close(f2);
    }

    setenv("DIJUN_CAM_DIAG_LOG", diag.c_str(), 1);
    Os4HalBridge br;
    struct dijun_os4_probe_cfg cfg{};
    cfg.enable_hw_probe = 1u;
    cfg.provider_so_path = mock_so;
    cfg.mapper_so_path = mock_so;
    cfg.xrisp_dev_path = xrisp.c_str();
    cfg.isp_fw_path = fw.c_str();
    cfg.skip_fork_preflight = 1u;
    br.Init(&cfg);
    assert(br.status_snapshot().backend == DIJUN_CAM_BACKEND_OS4_HW);

    /* T2a: Real OS4 flush/close takes 120ms (would have tripped old 45ms timeout every time!) */
    setenv("DIJUN_MOCK_TEARDOWN_DELAY_MS", "120", 1);
    const uint32_t w = 640u, h = 480u;
    const uint32_t stride_nv12 = dijun_cam_align256(w);
    const uint32_t sz_nv12 = stride_nv12 * h * 3u / 2u;
    const uint32_t stride_p010 = dijun_cam_align256(w * 2u);
    const uint32_t sz_p010 = stride_p010 * h * 3u / 2u;
    std::vector<uint8_t> buf(sz_p010, 0u);

    const uint32_t modes_seq[4] = {
        OHOS::Camera::OHOS_OP_MODE_VIDEO,
        OHOS::Camera::OHOS_OP_MODE_CAPTURE,
        OHOS::Camera::OHOS_OP_MODE_NIGHT,
        OHOS::Camera::OHOS_OP_MODE_PORTRAIT,
    };
    for (int i = 0; i < 4; ++i) {
        const bool is_vid = (modes_seq[i] == OHOS::Camera::OHOS_OP_MODE_VIDEO);
        struct dijun_cam_settings st{};
        st.ae_mode = 1u;
        st.af_mode = 3u;
        st.awb_mode = 1u;
        st.capture_intent = is_vid ? 3u : 1u;
        st.fps_min = 30;
        st.fps_max = 30;
        st.operation_mode = modes_seq[i];
        st.hdr_vivid_enable = is_vid ? 1u : 0u;
        br.Update3ASettings(st);
        assert(br.ConfigureStream(0u, w, h, 4096u, 3072u) == 0);

        struct dijun_isp_render_params fp{};
        fp.sensor_id = 0u;
        fp.width = w;
        fp.height = h;
        fp.stride = is_vid ? stride_p010 : stride_nv12;
        fp.frame_number = static_cast<uint32_t>(i + 1);
        fp.want_p010 = is_vid ? 1u : 0u;
        assert(br.RenderOrCaptureFrame(&fp, buf.data(), is_vid ? sz_p010 : sz_nv12, -1) == 0);
        br.StopStream();
    }

    struct dijun_os4_hw_diag d2a = br.hw_diag();
    MockR2T4StatsView s2a{};
    mh.get_stats(&s2a);
    assert(d2a.hw_teardown_timeouts == 0u);
    assert(s2a.concurrent_open_collisions == 0u);
    assert(s2a.active_sessions_peak == 1u);

    /* T2b: Truly wedged flush (340ms > 60ms timeout) -> barrier fails closed (-EBUSY) with 0 collisions,
     * detached Close() still sees live private_handle_t + valid dmabuf_fd (0 UAF / 0 EBADF),
     * then cleanly reopens once detached teardown completes! */
    setenv("DIJUN_CAM_TEARDOWN_TIMEOUT_MS", "60", 1);
    setenv("DIJUN_CAM_TEARDOWN_BARRIER_MS", "50", 1);
    setenv("DIJUN_MOCK_TEARDOWN_DELAY_MS", "340", 1);
    setenv("DIJUN_MOCK_VERIFY_BUF_ALIVE_ON_CLOSE", "1", 1);

    struct dijun_cam_settings st0{};
    st0.ae_mode = 1u;
    st0.af_mode = 3u;
    st0.awb_mode = 1u;
    st0.capture_intent = 1u;
    st0.fps_min = 15;
    st0.fps_max = 30;
    st0.operation_mode = OHOS::Camera::OHOS_OP_MODE_CAPTURE;
    br.Update3ASettings(st0);
    assert(br.ConfigureStream(0u, w, h, 4096u, 3072u) == 0);
    {
        struct dijun_isp_render_params fp{};
        fp.sensor_id = 0u;
        fp.width = w;
        fp.height = h;
        fp.stride = stride_nv12;
        fp.frame_number = 10u;
        assert(br.RenderOrCaptureFrame(&fp, buf.data(), sz_nv12, -1) == 0);
    }

    const uint64_t t0 = mono_ms();
    br.StopStream();
    const uint64_t stop_dt = mono_ms() - t0;
    assert(stop_dt < 220ULL);
    assert(br.hw_diag().hw_teardown_timeouts == 1u);

    /* Immediately attempt reopen while 280ms flush is STILL running -> MUST fail closed -EBUSY! */
    const uint64_t t_reopen0 = mono_ms();
    assert(br.ConfigureStream(0u, w, h, 4096u, 3072u) == 0);
    const uint64_t t_reopen_dt = mono_ms() - t_reopen0;
    {
        struct dijun_os4_hw_diag db = br.hw_diag();
        assert(db.stream_configured == 0u);
        assert(db.last_hw_error == -EBUSY);
        assert(strcmp(db.last_stage, "teardown_barrier_busy") == 0);
        assert(t_reopen_dt < 180ULL);
    }
    /* Physical sensor change into a wedged sensor MUST fail closed on -EBUSY without double-waiting
     * the teardown barrier (no 35ms settle + second barrier retry)!
     * Keep env immutable while detached worker is live (zero TSan environ race):
     * cam=1 stop takes 60ms timeout + cam=0 single 50ms barrier = ~110ms (<170ms),
     * whereas double-retry would take 60 + 50 + 35 + 50 = 195ms+. */
    assert(br.ConfigureStream(1u, w, h, 3264u, 2448u) == 0);
    assert(br.hw_diag().stream_configured == 1u);
    {
        const uint64_t t_sw0 = mono_ms();
        assert(br.ConfigureStream(0u, w, h, 4096u, 3072u) == 0);
        const uint64_t t_sw_dt = mono_ms() - t_sw0;
        assert(br.hw_diag().stream_configured == 0u);
        assert(br.hw_diag().last_hw_error == -EBUSY);
        assert(t_sw_dt < 175ULL);
    }
    /* Rendering a frame while wedged must NOT trigger concurrent open or thrash recovery */
    {
        struct dijun_isp_render_params fp{};
        fp.sensor_id = 0u;
        fp.width = w;
        fp.height = h;
        fp.stride = stride_nv12;
        fp.frame_number = 100u;
        int wrc = br.RenderOrCaptureFrame(&fp, buf.data(), sz_nv12, -1);
        assert(wrc > 0);
    }
    mh.get_stats(&s2a);
    assert(s2a.concurrent_open_collisions == 0u);

    /* Wait for BOTH detached 340ms teardowns (cam=0 & cam=1) to finish completely before touching env */
    usleep(450000);
    unsetenv("DIJUN_MOCK_TEARDOWN_DELAY_MS");
    unsetenv("DIJUN_MOCK_VERIFY_BUF_ALIVE_ON_CLOSE");
    unsetenv("DIJUN_CAM_TEARDOWN_TIMEOUT_MS");
    unsetenv("DIJUN_CAM_TEARDOWN_BARRIER_MS");
    assert(br.ConfigureStream(0u, w, h, 4096u, 3072u) == 0);
    assert(br.hw_diag().stream_configured == 1u);
    {
        struct dijun_isp_render_params fp{};
        fp.sensor_id = 0u;
        fp.width = w;
        fp.height = h;
        fp.stride = stride_nv12;
        fp.frame_number = 11u;
        assert(br.RenderOrCaptureFrame(&fp, buf.data(), sz_nv12, -1) == 0);
    }
    br.StopStream();
    br.Shutdown();

    MockR2T4StatsView s2b{};
    mh.get_stats(&s2b);
    assert(s2b.concurrent_open_collisions == 0u);
    assert(s2b.active_sessions_peak == 1u);
    assert(s2b.close_buf_alive_checks >= 1u);
    assert(s2b.close_buf_alive_failures == 0u);
    dlclose(mh.dl);
    unlink(diag.c_str());
    unlink(xrisp.c_str());
    unlink(fw.c_str());
    printf("[R2T4-T2] PASS: 120ms healthy teardown (0 timeouts) + wedged 280ms barrier fail-closed (-EBUSY) + clean recovery (0 collisions)\n");
}

/* ============================================================================
 * T3: NIGHT Mode Metadata, Stream Commit, Zero Invalid Result Tags & Profiles
 * ============================================================================ */
void test_t3_night_mode_metadata_and_streams(const char *mock_so, const std::string &work_dir)
{
    using namespace OHOS::Camera;

    /* T3a: Verify metadata ability tags on all 6 sensors + control decode + clean capture result */
    for (uint32_t sid = 0u; sid < 6u; ++sid) {
        struct dijun_cam_sensor_desc desc{};
        desc.sensor_id = sid;
        desc.facing = (sid == 1u || sid == 5u) ? DIJUN_CAM_FACING_FRONT : DIJUN_CAM_FACING_BACK;
        desc.orientation = (desc.facing == DIJUN_CAM_FACING_FRONT) ? 270 : 90;
        desc.active_width = 4096u;
        desc.active_height = 3072u;
        desc.preview_width = 1920u;
        desc.preview_height = 1080u;
        desc.flash_available = (desc.facing == DIJUN_CAM_FACING_BACK) ? 1u : 0u;

        std::vector<uint8_t> ablob;
        OhosMetadataCodec::BuildCameraAbility(desc, ablob);
        assert(!ablob.empty() && ablob.size() <= OhosMetadataCodec::kCameraAbilityMaxBytes);

        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(ablob, ents));

        /* 0x20000033 supportedNightSubModes: [mode=4, spec=0, subModes..., -1, -1] */
        const MetaEntry *nsm = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_NIGHT_SUB_MODES);
        assert(nsm && nsm->data_type == OHOS_META_TYPE_INT32);
        std::vector<int32_t> nsm_vals(nsm->count);
        memcpy(nsm_vals.data(), nsm->raw.data(), nsm->count * 4u);
        const bool is_front = (desc.facing == DIJUN_CAM_FACING_FRONT);
        if (is_front) {
            assert(nsm_vals.size() == 5u);
            assert(nsm_vals[0] == 4 && nsm_vals[1] == 0 && nsm_vals[2] == 0 &&
                   nsm_vals[3] == -1 && nsm_vals[4] == -1);
        } else {
            assert(nsm_vals.size() == 7u);
            assert(nsm_vals[0] == 4 && nsm_vals[1] == 0 &&
                   nsm_vals[2] == 0 && nsm_vals[3] == 1 && nsm_vals[4] == 2 &&
                   nsm_vals[5] == -1 && nsm_vals[6] == -1);
        }

        /* 0x0000000f nightModeSupportedExposureTime: spec-search [mode=4, spec=0, ms..., -1, -1] */
        const MetaEntry *net = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_NIGHT_MODE_SUPPORTED_EXPOSURE_TIME);
        assert(net && net->data_type == OHOS_META_TYPE_INT32 && net->count == 11u);
        int32_t net_vals[11]{};
        memcpy(net_vals, net->raw.data(), sizeof(net_vals));
        assert(net_vals[0] == 4 && net_vals[1] == 0 &&
               net_vals[2] == 0 && net_vals[3] == 1000 && net_vals[8] == 30000 &&
               net_vals[9] == -1 && net_vals[10] == -1);
        for (int k = 2; k <= 8; ++k) {
            assert(net_vals[k] >= 0);
        }

        /* 0x2000003e availableProfileLevel: present (enables isSupportSpecSearch_) with 4x -1 tail */
        const MetaEntry *pl = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_PROFILE_LEVEL);
        assert(pl && pl->data_type == OHOS_META_TYPE_INT32 && pl->count >= 16u);
        {
            std::vector<int32_t> plv(pl->count);
            memcpy(plv.data(), pl->raw.data(), pl->count * 4u);
            assert(plv[pl->count - 4u] == -1 && plv[pl->count - 3u] == -1 &&
                   plv[pl->count - 2u] == -1 && plv[pl->count - 1u] == -1);
        }

        /* 0x20000043 availableConfigurations: all 20 modes, incl. NIGHT(4) -> 7 spec-search tags + -1,-1 */
        const MetaEntry *ac = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_CONFIGURATIONS);
        assert(ac && ac->data_type == OHOS_META_TYPE_INT32 && ac->count >= 20u * 9u);
        {
            std::vector<int32_t> acv(ac->count);
            memcpy(acv.data(), ac->raw.data(), ac->count * 4u);
            assert(acv[acv.size() - 2u] == -1 && acv[acv.size() - 1u] == -1);
            bool saw_night_cfg = false;
            size_t mode_cnt = 0u;
            size_t p = 0u;
            while (p + 1u < acv.size()) {
                size_t q = p;
                while (q + 1u < acv.size() && !(acv[q] == -1 && acv[q + 1u] == -1)) ++q;
                assert(q + 1u < acv.size());
                assert(q >= p + 3u && acv[p + 1u] == 0);
                if (acv[p] == 4) {
                    bool has_nsm = false, has_net = false, has_xm = false, has_zm = false, has_cs = false, has_fl = false, has_mc = false;
                    for (size_t k = p + 2u; k < q; ++k) {
                        if (acv[k] == static_cast<int32_t>(OHOS_ABILITY_NIGHT_SUB_MODES)) has_nsm = true;
                        if (acv[k] == static_cast<int32_t>(OHOS_ABILITY_NIGHT_MODE_SUPPORTED_EXPOSURE_TIME)) has_net = true;
                        if (acv[k] == static_cast<int32_t>(OHOS_ABILITY_SCENE_COLOR_STYLES)) has_xm = true;
                        if (acv[k] == static_cast<int32_t>(OHOS_ABILITY_SCENE_ZOOM_CAP)) has_zm = true;
                        if (acv[k] == static_cast<int32_t>(OHOS_ABILITY_AVAILABLE_COLOR_SPACES)) has_cs = true;
                        if (acv[k] == static_cast<int32_t>(OHOS_ABILITY_SCENE_FLASH_SUPPORTIVE_MODES)) has_fl = true;
                        if (acv[k] == static_cast<int32_t>(OHOS_ABILITY_SCENE_MACRO_CAP)) has_mc = true;
                    }
                    assert(has_nsm && has_net && has_xm && has_zm && has_cs && has_fl && has_mc);
                    saw_night_cfg = true;
                }
                ++mode_cnt;
                p = q + 2u;
            }
            assert(mode_cnt == 21u && saw_night_cfg);
        }

        /* 0x00000043 abilityAutoExtendedGainmapDelivery: BYTE[1] = {0xFF} so NO SceneMode (incl. NORMAL=0) matches! */
        const MetaEntry *gm = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AUTO_EXTENDED_GAINMAP_DELIVERY);
        assert(gm && gm->data_type == OHOS_META_TYPE_BYTE && gm->count == 1u && gm->raw[0] == 0xFFu);
        for (uint8_t mode_id = 0u; mode_id <= 24u; ++mode_id) {
            assert(gm->raw[0] != mode_id);
        }

        /* Verified .115 libmetadata.z.so schema: exact tag IDs & types (0 mismatches) */
        const MetaEntry *vo = OhosMetadataCodec::FindEntry(ents, OHOS_CONTROL_VARIABLE_ORIENTATION);
        assert(vo && vo->tag_id == 0x00020006u && vo->data_type == OHOS_META_TYPE_INT32 && vo->count == 1u);
        const MetaEntry *ld = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_LENS_DISTORTION);
        assert(ld && ld->tag_id == 0x2000006Eu && ld->data_type == OHOS_META_TYPE_FLOAT && ld->count == 5u);
        const MetaEntry *li = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_LENS_INTRINSIC_CALIBRATION);
        assert(li && li->tag_id == 0x2000006Fu && li->data_type == OHOS_META_TYPE_FLOAT && li->count == 5u);
        const MetaEntry *cfa = OhosMetadataCodec::FindEntry(ents, OHOS_SENSOR_INFO_COLOR_FILTER_ARRANGEMENT);
        assert(cfa && cfa->tag_id == 0x20000070u && cfa->data_type == OHOS_META_TYPE_BYTE && cfa->count == 1u);
        const MetaEntry *pub = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_IS_CAMERA_PUBLIC);
        assert(pub && pub->tag_id == 0x20000073u && pub->data_type == OHOS_META_TYPE_BYTE && pub->count == 1u && pub->raw[0] == 1u);
        const MetaEntry *rz = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_RAW_CAPTURE_SCENE_ZOOM_CAP);
        if (is_front) {
            assert(rz == nullptr);
        } else {
            assert(rz && rz->tag_id == 0x20000074u && rz->data_type == OHOS_META_TYPE_FLOAT && rz->count >= 3u);
        }
        const MetaEntry *xm = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_CUSTOM_COLOR_STYLES);
        assert(xm && xm->tag_id == 0x50000000u && xm->data_type == OHOS_META_TYPE_INT32 && xm->count == 4u);
        /* Bogus/misaligned legacy tags must NEVER appear */
        assert(OhosMetadataCodec::FindEntry(ents, 0x00020001u) == nullptr);
        assert(OhosMetadataCodec::FindEntry(ents, 0x10020005u) == nullptr);
        assert(OhosMetadataCodec::FindEntry(ents, 0x20000071u) == nullptr);
        assert(OhosMetadataCodec::FindEntry(ents, 0x20000075u) == nullptr);
    }

    /* T3b: Decode 0x20000034 controlNightSubMode & 0x10000020 manualExposureTime (ms) */
    {
        std::vector<MetaEntry> ctrl;
        MetaEntry e1{};
        e1.tag_id = OHOS_CONTROL_NIGHT_SUB_MODE;
        e1.data_type = OHOS_META_TYPE_BYTE;
        e1.count = 1u;
        e1.raw = {2u}; /* STARRY_SKY */
        ctrl.push_back(e1);

        MetaEntry e2{};
        e2.tag_id = OHOS_CONTROL_EXPOSURE_TIME;
        e2.data_type = OHOS_META_TYPE_UINT32;
        e2.count = 1u;
        uint32_t ms4000 = 4000u;
        e2.raw.resize(4u);
        memcpy(e2.raw.data(), &ms4000, 4u);
        ctrl.push_back(e2);

        std::vector<uint8_t> blob;
        assert(OhosMetadataCodec::EncodeEntries(ctrl, blob));
        struct dijun_cam_settings st{};
        assert(OhosMetadataCodec::DecodeControlSettings(blob, st));
        assert(st.night_sub_mode == 2u);
        assert(st.manual_exposure_ns == 4000000000ULL);
        assert((st.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_EXP) != 0u);

        /* Reset to 0 clears manual exposure */
        uint32_t ms0 = 0u;
        memcpy(ctrl[1].raw.data(), &ms0, 4u);
        assert(OhosMetadataCodec::EncodeEntries(ctrl, blob));
        assert(OhosMetadataCodec::DecodeControlSettings(blob, st));
        assert(st.manual_exposure_ns == 0ULL);
        assert((st.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_EXP) == 0u);

        /* Boundary values: 30000ms (max 30s), legacy 50000us (50ms), 0xFFFFFFFF sentinel (auto), legacy 0x00000010 */
        uint32_t ms30000 = 30000u;
        memcpy(ctrl[1].raw.data(), &ms30000, 4u);
        assert(OhosMetadataCodec::EncodeEntries(ctrl, blob));
        assert(OhosMetadataCodec::DecodeControlSettings(blob, st));
        assert(st.manual_exposure_ns == 30000000000ULL);

        uint32_t us50000 = 50000u;
        memcpy(ctrl[1].raw.data(), &us50000, 4u);
        assert(OhosMetadataCodec::EncodeEntries(ctrl, blob));
        assert(OhosMetadataCodec::DecodeControlSettings(blob, st));
        assert(st.manual_exposure_ns == 50000000ULL);

        uint32_t auto_ff = 0xFFFFFFFFu;
        memcpy(ctrl[1].raw.data(), &auto_ff, 4u);
        ctrl[0].tag_id = OHOS_CONTROL_NIGHT_SUB_MODE_LEGACY;
        ctrl[0].raw = {1u};
        assert(OhosMetadataCodec::EncodeEntries(ctrl, blob));
        assert(OhosMetadataCodec::DecodeControlSettings(blob, st));
        assert(st.manual_exposure_ns == 0ULL);
        assert((st.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_EXP) == 0u);
        assert(st.night_sub_mode == 1u);
    }

    /* T3c: BuildCaptureResult must NEVER emit out-of-bounds/type-mismatched tags */
    {
        struct dijun_cam_frame_meta fm{};
        fm.ae_mode = 1u;
        fm.af_mode = 3u;
        fm.awb_mode = 1u;
        fm.exposure_us = 16666u;
        fm.analog_gain_iso = 400u;
        fm.hdr_vivid_p010 = 1u;
        fm.applied_hald8_color_style = 1u;
        std::vector<uint8_t> rblob;
        OhosMetadataCodec::BuildCaptureResult(fm, rblob, 100u, 0u);
        std::vector<MetaEntry> rents;
        assert(OhosMetadataCodec::DecodeEntries(rblob, rents));
        assert(OhosMetadataCodec::FindEntry(rents, OHOS_CONTROL_HDR_VIVID_MODE) == nullptr);
        assert(OhosMetadataCodec::FindEntry(rents, OHOS_STATUS_COLOR_STYLE_APPLIED) == nullptr);
        assert(OhosMetadataCodec::FindEntry(rents, OHOS_STATUS_FOCUS_DISTANCE) == nullptr);
        assert(OhosMetadataCodec::FindEntry(rents, 0x20000071u) == nullptr);
        const MetaEntry *rcfa = OhosMetadataCodec::FindEntry(rents, OHOS_SENSOR_INFO_COLOR_FILTER_ARRANGEMENT);
        assert(rcfa && rcfa->tag_id == 0x20000070u && rcfa->data_type == OHOS_META_TYPE_BYTE && rcfa->count == 1u);
    }

    /* T3d: End-to-end StreamOperator IsStreamsSupported + CommitStreams for NIGHT(4) */
    {
        unsetenv("DIJUN_MOCK_TEARDOWN_DELAY_MS");
        setenv("DIJUN_MOCK_TRAP_CONCURRENT_OPEN", "1", 1);
        const std::string sock = work_dir + "/r2t4_t3.sock";
        const std::string diag = work_dir + "/r2t4_t3_diag.log";
        const std::string xrisp = work_dir + "/xrisp_t3";
        const std::string fw = work_dir + "/isp_fw_t3";
        {
            int f1 = open(xrisp.c_str(), O_CREAT | O_RDWR, 0600);
            assert(f1 >= 0);
            close(f1);
            int f2 = open(fw.c_str(), O_CREAT | O_RDWR, 0600);
            assert(f2 >= 0);
            close(f2);
        }

        setenv("DIJUN_CAM_DIAG_LOG", diag.c_str(), 1);
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg cfg{};
        cfg.enable_hw_probe = 1u;
        cfg.provider_so_path = mock_so;
        cfg.mapper_so_path = mock_so;
        cfg.xrisp_dev_path = xrisp.c_str();
        cfg.isp_fw_path = fw.c_str();
        cfg.skip_fork_preflight = 1u;
        srv.Init(&cfg, work_dir.c_str());

        volatile sig_atomic_t stop_srv = 0;
        ServerCtx sctx{&srv, sock.c_str(), &stop_srv};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        usleep(15000);

        DijunCamClientSession cli;
        assert(cli.Connect(sock.c_str()) == 0);
        using OHOS::sptr;
        using OHOS::HDI::HdiBase;
        using OHOS::HDI::Camera::DijunCameraHostImpl;
        using OHOS::HDI::Camera::DijunCameraDeviceImpl;
        using OHOS::HDI::Camera::DijunStreamOperatorImpl;
        using OHOS::HDI::Camera::StreamInfoLite;
        sptr<DijunCameraHostImpl> host(new DijunCameraHostImpl(&cli));
        sptr<HdiBase> dev_base;
        assert(host->OpenCamera_V1_3("device/0", nullptr, dev_base) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
        sptr<HdiBase> op_base;
        assert(dev->GetStreamOperator_V1_3(nullptr, op_base) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());

        std::vector<StreamInfoLite> sinfos(2);
        sinfos[0].streamId_ = 10;
        sinfos[0].width_ = 1440;
        sinfos[0].height_ = 1080;
        sinfos[0].format_ = DIJUN_PIXEL_FMT_YCRCB_420_SP;
        sinfos[0].intent_ = OHOS::HDI::Camera::DIJUN_STREAM_INTENT_PREVIEW;
        sinfos[1].streamId_ = 11;
        sinfos[1].width_ = 4096;
        sinfos[1].height_ = 3072;
        sinfos[1].format_ = DIJUN_PIXEL_FMT_RGBA_8888;
        sinfos[1].intent_ = OHOS::HDI::Camera::DIJUN_STREAM_INTENT_STILL_CAPTURE;
        sinfos[1].encodeType_ = 1;

        std::vector<uint8_t> empty_meta;
        int32_t sup = -1;
        assert(op->IsStreamsSupported(static_cast<int32_t>(OHOS_OP_MODE_NIGHT), empty_meta, sinfos, sup) == 0);
        assert(sup == 0); /* DYNAMIC_SUPPORTED */
        assert(op->CreateStreams(sinfos) == 0);
        assert(op->CommitStreams(static_cast<int32_t>(OHOS_OP_MODE_NIGHT), empty_meta) == 0);
        assert(op->ReleaseStreams({10, 11}) == 0);
        assert(dev->Close() == 0);
        op_base = nullptr;
        dev_base = nullptr;
        host = nullptr;
        cli.Disconnect();

        __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        unlink(sock.c_str());
        unlink(diag.c_str());
        unlink(xrisp.c_str());
        unlink(fw.c_str());
    }

    /* T3e: CameraProfiles.json has ZERO spurious foldStatus and includes rear NIGHT zoomParameter */
    {
        const char *cands[] = {
            "src/xiaomi-dijun-bsp/bsp/camera-daemon/configs/CameraProfiles.json",
            "src/paeoniaos-bsp/bsp/camera-daemon/configs/CameraProfiles.json",
            "configs/CameraProfiles.json",
        };
        const char *found = nullptr;
        for (const char *c : cands) {
            if (access(c, R_OK) == 0) {
                found = c;
                break;
            }
        }
        assert(found != nullptr);
        std::ifstream ifs(found);
        std::stringstream ss;
        ss << ifs.rdbuf();
        const std::string jtxt = ss.str();
        assert(jtxt.find("\"foldStatus\"") == std::string::npos);
        size_t zp_pos = jtxt.find("\"zoomParameter\"");
        size_t ext_pos = jtxt.find("\"extensionLensZoomParameter\"");
        assert(zp_pos != std::string::npos && ext_pos != std::string::npos && ext_pos > zp_pos);
        const std::string zp_sec = jtxt.substr(zp_pos, ext_pos - zp_pos);
        assert(zp_sec.find("\"modeName\": \"NIGHT\"") != std::string::npos);
    }

    printf("[R2T4-T3] PASS: NIGHT 0x20000033/0x0000000f/0x20000043/0x00000043/0x20000034/0x10000020 + clean CaptureResult + StreamOperator Commit + CameraProfiles\n");
}

/* ============================================================================
 * T4: 500-Round High-Frequency Multi-Mode Switch Stress Test
 *     (PHOTO / VIDEO P010 / NIGHT / PORTRAIT / FRONT / QUICK_SHOT / CINEMA P010)
 * ============================================================================ */
void test_t4_500_round_mode_switch_stress(const char *mock_so, const std::string &work_dir)
{
    setenv("DIJUN_MOCK_P010_OVERRIDE_ZERO", "1", 1);
    setenv("DIJUN_MOCK_TRAP_CONCURRENT_OPEN", "1", 1);
    unsetenv("DIJUN_MOCK_TEARDOWN_DELAY_MS");
    unsetenv("DIJUN_CAM_TEARDOWN_TIMEOUT_MS");
    unsetenv("DIJUN_CAM_TEARDOWN_BARRIER_MS");

    MockHandlePair mh = open_mock_stats(mock_so);
    mh.reset_stats();

    const std::string sock = work_dir + "/r2t4_t4.sock";
    const std::string diag = work_dir + "/r2t4_t4_diag.log";
    const std::string xrisp = work_dir + "/xrisp_t4";
    const std::string fw = work_dir + "/isp_fw_t4";
    {
        int f1 = open(xrisp.c_str(), O_CREAT | O_RDWR, 0600);
        assert(f1 >= 0);
        close(f1);
        int f2 = open(fw.c_str(), O_CREAT | O_RDWR, 0600);
        assert(f2 >= 0);
        close(f2);
    }

    setenv("DIJUN_CAM_DIAG_LOG", diag.c_str(), 1);
    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg cfg{};
    cfg.enable_hw_probe = 1u;
    cfg.provider_so_path = mock_so;
    cfg.mapper_so_path = mock_so;
    cfg.xrisp_dev_path = xrisp.c_str();
    cfg.isp_fw_path = fw.c_str();
    cfg.skip_fork_preflight = 1u;
    srv.Init(&cfg, work_dir.c_str());
    assert(srv.hal_status().backend == DIJUN_CAM_BACKEND_OS4_HW);

    volatile sig_atomic_t stop_srv = 0;
    ServerCtx sctx{&srv, sock.c_str(), &stop_srv};
    pthread_t stid = 0;
    assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
    usleep(15000);

    DijunCamClientSession cli;
    assert(cli.Connect(sock.c_str()) == 0);

    struct ModeCase {
        const char *name;
        const char *cam_id;
        uint32_t sid;
        uint32_t op_mode;
        uint8_t intent;
        uint32_t pw;
        uint32_t ph;
        uint32_t wire_fmt;
        uint8_t hdr_p010;
    };
    const ModeCase kCases[] = {
        {"PHOTO",        "device/0", 0u, OHOS::Camera::OHOS_OP_MODE_CAPTURE,          1u, 640u,  480u, DIJUN_CAM_WIRE_FMT_NV12, 0u},
        {"VIDEO_P010",   "device/0", 0u, OHOS::Camera::OHOS_OP_MODE_VIDEO,            3u, 640u,  480u, DIJUN_CAM_WIRE_FMT_P010, 1u},
        {"NIGHT",        "device/0", 0u, OHOS::Camera::OHOS_OP_MODE_NIGHT,            1u, 640u,  480u, DIJUN_CAM_WIRE_FMT_NV12, 0u},
        {"PORTRAIT",     "device/0", 0u, OHOS::Camera::OHOS_OP_MODE_PORTRAIT,         1u, 640u,  480u, DIJUN_CAM_WIRE_FMT_NV12, 0u},
        {"FRONT",        "device/1", 1u, OHOS::Camera::OHOS_OP_MODE_CAPTURE,          1u, 640u,  480u, DIJUN_CAM_WIRE_FMT_NV12, 0u},
        {"QUICK_SHOT",   "device/0", 0u, OHOS::Camera::OHOS_OP_MODE_QUICK_SHOT_PHOTO, 1u, 640u,  480u, DIJUN_CAM_WIRE_FMT_NV12, 0u},
        {"CINEMA_P010",  "device/0", 0u, OHOS::Camera::OHOS_OP_MODE_CINEMA_VIDEO,     3u, 640u,  480u, DIJUN_CAM_WIRE_FMT_P010, 1u},
    };
    const size_t n_cases = sizeof(kCases) / sizeof(kCases[0]);

    const uint32_t stride_nv12 = dijun_cam_align256(640u);
    const uint32_t sz_nv12 = stride_nv12 * 480u * 3u / 2u;
    const uint32_t stride_p010 = dijun_cam_align256(640u * 2u);
    const uint32_t sz_p010 = stride_p010 * 480u * 3u / 2u;
    int mfd_nv12 = create_memfd_sized("t4_nv12", sz_nv12);
    int mfd_p010 = create_memfd_sized("t4_p010", sz_p010);

    uint64_t max_round_ms = 0ULL;
    const uint64_t t_all0 = mono_ms();
    uint32_t cur_sid = 99u;
    struct dijun_cam_acquire_resp acq{};

    for (uint32_t r = 0u; r < 500u; ++r) {
        const ModeCase &mc = kCases[r % n_cases];
        const uint64_t tr0 = mono_ms();
        if (cur_sid != mc.sid) {
            assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, mc.cam_id, mc.sid, &acq) == 0);
            cur_sid = mc.sid;
        }
        struct dijun_cam_settings st{};
        st.ae_mode = 1u;
        st.af_mode = 3u;
        st.awb_mode = 1u;
        st.capture_intent = mc.intent;
        st.fps_min = 30;
        st.fps_max = 30;
        st.jpeg_quality = 90u;
        st.operation_mode = mc.op_mode;
        st.hdr_vivid_enable = mc.hdr_p010;
        if (mc.op_mode == OHOS::Camera::OHOS_OP_MODE_NIGHT) {
            st.night_sub_mode = 1u;
        }
        assert(cli.UpdateSettings(st) == 0);
        assert(cli.ConfigureStreams(mc.pw, mc.ph, 4096u, 3072u, true, mc.wire_fmt) == 0);

        const bool is_p010 = (mc.wire_fmt == DIJUN_CAM_WIRE_FMT_P010);
        int out_fd = -1, rel_fd = -1;
        struct dijun_cam_frame_meta meta{};
        assert(qframe_sync(
                   cli, r + 1u, mc.pw, mc.ph,
                   is_p010 ? sz_p010 : sz_nv12,
                   is_p010 ? mfd_p010 : mfd_nv12,
                   &out_fd, &rel_fd, &meta,
                   is_p010 ? stride_p010 : stride_nv12) == 0);
        if (rel_fd >= 0) close(rel_fd);
        if (out_fd >= 0) close(out_fd);
        assert(meta.hal_backend == DIJUN_CAM_BACKEND_OS4_HW);
        assert(meta.hdr_vivid_p010 == mc.hdr_p010);

        const uint64_t rdt = mono_ms() - tr0;
        if (rdt > max_round_ms) max_round_ms = rdt;
        assert(rdt < 1500ULL);
    }

    const uint64_t total_ms = mono_ms() - t_all0;
    assert(cli.ReleaseSession(0) == 0);
    cli.Disconnect();
    close(mfd_nv12);
    close(mfd_p010);

    MockR2T4StatsView stv{};
    mh.get_stats(&stv);
    struct dijun_os4_hw_diag d4 = srv.hal_bridge().hw_diag();
    assert(stv.p010_mismatch_stalls == 0u);
    assert(stv.concurrent_open_collisions == 0u);
    assert(stv.p010_override_zero_cfgs >= 140u);
    assert(stv.p010_valid_buf_reqs >= 140u);
    assert(d4.hw_teardown_timeouts == 0u);

    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(stid, nullptr);
    dlclose(mh.dl);
    unlink(sock.c_str());
    unlink(diag.c_str());
    unlink(xrisp.c_str());
    unlink(fw.c_str());
    printf("[R2T4-T4] PASS: 500x multi-mode switch stress (PHOTO/VIDEO_P010/NIGHT/PORTRAIT/FRONT/QUICK_SHOT/CINEMA_P010) total=%llums max=%llums p010_reqs=%u collisions=0 timeouts=0\n",
           static_cast<unsigned long long>(total_ms),
           static_cast<unsigned long long>(max_round_ms),
           stv.p010_valid_buf_reqs);
}

} // namespace

int main(int argc, char **argv)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <libmock_rcam_live_provider.so> <work_dir>\n", argv[0]);
        return 2;
    }
    const char *mock_so = argv[1];
    const std::string work_dir = argv[2];
    assert(mkdir(work_dir.c_str(), 0755) == 0 || errno == EEXIST);

    const int fd_start = count_open_fds();
    test_t1_p010_override_zero_contract(mock_so, work_dir);
    test_t2_teardown_barrier_and_edr_protection(mock_so, work_dir);
    test_t3_night_mode_metadata_and_streams(mock_so, work_dir);
    test_t4_500_round_mode_switch_stress(mock_so, work_dir);
    const int fd_end = count_open_fds();
    assert(fd_end == fd_start);

    printf("ALPHA_R2_T4_CAMERA_NIGHT_VIDEO_ALL_PASS fd_start=%d fd_end=%d fd_delta=%d\n",
           fd_start, fd_end, fd_end - fd_start);
    return 0;
}
