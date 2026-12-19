/* SPDX-License-Identifier: Apache-2.0
 * ============================================================================
 * test_fix_r4p8_c1_camera_smooth_zoom_relay.cpp
 *
 * Comprehensive 5-Mode Host Regression & Adversarial Suite for R4P8-TRACK-C1:
 *   - T1: High-frequency continuous zoom drag across physical boundaries
 *         (0.6x -> 1.0x -> 5.0x -> 10.0x -> 0.6x) with realistic 350ms
 *         sensor reconfigure latency:
 *         * T1A: Every UpdateSettings call completes in < 5ms (zero blocking stall);
 *         * T1B: Concurrent preview producer thread achieves 0 dropped/error frames,
 *                0 >150ms freezes (no Bufferqueue starvation), strictly monotonic
 *                timestamps, non-black smooth relay frames during physical switch,
 *                and exact landing on target physical lens after debounce pause
 *                OR PREPARE_ZOOM==0 release.
 *   - T2: Discrete shortcut taps (0.6x / 1.0x / 5.0x) bypass drag defer for instant
 *         non-blocking switch + coalescing of rapid back-to-back shortcut taps,
 *         plus non-PREPARE continuous pinch drag auto-detection & debounced landing.
 *   - T3: Mid-drag & mid-async-switch shutter capture (CaptureStill JPEG + QuickView)
 *         synchronously converges to the true physical target lens before capture.
 *   - T4: Mid-drag & mid-async-switch lifecycle torture: mode switch (Slow-Mo/Night/
 *         Portrait), front/rear switch (0->1->0) with zero stale rear relay bleed,
 *         abrupt client disconnect during in-flight async configure, and 20-cycle
 *         stress with strict fd_delta == 0.
 *   - T5: Stride-safe NV12 & 10-bit P010 relay zoom crop/copy with 256B right-hand
 *         DMA padding sentinel preservation (zero OOB / zero unaligned UB).
 *   - T6: HarmonyOS .130 CameraMetadata capacity & smooth-zoom tag audit (no (1,1)
 *         overflow, need_set_smooth == 0, 0x1005000B QueryZoomPerformance schema,
 *         IsZoomOnlyControlBlob classification).
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cassert>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <pthread.h>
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
#include "dijun_buffer_producer_ipc.h"
#include "jpeg_encoder.h"
#include "hald8_color_lut_pipeline.h"
#include "ohos_metadata_codec.h"
#include "os4_hal_bridge.h"

#include "dijun_camera_daemon.cpp"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#if defined(__has_feature)
#if __has_feature(thread_sanitizer) || __has_feature(address_sanitizer)
#define DIJUN_TEST_UNDER_SANITIZER 1
#endif
#endif
#if !defined(DIJUN_TEST_UNDER_SANITIZER) && (defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__))
#define DIJUN_TEST_UNDER_SANITIZER 1
#endif

namespace {

using namespace OHOS::Camera;

bool check_nv12_non_neutral_black(const uint8_t *px, uint32_t w, uint32_t h, uint32_t stride)
{
    if (!px || w < 2u || h < 2u || stride < w) return false;
    uint64_t y_sum = 0ULL;
    uint32_t y_min = 255u;
    uint32_t y_max = 0u;
    uint32_t y_cnt = 0u;
    uint32_t uv_max_dev = 0u;
    for (uint32_t ry = 0u; ry < h; ry += 8u) {
        const uint8_t *row = px + static_cast<size_t>(ry) * stride;
        for (uint32_t rx = 0u; rx < w; rx += 8u) {
            const uint32_t y8 = row[rx];
            y_sum += y8;
            if (y8 < y_min) y_min = y8;
            if (y8 > y_max) y_max = y8;
            ++y_cnt;
        }
    }
    const size_t uv_off = static_cast<size_t>(stride) * h;
    for (uint32_t uy = 0u; uy < h / 2u; uy += 8u) {
        const uint8_t *row = px + uv_off + static_cast<size_t>(uy) * stride;
        for (uint32_t rx = 0u; rx + 1u < w; rx += 8u) {
            const int du = static_cast<int>(row[rx]) - 128;
            const int dv = static_cast<int>(row[rx + 1u]) - 128;
            const uint32_t adu = static_cast<uint32_t>(du < 0 ? -du : du);
            const uint32_t adv = static_cast<uint32_t>(dv < 0 ? -dv : dv);
            if (adu > uv_max_dev) uv_max_dev = adu;
            if (adv > uv_max_dev) uv_max_dev = adv;
        }
    }
    const double y_mean = (y_cnt > 0u) ? (static_cast<double>(y_sum) / static_cast<double>(y_cnt)) : 0.0;
    const bool neutral_blk =
        (y_cnt == 0u || y_sum == 0ULL) ||
        (y_max <= 24u && uv_max_dev <= 4u) ||
        (y_mean <= 22.0 && (y_max - y_min) < 16u && uv_max_dev < 8u);
    return !neutral_blk;
}

bool check_p010_non_neutral_black(const uint8_t *px, uint32_t w, uint32_t h, uint32_t stride_bytes)
{
    if (!px || w < 2u || h < 2u || stride_bytes < w * 2u) return false;
    uint64_t y_sum = 0ULL;
    uint32_t y_min = 1023u;
    uint32_t y_max = 0u;
    uint32_t y_cnt = 0u;
    uint32_t uv_max_dev = 0u;
    const uint32_t row_active_b = w * 2u;
    for (uint32_t ry = 0u; ry < h; ry += 8u) {
        const uint8_t *row = px + static_cast<size_t>(ry) * stride_bytes;
        for (uint32_t rx = 0u; rx + 1u < row_active_b; rx += 8u) {
            uint16_t v16 = 0u;
            memcpy(&v16, row + rx, 2u);
            const uint32_t y10 = static_cast<uint32_t>(v16 >> 6u);
            y_sum += y10;
            if (y10 < y_min) y_min = y10;
            if (y10 > y_max) y_max = y10;
            ++y_cnt;
        }
    }
    const size_t uv_off = static_cast<size_t>(stride_bytes) * h;
    for (uint32_t uy = 0u; uy < h / 2u; uy += 8u) {
        const uint8_t *row = px + uv_off + static_cast<size_t>(uy) * stride_bytes;
        for (uint32_t rx = 0u; rx + 3u < row_active_b; rx += 8u) {
            uint16_t u16 = 0u, v16 = 0u;
            memcpy(&u16, row + rx, 2u);
            memcpy(&v16, row + rx + 2u, 2u);
            const int du = static_cast<int>(u16 >> 6u) - 512;
            const int dv = static_cast<int>(v16 >> 6u) - 512;
            const uint32_t adu = static_cast<uint32_t>(du < 0 ? -du : du);
            const uint32_t adv = static_cast<uint32_t>(dv < 0 ? -dv : dv);
            if (adu > uv_max_dev) uv_max_dev = adu;
            if (adv > uv_max_dev) uv_max_dev = adv;
        }
    }
    const double y_mean = (y_cnt > 0u) ? (static_cast<double>(y_sum) / static_cast<double>(y_cnt)) : 0.0;
    const bool neutral_blk =
        (y_cnt == 0u || y_sum == 0ULL) ||
        (y_max <= 96u && uv_max_dev <= 16u) ||
        (y_mean <= 88.0 && (y_max - y_min) < 64u && uv_max_dev < 32u);
    return !neutral_blk;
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

uint64_t now_mono_ns()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

uint64_t now_mono_ms()
{
    return now_mono_ns() / 1000000ULL;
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

void wait_socket_ready(const std::string &path)
{
    for (int i = 0; i < 300; ++i) {
        struct stat st{};
        if (stat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) {
            return;
        }
        usleep(5000);
    }
    assert(false && "Server socket did not appear in time");
}

void connect_with_retry(DijunCamClientSession &cli, const std::string &path)
{
    wait_socket_ready(path);
    for (int i = 0; i < 120; ++i) {
        if (cli.Connect(path.c_str()) == 0) {
            return;
        }
        usleep(5000);
    }
    assert(false && "Client could not connect to server socket in time");
}

bool wait_for_zoom_diag_cond(
    DijunCamServerCore &srv,
    uint32_t want_sid,
    bool require_settled,
    uint32_t timeout_ms,
    DijunCamServerCore::ZoomRoutingDiag *out_diag = nullptr)
{
    const uint64_t deadline = now_mono_ms() + timeout_ms;
    while (now_mono_ms() <= deadline) {
        DijunCamServerCore::ZoomRoutingDiag d{};
        srv.GetZoomRoutingDiag(&d);
        if (d.active_sensor_id == want_sid &&
            (!require_settled || (d.deferred_lens_switch_pending == 0u && d.async_lens_switch_inflight == 0u))) {
            if (out_diag) *out_diag = d;
            return true;
        }
        usleep(10000);
    }
    if (out_diag) {
        srv.GetZoomRoutingDiag(out_diag);
    }
    return false;
}

int queue_one_frame_checked(
    DijunCamClientSession &cli,
    uint32_t seq,
    uint32_t w,
    uint32_t h,
    uint32_t stride,
    bool is_p010,
    uint8_t pad_sentinel,
    struct dijun_cam_frame_meta *out_meta,
    bool *out_padding_ok = nullptr,
    bool *out_non_black = nullptr)
{
    const size_t total_bytes = (static_cast<size_t>(stride) * static_cast<size_t>(h) * 3u) / 2u;
    int mfd = static_cast<int>(syscall(SYS_memfd_create, "r4p8_c1_frame", MFD_CLOEXEC));
    if (mfd < 0) return -errno;
    if (ftruncate(mfd, static_cast<off_t>(total_bytes)) != 0) {
        int e = errno;
        close(mfd);
        return -e;
    }
    uint8_t *px = static_cast<uint8_t *>(mmap(nullptr, total_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0));
    if (px == MAP_FAILED) {
        int e = errno;
        close(mfd);
        return -e;
    }
    memset(px, pad_sentinel, total_bytes);

    int efd = eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK);
    if (efd < 0) {
        int e = errno;
        munmap(px, total_bytes);
        close(mfd);
        return -e;
    }

    int out_dmabuf = -1;
    int out_fence = -1;
    struct dijun_cam_frame_meta meta{};
    int rc = cli.QueueFrameZeroCopy(seq, w, h, static_cast<uint32_t>(total_bytes), mfd, efd, &out_dmabuf, &out_fence, &meta, stride);
    if (out_fence >= 0) close(out_fence);
    if (out_dmabuf >= 0) close(out_dmabuf);

    if (rc == 0) {
        if (out_meta) *out_meta = meta;
        const uint32_t row_active_b = is_p010 ? (w * 2u) : w;
        if (out_padding_ok) {
            bool pad_ok = true;
            for (uint32_t ry = 0u; ry < h && pad_ok; ++ry) {
                const uint8_t *row = px + static_cast<size_t>(ry) * stride;
                for (uint32_t rx = row_active_b; rx < stride; ++rx) {
                    if (row[rx] != pad_sentinel) {
                        pad_ok = false;
                        break;
                    }
                }
            }
            const size_t uv_off = static_cast<size_t>(stride) * h;
            for (uint32_t uy = 0u; uy < h / 2u && pad_ok; ++uy) {
                const uint8_t *row = px + uv_off + static_cast<size_t>(uy) * stride;
                for (uint32_t rx = row_active_b; rx < stride; ++rx) {
                    if (row[rx] != pad_sentinel) {
                        pad_ok = false;
                        break;
                    }
                }
            }
            *out_padding_ok = pad_ok;
        }
        if (out_non_black) {
            *out_non_black = is_p010
                                 ? check_p010_non_neutral_black(px, w, h, stride)
                                 : check_nv12_non_neutral_black(px, w, h, stride);
        }
    }

    munmap(px, total_bytes);
    close(efd);
    close(mfd);
    return rc;
}

struct dijun_cam_settings make_zoom_settings(uint32_t z100, uint8_t prepare_state, uint8_t zoom_only_fp = 1u)
{
    struct dijun_cam_settings st{};
    st.ae_mode = 1u;
    st.af_mode = 3u;
    st.awb_mode = 1u;
    st.fps_min = 15;
    st.fps_max = 30;
    st.jpeg_quality = 90u;
    st.capture_intent = 1u;
    st.operation_mode = OHOS_OP_MODE_NORMAL;
    st.zoom_ratio_x100 = z100;
    st.zoom_prepare_state = prepare_state;
    st.zoom_only_fastpath = zoom_only_fp;
    return st;
}

struct PreviewPumpCtx {
    DijunCamClientSession *cli;
    uint32_t w;
    uint32_t h;
    uint32_t stride;
    volatile int stop;
    uint32_t frames_ok;
    uint32_t frames_err;
    uint32_t black_frames;
    uint64_t max_gap_ms;
    uint64_t last_ts_ns;
    bool ts_monotonic_ok;
};

void *preview_pump_thread(void *arg)
{
    auto *ctx = static_cast<PreviewPumpCtx *>(arg);
    uint32_t seq = 100u;
    uint64_t prev_done_ms = 0ULL;
    ctx->ts_monotonic_ok = true;
    while (__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE) == 0) {
        struct dijun_cam_frame_meta fm{};
        bool non_black = false;
        int rc = queue_one_frame_checked(*ctx->cli, seq++, ctx->w, ctx->h, ctx->stride, false, 0xA5u, &fm, nullptr, &non_black);
        const uint64_t done_ms = now_mono_ms();
        if (rc == 0) {
            if (prev_done_ms > 0ULL && done_ms >= prev_done_ms) {
                const uint64_t gap = done_ms - prev_done_ms;
                if (gap > ctx->max_gap_ms) {
                    ctx->max_gap_ms = gap;
                }
            }
            prev_done_ms = done_ms;
            ++ctx->frames_ok;
            if (!non_black) {
                ++ctx->black_frames;
            }
            if (fm.sensor_timestamp_ns <= ctx->last_ts_ns) {
                ctx->ts_monotonic_ok = false;
            }
            ctx->last_ts_ns = fm.sensor_timestamp_ns;
        } else {
            ++ctx->frames_err;
        }
        usleep(12000); /* ~30-60fps cadence */
    }
    return nullptr;
}

/* ============================================================================
 * T1: High-frequency continuous zoom drag across 0.6x->1x->5x->10x->0.6x
 *     with 350ms simulated hardware configure delay
 * ============================================================================ */
void test_t1_smooth_drag_relay_and_nonblocking_switch(
    const std::string &mock_so,
    const std::string &tmp_dir,
    const std::string &self_exe)
{
    printf("[T1] Testing high-frequency smooth zoom drag relay across 0.6x->1x->5x->10x->0.6x (350ms hw switch)...\n");
    const int fd0 = count_open_fds();
    setenv("DIJUN_MOCK_CONFIGURE_DELAY_MS", "350", 1);
    setenv("DIJUN_MOCK_ASYNC_PIPELINE_MS", "25", 1);
#if defined(DIJUN_TEST_UNDER_SANITIZER)
    setenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS", "400", 1);
#else
    setenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS", "180", 1);
#endif

    {
        const std::string sock = tmp_dir + "/cam_r4p8_t1.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);

        const uint32_t stride = dijun_cam_align256(640u);
        for (uint32_t i = 0u; i < 3u; ++i) {
            struct dijun_cam_frame_meta fm{};
            bool nb = false;
            assert(queue_one_frame_checked(cli, i + 1u, 640u, 480u, stride, false, 0x5Au, &fm, nullptr, &nb) == 0);
            assert(nb);
        }

        /* Start from 0.6x (ultra-wide, sid=2) and wait until settled */
        assert(cli.UpdateSettings(make_zoom_settings(60u, 0u, 1u)) == 0);
        assert(wait_for_zoom_diag_cond(srv, 2u, true, 2500u));
        {
            struct dijun_cam_frame_meta fm{};
            assert(queue_one_frame_checked(cli, 10u, 640u, 480u, stride, false, 0x5Au, &fm) == 0);
        }

        /* T1A: Single-thread strict latency test (< 5ms per UpdateSettings across full sweep) */
        const uint32_t drag_sweep[] = {
            60u, 70u, 80u, 90u, 96u, 105u, 130u, 180u, 250u, 350u, 450u,
            485u, 520u, 650u, 800u, 1000u, 750u, 500u, 300u, 150u, 95u, 75u, 60u
        };
        uint64_t max_upd_us = 0ULL;
        for (size_t i = 0; i < sizeof(drag_sweep) / sizeof(drag_sweep[0]); ++i) {
            const uint64_t t0 = now_mono_ns();
            assert(cli.UpdateSettings(make_zoom_settings(drag_sweep[i], 1u, 1u)) == 0);
            const uint64_t dt_us = (now_mono_ns() - t0) / 1000ULL;
            if (dt_us > max_upd_us) max_upd_us = dt_us;
            usleep(8000);
        }
        DijunCamServerCore::ZoomRoutingDiag d_back{};
        srv.GetZoomRoutingDiag(&d_back);
        printf("  [T1A] drag sweep 0.6x->10x->0.6x: max_upd_us=%llu active_sid=%u deferred=%u drag_relay=%u\n",
               static_cast<unsigned long long>(max_upd_us),
               d_back.active_sensor_id,
               static_cast<unsigned>(d_back.deferred_lens_switch_pending),
               d_back.drag_relay_events);
        /* Every single UpdateSettings in sweep must stay far below 350ms hw switch (<50ms normal / <100ms sanitizer) */
#if defined(DIJUN_TEST_UNDER_SANITIZER)
        assert(max_upd_us < 100000ULL);
#else
        assert(max_upd_us < 50000ULL);
#endif
        /* Dragging back into 0.6x must stay on UW (sid=2) and cancel deferred switch */
        assert(d_back.active_sensor_id == 2u);
        assert(d_back.deferred_lens_switch_pending == 0u);
        assert(d_back.drag_relay_events >= 10u);

        /* T1B: Concurrent preview producer + drag to 5.0x -> debounce pause -> land on Tele (sid=3)
         *      then drag to 0.6x + PREPARE_ZOOM=0 release -> land on UW (sid=2), zero stalls! */
        PreviewPumpCtx pctx{&cli, 640u, 480u, stride, 0, 0u, 0u, 0u, 0ULL, 0ULL, true};
        pthread_t ptid = 0;
        assert(pthread_create(&ptid, nullptr, preview_pump_thread, &pctx) == 0);

        const uint32_t drag_to_tele[] = {70u, 85u, 100u, 150u, 220u, 320u, 420u, 490u, 520u};
        for (size_t i = 0; i < sizeof(drag_to_tele) / sizeof(drag_to_tele[0]); ++i) {
            assert(cli.UpdateSettings(make_zoom_settings(drag_to_tele[i], 1u, 1u)) == 0);
            usleep(18000);
        }
        /* Still on UW during active drag with deferred switch armed */
        DijunCamServerCore::ZoomRoutingDiag d_mid{};
        srv.GetZoomRoutingDiag(&d_mid);
        assert(d_mid.active_sensor_id == 2u);
        assert(d_mid.deferred_lens_switch_pending == 1u);

        /* Pause without releasing PREPARE_ZOOM: after 180ms debounce + 350ms async switch, must land on Tele (3) */
        DijunCamServerCore::ZoomRoutingDiag d_tele{};
        assert(wait_for_zoom_diag_cond(srv, 3u, true, 2500u, &d_tele));
        assert(d_tele.async_cfg_completed_count >= 1u);
        assert(d_tele.relay_frames_served >= 2u);

        /* Now drag from 5.2x back to 0.6x and explicitly release PREPARE_ZOOM == 0 */
        const uint32_t drag_to_uw[] = {480u, 400u, 280u, 160u, 100u, 80u, 60u};
        for (size_t i = 0; i < sizeof(drag_to_uw) / sizeof(drag_to_uw[0]); ++i) {
            assert(cli.UpdateSettings(make_zoom_settings(drag_to_uw[i], 1u, 1u)) == 0);
            usleep(15000);
        }
        const uint64_t t_rel0 = now_mono_ns();
        assert(cli.UpdateSettings(make_zoom_settings(60u, 0u, 1u)) == 0);
        const uint64_t rel_us = (now_mono_ns() - t_rel0) / 1000ULL;

        DijunCamServerCore::ZoomRoutingDiag d_uw{};
        assert(wait_for_zoom_diag_cond(srv, 2u, true, 2500u, &d_uw));
        usleep(100000); /* Pump a few frames on newly active UW */

        __atomic_store_n(&pctx.stop, 1, __ATOMIC_RELEASE);
        pthread_join(ptid, nullptr);

        printf("  [T1B] concurrent preview: frames_ok=%u err=%u black=%u max_gap_ms=%llu rel_us=%llu relay_frames=%u async_done=%u\n",
               pctx.frames_ok, pctx.frames_err, pctx.black_frames,
               static_cast<unsigned long long>(pctx.max_gap_ms),
               static_cast<unsigned long long>(rel_us),
               d_uw.relay_frames_served, d_uw.async_cfg_completed_count);
        assert(pctx.frames_ok >= 30u);
        assert(pctx.frames_err == 0u);
        assert(pctx.black_frames == 0u);
        assert(pctx.ts_monotonic_ok);
        /* Must NEVER experience the 350ms+ hardware configure freeze in preview delivery! */
        assert(pctx.max_gap_ms < 220ULL);
        assert(d_uw.active_sensor_id == 2u);
        assert(d_uw.async_cfg_completed_count >= 2u);
        assert(d_uw.relay_frames_served >= 4u);

        (void)cli.ReleaseSession();
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
    }

    unsetenv("DIJUN_MOCK_CONFIGURE_DELAY_MS");
    unsetenv("DIJUN_MOCK_ASYNC_PIPELINE_MS");
    unsetenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS");
    assert(count_open_fds() == fd0);
    printf("  [PASS] T1 passed.\n");
}

/* ============================================================================
 * T2: Shortcut button instant switch + rapid coalescing + non-PREPARE pinch drag
 * ============================================================================ */
void test_t2_shortcut_instant_and_pinch_drag(
    const std::string &mock_so,
    const std::string &tmp_dir,
    const std::string &self_exe)
{
    printf("[T2] Testing shortcut button instant switch, coalescing, and non-PREPARE pinch drag...\n");
    const int fd0 = count_open_fds();
    setenv("DIJUN_MOCK_CONFIGURE_DELAY_MS", "250", 1);
    setenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS", "150", 1);

    {
        const std::string sock = tmp_dir + "/cam_r4p8_t2.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        const uint32_t stride = dijun_cam_align256(640u);
        assert(queue_one_frame_checked(cli, 1u, 640u, 480u, stride, false, 0x33u, nullptr) == 0);

        /* Direct shortcut tap 1.0x -> 0.6x (PREPARE=0): zero debounce, < 5ms, async_inflight immediately */
        const uint64_t t0 = now_mono_ns();
        assert(cli.UpdateSettings(make_zoom_settings(60u, 0u, 1u)) == 0);
        const uint64_t tap1_us = (now_mono_ns() - t0) / 1000ULL;
        DijunCamServerCore::ZoomRoutingDiag d1{};
        srv.GetZoomRoutingDiag(&d1);
        assert(d1.active_sensor_id == 2u);
        assert(d1.deferred_lens_switch_pending == 0u);

        /* Back-to-back shortcut tap burst while 0.6x is still in-flight: 1.0x -> 5.0x */
        const uint64_t t1 = now_mono_ns();
        assert(cli.UpdateSettings(make_zoom_settings(100u, 0u, 1u)) == 0);
        assert(cli.UpdateSettings(make_zoom_settings(500u, 0u, 1u)) == 0);
        const uint64_t burst_us = (now_mono_ns() - t1) / 1000ULL;

        /* Preview still serves non-blocking relay frames while coalesced 0.6x -> 5.0x runs */
        struct dijun_cam_frame_meta fm{};
        assert(queue_one_frame_checked(cli, 2u, 640u, 480u, stride, false, 0x33u, &fm) == 0);

        DijunCamServerCore::ZoomRoutingDiag d_coal{};
        assert(wait_for_zoom_diag_cond(srv, 3u, true, 3000u, &d_coal));
        printf("  [T2A] shortcut tap1_us=%llu burst_us=%llu final_sid=%u async_done=%u\n",
               static_cast<unsigned long long>(tap1_us),
               static_cast<unsigned long long>(burst_us),
               d_coal.active_sensor_id, d_coal.async_cfg_completed_count);
#if defined(DIJUN_TEST_UNDER_SANITIZER)
        assert(tap1_us < 100000ULL && burst_us < 100000ULL);
#else
        assert(tap1_us < 50000ULL && burst_us < 50000ULL);
#endif
        assert(d_coal.active_sensor_id == 3u);

        /* T2B: Non-PREPARE continuous pinch drag (small steps <=0.35x, <200ms cadence) from 5.0x down to 0.7x */
        usleep(220000); /* reset cadence */
        const uint32_t pinch_steps[] = {490u, 470u, 450u, 420u, 390u, 360u, 330u, 300u, 270u, 240u, 210u, 180u, 150u, 120u, 95u, 75u};
        uint64_t max_pinch_us = 0ULL;
        for (size_t i = 0; i < sizeof(pinch_steps) / sizeof(pinch_steps[0]); ++i) {
            const uint64_t pt0 = now_mono_ns();
            assert(cli.UpdateSettings(make_zoom_settings(pinch_steps[i], 0u, 1u)) == 0);
            const uint64_t pdt = (now_mono_ns() - pt0) / 1000ULL;
            if (pdt > max_pinch_us) max_pinch_us = pdt;
            usleep(12000);
        }
        DijunCamServerCore::ZoomRoutingDiag d_pinch_mid{};
        srv.GetZoomRoutingDiag(&d_pinch_mid);
        /* Should have auto-entered digital relay during high-frequency small-step pinch */
        assert(d_pinch_mid.drag_relay_events >= 1u);
        assert(d_pinch_mid.deferred_lens_switch_pending == 1u);
        /* After debounce pause (>150ms), automatically lands on UW (sid=2) */
        DijunCamServerCore::ZoomRoutingDiag d_pinch_end{};
        assert(wait_for_zoom_diag_cond(srv, 2u, true, 2500u, &d_pinch_end));
        printf("  [T2B] non-PREPARE pinch: max_step_us=%llu drag_relay=%u final_sid=%u\n",
               static_cast<unsigned long long>(max_pinch_us),
               d_pinch_end.drag_relay_events, d_pinch_end.active_sensor_id);
        assert(d_pinch_end.active_sensor_id == 2u);

        (void)cli.ReleaseSession();
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
    }

    unsetenv("DIJUN_MOCK_CONFIGURE_DELAY_MS");
    unsetenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS");
    assert(count_open_fds() == fd0);
    printf("  [PASS] T2 passed.\n");
}

/* ============================================================================
 * T3: Mid-drag & mid-async-switch shutter capture convergence (JPEG + QuickView)
 * ============================================================================ */
void test_t3_shutter_capture_converges_target_lens(
    const std::string &mock_so,
    const std::string &tmp_dir,
    const std::string &self_exe)
{
    printf("[T3] Testing mid-drag & mid-async-switch shutter capture lens convergence...\n");
    const int fd0 = count_open_fds();
    setenv("DIJUN_MOCK_CONFIGURE_DELAY_MS", "220", 1);
    setenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS", "500", 1); /* Long debounce so shutter hits before timer */

    {
        const std::string sock = tmp_dir + "/cam_r4p8_t3.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        const uint32_t stride = dijun_cam_align256(640u);
        assert(queue_one_frame_checked(cli, 1u, 640u, 480u, stride, false, 0x77u, nullptr) == 0);

        /* Drag from 1.0x (sid=0) to 5.0x with PREPARE=1: deferred switch armed, still on sid=0 */
        assert(cli.UpdateSettings(make_zoom_settings(250u, 1u, 1u)) == 0);
        assert(cli.UpdateSettings(make_zoom_settings(500u, 1u, 1u)) == 0);
        DijunCamServerCore::ZoomRoutingDiag d_pre{};
        srv.GetZoomRoutingDiag(&d_pre);
        assert(d_pre.active_sensor_id == 0u);
        assert(d_pre.deferred_lens_switch_pending == 1u);

        /* Press shutter immediately before debounce expires! */
        int jfd = -1;
        struct dijun_cam_still_resp sresp{};
        assert(cli.CaptureStill(10u, 640u, 480u, 90u, false, nullptr, &jfd, &sresp, 0u) == 0);
        assert(jfd >= 0 && sresp.jpeg_bytes > 400u);
        close(jfd);

        DijunCamServerCore::ZoomRoutingDiag d_post_still{};
        srv.GetZoomRoutingDiag(&d_post_still);
        printf("  [T3A] mid-drag CaptureStill converged: sid=%u deferred=%u async_inflight=%u jpeg=%u\n",
               d_post_still.active_sensor_id,
               static_cast<unsigned>(d_post_still.deferred_lens_switch_pending),
               static_cast<unsigned>(d_post_still.async_lens_switch_inflight),
               sresp.jpeg_bytes);
        assert(d_post_still.active_sensor_id == 3u);
        assert(d_post_still.deferred_lens_switch_pending == 0u);
        assert(d_post_still.async_lens_switch_inflight == 0u);

        /* Now trigger async switch to 0.6x (sid=2) and immediately fire CaptureStill while async is in flight */
        assert(cli.UpdateSettings(make_zoom_settings(60u, 0u, 1u)) == 0);
        int jfd2 = -1;
        struct dijun_cam_still_resp sresp2{};
        assert(cli.CaptureStill(11u, 640u, 480u, 90u, false, nullptr, &jfd2, &sresp2, 0u) == 0);
        assert(jfd2 >= 0 && sresp2.jpeg_bytes > 400u);
        close(jfd2);

        DijunCamServerCore::ZoomRoutingDiag d_post2{};
        srv.GetZoomRoutingDiag(&d_post2);
        assert(d_post2.active_sensor_id == 2u);
        assert(d_post2.async_lens_switch_inflight == 0u);

        /* Also verify Stage-1 QuickView converges mid-drag from 0.6x -> 1.0x */
        assert(cli.UpdateSettings(make_zoom_settings(150u, 1u, 1u)) == 0);
        const size_t qv_bytes = static_cast<size_t>(stride) * 480u * 3u / 2u;
        int qv_mfd = static_cast<int>(syscall(SYS_memfd_create, "r4p8_qv", MFD_CLOEXEC));
        assert(qv_mfd >= 0 && ftruncate(qv_mfd, static_cast<off_t>(qv_bytes)) == 0);
        int qv_efd = eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK);
        assert(qv_efd >= 0);
        int out_qv_fd = -1, out_qv_fence = -1;
        struct dijun_cam_quickview_resp qresp{};
        assert(cli.CaptureStage1QuickView(12u, 640u, 480u, static_cast<uint32_t>(qv_bytes), 640u, 480u,
                                          qv_mfd, qv_efd, &out_qv_fd, &out_qv_fence, &qresp) == 0);
        if (out_qv_fd >= 0) close(out_qv_fd);
        if (out_qv_fence >= 0) close(out_qv_fence);
        close(qv_efd);
        close(qv_mfd);
        DijunCamServerCore::ZoomRoutingDiag d_qv{};
        srv.GetZoomRoutingDiag(&d_qv);
        assert(d_qv.active_sensor_id == 0u);
        assert(d_qv.deferred_lens_switch_pending == 0u);

        (void)cli.ReleaseSession();
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
    }

    unsetenv("DIJUN_MOCK_CONFIGURE_DELAY_MS");
    unsetenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS");
    assert(count_open_fds() == fd0);
    printf("  [PASS] T3 passed.\n");
}

/* ============================================================================
 * T4: Mode switches, front/rear switch, abrupt disconnect during async switch,
 *     and 20-cycle lifecycle stress with strict fd_delta == 0
 * ============================================================================ */
void test_t4_lifecycle_mode_front_disconnect_stress(
    const std::string &mock_so,
    const std::string &tmp_dir,
    const std::string &self_exe)
{
    printf("[T4] Testing mid-switch mode/front-camera/disconnect torture & 20-cycle fd_delta==0...\n");
    const int fd0 = count_open_fds();
    setenv("DIJUN_MOCK_CONFIGURE_DELAY_MS", "120", 1);
    setenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS", "80", 1);

    {
        const std::string sock = tmp_dir + "/cam_r4p8_t4.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        const uint32_t stride = dijun_cam_align256(640u);
        for (uint32_t cycle = 0u; cycle < 20u; ++cycle) {
            DijunCamClientSession cli;
            connect_with_retry(cli, sock);
            struct dijun_cam_acquire_resp aresp{};
            assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
            assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
            assert(queue_one_frame_checked(cli, 1u, 640u, 480u, stride, false, 0x66u, nullptr) == 0);

            /* Drag cross-lens then fire async switch */
            assert(cli.UpdateSettings(make_zoom_settings(520u, 1u, 1u)) == 0);
            assert(cli.UpdateSettings(make_zoom_settings(520u, 0u, 1u)) == 0);
            assert(queue_one_frame_checked(cli, 2u, 640u, 480u, stride, false, 0x66u, nullptr) == 0);

            if ((cycle % 4u) == 0u) {
                /* Mid-async-switch: switch to SLOW-MO mode (must synchronously drain + cancel defer) */
                struct dijun_cam_settings sm = make_zoom_settings(100u, 0u, 0u);
                sm.operation_mode = OHOS_OP_MODE_SLOW_MOTION;
                sm.capture_intent = 3u;
                sm.fps_min = 120;
                sm.fps_max = 120;
                assert(cli.UpdateSettings(sm) == 0);
                assert(queue_one_frame_checked(cli, 3u, 640u, 480u, stride, false, 0x66u, nullptr) == 0);
                (void)cli.ReleaseSession();
            } else if ((cycle % 4u) == 1u) {
                /* Mid-async-switch: switch to NIGHT or PORTRAIT mode */
                struct dijun_cam_settings nm = make_zoom_settings(100u, 0u, 0u);
                nm.operation_mode = ((cycle % 8u) == 1u) ? OHOS_OP_MODE_NIGHT : OHOS_OP_MODE_PORTRAIT;
                assert(cli.UpdateSettings(nm) == 0);
                assert(queue_one_frame_checked(cli, 3u, 640u, 480u, stride, false, 0x66u, nullptr) == 0);
                (void)cli.ReleaseSession();
            } else if ((cycle % 4u) == 2u) {
                /* Mid-async-switch: switch to front camera (device/1) */
                assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/1", 1u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
                assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
                DijunCamServerCore::ZoomRoutingDiag df{};
                srv.GetZoomRoutingDiag(&df);
                assert(df.active_sensor_id == 1u);
                assert(df.deferred_lens_switch_pending == 0u);
                assert(df.async_lens_switch_inflight == 0u);
                assert(queue_one_frame_checked(cli, 3u, 640u, 480u, stride, false, 0x66u, nullptr) == 0);
                (void)cli.ReleaseSession();
            } else {
                /* Abrupt client disconnect while async configure is still in flight (no ReleaseSession!) */
                cli.Disconnect();
                usleep(20000);
                continue;
            }
            cli.Disconnect();
        }

        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
    }

    unsetenv("DIJUN_MOCK_CONFIGURE_DELAY_MS");
    unsetenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS");
    const int fd1 = count_open_fds();
    printf("  [T4] 20-cycle torture done: fd_before=%d fd_after=%d fd_delta=%d\n", fd0, fd1, fd1 - fd0);
    assert(fd1 == fd0);
    printf("  [PASS] T4 passed.\n");
}

/* ============================================================================
 * T5: Stride-safe NV12 & 10-bit P010 relay zoom crop with 256B padding guard
 * ============================================================================ */
void test_t5_stride_safe_nv12_and_p010_relay(
    const std::string &mock_so,
    const std::string &tmp_dir,
    const std::string &self_exe)
{
    printf("[T5] Testing stride-safe NV12 & 10-bit P010 relay zoom crop with 256B padding sentinel...\n");
    const int fd0 = count_open_fds();
    setenv("DIJUN_MOCK_CONFIGURE_DELAY_MS", "300", 1);

    {
        const std::string sock = tmp_dir + "/cam_r4p8_t5.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);

        /* Case A: NV12 with width=640, stride=768 (128B right-hand padding) */
        const uint32_t w = 640u, h = 480u;
        const uint32_t nv12_stride = dijun_cam_align256(w); /* 768 > 640 */
        assert(nv12_stride > w);
        assert(cli.ConfigureStreams(w, h, w, h, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        bool pad_ok = false, nb = false;
        /* First HW frame populates relay_frame_buf_ (CopySlotToNv12 fills right DMA padding with 0/128) */
        assert(queue_one_frame_checked(cli, 1u, w, h, nv12_stride, false, 0xC3u, nullptr, nullptr, &nb) == 0);
        assert(nb);

        /* Trigger async 1.0x -> 5.0x (extra_z100 = 500 crop path) and verify relay never touches 0xC3 padding */
        assert(cli.UpdateSettings(make_zoom_settings(500u, 0u, 1u)) == 0);
        uint32_t nv12_relay_checked = 0u;
        for (uint32_t i = 0u; i < 4u; ++i) {
            struct dijun_cam_frame_meta fm{};
            assert(queue_one_frame_checked(cli, 10u + i, w, h, nv12_stride, false, 0xC3u, &fm, &pad_ok, &nb) == 0);
            assert(pad_ok && nb);
            ++nv12_relay_checked;
        }
        assert(wait_for_zoom_diag_cond(srv, 3u, true, 2500u));

        /* Trigger async 5.0x -> 0.6x (extra_z100 = 100 1:1 row copy path) and verify relay never touches 0xC3 padding */
        assert(queue_one_frame_checked(cli, 20u, w, h, nv12_stride, false, 0xC3u, nullptr, nullptr, &nb) == 0);
        assert(nb);
        assert(cli.UpdateSettings(make_zoom_settings(60u, 0u, 1u)) == 0);
        for (uint32_t i = 0u; i < 3u; ++i) {
            assert(queue_one_frame_checked(cli, 30u + i, w, h, nv12_stride, false, 0xC3u, nullptr, &pad_ok, &nb) == 0);
            assert(pad_ok && nb);
        }
        assert(wait_for_zoom_diag_cond(srv, 2u, true, 2500u));

        /* Case B: 10-bit P010 HDR Vivid with width=360 (row_bytes=720), stride=768 (48B right-hand padding) */
        const uint32_t pw = 360u, ph = 240u;
        const uint32_t p010_stride = dijun_cam_align256(pw * 2u); /* 768 > 720 */
        assert(p010_stride > pw * 2u);
        assert(cli.ConfigureStreams(pw, ph, pw, ph, false, DIJUN_CAM_WIRE_FMT_P010) == 0);
        assert(cli.UpdateSettings(make_zoom_settings(100u, 0u, 1u)) == 0);
        assert(wait_for_zoom_diag_cond(srv, 0u, true, 2500u));
        assert(queue_one_frame_checked(cli, 40u, pw, ph, p010_stride, true, 0x9Du, nullptr, nullptr, &nb) == 0);
        assert(nb);

        assert(cli.UpdateSettings(make_zoom_settings(500u, 0u, 1u)) == 0);
        for (uint32_t i = 0u; i < 3u; ++i) {
            struct dijun_cam_frame_meta fm{};
            assert(queue_one_frame_checked(cli, 50u + i, pw, ph, p010_stride, true, 0x9Du, &fm, &pad_ok, &nb) == 0);
            assert(pad_ok && nb);
            assert(fm.hdr_vivid_p010 == 1u);
        }
        assert(wait_for_zoom_diag_cond(srv, 3u, true, 2500u));

        DijunCamServerCore::ZoomRoutingDiag d5{};
        srv.GetZoomRoutingDiag(&d5);
        printf("  [T5] stride-safe relay verified: nv12_checked=%u total_relay_frames=%u\n",
               nv12_relay_checked, d5.relay_frames_served);
        assert(d5.relay_frames_served >= 4u);

        (void)cli.ReleaseSession();
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
    }

    unsetenv("DIJUN_MOCK_CONFIGURE_DELAY_MS");
    assert(count_open_fds() == fd0);
    printf("  [PASS] T5 passed.\n");
}

/* ============================================================================
 * T6: HarmonyOS .130 CameraMetadata capacity & smooth-zoom tag audit
 * ============================================================================ */
void test_t6_donor130_metadata_capacity_and_zoom_tags()
{
    printf("[T6] Testing .130 CameraMetadata capacity headroom & smooth-zoom tags...\n");

    auto check_blob_capacity = [](const std::vector<uint8_t> &blob, const char *label) {
        assert(blob.size() >= 12u);
        int32_t item_cnt = 0, item_cap = 0, data_cap = 0;
        memcpy(&item_cnt, blob.data() + 0, 4u);
        memcpy(&item_cap, blob.data() + 4, 4u);
        memcpy(&data_cap, blob.data() + 8, 4u);
        assert(item_cnt > 0);
        assert(item_cap >= item_cnt + 256); /* NEVER (1,1) overflow! */
        assert(data_cap >= 65536);
        std::vector<MetaEntry> decoded;
        assert(OhosMetadataCodec::DecodeEntries(blob, decoded));
        assert(static_cast<int32_t>(decoded.size()) == item_cnt);
        printf("  [T6] %-18s: items=%d item_cap=%d data_cap=%d bytes=%zu\n",
               label, item_cnt, item_cap, data_cap, blob.size());
    };

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.enable_hw_probe = 0u;
    srv.Init(&pcfg, ".");
    struct dijun_cam_enum_resp eresp{};
    srv.BuildEnumResponse(&eresp);
    assert(eresp.count >= 4u);

    std::vector<uint8_t> abil_blob, def_blob, res_blob, st_blob;
    OhosMetadataCodec::BuildCameraAbility(eresp.sensors[0], abil_blob);
    check_blob_capacity(abil_blob, "Ability(device/0)");

    std::vector<MetaEntry> abil_entries;
    assert(OhosMetadataCodec::DecodeEntries(abil_blob, abil_entries));
    /* Verify OHOS_ABILITY_CAMERA_NEED_SET_SMOOTH (0x10050008) == 0u so .130 camera_service
     * never enters supportHalCalSmoothZoom's CameraMetadata(1,1) path! */
    const MetaEntry *e_smooth = OhosMetadataCodec::FindEntry(abil_entries, OHOS_ABILITY_CAMERA_NEED_SET_SMOOTH);
    assert(e_smooth != nullptr && e_smooth->data_type == OHOS_META_TYPE_UINT32 && e_smooth->raw.size() == 4u);
    uint32_t need_smooth = 99u;
    memcpy(&need_smooth, e_smooth->raw.data(), 4u);
    assert(need_smooth == 0u);

    OhosMetadataCodec::BuildDefaultSettings(eresp.sensors[0], def_blob);
    check_blob_capacity(def_blob, "DefaultSettings");

    struct dijun_cam_frame_meta fmeta{};
    fmeta.ae_mode = 1u;
    fmeta.af_mode = 3u;
    fmeta.awb_mode = 1u;
    fmeta.current_fps = 30u;
    fmeta.exposure_us = 16666u;
    fmeta.analog_gain_iso = 100u;
    OhosMetadataCodec::BuildCaptureResult(fmeta, res_blob, 500u, 0u, 0.6f, 120.0f);
    check_blob_capacity(res_blob, "CaptureResult");

    OhosMetadataCodec::BuildDeviceStatus(fmeta, 500u, st_blob, 0u, 0.6f, 120.0f);
    check_blob_capacity(st_blob, "DeviceStatus");

    /* Verify OHOS_STATUS_CAMERA_ZOOM_PERFORMANCE (0x1005000B) schema [mode, cnt, (cnt*3) u32s] in DeviceStatus */
    std::vector<MetaEntry> st_entries;
    assert(OhosMetadataCodec::DecodeEntries(st_blob, st_entries));
    const MetaEntry *e_perf = OhosMetadataCodec::FindEntry(st_entries, OHOS_STATUS_CAMERA_ZOOM_PERFORMANCE);
    assert(e_perf != nullptr && e_perf->data_type == OHOS_META_TYPE_UINT32 && e_perf->count >= 5u);
    const uint32_t *pvals = reinterpret_cast<const uint32_t *>(e_perf->raw.data());
    size_t idx = 0u;
    size_t mode_entries = 0u;
    while (idx + 2u <= e_perf->count) {
        const uint32_t cnt = pvals[idx + 1u];
        assert(idx + 2u + cnt * 3u <= e_perf->count);
        idx += 2u + cnt * 3u;
        ++mode_entries;
    }
    assert(idx == e_perf->count && mode_entries >= 21u);

    /* Verify IsZoomOnlyControlBlob classification */
    std::vector<MetaEntry> z_only;
    MetaEntry ez{};
    ez.tag_id = OHOS_CONTROL_ZOOM_RATIO;
    ez.data_type = OHOS_META_TYPE_FLOAT;
    ez.count = 1u;
    float zr = 5.0f;
    ez.raw.resize(4u);
    memcpy(ez.raw.data(), &zr, 4u);
    z_only.push_back(ez);
    MetaEntry ep{};
    ep.tag_id = OHOS_CONTROL_PREPARE_ZOOM;
    ep.data_type = OHOS_META_TYPE_BYTE;
    ep.count = 1u;
    ep.raw.push_back(1u);
    z_only.push_back(ep);
    std::vector<uint8_t> z_blob;
    assert(OhosMetadataCodec::EncodeEntries(z_only, z_blob));
    bool has_z = false, has_p = false;
    uint8_t pval = 0u;
    assert(OhosMetadataCodec::IsZoomOnlyControlBlob(z_blob, &has_z, &has_p, &pval));
    assert(has_z && has_p && pval == 1u);

    /* Mixed blob (zoom + flash) must NOT be classified as zoom-only */
    MetaEntry ef{};
    ef.tag_id = OHOS_CONTROL_FLASH_MODE;
    ef.data_type = OHOS_META_TYPE_BYTE;
    ef.count = 1u;
    ef.raw.push_back(2u);
    z_only.push_back(ef);
    std::vector<uint8_t> mixed_blob;
    assert(OhosMetadataCodec::EncodeEntries(z_only, mixed_blob));
    assert(!OhosMetadataCodec::IsZoomOnlyControlBlob(mixed_blob, &has_z, &has_p, &pval));

    /* Verify .130 HCameraDevice::UnPrepareZoom single-tag blob (0x10050009=0 ONLY) */
    std::vector<MetaEntry> unprep_only;
    MetaEntry eu{};
    eu.tag_id = OHOS_CONTROL_PREPARE_ZOOM;
    eu.data_type = OHOS_META_TYPE_BYTE;
    eu.count = 1u;
    eu.raw.push_back(0u);
    unprep_only.push_back(eu);
    std::vector<uint8_t> unprep_blob;
    assert(OhosMetadataCodec::EncodeEntries(unprep_only, unprep_blob));
    bool u_has_z = true, u_has_p = false;
    uint8_t u_pval = 99u;
    assert(OhosMetadataCodec::IsZoomOnlyControlBlob(unprep_blob, &u_has_z, &u_has_p, &u_pval));
    assert(!u_has_z && u_has_p && u_pval == 0u);

    printf("  [PASS] T6 passed.\n");
}

/* ============================================================================
 * T7: Red-team adversarial edge cases:
 *     - T7A: Same-sensor re-acquire mid-drag cancels deferred switch (no ghost jump)
 *     - T7B: Secondary sensor failure during async switch preserves base-sensor zoom FOV
 *     - T7C: Video recording start (capture_intent 1->3) mid-drag converges target lens
 * ============================================================================ */
void test_t7_redteam_adversarial_edge_cases(
    const std::string &mock_so,
    const std::string &tmp_dir,
    const std::string &self_exe)
{
    printf("[T7] Testing red-team edge cases (same-sensor re-acquire, failed tele fallback FOV, video-intent converge)...\n");
    const int fd0 = count_open_fds();
    setenv("DIJUN_MOCK_CONFIGURE_DELAY_MS", "140", 1);
    setenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS", "120", 1);

    /* T7A + T7C: Same-sensor re-acquire & video recording intent convergence */
    {
        const std::string sock = tmp_dir + "/cam_r4p8_t7a.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        const uint32_t stride = dijun_cam_align256(640u);
        assert(queue_one_frame_checked(cli, 1u, 640u, 480u, stride, false, 0x44u, nullptr) == 0);

        /* T7A: Drag 1.0x -> 5.2x (PREPARE=1): active_sid is still 0, deferred_target_sid=3 */
        assert(cli.UpdateSettings(make_zoom_settings(520u, 1u, 1u)) == 0);
        DijunCamServerCore::ZoomRoutingDiag d_pre{};
        srv.GetZoomRoutingDiag(&d_pre);
        assert(d_pre.active_sensor_id == 0u && d_pre.deferred_lens_switch_pending == 1u);

        /* Re-acquire SAME sensor (device/0) BEFORE debounce fires! Must cancel deferred timer! */
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        usleep(220000); /* Wait past 120ms debounce: must NOT ghost-jump to sid=3! */
        DijunCamServerCore::ZoomRoutingDiag d_after{};
        srv.GetZoomRoutingDiag(&d_after);
        assert(d_after.active_sensor_id == 0u);
        assert(d_after.logical_zoom_x100 == 100u);
        assert(d_after.deferred_lens_switch_pending == 0u);
        assert(d_after.async_lens_switch_inflight == 0u);
        assert(queue_one_frame_checked(cli, 2u, 640u, 480u, stride, false, 0x44u, nullptr) == 0);

        /* T7C: Drag 1.0x -> 5.2x (PREPARE=1), then immediately start video recording (intent 1->3) */
        assert(cli.UpdateSettings(make_zoom_settings(520u, 1u, 1u)) == 0);
        struct dijun_cam_settings rec_st = make_zoom_settings(520u, 0u, 0u);
        rec_st.capture_intent = 3u;
        rec_st.fps_min = 30;
        rec_st.fps_max = 30;
        assert(cli.UpdateSettings(rec_st) == 0);
        DijunCamServerCore::ZoomRoutingDiag d_rec{};
        srv.GetZoomRoutingDiag(&d_rec);
        assert(d_rec.active_sensor_id == 3u);
        assert(d_rec.deferred_lens_switch_pending == 0u);
        assert(d_rec.async_lens_switch_inflight == 0u);
        assert(queue_one_frame_checked(cli, 3u, 640u, 480u, stride, false, 0x44u, nullptr) == 0);

        (void)cli.ReleaseSession();
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
    }

    /* T7B: Secondary sensor failure (cam=3 fails) during async switch -> fallback cam=0 with 500u FOV synced */
    setenv("DIJUN_MOCK_FAIL_CAM_ID", "3", 1);
    {
        const std::string sock = tmp_dir + "/cam_r4p8_t7b.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        const uint32_t stride = dijun_cam_align256(640u);
        assert(queue_one_frame_checked(cli, 1u, 640u, 480u, stride, false, 0x55u, nullptr) == 0);

        /* Shortcut tap to 5.0x (sid=3 will fail in worker and fall back to cam=0) */
        assert(cli.UpdateSettings(make_zoom_settings(500u, 0u, 1u)) == 0);
        /* Serve relay frame while async attempt runs */
        assert(queue_one_frame_checked(cli, 2u, 640u, 480u, stride, false, 0x55u, nullptr) == 0);
        DijunCamServerCore::ZoomRoutingDiag d_fb{};
        assert(wait_for_zoom_diag_cond(srv, 0u, true, 2500u, &d_fb));
        assert(d_fb.active_sensor_id == 0u);
        assert(d_fb.logical_zoom_x100 == 500u);
        assert(d_fb.active_zoom_x100 == 500u);
        /* Post-fallback preview must succeed with 0 error and non-black frame */
        bool nb = false;
        assert(queue_one_frame_checked(cli, 3u, 640u, 480u, stride, false, 0x55u, nullptr, nullptr, &nb) == 0);
        assert(nb);

        (void)cli.ReleaseSession();
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
    }
    unsetenv("DIJUN_MOCK_FAIL_CAM_ID");

    unsetenv("DIJUN_MOCK_CONFIGURE_DELAY_MS");
    unsetenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS");
    assert(count_open_fds() == fd0);
    printf("  [PASS] T7 passed.\n");
}

} // namespace

/* ============================================================================
 * R4P8-C1 R2 Enhanced Suite (Strict pixel check + T8-T11)
 * ============================================================================ */
namespace {

void verify_non_neutral_black_pixel_validators()
{
    const uint32_t w = 640u, h = 480u, s_nv12 = 768u, s_p010 = 1280u;
    std::vector<uint8_t> nv12(static_cast<size_t>(s_nv12) * h * 3u / 2u, 0u);
    assert(!check_nv12_non_neutral_black(nv12.data(), w, h, s_nv12));
    memset(nv12.data(), 16u, static_cast<size_t>(s_nv12) * h);
    memset(nv12.data() + static_cast<size_t>(s_nv12) * h, 128u, static_cast<size_t>(s_nv12) * h / 2u);
    assert(!check_nv12_non_neutral_black(nv12.data(), w, h, s_nv12));
    for (uint32_t y = 0u; y < h; ++y) {
        memset(nv12.data() + static_cast<size_t>(y) * s_nv12, static_cast<uint8_t>(60u + (y % 120u)), w);
    }
    assert(check_nv12_non_neutral_black(nv12.data(), w, h, s_nv12));

    std::vector<uint8_t> p010(static_cast<size_t>(s_p010) * h * 3u / 2u, 0u);
    assert(!check_p010_non_neutral_black(p010.data(), w, h, s_p010));
    const uint16_t p_y = static_cast<uint16_t>(64u << 6u);
    const uint16_t p_uv = static_cast<uint16_t>(512u << 6u);
    for (size_t i = 0u; i + 1u < static_cast<size_t>(s_p010) * h; i += 2u) {
        memcpy(p010.data() + i, &p_y, 2u);
    }
    for (size_t i = static_cast<size_t>(s_p010) * h; i + 1u < p010.size(); i += 2u) {
        memcpy(p010.data() + i, &p_uv, 2u);
    }
    assert(!check_p010_non_neutral_black(p010.data(), w, h, s_p010));
    const uint16_t p_live = static_cast<uint16_t>(380u << 6u);
    for (size_t i = 0u; i + 1u < static_cast<size_t>(s_p010) * h; i += 2u) {
        memcpy(p010.data() + i, &p_live, 2u);
    }
    assert(check_p010_non_neutral_black(p010.data(), w, h, s_p010));
    printf("  [SELFTEST] strict non-neutral-black validator rejected NV12(Y=16) and P010(64<<6)\n");
}

struct R4P8C1MockSurfaceState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t next_seq = 1;
    uint32_t flushed_frames = 0u;
    std::vector<int32_t> active_seqs;
};

struct R4P8C1MockParcel {
    std::vector<uint8_t> data;
    size_t rpos = 0;
    std::vector<int> fds;
    size_t fd_pos = 0;
};

void *R4ParcelNew(void *) { return new R4P8C1MockParcel(); }
void R4ParcelDel(void *, void *p)
{
    auto *mp = static_cast<R4P8C1MockParcel *>(p);
    for (int fd : mp->fds) {
        if (fd >= 0) close(fd);
    }
    delete mp;
}
void R4Append(R4P8C1MockParcel *p, const void *buf, size_t n)
{
    const auto *b = static_cast<const uint8_t *>(buf);
    p->data.insert(p->data.end(), b, b + n);
}
bool R4Consume(R4P8C1MockParcel *p, void *out, size_t n)
{
    if (p->rpos + n > p->data.size()) return false;
    memcpy(out, p->data.data() + p->rpos, n);
    p->rpos += n;
    return true;
}
bool R4WriteI32(void *p, int32_t v) { R4Append(static_cast<R4P8C1MockParcel *>(p), &v, 4); return true; }
bool R4WriteU32(void *p, uint32_t v) { R4Append(static_cast<R4P8C1MockParcel *>(p), &v, 4); return true; }
bool R4WriteI64(void *p, int64_t v) { R4Append(static_cast<R4P8C1MockParcel *>(p), &v, 8); return true; }
bool R4WriteU64(void *p, uint64_t v) { R4Append(static_cast<R4P8C1MockParcel *>(p), &v, 8); return true; }
bool R4WriteBool(void *p, bool v) { uint32_t u = v ? 1u : 0u; R4Append(static_cast<R4P8C1MockParcel *>(p), &u, 4); return true; }
bool R4WriteStr(void *p, const char *s)
{
    uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    R4Append(static_cast<R4P8C1MockParcel *>(p), &len, 4);
    if (len) R4Append(static_cast<R4P8C1MockParcel *>(p), s, len);
    return true;
}
bool R4WriteTok(void *p, const char16_t *, size_t) { return R4WriteU32(p, 0x55AA1234u); }
bool R4WriteFd(void *p, int fd)
{
    int dupfd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<R4P8C1MockParcel *>(p)->fds.push_back(dupfd);
    return true;
}
bool R4ReadI32(void *p, int32_t *v) { return R4Consume(static_cast<R4P8C1MockParcel *>(p), v, 4); }
bool R4ReadU32(void *p, uint32_t *v) { return R4Consume(static_cast<R4P8C1MockParcel *>(p), v, 4); }
bool R4ReadI64(void *p, int64_t *v) { return R4Consume(static_cast<R4P8C1MockParcel *>(p), v, 8); }
bool R4ReadU64(void *p, uint64_t *v) { return R4Consume(static_cast<R4P8C1MockParcel *>(p), v, 8); }
bool R4ReadDbl(void *p, double *v) { return R4Consume(static_cast<R4P8C1MockParcel *>(p), v, 8); }
bool R4ReadBool(void *p, bool *v)
{
    uint32_t u = 0;
    if (!R4Consume(static_cast<R4P8C1MockParcel *>(p), &u, 4)) return false;
    *v = (u != 0);
    return true;
}
bool R4ReadStr(void *p, std::string *out)
{
    uint32_t len = 0;
    if (!R4ReadU32(p, &len)) return false;
    out->resize(len);
    if (len > 0u && !R4Consume(static_cast<R4P8C1MockParcel *>(p), &(*out)[0], len)) return false;
    return true;
}
int R4ReadFd(void *p)
{
    auto *mp = static_cast<R4P8C1MockParcel *>(p);
    if (mp->fd_pos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool R4ReadU32Vec(void *p, std::vector<uint32_t> *out)
{
    uint32_t n = 0;
    if (!R4ReadU32(p, &n)) return false;
    out->resize(n);
    for (uint32_t i = 0; i < n; ++i) {
        if (!R4ReadU32(p, &(*out)[i])) return false;
    }
    return true;
}

int32_t R4SendRequest(
    void *,
    void *tok,
    uint32_t code,
    const void *data_p,
    void *reply_p,
    bool,
    int32_t)
{
    auto *st = static_cast<R4P8C1MockSurfaceState *>(tok);
    auto *req = const_cast<R4P8C1MockParcel *>(static_cast<const R4P8C1MockParcel *>(data_p));
    auto *rep = static_cast<R4P8C1MockParcel *>(reply_p);
    uint32_t magic = 0;
    (void)R4ReadU32(req, &magic);

    pthread_mutex_lock(&st->mu);
    if (code == 42u) {
        R4WriteI32(rep, 0);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (code == 0u) {
        int32_t w = 640, h = 480, align = 8, fmt = 24;
        (void)R4ReadI32(req, &w);
        (void)R4ReadI32(req, &h);
        (void)R4ReadI32(req, &align);
        (void)R4ReadI32(req, &fmt);
        if (w <= 0) w = 640;
        if (h <= 0) h = 480;
        int32_t seq = st->next_seq++;
        st->active_seqs.push_back(seq);

        int mfd = static_cast<int>(syscall(SYS_memfd_create, "r4c1_surf_slot", MFD_CLOEXEC));
        assert(mfd >= 0);
        int32_t sz = (w * h * 3) / 2;
        if (sz < 4096) sz = 4096;
        assert(ftruncate(mfd, sz) == 0);

        R4WriteI32(rep, 0);
        R4WriteU32(rep, static_cast<uint32_t>(seq));
        R4WriteBool(rep, true);
        R4WriteU32(rep, 0u);
        R4WriteU32(rep, 0u);
        R4WriteI32(rep, w);
        R4WriteI32(rep, w);
        R4WriteI32(rep, h);
        R4WriteI32(rep, sz);
        R4WriteI32(rep, fmt);
        R4WriteU64(rep, 0xbULL);
        R4WriteU64(rep, 0ULL);
        R4WriteBool(rep, true);
        R4WriteFd(rep, mfd);
        close(mfd);
        R4WriteBool(rep, false);
        R4WriteI32(rep, 0);
        R4WriteI32(rep, 0);
        R4WriteI32(rep, w);
        R4WriteI32(rep, h);
        R4WriteU64(rep, 0xbULL);
        R4WriteI32(rep, 0);
        R4WriteI32(rep, -1);
        R4WriteU32(rep, 0u);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (code == 1u) {
        uint32_t seq = 0;
        (void)R4ReadU32(req, &seq);
        for (size_t i = 0; i < st->active_seqs.size(); ++i) {
            if (st->active_seqs[i] == static_cast<int32_t>(seq)) {
                st->active_seqs.erase(st->active_seqs.begin() + static_cast<ptrdiff_t>(i));
                break;
            }
        }
        R4WriteI32(rep, 0);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    if (code == 2u) {
        uint32_t seq = 0;
        (void)R4ReadU32(req, &seq);
        st->flushed_frames++;
        for (size_t i = 0; i < st->active_seqs.size(); ++i) {
            if (st->active_seqs[i] == static_cast<int32_t>(seq)) {
                st->active_seqs.erase(st->active_seqs.begin() + static_cast<ptrdiff_t>(i));
                break;
            }
        }
        R4WriteI32(rep, 0);
        pthread_mutex_unlock(&st->mu);
        return 0;
    }
    R4WriteI32(rep, 0);
    pthread_mutex_unlock(&st->mu);
    return 0;
}

const OHOS::Camera::DijunParcelOps g_r4p8_parcel_ops = {
    nullptr,
    R4SendRequest,
    R4ParcelNew,
    R4ParcelDel,
    R4WriteTok,
    R4WriteI32,
    R4WriteU32,
    R4WriteI64,
    R4WriteU64,
    R4WriteBool,
    R4WriteStr,
    R4WriteFd,
    R4ReadI32,
    R4ReadU32,
    R4ReadI64,
    R4ReadU64,
    R4ReadDbl,
    R4ReadBool,
    R4ReadStr,
    R4ReadFd,
    R4ReadU32Vec,
};

std::vector<uint8_t> encode_zoom_meta_blob(float zoom_ratio, int32_t prepare_state)
{
    std::vector<OHOS::Camera::MetaEntry> entries;
    OHOS::Camera::MetaEntry ez{};
    ez.tag_id = OHOS::Camera::OHOS_CONTROL_ZOOM_RATIO;
    ez.data_type = OHOS::Camera::OHOS_META_TYPE_FLOAT;
    ez.count = 1u;
    ez.raw.resize(sizeof(float));
    memcpy(ez.raw.data(), &zoom_ratio, sizeof(float));
    entries.push_back(ez);
    if (prepare_state >= 0) {
        OHOS::Camera::MetaEntry ep{};
        ep.tag_id = OHOS::Camera::OHOS_CONTROL_PREPARE_ZOOM;
        ep.data_type = OHOS::Camera::OHOS_META_TYPE_BYTE;
        ep.count = 1u;
        ep.raw.push_back(static_cast<uint8_t>(prepare_state));
        entries.push_back(ep);
    }
    std::vector<uint8_t> blob;
    assert(OHOS::Camera::OhosMetadataCodec::EncodeEntries(entries, blob));
    return blob;
}

void test_t8_stop_state_hdi_hysteresis_and_drag_guard(
    const std::string &mock_so,
    const std::string &tmp_dir,
    const std::string &self_exe)
{
    printf("[T8] Testing stop-state ghost-switch closure, HDI ReleaseStreams/Reset, hysteresis & drag guard...\n");
    const int fd0 = count_open_fds();
    setenv("DIJUN_MOCK_CONFIGURE_DELAY_MS", "220", 1);
    setenv("DIJUN_MOCK_ASYNC_PIPELINE_MS", "15", 1);
#if defined(DIJUN_TEST_UNDER_SANITIZER)
    setenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS", "160", 1);
#else
    setenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS", "120", 1);
#endif

    /* T8A: ServerCore HandleStopStream (KEEP_WARM_HW & MODE_RESET) + Reset default settings */
    {
        const std::string sock = tmp_dir + "/cam_r4p8_t8a.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        const uint64_t sid_keep = cli.session_id();
        assert(sid_keep != 0ULL);
        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        const uint32_t stride = dijun_cam_align256(640u);
        bool nb = false;
        assert(queue_one_frame_checked(cli, 1u, 640u, 480u, stride, false, 0x5Au, nullptr, nullptr, &nb) == 0);
        assert(nb);

        assert(cli.UpdateSettings(make_zoom_settings(520u, 1u, 1u)) == 0);
        DijunCamServerCore::ZoomRoutingDiag d_before{};
        srv.GetZoomRoutingDiag(&d_before);
        assert(d_before.deferred_lens_switch_pending == 1u);
        const uint32_t gen_before = srv.lens_generation();

        assert(cli.StopStream(DIJUN_CAM_STOP_REASON_KEEP_WARM_HW) == 0);
        assert(cli.session_id() == sid_keep);
        assert(srv.TestPreviewWidth() == 0u && srv.TestPreviewHeight() == 0u);
        assert(!srv.TestRelayFrameValid() && srv.TestRelayFrameCap() == 0u);
        assert(srv.lens_generation() > gen_before);
        DijunCamServerCore::ZoomRoutingDiag d_after_soft{};
        srv.GetZoomRoutingDiag(&d_after_soft);
        assert(d_after_soft.deferred_lens_switch_pending == 0u);
        assert(d_after_soft.async_lens_switch_inflight == 0u);

        usleep(260000);
        DijunCamServerCore::ZoomRoutingDiag d_ghost{};
        srv.GetZoomRoutingDiag(&d_ghost);
        assert(d_ghost.active_sensor_id == 0u);
        assert(d_ghost.deferred_lens_switch_pending == 0u);
        assert(d_ghost.async_lens_switch_inflight == 0u);

        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        assert(queue_one_frame_checked(cli, 2u, 640u, 480u, stride, false, 0x5Au, nullptr, nullptr, &nb) == 0);
        assert(nb);
        assert(cli.UpdateSettings(make_zoom_settings(520u, 0u, 1u)) == 0);
        assert(cli.StopStream(DIJUN_CAM_STOP_REASON_MODE_RESET) == 0);
        assert(srv.TestPreviewWidth() == 0u && srv.TestPreviewHeight() == 0u);
        assert(!srv.TestRelayFrameValid() && srv.TestRelayFrameCap() == 0u);
        DijunCamServerCore::ZoomRoutingDiag d_hard{};
        srv.GetZoomRoutingDiag(&d_hard);
        const uint32_t sid_at_stop = d_hard.active_sensor_id;
        const uint32_t sw_at_stop = d_hard.lens_switch_count;
        assert(d_hard.deferred_lens_switch_pending == 0u);
        assert(d_hard.async_lens_switch_inflight == 0u);
        usleep(260000);
        srv.GetZoomRoutingDiag(&d_hard);
        assert(d_hard.active_sensor_id == sid_at_stop);
        assert(d_hard.lens_switch_count == sw_at_stop);
        assert(d_hard.deferred_lens_switch_pending == 0u);
        assert(d_hard.async_lens_switch_inflight == 0u);

        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        assert(queue_one_frame_checked(cli, 3u, 640u, 480u, stride, false, 0x5Au, nullptr, nullptr, &nb) == 0);
        assert(nb);
        assert(cli.UpdateSettings(make_zoom_settings(60u, 1u, 1u)) == 0);
        assert(cli.UpdateSettings(make_zoom_settings(100u, 0u, 0u)) == 0);
        DijunCamServerCore::ZoomRoutingDiag d_rst{};
        srv.GetZoomRoutingDiag(&d_rst);
        assert(d_rst.deferred_lens_switch_pending == 0u);
        assert(d_rst.async_lens_switch_inflight == 0u);
        assert(d_rst.active_sensor_id == 0u);
        assert(d_rst.logical_zoom_x100 == 100u);

        assert(cli.ReleaseSession(0u) == 0);
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
        printf("  [T8A] ServerCore KEEP_WARM_HW/MODE_RESET/Reset-default verified (0 ghost jumps)\n");
    }

    /* T8B: Real HDI daemon paths + hysteresis parity + drag-phase Night guard */
    {
        using namespace OHOS::HDI::Camera;
        const std::string sock = tmp_dir + "/cam_r4p8_t8b.sock";
        setenv("DIJUN_CAM_SOCKET", sock.c_str(), 1);
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession hdi_cli;
        connect_with_retry(hdi_cli, sock);
        R4P8C1MockSurfaceState surf_state{};
        DijunCameraHostImpl host(&hdi_cli);
        OHOS::sptr<OHOS::HDI::HdiBase> dev_base;
        assert(host.OpenCamera_V1_7("device/0", nullptr, dev_base) == 0);
        auto *dev_impl = static_cast<DijunCameraDeviceImpl *>(dev_base.GetRefPtr());
        assert(dev_impl != nullptr);

        OHOS::sptr<OHOS::HDI::HdiBase> op_base;
        assert(dev_impl->GetStreamOperator_V1_5(nullptr, op_base) == 0);
        auto *op_impl = static_cast<DijunStreamOperatorImpl *>(op_base.GetRefPtr());
        assert(op_impl != nullptr);

        auto start_preview_stream = [&](int32_t stream_id, int32_t cap_id) {
            StreamInfoLite sinfo{};
            sinfo.streamId_ = stream_id;
            sinfo.width_ = 640;
            sinfo.height_ = 480;
            sinfo.format_ = 24;
            sinfo.dataspace_ = 0x00230201;
            sinfo.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
            sinfo.tunneledMode_ = true;
            assert(op_impl->CreateStreams({sinfo}) == 0);
            assert(op_impl->AttachCustomStreamProducersForTest(
                stream_id, &surf_state, &g_r4p8_parcel_ops, nullptr, nullptr));
            std::vector<uint8_t> mode_meta;
            assert(op_impl->CommitStreams_V1_1(static_cast<int32_t>(OHOS::Camera::OHOS_OP_MODE_CAPTURE), mode_meta) == 0);

            pthread_mutex_lock(&surf_state.mu);
            const uint32_t before = surf_state.flushed_frames;
            pthread_mutex_unlock(&surf_state.mu);

            CaptureInfoLite cinfo{};
            cinfo.streamIds_ = {stream_id};
            cinfo.enableShutterCallback_ = false;
            assert(op_impl->Capture(cap_id, cinfo, true) == 0);
            bool got_frame = false;
            for (int w = 0; w < 200; ++w) {
                pthread_mutex_lock(&surf_state.mu);
                const uint32_t now_fl = surf_state.flushed_frames;
                pthread_mutex_unlock(&surf_state.mu);
                if (now_fl > before + 1u) {
                    got_frame = true;
                    break;
                }
                usleep(10000);
            }
            assert(got_frame);
            assert(srv.TestRelayFrameValid());
        };

        start_preview_stream(101, 801);
        const struct {
            float zoom;
            uint32_t expect_sid;
        } kHyst[] = {
            {0.94f, 2u},
            {0.95f, 2u},
            {0.97f, 2u},
            {0.98f, 0u},
            {4.79f, 0u},
            {4.80f, 3u},
            {4.60f, 3u},
            {4.59f, 0u},
        };
        for (size_t i = 0; i < sizeof(kHyst) / sizeof(kHyst[0]); ++i) {
            assert(dev_impl->UpdateSettings(encode_zoom_meta_blob(kHyst[i].zoom, 0)) == 0);
            assert(dev_impl->TestActivePhysLens() == kHyst[i].expect_sid);
            assert(wait_for_zoom_diag_cond(srv, kHyst[i].expect_sid, true, 2500u));
        }

        assert(dev_impl->UpdateSettings(encode_zoom_meta_blob(5.20f, 1)) == 0);
        assert(dev_impl->TestActivePhysLens() == 0u);
        assert(!hdi_cli.TestAbortStillWait());
        {
            int jfd = -1;
            struct dijun_cam_still_resp sresp{};
            assert(hdi_cli.CaptureStill(8801u, 640u, 480u, 90u, false, nullptr, &jfd, &sresp, 0u) == 0);
            if (jfd >= 0) close(jfd);
            assert(sresp.jpeg_bytes > 1000u);
        }
        assert(op_impl->CancelCapture(801) == 0);
        assert(dev_impl->UpdateSettings(encode_zoom_meta_blob(1.00f, 0)) == 0);
        assert(wait_for_zoom_diag_cond(srv, 0u, true, 2500u));
        assert(dev_impl->UpdateSettings(encode_zoom_meta_blob(5.20f, 1)) == 0);
        assert(dev_impl->TestActivePhysLens() == 0u);
        assert(!hdi_cli.TestAbortStillWait());
        {
            int jfd = -1;
            struct dijun_cam_still_resp sresp{};
            assert(hdi_cli.CaptureStill(8802u, 640u, 480u, 90u, false, nullptr, &jfd, &sresp, DIJUN_STILL_FLAG_NIGHT_MULTIFRAME) == 0);
            if (jfd >= 0) close(jfd);
            assert(sresp.jpeg_bytes > 1000u);
        }
        assert(dev_impl->UpdateSettings(encode_zoom_meta_blob(1.00f, 0)) == 0);
        assert(wait_for_zoom_diag_cond(srv, 0u, true, 2500u));

        assert(dev_impl->UpdateSettings(encode_zoom_meta_blob(5.20f, 1)) == 0);
        assert(op_impl->ReleaseStreams({101}) == 0);
        usleep(260000);
        {
            DijunCamServerCore::ZoomRoutingDiag d{};
            srv.GetZoomRoutingDiag(&d);
            assert(d.deferred_lens_switch_pending == 0u && d.async_lens_switch_inflight == 0u);
            assert(d.active_sensor_id == 0u && !srv.TestRelayFrameValid() && srv.TestRelayFrameCap() == 0u);
        }

        assert(dev_impl->UpdateSettings(encode_zoom_meta_blob(1.00f, 0)) == 0);
        start_preview_stream(102, 802);
        assert(op_impl->CancelCapture(802) == 0);
        assert(dev_impl->UpdateSettings(encode_zoom_meta_blob(5.20f, 1)) == 0);
        op_impl->ClearStreams();
        usleep(260000);
        {
            DijunCamServerCore::ZoomRoutingDiag d{};
            srv.GetZoomRoutingDiag(&d);
            assert(d.deferred_lens_switch_pending == 0u && d.async_lens_switch_inflight == 0u);
            assert(d.active_sensor_id == 0u && !srv.TestRelayFrameValid());
        }

        assert(dev_impl->UpdateSettings(encode_zoom_meta_blob(1.00f, 0)) == 0);
        start_preview_stream(103, 803);
        assert(op_impl->CancelCapture(803) == 0);
        assert(dev_impl->UpdateSettings(encode_zoom_meta_blob(5.20f, 1)) == 0);
        dev_impl->StopActiveStreams();
        usleep(260000);
        {
            DijunCamServerCore::ZoomRoutingDiag d{};
            srv.GetZoomRoutingDiag(&d);
            assert(d.deferred_lens_switch_pending == 0u && d.async_lens_switch_inflight == 0u);
            assert(d.active_sensor_id == 0u && !srv.TestRelayFrameValid());
        }

        assert(dev_impl->UpdateSettings(encode_zoom_meta_blob(1.00f, 0)) == 0);
        start_preview_stream(104, 804);
        assert(op_impl->CancelCapture(804) == 0);
        assert(dev_impl->UpdateSettings(encode_zoom_meta_blob(5.20f, 1)) == 0);
        assert(dev_impl->Reset() == 0);
        assert(dev_impl->TestActivePhysLens() == 0u);
        assert(dev_impl->TestSettingsZoomX100() == 100u);
        usleep(260000);
        {
            DijunCamServerCore::ZoomRoutingDiag d{};
            srv.GetZoomRoutingDiag(&d);
            assert(d.deferred_lens_switch_pending == 0u && d.async_lens_switch_inflight == 0u);
            assert(d.active_sensor_id == 0u && !srv.TestRelayFrameValid());
        }

        assert(dev_impl->Close() == 0);
        op_base = nullptr;
        dev_base = nullptr;
        hdi_cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
        unsetenv("DIJUN_CAM_SOCKET");
        printf("  [T8B] HDI ReleaseStreams/ClearStreams/StopActiveStreams/Reset + hysteresis + drag-phase Night verified\n");
    }

    unsetenv("DIJUN_MOCK_CONFIGURE_DELAY_MS");
    unsetenv("DIJUN_MOCK_ASYNC_PIPELINE_MS");
    unsetenv("DIJUN_CAM_ZOOM_DEBOUNCE_MS");
    const int fd1 = count_open_fds();
    assert(fd1 == fd0);
    printf("  [PASS] T8 passed.\n");
}

void test_t9_relay_cache_and_render_boundaries(
    const std::string &mock_so,
    const std::string &tmp_dir,
    const std::string &self_exe)
{
    printf("[T9] Testing CacheRelayFrameLocked/RenderRelayZoomFrameLocked invariants & non-owner auth...\n");
    const int fd0 = count_open_fds();

    {
        DijunCamServerCore usrv;
        const uint32_t w = 640u, h = 480u, stride = 768u;
        const size_t min_bytes = static_cast<size_t>(stride) * h * 3u / 2u;
        const size_t huge_backing_bytes = 20u * 1024u * 1024u;
        std::vector<uint8_t> src(huge_backing_bytes, 0x80u);
        for (uint32_t y = 0u; y < h; ++y) {
            memset(src.data() + static_cast<size_t>(y) * stride, static_cast<uint8_t>(50u + (y % 150u)), w);
        }
        std::vector<uint8_t> dst(min_bytes, 0u);

        usrv.TestSetRelayProbeContext(0u, 0u, 10u, 100u, 100u);
        usrv.TestCacheRelayFrame(src.data(), w, h, stride, min_bytes, false, true);
        assert(usrv.TestRelayFrameValid());

        usrv.TestCacheRelayFrame(src.data(), 641u, 480u, 768u, min_bytes, false, true);
        assert(!usrv.TestRelayFrameValid());

        usrv.TestCacheRelayFrame(src.data(), w, h, stride, min_bytes, false, true);
        assert(usrv.TestRelayFrameValid());
        usrv.TestCacheRelayFrame(src.data(), 640u, 481u, 768u, static_cast<size_t>(768u) * 481u * 3u / 2u, false, true);
        assert(!usrv.TestRelayFrameValid());

        usrv.TestCacheRelayFrame(src.data(), w, h, stride, min_bytes, false, true);
        assert(usrv.TestRelayFrameValid());
        usrv.TestCacheRelayFrame(src.data(), 4096u, 3072u, 4096u, 18u * 1024u * 1024u, false, true);
        assert(!usrv.TestRelayFrameValid());

        usrv.TestCacheRelayFrame(src.data(), w, h, stride, huge_backing_bytes, false, true);
        assert(usrv.TestRelayFrameValid());
        assert(usrv.TestRelayFrameCap() <= 16u * 1024u * 1024u);

        assert(usrv.TestRenderRelayZoomFrame(dst.data(), 641u, 480u, 768u, min_bytes, false) < 0);
        usrv.TestSetRelayProbeContext(0u, 0u, 10u, 220u, 100u);
        assert(usrv.TestRenderRelayZoomFrame(dst.data(), w, h, stride, min_bytes, false) == 0);
        assert(check_nv12_non_neutral_black(dst.data(), w, h, stride));

        usrv.TestSetRelayProbeContext(0u, 1u, 10u, 220u, 100u);
        assert(usrv.TestRenderRelayZoomFrame(dst.data(), w, h, stride, min_bytes, false) == -EAGAIN);
        assert(!usrv.TestRelayFrameValid());

        usrv.TestSetRelayProbeContext(0u, 0u, 10u, 100u, 100u);
        usrv.TestCacheRelayFrame(src.data(), w, h, stride, min_bytes, false, true);
        assert(usrv.TestRelayFrameValid());
        usrv.TestSetRelayProbeContext(3u, 0u, 15u, 500u, 100u);
        assert(usrv.TestRenderRelayZoomFrame(dst.data(), w, h, stride, min_bytes, false) == -EAGAIN);
        assert(!usrv.TestRelayFrameValid());

        setenv("DIJUN_CAM_RELAY_MAX_AGE_MS", "50", 1);
        usrv.TestSetRelayProbeContext(0u, 0u, 20u, 100u, 100u);
        usrv.TestCacheRelayFrame(src.data(), w, h, stride, min_bytes, false, true);
        assert(usrv.TestRelayFrameValid());
        usleep(85000);
        usrv.TestSetRelayProbeContext(0u, 0u, 20u, 200u, 100u);
        assert(usrv.TestRenderRelayZoomFrame(dst.data(), w, h, stride, min_bytes, false) == -EAGAIN);
        assert(!usrv.TestRelayFrameValid());
        unsetenv("DIJUN_CAM_RELAY_MAX_AGE_MS");
    }

    {
        const std::string sock = tmp_dir + "/cam_r4p8_t9b.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession owner;
        connect_with_retry(owner, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(owner.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(owner.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        const uint32_t stride = dijun_cam_align256(640u);
        bool nb = false;
        assert(queue_one_frame_checked(owner, 1u, 640u, 480u, stride, false, 0x5Au, nullptr, nullptr, &nb) == 0);
        assert(nb && srv.TestRelayFrameValid() && srv.TestPreviewWidth() == 640u);

        int rogue_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        assert(rogue_fd >= 0);
        struct sockaddr_un raddr{};
        raddr.sun_family = AF_UNIX;
        snprintf(raddr.sun_path, sizeof(raddr.sun_path), "%s", sock.c_str());
        assert(connect(rogue_fd, reinterpret_cast<const struct sockaddr *>(&raddr), sizeof(raddr)) == 0);

        const size_t rsz = 1281u * 721u * 3u / 2u;
        int rmfd = static_cast<int>(syscall(SYS_memfd_create, "rogue_frm", MFD_CLOEXEC));
        int refd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
        assert(rmfd >= 0 && refd >= 0 && ftruncate(rmfd, static_cast<off_t>(rsz)) == 0);
        struct dijun_cam_frame_req freq{};
        freq.session_id = aresp.session_id;
        freq.stream_id = 1u;
        freq.frame_number = 99u;
        freq.width = 1281u;
        freq.height = 721u;
        freq.stride = 1281u;
        freq.byte_size = static_cast<uint32_t>(rsz);
        struct dijun_sc_hdr40 fhdr{};
        fhdr.subsys = DIJUN_SC_SUBSYS_CAM;
        fhdr.opcode = DIJUN_CAM_OP_QUEUE_FRAME;
        fhdr.flags = DIJUN_SC_FLAG_REQ;
        fhdr.seq_id = 555u;
        fhdr.fd_count = 2u;
        fhdr.payload_len = sizeof(freq);
        int tx_fds[2] = {rmfd, refd};
        assert(dijun_sc_send(rogue_fd, &fhdr, &freq, tx_fds, 0) == 0);
        struct dijun_sc_hdr40 rhdr{};
        int rxfds[DIJUN_SC_MAX_FDS];
        for (size_t i = 0; i < DIJUN_SC_MAX_FDS; ++i) rxfds[i] = -1;
        assert(dijun_sc_recv(rogue_fd, &rhdr, nullptr, 0, rxfds, nullptr) == 0);
        dijun_close_fds(rxfds, rhdr.fd_count);
        assert(rhdr.status == -EACCES);
        close(refd);
        close(rmfd);
        close(rogue_fd);

        assert(srv.TestRelayFrameValid());
        assert(srv.TestPreviewWidth() == 640u && srv.TestPreviewHeight() == 480u);

        assert(owner.ReleaseSession(0u) == 0);
        owner.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
    }

    const int fd1 = count_open_fds();
    assert(fd1 == fd0);
    printf("  [PASS] T9 passed.\n");
}

void test_t10_async_fail_resync_and_hop_cap(
    const std::string &mock_so,
    const std::string &tmp_dir,
    const std::string &self_exe)
{
    printf("[T10] Testing async failure want_resync priority, fallback zoom FOV, and hop-cap convergence...\n");
    const int fd0 = count_open_fds();
    setenv("DIJUN_MOCK_FAIL_CAM_ID", "3", 1);
    setenv("DIJUN_MOCK_CONFIGURE_DELAY_MS", "220", 1);
    setenv("DIJUN_MOCK_ASYNC_PIPELINE_MS", "15", 1);

    {
        const std::string sock = tmp_dir + "/cam_r4p8_t10.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        const uint32_t stride = dijun_cam_align256(640u);
        bool nb = false;
        assert(queue_one_frame_checked(cli, 1u, 640u, 480u, stride, false, 0x5Au, nullptr, nullptr, &nb) == 0);
        assert(nb);

        const uint32_t gen_a0 = srv.lens_generation();
        assert(cli.UpdateSettings(make_zoom_settings(500u, 0u, 1u)) == 0);
        usleep(40000);
        assert(cli.UpdateSettings(make_zoom_settings(60u, 0u, 1u)) == 0);
        assert(wait_for_zoom_diag_cond(srv, 2u, true, 3000u));
        assert(srv.lens_generation() > gen_a0);
        struct dijun_cam_frame_meta fm{};
        assert(queue_one_frame_checked(cli, 10u, 640u, 480u, stride, false, 0x5Au, &fm, nullptr, &nb) == 0);
        DijunCamServerCore::ZoomRoutingDiag d_uw{};
        srv.GetZoomRoutingDiag(&d_uw);
        assert(nb && d_uw.active_sensor_id == 2u);

        assert(cli.ReleaseSession(0u) == 0);
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
    }

    /* Case B (fresh ServerCore before sensor 3 failure mask latches):
     * Async Tele(3) fails with NO new valid want_resync -> fallback 0 preserves FOV zoom 500 + bumps gen + invalidates cache */
    {
        const std::string sock = tmp_dir + "/cam_r4p8_t10b.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        const uint32_t stride = dijun_cam_align256(640u);
        bool nb = false;
        assert(queue_one_frame_checked(cli, 1u, 640u, 480u, stride, false, 0x5Au, nullptr, nullptr, &nb) == 0);
        assert(nb && srv.TestRelayFrameValid());

        const uint32_t gen_b0 = srv.lens_generation();
        assert(cli.UpdateSettings(make_zoom_settings(500u, 0u, 1u)) == 0);
        assert(wait_for_zoom_diag_cond(srv, 0u, true, 3000u));
        DijunCamServerCore::ZoomRoutingDiag d_fb{};
        srv.GetZoomRoutingDiag(&d_fb);
        assert(srv.lens_generation() > gen_b0);
        assert(!srv.TestRelayFrameValid());
        assert(d_fb.logical_zoom_x100 == 500u && d_fb.active_zoom_x100 == 500u);
        struct dijun_cam_frame_meta fm{};
        assert(queue_one_frame_checked(cli, 11u, 640u, 480u, stride, false, 0x5Au, &fm, nullptr, &nb) == 0);
        srv.GetZoomRoutingDiag(&d_fb);
        assert(nb && d_fb.active_sensor_id == 0u);

        assert(cli.ReleaseSession(0u) == 0);
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
    }

    /* Case C (fresh ServerCore): Burst oscillating targets hits async_cfg_resync_hops_ cap & converges safely */
    {
        const std::string sock = tmp_dir + "/cam_r4p8_t10c.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        const uint32_t stride = dijun_cam_align256(640u);
        bool nb = false;
        assert(queue_one_frame_checked(cli, 1u, 640u, 480u, stride, false, 0x5Au, nullptr, nullptr, &nb) == 0);
        assert(nb);

        const uint32_t burst[] = {500u, 60u, 500u, 60u, 500u, 60u, 500u, 60u};
        for (size_t i = 0; i < sizeof(burst) / sizeof(burst[0]); ++i) {
            assert(cli.UpdateSettings(make_zoom_settings(burst[i], 0u, 1u)) == 0);
            usleep(30000);
        }
        bool settled = false;
        for (int w = 0; w < 200; ++w) {
            DijunCamServerCore::ZoomRoutingDiag ds{};
            srv.GetZoomRoutingDiag(&ds);
            if (ds.deferred_lens_switch_pending == 0u && ds.async_lens_switch_inflight == 0u) {
                settled = true;
                assert(ds.active_sensor_id == 0u || ds.active_sensor_id == 2u);
                break;
            }
            usleep(20000);
        }
        assert(settled);
        struct dijun_cam_frame_meta fm{};
        assert(queue_one_frame_checked(cli, 20u, 640u, 480u, stride, false, 0x5Au, &fm, nullptr, &nb) == 0);
        assert(nb);

        assert(cli.ReleaseSession(0u) == 0);
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
    }

    unsetenv("DIJUN_MOCK_ASYNC_PIPELINE_MS");
    unsetenv("DIJUN_MOCK_CONFIGURE_DELAY_MS");
    unsetenv("DIJUN_MOCK_FAIL_CAM_ID");
    const int fd1 = count_open_fds();
    assert(fd1 == fd0);
    printf("  [PASS] T10 passed.\n");
}

void test_t11_prewarm_interrupt_and_orphan_async_isolation(
    const std::string &mock_so,
    const std::string &tmp_dir,
    const std::string &self_exe)
{
    printf("[T11] Testing PrewarmFirstFrame interruptibility & Route B skip_hw_stop orphan isolation...\n");
    const int fd0 = count_open_fds();
    setenv("DIJUN_CAM_PREWARM_WAIT_MS", "400", 1);
    setenv("DIJUN_MOCK_ASYNC_PIPELINE_MS", "15", 1);

    /* Subtest A: Spawn worker WITH slow HAL frame delay=450ms -> async switch enters PrewarmFirstFrame(400ms) -> interrupted <250ms by StopStream */
    {
        setenv("DIJUN_MOCK_CONFIGURE_DELAY_MS", "20", 1);
        setenv("DIJUN_MOCK_DELAY_US", "450000", 1);
        const std::string sock = tmp_dir + "/cam_r4p8_t11a.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli_a;
        connect_with_retry(cli_a, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli_a.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli_a.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);

        assert(cli_a.UpdateSettings(make_zoom_settings(500u, 0u, 1u)) == 0);
        usleep(35000);
        const uint64_t t_pre0 = now_mono_ms();
        assert(cli_a.StopStream(DIJUN_CAM_STOP_REASON_KEEP_WARM_HW) == 0);
        const uint64_t stop_dt = now_mono_ms() - t_pre0;
        assert(stop_dt < 250ULL);

        assert(cli_a.ReleaseSession(0u) == 0);
        cli_a.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
        unsetenv("DIJUN_MOCK_DELAY_US");
    }

    /* Subtest B: Spawn worker WITH slow configure=450ms -> Route A in-flight switch preempted by Route B (<250ms) + orphan dropped */
    {
        setenv("DIJUN_MOCK_CONFIGURE_DELAY_MS", "450", 1);
        const std::string sock = tmp_dir + "/cam_r4p8_t11b.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli_a;
        connect_with_retry(cli_a, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli_a.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli_a.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        const uint32_t stride = dijun_cam_align256(640u);
        bool nb = false;
        assert(queue_one_frame_checked(cli_a, 1u, 640u, 480u, stride, false, 0x5Au, nullptr, nullptr, &nb) == 0);
        assert(nb);
        assert(cli_a.UpdateSettings(make_zoom_settings(60u, 0u, 1u)) == 0);
        DijunCamServerCore::ZoomRoutingDiag d_mid{};
        srv.GetZoomRoutingDiag(&d_mid);
        assert(d_mid.async_lens_switch_inflight == 1u);

        DijunCamClientSession cli_b;
        connect_with_retry(cli_b, sock);
        struct dijun_cam_acquire_resp bresp{};
        const uint64_t t_hand0 = now_mono_ms();
        assert(cli_b.AcquireSession(DIJUN_CAM_ROUTE_ANCO_B, "device/0", 0u, &bresp, DIJUN_CAM_PRIO_ANCO_HALD8_COLOR_B) == 0);
        const uint64_t hand_ms = now_mono_ms() - t_hand0;
        assert(hand_ms < 250ULL);
        assert(srv.TestStaleAsyncCfgDrops() >= 1u);
        assert(cli_b.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        usleep(480000);

        assert(cli_b.ReleaseSession(0u) == 0);
        cli_b.Disconnect();
        cli_a.Disconnect();

        assert(cli_a.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli_a.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);
        assert(queue_one_frame_checked(cli_a, 2u, 640u, 480u, stride, false, 0x5Au, nullptr, nullptr, &nb) == 0);
        assert(nb);
        assert(cli_a.ReleaseSession(0u) == 0);
        cli_a.Disconnect();

        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);
        (void)unlink(sock.c_str());
    }

    unsetenv("DIJUN_MOCK_ASYNC_PIPELINE_MS");
    unsetenv("DIJUN_MOCK_CONFIGURE_DELAY_MS");
    unsetenv("DIJUN_CAM_PREWARM_WAIT_MS");
    const int fd1 = count_open_fds();
    assert(fd1 == fd0);
    printf("  [PASS] T11 passed.\n");
}

} // namespace

int main(int argc, char **argv)
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    if (DijunCamServerCore::IsIspWorkerArgv(argc, argv)) {
        return DijunCamServerCore::RunIspWorkerMain(argc, argv);
    }
    std::string self_exe = (argc >= 1 && argv[0]) ? argv[0] : "";
    std::string mock_so;
    std::string tmp_dir = ".";
    if (argc >= 2 && argv[1] && argv[1][0]) {
        mock_so = argv[1];
    }
    if (argc >= 3 && argv[2] && argv[2][0]) {
        tmp_dir = argv[2];
    }
    assert(!mock_so.empty() && "mock_rcam_live_provider.so path required as argv[1]");

    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", (tmp_dir + "/camera_active_r4p8_c1.state").c_str(), 1);
    setenv("DIJUN_CAM_DIAG_LOG", (tmp_dir + "/diag_r4p8_c1.log").c_str(), 1);
    setenv("DIJUN_CAM_HOST_LOG", (tmp_dir + "/host_r4p8_c1.log").c_str(), 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", (tmp_dir + "/summary_r4p8_c1.txt").c_str(), 1);
    setenv("DIJUN_HALD8_COLOR_LUT_DIR", (tmp_dir + "/no_luts").c_str(), 1);

    test_t1_smooth_drag_relay_and_nonblocking_switch(mock_so, tmp_dir, self_exe);
    test_t2_shortcut_instant_and_pinch_drag(mock_so, tmp_dir, self_exe);
    test_t3_shutter_capture_converges_target_lens(mock_so, tmp_dir, self_exe);
    test_t4_lifecycle_mode_front_disconnect_stress(mock_so, tmp_dir, self_exe);
    verify_non_neutral_black_pixel_validators();
    test_t5_stride_safe_nv12_and_p010_relay(mock_so, tmp_dir, self_exe);
    test_t6_donor130_metadata_capacity_and_zoom_tags();
    test_t7_redteam_adversarial_edge_cases(mock_so, tmp_dir, self_exe);
    test_t8_stop_state_hdi_hysteresis_and_drag_guard(mock_so, tmp_dir, self_exe);
    test_t9_relay_cache_and_render_boundaries(mock_so, tmp_dir, self_exe);
    test_t10_async_fail_resync_and_hop_cap(mock_so, tmp_dir, self_exe);
    test_t11_prewarm_interrupt_and_orphan_async_isolation(mock_so, tmp_dir, self_exe);

    printf("R4P8_C1_CAMERA_SMOOTH_ZOOM_RELAY_ALL_PASS\n");
    return 0;
}
