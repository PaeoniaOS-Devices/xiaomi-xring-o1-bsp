/* SPDX-License-Identifier: Apache-2.0
 * ============================================================================
 * test_fix_r4_a4_camera_slowmo_xmage_night_zoom.cpp
 *
 * Comprehensive 5-Mode Host Regression & Adversarial Suite for Alpha R4-A4:
 *   - T1: Slow-Motion HFR Style 0 LUT bypass vs non-zero filter/XMAGE/ColorStyle
 *         preservation (#554 [M3]), 1/16 sparse stride-safe HFR hash, and
 *         SanitizeSensorTimestampNs / AllocMonotonicPtsNs monotonic HW cadence
 *         + zero/backward/huge-jump protection.
 *   - T2: HarmonyOS .130 full XMAGE / Filter / 7-float ColorStyle contract:
 *         0x20000000/01, 0x50000000..0x50000007, 0x5000000E (stride=7, verified
 *         NOT 0x5000000A), 4-float backward compat, NaN/Inf/OOB rejection,
 *         padding-safe pixel grading, and preview/still Style 0 vs non-zero diff.
 *   - T3: Bounded <=6-frame Night multi-frame capture & motion-adaptive fusion
 *         (denoise variance reduction, shadow lift, anti-ghosting, >6 clamp,
 *         mock-HW anti-single-frame-steal vs non-night warm-stream reuse, timeout).
 *   - T4: Concurrent lens switch / smooth zoom + Night capture mutual exclusion
 *         (cancel-before-switch, stale frame drop, 60-cycle stress, fd_delta == 0).
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cassert>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits>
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
#include "jpeg_encoder.h"
#include "hald8_color_lut_pipeline.h"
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
    for (int i = 0; i < 200; ++i) {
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
    for (int i = 0; i < 100; ++i) {
        if (cli.Connect(path.c_str()) == 0) {
            return;
        }
        usleep(5000);
    }
    assert(false && "Client could not connect to server socket in time");
}

void fill_nv12_pattern_with_padding(
    std::vector<uint8_t> &buf,
    uint32_t w,
    uint32_t h,
    uint32_t stride,
    uint8_t pad_sentinel)
{
    const size_t y_bytes = static_cast<size_t>(stride) * h;
    const size_t uv_h = h >> 1u;
    buf.assign(y_bytes + static_cast<size_t>(stride) * uv_h, pad_sentinel);
    for (uint32_t y = 0u; y < h; ++y) {
        uint8_t *row = buf.data() + static_cast<size_t>(y) * stride;
        for (uint32_t x = 0u; x < w; ++x) {
            row[x] = static_cast<uint8_t>(32u + ((x * 3u + y * 5u) % 180u));
        }
    }
    for (size_t y = 0u; y < uv_h; ++y) {
        uint8_t *row = buf.data() + y_bytes + y * stride;
        for (uint32_t x = 0u; x < w; x += 2u) {
            row[x] = static_cast<uint8_t>(96u + ((x + y * 2u) % 64u));
            row[x + 1u] = static_cast<uint8_t>(144u - ((x + y) % 48u));
        }
    }
}

bool verify_padding_untouched(
    const std::vector<uint8_t> &buf,
    uint32_t w,
    uint32_t h,
    uint32_t stride,
    uint8_t pad_sentinel)
{
    const size_t y_bytes = static_cast<size_t>(stride) * h;
    const size_t uv_h = h >> 1u;
    for (uint32_t y = 0u; y < h; ++y) {
        const uint8_t *row = buf.data() + static_cast<size_t>(y) * stride;
        for (uint32_t x = w; x < stride; ++x) {
            if (row[x] != pad_sentinel) return false;
        }
    }
    for (size_t y = 0u; y < uv_h; ++y) {
        const uint8_t *row = buf.data() + y_bytes + y * stride;
        for (uint32_t x = (w & ~1u); x < stride; ++x) {
            if (row[x] != pad_sentinel) return false;
        }
    }
    return true;
}

int queue_one_frame_and_fetch_pixels(
    DijunCamClientSession &cli,
    uint32_t seq,
    uint32_t w,
    uint32_t h,
    uint32_t stride,
    struct dijun_cam_frame_meta *out_meta,
    std::vector<uint8_t> *out_pixels,
    uint8_t pad_poison = 0xA5u)
{
    const uint32_t sz = (stride * h * 3u) / 2u;
    int mfd = static_cast<int>(syscall(SYS_memfd_create, "r4a4_test_frm", MFD_CLOEXEC));
    int efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(mfd >= 0 && efd >= 0);
    assert(ftruncate(mfd, static_cast<off_t>(sz)) == 0);
    {
        void *p = mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
        assert(p != MAP_FAILED);
        memset(p, pad_poison, sz);
        munmap(p, sz);
    }
    int out_dmabuf = -1, out_fence = -1;
    int rc = cli.QueueFrameZeroCopy(seq, w, h, sz, mfd, efd, &out_dmabuf, &out_fence, out_meta, stride);
    if (out_fence >= 0) close(out_fence);
    if (rc == 0 && out_pixels && out_dmabuf >= 0) {
        void *p = mmap(nullptr, sz, PROT_READ, MAP_SHARED, out_dmabuf, 0);
        assert(p != MAP_FAILED);
        out_pixels->assign(static_cast<const uint8_t *>(p), static_cast<const uint8_t *>(p) + sz);
        munmap(p, sz);
    }
    if (out_dmabuf >= 0) close(out_dmabuf);
    close(mfd);
    close(efd);
    return rc;
}

void test_t1_slowmo_hfr_bypass_and_timestamps(const std::string &tmp_dir)
{
    printf("[T1] Testing HFR slow-mo Style 0 bypass, non-zero filter retention, sparse hash & monotonic HW timestamps...\n");

    /* T1A: SanitizeSensorTimestampNs direct unit tests */
    {
        uint64_t last_emit = 0ULL, last_raw = 0ULL, last_wall = 0ULL;
        const uint64_t base_wall = 1000000000000ULL;
        const uint64_t dt_240 = 4166667ULL; /* ~240fps */

        /* Same-domain authentic HW timestamps preserved verbatim */
        uint64_t t0 = DijunCamServerCore::SanitizeSensorTimestampNs(
            base_wall - 6000000ULL, base_wall, 240, &last_emit, &last_raw, &last_wall);
        assert(t0 == base_wall - 6000000ULL);
        uint64_t t1 = DijunCamServerCore::SanitizeSensorTimestampNs(
            t0 + dt_240, base_wall + 5000000ULL, 240, &last_emit, &last_raw, &last_wall);
        assert(t1 == t0 + dt_240);
        uint64_t t2 = DijunCamServerCore::SanitizeSensorTimestampNs(
            t1 + dt_240, base_wall + 10000000ULL, 240, &last_emit, &last_raw, &last_wall);
        assert(t2 == t1 + dt_240);

        /* Zero HW timestamp -> monotonic fallback (never zero or regressed) */
        uint64_t t3 = DijunCamServerCore::SanitizeSensorTimestampNs(
            0ULL, base_wall + 14166667ULL, 240, &last_emit, &last_raw, &last_wall);
        assert(t3 > t2);

        /* Backward HW timestamp jump -> monotonic fallback */
        uint64_t t4 = DijunCamServerCore::SanitizeSensorTimestampNs(
            t0 - 50000000ULL, base_wall + 18333334ULL, 240, &last_emit, &last_raw, &last_wall);
        assert(t4 > t3);

        /* Duplicate HW timestamp -> monotonic advance */
        uint64_t t5 = DijunCamServerCore::SanitizeSensorTimestampNs(
            t0 - 50000000ULL, base_wall + 22500000ULL, 240, &last_emit, &last_raw, &last_wall);
        assert(t5 > t4);

        /* Huge +10s forward HW spike -> clamped safely AND must NOT poison last_raw for next valid HW frame! */
        uint64_t t6 = DijunCamServerCore::SanitizeSensorTimestampNs(
            t0 + 10000000000ULL, base_wall + 26666667ULL, 240, &last_emit, &last_raw, &last_wall);
        assert(t6 > t5 && (t6 - t5) < 250000000ULL);
        /* Next valid HW frame after spike resumes clean HW delta without being falsely treated as backward */
        uint64_t t7 = DijunCamServerCore::SanitizeSensorTimestampNs(
            t2 + 12500000ULL, base_wall + 30833333ULL, 240, &last_emit, &last_raw, &last_wall);
        assert(t7 > t6 && (t7 - t6) == 12500000ULL);

        /* Cross-domain CLOCK_BOOTTIME (+3600s ahead of CLOCK_MONOTONIC) preserves exact HW deltas */
        uint64_t b_emit = 0ULL, b_raw = 0ULL, b_wall = 0ULL;
        const uint64_t boot_off = 3600ULL * 1000000000ULL;
        uint64_t b0 = DijunCamServerCore::SanitizeSensorTimestampNs(
            base_wall + boot_off, base_wall, 120, &b_emit, &b_raw, &b_wall);
        assert(b0 == base_wall);
        uint64_t b1 = DijunCamServerCore::SanitizeSensorTimestampNs(
            base_wall + boot_off + 8333333ULL, base_wall + 9000000ULL, 120, &b_emit, &b_raw, &b_wall);
        assert(b1 == b0 + 8333333ULL);
    }

    /* T1B: AllocMonotonicPtsNs preserves valid earlier HW shutter timestamp */
    {
        struct dijun_cam_settings dummy_s{};
        auto op = new DijunStreamOperatorImpl(nullptr, 0u, nullptr, nullptr, &dummy_s);
        const int64_t wall0 = static_cast<int64_t>(now_mono_ns());
        const int64_t hw_early = wall0 - 8000000LL; /* 8ms pipeline latency before user-space consume */
        const int64_t p0 = op->AllocMonotonicPtsNs(hw_early, 500000LL);
        assert(p0 == hw_early);
        const int64_t p1 = op->AllocMonotonicPtsNs(hw_early + 4166667LL, 500000LL);
        assert(p1 == hw_early + 4166667LL);
        /* Backward / zero jump stays strictly monotonic */
        const int64_t p2 = op->AllocMonotonicPtsNs(0LL, 500000LL);
        assert(p2 >= p1 + 500000LL);
        const int64_t p3 = op->AllocMonotonicPtsNs(p2 - 20000000LL, 500000LL);
        assert(p3 >= p2 + 500000LL);
        /* Huge +10s jump clamped */
        const int64_t p4 = op->AllocMonotonicPtsNs(p3 + 10000000000LL, 500000LL);
        assert(p4 >= p3 + 500000LL && (p4 - p3) <= 500000000LL);
        delete op;
    }

    /* T1C: End-to-end ServerCore HFR Style 0 bypass vs non-zero filter/XMAGE retention */
    const std::string sock = tmp_dir + "/cam_t1.sock";
    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.enable_hw_probe = 0;
    srv.Init(&pcfg, tmp_dir.c_str());
    volatile sig_atomic_t stop_flag = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
    pthread_t tid = 0;
    assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock);

    DijunCamClientSession cli;
    connect_with_retry(cli, sock);
    struct dijun_cam_acquire_resp aresp{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
    assert(cli.ConfigureStreams(1920u, 1080u, 4096u, 3072u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);

    /* 1) Normal mode (op=0, 30fps) Style 0 MUST still apply Hald8Color LUT (no regression) */
    struct dijun_cam_settings st{};
    st.ae_mode = 1u;
    st.af_mode = 3u;
    st.awb_mode = 1u;
    st.fps_min = 15;
    st.fps_max = 30;
    st.jpeg_quality = 90u;
    st.zoom_ratio_x100 = 100u;
    st.capture_intent = 1u;
    st.operation_mode = 0u;
    assert(cli.UpdateSettings(st) == 0);

    const uint32_t stride_1080 = dijun_cam_align256(1920u); /* 2048 > 1920 -> tests padding safety too */
    struct dijun_cam_frame_meta m_norm{};
    std::vector<uint8_t> px_norm;
    const uint32_t graded_before_norm = srv.hald8_color_lut().stats().frames_graded;
    assert(queue_one_frame_and_fetch_pixels(cli, 1u, 1920u, 1080u, stride_1080, &m_norm, &px_norm) == 0);
    assert(m_norm.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_NATURAL);
    assert(srv.hald8_color_lut().stats().frames_graded == graded_before_norm + 1u);

    /* 2) Slow-Motion HFR (op=6, 240fps) default Style 0 MUST bypass Hald8Color LUT */
    st.operation_mode = OHOS_OP_MODE_SLOW_MOTION;
    st.capture_intent = 3u;
    st.fps_min = 240;
    st.fps_max = 240;
    st.filter_type = 0u;
    st.xmage_color_effect = 0u;
    st.color_style_active = 0u;
    st.hald8_color_style_set = 0u;
    assert(cli.UpdateSettings(st) == 0);

    struct dijun_cam_frame_meta m_hfr0_a{}, m_hfr0_b{};
    std::vector<uint8_t> px_hfr0_a, px_hfr0_b;
    const uint32_t graded_before_hfr0 = srv.hald8_color_lut().stats().frames_graded;
    assert(queue_one_frame_and_fetch_pixels(cli, 10u, 1920u, 1080u, stride_1080, &m_hfr0_a, &px_hfr0_a, 0xA5u) == 0);
    assert(queue_one_frame_and_fetch_pixels(cli, 10u, 1920u, 1080u, stride_1080, &m_hfr0_b, &px_hfr0_b, 0x5Au) == 0);
    assert(m_hfr0_a.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_BYPASS);
    assert(srv.hald8_color_lut().stats().frames_graded == graded_before_hfr0);
    /* Sparse hash MUST be non-zero and invariant to padding poison bytes! */
    assert(m_hfr0_a.pixel_checksum_fnv1a != 0u);
    assert(m_hfr0_a.pixel_checksum_fnv1a == m_hfr0_b.pixel_checksum_fnv1a);
    assert(m_hfr0_b.sensor_timestamp_ns > m_hfr0_a.sensor_timestamp_ns);

    /* 2b) .130 default ColorStyleSetting {0, 0.5, 0.5, 0.5, -1, -1, -1} (where -1.0f is the
     * verified .130 UNSET sentinel for vignette/noise/lambency) MUST keep Style 0 HFR bypass active! */
    st.color_style_active = 1u;
    st.color_style_type = 0u;
    st.color_style_stride = 7u;
    const float cs_sentinel_130[7] = {0.0f, 0.5f, 0.5f, 0.5f, -1.0f, -1.0f, -1.0f};
    memcpy(st.color_style_params, cs_sentinel_130, sizeof(cs_sentinel_130));
    assert(cli.UpdateSettings(st) == 0);
    struct dijun_cam_frame_meta m_hfr_sent{};
    std::vector<uint8_t> px_hfr_sent;
    assert(queue_one_frame_and_fetch_pixels(cli, 10u, 1920u, 1080u, stride_1080, &m_hfr_sent, &px_hfr_sent, 0xA5u) == 0);
    assert(m_hfr_sent.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_BYPASS);
    assert(srv.hald8_color_lut().stats().frames_graded == graded_before_hfr0);
    assert(m_hfr_sent.pixel_checksum_fnv1a == m_hfr0_a.pixel_checksum_fnv1a);

    /* 3) Slow-Motion HFR + non-zero XMAGE / Filter MUST retain grading (#554 [M3]) */
    st.xmage_color_effect = 1u;
    st.xmage_color_effect_set = 1u;
    st.hald8_color_color_style = 1u;
    st.hald8_color_style_set = 1u;
    st.filter_type = 5u;
    st.filter_type_set = 1u;
    assert(cli.UpdateSettings(st) == 0);

    struct dijun_cam_frame_meta m_hfr_fx{};
    std::vector<uint8_t> px_hfr_fx;
    const uint32_t graded_before_fx = srv.hald8_color_lut().stats().frames_graded;
    assert(queue_one_frame_and_fetch_pixels(cli, 10u, 1920u, 1080u, stride_1080, &m_hfr_fx, &px_hfr_fx, 0xA5u) == 0);
    assert(m_hfr_fx.applied_hald8_color_style == DIJUN_HALD8_COLOR_STYLE_VIVID);
    assert(m_hfr_fx.applied_filter_type == 5u);
    assert(m_hfr_fx.applied_xmage_effect == 1u);
    assert(srv.hald8_color_lut().stats().frames_graded == graded_before_fx + 1u);
    assert(m_hfr_fx.pixel_checksum_fnv1a != m_hfr0_a.pixel_checksum_fnv1a);
    /* Verify right-hand DMA padding [1920..2048) remained byte-identical after LUT + Filter grading */
    for (uint32_t ry = 0u; ry < 1080u; ++ry) {
        assert(memcmp(px_hfr_fx.data() + static_cast<size_t>(ry) * stride_1080 + 1920u,
                      px_hfr0_a.data() + static_cast<size_t>(ry) * stride_1080 + 1920u,
                      stride_1080 - 1920u) == 0);
    }

    (void)cli.ReleaseSession();
    cli.Disconnect();
    __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    (void)unlink(sock.c_str());

    /* T1D: SHUTTER-only HandleNotify timestamp propagates through GetLatestHwMeta even without 3A result metadata */
    {
        struct TestNotifyMsg {
            int32_t  type;
            int32_t  pad04;
            uint32_t frameNumber;
            int32_t  errorStreamId;
            int64_t  arg0;
            int64_t  arg1;
        };
        static_assert(sizeof(TestNotifyMsg) == 0x20, "MicamNotifyMsg ABI layout mismatch");
        struct TestNotifyVec {
            TestNotifyMsg *begin;
            TestNotifyMsg *end;
            TestNotifyMsg *end_cap;
        };
        Os4HalBridge br_sh;
        TestNotifyMsg msg{};
        msg.type = 2; /* SHUTTER */
        msg.frameNumber = 7u;
        msg.arg0 = 500000123456LL;
        TestNotifyVec vec{&msg, &msg + 1, &msg + 1};
        br_sh.HandleNotify(&vec);
        Os4HalBridge::dijun_hw_result_meta hwm{};
        br_sh.GetLatestHwMeta(&hwm);
        assert(hwm.sensor_timestamp_ns == 500000123456ULL);
    }
    printf("  [PASS] T1 passed.\n");
}

void test_t2_xmage_filter_colorstyle_7float_contract(const std::string &tmp_dir)
{
    printf("[T2] Testing .130 7-float ColorStyle + Filter + XMAGE metadata contract & preview/still pixel parity...\n");

    /* T2A: BuildCameraAbility tag contract across all 5 sensors */
    for (uint32_t sid = 0u; sid < 5u; ++sid) {
        struct dijun_cam_sensor_desc desc{};
        desc.sensor_id = sid;
        desc.facing = (sid == 1u) ? DIJUN_CAM_FACING_FRONT : DIJUN_CAM_FACING_BACK;
        desc.orientation = (sid == 1u) ? 270 : 90;
        desc.active_width = 4096u;
        desc.active_height = 3072u;
        desc.preview_width = 1920u;
        desc.preview_height = 1080u;
        desc.flash_available = (sid == 0u || sid == 4u) ? 1u : 0u;

        std::vector<uint8_t> ab;
        OhosMetadataCodec::BuildCameraAbility(desc, ab);
        assert(!ab.empty() && ab.size() <= OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);

        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(ab, ents));

        const MetaEntry *e_filt = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_SCENE_AVAILABLE_FILTER_TYPES);
        assert(e_filt != nullptr && e_filt->data_type == OHOS_META_TYPE_BYTE && e_filt->count == 9u);
        for (uint8_t k = 0u; k < 9u; ++k) {
            assert(e_filt->raw[k] == k);
        }

        /* Verify flat BYTE(0) tags 0x20000000 and 0x50000003 are NOT listed in 0x20000043
         * availableConfigurations: .130 CameraAbilityBuilder::GetExecuteFunctions() (0x33bae8)
         * only accepts 10 INT32/FLOAT mode-spec tags and GetAbilityInfo (0x16406c) rejects BYTE.
         * Both tags remain flat BYTE entries read via FindCameraMetadataItem + ldrb. */
        const MetaEntry *e_acfg = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_CONFIGURATIONS);
        assert(e_acfg != nullptr && e_acfg->data_type == OHOS_META_TYPE_INT32);
        bool saw_filter_in_acfg = false;
        bool saw_csa_in_acfg = false;
        for (size_t off = 0u; off + 4u <= e_acfg->raw.size(); off += 4u) {
            int32_t v = 0;
            memcpy(&v, e_acfg->raw.data() + off, 4u);
            if (static_cast<uint32_t>(v) == OHOS_ABILITY_SCENE_AVAILABLE_FILTER_TYPES) {
                saw_filter_in_acfg = true;
            }
            if (static_cast<uint32_t>(v) == OHOS_ABILITY_COLOR_STYLE_AVAILABLE) {
                saw_csa_in_acfg = true;
            }
        }
        assert(!saw_filter_in_acfg && !saw_csa_in_acfg);

        const MetaEntry *e_xm = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_CUSTOM_COLOR_STYLES);
        assert(e_xm != nullptr && e_xm->data_type == OHOS_META_TYPE_INT32 && e_xm->count == 4u);
        const MetaEntry *e_sxm = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_SCENE_COLOR_STYLES);
        assert(e_sxm != nullptr && e_sxm->data_type == OHOS_META_TYPE_INT32);
        const MetaEntry *e_csa = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_COLOR_STYLE_AVAILABLE);
        assert(e_csa != nullptr && e_csa->data_type == OHOS_META_TYPE_BYTE && e_csa->count == 1u && e_csa->raw[0] == 1u);
        const MetaEntry *e_csdef = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_COLOR_STYLE_DEFAULT_SETTINGS);
        assert(e_csdef != nullptr && e_csdef->data_type == OHOS_META_TYPE_FLOAT && e_csdef->count == 35u);
        for (size_t row = 0u; row < 5u; ++row) {
            float f[7]{};
            memcpy(f, e_csdef->raw.data() + row * 7u * 4u, sizeof(f));
            assert(f[0] >= 0.0f && f[0] <= 10.0f);
            assert(f[1] >= 0.0f && f[1] <= 1.0f);
            assert(f[2] >= 0.0f && f[2] <= 1.0f);
            assert(f[3] >= 0.0f && f[3] <= 1.0f);
            assert(f[4] >= -1.0f && f[4] <= 1.0f);
            assert(f[5] >= -1.0f && f[5] <= 1.0f);
            assert(f[6] >= -1.0f && f[6] <= 1.0f);
        }
        const MetaEntry *e_cspt = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_COLOR_STYLE_SUPPORT_PHOTO_TYPE);
        assert(e_cspt != nullptr && e_cspt->data_type == OHOS_META_TYPE_BYTE && e_cspt->count == 1u && e_cspt->raw[0] == 1u);

        /* Verified .130 real stride tag is 0x5000000E (u8[1]=7); 0x5000000A MUST NOT be polluted! */
        const MetaEntry *e_stride = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_COLOR_STYLE_SETTING_STRIDE);
        assert(e_stride != nullptr && e_stride->data_type == OHOS_META_TYPE_BYTE &&
               e_stride->count == 1u && e_stride->raw[0] == 7u);
        assert(OhosMetadataCodec::FindEntry(ents, 0x5000000Au) == nullptr);
    }

    /* T2B: DecodeControlSettings 7-float, 4-float compat, NaN/Inf/OOB rejection, and result status 0x50000006 */
    {
        std::vector<MetaEntry> ctl;
        MetaEntry ef{};
        ef.tag_id = OHOS_CONTROL_FILTER_TYPE;
        ef.data_type = OHOS_META_TYPE_BYTE;
        ef.count = 1u;
        ef.raw = {6u};
        ctl.push_back(ef);

        MetaEntry ex{};
        ex.tag_id = OHOS_CONTROL_COLOR_EFFECT;
        ex.data_type = OHOS_META_TYPE_BYTE;
        ex.count = 1u;
        ex.raw = {2u};
        ctl.push_back(ex);

        float cs7[7] = {2.0f, 0.60f, 0.80f, 0.40f, 0.35f, 0.15f, 0.25f};
        MetaEntry ecs{};
        ecs.tag_id = OHOS_CONTROL_COLOR_STYLE_PARAMS;
        ecs.data_type = OHOS_META_TYPE_FLOAT;
        ecs.count = 7u;
        ecs.raw.assign(reinterpret_cast<const uint8_t *>(cs7), reinterpret_cast<const uint8_t *>(cs7) + sizeof(cs7));
        ctl.push_back(ecs);

        std::vector<uint8_t> blob;
        assert(OhosMetadataCodec::EncodeEntries(ctl, blob));
        struct dijun_cam_settings s{};
        assert(OhosMetadataCodec::DecodeControlSettings(blob, s));
        assert(s.filter_type == 6u && s.filter_type_set == 1u);
        assert(s.xmage_color_effect == 2u && s.xmage_color_effect_set == 1u);
        assert(s.hald8_color_color_style == 2u && s.hald8_color_style_set == 1u);
        assert(s.color_style_active == 1u && s.color_style_type == 2u && s.color_style_stride == 7u);
        assert(fabsf(s.color_style_params[4] - 0.35f) < 1e-5f);
        assert(fabsf(s.color_style_params[5] - 0.15f) < 1e-5f);
        assert(fabsf(s.color_style_params[6] - 0.25f) < 1e-5f);

        /* 4-float backward compatibility */
        float cs4[4] = {1.0f, 0.45f, 0.70f, 0.55f};
        std::vector<MetaEntry> ctl4(1);
        ctl4[0].tag_id = OHOS_CONTROL_COLOR_STYLE_PARAMS;
        ctl4[0].data_type = OHOS_META_TYPE_FLOAT;
        ctl4[0].count = 4u;
        ctl4[0].raw.assign(reinterpret_cast<const uint8_t *>(cs4), reinterpret_cast<const uint8_t *>(cs4) + sizeof(cs4));
        std::vector<uint8_t> blob4;
        assert(OhosMetadataCodec::EncodeEntries(ctl4, blob4));
        struct dijun_cam_settings s4{};
        assert(OhosMetadataCodec::DecodeControlSettings(blob4, s4));
        assert(s4.color_style_active == 1u && s4.color_style_type == 1u && s4.color_style_stride == 4u);
        assert(s4.color_style_params[4] == 0.0f && s4.color_style_params[5] == 0.0f && s4.color_style_params[6] == 0.0f);

        /* NaN / Inf / OOB rejection */
        const float bad_cases[4][7] = {
            {std::numeric_limits<float>::quiet_NaN(), 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f},
            {1.0f, std::numeric_limits<float>::infinity(), 0.5f, 0.5f, 0.0f, 0.0f, 0.0f},
            {99.0f, 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f},
            {1.0f, 0.5f, 0.5f, 0.5f, -2.0f, 0.0f, 0.0f},
        };
        for (int bi = 0; bi < 4; ++bi) {
            std::vector<MetaEntry> bctl(1);
            bctl[0].tag_id = OHOS_CONTROL_COLOR_STYLE_PARAMS;
            bctl[0].data_type = OHOS_META_TYPE_FLOAT;
            bctl[0].count = 7u;
            bctl[0].raw.assign(reinterpret_cast<const uint8_t *>(bad_cases[bi]),
                               reinterpret_cast<const uint8_t *>(bad_cases[bi]) + sizeof(bad_cases[bi]));
            std::vector<uint8_t> bblob;
            assert(OhosMetadataCodec::EncodeEntries(bctl, bblob));
            struct dijun_cam_settings bs = s;
            assert(OhosMetadataCodec::DecodeControlSettings(bblob, bs));
            assert(bs.color_style_active == 0u && bs.color_style_type == 0u);
        }

        /* Result metadata reports 0x20000001, 0x50000002, 0x50000006 FLOAT[7], and NEVER 0x50000005 */
        struct dijun_cam_frame_meta fm{};
        fm.applied_filter_type = 6u;
        fm.applied_xmage_effect = 2u;
        fm.applied_color_style_valid = 1u;
        memcpy(fm.applied_color_style, cs7, sizeof(cs7));
        std::vector<uint8_t> rblob;
        OhosMetadataCodec::BuildCaptureResult(fm, rblob);
        std::vector<MetaEntry> rents;
        assert(OhosMetadataCodec::DecodeEntries(rblob, rents));
        assert(OhosMetadataCodec::FindEntry(rents, 0x50000005u) == nullptr);
        const MetaEntry *rf = OhosMetadataCodec::FindEntry(rents, OHOS_CONTROL_FILTER_TYPE);
        assert(rf != nullptr && rf->data_type == OHOS_META_TYPE_BYTE && rf->raw[0] == 6u);
        const MetaEntry *rx = OhosMetadataCodec::FindEntry(rents, OHOS_CONTROL_COLOR_EFFECT);
        assert(rx != nullptr && rx->data_type == OHOS_META_TYPE_BYTE && rx->raw[0] == 2u);
        const MetaEntry *rs = OhosMetadataCodec::FindEntry(rents, OHOS_STATUS_COLOR_STYLE_SETTING_STATUS);
        assert(rs != nullptr && rs->data_type == OHOS_META_TYPE_FLOAT && rs->count == 7u);
    }

    /* T2C: Pixel-level identity vs active Filter/ColorStyle + padding safety + end-to-end still JPEG diff */
    {
        const uint32_t w = 320u, h = 240u, stride = 512u;
        std::vector<uint8_t> base_img, work_img;
        fill_nv12_pattern_with_padding(base_img, w, h, stride, 0x5Au);

        /* Neutral Style 0 -> strictly 0 pixel writes */
        work_img = base_img;
        const float neutral[7] = {0.0f, 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f};
        assert(dijun_nv12_apply_filter_and_color_style(work_img.data(), w, h, stride, 0u, 1u, neutral) == 0);
        assert(work_img == base_img);

        /* All filters 1..8 produce real pixel diff & zero padding corruption */
        for (uint8_t f = 1u; f <= 8u; ++f) {
            work_img = base_img;
            assert(dijun_nv12_apply_filter_and_color_style(work_img.data(), w, h, stride, f, 0u, nullptr) == 1);
            assert(work_img != base_img);
            assert(verify_padding_untouched(work_img, w, h, stride, 0x5Au));
        }
        /* Verified .130 unset sentinel (-1.0f for vignette/noise/lambency) MUST be strict 0-write identity! */
        {
            const float sentinel_130[7] = {0.0f, 0.5f, 0.5f, 0.5f, -1.0f, -1.0f, -1.0f};
            work_img = base_img;
            assert(dijun_nv12_apply_filter_and_color_style(work_img.data(), w, h, stride, 0u, 1u, sentinel_130) == 0);
            assert(work_img == base_img);
        }
        /* Verified .130 contract: type == 0 is OFF regardless of slider bytes (zero reset or non-zero sliders) */
        {
            const float zero_reset[7] = {0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
            work_img = base_img;
            assert(dijun_nv12_apply_filter_and_color_style(work_img.data(), w, h, stride, 0u, 1u, zero_reset) == 0);
            assert(work_img == base_img);

            const float off_with_sliders[7] = {0.0f, 0.2f, 0.0f, 0.1f, 0.6f, 0.25f, 0.4f};
            work_img = base_img;
            assert(dijun_nv12_apply_filter_and_color_style(work_img.data(), w, h, stride, 0u, 1u, off_with_sliders) == 0);
            assert(work_img == base_img);
        }
        /* Positive vignette/noise/lambency within (0..1] on active type (1..10) modulate pixels with zero padding writes */
        {
            const float pos_vig[7] = {1.0f, 0.5f, 0.5f, 0.5f, 0.6f, 0.25f, 0.4f};
            work_img = base_img;
            assert(dijun_nv12_apply_filter_and_color_style(work_img.data(), w, h, stride, 0u, 1u, pos_vig) == 1);
            assert(work_img != base_img);
            assert(verify_padding_untouched(work_img, w, h, stride, 0x5Au));
        }
        /* All non-zero ColorStyle types 1..10 + vignette/noise/lambency produce real pixel diff */
        for (uint8_t t = 1u; t <= 10u; ++t) {
            work_img = base_img;
            const float cp[7] = {static_cast<float>(t), 0.55f, 0.60f, 0.48f, 0.25f, 0.15f, 0.20f};
            assert(dijun_nv12_apply_filter_and_color_style(work_img.data(), w, h, stride, 0u, 1u, cp) == 1);
            assert(work_img != base_img);
            assert(verify_padding_untouched(work_img, w, h, stride, 0x5Au));
        }
    }

    /* T2D: End-to-end still JPEG Style 0 vs Filter+ColorStyle diff */
    {
        const std::string sock = tmp_dir + "/cam_t2.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.enable_hw_probe = 0;
        srv.Init(&pcfg, tmp_dir.c_str());
        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t tid = 0;
        assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);

        struct dijun_cam_settings st{};
        st.ae_mode = 1u; st.af_mode = 3u; st.awb_mode = 1u;
        st.fps_min = 15; st.fps_max = 30; st.jpeg_quality = 90u; st.zoom_ratio_x100 = 100u;
        assert(cli.UpdateSettings(st) == 0);

        int jfd0 = -1;
        struct dijun_cam_still_resp r0{};
        assert(cli.CaptureStill(1u, 320u, 240u, 90u, false, nullptr, &jfd0, &r0, 0u) == 0);
        assert(jfd0 >= 0 && r0.jpeg_bytes > 200u);
        close(jfd0);

        /* Enable Filter=7 (Mono) + ColorStyle type=2 */
        st.filter_type = 7u;
        st.filter_type_set = 1u;
        st.color_style_active = 1u;
        st.color_style_type = 2u;
        st.color_style_stride = 7u;
        const float cs_still[7] = {2.0f, 0.55f, 0.20f, 0.60f, 0.30f, 0.10f, 0.20f};
        memcpy(st.color_style_params, cs_still, sizeof(cs_still));
        assert(cli.UpdateSettings(st) == 0);

        int jfd1 = -1;
        struct dijun_cam_still_resp r1{};
        assert(cli.CaptureStill(1u, 320u, 240u, 90u, false, nullptr, &jfd1, &r1, 0u) == 0);
        assert(jfd1 >= 0 && r1.jpeg_bytes > 200u);
        close(jfd1);

        assert(r1.applied_filter_type == 7u);
        assert(r1.applied_color_style_type == 2u);
        assert(r1.jpeg_checksum_fnv1a != r0.jpeg_checksum_fnv1a);

        (void)cli.ReleaseSession();
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(tid, nullptr);
        (void)unlink(sock.c_str());
    }
    printf("  [PASS] T2 passed.\n");
}

void test_t3_bounded_multiframe_night_fusion(const std::string &mock_so, const std::string &tmp_dir)
{
    printf("[T3] Testing bounded <=6-frame Night multi-frame fusion, denoise, anti-ghosting & HW warm-stream guard...\n");

    /* T3A: Direct FuseNightFramesNv12 mathematical verification */
    {
        const uint32_t w = 160u, h = 120u, stride = 256u;
        const size_t y_bytes = static_cast<size_t>(stride) * h;
        const size_t frame_bytes = y_bytes + static_cast<size_t>(stride) * (h >> 1u);
        std::vector<std::vector<uint8_t>> pool(8);
        uint32_t rng = 0x12345678u;
        auto next_noise = [&rng]() -> int32_t {
            rng = rng * 1664525u + 1013904223u;
            return static_cast<int32_t>((rng >> 24u) % 21u) - 10; /* [-10..+10] */
        };
        for (size_t k = 0u; k < 8u; ++k) {
            pool[k].assign(frame_bytes, 0xA5u);
            for (uint32_t y = 0u; y < h; ++y) {
                uint8_t *row = pool[k].data() + static_cast<size_t>(y) * stride;
                for (uint32_t x = 0u; x < w; ++x) {
                    int32_t base = 42 + next_noise();
                    /* Inject moving bright object ONLY in frame 3 at top-left 32x32 block */
                    if (k == 3u && x < 32u && y < 32u) {
                        base = 190;
                    }
                    if (base < 0) base = 0;
                    if (base > 255) base = 255;
                    row[x] = static_cast<uint8_t>(base);
                }
            }
            for (uint32_t y = 0u; y < (h >> 1u); ++y) {
                uint8_t *row = pool[k].data() + y_bytes + static_cast<size_t>(y) * stride;
                for (uint32_t x = 0u; x < w; x += 2u) {
                    row[x] = static_cast<uint8_t>(128 + (next_noise() / 2));
                    row[x + 1u] = static_cast<uint8_t>(128 + (next_noise() / 2));
                }
            }
        }
        const uint8_t *ptrs[8];
        for (size_t k = 0u; k < 8u; ++k) ptrs[k] = pool[k].data();

        std::vector<uint8_t> out(frame_bytes, 0xA5u);
        /* Passing 8 frames MUST clamp to <= kNightMaxFramePool (6) cleanly */
        assert(Os4HalBridge::FuseNightFramesNv12(ptrs, 8u, w, h, stride, out.data(), out.size()) == 0);
        assert(verify_padding_untouched(out, w, h, stride, 0xA5u));

        /* Compute variance in static region [64..160) x [64..120): fused variance must drop >= 50% */
        auto region_stats = [&](const std::vector<uint8_t> &img, uint32_t x0, uint32_t y0, uint32_t x1, uint32_t y1,
                                double &out_mean, double &out_var) {
            double sum = 0.0, sq = 0.0;
            size_t cnt = 0u;
            for (uint32_t y = y0; y < y1; ++y) {
                for (uint32_t x = x0; x < x1; ++x) {
                    const double v = static_cast<double>(img[static_cast<size_t>(y) * stride + x]);
                    sum += v;
                    sq += v * v;
                    ++cnt;
                }
            }
            out_mean = sum / static_cast<double>(cnt);
            out_var = (sq / static_cast<double>(cnt)) - (out_mean * out_mean);
        };
        double m_single = 0.0, v_single = 0.0, m_fused = 0.0, v_fused = 0.0;
        region_stats(pool[0], 64u, 64u, w, h, m_single, v_single);
        region_stats(out, 64u, 64u, w, h, m_fused, v_fused);
        assert(v_single > 20.0);
        assert(v_fused < v_single * 0.50); /* Significant multi-frame noise reduction */
        assert(m_fused > m_single);        /* Night shadow lift applied on dark scene */
        assert(m_fused < 120.0);           /* Conservative lift, no blowout */

        /* Anti-ghosting check in [0..32) x [0..32): frame 3 spike (190) rejected */
        double m_ghost = 0.0, v_ghost = 0.0;
        region_stats(out, 0u, 0u, 32u, 32u, m_ghost, v_ghost);
        assert(fabs(m_ghost - m_fused) < 8.0);
    }

    /* T3B: Mock-HW warm-stream anti-steal verification (Night MUST merge 4..6 frames, normal reuses warm stream) */
    if (!mock_so.empty()) {
        Os4HalBridge br;
        struct dijun_os4_probe_cfg cfg{};
        cfg.provider_so_path = mock_so.c_str();
        cfg.mapper_so_path = "/nonexistent/mapper.so";
        cfg.xrisp_dev_path = "/dev/null";
        cfg.isp_fw_path = "/dev/null";
        cfg.enable_hw_probe = 1u;
        cfg.require_xrisp_dev = 0u;
        cfg.skip_fork_preflight = 1u;
        br.Init(&cfg);
        assert(br.status().backend == DIJUN_CAM_BACKEND_OS4_HW);

        const uint32_t w = 640u, h = 480u, st = dijun_cam_align256(w);
        const size_t fbytes = static_cast<size_t>(st) * (h + h / 2u);
        std::vector<uint8_t> buf(fbytes, 0u);
        struct dijun_isp_render_params rp{};
        rp.sensor_id = 0u;
        rp.width = w;
        rp.height = h;
        rp.stride = st;
        rp.exposure_us = 16666u;
        rp.iso_gain = 400u;
        rp.zoom_ratio_x100 = 100u;

        /* Warm up stream with 5 preview frames so already_warm would have triggered single-frame steal! */
        for (uint32_t i = 0u; i < 5u; ++i) {
            rp.frame_number = i + 1u;
            assert(br.RenderOrCaptureFrame(&rp, buf.data(), buf.size(), -1) == 0);
        }

        /* Normal mode still capture: MUST still reuse warm stream with merged_frames == 1 (zero regression) */
        Os4HalBridge::dijun_flash_converge_stats norm_st{};
        rp.night_multiframe = 0u;
        rp.night_frame_budget = 0u;
        assert(br.CaptureStillConverged(&rp, buf.data(), buf.size(), &norm_st) == 0);
        assert(norm_st.reused_active_stream == 1u);
        assert(norm_st.merged_frames == 1u);
        assert(norm_st.night_fusion_applied == 0u);

        /* Night mode still capture: MUST break single-frame steal and merge 4..6 real HW frames! */
        struct dijun_cam_settings ns{};
        ns.ae_mode = 1u; ns.af_mode = 3u; ns.awb_mode = 1u;
        ns.fps_min = 15; ns.fps_max = 30;
        ns.operation_mode = OHOS_OP_MODE_NIGHT;
        br.Update3ASettings(ns);

        Os4HalBridge::dijun_flash_converge_stats night_st{};
        rp.night_multiframe = 1u;
        rp.night_frame_budget = 6u;
        assert(br.CaptureStillConverged(&rp, buf.data(), buf.size(), &night_st) == 0);
        assert(night_st.merged_frames >= 4u && night_st.merged_frames <= 6u);
        assert(night_st.night_fusion_applied == 1u);
        assert(night_st.night_cancelled == 0u);

        /* Also verify over-budget clamp (budget=20 -> still <= 6) */
        Os4HalBridge::dijun_flash_converge_stats clamp_st{};
        rp.night_frame_budget = 20u;
        assert(br.CaptureStillConverged(&rp, buf.data(), buf.size(), &clamp_st) == 0);
        assert(clamp_st.merged_frames >= 4u && clamp_st.merged_frames <= 6u);

        /* Verify Night 4096x3072 hires capture over 1920x1080 preview restores 1920x1080 hw stream! */
        {
            const uint32_t pw = 1920u, ph = 1080u, pst = dijun_cam_align256(pw);
            std::vector<uint8_t> pbuf(static_cast<size_t>(pst) * (ph + ph / 2u), 0u);
            struct dijun_isp_render_params prp = rp;
            prp.width = pw; prp.height = ph; prp.stride = pst;
            prp.night_multiframe = 0u; prp.night_frame_budget = 0u;
            for (uint32_t pi = 0u; pi < 3u; ++pi) {
                prp.frame_number = 50u + pi;
                assert(br.RenderOrCaptureFrame(&prp, pbuf.data(), pbuf.size(), -1) == 0);
            }
            struct dijun_os4_hw_diag d_before = br.hw_diag();
            assert(d_before.hw_width == 1920u && d_before.hw_height == 1080u);

            const uint32_t nw = 4096u, nh = 3072u, nst = dijun_cam_align256(nw);
            std::vector<uint8_t> nbuf(static_cast<size_t>(nst) * (nh + nh / 2u), 0u);
            struct dijun_isp_render_params nrp = prp;
            nrp.width = nw; nrp.height = nh; nrp.stride = nst;
            nrp.night_multiframe = 1u; nrp.night_frame_budget = 4u;
            Os4HalBridge::dijun_flash_converge_stats hires_st{};
            assert(br.CaptureStillConverged(&nrp, nbuf.data(), nbuf.size(), &hires_st) == 0);
            assert(hires_st.merged_frames >= 4u && hires_st.merged_frames <= 6u);
            assert(hires_st.night_fusion_applied == 1u);

            /* Hardware stream MUST be restored to 1920x1080 (never leaked at 4096x3072)! */
            struct dijun_os4_hw_diag d_after = br.hw_diag();
            assert(d_after.hw_width == 1920u && d_after.hw_height == 1080u);
            prp.frame_number = 60u;
            assert(br.RenderOrCaptureFrame(&prp, pbuf.data(), pbuf.size(), -1) == 0);
            struct dijun_os4_hw_diag d_prev = br.hw_diag();
            assert(d_prev.hw_width == 1920u && d_prev.hw_height == 1080u);
        }

        br.Shutdown();
    }

    /* T3C: End-to-end Night still over SOCK_SEQPACKET produces valid JPEG with merged_frames in [4..6] */
    {
        const std::string sock = tmp_dir + "/cam_t3.sock";
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.enable_hw_probe = 0;
        srv.Init(&pcfg, tmp_dir.c_str());
        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t tid = 0;
        assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);

        struct dijun_cam_settings st{};
        st.ae_mode = 1u; st.af_mode = 3u; st.awb_mode = 1u;
        st.fps_min = 15; st.fps_max = 30; st.jpeg_quality = 90u; st.zoom_ratio_x100 = 100u;
        st.operation_mode = OHOS_OP_MODE_NIGHT;
        assert(cli.UpdateSettings(st) == 0);

        int jfd = -1;
        struct dijun_cam_still_resp sresp{};
        assert(cli.CaptureStill(1u, 640u, 480u, 90u, false, nullptr, &jfd, &sresp, DIJUN_STILL_FLAG_NIGHT_MULTIFRAME) == 0);
        assert(jfd >= 0 && sresp.jpeg_bytes > 500u);
        assert(sresp.night_merged_frames >= 4u && sresp.night_merged_frames <= 6u);
        assert(sresp.night_fusion_mode == 2u);
        void *jp = mmap(nullptr, sresp.jpeg_bytes, PROT_READ, MAP_SHARED, jfd, 0);
        assert(jp != MAP_FAILED);
        const auto *jb = static_cast<const uint8_t *>(jp);
        assert(jb[0] == 0xFFu && jb[1] == 0xD8u);
        assert(jb[sresp.jpeg_bytes - 2u] == 0xFFu && jb[sresp.jpeg_bytes - 1u] == 0xD9u);
        munmap(jp, sresp.jpeg_bytes);
        close(jfd);

        (void)cli.ReleaseSession();
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(tid, nullptr);
        (void)unlink(sock.c_str());
    }
    printf("  [PASS] T3 passed.\n");
}

struct NightCancelStressCtx {
    Os4HalBridge *br;
    volatile int stop;
    volatile uint32_t cancel_bumps;
};

void *lens_switch_canceller_thread(void *arg)
{
    auto *ctx = static_cast<NightCancelStressCtx *>(arg);
    while (__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE) == 0) {
        (void)ctx->br->CancelInFlightCaptureAndBumpGeneration();
        __atomic_add_fetch(&ctx->cancel_bumps, 1u, __ATOMIC_RELAXED);
        usleep(12000);
    }
    return nullptr;
}

struct ConcurrentNightStillCtx {
    DijunCamClientSession *cli;
    uint32_t seq;
    int rc;
    int jfd;
    struct dijun_cam_still_resp resp;
};

void *concurrent_night_still_thread(void *arg)
{
    auto *ctx = static_cast<ConcurrentNightStillCtx *>(arg);
    ctx->jfd = -1;
    memset(&ctx->resp, 0, sizeof(ctx->resp));
    ctx->rc = ctx->cli->CaptureStill(
        ctx->seq, 640u, 480u, 85u, false, nullptr, &ctx->jfd, &ctx->resp, DIJUN_STILL_FLAG_NIGHT_MULTIFRAME);
    return nullptr;
}

void run_t4c_concurrent_ipc_night_cancel(
    const std::string &mock_so,
    const std::string &tmp_dir,
    const std::string &self_exe,
    bool use_isolated_worker)
{
    const char *mode_label = use_isolated_worker ? "isolated_worker" : "direct_hw";
    const int fd_before = count_open_fds();
    setenv("DIJUN_MOCK_ASYNC_PIPELINE_MS", "160", 1);

    {
        const std::string sock = tmp_dir + (use_isolated_worker ? "/cam_t4c_wkr.sock" : "/cam_t4c_dir.sock");
        DijunCamServerCore srv;
        struct dijun_os4_probe_cfg pcfg{};
        pcfg.provider_so_path = mock_so.c_str();
        pcfg.mapper_so_path = "/nonexistent/mapper.so";
        pcfg.xrisp_dev_path = "/dev/null";
        pcfg.isp_fw_path = "/dev/null";
        pcfg.enable_hw_probe = 1u;
        pcfg.require_xrisp_dev = 0u;
        pcfg.skip_fork_preflight = 1u;
        if (use_isolated_worker) {
            srv.InitIsolatedWorker(&pcfg, tmp_dir.c_str(), self_exe.c_str());
        } else {
            srv.Init(&pcfg, tmp_dir.c_str());
        }

        volatile sig_atomic_t stop_flag = 0;
        ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
        pthread_t tid = 0;
        assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
        wait_socket_ready(sock);

        DijunCamClientSession cli;
        connect_with_retry(cli, sock);
        struct dijun_cam_acquire_resp aresp{};
        assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
        assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);

        struct dijun_cam_settings st{};
        st.ae_mode = 1u; st.af_mode = 3u; st.awb_mode = 1u;
        st.fps_min = 15; st.fps_max = 30; st.jpeg_quality = 85u;
        st.zoom_ratio_x100 = 100u;
        st.operation_mode = OHOS_OP_MODE_NIGHT;
        assert(cli.UpdateSettings(st) == 0);

        /* Warm up 2 real HW preview frames before starting Night capture */
        const uint32_t stride = dijun_cam_align256(640u);
        for (uint32_t i = 0u; i < 2u; ++i) {
            struct dijun_cam_frame_meta fm{};
            assert(queue_one_frame_and_fetch_pixels(cli, i + 1u, 640u, 480u, stride, &fm, nullptr) == 0);
        }

        /* Thread 1 starts a 6-frame HW Night burst (~960ms if not cancelled) */
        ConcurrentNightStillCtx nctx{&cli, 100u, 0, -1, {}};
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, concurrent_night_still_thread, &nctx) == 0);

        /* Give Night burst 90ms to enter CaptureStillConverged, then trigger lens switch 1x -> 5x */
        usleep(90000);
        struct dijun_cam_settings tele_st = st;
        tele_st.zoom_ratio_x100 = 500u;
        const uint64_t t_sw0 = now_mono_ns();
        cli.SetAbortStillWait(true);
        const int upd_rc = cli.UpdateSettings(tele_st);
        const uint64_t sw_ms = (now_mono_ns() - t_sw0) / 1000000ULL;

        pthread_join(stid, nullptr);
        if (nctx.jfd >= 0) {
            close(nctx.jfd);
            nctx.jfd = -1;
        }
        printf("  [T4C-%s] concurrent night cancel: still_rc=%d upd_rc=%d sw_ms=%llu\n",
               mode_label, nctx.rc, upd_rc, static_cast<unsigned long long>(sw_ms));
        assert(nctx.rc == -ECANCELED);
        assert(upd_rc == 0);
        assert(sw_ms < 750ULL); /* Must cancel promptly, never wait full ~960ms..3600ms Night burst */

        /* Verify immediate HW preview + fresh Night shot recovery on the switched Tele lens */
        struct dijun_cam_frame_meta post_fm{};
        assert(queue_one_frame_and_fetch_pixels(cli, 200u, 640u, 480u, stride, &post_fm, nullptr) == 0);

        unsetenv("DIJUN_MOCK_ASYNC_PIPELINE_MS");
        int post_jfd = -1;
        struct dijun_cam_still_resp post_resp{};
        assert(cli.CaptureStill(201u, 640u, 480u, 85u, false, nullptr, &post_jfd, &post_resp,
                                DIJUN_STILL_FLAG_NIGHT_MULTIFRAME) == 0);
        assert(post_jfd >= 0 && post_resp.jpeg_bytes > 400u);
        assert(post_resp.night_merged_frames >= 4u && post_resp.night_merged_frames <= 6u);
        assert(post_resp.night_fusion_mode == 1u); /* 1 = real OS4_HW multi-frame fusion */
        close(post_jfd);

        (void)cli.ReleaseSession();
        cli.Disconnect();
        __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
        pthread_join(tid, nullptr);
        (void)unlink(sock.c_str());
    }

    unsetenv("DIJUN_MOCK_ASYNC_PIPELINE_MS");
    const int fd_after = count_open_fds();
    assert(fd_after == fd_before);
}

void test_t4_concurrent_lens_switch_night_cancel_and_fd_zero_leak(
    const std::string &mock_so,
    const std::string &tmp_dir,
    const std::string &self_exe)
{
    printf("[T4] Testing concurrent lens-switch cancel-before-switch + 60-cycle FD zero-leak stress...\n");

    const int fd_base_outer = count_open_fds();

    /* T4A: Concurrent CancelInFlightCaptureAndBumpGeneration during active multi-frame Night capture */
    {
        Os4HalBridge br;
        struct dijun_os4_probe_cfg cfg{};
        if (!mock_so.empty()) {
            cfg.provider_so_path = mock_so.c_str();
            cfg.mapper_so_path = "/nonexistent/mapper.so";
            cfg.xrisp_dev_path = "/dev/null";
            cfg.isp_fw_path = "/dev/null";
            cfg.enable_hw_probe = 1u;
            cfg.require_xrisp_dev = 0u;
            cfg.skip_fork_preflight = 1u;
        } else {
            cfg.enable_hw_probe = 0u;
        }
        br.Init(&cfg);
        if (!mock_so.empty()) {
            assert(br.status().backend == DIJUN_CAM_BACKEND_OS4_HW);
        }

        struct dijun_cam_settings ns{};
        ns.ae_mode = 1u; ns.af_mode = 3u; ns.awb_mode = 1u;
        ns.fps_min = 15; ns.fps_max = 30;
        ns.operation_mode = OHOS_OP_MODE_NIGHT;
        br.Update3ASettings(ns);

        const uint32_t w = 640u, h = 480u, st = dijun_cam_align256(w);
        std::vector<uint8_t> buf(static_cast<size_t>(st) * (h + h / 2u), 0u);
        struct dijun_isp_render_params rp{};
        rp.sensor_id = 0u; rp.width = w; rp.height = h; rp.stride = st;
        rp.exposure_us = 16666u; rp.iso_gain = 800u; rp.zoom_ratio_x100 = 100u;
        rp.night_multiframe = 1u; rp.night_frame_budget = 6u;

        NightCancelStressCtx cctx{&br, 0, 0u};
        pthread_t ctid = 0;
        assert(pthread_create(&ctid, nullptr, lens_switch_canceller_thread, &cctx) == 0);

        uint32_t saw_canceled = 0u;
        uint32_t saw_ok = 0u;
        for (uint32_t iter = 0u; iter < 30u; ++iter) {
            rp.frame_number = iter + 1u;
            Os4HalBridge::dijun_flash_converge_stats fst{};
            int rc = br.CaptureStillConverged(&rp, buf.data(), buf.size(), &fst);
            if (rc == -ECANCELED) {
                assert(fst.night_cancelled == 1u);
                ++saw_canceled;
            } else {
                assert(rc >= 0);
                ++saw_ok;
            }
        }
        __atomic_store_n(&cctx.stop, 1, __ATOMIC_RELEASE);
        pthread_join(ctid, nullptr);

        assert(cctx.cancel_bumps > 0u);
        assert(saw_canceled >= 1u);
        assert(br.night_cancelled_count() == saw_canceled);
        /* Verify clean HW recovery immediately after concurrent cancellations (never brick warm HW stream!) */
        if (!mock_so.empty()) {
            struct dijun_isp_render_params prev_rp = rp;
            prev_rp.night_multiframe = 0u;
            prev_rp.frame_number = 90u;
            assert(br.RenderOrCaptureFrame(&prev_rp, buf.data(), buf.size(), -1) == 0);
        }
        Os4HalBridge::dijun_flash_converge_stats post_st{};
        const int post_rc = br.CaptureStillConverged(&rp, buf.data(), buf.size(), &post_st);
        if (!mock_so.empty()) {
            assert(post_rc == 0); /* Strict real OS4_HW recovery, never degraded SW! */
        } else {
            assert(post_rc >= 0);
        }
        assert(post_st.merged_frames >= 4u && post_st.merged_frames <= 6u);
        assert(post_st.night_cancelled == 0u);
        br.Shutdown();
        printf("  [T4A] concurrent night cancel stress: canceled=%u ok=%u bumps=%u post_rc=%d post_recover_merged=%u\n",
               saw_canceled, saw_ok, cctx.cancel_bumps, post_rc, static_cast<unsigned>(post_st.merged_frames));
    }

    /* T4B: 60-cycle full-stack lens switch + night + slow-mo + filter stress with strict fd_delta == 0 */
    {
        const int fd_before_stress = count_open_fds();
        uint32_t switches_done = 0u;
        {
            const std::string sock = tmp_dir + "/cam_t4.sock";
            DijunCamServerCore srv;
            struct dijun_os4_probe_cfg pcfg{};
            pcfg.enable_hw_probe = 0;
            srv.Init(&pcfg, tmp_dir.c_str());
            volatile sig_atomic_t stop_flag = 0;
            ServerThreadCtx sctx{&srv, sock.c_str(), &stop_flag};
            pthread_t tid = 0;
            assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
            wait_socket_ready(sock);

            DijunCamClientSession cli;
            connect_with_retry(cli, sock);
            struct dijun_cam_acquire_resp aresp{};
            assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp, DIJUN_CAM_PRIO_HMOS_A) == 0);
            assert(cli.ConfigureStreams(640u, 480u, 640u, 480u, false, DIJUN_CAM_WIRE_FMT_NV12) == 0);

            const int fd_mid_before = count_open_fds();
            const uint32_t zoom_ladder[5] = {60u, 100u, 200u, 500u, 1000u};
            uint32_t gen_start = srv.lens_generation();
            uint64_t prev_ts = 0ULL;

            for (uint32_t cycle = 0u; cycle < 60u; ++cycle) {
                struct dijun_cam_settings st{};
                st.ae_mode = 1u; st.af_mode = 3u; st.awb_mode = 1u;
                st.jpeg_quality = 85u;
                st.zoom_ratio_x100 = zoom_ladder[cycle % 5u];
                st.filter_type = static_cast<uint8_t>(cycle % 9u);
                st.filter_type_set = 1u;
                st.xmage_color_effect = static_cast<uint8_t>(cycle % 4u);
                st.xmage_color_effect_set = 1u;
                st.hald8_color_color_style = static_cast<uint8_t>(cycle % 4u);
                st.hald8_color_style_set = 1u;
                if ((cycle % 3u) == 0u) {
                    st.operation_mode = OHOS_OP_MODE_SLOW_MOTION;
                    st.capture_intent = 3u;
                    st.fps_min = 240; st.fps_max = 240;
                } else if ((cycle % 3u) == 1u) {
                    st.operation_mode = OHOS_OP_MODE_NIGHT;
                    st.capture_intent = 1u;
                    st.fps_min = 15; st.fps_max = 30;
                } else {
                    st.operation_mode = OHOS_OP_MODE_NORMAL;
                    st.capture_intent = 1u;
                    st.fps_min = 15; st.fps_max = 60;
                }
                assert(cli.UpdateSettings(st) == 0);

                struct dijun_cam_frame_meta fmeta{};
                const uint32_t stride = dijun_cam_align256(640u);
                assert(queue_one_frame_and_fetch_pixels(cli, cycle + 1u, 640u, 480u, stride, &fmeta, nullptr) == 0);
                assert(fmeta.sensor_timestamp_ns > prev_ts);
                prev_ts = fmeta.sensor_timestamp_ns;

                if ((cycle % 3u) == 1u) {
                    int jfd = -1;
                    struct dijun_cam_still_resp sresp{};
                    int src = cli.CaptureStill(
                        cycle + 1u, 320u, 240u, 85u, false, nullptr, &jfd, &sresp, DIJUN_STILL_FLAG_NIGHT_MULTIFRAME);
                    assert(src == 0 && jfd >= 0);
                    assert(sresp.night_merged_frames >= 4u && sresp.night_merged_frames <= 6u);
                    close(jfd);
                }
            }

            const int fd_mid_after = count_open_fds();
            assert(fd_mid_after == fd_mid_before);

            assert(srv.lens_generation() > gen_start);
            DijunCamServerCore::ZoomRoutingDiag zdiag{};
            srv.GetZoomRoutingDiag(&zdiag);
            switches_done = zdiag.lens_switch_count;
            assert(switches_done >= 20u);

            (void)cli.ReleaseSession();
            cli.Disconnect();
            __atomic_store_n(&stop_flag, 1, __ATOMIC_RELEASE);
            pthread_join(tid, nullptr);
            (void)unlink(sock.c_str());
        }

        const int fd_after_stress = count_open_fds();
        printf("  [T4B] 60-cycle stress fd_before=%d fd_after=%d fd_delta=%d lens_switches=%u\n",
               fd_before_stress, fd_after_stress, fd_after_stress - fd_before_stress, switches_done);
        assert(fd_after_stress == fd_before_stress);
    }

    /* T4C: Real concurrent 2-thread Client<->Server Night cancel on lens switch (direct HW + isolated ISP worker) */
    if (!mock_so.empty()) {
        run_t4c_concurrent_ipc_night_cancel(mock_so, tmp_dir, self_exe, false);
        if (!self_exe.empty()) {
            run_t4c_concurrent_ipc_night_cancel(mock_so, tmp_dir, self_exe, true);
        }
    }

    const int fd_end_outer = count_open_fds();
    assert(fd_end_outer == fd_base_outer);
    printf("  [PASS] T4 passed (fd_delta == 0).\n");
}

} // namespace

int main(int argc, char **argv)
{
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
    const std::string active_state = tmp_dir + "/camera_active_r4a4.state";
    setenv("DIJUN_CAMERA_ACTIVE_STATE_PATH", active_state.c_str(), 1);
    setenv("DIJUN_CAM_DIAG_LOG", (tmp_dir + "/diag_r4a4.log").c_str(), 1);
    setenv("DIJUN_CAM_HOST_LOG", (tmp_dir + "/host_r4a4.log").c_str(), 1);
    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", (tmp_dir + "/summary_r4a4.txt").c_str(), 1);
    setenv("DIJUN_HALD8_COLOR_LUT_DIR", (tmp_dir + "/no_luts").c_str(), 1);

    test_t1_slowmo_hfr_bypass_and_timestamps(tmp_dir);
    test_t2_xmage_filter_colorstyle_7float_contract(tmp_dir);
    test_t3_bounded_multiframe_night_fusion(mock_so, tmp_dir);
    test_t4_concurrent_lens_switch_night_cancel_and_fd_zero_leak(mock_so, tmp_dir, self_exe);

    printf("R4_A4_CAMERA_FOUR_FIXES_ALL_PASS\n");
    return 0;
}
