/* SPDX-License-Identifier: Apache-2.0
 * ============================================================================
 * test_fix_r3p5p5_f3_camera_zoom_and_sensor.cpp
 *
 * Dedicated Multi-Mode Host Test Suite for Wave F3-CAM-CTRL (5b):
 *   - T1: Binary-exact .115 metadata schema & boundary hardening:
 *         * OHOS_ABILITY_AE_COMPENSATION_RANGE (0x10000012) & STEP (0x10000013)
 *         * OHOS_ABILITY_MUTE_MODES (0x00020003)
 *         * OHOS_ABILITY_SENSOR_EXPOSURE_TIME_RANGE (0x10000025) & VALUES (0x1000004E)
 *           scaled by denominator=1,000,000 (zero divide-by-0 in .115 GetSensorExposureTimeRange)
 *         * OHOS_CONTROL_EXPOSURE_MODE (0x10010003) & OHOS_STATUS_CAMERA_CURRENT_FPS (0x10000021)
 *         * item_capacity / data_capacity headroom & adversarial DecodeEntries boundary rejects
 *         * Smooth zoom tag decoding (0x10050001, 0x10050006, 0x10050007 f32, 0x10050009, 0x49 u32)
 *   - T2: Continuous smooth zoom & cross-focal (0.6x -> 1x -> 2x -> 5x -> 10x -> 120x):
 *         * zoom_only_fastpath skips heavy sysfs/OIS/flicker probe storms
 *         * SAT physical routing (cam 2 <-> cam 0 <-> cam 3) + anti-thrash cooldown during drag
 *         * DijunCameraDeviceImpl::UpdateSettings dedup + immediate zoom OnResult + GetStatus parity
 *   - T3: Live sensor.v1 reconnect tolerance in healthy OS4_HW (worker_state=2):
 *         * sensor_sock_ready transitions 0 -> 1 -> 0 -> 1 without killing active ISP worker
 *         * cam_host_summary.txt updates atomically with sensor_sock_ready=1 & sensor_sock_reconnects
 *         * fd_delta == 0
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
#include <fstream>
#include <limits>
#include <pthread.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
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

uint64_t now_mono_ms()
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

std::string read_text_file(const std::string &path)
{
    std::ifstream ifs(path);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

int bind_dummy_unix_socket(const std::string &path)
{
    (void)unlink(path.c_str());
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    assert(path.size() < sizeof(addr.sun_path));
    memcpy(addr.sun_path, path.c_str(), path.size() + 1u);
    assert(bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
    assert(listen(fd, 4) == 0);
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
    const uint64_t t0 = now_mono_ms();
    while (now_mono_ms() - t0 < timeout_ms) {
        struct stat st{};
        if (stat(sock.c_str(), &st) == 0) {
            return;
        }
        usleep(10000);
    }
    assert(false && "server socket did not appear in time");
}

/* Mock OHOS ICameraDeviceCallback (HostRefBase dtor occupies vtbl[0..1], vtbl[2]=OnError, vtbl[3]=OnResult) */
class MockDeviceCallback : public OHOS::HDI::HdiBase {
public:
    virtual int32_t OnError(int32_t type, int32_t code) { (void)type; (void)code; return 0; }
    virtual int32_t OnResult(uint64_t ts_ns, const std::vector<uint8_t> &blob)
    {
        ++emit_count;
        last_ts_ns = ts_ns;
        last_blob = blob;
        return 0;
    }

    uint32_t emit_count = 0u;
    uint64_t last_ts_ns = 0ULL;
    std::vector<uint8_t> last_blob;
};

static std::vector<uint8_t> make_single_f32_blob(uint32_t tag, float val)
{
    MetaEntry e{};
    e.tag_id = tag;
    e.data_type = OHOS_META_TYPE_FLOAT;
    e.count = 1u;
    e.raw.resize(4u);
    memcpy(e.raw.data(), &val, 4u);
    std::vector<uint8_t> blob;
    assert(OhosMetadataCodec::EncodeEntries({e}, blob));
    return blob;
}

static std::vector<uint8_t> make_single_u8_blob(uint32_t tag, uint8_t val)
{
    MetaEntry e{};
    e.tag_id = tag;
    e.data_type = OHOS_META_TYPE_BYTE;
    e.count = 1u;
    e.raw.push_back(val);
    std::vector<uint8_t> blob;
    assert(OhosMetadataCodec::EncodeEntries({e}, blob));
    return blob;
}

static void test_t1_metadata_contract_and_boundaries()
{
    /* 1. Verify BuildCameraAbility across logical rear & front sensors */
    for (uint32_t sid : {0u, 1u, 2u, 3u, 4u, 5u}) {
        struct dijun_cam_sensor_desc desc{};
        DefaultSensorDesc(sid, desc);
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(desc, blob);
        assert(!blob.empty());
        assert(blob.size() < OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);

        /* Verify header item_capacity headroom (never item_cap == item_count) */
        uint32_t icnt = 0u, icap = 0u, dcap = 0u;
        memcpy(&icnt, blob.data() + 0u, 4u);
        memcpy(&icap, blob.data() + 4u, 4u);
        memcpy(&dcap, blob.data() + 8u, 4u);
        assert(icnt > 40u);
        assert(icap >= icnt + 512u);
        assert(dcap >= 131072u && dcap <= OhosMetadataCodec::kMaxMetadataDataCapacity);

        std::vector<MetaEntry> entries;
        assert(OhosMetadataCodec::DecodeEntries(blob, entries));
        assert(entries.size() == icnt);

        /* 0x00020003 OHOS_ABILITY_MUTE_MODES */
        const MetaEntry *mute = OhosMetadataCodec::FindEntry(entries, OHOS_ABILITY_MUTE_MODES);
        assert(mute != nullptr && mute->data_type == OHOS_META_TYPE_BYTE && mute->count == 1u && mute->raw[0] == 0u);

        /* 0x10000012 & 0x10000013 AE compensation range & step (fixes SetExposureValue Bias range empty) */
        const MetaEntry *aer = OhosMetadataCodec::FindEntry(entries, OHOS_ABILITY_AE_COMPENSATION_RANGE);
        assert(aer != nullptr && aer->data_type == OHOS_META_TYPE_INT32 && aer->count == 2u);
        int32_t rvals[2]{};
        memcpy(rvals, aer->raw.data(), 8u);
        assert(rvals[0] == -12 && rvals[1] == 12);

        const MetaEntry *aes = OhosMetadataCodec::FindEntry(entries, OHOS_ABILITY_AE_COMPENSATION_STEP);
        assert(aes != nullptr && aes->data_type == OHOS_META_TYPE_RATIONAL && aes->count == 1u);
        int32_t svals[2]{};
        memcpy(svals, aes->raw.data(), 8u);
        assert(svals[0] == 1 && svals[1] == 3);

        /* 0x10000025 & 0x1000004E exact .115 GetSensorExposureTimeRange divide-by-0 check */
        const MetaEntry *etr = OhosMetadataCodec::FindEntry(entries, OHOS_ABILITY_SENSOR_EXPOSURE_TIME_RANGE);
        assert(etr != nullptr && etr->data_type == OHOS_META_TYPE_RATIONAL && etr->count == 2u);
        int32_t etr_vals[4]{};
        memcpy(etr_vals, etr->raw.data(), 16u);
        for (int k = 0; k < 2; ++k) {
            const int32_t num = etr_vals[k * 2];
            const int32_t den = etr_vals[k * 2 + 1];
            assert(den >= 1000000);
            const int32_t div = den / 1000000;
            assert(div > 0);
            const int32_t val_us = num / div;
            if (k == 0) assert(val_us == 125);
            if (k == 1) assert(val_us == 30000000);
        }

        const MetaEntry *etv = OhosMetadataCodec::FindEntry(entries, OHOS_ABILITY_SENSOR_EXPOSURE_TIME_VALUES);
        assert(etv != nullptr && etv->data_type == OHOS_META_TYPE_RATIONAL && etv->count >= 10u);
        for (uint32_t k = 0u; k < etv->count; ++k) {
            int32_t num = 0, den = 0;
            memcpy(&num, etv->raw.data() + k * 8u, 4u);
            memcpy(&den, etv->raw.data() + k * 8u + 4u, 4u);
            assert(num > 0 && den >= 1000000);
        }

        /* R2 P1-1: ResolveSensorZoomRange(sid) MUST exactly match BuildCameraAbility(sid) zoom range */
        const MetaEntry *ezr = OhosMetadataCodec::FindEntry(entries, OHOS_ABILITY_ZOOM_RATIO_RANGE);
        assert(ezr != nullptr && ezr->data_type == OHOS_META_TYPE_FLOAT && ezr->count == 2u);
        float ab_zr[2]{};
        memcpy(ab_zr, ezr->raw.data(), 8u);
        float rmin = 0.0f, rmax = 0.0f;
        OhosMetadataCodec::ResolveSensorZoomRange(sid, rmin, rmax);
        assert(fabsf(rmin - ab_zr[0]) < 1e-4f && fabsf(rmax - ab_zr[1]) < 1e-4f);

        /* R2 P1-3: need_set_smooth == 0 avoids .115 supportHalCalSmoothZoom CameraMetadata(1,1) overflow */
        const MetaEntry *ens = OhosMetadataCodec::FindEntry(entries, OHOS_ABILITY_CAMERA_NEED_SET_SMOOTH);
        assert(ens != nullptr && ens->data_type == OHOS_META_TYPE_UINT32 && ens->count == 1u);
        uint32_t got_ns = 99u;
        memcpy(&got_ns, ens->raw.data(), 4u);
        assert(got_ns == 0u);

        /* BuildDefaultSettings emits 0x10010003 exMode & 0x10050009 preZoom */
        std::vector<uint8_t> def_blob;
        OhosMetadataCodec::BuildDefaultSettings(desc, def_blob);
        std::vector<MetaEntry> def_entries;
        assert(OhosMetadataCodec::DecodeEntries(def_blob, def_entries));
        const MetaEntry *dexm = OhosMetadataCodec::FindEntry(def_entries, OHOS_CONTROL_EXPOSURE_MODE);
        assert(dexm != nullptr && dexm->data_type == OHOS_META_TYPE_BYTE && dexm->raw[0] == 2u);
        const MetaEntry *dpz = OhosMetadataCodec::FindEntry(def_entries, OHOS_CONTROL_PREPARE_ZOOM);
        assert(dpz != nullptr && dpz->data_type == OHOS_META_TYPE_BYTE && dpz->raw[0] == 0u);
    }

    /* 2. BuildCaptureResult & BuildDeviceStatus emit 0x10000021 (currentFps), 0x10010003 (exMode), full zoom range */
    struct dijun_cam_frame_meta meta{};
    meta.ae_mode = 1u;
    meta.current_fps = 60u;
    std::vector<uint8_t> st_blob;
    OhosMetadataCodec::BuildDeviceStatus(meta, 500u, st_blob, 1u, 0.5f, 120.0f);
    std::vector<MetaEntry> st_entries;
    assert(OhosMetadataCodec::DecodeEntries(st_blob, st_entries));
    const MetaEntry *efps = OhosMetadataCodec::FindEntry(st_entries, OHOS_STATUS_CAMERA_CURRENT_FPS);
    assert(efps != nullptr && efps->data_type == OHOS_META_TYPE_UINT32 && efps->count == 1u);
    uint32_t got_fps = 0u;
    memcpy(&got_fps, efps->raw.data(), 4u);
    assert(got_fps == 60u);
    const MetaEntry *eexm = OhosMetadataCodec::FindEntry(st_entries, OHOS_CONTROL_EXPOSURE_MODE);
    assert(eexm != nullptr && eexm->data_type == OHOS_META_TYPE_BYTE && eexm->raw[0] == 2u);
    const MetaEntry *ezinfo = OhosMetadataCodec::FindEntry(st_entries, OHOS_STATUS_CAMERA_ZOOM_INFO);
    assert(ezinfo != nullptr && ezinfo->data_type == OHOS_META_TYPE_FLOAT && ezinfo->count == 2u);
    float zinfo[2]{};
    memcpy(zinfo, ezinfo->raw.data(), 8u);
    assert(fabsf(zinfo[0] - 0.5f) < 1e-4f && fabsf(zinfo[1] - 120.0f) < 1e-4f);

    /* R2 P1-3: BuildDeviceStatus emits 0x1005000B (statusZoomPerformance, UINT32[]) matching .115 QueryZoomPerformance */
    const MetaEntry *ezperf = OhosMetadataCodec::FindEntry(st_entries, OHOS_STATUS_CAMERA_ZOOM_PERFORMANCE);
    assert(ezperf != nullptr && ezperf->data_type == OHOS_META_TYPE_UINT32 && ezperf->count >= 4u && (ezperf->count % 2u) == 0u);
    {
        const uint32_t *zp = reinterpret_cast<const uint32_t *>(ezperf->raw.data());
        for (uint32_t req_mode : {0u, 1u, 2u, 6u, 17u}) {
            bool matched = false;
            size_t idx = 0u;
            while (idx + 1u < ezperf->count) {
                const uint32_t m = zp[idx];
                const uint32_t cnt = zp[idx + 1u];
                if (m == req_mode) {
                    assert(cnt == 0u);
                    matched = true;
                    break;
                }
                idx += 2u + static_cast<size_t>(cnt) * 3u;
            }
            assert(matched);
        }
    }

    /* R2 P1-1: Verify device/3 (5x periscope) non-zoom control blob preserves z=100 (NEVER clamped to 500!) */
    {
        struct dijun_cam_settings s3{};
        s3.zoom_ratio_x100 = 100u;
        uint32_t z3_atom = 100u;
        pthread_mutex_t lk3{};
        pthread_mutex_init(&lk3, nullptr);
        std::vector<uint8_t> flash_only = make_single_u8_blob(OHOS_CONTROL_FLASH_MODE, 0u);
        ApplyControlSettingsBlob(flash_only, 3u, &s3, &z3_atom, &lk3, -1, 1920u, 1080u);
        assert(z3_atom == 100u && s3.zoom_ratio_x100 == 100u);
        pthread_mutex_destroy(&lk3);
    }

    /* R2 P2-5: Malformed non-BYTE OHOS_CONTROL_PREPARE_ZOOM must be rejected by IsZoomOnlyControlBlob */
    {
        MetaEntry bad_pz{};
        bad_pz.tag_id = OHOS_CONTROL_PREPARE_ZOOM;
        bad_pz.data_type = OHOS_META_TYPE_UINT32;
        bad_pz.count = 1u;
        uint32_t v = 1u;
        bad_pz.raw.resize(4u);
        memcpy(bad_pz.raw.data(), &v, 4u);
        std::vector<uint8_t> bad_pz_blob;
        assert(OhosMetadataCodec::EncodeEntries({bad_pz}, bad_pz_blob));
        assert(!OhosMetadataCodec::IsZoomOnlyControlBlob(bad_pz_blob, nullptr, nullptr, nullptr));
    }

    /* 3. Smooth zoom tag decoding (.115 supportHalCalSmoothZoom: 0x49 u32 mode + 0x10050007 f32 target) */
    {
        MetaEntry m49{};
        m49.tag_id = OHOS_CONTROL_CAMERA_TARGET_ZOOM;
        m49.data_type = OHOS_META_TYPE_UINT32;
        m49.count = 1u;
        uint32_t mode_val = 0u;
        m49.raw.resize(4u);
        memcpy(m49.raw.data(), &mode_val, 4u);

        MetaEntry m07{};
        m07.tag_id = OHOS_CONTROL_TARGET_ZOOM_RATIOS;
        m07.data_type = OHOS_META_TYPE_FLOAT;
        m07.count = 1u;
        float target_z = 5.0f;
        m07.raw.resize(4u);
        memcpy(m07.raw.data(), &target_z, 4u);

        std::vector<uint8_t> hal_smooth_blob;
        assert(OhosMetadataCodec::EncodeEntries({m49, m07}, hal_smooth_blob));
        bool has_z = false, has_p = false;
        assert(OhosMetadataCodec::IsZoomOnlyControlBlob(hal_smooth_blob, &has_z, &has_p, nullptr));
        assert(has_z && !has_p);
        uint32_t z100 = 100u;
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(hal_smooth_blob, z100));
        assert(z100 == 500u);
    }

    /* 4. Adversarial metadata boundary rejection (item_cap < item_count, NaN zoom, bad count) */
    {
        std::vector<uint8_t> bad_cap(12u, 0u);
        uint32_t ic = 5u, cap = 2u, dc = 64u;
        memcpy(bad_cap.data() + 0u, &ic, 4u);
        memcpy(bad_cap.data() + 4u, &cap, 4u);
        memcpy(bad_cap.data() + 8u, &dc, 4u);
        std::vector<MetaEntry> dummy;
        assert(!OhosMetadataCodec::DecodeEntries(bad_cap, dummy));

        float nan_z = std::numeric_limits<float>::quiet_NaN();
        std::vector<uint8_t> nan_blob = make_single_f32_blob(OHOS_CONTROL_ZOOM_RATIO, nan_z);
        uint32_t z100 = 200u;
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(nan_blob, z100));
        assert(z100 == 200u); /* NaN must leave zoom unchanged */

        std::vector<uint8_t> over_blob = make_single_f32_blob(OHOS_CONTROL_ZOOM_RATIO, 999.0f);
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(over_blob, z100));
        assert(z100 == 200u); /* >120x rejected */
    }

    printf("[F3-CAM-T1] PASS: .115 metadata schema, exposure rational 1e6 scale, fps/exMode & boundary hardening\n");
}

static void test_t2_smooth_zoom_fastpath_and_cross_focal(const std::string &work_dir)
{
    /* A. Direct Os4HalBridge fastpath: 60 rapid zoom ticks do ZERO heavy ToF/flicker/OIS re-probes */
    {
        Os4HalBridge br;
        struct dijun_os4_probe_cfg cfg{};
        cfg.enable_hw_probe = 0u;
        br.Init(&cfg);

        struct dijun_cam_settings base_s{};
        base_s.ae_mode = 1u;
        base_s.af_mode = 3u;
        base_s.awb_mode = 1u;
        base_s.fps_min = 15;
        base_s.fps_max = 30;
        base_s.zoom_only_fastpath = 0u;
        br.Update3ASettings(base_s);
        const struct dijun_os4_hw_diag d0 = br.hw_diag();

        struct dijun_cam_settings drag_s = base_s;
        drag_s.zoom_prepare_state = 1u;
        drag_s.zoom_only_fastpath = 1u;
        const uint32_t stops[] = {60u, 80u, 100u, 150u, 200u, 350u, 500u, 750u, 1000u, 3000u, 12000u};
        for (int round = 0; round < 6; ++round) {
            for (uint32_t z : stops) {
                drag_s.zoom_ratio_x100 = z;
                br.UpdateZoomAndOis(z, 0u, true);
                br.Update3ASettings(drag_s);
            }
        }
        const struct dijun_os4_hw_diag d1 = br.hw_diag();
        assert(d1.tof_probe_count == d0.tof_probe_count);
        assert(d1.flicker_probe_count == d0.flicker_probe_count);
        assert(d1.ois_telemetry_updates == d0.ois_telemetry_updates);
    }

    /* B. End-to-end DijunCamServerCore + DijunCameraDeviceImpl:
     *    1. Cross-focal jumps 0.6x -> 1x -> 2x -> 5x -> 10x -> 120x -> 1x -> 0.6x
     *    2. Active drag anti-thrash across 0.95x / 4.80x boundaries
     *    3. Duplicate PREPARE_ZOOM dedup + immediate OnResult zoom feedback + GetStatus parity */
    const std::string sock = "cam_f3_t2.sock";
    const std::string dump = work_dir + "/dump_t2";
    (void)mkdir(dump.c_str(), 0700);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg cfg{};
    cfg.enable_hw_probe = 0u;
    srv.Init(&cfg, dump.c_str());

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t tid = 0;
    assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);

    DijunCamClientSession cli;
    assert(cli.Connect(sock.c_str()) == 0);
    struct dijun_cam_acquire_resp aresp{};
    assert(cli.AcquireSession(DIJUN_CAM_ROUTE_HMOS_A, "device/0", 0u, &aresp) == 0);
    assert(cli.ConfigureStreams(1920u, 1080u, 4096u, 3072u, 0u) == 0);

    auto *raw_cb = new MockDeviceCallback();
    OHOS::sptr<OHOS::HDI::HdiBase> cb_sptr(raw_cb);
    DijunCameraDeviceImpl dev(&cli, 0u, cb_sptr, aresp.session_id);

    /* Duplicate PREPARE_ENABLE bursts should not spam OnResult */
    const uint32_t emits0 = raw_cb->emit_count;
    assert(dev.UpdateSettings(make_single_u8_blob(OHOS_CONTROL_PREPARE_ZOOM, 1u)) == 0);
    assert(dev.UpdateSettings(make_single_u8_blob(OHOS_CONTROL_PREPARE_ZOOM, 1u)) == 0);
    assert(dev.UpdateSettings(make_single_u8_blob(OHOS_CONTROL_PREPARE_ZOOM, 1u)) == 0);
    assert(raw_cb->emit_count == emits0);

    /* Smooth drag across focal stops 0.6x -> 1x -> 2x -> 5x -> 10x -> 120x */
    const float drag_stops[] = {0.6f, 1.0f, 2.0f, 5.0f, 10.0f, 120.0f};
    for (float z : drag_stops) {
        const uint32_t before = raw_cb->emit_count;
        assert(dev.UpdateSettings(make_single_f32_blob(OHOS_CONTROL_ZOOM_RATIO, z)) == 0);
        assert(raw_cb->emit_count == before + 1u); /* Immediate zoom feedback emitted! */

        std::vector<MetaEntry> re;
        assert(OhosMetadataCodec::DecodeEntries(raw_cb->last_blob, re));
        const MetaEntry *cz = OhosMetadataCodec::FindEntry(re, OHOS_STATUS_CAMERA_CURRENT_ZOOM_RATIO);
        assert(cz != nullptr && cz->data_type == OHOS_META_TYPE_UINT32);
        uint32_t got_z100 = 0u;
        memcpy(&got_z100, cz->raw.data(), 4u);
        assert(got_z100 == static_cast<uint32_t>(z * 100.0f + 0.5f));

        const MetaEntry *zi = OhosMetadataCodec::FindEntry(re, OHOS_STATUS_CAMERA_ZOOM_INFO);
        assert(zi != nullptr && zi->data_type == OHOS_META_TYPE_FLOAT && zi->count == 2u);
        float zrng[2]{};
        memcpy(zrng, zi->raw.data(), 8u);
        assert(fabsf(zrng[0] - 0.5f) < 1e-4f && fabsf(zrng[1] - 120.0f) < 1e-4f);
    }

    /* Settle drag (PREPARE_DISABLE) and verify GetStatus parity */
    assert(dev.UpdateSettings(make_single_u8_blob(OHOS_CONTROL_PREPARE_ZOOM, 0u)) == 0);
    std::vector<uint8_t> status_out;
    assert(dev.GetStatus({}, status_out) == 0);
    std::vector<MetaEntry> se;
    assert(OhosMetadataCodec::DecodeEntries(status_out, se));
    const MetaEntry *s_fps = OhosMetadataCodec::FindEntry(se, OHOS_STATUS_CAMERA_CURRENT_FPS);
    const MetaEntry *s_z = OhosMetadataCodec::FindEntry(se, OHOS_STATUS_CAMERA_CURRENT_ZOOM_RATIO);
    const MetaEntry *s_exm = OhosMetadataCodec::FindEntry(se, OHOS_CONTROL_EXPOSURE_MODE);
    const MetaEntry *s_zinfo = OhosMetadataCodec::FindEntry(se, OHOS_STATUS_CAMERA_ZOOM_INFO);
    const MetaEntry *s_zperf = OhosMetadataCodec::FindEntry(se, OHOS_STATUS_CAMERA_ZOOM_PERFORMANCE);
    assert(s_fps != nullptr && s_z != nullptr && s_exm != nullptr && s_zinfo != nullptr && s_zperf != nullptr);
    assert(s_zperf->data_type == OHOS_META_TYPE_UINT32 && s_zperf->count >= 4u);
    uint32_t sz100 = 0u, sfps = 0u;
    memcpy(&sz100, s_z->raw.data(), 4u);
    memcpy(&sfps, s_fps->raw.data(), 4u);
    assert(sz100 == 12000u && sfps == 30u);

    /* Discrete focal jumps (PREPARE_ZOOM=0): verify exact SAT routing cam 2 -> cam 0 -> cam 3 -> cam 0 -> cam 2 */
    DijunCamServerCore::ZoomRoutingDiag diag{};
    assert(dev.UpdateSettings(make_single_f32_blob(OHOS_CONTROL_ZOOM_RATIO, 0.6f)) == 0);
    srv.GetZoomRoutingDiag(&diag);
    assert(diag.active_sensor_id == 2u && diag.logical_zoom_x100 == 60u);

    assert(dev.UpdateSettings(make_single_f32_blob(OHOS_CONTROL_ZOOM_RATIO, 1.0f)) == 0);
    srv.GetZoomRoutingDiag(&diag);
    assert(diag.active_sensor_id == 0u && diag.logical_zoom_x100 == 100u);

    assert(dev.UpdateSettings(make_single_f32_blob(OHOS_CONTROL_ZOOM_RATIO, 2.0f)) == 0);
    srv.GetZoomRoutingDiag(&diag);
    assert(diag.active_sensor_id == 0u && diag.logical_zoom_x100 == 200u);

    assert(dev.UpdateSettings(make_single_f32_blob(OHOS_CONTROL_ZOOM_RATIO, 5.0f)) == 0);
    srv.GetZoomRoutingDiag(&diag);
    assert(diag.active_sensor_id == 3u && diag.logical_zoom_x100 == 500u);

    assert(dev.UpdateSettings(make_single_f32_blob(OHOS_CONTROL_ZOOM_RATIO, 10.0f)) == 0);
    srv.GetZoomRoutingDiag(&diag);
    assert(diag.active_sensor_id == 3u && diag.logical_zoom_x100 == 1000u);

    /* Rapid boundary jitter during active drag (PREPARE_ENABLE=1): anti-thrash prevents switch storm */
    assert(dev.UpdateSettings(make_single_u8_blob(OHOS_CONTROL_PREPARE_ZOOM, 1u)) == 0);
    srv.GetZoomRoutingDiag(&diag);
    const uint32_t sw_before = diag.lens_switch_count;
    for (int k = 0; k < 7; ++k) {
        assert(dev.UpdateSettings(make_single_f32_blob(OHOS_CONTROL_ZOOM_RATIO, (k % 2 == 0) ? 4.50f : 4.90f)) == 0);
    }
    srv.GetZoomRoutingDiag(&diag);
    assert(diag.lens_switch_count <= sw_before + 1u); /* Anti-thrash bounded switches during rapid jitter! */
    /* Finger lift (PREPARE_DISABLE=0) at 4.50x must immediately settle onto main wide sensor 0 */
    assert(dev.UpdateSettings(make_single_u8_blob(OHOS_CONTROL_PREPARE_ZOOM, 0u)) == 0);
    srv.GetZoomRoutingDiag(&diag);
    assert(diag.active_sensor_id == 0u && diag.logical_zoom_x100 == 450u);

    assert(dev.Close() == 0);
    cli.Disconnect();
    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    (void)unlink(sock.c_str());
    (void)unlink((sock + ".lock").c_str());

    printf("[F3-CAM-T2] PASS: smooth zoom fastpath, 0.6x..120x SAT transitions, anti-thrash & immediate OnResult\n");
}

static void test_t3_live_sensor_v1_reconnect_in_os4_hw(const std::string &work_dir)
{
    const std::string sock = "cam_f3_t3.sock";
    const std::string sum = work_dir + "/cam_host_summary_t3.txt";
    const std::string sensor_sock = "sensor.v1";
    const std::string cap = work_dir + "/cap_t3";
    const std::string fake_xrisp = work_dir + "/fake_xrisp";
    const std::string fake_fw = work_dir + "/fake_fw.bin";
    (void)mkdir(cap.c_str(), 0700);
    (void)unlink(sum.c_str());
    (void)unlink(sensor_sock.c_str());
    {
        std::ofstream f1(fake_xrisp); f1 << "ok";
        std::ofstream f2(fake_fw); f2 << "fw";
    }

    const char *mock_so = getenv("DIJUN_TEST_MOCK_RCAM_SO");
    assert(mock_so && mock_so[0] && "DIJUN_TEST_MOCK_RCAM_SO must point to mock_rcam_live_provider.so");

    setenv("DIJUN_CAM_HOST_SUMMARY_PATH", sum.c_str(), 1);
    setenv("DIJUN_SENSOR_SOCKET_PATH", sensor_sock.c_str(), 1);
    setenv("DIJUN_CAM_HOST_STATUS_FILE", (work_dir + "/cam_host_status_t3.txt").c_str(), 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg cfg{};
    cfg.provider_so_path = mock_so;
    cfg.xrisp_dev_path = fake_xrisp.c_str();
    cfg.isp_fw_path = fake_fw.c_str();
    cfg.enable_hw_probe = 1u;
    cfg.skip_fork_preflight = 1u;
    srv.InitIsolatedWorker(&cfg, cap.c_str(), "/proc/self/exe");

    volatile sig_atomic_t stop = 0;
    ServerThreadCtx sctx{&srv, sock.c_str(), &stop};
    pthread_t tid = 0;
    assert(pthread_create(&tid, nullptr, run_server_thread, &sctx) == 0);
    wait_socket_ready(sock, 3000ULL);

    /* Wait until worker reaches healthy OS4_HW (worker_state == 2) while sensor.v1 is ABSENT */
    DijunCamServerCore::WorkerWatchdogDiag diag{};
    const uint64_t t0 = now_mono_ms();
    while (now_mono_ms() - t0 < 5000ULL) {
        srv.GetWorkerWatchdogDiag(&diag);
        if (diag.worker_state == 2 && diag.backend == DIJUN_CAM_BACKEND_OS4_HW) {
            break;
        }
        usleep(20000);
    }
    assert(diag.worker_state == 2);
    assert(diag.backend == DIJUN_CAM_BACKEND_OS4_HW);
    assert(diag.sensor_sock_ready == 0u);
    assert(diag.sensor_sock_reconnects == 0u);
    const uint32_t gen_boot = diag.generation;
    const int32_t pid_boot = diag.worker_pid;

    /* Phase A: F1 brings sensor.v1 online AFTER xring_cam_host is already in OS4_HW! */
    int sfd1 = bind_dummy_unix_socket(sensor_sock);
    bool reconnected1 = false;
    const uint64_t t1 = now_mono_ms();
    while (now_mono_ms() - t1 < 3000ULL) {
        srv.GetWorkerWatchdogDiag(&diag);
        if (diag.sensor_sock_ready == 1u && diag.sensor_sock_reconnects >= 1u) {
            reconnected1 = true;
            break;
        }
        usleep(20000);
    }
    assert(reconnected1);
    assert(diag.worker_state == 2);
    assert(diag.generation == gen_boot);  /* Live non-disruptive reconnect: worker NOT killed! */
    assert(diag.worker_pid == pid_boot);
    std::string stxt1 = read_text_file(sum);
    assert(stxt1.find("sensor_sock_ready=1\n") != std::string::npos);
    assert(stxt1.find("sensor_sock_reconnects=1\n") != std::string::npos);

    /* Phase B: dijun_sensor_bridge restarts (unlink + re-bind new inode) -> tracks 0 -> 1 cleanly! */
    close(sfd1);
    assert(unlink(sensor_sock.c_str()) == 0);
    bool went_down = false;
    const uint64_t t2 = now_mono_ms();
    while (now_mono_ms() - t2 < 2000ULL) {
        srv.GetWorkerWatchdogDiag(&diag);
        if (diag.sensor_sock_ready == 0u) {
            went_down = true;
            break;
        }
        usleep(20000);
    }
    assert(went_down);

    int sfd2 = bind_dummy_unix_socket(sensor_sock);
    bool reconnected2 = false;
    const uint64_t t3 = now_mono_ms();
    while (now_mono_ms() - t3 < 3000ULL) {
        srv.GetWorkerWatchdogDiag(&diag);
        if (diag.sensor_sock_ready == 1u && diag.sensor_sock_reconnects >= 2u) {
            reconnected2 = true;
            break;
        }
        usleep(20000);
    }
    assert(reconnected2);
    assert(diag.generation == gen_boot);
    assert(diag.worker_pid == pid_boot);
    std::string stxt2 = read_text_file(sum);
    assert(stxt2.find("sensor_sock_ready=1\n") != std::string::npos);
    assert(stxt2.find("sensor_sock_reconnects=2\n") != std::string::npos);

    close(sfd2);
    (void)unlink(sensor_sock.c_str());

    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, nullptr);
    (void)unlink(sock.c_str());
    (void)unlink((sock + ".lock").c_str());
    unsetenv("DIJUN_CAM_HOST_SUMMARY_PATH");
    unsetenv("DIJUN_SENSOR_SOCKET_PATH");
    unsetenv("DIJUN_CAM_HOST_STATUS_FILE");

    printf("[F3-CAM-T3] PASS: live sensor.v1 reconnect in OS4_HW (0->1->0->1, worker_pid preserved, summary updated)\n");
}

} // namespace

int main(int argc, char **argv)
{
    if (DijunCamServerCore::IsIspWorkerArgv(argc, argv)) {
        return DijunCamServerCore::RunIspWorkerMain(argc, argv);
    }

    char tmpl[] = "/tmp/dijun_f3_cam_test_XXXXXX";
    const char *env_tmp = getenv("DIJUN_TEST_TMPDIR");
    std::string work_dir;
    if (env_tmp && env_tmp[0]) {
        work_dir = std::string(env_tmp) + "/f3_cam_ut_" + std::to_string(getpid());
        (void)mkdir(work_dir.c_str(), 0700);
    } else {
        char *d = mkdtemp(tmpl);
        assert(d != nullptr);
        work_dir = d;
    }

    assert(chdir(work_dir.c_str()) == 0);

    /* Warm up TSan lazy internal pthread FD before sampling fds_before */
    {
        pthread_t wtid = 0;
        assert(pthread_create(&wtid, nullptr, [](void *) -> void * { return nullptr; }, nullptr) == 0);
        pthread_join(wtid, nullptr);
    }

    const int fds_before = count_open_fds();
    test_t1_metadata_contract_and_boundaries();
    test_t2_smooth_zoom_fastpath_and_cross_focal(work_dir);
    test_t3_live_sensor_v1_reconnect_in_os4_hw(work_dir);
    const int fds_after = count_open_fds();
    assert(fds_after == fds_before);

    printf("ALL F3-CAM TESTS PASSED (fd_delta=%d)\n", fds_after - fds_before);
    return 0;
}
