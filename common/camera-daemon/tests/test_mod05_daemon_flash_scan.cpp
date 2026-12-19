/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

/* ============================================================================
 * MOD05 WS-B Comprehensive Host Unit Test (`test_mod05_daemon_flash_scan.cpp`)
 *
 * Covers Normal (`-O2 -Wall -Wextra -Werror`), ASan+UBSan+LSan, and TSan:
 *   T1: `ohos_metadata_codec` < 58 KB budget (all 6 sensors), 120.0x zoom
 *       decode across all 4 tag paths (100.1x..120.0x, out-of-range/NaN/Inf),
 *       result blob & ApplyControlSettingsBlob clamp (no snap back to 1.0x),
 *       front fps_ranges [120,120], 8160x6144 UW, 3-level stabilization decode
 *       (0..4 for BYTE/INT32/UINT32), malformed blob rejection.
 *   T2: SGM37864 true flash pulse contract (`timeout="9\n"`,
 *       `leds_curr="1 600 2 600\n"`, `leds_en="1 1 2 1\n"` / `"1 0 2 0\n"`),
 *       negative rejection of `"400\n"` / `"600\n"` / `"0\n"`, 0200 write-only
 *       power node, env clamps, watchdog auto-shutoff, mid-write error
 *       rollback (`/dev/full`), 3-node torch fallback, torch/flash mutual
 *       exclusion, and 4-thread TSan concurrency stress.
 *   T3: `P010 -> NV12` mixed substream downshift (exact 16-bit LE `val >> 8`,
 *       10-bit bounds `0x0000..0xFFFF`, odd/unaligned dims & byte strides,
 *       `src_is_vu` swap, 2x fast path, aspect-preserving center-crop,
 *       Y+UV right-edge stride padding, `DMTA` tail preservation, invalid input
 *       checks), live dual-stream `P010` + 8-bit `ScanCode` NV21 fan-out, and
 *       1D `BLOB` `stride_alignment == 4096` / `height == 1` invariant.
 *   T4: Front `SLOW-MO 120` unlock (`<=1080p@120` allowed in `SLOW_MOTION`),
 *       rejection of `VIDEO@120`, `SLOW_MOTION@240`, `4K > 60fps` (`61`/`120`),
 *       `2336x1080@120`, and `CommitStreams` fps propagation/clamping.
 *   T5: Passive `vi530x` evdev dToF reader (`EVIOCGABS(ABS_HAT0X)`), dynamic
 *       non-hardcoded `input7/event11` & isolated flat `input6/event6` discovery,
 *       priority over unbound flat node, cross-device ownership conflict reject,
 *       O_NOFOLLOW symlink rejection (ELOOP, never opens `/dev/vi530x`),
 *       distance clamping & negative rejection, rear-only metadata enrichment
 *       (`OHOS_STATUS_TOF_SENSOR_ABNORMAL=0`), error fallback (`ENOENT`/`EACCES`
 *       /`ENOTTY`), and zero fd leak.
 *   T6: `CameraProfiles.json` MOD05 contract check (when accessible in workspace).
 * ============================================================================ */

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "cam_client_session.h"
#include "cam_wire_protocol.h"
#include "dijun_buffer_producer_ipc.h"
#include "ohos_metadata_codec.h"

#include "dijun_camera_daemon.cpp"

namespace {

int count_open_fds()
{
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) return -1;
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dp)) != nullptr) {
        if (de->d_name[0] == '.') continue;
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
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

int create_memfd_sized(const char *name, size_t sz)
{
    int fd = static_cast<int>(syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    assert(fd >= 0);
    assert(ftruncate(fd, static_cast<off_t>(sz)) == 0);
    return fd;
}

void write_file_str(const std::string &path, const std::string &content, mode_t mode = 0644)
{
    int fd = open(path.c_str(), O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, mode);
    assert(fd >= 0);
    if (!content.empty()) {
        assert(write(fd, content.data(), content.size()) == static_cast<ssize_t>(content.size()));
    }
    close(fd);
}

std::string read_file_raw(const std::string &path)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    std::string out;
    char buf[512];
    ssize_t n = 0;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return out;
}

void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

uint16_t get_le16(const uint8_t *p)
{
    return static_cast<uint16_t>(p[0]) |
           static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
}

std::vector<uint8_t> make_fps_blob(int32_t fmin, int32_t fmax)
{
    using namespace OHOS::Camera;
    MetaEntry e{};
    e.tag_id = OHOS_CONTROL_AE_TARGET_FPS_RANGE;
    e.data_type = OHOS_META_TYPE_INT32;
    e.count = 2u;
    e.raw.resize(8u);
    int32_t vals[2] = {fmin, fmax};
    memcpy(e.raw.data(), vals, 8u);
    std::vector<uint8_t> blob;
    assert(OhosMetadataCodec::EncodeEntries({e}, blob));
    return blob;
}

std::vector<uint8_t> make_f32_blob(uint32_t tag, const std::vector<float> &vals)
{
    using namespace OHOS::Camera;
    MetaEntry e{};
    e.tag_id = tag;
    e.data_type = OHOS_META_TYPE_FLOAT;
    e.count = static_cast<uint32_t>(vals.size());
    e.raw.resize(vals.size() * 4u);
    memcpy(e.raw.data(), vals.data(), e.raw.size());
    std::vector<uint8_t> blob;
    assert(OhosMetadataCodec::EncodeEntries({e}, blob));
    return blob;
}

std::vector<uint8_t> make_u32_blob(uint32_t tag, uint32_t dtype, const std::vector<uint32_t> &vals)
{
    using namespace OHOS::Camera;
    MetaEntry e{};
    e.tag_id = tag;
    e.data_type = dtype;
    e.count = static_cast<uint32_t>(vals.size());
    e.raw.resize(vals.size() * 4u);
    memcpy(e.raw.data(), vals.data(), e.raw.size());
    std::vector<uint8_t> blob;
    assert(OhosMetadataCodec::EncodeEntries({e}, blob));
    return blob;
}

std::vector<uint8_t> make_u8_blob(uint32_t tag, uint8_t v)
{
    using namespace OHOS::Camera;
    MetaEntry e{};
    e.tag_id = tag;
    e.data_type = OHOS_META_TYPE_BYTE;
    e.count = 1u;
    e.raw = {v};
    std::vector<uint8_t> blob;
    assert(OhosMetadataCodec::EncodeEntries({e}, blob));
    return blob;
}

/* ============================================================================
 * T1: Metadata Codec (<58 KB, 120.0x zoom decode, front 120fps, 3-level stab)
 * ============================================================================ */
void test_t1_metadata_codec_120x_and_budget()
{
    using namespace OHOS::Camera;
    using namespace OHOS::HDI::Camera;

    size_t max_bytes = 0u;
    for (uint32_t sid = 0u; sid <= 5u; ++sid) {
        struct dijun_cam_sensor_desc desc{};
        DefaultSensorDesc(sid, desc);
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(desc, blob);
        assert(!blob.empty());
        /* Strict < 58 KB (58,000 B decimal AND < 59,392 B binary) */
        assert(blob.size() < 58000u);
        assert(blob.size() < OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);
        if (blob.size() > max_bytes) max_bytes = blob.size();

        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(blob, ents));

        const MetaEntry *zr = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_ZOOM_RATIO_RANGE);
        assert(zr && zr->data_type == OHOS_META_TYPE_FLOAT && zr->count == 2u);
        float zrng[2]{};
        memcpy(zrng, zr->raw.data(), 8u);
        if (sid == 0u) {
            assert(fabsf(zrng[0] - 0.5f) < 1e-4f);
            assert(fabsf(zrng[1] - 120.0f) < 1e-4f);
            const MetaEntry *szc = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_SCENE_ZOOM_CAP);
            assert(szc && szc->data_type == OHOS_META_TYPE_INT32 && szc->count >= 6u && (szc->count % 6u) == 0u);
            int32_t tup[6]{};
            memcpy(tup, szc->raw.data(), 24u);
            /* .115 spec-search layout: [modeId, specId=0, minZoom_x100, maxZoom_x100, -1, -1] */
            assert(tup[0] == 0 && tup[1] == 0 && tup[2] == 50 && tup[3] == 12000 && tup[4] == -1 && tup[5] == -1);
        } else if (sid == 3u) {
            assert(fabsf(zrng[0] - 1.0f) < 1e-4f);
            assert(fabsf(zrng[1] - 24.0f) < 1e-4f);
        }

        /* 8160x6144 physical S5KJN1 UW resolution declared on logical device/0 & physical device/2 */
        if (sid == 0u || sid == 2u) {
            const MetaEntry *bc = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_STREAM_AVAILABLE_BASIC_CONFIGS);
            assert(bc && bc->count >= 3u);
            std::vector<int32_t> bv(bc->count);
            memcpy(bv.data(), bc->raw.data(), bc->count * 4u);
            bool saw_8160_jpg = false, saw_8160_dng = false;
            for (size_t i = 0; i + 2u < bv.size(); i += 3u) {
                if (bv[i] == OHOS_META_CAMERA_FORMAT_JPEG && bv[i + 1u] == 8160 && bv[i + 2u] == 6144) saw_8160_jpg = true;
                if (bv[i] == OHOS_META_CAMERA_FORMAT_DNG && bv[i + 1u] == 8160 && bv[i + 2u] == 6144) saw_8160_dng = true;
            }
            assert(saw_8160_jpg && saw_8160_dng);
        }

        /* Front sensors (1, 5): fps_ranges includes [120, 120], SLOW_MOTION has 1080p@120 and NO 4K>60 */
        if (sid == 1u || sid == 5u) {
            const MetaEntry *fe = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_FPS_RANGES);
            assert(fe && fe->data_type == OHOS_META_TYPE_INT32 && (fe->count % 2u) == 0u);
            std::vector<int32_t> fv(fe->count);
            memcpy(fv.data(), fe->raw.data(), fe->count * 4u);
            bool saw_120 = false;
            for (size_t i = 0; i + 1u < fv.size(); i += 2u) {
                if (fv[i] == 120 && fv[i + 1u] == 120) saw_120 = true;
                assert(fv[i + 1u] <= 120);
            }
            assert(saw_120);

            const MetaEntry *ext = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS);
            assert(ext && ext->data_type == OHOS_META_TYPE_INT32);
            std::vector<int32_t> ev(ext->count);
            memcpy(ev.data(), ext->raw.data(), ext->count * 4u);
            bool saw_front_sm_1080_120 = false;
            size_t pos = 0u;
            while (pos < ev.size()) {
                int32_t op = ev[pos++];
                if (op == -1) break;
                while (pos < ev.size()) {
                    int32_t stype = ev[pos++];
                    if (stype == -1) break;
                    while (pos + 6u < ev.size() && ev[pos] != -1) {
                        int32_t w = ev[pos + 1u];
                        int32_t h = ev[pos + 2u];
                        int32_t fmin = ev[pos + 4u];
                        int32_t fmax = ev[pos + 5u];
                        assert(ev[pos + 6u] == -1);
                        pos += 7u;
                        if (w > 1920 || h > 1080) {
                            assert(fmax <= 60);
                        }
                        if (op == static_cast<int32_t>(OHOS_OP_MODE_SLOW_MOTION) &&
                            stype == 1 && w == 1920 && h == 1080 && fmin == 120 && fmax == 120) {
                            saw_front_sm_1080_120 = true;
                        }
                    }
                    assert(pos < ev.size() && ev[pos] == -1);
                    ++pos;
                }
            }
            assert(saw_front_sm_1080_120);
        }

        /* 3-level stabilization ability check */
        const MetaEntry *vs = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_VIDEO_STABILIZATION_MODES);
        assert(vs && vs->data_type == OHOS_META_TYPE_BYTE);
        const bool is_ois = (sid == 0u || sid == 3u || sid == 4u);
        assert(vs->count == (is_ois ? 5u : 4u));
        for (uint8_t lv = 0u; lv < vs->count; ++lv) {
            assert(vs->raw[lv] == lv);
        }
        printf("  [T1-ABILITY] device/%u bytes=%zu (<58000) zoom=[%.1f..%.1f] stab_cnt=%u\n",
               sid, blob.size(), zrng[0], zrng[1], vs->count);
    }

    /* All 4 zoom decode paths for 100.1x..120.0x and boundary rejections */
    const float f_cases[] = {0.5f, 1.0f, 30.0f, 100.0f, 100.1f, 105.5f, 119.9f, 120.0f};
    const uint32_t exp_cases[] = {50u, 100u, 3000u, 10000u, 10010u, 10550u, 11990u, 12000u};
    for (size_t i = 0; i < sizeof(f_cases) / sizeof(f_cases[0]); ++i) {
        uint32_t z = 100u;
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(make_f32_blob(OHOS_CONTROL_ZOOM_RATIO, {f_cases[i]}), z));
        assert(z == exp_cases[i]);

        z = 100u;
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(make_f32_blob(OHOS_CONTROL_CAMERA_TARGET_ZOOM, {f_cases[i]}), z));
        assert(z == exp_cases[i]);

        z = 100u;
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(
            make_u32_blob(OHOS_CONTROL_SMOOTH_ZOOM_RATIOS, OHOS_META_TYPE_UINT32, {500u, 16u, exp_cases[i], 33u}), z));
        assert(z == exp_cases[i]);

        z = 100u;
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(
            make_u32_blob(OHOS_CONTROL_TARGET_ZOOM_RATIOS, OHOS_META_TYPE_INT32, {exp_cases[i]}), z));
        assert(z == exp_cases[i]);

        z = 100u;
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(
            make_f32_blob(OHOS_CONTROL_SMOOTH_ZOOM_RATIOS, {10.0f, f_cases[i]}), z));
        assert(z == exp_cases[i]);

        z = 100u;
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(
            make_u32_blob(OHOS_STATUS_CAMERA_CURRENT_ZOOM_RATIO, OHOS_META_TYPE_UINT32, {exp_cases[i]}), z));
        assert(z == exp_cases[i]);
    }

    /* Out-of-range / NaN / Inf zoom MUST NOT overwrite prior valid zoom */
    const float bad_f[] = {0.0f, -1.0f, 0.49f, 120.01f, 200.0f, NAN, INFINITY, -INFINITY};
    for (float bf : bad_f) {
        uint32_t z = 11250u;
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(make_f32_blob(OHOS_CONTROL_ZOOM_RATIO, {bf}), z));
        assert(z == 11250u);
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(make_f32_blob(OHOS_CONTROL_SMOOTH_ZOOM_RATIOS, {bf}), z));
        assert(z == 11250u);
    }
    const uint32_t bad_u[] = {0u, 49u, 12001u, 99999u, 0xFFFFFFFFu};
    for (uint32_t bu : bad_u) {
        uint32_t z = 11250u;
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(
            make_u32_blob(OHOS_CONTROL_SMOOTH_ZOOM_RATIOS, OHOS_META_TYPE_UINT32, {bu, 10u}), z));
        assert(z == 11250u);
        assert(OhosMetadataCodec::DecodeZoomRatioSetting(
            make_u32_blob(OHOS_STATUS_CAMERA_CURRENT_ZOOM_RATIO, OHOS_META_TYPE_UINT32, {bu}), z));
        assert(z == 11250u);
    }

    /* BuildCaptureResult / BuildDeviceStatus preserves 100.1x..120.0x and clamps >120x (no snap to 1.0x!) */
    struct dijun_cam_frame_meta fmeta{};
    std::vector<uint8_t> rblob;
    const uint32_t res_in[]  = {0u,   20u, 50u,  10010u, 11550u, 12000u, 15000u};
    const uint32_t res_exp[] = {100u, 50u, 50u,  10010u, 11550u, 12000u, 12000u};
    for (size_t i = 0; i < sizeof(res_in) / sizeof(res_in[0]); ++i) {
        OhosMetadataCodec::BuildCaptureResult(fmeta, rblob, res_in[i], 3u);
        std::vector<MetaEntry> re;
        assert(OhosMetadataCodec::DecodeEntries(rblob, re));
        const MetaEntry *zu = OhosMetadataCodec::FindEntry(re, OHOS_STATUS_CAMERA_CURRENT_ZOOM_RATIO);
        const MetaEntry *zf = OhosMetadataCodec::FindEntry(re, OHOS_CONTROL_ZOOM_RATIO);
        const MetaEntry *vs = OhosMetadataCodec::FindEntry(re, OHOS_CONTROL_VIDEO_STABILIZATION_MODE);
        assert(zu && zf && vs);
        uint32_t got_u = 0u;
        float got_f = 0.0f;
        memcpy(&got_u, zu->raw.data(), 4u);
        memcpy(&got_f, zf->raw.data(), 4u);
        assert(got_u == res_exp[i]);
        assert(fabsf(got_f - static_cast<float>(res_exp[i]) / 100.0f) < 1e-3f);
        assert(vs->raw[0] == 3u);
    }

    /* ApplyControlSettingsBlob must NOT reset prev_z=11500u on non-zoom updates! */
    struct dijun_cam_settings st{};
    uint32_t zoom_atom = 100u;
    ApplyControlSettingsBlob(make_f32_blob(OHOS_CONTROL_ZOOM_RATIO, {115.0f}), 0u, &st, &zoom_atom);
    assert(zoom_atom == 11500u && st.zoom_ratio_x100 == 11500u);
    assert(st.crop_w >= 16u && st.crop_h >= 16u && (st.crop_w & 1u) == 0u && (st.crop_h & 1u) == 0u);
    ApplyControlSettingsBlob(make_u8_blob(OHOS_CONTROL_AF_TRIGGER, 1u), 0u, &st, &zoom_atom);
    assert(zoom_atom == 11500u && st.zoom_ratio_x100 == 11500u);

    /* 3-level stabilization decode across BYTE / INT32 / UINT32 */
    for (uint8_t lv = 0u; lv <= 4u; ++lv) {
        struct dijun_cam_settings sb{};
        assert(OhosMetadataCodec::DecodeControlSettings(make_u8_blob(OHOS_CONTROL_VIDEO_STABILIZATION_MODE, lv), sb));
        assert(sb.video_stab_mode == lv && sb.stab_mode_set == 1u);
        assert(sb.ois_mode == (lv != 0u ? 1u : 0u));

        struct dijun_cam_settings si{};
        assert(OhosMetadataCodec::DecodeControlSettings(
            make_u32_blob(OHOS_CONTROL_VIDEO_STABILIZATION_MODE, OHOS_META_TYPE_INT32, {lv}), si));
        assert(si.video_stab_mode == lv && si.stab_mode_set == 1u);

        struct dijun_cam_settings su{};
        assert(OhosMetadataCodec::DecodeControlSettings(
            make_u32_blob(OHOS_CONTROL_VIDEO_STABILIZATION_MODE, OHOS_META_TYPE_UINT32, {lv}), su));
        assert(su.video_stab_mode == lv && su.stab_mode_set == 1u);
    }
    {
        struct dijun_cam_settings sbad{};
        sbad.video_stab_mode = 3u;
        assert(OhosMetadataCodec::DecodeControlSettings(make_u8_blob(OHOS_CONTROL_VIDEO_STABILIZATION_MODE, 9u), sbad));
        assert(sbad.video_stab_mode == 0u);
        /* Huge/NaN float for color style must not trigger UB */
        assert(OhosMetadataCodec::DecodeControlSettings(make_f32_blob(OHOS_CONTROL_COLOR_STYLE_SETTING, {1e30f}), sbad));
        assert(sbad.hald8_color_color_style == 0xFFu);
        assert(OhosMetadataCodec::DecodeControlSettings(make_f32_blob(OHOS_CONTROL_COLOR_STYLE_SETTING, {NAN}), sbad));
        assert(sbad.hald8_color_color_style == 0xFFu);
    }

    /* Malformed / truncated / overflow metadata blobs */
    std::vector<MetaEntry> dummy;
    assert(!OhosMetadataCodec::DecodeEntries({}, dummy));
    assert(!OhosMetadataCodec::DecodeEntries({1, 2, 3}, dummy));
    {
        std::vector<uint8_t> trunc(12u + 16u, 0u);
        uint32_t hdr[3] = {1u, 16u, 64u};
        uint32_t eh[4] = {0u, OHOS_CONTROL_ZOOM_RATIO, OHOS_META_TYPE_FLOAT, 10u};
        memcpy(trunc.data(), hdr, 12u);
        memcpy(trunc.data() + 12u, eh, 16u);
        assert(!OhosMetadataCodec::DecodeEntries(trunc, dummy));
    }
    {
        std::vector<uint8_t> bad_cnt(12u, 0u);
        uint32_t hdr[3] = {1001u, 2000u, 64u};
        memcpy(bad_cnt.data(), hdr, 12u);
        assert(!OhosMetadataCodec::DecodeEntries(bad_cnt, dummy));
    }
    {
        MetaEntry ov{};
        ov.tag_id = OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS;
        ov.data_type = OHOS_META_TYPE_INT32;
        ov.count = OhosMetadataCodec::kMaxMetadataPerTagCount + 1u;
        std::vector<uint8_t> out;
        assert(!OhosMetadataCodec::EncodeEntries({ov}, out));
    }

    printf("[MOD05-T1] PASS: 6/6 abilities <58KB (max=%zu B), 120.0x zoom decode+clamp, front 120fps, 8160x6144 UW, 3-level stab\n",
           max_bytes);
}

/* ============================================================================
 * T2: SGM37864 True Flash Pulse Contract + Negative Rejection + TSan Stress
 * ============================================================================ */
struct FlashRaceCtx {
    volatile int stop = 0;
    int id = 0;
};

void *flash_race_worker(void *arg)
{
    auto *ctx = static_cast<FlashRaceCtx *>(arg);
    auto &fc = OHOS::HDI::Camera::DijunInCamFlashController::Instance();
    for (int i = 0; i < 15 && __atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE) == 0; ++i) {
        if ((ctx->id + i) % 3 == 0) {
            (void)fc.BeginStillPulse("tsan_pulse");
            (void)fc.IsLit();
            fc.EndStillPulse("tsan_pulse_end");
        } else if ((ctx->id + i) % 3 == 1) {
            (void)fc.SetTorchFill(true, "tsan_torch_on");
            (void)fc.SetTorchFill(false, "tsan_torch_off");
        } else {
            fc.ForceOff("tsan_force_off");
        }
    }
    return nullptr;
}

void test_sig_flash_off_handler(int sig)
{
    OHOS::HDI::Camera::DijunInCamFlashController::EmergencyFlashOffAsyncSafe();
    signal(sig, SIG_DFL);
    raise(sig);
}

void test_t2_sgm37864_true_flash_pulse(const std::string &work_dir)
{
    using FC = OHOS::HDI::Camera::DijunInCamFlashController;

    /* 2A: Strict payload validator positive & negative tests */
    assert(FC::ValidateFlashTimeoutPayload("0\n"));
    assert(FC::ValidateFlashTimeoutPayload("9\n"));
    assert(FC::ValidateFlashTimeoutPayload("15\n"));
    assert(!FC::ValidateFlashTimeoutPayload("400\n"));  /* CRITICAL: ms value rejected! */
    assert(!FC::ValidateFlashTimeoutPayload("16\n"));
    assert(!FC::ValidateFlashTimeoutPayload("-1\n"));
    assert(!FC::ValidateFlashTimeoutPayload("9"));
    assert(!FC::ValidateFlashTimeoutPayload(" 9\n"));
    assert(!FC::ValidateFlashTimeoutPayload("0x9\n"));
    assert(!FC::ValidateFlashTimeoutPayload("9 9\n"));
    assert(!FC::ValidateFlashTimeoutPayload(""));

    assert(FC::ValidateFlashLedsCurrPayload("1 600 2 600\n"));
    assert(FC::ValidateFlashLedsCurrPayload("1 4 2 2000\n"));
    assert(FC::ValidateFlashLedsCurrPayload("1 600\n"));
    assert(FC::ValidateFlashLedsCurrPayload("2 800\n"));
    assert(!FC::ValidateFlashLedsCurrPayload("600\n"));          /* CRITICAL: single int rejected! */
    assert(!FC::ValidateFlashLedsCurrPayload("400\n"));          /* CRITICAL: single int rejected! */
    assert(!FC::ValidateFlashLedsCurrPayload("1 0 2 0\n"));      /* below FLASH_MIN_CURRENT=4 */
    assert(!FC::ValidateFlashLedsCurrPayload("1 3 2 600\n"));
    assert(!FC::ValidateFlashLedsCurrPayload("1 2001 2 600\n")); /* above FLASH_MAX_CURRENT=2000 */
    assert(!FC::ValidateFlashLedsCurrPayload("1 600 2\n"));
    assert(!FC::ValidateFlashLedsCurrPayload("1  600 2 600\n"));
    assert(!FC::ValidateFlashLedsCurrPayload("2 600 1 600\n"));
    assert(!FC::ValidateFlashLedsCurrPayload("1 600 2 600"));

    assert(FC::ValidateFlashLedsEnPayload("1 1 2 1\n"));
    assert(FC::ValidateFlashLedsEnPayload("1 0 2 0\n"));
    assert(FC::ValidateFlashLedsEnPayload("1 1\n"));
    assert(FC::ValidateFlashLedsEnPayload("2 0\n"));
    assert(!FC::ValidateFlashLedsEnPayload("1\n"));
    assert(!FC::ValidateFlashLedsEnPayload("0\n"));
    assert(!FC::ValidateFlashLedsEnPayload("1 2 2 1\n"));
    assert(!FC::ValidateFlashLedsEnPayload("400\n"));

    assert(FC::ValidateTorchCurrPayload("1\n"));
    assert(FC::ValidateTorchCurrPayload("120\n"));
    assert(FC::ValidateTorchCurrPayload("500\n"));
    assert(!FC::ValidateTorchCurrPayload("0\n"));
    assert(!FC::ValidateTorchCurrPayload("501\n"));
    assert(!FC::ValidateTorchCurrPayload("600\n"));
    assert(!FC::ValidateTorchCurrPayload("1 120 2 120\n"));

    assert(FC::ValidatePowerPayload("0\n"));
    assert(FC::ValidatePowerPayload("1\n"));
    assert(!FC::ValidatePowerPayload("2\n"));
    assert(!FC::ValidatePowerPayload(""));

    assert(!FC::ValidateNodePayload("xrisp_flash_timeout", "400\n"));
    assert(!FC::ValidateNodePayload("xrisp_flash_leds_curr", "600\n"));
    assert(!FC::ValidateNodePayload("xrisp_flash_leds_curr", "400\n"));
    assert(!FC::ValidateNodePayload("xrisp_flash_unknown", "1\n"));

    /* 2B: Live 6-node mock sysfs directory */
    const std::string fdir = work_dir + "/xrisp_flash_6";
    assert(mkdir(fdir.c_str(), 0755) == 0 || errno == EEXIST);
    const std::string p_pow   = fdir + "/xrisp_flash_power";
    const std::string p_tcur  = fdir + "/xrisp_flash_torch_curr";
    const std::string p_ten   = fdir + "/xrisp_flash_torch_en";
    const std::string p_tout  = fdir + "/xrisp_flash_timeout";
    const std::string p_fcur  = fdir + "/xrisp_flash_leds_curr";
    const std::string p_fen   = fdir + "/xrisp_flash_leds_en";
    const std::string p_lock  = work_dir + "/mod05_torch.lock";
    const std::string p_diag  = work_dir + "/mod05_torch_diag.log";

    write_file_str(p_pow, "0\n");
    write_file_str(p_tcur, "120\n");
    write_file_str(p_ten, "1 0 2 0\n");
    write_file_str(p_tout, "0\n");
    write_file_str(p_fcur, "1 100 2 100\n");
    write_file_str(p_fen, "1 0 2 0\n");
    write_file_str(p_diag, "");

    setenv("DIJUN_TORCH_SYSFS_DIR", fdir.c_str(), 1);
    setenv("DIJUN_TORCH_LOCK_PATH", p_lock.c_str(), 1);
    setenv("DIJUN_TORCH_DIAG_LOG", p_diag.c_str(), 1);
    unsetenv("DIJUN_CAM_FLASH_PULSE_MA");
    unsetenv("DIJUN_CAM_FLASH_TIMEOUT_REG");
    unsetenv("DIJUN_CAM_TORCH_FILL_MA");
    unsetenv("DIJUN_CAM_TORCH_MA");
    unsetenv("DIJUN_CAM_PREFLASH_MS");

    auto &fc = FC::Instance();
    fc.ForceOff("t2_clean_start");

    /* Write-only 0200 xrisp_flash_power matches real kernel S_IWUSR */
    assert(chmod(p_pow.c_str(), 0200) == 0);
    assert(fc.BeginStillPulse("t2_default_pulse") == 0);
    assert(fc.IsLit());
    assert(fc.LastPulseUsedTrueFlash());
    assert(fc.LastEffectiveMa() == 600u);
    assert(read_file_raw(p_tout) == "9\n");
    assert(read_file_raw(p_fcur) == "1 600 2 600\n");
    assert(read_file_raw(p_fen) == "1 1 2 1\n");
    assert(read_file_raw(p_tcur) == "120\n");
    assert(read_file_raw(p_ten) == "1 0 2 0\n");

    assert(chmod(p_pow.c_str(), 0644) == 0);
    assert(read_file_raw(p_pow) == "1\n");
    assert(chmod(p_pow.c_str(), 0200) == 0);

    fc.EndStillPulse("t2_default_pulse_off");
    assert(!fc.IsLit());
    assert(read_file_raw(p_fen) == "1 0 2 0\n");
    assert(read_file_raw(p_ten) == "1 0 2 0\n");
    assert(read_file_raw(p_tcur) != "0\n");
    assert(chmod(p_pow.c_str(), 0644) == 0);
    assert(read_file_raw(p_pow) == "0\n");

    /* 2C: Env clamps: timeout=400 MUST become "9\n", pulse=9999 -> "1 1200 2 1200\n", pulse=10 -> "1 45 2 45\n" */
    setenv("DIJUN_CAM_FLASH_TIMEOUT_REG", "400", 1);
    setenv("DIJUN_CAM_FLASH_PULSE_MA", "9999", 1);
    assert(fc.BeginStillPulse("t2_clamp_hi") == 0);
    assert(read_file_raw(p_tout) == "9\n");
    assert(read_file_raw(p_fcur) == "1 1200 2 1200\n");
    assert(read_file_raw(p_fen) == "1 1 2 1\n");
    fc.EndStillPulse("t2_clamp_hi_off");
    assert(read_file_raw(p_fen) == "1 0 2 0\n" && read_file_raw(p_pow) == "0\n");

    setenv("DIJUN_CAM_FLASH_TIMEOUT_REG", "3", 1);
    setenv("DIJUN_CAM_FLASH_PULSE_MA", "10", 1);
    assert(fc.BeginStillPulse("t2_clamp_lo") == 0);
    assert(read_file_raw(p_tout) == "3\n");
    assert(read_file_raw(p_fcur) == "1 45 2 45\n");
    fc.EndStillPulse("t2_clamp_lo_off");
    unsetenv("DIJUN_CAM_FLASH_TIMEOUT_REG");
    unsetenv("DIJUN_CAM_FLASH_PULSE_MA");

    /* 2D: Pulse watchdog auto-shutoff */
    const uint32_t trips_before = fc.WatchdogTrips();
    fc.SetPulseWatchdogMs(60u);
    assert(fc.BeginStillPulse("t2_wd_pulse") == 0);
    assert(read_file_raw(p_fen) == "1 1 2 1\n");
    const uint64_t wt0 = mono_ms();
    while (mono_ms() - wt0 < 2000ULL && fc.IsLit()) {
        usleep(10000);
    }
    assert(!fc.IsLit());
    assert(fc.WatchdogTrips() > trips_before);
    assert(read_file_raw(p_fen) == "1 0 2 0\n");
    assert(read_file_raw(p_ten) == "1 0 2 0\n");
    assert(read_file_raw(p_pow) == "0\n");
    fc.SetPulseWatchdogMs(FC::kDefaultPulseWatchdogMs);

    /* 2E: Mutual exclusion between torch fill and true flash pulse */
    assert(fc.SetTorchFill(true, "t2_mutex_torch") == 0);
    assert(read_file_raw(p_ten) == "1 1 2 1\n");
    assert(read_file_raw(p_fen) == "1 0 2 0\n");
    assert(fc.BeginStillPulse("t2_mutex_pulse_under_torch") == 0);
    assert(!fc.LastPulseUsedTrueFlash());
    assert(read_file_raw(p_fen) == "1 0 2 0\n");
    assert(read_file_raw(p_ten) == "1 1 2 1\n");
    fc.EndStillPulse("t2_mutex_pulse_end");
    assert(fc.IsLit()); /* Torch fill remains active until explicitly closed */
    assert(fc.SetTorchFill(false, "t2_mutex_torch_off") == 0);
    assert(!fc.IsLit() && read_file_raw(p_ten) == "1 0 2 0\n" && read_file_raw(p_pow) == "0\n");

    /* Reverse order: active flash pulse -> SetTorchFill(true) MUST extinguish leds_en AND power-cycle 0->1
     * to reset sticky SGM37864 MODE_MASK=0b11 (`xrisp_flash_sgm37864_dev.c:630,679`) */
    write_file_str(p_diag, "");
    assert(fc.BeginStillPulse("t2_mutex_rev_pulse") == 0);
    assert(read_file_raw(p_fen) == "1 1 2 1\n");
    assert(fc.SetTorchFill(true, "t2_mutex_rev_torch") == 0);
    assert(read_file_raw(p_fen) == "1 0 2 0\n");
    assert(read_file_raw(p_ten) == "1 1 2 1\n");
    assert(read_file_raw(p_pow) == "1\n");
    assert(read_file_raw(p_diag).find("power_cycle=1") != std::string::npos);
    fc.ForceOff("t2_mutex_rev_off");
    assert(!fc.IsLit() && read_file_raw(p_fen) == "1 0 2 0\n" &&
           read_file_raw(p_ten) == "1 0 2 0\n" && read_file_raw(p_pow) == "0\n");

    /* Adversarial R2 regression (T2I): second SetTorchFill(true) failure MUST clear torch_fill_active_,
     * otherwise a subsequent BeginStillPulse + EndStillPulse leaves 600mA flash pulse permanently ON! */
    if (access("/dev/full", W_OK) == 0) {
        assert(fc.SetTorchFill(true, "t2_stale_torch_1") == 0);
        assert(unlink(p_tcur.c_str()) == 0);
        assert(symlink("/dev/full", p_tcur.c_str()) == 0);
        assert(fc.SetTorchFill(true, "t2_stale_torch_2_fail") < 0);
        assert(!fc.IsLit() && read_file_raw(p_pow) == "0\n");
        assert(unlink(p_tcur.c_str()) == 0);
        write_file_str(p_tcur, "120\n");
        assert(fc.BeginStillPulse("t2_stale_pulse_after_fail") == 0);
        assert(fc.LastPulseUsedTrueFlash() && read_file_raw(p_fen) == "1 1 2 1\n");
        fc.EndStillPulse("t2_stale_pulse_end");
        assert(!fc.IsLit());
        assert(read_file_raw(p_fen) == "1 0 2 0\n");
        assert(read_file_raw(p_ten) == "1 0 2 0\n");
        assert(read_file_raw(p_pow) == "0\n");
    }

    /* Adversarial R2 regression (T2K): consecutive BeginStillPulse re-fires after HW timeout (reg=0 -> 40ms),
     * while immediate repeat within timeout reuses active pulse */
    setenv("DIJUN_CAM_FLASH_TIMEOUT_REG", "0", 1);
    assert(fc.BeginStillPulse("t2_refire_1") == 0);
    assert(read_file_raw(p_tout) == "0\n" && read_file_raw(p_fen) == "1 1 2 1\n");
    write_file_str(p_fen, "1 0 2 0\n"); /* sentinel within 40ms window */
    assert(fc.BeginStillPulse("t2_refire_within_win") == 0);
    assert(read_file_raw(p_fen) == "1 0 2 0\n"); /* reused active pulse */
    usleep(55000); /* exceed 40ms SGM37864 hardware auto-shutoff */
    assert(fc.BeginStillPulse("t2_refire_after_hw_exp") == 0);
    assert(read_file_raw(p_fen) == "1 1 2 1\n"); /* re-triggered cleanly */
    unsetenv("DIJUN_CAM_FLASH_TIMEOUT_REG");
    fc.EndStillPulse("t2_refire_off");
    assert(!fc.IsLit() && read_file_raw(p_fen) == "1 0 2 0\n" && read_file_raw(p_pow) == "0\n");

    /* Adversarial R2 regression (T2L): negative / malformed env strings keep safe defaults (600mA, reg=9) */
    setenv("DIJUN_CAM_FLASH_PULSE_MA", "-1", 1);
    setenv("DIJUN_CAM_FLASH_TIMEOUT_REG", "-1", 1);
    assert(fc.BeginStillPulse("t2_neg_env") == 0);
    assert(read_file_raw(p_fcur) == "1 600 2 600\n");
    assert(read_file_raw(p_tout) == "9\n");
    fc.EndStillPulse("t2_neg_env_off");
    setenv("DIJUN_CAM_FLASH_PULSE_MA", "600abc", 1);
    setenv("DIJUN_CAM_FLASH_TIMEOUT_REG", "2xyz", 1);
    assert(fc.BeginStillPulse("t2_garbage_env") == 0);
    assert(read_file_raw(p_fcur) == "1 600 2 600\n");
    assert(read_file_raw(p_tout) == "9\n");
    fc.EndStillPulse("t2_garbage_env_off");
    unsetenv("DIJUN_CAM_FLASH_PULSE_MA");
    unsetenv("DIJUN_CAM_FLASH_TIMEOUT_REG");

    /* Adversarial R1 regression: active flash pulse -> SetTorchFill(true) mid-write failure MUST cut power=0 */
    if (access("/dev/full", W_OK) == 0) {
        assert(fc.BeginStillPulse("t2_mutex_fail_pulse") == 0);
        assert(read_file_raw(p_pow) == "1\n" && read_file_raw(p_fen) == "1 1 2 1\n");
        assert(unlink(p_tcur.c_str()) == 0);
        assert(symlink("/dev/full", p_tcur.c_str()) == 0);
        assert(fc.SetTorchFill(true, "t2_mutex_fail_torch") < 0);
        assert(!fc.IsLit());
        assert(read_file_raw(p_fen) == "1 0 2 0\n");
        assert(read_file_raw(p_ten) == "1 0 2 0\n");
        assert(read_file_raw(p_pow) == "0\n");
        assert(unlink(p_tcur.c_str()) == 0);
        write_file_str(p_tcur, "");
        fc.ForceOff("t2_mutex_fail_cleanup");
    }

    /* 2F: Un-chowned / read-only leds_* fallback (3-node torch <= 500 mA) when non-root */
    if (geteuid() != 0) {
        assert(chmod(p_fen.c_str(), 0444) == 0);
        setenv("DIJUN_CAM_FLASH_PULSE_MA", "9999", 1);
        assert(fc.BeginStillPulse("t2_ro_fallback") == 0);
        assert(!fc.LastPulseUsedTrueFlash());
        assert(read_file_raw(p_tcur) == "500\n");
        assert(read_file_raw(p_ten) == "1 1 2 1\n");
        fc.EndStillPulse("t2_ro_fallback_off");
        unsetenv("DIJUN_CAM_FLASH_PULSE_MA");
        assert(read_file_raw(p_ten) == "1 0 2 0\n" && read_file_raw(p_pow) == "0\n");
        assert(chmod(p_fen.c_str(), 0644) == 0);
    }

    /* 2G: Mid-write error rollback (/dev/full returns -ENOSPC on leds_en write) */
    if (access("/dev/full", W_OK) == 0) {
        assert(unlink(p_fen.c_str()) == 0);
        assert(symlink("/dev/full", p_fen.c_str()) == 0);
        int err_rc = fc.BeginStillPulse("t2_enospc_rollback");
        assert(err_rc == -ENOSPC);
        assert(!fc.IsLit());
        assert(read_file_raw(p_ten) == "1 0 2 0\n");
        assert(read_file_raw(p_pow) == "0\n");
        assert(unlink(p_fen.c_str()) == 0);
        write_file_str(p_fen, "1 0 2 0\n");
    }

    /* 2M: End-to-end real signal delivery (SIGTERM & SIGHUP) via EmergencyFlashOffAsyncSafe()
     *     Run while parent is strictly single-threaded (ForceOff already joined watchdog). */
    fc.ForceOff("t2_pre_sig");
    for (int sig : {SIGTERM, SIGHUP}) {
        int rdy_pipe[2] = {-1, -1};
        assert(pipe2(rdy_pipe, O_CLOEXEC) == 0);
        pid_t cpid = fork();
        assert(cpid >= 0);
        if (cpid == 0) {
            close(rdy_pipe[0]);
            signal(sig, test_sig_flash_off_handler);
            if (fc.BeginStillPulse("t2_sig_child") != 0) _exit(11);
            char b = '1';
            (void)write(rdy_pipe[1], &b, 1u);
            close(rdy_pipe[1]);
            for (;;) pause();
        }
        close(rdy_pipe[1]);
        char ack = 0;
        assert(read(rdy_pipe[0], &ack, 1u) == 1 && ack == '1');
        close(rdy_pipe[0]);
        assert(read_file_raw(p_fen) == "1 1 2 1\n" && read_file_raw(p_pow) == "1\n");
        assert(kill(cpid, sig) == 0);
        int wst = 0;
        assert(waitpid(cpid, &wst, 0) == cpid);
        assert(WIFSIGNALED(wst) && WTERMSIG(wst) == sig);
        assert(read_file_raw(p_fen) == "1 0 2 0\n");
        assert(read_file_raw(p_ten) == "1 0 2 0\n");
        assert(read_file_raw(p_pow) == "0\n");
    }
    /* When daemon does NOT own flash, SIGTERM MUST NOT extinguish external control-center torch! */
    {
        write_file_str(p_ten, "1 1 2 1\n");
        write_file_str(p_pow, "1\n");
        int rdy_pipe[2] = {-1, -1};
        assert(pipe2(rdy_pipe, O_CLOEXEC) == 0);
        pid_t cpid = fork();
        assert(cpid >= 0);
        if (cpid == 0) {
            close(rdy_pipe[0]);
            signal(SIGTERM, test_sig_flash_off_handler);
            char b = '1';
            (void)write(rdy_pipe[1], &b, 1u);
            close(rdy_pipe[1]);
            for (;;) pause();
        }
        close(rdy_pipe[1]);
        char ack = 0;
        assert(read(rdy_pipe[0], &ack, 1u) == 1 && ack == '1');
        close(rdy_pipe[0]);
        assert(kill(cpid, SIGTERM) == 0);
        int wst = 0;
        assert(waitpid(cpid, &wst, 0) == cpid);
        assert(WIFSIGNALED(wst) && WTERMSIG(wst) == SIGTERM);
        assert(read_file_raw(p_ten) == "1 1 2 1\n");
        assert(read_file_raw(p_pow) == "1\n");
        write_file_str(p_ten, "1 0 2 0\n");
        write_file_str(p_pow, "0\n");
    }

    /* 2H: Multi-threaded TSan race stress */
    pthread_t tids[4]{};
    FlashRaceCtx rctx[4]{};
    for (int i = 0; i < 4; ++i) {
        rctx[i].id = i;
        assert(pthread_create(&tids[i], nullptr, flash_race_worker, &rctx[i]) == 0);
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(tids[i], nullptr);
    }
    fc.ForceOff("t2_post_tsan");
    assert(!fc.IsLit());
    assert(read_file_raw(p_fen) == "1 0 2 0\n");
    assert(read_file_raw(p_ten) == "1 0 2 0\n");
    assert(read_file_raw(p_pow) == "0\n");

    /* Cleanup env */
    unsetenv("DIJUN_TORCH_SYSFS_DIR");
    unsetenv("DIJUN_TORCH_LOCK_PATH");
    unsetenv("DIJUN_TORCH_DIAG_LOG");

    printf("[MOD05-T2] PASS: SGM37864 true flash pulse (timeout=9, leds_curr='1 600 2 600', leds_en='1 1 2 1'/'1 0 2 0', rejected '400'/'600', rollback/wd/mutex/TSan)\n");
}

/* ============================================================================
 * Mock BufferProducer & Mock SOCK_SEQPACKET Server for Live T3 Fan-Out
 * ============================================================================ */
struct Mod05Parcel {
    std::vector<uint8_t> data;
    std::vector<int> fds;
    size_t rpos = 0;
    size_t fd_pos = 0;
    ~Mod05Parcel()
    {
        for (int fd : fds) {
            if (fd >= 0) close(fd);
        }
    }
};

void mp_append(Mod05Parcel *p, const void *buf, size_t n)
{
    const auto *b = static_cast<const uint8_t *>(buf);
    p->data.insert(p->data.end(), b, b + n);
}
bool mp_consume(Mod05Parcel *p, void *out, size_t n)
{
    if (p->rpos + n > p->data.size()) return false;
    memcpy(out, p->data.data() + p->rpos, n);
    p->rpos += n;
    return true;
}
void *mp_new(void *) { return new Mod05Parcel(); }
void mp_del(void *, void *p) { delete static_cast<Mod05Parcel *>(p); }
bool mp_write_i32(void *p, int32_t v) { mp_append(static_cast<Mod05Parcel *>(p), &v, 4); return true; }
bool mp_write_u32(void *p, uint32_t v) { mp_append(static_cast<Mod05Parcel *>(p), &v, 4); return true; }
bool mp_write_i64(void *p, int64_t v) { mp_append(static_cast<Mod05Parcel *>(p), &v, 8); return true; }
bool mp_write_u64(void *p, uint64_t v) { mp_append(static_cast<Mod05Parcel *>(p), &v, 8); return true; }
bool mp_write_bool(void *p, bool v) { uint8_t b = v ? 1u : 0u; mp_append(static_cast<Mod05Parcel *>(p), &b, 1); return true; }
bool mp_write_tok(void *p, const char16_t *, size_t) { return mp_write_u32(p, 0x55AA1234u); }
bool mp_write_str(void *p, const char *s)
{
    uint32_t len = s ? static_cast<uint32_t>(strlen(s)) : 0u;
    mp_write_u32(p, len);
    if (len > 0u) mp_append(static_cast<Mod05Parcel *>(p), s, len);
    return true;
}
bool mp_write_fd(void *p, int fd)
{
    int dup_fd = (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
    static_cast<Mod05Parcel *>(p)->fds.push_back(dup_fd);
    return dup_fd >= 0;
}
bool mp_read_i32(void *p, int32_t *o) { return mp_consume(static_cast<Mod05Parcel *>(p), o, 4); }
bool mp_read_u32(void *p, uint32_t *o) { return mp_consume(static_cast<Mod05Parcel *>(p), o, 4); }
bool mp_read_i64(void *p, int64_t *o) { return mp_consume(static_cast<Mod05Parcel *>(p), o, 8); }
bool mp_read_u64(void *p, uint64_t *o) { return mp_consume(static_cast<Mod05Parcel *>(p), o, 8); }
bool mp_read_dbl(void *p, double *o) { return mp_consume(static_cast<Mod05Parcel *>(p), o, 8); }
bool mp_read_bool(void *p, bool *o)
{
    uint8_t b = 0u;
    if (!mp_consume(static_cast<Mod05Parcel *>(p), &b, 1)) return false;
    *o = (b != 0u);
    return true;
}
bool mp_read_str(void *p, std::string *o)
{
    uint32_t len = 0u;
    if (!mp_read_u32(p, &len) || len > 4096u) return false;
    o->resize(len);
    return len == 0u || mp_consume(static_cast<Mod05Parcel *>(p), &(*o)[0], len);
}
int mp_read_fd(void *p)
{
    auto *mp = static_cast<Mod05Parcel *>(p);
    if (mp->fd_pos >= mp->fds.size()) return -1;
    int fd = mp->fds[mp->fd_pos++];
    return (fd >= 0) ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}
bool mp_read_u32_vec(void *p, std::vector<uint32_t> *o)
{
    uint32_t n = 0u;
    if (!mp_read_u32(p, &n) || n > 1024u) return false;
    o->resize(n);
    for (uint32_t i = 0u; i < n; ++i) {
        if (!mp_read_u32(p, &(*o)[i])) return false;
    }
    return true;
}

struct Mod05Sink {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    int32_t next_seq = 1;
    int flush_count = 0;
    int active_fd = -1;
    size_t active_sz = 0u;
    int32_t last_req_w = 0;
    int32_t last_req_h = 0;
    int32_t last_req_align = 0;
    int32_t last_req_fmt = 0;
    int32_t last_stride = 0;
    uint32_t last_dmta_magic = 0u;
    uint32_t last_cs_type = 0u;
    std::vector<uint8_t> last_payload;
    ~Mod05Sink()
    {
        if (active_fd >= 0) close(active_fd);
        pthread_mutex_destroy(&mu);
    }
};

int32_t mod05_sink_send(void *, void *tok, uint32_t code, const void *dp, void *rp, bool, int32_t)
{
    auto *sink = static_cast<Mod05Sink *>(tok);
    auto *req = const_cast<Mod05Parcel *>(static_cast<const Mod05Parcel *>(dp));
    auto *rep = static_cast<Mod05Parcel *>(rp);
    uint32_t magic = 0u;
    (void)mp_read_u32(req, &magic);
    if (code == OHOS::Camera::DIJUN_BP_DISCONNECT) {
        mp_write_i32(rep, 0);
        mp_write_u32(rep, 0u);
        return 0;
    }
    pthread_mutex_lock(&sink->mu);
    if (code == OHOS::Camera::DIJUN_BP_CONNECT) {
        mp_write_i32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == OHOS::Camera::DIJUN_BP_REQUEST_BUFFER) {
        int32_t w = 0, h = 0, align = 0, fmt = 0;
        (void)mp_read_i32(req, &w);
        (void)mp_read_i32(req, &h);
        (void)mp_read_i32(req, &align);
        (void)mp_read_i32(req, &fmt);
        sink->last_req_w = w;
        sink->last_req_h = h;
        sink->last_req_align = align;
        sink->last_req_fmt = fmt;

        const bool is_p010 = (fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCBCR_P010 ||
                              fmt == OHOS::Camera::DIJUN_PIXEL_FMT_YCRCB_P010);
        const bool is_blob = (fmt == OHOS::Camera::DIJUN_PIXEL_FMT_BLOB);
        const int32_t row_bytes = is_blob
            ? w
            : static_cast<int32_t>(dijun_cam_align256(static_cast<uint32_t>(w) * (is_p010 ? 2u : 1u)));
        const size_t raw_sz = is_blob
            ? static_cast<size_t>(w)
            : static_cast<size_t>(row_bytes) * (static_cast<size_t>(h) + static_cast<size_t>(h >> 1));
        const size_t tot_sz = ((raw_sz + 4095u) & ~4095u) + 4096u;
        if (sink->active_fd >= 0) close(sink->active_fd);
        sink->active_fd = create_memfd_sized("mod05_surf", tot_sz);
        sink->active_sz = tot_sz;
        sink->last_stride = row_bytes;

        void *tp = mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED,
                        sink->active_fd, static_cast<off_t>(tot_sz - 4096u));
        assert(tp != MAP_FAILED);
        memset(tp, 0, 4096u);
        auto *hu = static_cast<uint32_t *>(tp);
        hu[0] = 0x444D5441u; /* 'DMTA' */
        hu[1] = 4u;
        munmap(tp, 4096u);

        int32_t seq = sink->next_seq++;
        mp_write_i32(rep, 0);
        mp_write_u32(rep, static_cast<uint32_t>(seq));
        mp_write_bool(rep, true);
        mp_write_u32(rep, 0u);
        mp_write_u32(rep, 0u);
        mp_write_i32(rep, w);
        mp_write_i32(rep, row_bytes);
        mp_write_i32(rep, h);
        mp_write_i32(rep, static_cast<int32_t>(tot_sz));
        mp_write_i32(rep, fmt);
        mp_write_u64(rep, 0xbULL);
        mp_write_u64(rep, 0ULL);
        mp_write_bool(rep, true);
        mp_write_fd(rep, sink->active_fd);
        mp_write_bool(rep, false);
        mp_write_i32(rep, 0);
        mp_write_i32(rep, 0);
        mp_write_i32(rep, w);
        mp_write_i32(rep, h);
        mp_write_u64(rep, 0xbULL);
        mp_write_i32(rep, fmt);
        mp_write_i32(rep, -1);
        mp_write_u32(rep, 0u);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    if (code == OHOS::Camera::DIJUN_BP_FLUSH_BUFFER) {
        if (sink->active_fd >= 0 && sink->active_sz >= 8192u) {
            const size_t pay_sz = sink->active_sz - 4096u;
            void *mp = mmap(nullptr, sink->active_sz, PROT_READ, MAP_SHARED, sink->active_fd, 0);
            if (mp != MAP_FAILED) {
                const auto *b = static_cast<const uint8_t *>(mp);
                sink->last_payload.assign(b, b + pay_sz);
                uint32_t dmta_m = 0u;
                memcpy(&dmta_m, b + pay_sz, 4u);
                sink->last_dmta_magic = dmta_m;
                uint32_t count = 0u;
                memcpy(&count, b + pay_sz + 16u, 4u);
                if (count > 32u) count = 32u;
                for (uint32_t i = 0u; i < count; ++i) {
                    uint32_t key = 0u;
                    uint16_t off = 0u, len = 0u;
                    const size_t eo = pay_sz + 32u + static_cast<size_t>(i) * 12u;
                    memcpy(&key, b + eo, 4u);
                    memcpy(&off, b + eo + 4u, 2u);
                    memcpy(&len, b + eo + 6u, 2u);
                    if (key == 2u && len == 4u && static_cast<size_t>(off) + 4u <= 3680u) {
                        memcpy(&sink->last_cs_type, b + pay_sz + 32u + 32u * 12u + off, 4u);
                    }
                }
                munmap(mp, sink->active_sz);
            }
            close(sink->active_fd);
            sink->active_fd = -1;
        }
        ++sink->flush_count;
        mp_write_i32(rep, 0);
        pthread_mutex_unlock(&sink->mu);
        return 0;
    }
    mp_write_i32(rep, 0);
    pthread_mutex_unlock(&sink->mu);
    return 0;
}

const OHOS::Camera::DijunParcelOps g_mod05_ops = {
    nullptr, mod05_sink_send, mp_new, mp_del, mp_write_tok,
    mp_write_i32, mp_write_u32, mp_write_i64, mp_write_u64, mp_write_bool, mp_write_str, mp_write_fd,
    mp_read_i32, mp_read_u32, mp_read_i64, mp_read_u64, mp_read_dbl, mp_read_bool, mp_read_str,
    mp_read_fd, mp_read_u32_vec,
};

struct TinyWireServer {
    std::string sock_path;
    volatile int stop = 0;
    uint32_t last_wire_fmt = 0u;
    int32_t last_fps_max = 0;
    int32_t last_fps_min = 0;
    int32_t max_fps_seen = 0;
    uint32_t last_op_mode = 0u;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    static constexpr uint16_t kTestY16 = 0xAB40u; /* 10-bit 0x2AD -> hi8 = 0xAB */
    static constexpr uint16_t kTestU16 = 0x3480u; /* hi8 = 0x34 */
    static constexpr uint16_t kTestV16 = 0xCAC0u; /* hi8 = 0xCA */
};

void *tiny_wire_server_main(void *arg)
{
    auto *s = static_cast<TinyWireServer *>(arg);
    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    assert(lfd >= 0);
    (void)unlink(s->sock_path.c_str());
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    assert(s->sock_path.size() < sizeof(addr.sun_path));
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", s->sock_path.c_str());
    assert(bind(lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
    assert(listen(lfd, 4) == 0);

    int cfd = -1;
    uint64_t next_sid = 0x100ULL;
    uint8_t rx_buf[4096];
    while (__atomic_load_n(&s->stop, __ATOMIC_ACQUIRE) == 0) {
        struct pollfd pfds[2]{};
        int nfds = 1;
        pfds[0].fd = lfd;
        pfds[0].events = POLLIN;
        if (cfd >= 0) {
            pfds[1].fd = cfd;
            pfds[1].events = POLLIN;
            nfds = 2;
        }
        int pr = poll(pfds, static_cast<nfds_t>(nfds), 10);
        if (pr <= 0) continue;
        if (pfds[0].revents & POLLIN) {
            int nfd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
            if (nfd >= 0) {
                if (cfd >= 0) close(cfd);
                cfd = nfd;
            }
        }
        if (cfd >= 0 && nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            struct dijun_sc_hdr40 hdr{};
            int rxfds[DIJUN_SC_MAX_FDS];
            int was_ext40 = 0;
            int rrc = dijun_sc_recv(cfd, &hdr, rx_buf, sizeof(rx_buf), rxfds, &was_ext40);
            if (rrc != 0) {
                close(cfd);
                cfd = -1;
                continue;
            }
            struct dijun_sc_hdr40 rhdr{};
            rhdr.magic = DIJUN_SC_MAGIC;
            rhdr.version = DIJUN_SC_VERSION;
            rhdr.subsys = DIJUN_SC_SUBSYS_CAM;
            rhdr.opcode = hdr.opcode;
            rhdr.flags = DIJUN_SC_FLAG_RESP | (was_ext40 ? DIJUN_SC_FLAG_EXT40 : 0u);
            rhdr.seq_id = hdr.seq_id;
            rhdr.status = 0;
            rhdr.session_handle = hdr.session_handle;

            if (hdr.opcode == DIJUN_CAM_OP_ACQUIRE_SESSION) {
                struct dijun_cam_acquire_resp resp{};
                resp.session_id = next_sid++;
                resp.granted_route = DIJUN_CAM_ROUTE_HMOS_A;
                resp.sensor_mask = 0x1Fu;
                resp.isp_hw_version = 0x00010100u;
                resp.reserved = DIJUN_CAM_BACKEND_OS4_HW;
                rhdr.payload_len = sizeof(resp);
                (void)dijun_sc_send(cfd, &rhdr, &resp, nullptr, 0);
            } else if (hdr.opcode == DIJUN_CAM_OP_CONFIGURE_STREAMS &&
                       hdr.payload_len >= sizeof(struct dijun_cam_stream_cfg_req)) {
                struct dijun_cam_stream_cfg_req creq{};
                memcpy(&creq, rx_buf, sizeof(creq));
                pthread_mutex_lock(&s->mu);
                s->last_wire_fmt = creq.preview_format;
                pthread_mutex_unlock(&s->mu);
                rhdr.payload_len = 0u;
                (void)dijun_sc_send(cfd, &rhdr, nullptr, nullptr, 0);
            } else if (hdr.opcode == DIJUN_CAM_OP_UPDATE_SETTINGS &&
                       hdr.payload_len >= sizeof(struct dijun_cam_settings)) {
                struct dijun_cam_settings sreq{};
                memcpy(&sreq, rx_buf, sizeof(sreq));
                pthread_mutex_lock(&s->mu);
                s->last_fps_min = sreq.fps_min;
                s->last_fps_max = sreq.fps_max;
                if (sreq.fps_max > s->max_fps_seen) s->max_fps_seen = sreq.fps_max;
                s->last_op_mode = sreq.operation_mode;
                pthread_mutex_unlock(&s->mu);
                rhdr.payload_len = 0u;
                (void)dijun_sc_send(cfd, &rhdr, nullptr, nullptr, 0);
            } else if (hdr.opcode == DIJUN_CAM_OP_QUEUE_FRAME &&
                       hdr.payload_len >= sizeof(struct dijun_cam_frame_req) &&
                       hdr.fd_count >= 1u && rxfds[0] >= 0) {
                struct dijun_cam_frame_req freq{};
                memcpy(&freq, rx_buf, sizeof(freq));
                uint32_t wfmt = DIJUN_CAM_WIRE_FMT_NV12;
                pthread_mutex_lock(&s->mu);
                wfmt = s->last_wire_fmt;
                pthread_mutex_unlock(&s->mu);
                void *pm = mmap(nullptr, freq.byte_size, PROT_READ | PROT_WRITE, MAP_SHARED, rxfds[0], 0);
                if (pm != MAP_FAILED) {
                    auto *dst = static_cast<uint8_t *>(pm);
                    const uint32_t st = freq.stride ? freq.stride : (wfmt == DIJUN_CAM_WIRE_FMT_P010 ? freq.width * 2u : freq.width);
                    if (wfmt == DIJUN_CAM_WIRE_FMT_P010) {
                        for (uint32_t y = 0u; y < freq.height; ++y) {
                            uint8_t *row = dst + static_cast<size_t>(y) * st;
                            for (uint32_t x = 0u; x < freq.width; ++x) {
                                put_le16(row + static_cast<size_t>(x) * 2u, TinyWireServer::kTestY16);
                            }
                        }
                        uint8_t *uv = dst + static_cast<size_t>(st) * freq.height;
                        for (uint32_t y = 0u; y < (freq.height >> 1); ++y) {
                            uint8_t *row = uv + static_cast<size_t>(y) * st;
                            for (uint32_t px = 0u; px < (freq.width >> 1); ++px) {
                                put_le16(row + static_cast<size_t>(px) * 4u, TinyWireServer::kTestU16);
                                put_le16(row + static_cast<size_t>(px) * 4u + 2u, TinyWireServer::kTestV16);
                            }
                        }
                    } else {
                        memset(dst, 0x55, freq.byte_size);
                    }
                    munmap(pm, freq.byte_size);
                }
                struct dijun_cam_frame_meta fmeta{};
                fmeta.session_id = freq.session_id;
                fmeta.stream_id = freq.stream_id;
                fmeta.frame_number = freq.frame_number;
                fmeta.sensor_timestamp_ns = mono_ms() * 1000000ULL;
                fmeta.exposure_us = 10000u;
                fmeta.analog_gain_iso = 100u;
                fmeta.byte_size = freq.byte_size;
                fmeta.hal_backend = DIJUN_CAM_BACKEND_OS4_HW;
                fmeta.hdr_vivid_p010 = (wfmt == DIJUN_CAM_WIRE_FMT_P010) ? 1u : 0u;
                int rel_efd = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
                int out_fds[2] = {rxfds[0], rel_efd};
                rhdr.opcode = DIJUN_CAM_EVT_FRAME_READY;
                rhdr.payload_len = sizeof(fmeta);
                rhdr.fd_count = 2u;
                (void)dijun_sc_send(cfd, &rhdr, &fmeta, out_fds, 2u);
                if (rel_efd >= 0) close(rel_efd);
            } else if (hdr.opcode == DIJUN_CAM_OP_CAPTURE_STILL &&
                       hdr.payload_len >= sizeof(struct dijun_cam_still_req)) {
                struct dijun_cam_still_req sreq{};
                memcpy(&sreq, rx_buf, sizeof(sreq));
                std::vector<uint8_t> fake_jpg(256u, 0xAAu);
                fake_jpg[0] = 0xFFu; fake_jpg[1] = 0xD8u;
                fake_jpg[254] = 0xFFu; fake_jpg[255] = 0xD9u;
                int jfd = create_memfd_sized("mod05_jpg", fake_jpg.size());
                assert(write(jfd, fake_jpg.data(), fake_jpg.size()) == static_cast<ssize_t>(fake_jpg.size()));
                struct dijun_cam_still_resp sresp{};
                sresp.session_id = sreq.session_id;
                sresp.capture_seq = sreq.capture_seq;
                sresp.width = sreq.width;
                sresp.height = sreq.height;
                sresp.jpeg_bytes = static_cast<uint32_t>(fake_jpg.size());
                sresp.hal_backend = DIJUN_CAM_BACKEND_OS4_HW;
                rhdr.payload_len = sizeof(sresp);
                rhdr.fd_count = 1u;
                int out_fds[1] = {jfd};
                (void)dijun_sc_send(cfd, &rhdr, &sresp, out_fds, 1u);
                close(jfd);
            } else {
                rhdr.payload_len = 0u;
                (void)dijun_sc_send(cfd, &rhdr, nullptr, nullptr, 0);
            }
            dijun_close_fds(rxfds, hdr.fd_count);
        }
    }
    if (cfd >= 0) close(cfd);
    close(lfd);
    (void)unlink(s->sock_path.c_str());
    return nullptr;
}

/* ============================================================================
 * T3: P010 -> NV12 Mixed Substream Downshift + Odd Stride + Live Fan-Out + BLOB 4096
 * ============================================================================ */
void test_t3_p010_to_nv12_and_blob_4096(const std::string &work_dir)
{
    using namespace OHOS::Camera;
    using namespace OHOS::HDI::Camera;

    /* 3A: Same-size exact 10-bit boundary table + right-edge Y & UV stride padding */
    {
        const uint32_t w = 8u, h = 4u;
        const uint32_t s_stride = 256u; /* padded */
        const uint32_t d_stride = 256u; /* padded */
        const uint16_t kYVals[8] = {0x0000u, 0x00C0u, 0x0100u, 0x01C0u, 0x7FC0u, 0x8000u, 0xFFC0u, 0xFFFFu};
        const uint8_t  kYExp[8]  = {0x00u,   0x00u,   0x01u,   0x01u,   0x7Fu,   0x80u,   0xFFu,   0xFFu};
        const uint16_t kUVals[4] = {0x0000u, 0x4040u, 0x8080u, 0xFFC0u};
        const uint16_t kVVals[4] = {0xFFC0u, 0xBFC0u, 0x1200u, 0x00C0u};

        std::vector<uint8_t> src(s_stride * (h + h / 2u), 0x5Au);
        for (uint32_t y = 0u; y < h; ++y) {
            for (uint32_t x = 0u; x < w; ++x) {
                put_le16(src.data() + y * s_stride + x * 2u, kYVals[x]);
            }
        }
        uint8_t *suv = src.data() + s_stride * h;
        for (uint32_t y = 0u; y < h / 2u; ++y) {
            for (uint32_t px = 0u; px < w / 2u; ++px) {
                put_le16(suv + y * s_stride + px * 4u, kUVals[px]);
                put_le16(suv + y * s_stride + px * 4u + 2u, kVVals[px]);
            }
        }

        std::vector<uint8_t> dst(d_stride * (h + h / 2u), 0xEEu);
        assert(DijunBufferProducerClient::ConvertP010ToNv12(
            src.data(), w, h, s_stride, dst.data(), w, h, d_stride, false, src.size(), dst.size()));

        for (uint32_t y = 0u; y < h; ++y) {
            const uint8_t *dy = dst.data() + y * d_stride;
            for (uint32_t x = 0u; x < w; ++x) assert(dy[x] == kYExp[x]);
            for (uint32_t x = w; x < d_stride; ++x) assert(dy[x] == kYExp[w - 1u]);
        }
        const uint8_t *duv = dst.data() + d_stride * h;
        for (uint32_t y = 0u; y < h / 2u; ++y) {
            const uint8_t *r = duv + y * d_stride;
            for (uint32_t px = 0u; px < w / 2u; ++px) {
                assert(r[px * 2u] == static_cast<uint8_t>(kUVals[px] >> 8));
                assert(r[px * 2u + 1u] == static_cast<uint8_t>(kVVals[px] >> 8));
            }
            for (uint32_t x = w; x + 1u < d_stride; x += 2u) {
                assert(r[x] == static_cast<uint8_t>(kUVals[3] >> 8));
                assert(r[x + 1u] == static_cast<uint8_t>(kVVals[3] >> 8));
            }
        }

        /* src_is_vu=true swaps chroma pairs to canonical NV12 (U, V) */
        std::vector<uint8_t> dst_vu(d_stride * (h + h / 2u), 0xEEu);
        assert(DijunBufferProducerClient::ConvertP010ToNv12(
            src.data(), w, h, s_stride, dst_vu.data(), w, h, d_stride, true, src.size(), dst_vu.size()));
        const uint8_t *duv_s = dst_vu.data() + d_stride * h;
        for (uint32_t px = 0u; px < w / 2u; ++px) {
            assert(duv_s[px * 2u] == static_cast<uint8_t>(kVVals[px] >> 8));
            assert(duv_s[px * 2u + 1u] == static_cast<uint8_t>(kUVals[px] >> 8));
        }
    }

    /* 3B: Odd dimensions AND odd unaligned byte strides (UBSan misaligned load check!) */
    {
        const uint32_t w = 13u, h = 9u;
        const uint32_t s_stride = 29u; /* odd >= 26 */
        const uint32_t d_stride = 19u; /* odd >= 13 */
        std::vector<uint8_t> raw_src(1u + s_stride * (h + (h >> 1)), 0x11u);
        uint8_t *src = raw_src.data() + 1u; /* intentionally 1-byte misaligned base pointer! */
        for (uint32_t y = 0u; y < h; ++y) {
            for (uint32_t x = 0u; x < w; ++x) {
                uint16_t v = static_cast<uint16_t>((((y * 17u + x * 9u) & 0xFFu) << 8) | 0x40u);
                put_le16(src + y * s_stride + x * 2u, v);
            }
        }
        uint8_t *suv = src + s_stride * h;
        for (uint32_t y = 0u; y < (h >> 1); ++y) {
            for (uint32_t px = 0u; px < (w >> 1); ++px) {
                put_le16(suv + y * s_stride + px * 4u, static_cast<uint16_t>(((0x20u + y * 5u + px) << 8) | 0x80u));
                put_le16(suv + y * s_stride + px * 4u + 2u, static_cast<uint16_t>(((0xC0u - y * 3u - px) << 8) | 0xC0u));
            }
        }
        std::vector<uint8_t> dst(d_stride * (h + (h >> 1)), 0xDDu);
        assert(DijunBufferProducerClient::ConvertP010ToNv12(
            src, w, h, s_stride, dst.data(), w, h, d_stride, false, raw_src.size() - 1u, dst.size()));
        for (uint32_t y = 0u; y < h; ++y) {
            for (uint32_t x = 0u; x < w; ++x) {
                assert(dst[y * d_stride + x] == static_cast<uint8_t>((y * 17u + x * 9u) & 0xFFu));
            }
            for (uint32_t x = w; x < d_stride; ++x) {
                assert(dst[y * d_stride + x] == dst[y * d_stride + (w - 1u)]);
            }
        }
        const uint8_t *duv = dst.data() + d_stride * h;
        for (uint32_t y = 0u; y < (h >> 1); ++y) {
            for (uint32_t px = 0u; px < (w >> 1); ++px) {
                assert(duv[y * d_stride + px * 2u] == static_cast<uint8_t>(0x20u + y * 5u + px));
                assert(duv[y * d_stride + px * 2u + 1u] == static_cast<uint8_t>(0xC0u - y * 3u - px));
            }
            /* Check odd final padding byte at index 18 */
            assert(duv[y * d_stride + 18u] == duv[y * d_stride + 10u]);
        }

        /* Also exercise WriteP010FrameToSlot directly into NV21 slot with DMTA tail guard */
        const uint32_t slot_stride = 32u;
        const size_t pay_sz = 4096u;
        const size_t tot_sz = 8192u;
        int sfd = create_memfd_sized("mod05_odd_p010", tot_sz);
        void *sm = mmap(nullptr, tot_sz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
        assert(sm != MAP_FAILED);
        memset(sm, 0xCC, tot_sz);
        uint32_t dmta_hdr[2] = {0x444D5441u, 4u};
        memcpy(static_cast<uint8_t *>(sm) + pay_sz, dmta_hdr, 8u);
        munmap(sm, tot_sz);

        DijunSurfaceBufferSlot slot{};
        slot.fd = sfd;
        slot.width = 12;
        slot.height = 8;
        slot.stride = static_cast<int32_t>(slot_stride);
        slot.size = static_cast<int32_t>(tot_sz);
        slot.format = DIJUN_PIXEL_FMT_YCRCB_420_SP; /* NV21 */
        assert(DijunBufferProducerClient::WriteP010FrameToSlot(slot, src, w, h, s_stride, DIJUN_PIXEL_FMT_YCRCB_420_SP, false) == 0);

        sm = mmap(nullptr, tot_sz, PROT_READ, MAP_SHARED, sfd, 0);
        assert(sm != MAP_FAILED);
        const auto *sb = static_cast<const uint8_t *>(sm);
        /* Verify NV21 swapped (V, U) and padded UV right-side tail */
        const uint8_t *suv_out = sb + slot_stride * 8u;
        assert(suv_out[0] == 0xC0u && suv_out[1] == 0x20u);
        assert(suv_out[12] == suv_out[10] && suv_out[13] == suv_out[11]);
        /* Verify DMTA tail untouched */
        uint32_t check_m = 0u;
        memcpy(&check_m, sb + pay_sz, 4u);
        assert(check_m == 0x444D5441u);
        munmap(sm, tot_sz);
        close(sfd);
    }

    /* 3C: Fast 2x downsample (64x48 -> 32x24) & aspect-preserving center-crop (64x36 -> 32x24) */
    {
        const uint32_t sw = 64u, sh = 48u, ss = 256u;
        const uint32_t dw = 32u, dh = 24u, ds = 256u;
        std::vector<uint8_t> src(ss * (sh + sh / 2u), 0u);
        for (uint32_t y = 0u; y < sh; ++y) {
            for (uint32_t x = 0u; x < sw; ++x) {
                put_le16(src.data() + y * ss + x * 2u, static_cast<uint16_t>((((x + y) & 0xFFu) << 8) | 0xC0u));
            }
        }
        std::vector<uint8_t> dst(ds * (dh + dh / 2u), 0u);
        assert(DijunBufferProducerClient::ConvertP010ToNv12(src.data(), sw, sh, ss, dst.data(), dw, dh, ds));
        for (uint32_t y = 0u; y < dh; ++y) {
            for (uint32_t x = 0u; x < dw; ++x) {
                assert(dst[y * ds + x] == static_cast<uint8_t>(((x * 2u + y * 2u) & 0xFFu)));
            }
        }
        /* Center-crop 64x36 (16:9) -> 32x24 (4:3): roi_w = 48, roi_x = 8 */
        std::vector<uint8_t> dst_cc(ds * (24u + 12u), 0u);
        assert(DijunBufferProducerClient::ConvertP010ToNv12(src.data(), 64u, 36u, ss, dst_cc.data(), 32u, 24u, ds));
        assert(dst_cc[0] == 8u); /* sampled at (roi_x=8, y=0) */
    }

    /* 3D: Invalid / undersized parameter guards */
    {
        uint8_t dummy[64]{};
        assert(!DijunBufferProducerClient::ConvertP010ToNv12(nullptr, 4, 4, 8, dummy, 4, 4, 4));
        assert(!DijunBufferProducerClient::ConvertP010ToNv12(dummy, 4, 4, 8, nullptr, 4, 4, 4));
        assert(!DijunBufferProducerClient::ConvertP010ToNv12(dummy, 1, 4, 8, dummy, 4, 4, 4));
        assert(!DijunBufferProducerClient::ConvertP010ToNv12(dummy, 4, 4, 6, dummy, 4, 4, 4)); /* stride < w*2 */
        assert(!DijunBufferProducerClient::ConvertP010ToNv12(dummy, 4, 4, 8, dummy, 4, 4, 3)); /* d_stride < dw */
        assert(!DijunBufferProducerClient::ConvertP010ToNv12(dummy, 4, 4, 8, dummy, 4, 4, 4, false, 10u, 64u));
        assert(!DijunBufferProducerClient::ConvertP010ToNv12(dummy, 4, 4, 8, dummy, 4, 4, 4, false, 64u, 10u));
        assert(!DijunBufferProducerClient::ConvertP010ToNv12(dummy, 10, 4, 20, dummy, 0x80000005u, 2, 0x80000005u));
        assert(!DijunBufferProducerClient::ConvertP010ToNv12(dummy, 4, 0x40000000u, 8, dummy, 4, 4, 4));
    }

    /* 3D2: Adversarial R1 regression — odd src_w=5 RGBA_8888 conversion in WriteP010FrameToSlot (0 OOB under ASan) */
    {
        const uint32_t ow = 5u, oh = 4u, os = 10u; /* tight 5*2=10 B/row */
        std::vector<uint8_t> tight_p010(os * (oh + oh / 2u), 0x80u);
        for (uint32_t y = 0u; y < oh; ++y) {
            for (uint32_t x = 0u; x < ow; ++x) {
                put_le16(tight_p010.data() + y * os + x * 2u, static_cast<uint16_t>((16u + x * 40u) << 8));
            }
        }
        const uint32_t rgba_st = 32u;
        const size_t rgba_sz = rgba_st * oh;
        int rfd = create_memfd_sized("mod05_odd_rgba", rgba_sz);
        DijunSurfaceBufferSlot rslot{};
        rslot.fd = rfd;
        rslot.width = static_cast<int32_t>(ow);
        rslot.height = static_cast<int32_t>(oh);
        rslot.stride = static_cast<int32_t>(rgba_st);
        rslot.size = static_cast<int32_t>(rgba_sz);
        rslot.format = DIJUN_PIXEL_FMT_RGBA_8888;
        assert(DijunBufferProducerClient::WriteP010FrameToSlot(
                   rslot, tight_p010.data(), ow, oh, os, DIJUN_PIXEL_FMT_RGBA_8888, false) == 0);
        /* 3D3: Adversarial R2 regression — odd src_w=5 tight NV12 RGBA_8888 (0 OOB under ASan) */
        std::vector<uint8_t> tight_nv12(ow * (oh + oh / 2u), 0x80u);
        assert(DijunBufferProducerClient::WriteNv12FrameToSlot(
                   rslot, tight_nv12.data(), ow, oh, ow, DIJUN_PIXEL_FMT_RGBA_8888) == 0);
        close(rfd);
    }

    /* 3E: Live mixed P010 master (640x360) + 8-bit ScanCode NV21 substream (320x240) + 1D BLOB 4096 still */
    {
        TinyWireServer srv;
        srv.sock_path = work_dir + "/mod05_t3.sock";
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, tiny_wire_server_main, &srv) == 0);
        for (int w = 0; w < 100; ++w) {
            struct stat st{};
            if (lstat(srv.sock_path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) break;
            usleep(5000);
        }

        DijunCamClientSession cli;
        assert(cli.Connect(srv.sock_path.c_str()) == 0);
        OHOS::sptr<DijunCameraHostImpl> host(new DijunCameraHostImpl(&cli));
        OHOS::sptr<OHOS::HDI::HdiBase> dev_hdi;
        assert(host->OpenCamera_V1_7("device/0", nullptr, dev_hdi) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_hdi.GetRefPtr());
        OHOS::sptr<OHOS::HDI::HdiBase> op_hdi;
        assert(dev->GetStreamOperator_V1_5(nullptr, op_hdi) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_hdi.GetRefPtr());

        StreamInfoV1_5Lite s_p010{}, s_scan{}, s_blob{};
        s_p010.v1_1.base.streamId_ = 1;
        s_p010.v1_1.base.width_ = 640;
        s_p010.v1_1.base.height_ = 360;
        s_p010.v1_1.base.format_ = 2001; /* CAMERA_FORMAT_YCBCR_P010 -> 35 */
        s_p010.v1_1.base.dataspace_ = 0x00440504; /* CM_BT2020_HLG_LIMIT */
        s_p010.v1_1.base.intent_ = DIJUN_STREAM_INTENT_VIDEO;
        s_p010.v1_1.base.encodeType_ = 2;

        s_scan.v1_1.base.streamId_ = 2;
        s_scan.v1_1.base.width_ = 320;
        s_scan.v1_1.base.height_ = 240;
        s_scan.v1_1.base.format_ = 1003; /* NV21 (YCRCB_420_SP -> 25), e.g. ScanCode */
        s_scan.v1_1.base.dataspace_ = 0x00440504; /* Even if caller forgot to clear HLG dataspace! */
        s_scan.v1_1.base.intent_ = DIJUN_STREAM_INTENT_PREVIEW;

        s_blob.v1_1.base.streamId_ = 3;
        s_blob.v1_1.base.width_ = 640;
        s_blob.v1_1.base.height_ = 480;
        s_blob.v1_1.base.format_ = DIJUN_PIXEL_FMT_BLOB;
        s_blob.v1_1.base.dataspace_ = 0x00230201;
        s_blob.v1_1.base.intent_ = DIJUN_STREAM_INTENT_STILL_CAPTURE;
        s_blob.v1_1.base.encodeType_ = 3;

        assert(op->CreateStreams_V1_5({s_p010, s_scan, s_blob}) == 0);
        Mod05Sink p010_sink{}, scan_sink{}, blob_sink{};
        assert(op->AttachCustomStreamProducersForTest(1, &p010_sink, &g_mod05_ops, nullptr, nullptr));
        assert(op->AttachCustomStreamProducersForTest(2, &scan_sink, &g_mod05_ops, nullptr, nullptr));
        assert(op->AttachCustomStreamProducersForTest(3, &blob_sink, &g_mod05_ops, nullptr, nullptr));
        assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS_OP_MODE_VIDEO), {}) == 0);

        CaptureInfoLite cap{};
        cap.streamIds_ = {1, 2};
        assert(op->Capture(100, cap, true) == 0);

        const uint64_t t0 = mono_ms();
        while (mono_ms() - t0 < 5000ULL) {
            pthread_mutex_lock(&p010_sink.mu);
            int pc = p010_sink.flush_count;
            pthread_mutex_unlock(&p010_sink.mu);
            pthread_mutex_lock(&scan_sink.mu);
            int sc = scan_sink.flush_count;
            pthread_mutex_unlock(&scan_sink.mu);
            if (pc >= 2 && sc >= 2) break;
            usleep(5000);
        }
        assert(op->CancelCapture(100) == 0);

        /* Trigger 1D BLOB still capture and verify stride_alignment == 4096 & height == 1 */
        CaptureInfoLite cap_s{};
        cap_s.streamIds_ = {3};
        assert(op->Capture(101, cap_s, false) == 0);
        const uint64_t ts0 = mono_ms();
        while (mono_ms() - ts0 < 5000ULL) {
            pthread_mutex_lock(&blob_sink.mu);
            int bc = blob_sink.flush_count;
            pthread_mutex_unlock(&blob_sink.mu);
            if (bc >= 1) break;
            usleep(5000);
        }

        assert(op->ReleaseStreams({1, 2, 3}) == 0);
        assert(dev->Close() == 0);
        op_hdi = nullptr;
        dev_hdi = nullptr;
        host = nullptr;
        cli.Disconnect();
        __atomic_store_n(&srv.stop, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);

        /* Verify P010 stream preserved full 10-bit LE samples */
        assert(p010_sink.flush_count >= 2);
        assert(p010_sink.last_req_fmt == DIJUN_PIXEL_FMT_YCBCR_P010);
        assert(p010_sink.last_req_align == 256);
        assert(p010_sink.last_stride == 1280);
        assert(p010_sink.last_cs_type == 0x00440504u);
        assert(p010_sink.last_dmta_magic == 0x444D5441u);
        assert(get_le16(p010_sink.last_payload.data()) == TinyWireServer::kTestY16);
        const size_t p010_uv_off = 1280u * 360u;
        assert(get_le16(p010_sink.last_payload.data() + p010_uv_off) == TinyWireServer::kTestU16);
        assert(get_le16(p010_sink.last_payload.data() + p010_uv_off + 2u) == TinyWireServer::kTestV16);

        /* Verify 8-bit ScanCode NV21 substream downshifted cleanly from P010! */
        assert(scan_sink.flush_count >= 2);
        assert(scan_sink.last_req_fmt == DIJUN_PIXEL_FMT_YCRCB_420_SP);
        assert(scan_sink.last_req_align == 256);
        assert(scan_sink.last_stride == 512); /* align256(320) */
        assert(scan_sink.last_cs_type != 0x00440504u); /* NOT mis-tagged BT2020 HLG */
        assert(scan_sink.last_dmta_magic == 0x444D5441u);
        assert(scan_sink.last_payload[0] == 0xABu);
        assert(scan_sink.last_payload[319] == 0xABu);
        assert(scan_sink.last_payload[511] == 0xABu); /* Y tail padded */
        const size_t scan_uv_off = 512u * 240u;
        /* NV21 = V first (0xCA), U second (0x34)! */
        assert(scan_sink.last_payload[scan_uv_off] == 0xCAu);
        assert(scan_sink.last_payload[scan_uv_off + 1u] == 0x34u);
        assert(scan_sink.last_payload[scan_uv_off + 510u] == 0xCAu); /* UV tail padded */
        assert(scan_sink.last_payload[scan_uv_off + 511u] == 0x34u);

        /* Verify 1D BLOB alignment remained 4096 with height=1! */
        assert(blob_sink.flush_count == 1);
        assert(blob_sink.last_req_fmt == DIJUN_PIXEL_FMT_BLOB);
        assert(blob_sink.last_req_h == 1);
        assert(blob_sink.last_req_align == 4096);
        assert(blob_sink.last_payload[0] == 0xFFu && blob_sink.last_payload[1] == 0xD8u);
    }

    /* 3F: Adversarial R2 regression — single-frame DeliverOneNv12Frame with w=64 (align256>=w*2)
     *     under active P010 HDR Vivid session auto-downshifts P010 -> NV21 instead of feeding raw P010 */
    {
        TinyWireServer srv;
        srv.sock_path = work_dir + "/mod05_t3f.sock";
        pthread_t stid = 0;
        assert(pthread_create(&stid, nullptr, tiny_wire_server_main, &srv) == 0);
        for (int w = 0; w < 100; ++w) {
            struct stat st{};
            if (lstat(srv.sock_path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) break;
            usleep(5000);
        }
        DijunCamClientSession cli;
        assert(cli.Connect(srv.sock_path.c_str()) == 0);
        OHOS::sptr<DijunCameraHostImpl> host(new DijunCameraHostImpl(&cli));
        OHOS::sptr<OHOS::HDI::HdiBase> dev_hdi, op_hdi;
        assert(host->OpenCamera_V1_7("device/0", nullptr, dev_hdi) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_hdi.GetRefPtr());
        assert(dev->GetStreamOperator_V1_5(nullptr, op_hdi) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_hdi.GetRefPtr());

        StreamInfoV1_5Lite s_p010{}, s_small{};
        s_p010.v1_1.base.streamId_ = 1;
        s_p010.v1_1.base.width_ = 640;
        s_p010.v1_1.base.height_ = 360;
        s_p010.v1_1.base.format_ = 2001;
        s_p010.v1_1.base.dataspace_ = 0x00440504;
        s_p010.v1_1.base.intent_ = DIJUN_STREAM_INTENT_VIDEO;

        s_small.v1_1.base.streamId_ = 2;
        s_small.v1_1.base.width_ = 64;
        s_small.v1_1.base.height_ = 64;
        s_small.v1_1.base.format_ = 1003; /* NV21 */
        s_small.v1_1.base.dataspace_ = 0x00440504;
        s_small.v1_1.base.intent_ = DIJUN_STREAM_INTENT_PREVIEW;

        assert(op->CreateStreams_V1_5({s_p010, s_small}) == 0);
        Mod05Sink small_sink{};
        assert(op->AttachCustomStreamProducersForTest(2, &small_sink, &g_mod05_ops, nullptr, nullptr));
        assert(op->CommitStreams_V1_1(static_cast<int32_t>(OHOS_OP_MODE_VIDEO), {}) == 0);

        CaptureInfoLite cap_one{};
        cap_one.streamIds_ = {2};
        assert(op->Capture(201, cap_one, false) == 0);
        const uint64_t t0 = mono_ms();
        while (mono_ms() - t0 < 5000ULL) {
            pthread_mutex_lock(&small_sink.mu);
            int fc_cnt = small_sink.flush_count;
            pthread_mutex_unlock(&small_sink.mu);
            if (fc_cnt >= 1) break;
            usleep(5000);
        }
        assert(op->ReleaseStreams({1, 2}) == 0);
        assert(dev->Close() == 0);
        op_hdi = nullptr; dev_hdi = nullptr; host = nullptr;
        cli.Disconnect();
        __atomic_store_n(&srv.stop, 1, __ATOMIC_RELEASE);
        pthread_join(stid, nullptr);

        assert(small_sink.flush_count == 1);
        assert(small_sink.last_cs_type != 0x00440504u);
        assert(small_sink.last_payload[0] == 0xABu && small_sink.last_payload[63] == 0xABu);
        const size_t uv_off = 256u * 64u;
        assert(small_sink.last_payload[uv_off] == 0xCAu && small_sink.last_payload[uv_off + 1u] == 0x34u);
    }

    printf("[MOD05-T3] PASS: P010->NV12 downshift (10-bit bounds, odd/unaligned stride, 2x+crop, live mixed fan-out, BLOB align=4096)\n");
}

/* ============================================================================
 * T4: Front SLOW-MO 120 Unlock & 4K > 60fps Rejection
 * ============================================================================ */
void test_t4_front_slowmo_120_and_4k_guard(const std::string &work_dir)
{
    using namespace OHOS::Camera;
    using namespace OHOS::HDI::Camera;

    TinyWireServer srv;
    srv.sock_path = work_dir + "/mod05_t4.sock";
    pthread_t stid = 0;
    assert(pthread_create(&stid, nullptr, tiny_wire_server_main, &srv) == 0);
    for (int w = 0; w < 100; ++w) {
        struct stat st{};
        if (lstat(srv.sock_path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) break;
        usleep(5000);
    }

    DijunCamClientSession cli;
    assert(cli.Connect(srv.sock_path.c_str()) == 0);
    OHOS::sptr<DijunCameraHostImpl> host(new DijunCameraHostImpl(&cli));

    for (const char *cid : {"device/1", "device/5"}) {
        OHOS::sptr<OHOS::HDI::HdiBase> dev_hdi;
        assert(host->OpenCamera_V1_7(cid, nullptr, dev_hdi) == 0);
        auto *dev = static_cast<DijunCameraDeviceImpl *>(dev_hdi.GetRefPtr());
        OHOS::sptr<OHOS::HDI::HdiBase> op_hdi;
        assert(dev->GetStreamOperator_V1_5(nullptr, op_hdi) == 0);
        auto *op = static_cast<DijunStreamOperatorImpl *>(op_hdi.GetRefPtr());

        auto mk_s = [](int32_t w, int32_t h, int32_t intent) {
            StreamInfoLite si{};
            si.streamId_ = 10;
            si.width_ = w;
            si.height_ = h;
            si.format_ = 1003;
            si.intent_ = intent;
            return si;
        };

        int32_t stype = -1;
        const int32_t sm = static_cast<int32_t>(OHOS_OP_MODE_SLOW_MOTION);
        const int32_t vm = static_cast<int32_t>(OHOS_OP_MODE_VIDEO);

        /* Allowed front SLOW-MO <=1080p@120 */
        assert(op->IsStreamsSupported(sm, make_fps_blob(120, 120), {mk_s(1920, 1080, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 0);
        assert(op->IsStreamsSupported(sm, make_fps_blob(120, 120), {mk_s(1280, 720, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 0);
        assert(op->IsStreamsSupported(sm, make_fps_blob(60, 60), {mk_s(3840, 2160, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 0);
        assert(op->IsStreamsSupported(vm, make_fps_blob(60, 60), {mk_s(3840, 2160, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 0);

        /* Rejected illegal combinations */
        assert(op->IsStreamsSupported(sm, make_fps_blob(240, 240), {mk_s(1920, 1080, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 2);
        assert(op->IsStreamsSupported(sm, make_fps_blob(120, 120), {mk_s(3840, 2160, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 2);
        assert(op->IsStreamsSupported(sm, make_fps_blob(61, 61),   {mk_s(3840, 2160, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 2);
        assert(op->IsStreamsSupported(sm, make_fps_blob(120, 120), {mk_s(2336, 1080, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 2);
        assert(op->IsStreamsSupported(vm, make_fps_blob(120, 120), {mk_s(1920, 1080, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 2);
        assert(op->IsStreamsSupported(vm, make_fps_blob(120, 120), {mk_s(3840, 2160, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 2);
        /* Adversarial R2 regression: inverted FPS ranges MUST NOT bypass front >60 / 4K>60 guard */
        assert(op->IsStreamsSupported(vm, make_fps_blob(120, 60),  {mk_s(3840, 2160, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 2);
        assert(op->IsStreamsSupported(vm, make_fps_blob(120, 0),   {mk_s(1920, 1080, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 2);
        assert(op->IsStreamsSupported(sm, make_fps_blob(120, 60),  {mk_s(3840, 2160, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 2);
        assert(op->IsStreamsSupported(sm, make_fps_blob(240, 120), {mk_s(1920, 1080, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0 && stype == 2);

        /* CommitStreams: SLOW_MOTION 1080p@120 + paired 3264x2448 STILL still propagates 120/120! */
        StreamInfoLite s_still = mk_s(3264, 2448, DIJUN_STREAM_INTENT_STILL_CAPTURE);
        s_still.streamId_ = 11;
        assert(op->CreateStreams({mk_s(1920, 1080, DIJUN_STREAM_INTENT_VIDEO), s_still}) == 0);
        assert(op->CommitStreams(sm, make_fps_blob(120, 120)) == 0);
        pthread_mutex_lock(&srv.mu);
        assert(srv.last_op_mode == OHOS_OP_MODE_SLOW_MOTION && srv.last_fps_max == 120 && srv.last_fps_min == 120);
        pthread_mutex_unlock(&srv.mu);
        assert(op->ReleaseStreams({10, 11}) == 0);

        /* CommitStreams: SLOW_MOTION 4K@120 clamps back to 60/60, AND subsequent UpdateSettings / Capture
         * MUST NOT leak fps_max=120 over IPC to xring_cam_host! */
        StreamInfoLite s_4k_prev = mk_s(3840, 2160, DIJUN_STREAM_INTENT_PREVIEW);
        s_4k_prev.streamId_ = 10;
        StreamInfoLite s_720_prev = mk_s(1280, 720, DIJUN_STREAM_INTENT_PREVIEW);
        s_720_prev.streamId_ = 12;
        assert(op->CreateStreams({s_4k_prev, s_720_prev}) == 0);
        assert(op->CommitStreams(sm, make_fps_blob(60, 60)) == 0);
        pthread_mutex_lock(&srv.mu);
        srv.max_fps_seen = 0;
        pthread_mutex_unlock(&srv.mu);
        assert(dev->UpdateSettings(make_fps_blob(120, 120)) == 0);
        pthread_mutex_lock(&srv.mu);
        assert(srv.last_fps_max == 60 && srv.max_fps_seen <= 60);
        pthread_mutex_unlock(&srv.mu);
        CaptureInfoLite cap4k{};
        cap4k.streamIds_ = {10};
        cap4k.captureSetting_ = make_fps_blob(120, 120);
        assert(op->Capture(301, cap4k, true) == 0);
        CaptureInfoLite cap720{};
        cap720.streamIds_ = {12};
        cap720.captureSetting_ = make_fps_blob(120, 120);
        assert(op->Capture(302, cap720, true) == 0);
        pthread_mutex_lock(&srv.mu);
        assert(srv.last_fps_max == 60 && srv.max_fps_seen <= 60);
        pthread_mutex_unlock(&srv.mu);
        assert(op->CancelCapture(302) == 0);
        assert(op->CancelCapture(301) == 0);
        assert(op->ReleaseStreams({10, 12}) == 0);

        assert(op->CreateStreams({mk_s(3840, 2160, DIJUN_STREAM_INTENT_VIDEO)}) == 0);
        assert(op->CommitStreams(sm, make_fps_blob(120, 120)) == 0);
        pthread_mutex_lock(&srv.mu);
        assert(srv.last_fps_max == 60 && srv.last_fps_min == 60);
        pthread_mutex_unlock(&srv.mu);
        assert(op->ReleaseStreams({10}) == 0);

        /* CommitStreams: normal VIDEO 1080p@120 clamps back to 60/60 */
        assert(op->CreateStreams({mk_s(1920, 1080, DIJUN_STREAM_INTENT_VIDEO)}) == 0);
        assert(op->CommitStreams(vm, make_fps_blob(120, 120)) == 0);
        pthread_mutex_lock(&srv.mu);
        assert(srv.last_fps_max == 60 && srv.last_fps_min == 60);
        pthread_mutex_unlock(&srv.mu);
        assert(op->ReleaseStreams({10}) == 0);

        assert(dev->Close() == 0);
    }

    host = nullptr;
    cli.Disconnect();
    __atomic_store_n(&srv.stop, 1, __ATOMIC_RELEASE);
    pthread_join(stid, nullptr);

    printf("[MOD05-T4] PASS: Front device/1 & device/5 SLOW-MO 1080p@120 unlocked, 4K>60 & VIDEO@120 & 240fps rejected\n");
}

/* ============================================================================
 * T5: Passive `vi530x` Evdev dToF Reader (`EVIOCGABS(ABS_HAT0X)`)
 * ============================================================================ */
int g_mock_tof_val = 275;
int g_mock_tof_rc = 0;
int g_mock_tof_errno = 0;
unsigned long g_mock_tof_last_req = 0UL;

int mock_evdev_ioctl(int fd, unsigned long req, void *arg)
{
    assert(fd >= 0);
    __atomic_store_n(&g_mock_tof_last_req, req, __ATOMIC_RELEASE);
    if (__atomic_load_n(&g_mock_tof_rc, __ATOMIC_ACQUIRE) != 0) {
        errno = __atomic_load_n(&g_mock_tof_errno, __ATOMIC_ACQUIRE);
        return -1;
    }
    auto *info = static_cast<struct input_absinfo *>(arg);
    memset(info, 0, sizeof(*info));
    info->value = __atomic_load_n(&g_mock_tof_val, __ATOMIC_ACQUIRE);
    return 0;
}

void test_t5_vi530x_evdev_passive_reader(const std::string &work_dir)
{
    using namespace OHOS::Camera;
    using Reader = OHOS::HDI::Camera::DijunVi530xEvdevReader;

    const int fd0 = count_open_fds();
    const std::string sys_dir = work_dir + "/mock_sys_input";
    const std::string dev_dir = work_dir + "/mock_dev_input";
    assert(mkdir(sys_dir.c_str(), 0755) == 0 || errno == EEXIST);
    assert(mkdir(dev_dir.c_str(), 0755) == 0 || errno == EEXIST);

    /* Decoy input4 = touchscreen (proves we do NOT hardcode event4!) */
    assert(mkdir((sys_dir + "/input0").c_str(), 0755) == 0 || errno == EEXIST);
    write_file_str(sys_dir + "/input0/name", "gpio-keys\n");
    assert(mkdir((sys_dir + "/input4").c_str(), 0755) == 0 || errno == EEXIST);
    write_file_str(sys_dir + "/input4/name", "goodix_ts\n");
    assert(mkdir((sys_dir + "/input9").c_str(), 0755) == 0 || errno == EEXIST);
    write_file_str(sys_dir + "/input9/name", "vi530x_decoy\n");

    setenv("DIJUN_TOF_SYSFS_INPUT_DIR", sys_dir.c_str(), 1);
    setenv("DIJUN_TOF_DEV_INPUT_DIR", dev_dir.c_str(), 1);
    auto &rd = Reader::Instance();
    rd.SetIoctlFnForTest(&mock_evdev_ioctl);

    /* Missing vi530x -> clean ENOENT fallback */
    Reader::Sample s_miss = rd.ReadSample(true);
    assert(!s_miss.device_found && !s_miss.ioctl_ok && s_miss.distance_mm == 0u && s_miss.last_errno == ENOENT);

    /* Dynamic non-event4 mapping: input7/event11 */
    assert(mkdir((sys_dir + "/input7").c_str(), 0755) == 0 || errno == EEXIST);
    assert(mkdir((sys_dir + "/input7/event11").c_str(), 0755) == 0 || errno == EEXIST);
    write_file_str(sys_dir + "/input7/name", "vi530x\n");
    write_file_str(sys_dir + "/input7/chip_enable", "1\n");
    const std::string ev11 = dev_dir + "/event11";
    write_file_str(ev11, "");

    __atomic_store_n(&g_mock_tof_rc, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mock_tof_val, 275, __ATOMIC_RELEASE);
    Reader::Sample s_ok = rd.ReadSample(true);
    assert(s_ok.device_found && s_ok.ioctl_ok && s_ok.chip_enabled);
    assert(s_ok.distance_mm == 275u);
    assert(std::string(s_ok.event_path) == ev11);
    assert(__atomic_load_n(&g_mock_tof_last_req, __ATOMIC_ACQUIRE) ==
           static_cast<unsigned long>(EVIOCGABS(ABS_HAT0X)));

    /* Enrich rear camera meta (0 -> abnormal=0), leave front camera untouched (1 -> abnormal=1) */
    struct dijun_cam_frame_meta rm{}, fm{};
    rd.EnrichRearFrameMeta(0u, rm);
    assert(rm.tof_available == 1u && rm.tof_distance_mm == 275u);
    std::vector<uint8_t> rblob;
    OhosMetadataCodec::BuildCaptureResult(rm, rblob, 100u, 0u);
    std::vector<MetaEntry> rent;
    assert(OhosMetadataCodec::DecodeEntries(rblob, rent));
    const MetaEntry *te = OhosMetadataCodec::FindEntry(rent, OHOS_STATUS_TOF_SENSOR_ABNORMAL);
    assert(te && te->raw.size() == 4u);
    int32_t abn = -1;
    memcpy(&abn, te->raw.data(), 4u);
    assert(abn == 0);

    rd.EnrichRearFrameMeta(1u, fm);
    assert(fm.tof_available == 0u && fm.tof_distance_mm == 0u);

    /* Boundary values: 0, >65535 clamp, negative error reject */
    __atomic_store_n(&g_mock_tof_val, 0, __ATOMIC_RELEASE);
    Reader::Sample s0 = rd.ReadSample(true);
    assert(s0.ioctl_ok && s0.distance_mm == 0u);

    __atomic_store_n(&g_mock_tof_val, 70000, __ATOMIC_RELEASE);
    Reader::Sample shi = rd.ReadSample(true);
    assert(shi.ioctl_ok && shi.distance_mm == 65535u);

    __atomic_store_n(&g_mock_tof_val, -5, __ATOMIC_RELEASE);
    Reader::Sample sneg = rd.ReadSample(true);
    assert(!sneg.ioctl_ok && sneg.distance_mm == 0u && sneg.last_errno == EINVAL);

    /* Real POSIX ioctl against regular file -> ENOTTY, clean close */
    rd.SetIoctlFnForTest(nullptr);
    Reader::Sample stty = rd.ReadSample(true);
    assert(stty.device_found && !stty.ioctl_ok && stty.distance_mm == 0u && stty.last_errno == ENOTTY);

    /* EACCES fallback when non-root */
    if (geteuid() != 0) {
        assert(chmod(ev11.c_str(), 0000) == 0);
        Reader::Sample sacc = rd.ReadSample(true);
        assert(sacc.device_found && !sacc.ioctl_ok && sacc.last_errno == EACCES);
        assert(chmod(ev11.c_str(), 0644) == 0);
    }

    /* Explicitly bound input7/event11 MUST take priority over lower-numbered unbound input6 */
    assert(mkdir((sys_dir + "/input6").c_str(), 0755) == 0 || errno == EEXIST);
    write_file_str(sys_dir + "/input6/name", "vi530x\n");
    write_file_str(dev_dir + "/event6", "");
    rd.SetIoctlFnForTest(&mock_evdev_ioctl);
    __atomic_store_n(&g_mock_tof_val, 310, __ATOMIC_RELEASE);
    Reader::Sample sprio = rd.ReadSample(true);
    assert(sprio.device_found && sprio.ioctl_ok && sprio.distance_mm == 310u);
    assert(std::string(sprio.event_path) == ev11);

    /* Adversarial R2 regression (T5B-1): symlink /dev/input/event11 -> decoy vi530x MUST fail with ELOOP (O_NOFOLLOW) */
    const std::string decoy_misc = work_dir + "/vi530x";
    write_file_str(decoy_misc, "never_open");
    assert(unlink(ev11.c_str()) == 0);
    assert(symlink(decoy_misc.c_str(), ev11.c_str()) == 0);
    Reader::Sample ssym = rd.ReadSample(true);
    assert(ssym.device_found && !ssym.ioctl_ok && ssym.last_errno == ELOOP);
    assert(unlink(ev11.c_str()) == 0);
    write_file_str(ev11, "");

    /* Isolated flat input6 -> event6 fallback succeeds when unclaimed, and is REJECTED if another input owns event6 */
    const std::string sys_flat = work_dir + "/mock_sys_flat";
    assert(mkdir(sys_flat.c_str(), 0755) == 0 || errno == EEXIST);
    assert(mkdir((sys_flat + "/input6").c_str(), 0755) == 0 || errno == EEXIST);
    write_file_str(sys_flat + "/input6/name", "vi530x\n");
    setenv("DIJUN_TOF_SYSFS_INPUT_DIR", sys_flat.c_str(), 1);
    __atomic_store_n(&g_mock_tof_val, 420, __ATOMIC_RELEASE);
    Reader::Sample sflat = rd.ReadSample(true);
    assert(sflat.device_found && sflat.ioctl_ok && sflat.distance_mm == 420u);
    assert(std::string(sflat.event_path) == dev_dir + "/event6");

    /* Adversarial R2 regression (T5B-2): input8 (goodix_ts) owns event6 -> flat input6 MUST be rejected! */
    assert(mkdir((sys_flat + "/input8").c_str(), 0755) == 0 || errno == EEXIST);
    write_file_str(sys_flat + "/input8/name", "goodix_ts\n");
    assert(mkdir((sys_flat + "/input8/event6").c_str(), 0755) == 0 || errno == EEXIST);
    Reader::Sample sconf = rd.ReadSample(true);
    assert(!sconf.device_found && !sconf.ioctl_ok && sconf.last_errno == ENOENT);
    setenv("DIJUN_TOF_SYSFS_INPUT_DIR", sys_dir.c_str(), 1);

    /* 50 repeated reads -> strictly 0 leaked FDs */
    for (int i = 0; i < 50; ++i) {
        (void)rd.ReadSample(true);
    }
    rd.SetIoctlFnForTest(nullptr);
    rd.ResetCache();
    unsetenv("DIJUN_TOF_SYSFS_INPUT_DIR");
    unsetenv("DIJUN_TOF_DEV_INPUT_DIR");

    const int fd1 = count_open_fds();
    assert(fd1 == fd0);
    printf("[MOD05-T5] PASS: vi530x evdev dynamic match, bound priority, conflict reject, O_NOFOLLOW ELOOP, 0 fd leak\n");
}

void test_t6_camera_profiles_contract()
{
    const char *cands[] = {
        "src/paeoniaos-bsp/bsp/camera-daemon/configs/CameraProfiles.json",
        "bsp/camera-daemon/configs/CameraProfiles.json",
        "configs/CameraProfiles.json",
    };
    const char *found = nullptr;
    for (const char *c : cands) {
        if (access(c, R_OK) == 0) {
            found = c;
            break;
        }
    }
    if (!found) {
        printf("[MOD05-T6] SKIP: CameraProfiles.json not in relative path\n");
        return;
    }
    std::string txt = read_file_raw(found);
    assert(txt.size() > 10000u);
    assert(txt.find("\"profileWidth\": 8160") != std::string::npos);
    assert(txt.find("\"profileWidth\": 3264") != std::string::npos);
    assert(txt.find("\"profileWidth\": 2448") != std::string::npos);
    assert(txt.find("\"profileWidth\": 4160,\n                    \"profileHeight\": 3120") == std::string::npos);
    assert(txt.find("\"clickQuickZoom\": 10") != std::string::npos);
    assert(txt.find("100") != std::string::npos);
    assert(txt.find("120") != std::string::npos);
    printf("[MOD05-T6] PASS: CameraProfiles.json contract tokens verified (%zu B)\n", txt.size());
}

} // namespace

int main(int argc, char **argv)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    std::string work_dir;
    if (argc >= 3) {
        work_dir = argv[2];
    } else if (argc == 2) {
        work_dir = argv[1];
    } else {
        fprintf(stderr, "Usage: %s [ignored_mock_so] <work_dir>\n", argv[0]);
        return 2;
    }
    assert(mkdir(work_dir.c_str(), 0755) == 0 || errno == EEXIST);

    const int fd_start = count_open_fds();
    test_t1_metadata_codec_120x_and_budget();
    test_t2_sgm37864_true_flash_pulse(work_dir);
    test_t3_p010_to_nv12_and_blob_4096(work_dir);
    test_t4_front_slowmo_120_and_4k_guard(work_dir);
    test_t5_vi530x_evdev_passive_reader(work_dir);
    test_t6_camera_profiles_contract();
    const int fd_end = count_open_fds();
    assert(fd_end == fd_start);

    printf("MOD05_WS_B_DAEMON_FLASH_SCAN_ALL_PASS fd_start=%d fd_end=%d fd_delta=%d\n",
           fd_start, fd_end, fd_end - fd_start);
    return 0;
}
