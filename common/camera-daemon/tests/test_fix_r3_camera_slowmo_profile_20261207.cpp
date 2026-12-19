/* SPDX-License-Identifier: Apache-2.0
 * ============================================================================
 * test_fix_r3_camera_slowmo_profile_20261207.cpp
 *
 * Regression & Adversarial Host Suite for R3 Fix I ([5a] SLOW-MO freeze):
 *   Root cause (`hilog.031.20261207-115503.gz:20211-20286` + `.115` disasm):
 *     1. `CaptureSession::AdaptOutputVideoHighFrameRate` (@ 0x239014) flips
 *        session mode from `VIDEO(2)` to `HIGH_FRAME_RATE(13)` (`SetFeatureMode(13)`
 *        + `SetMode(13)`) when a 120/240fps video output is added.
 *     2. Prior `BuildCameraAbility` omitted mode `13` from `0x00000009`,
 *        `0x30000002`, `0x2000003e`, and `0x20000043`, leaving
 *        `modePreviewProfiles_[13]` empty -> `ValidateOutputProfile` (@ 0x23dac4)
 *        failed on `PreviewOutput(1920x1080, fmt=1003)` -> 7.5s freeze (23 loops).
 *     3. `dijun_camera_daemon.cpp`, `cam_server_core.cpp`, and `os4_hal_bridge.cpp`
 *        previously recognized only `SLOW_MOTION(6)` and not `HIGH_FRAME_RATE(13)`.
 *
 * Test groups:
 *   - T1: 6-sensor (`device/0..5`) serialization/deserialization of `0x00000009`,
 *         `0x30000002` (3-level `-1`), `0x2000003e` (4-level `-1` + stride-4 BM scan),
 *         `0x20000043`, `0x10050004`, `0x0000000e`, `0x00000004`. Verifies exact
 *         mirror parity, zero duplicates, valid dims & `min<=max`, honest OS4 caps,
 *         and strict `< 58,000 B` soft budget.
 *   - T2: Binary-faithful `.115` `SetProfile` + `ParseProfileLevel(2)` merge +
 *         `AdaptOutputVideoHighFrameRate` + `ValidateOutputProfile` +
 *         `IsMatchVideoProfiles` replay of `hilog.031` SLOW-MO sequence across
 *         all 6 sensors, `NV21(1003)` + `NV12(1004)`, plus `ZOOM_RATIO_RANGE`.
 *   - T3: Synthetic negative & malformed metadata cases (truncation, `<6` int
 *         underflow, `min>max`, `w<=0`, duplicates, 5x `-1`, unknown `streamType`,
 *         pre-fix missing mode 13 replay, unsupported res/fmt/fps).
 *   - T4: Full SLOW_MOTION(6) & HIGH_FRAME_RATE(13) preview/video compat matrix
 *         (1080p/720p/2336x1080/2400x1080/4K, NV21+NV12, HFR fps intervals).
 *   - T5: Live mock `librcam` end-to-end HDI stack for `HIGH_FRAME_RATE(13)`
 *         (rear 120/240fps -> `0x800D`, reject & stall self-heal `0x800D->0x8004->0`,
 *         4K/2336x1080 clamp to 60fps, front 1080p@120 + `CreateStreams_V1_5`
 *         hint preservation & 4K@120/240 rejection).
 *   - T6: Rapid mode switches (`PHOTO->VIDEO->HFR13->SLOWMO6->PRO->NIGHT->HFR13->PHOTO`)
 *         and degraded/empty teardown resilience (`CommitStreams` preview-less/empty,
 *         double/empty `ReleaseStreams`, unknown `CancelCapture`/`DetachBufferQueue`).
 *   - T7: Multi-threaded concurrent stress (for 5x TSan) + strict `fd_delta == 0`.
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
#include <dlfcn.h>
#include <map>
#include <pthread.h>
#include <set>
#include <string>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <tuple>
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

constexpr int32_t kExpectedModes21[21] = {
    0, 1, 2, 3, 4, 6, 8, 9, 11, 12, 13,
    14, 15, 16, 17, 18, 19, 20, 21, 23, 24,
};

struct DetailTuple {
    int32_t fmt;
    int32_t w;
    int32_t h;
    int32_t fixed_fps;
    int32_t min_fps;
    int32_t max_fps;
    bool operator==(const DetailTuple &o) const
    {
        return fmt == o.fmt && w == o.w && h == o.h &&
               fixed_fps == o.fixed_fps && min_fps == o.min_fps && max_fps == o.max_fps;
    }
    bool operator<(const DetailTuple &o) const
    {
        return std::tie(fmt, w, h, fixed_fps, min_fps, max_fps) <
               std::tie(o.fmt, o.w, o.h, o.fixed_fps, o.min_fps, o.max_fps);
    }
};

struct StreamBlock {
    int32_t stream_type;
    std::vector<DetailTuple> details;
    bool operator==(const StreamBlock &o) const
    {
        return stream_type == o.stream_type && details == o.details;
    }
};

struct FwProfile {
    int32_t format; /* FW enum: 1003=NV21, 1004=NV12, 2000=JPEG, 2001/2002=P010, 4=DNG */
    int32_t width;
    int32_t height;
    int32_t min_fps;
    int32_t max_fps;
};

int32_t meta_fmt_to_fw_fmt(int32_t mf)
{
    /* Verified `.115` `metaToFwCameraFormat_` @ 0xdbd9c */
    switch (mf) {
    case OHOS_META_CAMERA_FORMAT_RGBA_8888:    return 3;
    case OHOS_META_CAMERA_FORMAT_YCRCB_420_SP: return 1003;
    case OHOS_META_CAMERA_FORMAT_YCBCR_420_SP: return 1004;
    case OHOS_META_CAMERA_FORMAT_JPEG:         return 2000;
    case OHOS_META_CAMERA_FORMAT_YCBCR_P010:   return 2001;
    case OHOS_META_CAMERA_FORMAT_YCRCB_P010:   return 2002;
    case OHOS_META_CAMERA_FORMAT_DNG:          return 4;
    case OHOS_META_CAMERA_FORMAT_DNG_XDRAW:    return 5;
    default:                                   return -1;
    }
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

struct dijun_cam_sensor_desc make_sensor_desc(uint32_t sid)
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
        d.flash_available = 0u;
    } else if (sid == 2u) {
        d.facing = DIJUN_CAM_FACING_BACK;
        d.orientation = 90;
        d.active_width = 4080u;
        d.active_height = 3072u;
        d.flash_available = 0u;
    } else if (sid == 3u) {
        d.facing = DIJUN_CAM_FACING_BACK;
        d.orientation = 90;
        d.active_width = 4096u;
        d.active_height = 3072u;
        d.flash_available = 0u;
    } else {
        d.facing = DIJUN_CAM_FACING_BACK;
        d.orientation = 90;
        d.active_width = 4096u;
        d.active_height = 3072u;
        d.flash_available = 1u;
    }
    return d;
}

std::vector<int32_t> entry_to_i32(const MetaEntry *e)
{
    assert(e != nullptr && e->data_type == OHOS_META_TYPE_INT32);
    assert(e->raw.size() == static_cast<size_t>(e->count) * 4u);
    std::vector<int32_t> out(e->count);
    if (e->count > 0u) {
        memcpy(out.data(), e->raw.data(), out.size() * 4u);
    }
    return out;
}

std::vector<uint8_t> make_fps_blob_tag(uint32_t tag_id, int32_t fmin, int32_t fmax)
{
    MetaEntry e{};
    e.tag_id = tag_id;
    e.data_type = OHOS_META_TYPE_INT32;
    e.count = 2u;
    e.raw.resize(8u);
    memcpy(e.raw.data(), &fmin, 4u);
    memcpy(e.raw.data() + 4u, &fmax, 4u);
    std::vector<uint8_t> blob;
    assert(OhosMetadataCodec::EncodeEntries({e}, blob));
    return blob;
}

std::vector<uint8_t> make_fps_blob(int32_t fmin, int32_t fmax)
{
    return make_fps_blob_tag(OHOS_CONTROL_AE_TARGET_FPS_RANGE, fmin, fmax);
}

std::vector<uint8_t> make_fps_ranges_blob(int32_t fmin, int32_t fmax)
{
    return make_fps_blob_tag(OHOS_CONTROL_FPS_RANGES, fmin, fmax);
}

std::vector<uint8_t> make_dual_fps_blob(
    uint32_t tag1, int32_t min1, int32_t max1,
    uint32_t tag2, int32_t min2, int32_t max2)
{
    MetaEntry e1{};
    e1.tag_id = tag1;
    e1.data_type = OHOS_META_TYPE_INT32;
    e1.count = 2u;
    e1.raw.resize(8u);
    memcpy(e1.raw.data(), &min1, 4u);
    memcpy(e1.raw.data() + 4u, &max1, 4u);

    MetaEntry e2{};
    e2.tag_id = tag2;
    e2.data_type = OHOS_META_TYPE_INT32;
    e2.count = 2u;
    e2.raw.resize(8u);
    memcpy(e2.raw.data(), &min2, 4u);
    memcpy(e2.raw.data() + 4u, &max2, 4u);

    std::vector<uint8_t> blob;
    assert(OhosMetadataCodec::EncodeEntries({e1, e2}, blob));
    return blob;
}

/* Strict 3-level `-1` parser for `0x30000002` (`OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS`) */
bool parse_extend_cfgs_strict(
    const std::vector<int32_t> &v,
    std::map<int32_t, std::vector<StreamBlock>> &out,
    std::string &err)
{
    out.clear();
    if (v.empty()) {
        err = "empty extend_cfgs";
        return false;
    }
    /* Reject accidental 4x consecutive -1 inside 3-level format */
    for (size_t i = 0u; i + 3u < v.size(); ++i) {
        if (v[i] == -1 && v[i + 1u] == -1 && v[i + 2u] == -1 && v[i + 3u] == -1) {
            err = "unexpected 4x -1 in 3-level extend_cfgs";
            return false;
        }
    }
    size_t pos = 0u;
    while (pos < v.size()) {
        const int32_t mode = v[pos++];
        if (mode < 0 || out.count(mode) != 0u) {
            err = "invalid or duplicate mode in extend_cfgs";
            return false;
        }
        std::vector<StreamBlock> sblks;
        std::set<int32_t> seen_stypes;
        while (pos < v.size() && v[pos] != -1) {
            const int32_t stype = v[pos++];
            if (stype != 0 && stype != 1 && stype != 2) {
                err = "unknown streamType in extend_cfgs";
                return false;
            }
            if (!seen_stypes.insert(stype).second) {
                err = "duplicate streamType in extend_cfgs";
                return false;
            }
            StreamBlock sb{stype, {}};
            std::set<DetailTuple> seen_details;
            while (pos < v.size() && v[pos] != -1) {
                size_t dend = pos;
                while (dend < v.size() && v[dend] != -1) {
                    ++dend;
                }
                if (dend >= v.size()) {
                    err = "unterminated detail in extend_cfgs";
                    return false;
                }
                if (dend - pos < 6u) {
                    err = "detail underflow (<6 ints) in extend_cfgs";
                    return false;
                }
                DetailTuple d{v[pos], v[pos + 1u], v[pos + 2u], v[pos + 3u], v[pos + 4u], v[pos + 5u]};
                if (meta_fmt_to_fw_fmt(d.fmt) < 0 || d.w <= 0 || d.h <= 0 ||
                    d.min_fps < 0 || d.max_fps < d.min_fps || d.fixed_fps < 0) {
                    err = "invalid detail payload in extend_cfgs";
                    return false;
                }
                if (!seen_details.insert(d).second) {
                    err = "duplicate detail tuple in extend_cfgs";
                    return false;
                }
                sb.details.push_back(d);
                pos = dend + 1u; /* skip detail -1 */
            }
            if (sb.details.empty()) {
                err = "empty stream block in extend_cfgs";
                return false;
            }
            if (pos >= v.size() || v[pos] != -1) {
                err = "missing stream end -1 in extend_cfgs";
                return false;
            }
            ++pos; /* skip stream -1 */
            sblks.push_back(std::move(sb));
        }
        if (sblks.empty()) {
            err = "empty mode block in extend_cfgs";
            return false;
        }
        if (pos >= v.size() || v[pos] != -1) {
            err = "missing mode end -1 in extend_cfgs";
            return false;
        }
        ++pos; /* skip mode -1 */
        out.emplace(mode, std::move(sblks));
    }
    return true;
}

/* Strict 4-level `-1` parser for `0x2000003e` (`OHOS_ABILITY_AVAILABLE_PROFILE_LEVEL`)
 * mirroring `.115` `GetModeInfo` (0x15d914) / `GetSpecInfo` (0x15da14) / `GetStreamInfo` (0x15de40) /
 * `GetDetailInfo` (0x15e294). */
bool parse_profile_level_strict(
    const std::vector<int32_t> &v,
    std::map<int32_t, std::vector<StreamBlock>> &out,
    std::string &err)
{
    out.clear();
    if (v.size() < 4u) {
        err = "truncated profile_level";
        return false;
    }
    for (size_t i = 0u; i + 4u < v.size(); ++i) {
        if (v[i] == -1 && v[i + 1u] == -1 && v[i + 2u] == -1 && v[i + 3u] == -1 && v[i + 4u] == -1) {
            err = "unexpected 5x -1 in 4-level profile_level";
            return false;
        }
    }
    size_t m_start = 0u;
    size_t scan = 0u;
    while (scan + 3u < v.size()) {
        if (v[scan + 3u] != -1) {
            scan += 4u;
            continue;
        }
        if (v[scan] == -1 && v[scan + 1u] == -1 && v[scan + 2u] == -1) {
            if (scan < m_start + 3u) {
                err = "undersized mode block in profile_level";
                return false;
            }
            const int32_t mode = v[m_start];
            const int32_t spec_id = v[m_start + 1u];
            if (mode < 0 || spec_id != 0 || out.count(mode) != 0u) {
                err = "invalid mode/spec_id in profile_level";
                return false;
            }
            /* Re-slice `[m_start+2 .. scan+2]` as 3-level stream body ending with 3x -1 */
            std::vector<int32_t> body;
            body.push_back(mode);
            body.insert(body.end(),
                        v.begin() + static_cast<ptrdiff_t>(m_start + 2u),
                        v.begin() + static_cast<ptrdiff_t>(scan + 3u));
            std::map<int32_t, std::vector<StreamBlock>> one;
            if (!parse_extend_cfgs_strict(body, one, err)) {
                return false;
            }
            out.emplace(mode, std::move(one[mode]));
            m_start = scan + 4u;
            scan = m_start;
        } else {
            ++scan;
        }
    }
    if (m_start != v.size()) {
        err = "trailing bytes after last 4x -1 in profile_level";
        return false;
    }
    return !out.empty();
}

/* Exact `.115` `libcamera_framework.z.so` session model */
struct Dot115CameraDevice {
    std::vector<int32_t> supported_modes;
    std::map<int32_t, std::vector<FwProfile>> preview_profiles;
    std::map<int32_t, std::vector<FwProfile>> photo_profiles;
    std::map<int32_t, std::vector<FwProfile>> video_profiles;
    std::map<int32_t, std::pair<float, float>> zoom_ranges;

    static int32_t GetFallbackConfigMode(int32_t mode)
    {
        /* `CameraManager::GetFallbackConfigMode` @ 0x18bd30: ONLY 8->1, 9->2; NO fallback for 13! */
        if (mode == 8) return 1;
        if (mode == 9) return 2;
        return mode;
    }

    static bool is_in_g_meta_to_fw(int32_t m)
    {
        /* Exact 22-entry table `g_metaToFwSupportedMode_` @ 0xdbb6c */
        static const int32_t kTbl[22] = {
            0, 1, 2, 3, 4, 6, 7, 8, 9, 11, 12,
            13, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24,
        };
        for (int32_t x : kTbl) {
            if (x == m) return true;
        }
        return false;
    }

    void AppendStreams(int32_t dst_mode, const std::vector<StreamBlock> &sblks)
    {
        for (const auto &sb : sblks) {
            for (const auto &d : sb.details) {
                FwProfile fp{meta_fmt_to_fw_fmt(d.fmt), d.w, d.h, d.min_fps, d.max_fps};
                if (sb.stream_type == 0) {
                    preview_profiles[dst_mode].push_back(fp);
                } else if (sb.stream_type == 1) {
                    video_profiles[dst_mode].push_back(fp);
                } else if (sb.stream_type == 2) {
                    photo_profiles[dst_mode].push_back(fp);
                }
            }
        }
    }

    bool LoadFromAbilityBlob(const std::vector<uint8_t> &blob, bool strip_mode_13_for_prefix_sim = false)
    {
        std::vector<MetaEntry> ents;
        if (!OhosMetadataCodec::DecodeEntries(blob, ents)) return false;
        const MetaEntry *me = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_CAMERA_MODES);
        const MetaEntry *ple = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_PROFILE_LEVEL);
        const MetaEntry *ace = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_CONFIGURATIONS);
        const MetaEntry *zce = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_SCENE_ZOOM_CAP);
        if (!me || !ple || !ace || !zce) return false;

        std::map<int32_t, std::vector<StreamBlock>> pl_map;
        std::string err;
        if (!parse_profile_level_strict(entry_to_i32(ple), pl_map, err)) return false;
        if (strip_mode_13_for_prefix_sim) {
            pl_map.erase(13);
        }

        supported_modes.clear();
        for (uint8_t b : me->raw) {
            const int32_t m = static_cast<int32_t>(b);
            if (strip_mode_13_for_prefix_sim && m == 13) continue;
            if (is_in_g_meta_to_fw(m)) {
                supported_modes.push_back(m);
            }
        }

        /* `CameraManager::SetProfile` (@ 0x1858d0) + `ParseProfileLevel` (@ 0x18c67c) */
        preview_profiles.clear();
        photo_profiles.clear();
        video_profiles.clear();
        for (int32_t m : supported_modes) {
            if (m == 2 && pl_map.count(13)) {
                /* @ 0x18c6c0..0x18c6fc: merges mode 13 into VIDEO(2) */
                AppendStreams(2, pl_map[13]);
            }
            if (pl_map.count(m)) {
                AppendStreams(m, pl_map[m]);
            }
        }

        /* Parse `0x20000043` -> `0x10050004` (`FillZoomRatioRange` @ 0x15ba90) */
        const auto acv = entry_to_i32(ace);
        const auto zcv = entry_to_i32(zce);
        std::set<int32_t> ac_has_zoom;
        size_t p = 0u;
        while (p + 1u < acv.size()) {
            size_t q = p;
            while (q + 1u < acv.size() && !(acv[q] == -1 && acv[q + 1u] == -1)) ++q;
            if (q >= p + 2u) {
                const int32_t m = acv[p];
                if (!(strip_mode_13_for_prefix_sim && m == 13)) {
                    for (size_t k = p + 2u; k < q; ++k) {
                        if (acv[k] == static_cast<int32_t>(OHOS_ABILITY_SCENE_ZOOM_CAP)) {
                            ac_has_zoom.insert(m);
                        }
                    }
                }
            }
            p = q + 2u;
        }
        zoom_ranges.clear();
        for (size_t i = 0u; i + 5u < zcv.size(); i += 6u) {
            const int32_t m = zcv[i];
            if (zcv[i + 1u] == 0 && zcv[i + 4u] == -1 && zcv[i + 5u] == -1 && ac_has_zoom.count(m)) {
                zoom_ranges[m] = {static_cast<float>(zcv[i + 2u]) / 100.0f,
                                  static_cast<float>(zcv[i + 3u]) / 100.0f};
            }
        }
        return true;
    }

    std::pair<float, float> GetZoomRatioRange(int32_t mode) const
    {
        auto it = zoom_ranges.find(mode);
        if (it == zoom_ranges.end()) return {1.0f, 1.0f}; /* exact `.115` default seen in hilog.031 */
        return it->second;
    }
};

struct Dot115CaptureSession {
    const Dot115CameraDevice *dev = nullptr;
    int32_t mode = 0;
    int32_t feature_mode = 0;

    /* `CaptureSession::ValidateOutputProfile` (@ 0x23dac4):
     * outputType: 0=PREVIEW, 1=PHOTO, 2=VIDEO, 3=METADATA, 4=DEPTH, 5=UNIFY_MOVIE_FILE, 6=MOVIE_FILE */
    bool ValidateOutputProfile(int32_t output_type, int32_t fw_fmt, int32_t w, int32_t h) const
    {
        if (output_type == 3 || output_type == 4) return true;
        const int32_t qmode = Dot115CameraDevice::GetFallbackConfigMode(mode);
        const std::map<int32_t, std::vector<FwProfile>> *tbl = nullptr;
        if (output_type == 0) {
            tbl = &dev->preview_profiles;
        } else if (output_type == 1) {
            tbl = &dev->photo_profiles;
        } else if (output_type == 2 || output_type == 5 || output_type == 6) {
            tbl = &dev->video_profiles;
        } else {
            return false;
        }
        auto it = tbl->find(qmode);
        if (it == tbl->end()) return false;
        for (const auto &p : it->second) {
            if (p.format == fw_fmt && p.width == w && p.height == h) {
                return true;
            }
        }
        return false;
    }

    /* `CameraOutputCapability::IsMatchVideoProfiles` (@ 0x1cd0c0..0x1cd204) */
    bool IsMatchVideoProfile(int32_t fw_fmt, int32_t w, int32_t h, int32_t req_min, int32_t req_max) const
    {
        const int32_t qmode = Dot115CameraDevice::GetFallbackConfigMode(mode);
        auto it = dev->video_profiles.find(qmode);
        if (it == dev->video_profiles.end()) return false;
        for (const auto &p : it->second) {
            if (p.format == fw_fmt && p.width == w && p.height == h &&
                p.min_fps <= req_min && p.max_fps >= req_max) {
                return true;
            }
        }
        return false;
    }

    /* `CaptureSession::AdaptOutputVideoHighFrameRate` (@ 0x239014) */
    void AdaptOutputVideoHighFrameRate(int32_t output_type, int32_t fps_min)
    {
        if (mode == 2 && (output_type == 2 || output_type == 5 || output_type == 6)) {
            if (fps_min == 120 || fps_min == 240) {
                feature_mode = 13;
                mode = 13;
            }
        }
    }

    bool AddOutput(int32_t output_type, int32_t fw_fmt, int32_t w, int32_t h, int32_t fps_min = 0)
    {
        if (!ValidateOutputProfile(output_type, fw_fmt, w, h)) {
            return false;
        }
        AdaptOutputVideoHighFrameRate(output_type, fps_min);
        return true;
    }

    int32_t GetOpModeForHdi() const
    {
        /* `HCaptureSession::GetopMode()` @ 0x220b64 (`libcamera_service.z.so`) */
        return (feature_mode == 0) ? mode : feature_mode;
    }
};

void test_t1_six_sensor_metadata_integrity()
{
    size_t max_blob = 0u;
    for (uint32_t sid = 0u; sid <= 5u; ++sid) {
        const bool is_front = (sid == 1u || sid == 5u);
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(make_sensor_desc(sid), blob);
        assert(blob.size() < OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);
        if (blob.size() > max_blob) max_blob = blob.size();

        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(blob, ents));

        /* 0x00000009 CAMERA_MODES: exact 21 modes including 13 */
        const MetaEntry *me = OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_CAMERA_MODES);
        assert(me && me->data_type == OHOS_META_TYPE_BYTE && me->count == 21u);
        bool saw_13 = false;
        for (size_t i = 0u; i < 21u; ++i) {
            assert(static_cast<int32_t>(me->raw[i]) == kExpectedModes21[i]);
            if (me->raw[i] == static_cast<uint8_t>(OHOS_OP_MODE_HIGH_FRAME_RATE)) saw_13 = true;
        }
        assert(saw_13);

        /* 0x00000004 FPS_RANGES: includes variable & fixed HFR compat pairs within HW cap */
        const auto fpsv = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_FPS_RANGES));
        assert((fpsv.size() % 2u) == 0u);
        std::set<std::pair<int32_t, int32_t>> fps_set;
        for (size_t i = 0u; i + 1u < fpsv.size(); i += 2u) {
            assert(fpsv[i] > 0 && fpsv[i + 1u] >= fpsv[i]);
            assert(fpsv[i + 1u] <= (is_front ? 120 : 240));
            fps_set.insert({fpsv[i], fpsv[i + 1u]});
        }
        assert(fps_set.count({30, 120}) == 1u);
        assert(fps_set.count({120, 120}) == 1u);
        if (!is_front) {
            assert(fps_set.count({30, 240}) == 1u);
            assert(fps_set.count({60, 240}) == 1u);
            assert(fps_set.count({120, 240}) == 1u);
            assert(fps_set.count({240, 240}) == 1u);
        }

        /* 0x30000002 (3-level) and 0x2000003e (4-level) strict parse + exact mirror */
        const MetaEntry *ext_e = OhosMetadataCodec::FindEntry(
            ents, OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS);
        const MetaEntry *pl_e = OhosMetadataCodec::FindEntry(
            ents, OHOS_ABILITY_AVAILABLE_PROFILE_LEVEL);
        assert(ext_e && ext_e->count <= OhosMetadataCodec::kMaxMetadataPerTagCount);
        assert(pl_e && pl_e->count <= OhosMetadataCodec::kMaxMetadataPerTagCount);
        const auto extv = entry_to_i32(ext_e);
        const auto plv = entry_to_i32(pl_e);

        std::map<int32_t, std::vector<StreamBlock>> ext_map, pl_map;
        std::string err;
        if (!parse_extend_cfgs_strict(extv, ext_map, err)) {
            fprintf(stderr, "T1 ext FAIL sid=%u: %s\n", sid, err.c_str());
            assert(false);
        }
        if (!parse_profile_level_strict(plv, pl_map, err)) {
            fprintf(stderr, "T1 pl FAIL sid=%u: %s\n", sid, err.c_str());
            assert(false);
        }
        assert(ext_map.size() == 21u && pl_map.size() == 21u);
        assert(ext_map == pl_map);
        assert(plv.size() == extv.size() + 21u * 2u); /* specId=0 + 4th -1 per mode */

        for (int32_t m : kExpectedModes21) {
            assert(ext_map.count(m) == 1u);
            for (const auto &sb : ext_map[m]) {
                for (const auto &d : sb.details) {
                    assert(d.fixed_fps == 0);
                    if (sb.stream_type == 2) {
                        assert(d.min_fps == 0 && d.max_fps == 0);
                    }
                    const bool allow_hfr = IsSlowMoOrHfrOpMode(static_cast<uint32_t>(m)) &&
                                           (d.w <= 1920 && d.h <= 1080);
                    if (is_front) {
                        assert(d.fmt != OHOS_META_CAMERA_FORMAT_DNG);
                        assert(d.fmt != OHOS_META_CAMERA_FORMAT_YCBCR_P010);
                        assert(d.fmt != OHOS_META_CAMERA_FORMAT_YCRCB_P010);
                        if (sb.stream_type == 1) assert(d.w <= 3840 && d.h <= 2160);
                        assert(d.max_fps <= (allow_hfr ? 120 : 60));
                    } else {
                        if (d.w >= 7680 || d.h >= 4320) assert(d.max_fps <= 30);
                        assert(d.max_fps <= (allow_hfr ? 240 : 60));
                    }
                }
            }
        }
        for (int32_t unused_m : {5, 7, 10, 22}) {
            assert(ext_map.count(unused_m) == 0u);
        }

        /* 0x0000000e AVAILABLE_COLOR_SPACES: mode 13 has BT709_LIMIT (4260097) */
        const auto csv = entry_to_i32(OhosMetadataCodec::FindEntry(ents, OHOS_ABILITY_AVAILABLE_COLOR_SPACES));
        bool m13_has_bt709_limit = false;
        size_t cp = 0u;
        while (cp + 1u < csv.size()) {
            size_t cq = cp;
            while (cq + 1u < csv.size() && !(csv[cq] == -1 && csv[cq + 1u] == -1)) ++cq;
            if (cq >= cp + 3u && csv[cp] == 13 && csv[cp + 1u] == 0) {
                for (size_t k = cp + 2u; k < cq; ++k) {
                    if (csv[k] == OHOS_META_COLOR_SPACE_BT709_LIMIT) m13_has_bt709_limit = true;
                }
            }
            cp = cq + 2u;
        }
        assert(m13_has_bt709_limit);

        printf("  [T1] device/%u: blob=%zu B (headroom=%zu B) ext=%zu pl=%zu modes=21 mirror=OK\n",
               sid, blob.size(),
               static_cast<size_t>(OhosMetadataCodec::kCameraAbilitySoftBudgetBytes) - blob.size(),
               extv.size(), plv.size());
    }
    printf("[R3-SLOWMO-T1] PASS: 6/6 sensors strict 3L/4L sentinel + 0 dup + HW caps + max=%zu B (<58000)\n",
           max_blob);
}

void test_t2_dot115_validate_output_profile_replay()
{
    for (uint32_t sid = 0u; sid <= 5u; ++sid) {
        const bool is_front = (sid == 1u || sid == 5u);
        std::vector<uint8_t> blob;
        OhosMetadataCodec::BuildCameraAbility(make_sensor_desc(sid), blob);

        /* Pre-fix baseline simulation (mode 13 absent): reproduces exact hilog.031 failure! */
        Dot115CameraDevice prefix_dev;
        assert(prefix_dev.LoadFromAbilityBlob(blob, true));
        Dot115CaptureSession prefix_s{&prefix_dev, 2, 0};
        assert(prefix_s.AddOutput(2, 1003, 1920, 1080, 120)); /* passes under VIDEO(2), flips mode -> 13 */
        assert(prefix_s.mode == 13 && prefix_s.GetOpModeForHdi() == 13);
        assert(prefix_s.AddOutput(3, -1, 1920, 1080, 0));     /* MetadataOutput always passes */
        assert(!prefix_s.AddOutput(0, 1003, 1920, 1080, 0));  /* FAILS: modePreviewProfiles_[13] empty! */
        assert(prefix_dev.GetZoomRatioRange(13).first == 1.0f &&
               prefix_dev.GetZoomRatioRange(13).second == 1.0f); /* matches hilog.031 "[1,1]" */

        /* Post-fix simulation (mode 13 present): full SLOW-MO flow PASSES! */
        Dot115CameraDevice dev;
        assert(dev.LoadFromAbilityBlob(blob, false));
        const int32_t test_fps_list[2] = {120, is_front ? 120 : 240};
        for (int32_t vid_out_type : {2, 5, 6}) {
            for (int32_t hfr_fps : test_fps_list) {
                for (int32_t fw_fmt : {1003, 1004}) {
                    for (auto [vw, vh] : std::vector<std::pair<int32_t, int32_t>>{{1920, 1080}, {1280, 720}}) {
                        Dot115CaptureSession s{&dev, 2, 0};
                        assert(s.AddOutput(vid_out_type, fw_fmt, vw, vh, hfr_fps));
                        assert(s.mode == 13 && s.feature_mode == 13 && s.GetOpModeForHdi() == 13);
                        assert(s.IsMatchVideoProfile(fw_fmt, vw, vh, hfr_fps, hfr_fps));
                        assert(s.AddOutput(3, -1, vw, vh, 0));
                        assert(s.AddOutput(0, fw_fmt, vw, vh, 0));
                        assert(s.AddOutput(0, fw_fmt, 2336, 1080, 0));
                        assert(s.AddOutput(0, fw_fmt, 2400, 1080, 0));
                    }
                }
            }
        }
        /* All 9 standard preview aspect ratios valid in mode 13 NV21 */
        Dot115CaptureSession s13{&dev, 13, 13};
        for (auto [pw, ph] : std::vector<std::pair<int32_t, int32_t>>{
                 {2400, 1080}, {2336, 1080}, {1920, 1440}, {1920, 1080},
                 {1440, 1440}, {1440, 1080}, {1280, 720}, {1088, 1088}, {640, 480}}) {
            assert(s13.ValidateOutputProfile(0, 1003, pw, ph));
        }
        /* Snapshot PhotoOutput JPEG valid in mode 13 */
        for (auto [jw, jh] : std::vector<std::pair<int32_t, int32_t>>{
                 {3840, 2160}, {2336, 1080}, {1920, 1080}}) {
            assert(s13.ValidateOutputProfile(1, 2000, jw, jh));
        }
        /* VIDEO(2) merged HFR capability check */
        Dot115CaptureSession s2{&dev, 2, 0};
        assert(s2.IsMatchVideoProfile(1003, 1920, 1080, 120, 120));
        if (!is_front) {
            assert(s2.IsMatchVideoProfile(1003, 1920, 1080, 240, 240));
            assert(!s2.IsMatchVideoProfile(1003, 3840, 2160, 120, 120));
        } else {
            assert(!s2.IsMatchVideoProfile(1003, 1920, 1080, 240, 240));
        }
        /* Zoom range in mode 13 properly populated via 0x20000043 + 0x10050004 */
        const auto zr = dev.GetZoomRatioRange(13);
        assert(zr.second > 1.0f);
        if (sid == 0u) {
            assert(zr.first >= 0.49f && zr.first <= 0.51f);
            assert(zr.second >= 119.9f && zr.second <= 120.1f);
        }
    }
    printf("[R3-SLOWMO-T2] PASS: exact .115 hilog.031 replay (prefix FAIL -> postfix PASS) across 6/6 sensors\n");
}

void test_t3_negative_and_malformed_metadata()
{
    std::map<int32_t, std::vector<StreamBlock>> out;
    std::string err;

    /* 3-level extend_cfgs malformed vectors */
    assert(!parse_extend_cfgs_strict({}, out, err));
    assert(!parse_extend_cfgs_strict({13, 0, 3, 1920, 1080, 0, 30, -1, -1, -1}, out, err)); /* <6 ints */
    assert(!parse_extend_cfgs_strict({13, 0, 3, 1920, 1080, 0, 120, 60, -1, -1, -1}, out, err)); /* min>max */
    assert(!parse_extend_cfgs_strict({13, 0, 3, 0, 1080, 0, 30, 30, -1, -1, -1}, out, err)); /* w==0 */
    assert(!parse_extend_cfgs_strict({13, 0, 3, 1920, -10, 0, 30, 30, -1, -1, -1}, out, err)); /* h<0 */
    assert(!parse_extend_cfgs_strict({13, 0, 99, 1920, 1080, 0, 30, 30, -1, -1, -1}, out, err)); /* bad fmt */
    assert(!parse_extend_cfgs_strict({13, 7, 3, 1920, 1080, 0, 30, 30, -1, -1, -1}, out, err)); /* bad stype */
    assert(!parse_extend_cfgs_strict({13, 0, 3, 1920, 1080, 0, 30, 30, -1, -1}, out, err)); /* missing 3rd -1 */
    assert(!parse_extend_cfgs_strict({13, 0, 3, 1920, 1080, 0, 30, 30, -1, -1, -1, -1}, out, err)); /* 4x -1 */
    assert(!parse_extend_cfgs_strict({13, 0, -1, -1}, out, err)); /* empty stream */
    /* Duplicate detail */
    assert(!parse_extend_cfgs_strict(
        {13, 0, 3, 1920, 1080, 0, 30, 30, -1, 3, 1920, 1080, 0, 30, 30, -1, -1, -1}, out, err));

    /* 4-level profile_level malformed vectors */
    assert(!parse_profile_level_strict({}, out, err));
    assert(!parse_profile_level_strict({13, 0, 0, 3, 1920, 1080, 0, 30, 30, -1, -1, -1}, out, err)); /* 3x -1 */
    assert(!parse_profile_level_strict(
        {13, 0, 0, 3, 1920, 1080, 0, 30, 30, -1, -1, -1, -1, -1}, out, err)); /* 5x -1 */
    assert(!parse_profile_level_strict(
        {13, 0, 0, 3, 1920, 1080, 0, 240, 120, -1, -1, -1, -1}, out, err)); /* min>max */

    /* Negative ValidateOutputProfile / IsMatchVideoProfile rejections */
    std::vector<uint8_t> rblob, fblob;
    OhosMetadataCodec::BuildCameraAbility(make_sensor_desc(0u), rblob);
    OhosMetadataCodec::BuildCameraAbility(make_sensor_desc(1u), fblob);
    Dot115CameraDevice rdev, fdev;
    assert(rdev.LoadFromAbilityBlob(rblob));
    assert(fdev.LoadFromAbilityBlob(fblob));
    Dot115CaptureSession rs{&rdev, 13, 13}, fs{&fdev, 13, 13};
    assert(!rs.ValidateOutputProfile(0, 999, 1920, 1080));
    assert(!rs.ValidateOutputProfile(0, 1003, 9999, 9999));
    assert(!rs.IsMatchVideoProfile(1003, 1920, 1080, 480, 480));
    assert(!rs.IsMatchVideoProfile(1003, 1920, 1080, 960, 960));
    assert(!rs.IsMatchVideoProfile(1003, 3840, 2160, 120, 120));
    assert(!rs.IsMatchVideoProfile(1003, 2336, 1080, 120, 120));
    assert(!rs.IsMatchVideoProfile(1003, 2400, 1080, 120, 120));
    assert(!fs.IsMatchVideoProfile(1003, 1920, 1080, 240, 240));
    assert(!fs.IsMatchVideoProfile(1003, 1280, 720, 240, 240));
    assert(!fs.IsMatchVideoProfile(1003, 3840, 2160, 120, 120));
    assert(!fs.ValidateOutputProfile(1, 4, 3264, 2448)); /* no front DNG */

    /* Malformed raw wire blob decode must fail cleanly */
    std::vector<MetaEntry> ents;
    assert(!OhosMetadataCodec::DecodeEntries({}, ents));
    assert(!OhosMetadataCodec::DecodeEntries({1, 2, 3}, ents));

    printf("[R3-SLOWMO-T3] PASS: 16 malformed metadata cases + 11 negative profile rejections\n");
}

void test_t4_compat_fps_matrix_mode6_and_mode13()
{
    std::vector<uint8_t> rblob, fblob;
    OhosMetadataCodec::BuildCameraAbility(make_sensor_desc(0u), rblob);
    OhosMetadataCodec::BuildCameraAbility(make_sensor_desc(1u), fblob);
    Dot115CameraDevice rdev, fdev;
    assert(rdev.LoadFromAbilityBlob(rblob));
    assert(fdev.LoadFromAbilityBlob(fblob));

    for (int32_t m : {6, 13}) {
        Dot115CaptureSession rs{&rdev, m, m};
        for (int32_t fmt : {1003, 1004}) {
            for (auto [w, h] : std::vector<std::pair<int32_t, int32_t>>{{1920, 1080}, {1280, 720}}) {
                assert(rs.ValidateOutputProfile(0, fmt, w, h));
                for (auto [fmin, fmax] : std::vector<std::pair<int32_t, int32_t>>{
                         {30, 120}, {120, 120}, {30, 240}, {60, 240}, {120, 240}, {240, 240}}) {
                    assert(rs.IsMatchVideoProfile(fmt, w, h, fmin, fmax));
                }
            }
        }
        /* Rear ratio sizes <=60fps valid (discrete {30,30}/{60,60}, no {30,60}), >60fps rejected */
        for (auto [w, h] : std::vector<std::pair<int32_t, int32_t>>{
                 {3840, 2160}, {2400, 1080}, {2336, 1080}}) {
            assert(rs.IsMatchVideoProfile(1003, w, h, 30, 30));
            assert(rs.IsMatchVideoProfile(1003, w, h, 60, 60));
            assert(!rs.IsMatchVideoProfile(1003, w, h, 120, 120));
        }

        /* Front mode 6 & 13: 1080p/720p NV21+NV12 legal HFR pairs only (no {30,60}, NEVER 240fps) */
        Dot115CaptureSession fs{&fdev, m, m};
        for (int32_t fmt : {1003, 1004}) {
            for (auto [w, h] : std::vector<std::pair<int32_t, int32_t>>{{1920, 1080}, {1280, 720}}) {
                assert(fs.ValidateOutputProfile(0, fmt, w, h));
                for (auto [fmin, fmax] : std::vector<std::pair<int32_t, int32_t>>{
                         {30, 120}, {120, 120}}) {
                    assert(fs.IsMatchVideoProfile(fmt, w, h, fmin, fmax));
                }
                assert(!fs.IsMatchVideoProfile(fmt, w, h, 120, 240));
                assert(!fs.IsMatchVideoProfile(fmt, w, h, 240, 240));
            }
        }
    }
    printf("[R3-SLOWMO-T4] PASS: mode 6 & mode 13 full NV21/NV12 preview+video HFR interval matrix\n");
}

struct ServerThreadCtx {
    DijunCamServerCore *srv;
    const char *sock_path;
    volatile sig_atomic_t *stop_flag;
};

void *server_thread_fn(void *arg)
{
    auto *ctx = static_cast<ServerThreadCtx *>(arg);
    (void)ctx->srv->RunLoop(ctx->sock_path, true, ctx->stop_flag);
    return nullptr;
}

int queue_frame_sync(DijunCamClientSession &c, uint32_t fn, uint32_t w, uint32_t h,
                     uint32_t sz, int dmabuf_fd, struct dijun_cam_frame_meta *meta)
{
    int acq = eventfd(1u, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(acq >= 0);
    int out_fd = -1, rel_fd = -1;
    int rc = c.QueueFrameZeroCopy(fn, w, h, sz, dmabuf_fd, acq, &out_fd, &rel_fd, meta, w);
    close(acq);
    if (rel_fd >= 0) close(rel_fd);
    if (out_fd >= 0) close(out_fd);
    return rc;
}

struct ConcurrentQueryArg {
    DijunStreamOperatorImpl *op;
    uint32_t tid_idx;
};

void *concurrent_query_worker(void *arg)
{
    auto *a = static_cast<ConcurrentQueryArg *>(arg);
    for (int it = 0; it < 20; ++it) {
        std::vector<uint8_t> ab;
        OhosMetadataCodec::BuildCameraAbility(make_sensor_desc(static_cast<uint32_t>(it % 6)), ab);
        assert(ab.size() < OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);
        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(ab, ents));

        StreamInfoLite s{};
        s.streamId_ = 100 + static_cast<int32_t>(a->tid_idx);
        s.width_ = 1920;
        s.height_ = 1080;
        s.format_ = 24;
        s.intent_ = DIJUN_STREAM_INTENT_VIDEO;
        int32_t stype = -1;
        const int32_t m = (it % 2 == 0) ? 13 : 6;
        assert(a->op->IsStreamsSupported(m, make_fps_blob(120, 120), {s}, stype) == 0);
        assert(stype == 0);
        stype = -1;
        assert(a->op->IsStreamsSupported(2, make_fps_blob(120, 120), {s}, stype) == 0);
        assert(stype == 2);
    }
    return nullptr;
}

void test_t5_t6_t7_live_hdi_stack(const std::string &mock_so, const std::string &work_dir)
{
    const std::string cam_sock = work_dir + "/r3sm.sock";
    const std::string cap_dir = work_dir + "/c";
    mkdir(cap_dir.c_str(), 0755);

    void *mh = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
    assert(mh != nullptr);
    using SetMaskFn = void (*)(uint32_t);
    auto fn_set_reject_mask = reinterpret_cast<SetMaskFn>(dlsym(mh, "dijun_mock_rcam_set_reject_op_mask"));
    auto fn_set_stall_mask = reinterpret_cast<SetMaskFn>(dlsym(mh, "dijun_mock_rcam_set_stall_op_mask"));
    assert(fn_set_reject_mask != nullptr && fn_set_stall_mask != nullptr);
    fn_set_reject_mask(0u);
    fn_set_stall_mask(0u);

    /* Set short first-frame stall timeout BEFORE spawning server thread (TSan safe) */
    setenv("DIJUN_CAM_FIRST_FRAME_TIMEOUT_MS", "25", 1);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.Init(&pcfg, cap_dir.c_str());

    volatile sig_atomic_t stop_srv = 0;
    ServerThreadCtx sctx{&srv, cam_sock.c_str(), &stop_srv};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, server_thread_fn, &sctx) == 0);
    usleep(15000);

    const int fd_before = count_open_fds();
    {
        DijunCamClientSession cli;
        assert(cli.Connect(cam_sock.c_str()) == 0);
        DijunCameraHostImpl host(&cli);

        /* --- T5a: Rear device/0 HIGH_FRAME_RATE(13) IsStreamsSupported & CommitStreams --- */
        OHOS::sptr<OHOS::HDI::HdiBase> dev0_base, op0_base;
        assert(host.OpenCamera_V1_7("device/0", nullptr, dev0_base) == 0);
        auto *dev0 = static_cast<DijunCameraDeviceImpl *>(dev0_base.GetRefPtr());
        assert(dev0->GetStreamOperator_V1_5(nullptr, op0_base) == 0);
        auto *op0 = static_cast<DijunStreamOperatorImpl *>(op0_base.GetRefPtr());

        auto make_vid = [](int32_t id, int32_t w, int32_t h, int32_t fmt = 24) {
            StreamInfoLite s{};
            s.streamId_ = id;
            s.width_ = w;
            s.height_ = h;
            s.format_ = fmt;
            s.intent_ = DIJUN_STREAM_INTENT_VIDEO;
            return s;
        };
        auto make_prev = [](int32_t id, int32_t w, int32_t h, int32_t fmt = 24) {
            StreamInfoLite s{};
            s.streamId_ = id;
            s.width_ = w;
            s.height_ = h;
            s.format_ = fmt;
            s.intent_ = DIJUN_STREAM_INTENT_PREVIEW;
            return s;
        };

        const int32_t hfr = static_cast<int32_t>(OHOS_OP_MODE_HIGH_FRAME_RATE);
        const int32_t sm = static_cast<int32_t>(OHOS_OP_MODE_SLOW_MOTION);
        const int32_t vm = static_cast<int32_t>(OHOS_OP_MODE_VIDEO);
        int32_t stype = -1;

        for (auto [w, h, fps] : std::vector<std::tuple<int32_t, int32_t, int32_t>>{
                 {1920, 1080, 120}, {1920, 1080, 240},
                 {1280, 720, 120},  {1280, 720, 240},
                 {3840, 2160, 30},  {3840, 2160, 60},
                 {2336, 1080, 60},  {2400, 1080, 60}}) {
            stype = -1;
            assert(op0->IsStreamsSupported(hfr, make_fps_blob(fps, fps), {make_vid(1, w, h)}, stype) == 0);
            assert(stype == 0);
        }
        /* Reject unsupported/fake HFR on mode=13 & mode=2 & bad opMode */
        for (auto [m, w, h, fps] : std::vector<std::tuple<int32_t, int32_t, int32_t, int32_t>>{
                 {hfr, 1920, 1080, 480}, {hfr, 1920, 1080, 960},
                 {hfr, 3840, 2160, 120}, {hfr, 3840, 2160, 240},
                 {hfr, 2336, 1080, 120}, {hfr, 2400, 1080, 120},
                 {vm,  1920, 1080, 120}, {vm,  1920, 1080, 240},
                 {-1,  1920, 1080, 30},  {99,  1920, 1080, 30}}) {
            stype = -1;
            assert(op0->IsStreamsSupported(m, make_fps_blob(fps, fps), {make_vid(1, w, h)}, stype) == 0);
            assert(stype == 2);
        }

        const uint32_t nv12_1080_sz = 1920u * 1080u * 3u / 2u;
        int fbuf = create_memfd_sized("r3sm_fbuf", nv12_1080_sz);
        uint32_t fseq = 1u;

        auto commit_and_check = [&](DijunStreamOperatorImpl *op, int32_t mode,
                                    int32_t w, int32_t h, int32_t fps, int32_t fmt = 24) {
            assert(op->CreateStreams({make_prev(10, (w > 1920 ? 1920 : w), (h > 1080 ? 1080 : h), fmt),
                                      make_vid(11, w, h, fmt)}) == 0);
            assert(op->CommitStreams_V1_1(mode, make_fps_blob(fps, fps)) == 0);
        };

        /* Rear HFR(13) 1080p@120 -> 0x0001 (ConstrainedHighSpeed), 8.33ms + live frame delivery */
        commit_and_check(op0, hfr, 1920, 1080, 120);
        {
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_hal_op_mode == 0x0001);
            assert(hd.last_fps_max == 120);
            assert(hd.last_frame_duration_ns >= 8200000LL && hd.last_frame_duration_ns <= 8500000LL);
            struct dijun_cam_frame_meta fm{};
            assert(queue_frame_sync(cli, fseq++, 1920u, 1080u, nv12_1080_sz, fbuf, &fm) == 0);
            assert(fm.operation_mode == OHOS_OP_MODE_HIGH_FRAME_RATE);
            assert(srv.hal_bridge().hw_diag().last_fps_max == 120);
        }
        assert(op0->ReleaseStreams({10, 11}) == 0);

        /* Rear HFR(13) tier up 120 -> 240fps -> 0x0001, 4.16ms */
        commit_and_check(op0, hfr, 1920, 1080, 240, 25 /* NV12 */);
        {
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_hal_op_mode == 0x0001);
            assert(hd.last_fps_max == 240);
            assert(hd.last_frame_duration_ns >= 4000000LL && hd.last_frame_duration_ns <= 4300000LL);
            struct dijun_cam_frame_meta fm{};
            assert(queue_frame_sync(cli, fseq++, 1920u, 1080u, nv12_1080_sz, fbuf, &fm) == 0);
            assert(fm.operation_mode == OHOS_OP_MODE_HIGH_FRAME_RATE);
            assert(srv.hal_bridge().hw_diag().last_fps_max == 240);
        }
        assert(op0->ReleaseStreams({10, 11}) == 0);

        /* Reject ladder in HFR(13): 0x800D rejected -> 0x8004; 0x800D|0x8004 rejected -> 0 */
        fn_set_reject_mask(0x1u);
        commit_and_check(op0, hfr, 1280, 720, 120);
        assert(srv.hal_bridge().hw_diag().last_hal_op_mode == 0x8004);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 120);
        assert(op0->ReleaseStreams({10, 11}) == 0);

        fn_set_reject_mask(0x3u);
        commit_and_check(op0, hfr, 1920, 1080, 120);
        assert(srv.hal_bridge().hw_diag().last_hal_op_mode == 0);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 120);
        fn_set_reject_mask(0u);
        assert(op0->ReleaseStreams({10, 11}) == 0);

        /* Switch via PHOTO(1) so opMode=0 1080p@120 stream is NOT reused before testing 0x800D stall */
        assert(op0->CreateStreams({make_prev(10, 1920, 1080)}) == 0);
        assert(op0->CommitStreams(static_cast<int32_t>(OHOS_OP_MODE_CAPTURE), make_fps_blob(15, 30)) == 0);
        assert(op0->ReleaseStreams({10}) == 0);

        /* First-frame 0-FPS stall self-heal in HFR(13): 0x0001 stall -> 0x8004; 0x0001|0x8004 stall -> 0 */
        fn_set_stall_mask(0x1u);
        commit_and_check(op0, hfr, 1920, 1080, 120);
        assert(srv.hal_bridge().hw_diag().last_hal_op_mode == 0x0001);
        {
            struct dijun_cam_frame_meta fm{};
            assert(queue_frame_sync(cli, fseq++, 1920u, 1080u, nv12_1080_sz, fbuf, &fm) == 0);
            assert(srv.hal_bridge().hw_diag().last_hal_op_mode == 0x8004);
        }
        assert(op0->ReleaseStreams({10, 11}) == 0);

        /* Switch to PHOTO(1) to reset rear_slowmo_op_fallback_, then stall BOTH 0x800D and 0x8004 */
        fn_set_stall_mask(0u);
        assert(op0->CreateStreams({make_prev(10, 1920, 1080)}) == 0);
        assert(op0->CommitStreams(static_cast<int32_t>(OHOS_OP_MODE_CAPTURE), make_fps_blob(15, 30)) == 0);
        assert(op0->ReleaseStreams({10}) == 0);

        fn_set_stall_mask(0x3u);
        commit_and_check(op0, hfr, 1920, 1080, 120);
        {
            struct dijun_cam_frame_meta fm{};
            assert(queue_frame_sync(cli, fseq++, 1920u, 1080u, nv12_1080_sz, fbuf, &fm) == 0);
            assert(srv.hal_bridge().hw_diag().last_hal_op_mode == 0);
        }
        fn_set_stall_mask(0u);
        assert(op0->ReleaseStreams({10, 11}) == 0);

        /* Rear HFR(13) >1080p stale 240fps MUST clamp safely to 60fps */
        commit_and_check(op0, hfr, 3840, 2160, 240);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 60);
        assert(op0->ReleaseStreams({10, 11}) == 0);

        commit_and_check(op0, hfr, 2336, 1080, 240);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 60);
        assert(op0->ReleaseStreams({10, 11}) == 0);

        /* --- T6: Rapid mode switches & degraded / empty teardown resilience --- */
        const int32_t seq_modes[] = {1, 2, 13, 6, 11, 4, 13, 1, 2, 13, 1};
        const int32_t seq_fps[]   = {30, 60, 120, 240, 30, 30, 240, 30, 30, 120, 30};
        for (size_t i = 0u; i < sizeof(seq_modes) / sizeof(seq_modes[0]); ++i) {
            if (seq_modes[i] == 1 || seq_modes[i] == 4 || seq_modes[i] == 11) {
                assert(op0->CreateStreams({make_prev(10, 1920, 1080)}) == 0);
                assert(op0->CommitStreams(seq_modes[i], make_fps_blob(15, seq_fps[i])) == 0);
                assert(op0->ReleaseStreams({10}) == 0);
            } else {
                commit_and_check(op0, seq_modes[i], 1920, 1080, seq_fps[i]);
                assert(op0->ReleaseStreams({10, 11}) == 0);
            }
        }
        /* Stale 240fps cleared on return to PHOTO(1) */
        assert(srv.hal_bridge().hw_diag().last_fps_max <= 30);

        /* Degraded partial session: video-only CommitStreams(13), empty CommitStreams(13), idempotent teardown */
        assert(op0->CreateStreams({make_vid(21, 1920, 1080)}) == 0);
        assert(op0->CommitStreams(hfr, make_fps_blob(120, 120)) == 0);
        assert(op0->CancelCapture(99999) == 0);
        assert(op0->DetachBufferQueue(99999) == 0);
        assert(op0->ReleaseStreams({}) == 0);
        assert(op0->ReleaseStreams({21}) == 0);
        assert(op0->ReleaseStreams({21}) == 0); /* double release idempotent */
        assert(op0->CommitStreams(hfr, {}) == 0); /* 0-stream commit does not crash/hang */

        /* Verify device recovers cleanly back into PHOTO(1) live frame after degraded teardown */
        assert(op0->CreateStreams({make_prev(10, 1920, 1080)}) == 0);
        assert(op0->CommitStreams(1, make_fps_blob(15, 30)) == 0);
        {
            struct dijun_cam_frame_meta fm{};
            assert(queue_frame_sync(cli, fseq++, 1920u, 1080u, nv12_1080_sz, fbuf, &fm) == 0);
            assert(fm.operation_mode == OHOS_OP_MODE_CAPTURE);
            assert(srv.hal_bridge().hw_diag().last_fps_max <= 30);
        }

        /* --- T7: Multi-threaded concurrent ability + IsStreamsSupported queries (TSan stress) --- */
        pthread_t qthreads[4]{};
        ConcurrentQueryArg qargs[4]{};
        for (uint32_t ti = 0u; ti < 4u; ++ti) {
            qargs[ti] = {op0, ti};
            assert(pthread_create(&qthreads[ti], nullptr, concurrent_query_worker, &qargs[ti]) == 0);
        }
        for (uint32_t ti = 0u; ti < 4u; ++ti) {
            assert(pthread_join(qthreads[ti], nullptr) == 0);
        }
        assert(op0->ReleaseStreams({10}) == 0);
        assert(dev0->Close() == 0);

        /* --- T5b: Front device/1 HIGH_FRAME_RATE(13) + CreateStreams_V1_5 hint preservation --- */
        OHOS::sptr<OHOS::HDI::HdiBase> dev1_base, op1_base;
        assert(host.OpenCamera_V1_7("device/1", nullptr, dev1_base) == 0);
        auto *dev1 = static_cast<DijunCameraDeviceImpl *>(dev1_base.GetRefPtr());
        assert(dev1->GetStreamOperator_V1_5(nullptr, op1_base) == 0);
        auto *op1 = static_cast<DijunStreamOperatorImpl *>(op1_base.GetRefPtr());

        stype = -1;
        assert(op1->IsStreamsSupported(hfr, make_fps_blob(120, 120), {make_vid(1, 1920, 1080)}, stype) == 0);
        assert(stype == 0);
        stype = -1;
        assert(op1->IsStreamsSupported(hfr, make_fps_blob(120, 120), {make_vid(1, 1280, 720)}, stype) == 0);
        assert(stype == 0);
        stype = -1;
        assert(op1->IsStreamsSupported(hfr, make_fps_blob(240, 240), {make_vid(1, 1920, 1080)}, stype) == 0);
        assert(stype == 2); /* front ov32b capped at 120 */
        stype = -1;
        assert(op1->IsStreamsSupported(hfr, make_fps_blob(120, 120), {make_vid(1, 3840, 2160)}, stype) == 0);
        assert(stype == 2); /* front 4K capped at 60 */
        stype = -1;
        assert(op1->IsStreamsSupported(hfr, make_fps_blob(120, 120), {make_vid(1, 2336, 1080)}, stype) == 0);
        assert(stype == 2); /* front >1080p capped at 60 */

        /* CreateStreams_V1_5 with per-stream [120,120] after IsStreamsSupported(13) keeps 120 into CommitStreams(13, {}) */
        StreamInfoV1_5Lite v15{};
        v15.v1_1.base = make_vid(31, 1920, 1080);
        v15.settings_ = make_fps_blob(120, 120);
        assert(op1->CreateStreams_V1_5({v15}) == 0);
        assert(op1->CommitStreams(hfr, {}) == 0);
        {
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_hal_op_mode == 0x0001);
            assert(hd.last_fps_max == 120);
            assert(hd.last_frame_duration_ns >= 8200000LL && hd.last_frame_duration_ns <= 8500000LL);
        }
        /* Switching to VIDEO(2) without new fps blob clamps stale 120 back down to 60 */
        assert(op1->CommitStreams(vm, {}) == 0);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 60);
        assert(op1->ReleaseStreams({31}) == 0);

        /* Front CreateStreams_V1_5 4K@[120,120] clamps to 60 immediately even under mode=13 */
        v15.v1_1.base = make_vid(32, 3840, 2160);
        v15.settings_ = make_fps_blob(120, 120);
        assert(op1->CreateStreams_V1_5({v15}) == 0);
        assert(op1->CommitStreams(hfr, {}) == 0);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 60);
        assert(op1->ReleaseStreams({32}) == 0);

        /* Explicit SLOW_MOTION(6) parity check on rear & front already covered; quick smoke on front mode=6 */
        commit_and_check(op1, sm, 1920, 1080, 120);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 120);
        assert(op1->ReleaseStreams({10, 11}) == 0);

        assert(dev1->Close() == 0);
        close(fbuf);
        cli.Disconnect();
    }
    usleep(15000);
    const int fd_after = count_open_fds();
    const int fd_delta = fd_after - fd_before;
    printf("[R3-SLOWMO-T5/T6/T7] PASS: rear/front HFR(13) + 0x800D/0x8004/0 reject&stall + switches + 4-thr TSan (fd_delta=%d)\n",
           fd_delta);
    assert(fd_delta == 0);

    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    dlclose(mh);
    unlink(cam_sock.c_str());
}

void test_t8_adversarial_dot115_fps_and_guards(const std::string &mock_so, const std::string &work_dir)
{
    /* T8a: Soft budget margin >= 1,200 B on default device/0 & device/2, plus non-default
     * descriptor headroom (< 58,000 B even with preview=1600x1200 or active=4080x3072). */
    {
        std::vector<uint8_t> b0, b2, bp, ba;
        OhosMetadataCodec::BuildCameraAbility(make_sensor_desc(0u), b0);
        OhosMetadataCodec::BuildCameraAbility(make_sensor_desc(2u), b2);
        assert(b0.size() + 1200u <= OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);
        assert(b2.size() + 1200u <= OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);

        struct dijun_cam_sensor_desc dp = make_sensor_desc(0u);
        dp.preview_width = 1600u;
        dp.preview_height = 1200u;
        OhosMetadataCodec::BuildCameraAbility(dp, bp);
        assert(bp.size() < OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);

        struct dijun_cam_sensor_desc da = make_sensor_desc(0u);
        da.active_width = 4080u;
        da.active_height = 3072u;
        OhosMetadataCodec::BuildCameraAbility(da, ba);
        assert(ba.size() < OhosMetadataCodec::kCameraAbilitySoftBudgetBytes);

        /* Rear fps_ranges (0x10050004) includes literal {30, 60} */
        std::vector<MetaEntry> ents;
        assert(OhosMetadataCodec::DecodeEntries(b0, ents));
        const MetaEntry *e_fps = nullptr;
        const MetaEntry *e_ext = nullptr;
        for (const auto &e : ents) {
            if (e.tag_id == OHOS_ABILITY_FPS_RANGES) e_fps = &e;
            if (e.tag_id == OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS) e_ext = &e;
        }
        assert(e_fps != nullptr && e_ext != nullptr);
        std::vector<int32_t> fv = entry_to_i32(e_fps);
        assert(fv.size() % 2u == 0u);
        bool has_30_60 = false;
        for (size_t i = 0u; i + 1u < fv.size(); i += 2u) {
            if (fv[i] == 30 && fv[i + 1u] == 60) has_30_60 = true;
        }
        assert(has_30_60);

        /* Literal tuple parity on mode 6 & mode 13 (preview + video NV21/NV12 + full snapshot JPEG) */
        std::map<int32_t, std::vector<StreamBlock>> ext_map;
        std::string err;
        assert(parse_extend_cfgs_strict(entry_to_i32(e_ext), ext_map, err));
        auto has_literal = [&](int32_t mode, int32_t stype, int32_t fmt, int32_t w, int32_t h,
                               int32_t fmin, int32_t fmax) -> bool {
            auto it = ext_map.find(mode);
            if (it == ext_map.end()) return false;
            for (const auto &sb : it->second) {
                if (sb.stream_type != stype) continue;
                for (const auto &d : sb.details) {
                    if (d.fmt == fmt && d.w == w && d.h == h && d.min_fps == fmin && d.max_fps == fmax) {
                        return true;
                    }
                }
            }
            return false;
        };
        for (int32_t m : {6, 13}) {
            for (int32_t fmt : {static_cast<int32_t>(OHOS_META_CAMERA_FORMAT_YCRCB_420_SP),
                                static_cast<int32_t>(OHOS_META_CAMERA_FORMAT_YCBCR_420_SP)}) {
                for (auto [w, h] : std::vector<std::pair<int32_t, int32_t>>{{1920, 1080}, {1280, 720}}) {
                    for (auto [fmin, fmax] : std::vector<std::pair<int32_t, int32_t>>{
                             {30, 30}, {60, 60}, {120, 120}, {120, 240}, {240, 240}}) {
                        assert(has_literal(m, 0, fmt, w, h, fmin, fmax));
                    }
                    assert(!has_literal(m, 0, fmt, w, h, 30, 60));
                    for (auto [fmin, fmax] : std::vector<std::pair<int32_t, int32_t>>{
                             {30, 120}, {120, 120}, {30, 240}, {60, 240}, {120, 240}, {240, 240}}) {
                        assert(has_literal(m, 1, fmt, w, h, fmin, fmax));
                    }
                    assert(!has_literal(m, 1, fmt, w, h, 30, 60));
                }
                for (auto [w, h] : std::vector<std::pair<int32_t, int32_t>>{{2336, 1080}, {2400, 1080}}) {
                    assert(has_literal(m, 0, fmt, w, h, 30, 30));
                    assert(has_literal(m, 0, fmt, w, h, 60, 60));
                    assert(has_literal(m, 1, fmt, w, h, 30, 30));
                    assert(has_literal(m, 1, fmt, w, h, 60, 60));
                    assert(!has_literal(m, 0, fmt, w, h, 30, 60));
                    assert(!has_literal(m, 1, fmt, w, h, 30, 60));
                }
            }
        }
        /* Mode 6 keeps discrete {15,30}/{30,30}/{60,60} (without {30,60}) on rear ratio video sizes,
         * while VIDEO(mode=2) preserves {30,60}. */
        for (auto [w, h] : std::vector<std::pair<int32_t, int32_t>>{{3840, 2160}, {2336, 1080}, {2400, 1080}}) {
            for (auto [fmin, fmax] : std::vector<std::pair<int32_t, int32_t>>{
                     {15, 30}, {30, 30}, {60, 60}}) {
                assert(has_literal(6, 1, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, w, h, fmin, fmax));
            }
            assert(!has_literal(6, 1, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, w, h, 30, 60));
        }
        assert(has_literal(2, 1, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, 1920, 1080, 30, 60));
        assert(has_literal(2, 1, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, 3840, 2160, 30, 60));
        /* Mode 13 STILL_CAPTURE includes hilog.031 video snapshot sizes */
        for (auto [w, h] : std::vector<std::pair<int32_t, int32_t>>{
                 {4096, 2304}, {4160, 1928}, {4096, 1888}, {1280, 720}}) {
            assert(has_literal(13, 2, OHOS_META_CAMERA_FORMAT_JPEG, w, h, 0, 0));
        }
        printf("[R3-SLOWMO-T8a] PASS: budgets dev0=%zu dev2=%zu custom_prev=%zu custom_act=%zu + literal parity\n",
               b0.size(), b2.size(), bp.size(), ba.size());
    }

    /* T8b: OHOS_CONTROL_FPS_RANGES (0x10000006) decode, order-independent precedence over 0x10000005,
     * and sentinel/malformed range rejection ([0,0], [-1,-1], [0,-1], [30,15], [120,0]). */
    {
        int32_t fmin = -99, fmax = -99;
        bool from_0006 = false;
        assert(OhosMetadataCodec::ExtractControlFpsRange(make_fps_ranges_blob(120, 120), fmin, fmax, &from_0006));
        assert(fmin == 120 && fmax == 120 && from_0006);

        assert(OhosMetadataCodec::ExtractControlFpsRange(make_fps_blob(60, 60), fmin, fmax, &from_0006));
        assert(fmin == 60 && fmax == 60 && !from_0006);

        /* Order-independent precedence: 0x10000006 beats 0x10000005 whether first or second */
        auto d1 = make_dual_fps_blob(OHOS_CONTROL_FPS_RANGES, 120, 120,
                                     OHOS_CONTROL_AE_TARGET_FPS_RANGE, 15, 30);
        auto d2 = make_dual_fps_blob(OHOS_CONTROL_AE_TARGET_FPS_RANGE, 15, 30,
                                     OHOS_CONTROL_FPS_RANGES, 240, 240);
        assert(OhosMetadataCodec::ExtractControlFpsRange(d1, fmin, fmax, &from_0006));
        assert(fmin == 120 && fmax == 120 && from_0006);
        assert(OhosMetadataCodec::ExtractControlFpsRange(d2, fmin, fmax, &from_0006));
        assert(fmin == 240 && fmax == 240 && from_0006);

        /* Invalid 0x10000006=[0,0] falls back to valid 0x10000005=[120,120] */
        auto dfb = make_dual_fps_blob(OHOS_CONTROL_FPS_RANGES, 0, 0,
                                      OHOS_CONTROL_AE_TARGET_FPS_RANGE, 120, 120);
        assert(OhosMetadataCodec::ExtractControlFpsRange(dfb, fmin, fmax, &from_0006));
        assert(fmin == 120 && fmax == 120 && !from_0006);

        struct dijun_cam_settings cs{};
        cs.fps_min = 120;
        cs.fps_max = 120;
        for (auto [bmin, bmax] : std::vector<std::pair<int32_t, int32_t>>{
                 {0, 0}, {-1, -1}, {0, -1}, {-1, 30}}) {
            for (uint32_t tag : {static_cast<uint32_t>(OHOS_CONTROL_FPS_RANGES),
                                 static_cast<uint32_t>(OHOS_CONTROL_AE_TARGET_FPS_RANGE)}) {
                auto bad = make_fps_blob_tag(tag, bmin, bmax);
                assert(!OhosMetadataCodec::ExtractControlFpsRange(bad, fmin, fmax, &from_0006));
                assert(OhosMetadataCodec::DecodeControlSettings(bad, cs));
                assert(cs.fps_min == 120 && cs.fps_max == 120);
            }
        }
        /* Inverted positive ranges (e.g. [120,60], [120,0]) MUST stay decoded so IsStreamsSupported
         * Fail-Closed guard (req_fps_max = max(min, max)) rejects them instead of silently dropping! */
        assert(OhosMetadataCodec::ExtractControlFpsRange(make_fps_ranges_blob(120, 60), fmin, fmax, &from_0006));
        assert(fmin == 120 && fmax == 60 && from_0006);
        assert(OhosMetadataCodec::ExtractControlFpsRange(make_fps_ranges_blob(120, 0), fmin, fmax, &from_0006));
        assert(fmin == 120 && fmax == 0 && from_0006);
        assert(OhosMetadataCodec::DecodeControlSettings(d2, cs));
        assert(cs.fps_min == 240 && cs.fps_max == 240);
        assert(OhosMetadataCodec::DecodeControlSettings(d1, cs));
        assert(cs.fps_min == 120 && cs.fps_max == 120);
        printf("[R3-SLOWMO-T8b] PASS: 0x10000006 precedence + sentinel non-clobber + inverted guard decode\n");
    }

    /* T8c: Live HDI regressions with real `.115` 0x10000006 tag, zero-IsStreamsSupported front 120,
     * explicit_fps_gen ordering, last_supported_op_mode reset, and Capture HFR preservation. */
    const std::string cam_sock = work_dir + "/r3t8.sock";
    const std::string cap_dir = work_dir + "/c8";
    mkdir(cap_dir.c_str(), 0755);

    void *mh = dlopen(mock_so.c_str(), RTLD_NOW | RTLD_LOCAL);
    assert(mh != nullptr);
    using SetMaskFn = void (*)(uint32_t);
    auto fn_set_reject_mask = reinterpret_cast<SetMaskFn>(dlsym(mh, "dijun_mock_rcam_set_reject_op_mask"));
    auto fn_set_stall_mask = reinterpret_cast<SetMaskFn>(dlsym(mh, "dijun_mock_rcam_set_stall_op_mask"));
    assert(fn_set_reject_mask != nullptr && fn_set_stall_mask != nullptr);
    fn_set_reject_mask(0u);
    fn_set_stall_mask(0u);

    DijunCamServerCore srv;
    struct dijun_os4_probe_cfg pcfg{};
    pcfg.provider_so_path = mock_so.c_str();
    pcfg.enable_hw_probe = 1u;
    pcfg.require_xrisp_dev = 0u;
    pcfg.skip_fork_preflight = 1u;
    srv.Init(&pcfg, cap_dir.c_str());

    volatile sig_atomic_t stop_srv = 0;
    ServerThreadCtx sctx{&srv, cam_sock.c_str(), &stop_srv};
    pthread_t srv_tid = 0;
    assert(pthread_create(&srv_tid, nullptr, server_thread_fn, &sctx) == 0);
    usleep(15000);

    const int fd_before = count_open_fds();
    {
        DijunCamClientSession cli;
        assert(cli.Connect(cam_sock.c_str()) == 0);
        DijunCameraHostImpl host(&cli);

        auto mk_s = [](int32_t id, int32_t w, int32_t h, int32_t intent) {
            StreamInfoLite s{};
            s.streamId_ = id;
            s.width_ = w;
            s.height_ = h;
            s.format_ = 24;
            s.intent_ = intent;
            return s;
        };
        const int32_t hfr = static_cast<int32_t>(OHOS_OP_MODE_HIGH_FRAME_RATE);
        const int32_t vm = static_cast<int32_t>(OHOS_OP_MODE_VIDEO);
        const uint32_t fsz = 1920u * 1080u * 3u / 2u;
        int fbuf = create_memfd_sized("r3t8_fb", fsz);
        struct dijun_cam_frame_meta fmeta{};

        /* Rear device/0 with 0x10000006 */
        OHOS::sptr<OHOS::HDI::HdiBase> dev0_base, op0_base;
        assert(host.OpenCamera_V1_7("device/0", nullptr, dev0_base) == 0);
        auto *dev0 = static_cast<DijunCameraDeviceImpl *>(dev0_base.GetRefPtr());
        assert(dev0->GetStreamOperator_V1_5(nullptr, op0_base) == 0);
        auto *op0 = static_cast<DijunStreamOperatorImpl *>(op0_base.GetRefPtr());

        int32_t stype = -1;
        assert(op0->IsStreamsSupported(hfr, make_fps_ranges_blob(480, 480),
                                       {mk_s(1, 1920, 1080, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0);
        assert(stype == 2);
        stype = -1;
        assert(op0->IsStreamsSupported(hfr, make_fps_ranges_blob(960, 960),
                                       {mk_s(1, 1920, 1080, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0);
        assert(stype == 2);

        /* Rear mode=13 with 0x10000006=[120,120] & [240,240] -> 0x0001 */
        assert(op0->CreateStreams({mk_s(10, 1920, 1080, DIJUN_STREAM_INTENT_PREVIEW),
                                   mk_s(11, 1920, 1080, DIJUN_STREAM_INTENT_VIDEO)}) == 0);
        assert(op0->CommitStreams_V1_1(hfr, make_fps_ranges_blob(120, 120)) == 0);
        assert(queue_frame_sync(cli, 1u, 1920u, 1080u, fsz, fbuf, &fmeta) == 0);
        {
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_hal_op_mode == 0x0001);
            assert(hd.last_fps_max == 120);
            assert(hd.last_frame_duration_ns >= 8200000LL && hd.last_frame_duration_ns <= 8500000LL);
        }
        assert(op0->CommitStreams_V1_1(hfr, make_fps_ranges_blob(240, 240)) == 0);
        assert(queue_frame_sync(cli, 2u, 1920u, 1080u, fsz, fbuf, &fmeta) == 0);
        {
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_hal_op_mode == 0x0001);
            assert(hd.last_fps_max == 240);
            assert(hd.last_frame_duration_ns >= 4000000LL && hd.last_frame_duration_ns <= 4300000LL);
        }

        /* explicit_fps_gen on rear: CreateStreams_V1_5(120) -> UpdateSettings(240) -> CommitStreams(13, {}) keeps 240 */
        StreamInfoV1_5Lite r15{};
        r15.v1_1.base = mk_s(11, 1920, 1080, DIJUN_STREAM_INTENT_VIDEO);
        r15.settings_ = make_fps_ranges_blob(120, 120);
        assert(op0->CreateStreams_V1_5({r15}) == 0);
        assert(dev0->UpdateSettings(make_fps_ranges_blob(240, 240)) == 0);
        assert(op0->CommitStreams(hfr, {}) == 0);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 240);

        /* VIDEO(2) with 0x10000006=[60,60] sets 60fps & updates last_supported_op_mode_ to 2 */
        assert(op0->CommitStreams(vm, make_fps_ranges_blob(60, 60)) == 0);
        assert(op0->last_supported_op_mode() == vm);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 60);

        /* Dynamic Capture(0x10000006=[120,120]) upgrades 30/60 -> 0x800D@120, and pure PREVIEW
         * Capture with 0x10000005=[15,30] OR 0x10000006=[30,30] does NOT downgrade active VIDEO HFR. */
        assert(op0->CommitStreams(hfr, make_fps_ranges_blob(30, 30)) == 0);
        assert(queue_frame_sync(cli, 3u, 1920u, 1080u, fsz, fbuf, &fmeta) == 0);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 30);

        CaptureInfoLite cap_vid{};
        cap_vid.streamIds_ = {11};
        cap_vid.captureSetting_ = make_fps_ranges_blob(120, 120);
        cap_vid.enableShutterCallback_ = false;
        assert(op0->Capture(501, cap_vid, true) == 0);
        {
            struct dijun_cam_settings ss{};
            assert(op0->SnapshotSharedSettings(&ss));
            assert(ss.fps_max == 120);
        }
        assert(queue_frame_sync(cli, 4u, 1920u, 1080u, fsz, fbuf, &fmeta) == 0);
        {
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_hal_op_mode == 0x0001);
            assert(hd.last_fps_max == 120);
        }

        CaptureInfoLite cap_prev5{};
        cap_prev5.streamIds_ = {10};
        cap_prev5.captureSetting_ = make_fps_blob(15, 30);
        assert(op0->Capture(502, cap_prev5, true) == 0);
        {
            struct dijun_cam_settings ss{};
            assert(op0->SnapshotSharedSettings(&ss));
            assert(ss.fps_max == 120);
        }
        CaptureInfoLite cap_prev6{};
        cap_prev6.streamIds_ = {10};
        cap_prev6.captureSetting_ = make_fps_ranges_blob(30, 30);
        assert(op0->Capture(503, cap_prev6, true) == 0);
        {
            struct dijun_cam_settings ss{};
            assert(op0->SnapshotSharedSettings(&ss));
            assert(ss.fps_max == 120);
        }
        /* After stopping VIDEO sub, pure PREVIEW Capture can lower back to 30fps */
        assert(op0->CancelCapture(501) == 0);
        assert(op0->Capture(504, cap_prev6, true) == 0);
        {
            struct dijun_cam_settings ss{};
            assert(op0->SnapshotSharedSettings(&ss));
            assert(ss.fps_max == 30);
        }
        assert(op0->CancelCapture(504) == 0);
        assert(op0->ReleaseStreams({10, 11}) == 0);
        assert(dev0->Close() == 0);

        /* Front device/1: ZERO IsStreamsSupported calls before CreateStreams_V1_5 -> CommitStreams(13, {}) */
        OHOS::sptr<OHOS::HDI::HdiBase> dev1_base, op1_base;
        assert(host.OpenCamera_V1_7("device/1", nullptr, dev1_base) == 0);
        auto *dev1 = static_cast<DijunCameraDeviceImpl *>(dev1_base.GetRefPtr());
        assert(dev1->GetStreamOperator_V1_5(nullptr, op1_base) == 0);
        auto *op1 = static_cast<DijunStreamOperatorImpl *>(op1_base.GetRefPtr());
        assert(op1->last_supported_op_mode() == -1);

        StreamInfoV1_5Lite fv15{}, fp15{};
        fv15.v1_1.base = mk_s(21, 1920, 1080, DIJUN_STREAM_INTENT_VIDEO);
        fv15.settings_ = make_fps_ranges_blob(120, 120);
        fp15.v1_1.base = mk_s(20, 1920, 1080, DIJUN_STREAM_INTENT_PREVIEW);
        fp15.settings_ = make_fps_ranges_blob(0, 0); /* unset preview sentinel from hilog.031 */
        assert(op1->CreateStreams_V1_5({fv15, fp15}) == 0);
        /* Pre-commit guard: shared_settings_ must NOT elevate to 120 while still in default mode 0 */
        {
            struct dijun_cam_settings pre{};
            assert(op1->SnapshotSharedSettings(&pre));
            assert(pre.fps_max <= 60);
        }
        assert(op1->CommitStreams(hfr, {}) == 0);
        assert(op1->last_supported_op_mode() == hfr);
        assert(queue_frame_sync(cli, 5u, 1920u, 1080u, fsz, fbuf, &fmeta) == 0);
        {
            auto hd = srv.hal_bridge().hw_diag();
            assert(hd.last_hal_op_mode == 0x0001);
            assert(hd.last_fps_max == 120);
            assert(hd.last_frame_duration_ns >= 8200000LL && hd.last_frame_duration_ns <= 8500000LL);
        }

        /* VIDEO 120 beats PREVIEW [15,30] when both carry explicit fps */
        fp15.settings_ = make_fps_ranges_blob(15, 30);
        assert(op1->CreateStreams_V1_5({fv15, fp15}) == 0);
        assert(op1->CommitStreams(hfr, {}) == 0);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 120);

        /* Consumed pendingReqFps does not resurrect after UpdateSettings([60,60]) -> CommitStreams(13, {}) */
        assert(dev1->UpdateSettings(make_fps_ranges_blob(60, 60)) == 0);
        assert(op1->CommitStreams(hfr, {}) == 0);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 60);

        /* explicit_fps_gen on front: CreateStreams_V1_5(120) -> UpdateSettings(60) -> CommitStreams(13, {}) keeps 60 */
        assert(op1->CreateStreams_V1_5({fv15}) == 0);
        assert(dev1->UpdateSettings(make_fps_ranges_blob(60, 60)) == 0);
        assert(op1->CommitStreams(hfr, {}) == 0);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 60);

        /* Unset UpdateSettings([0,0]) must NOT bump explicit_fps_gen or drop pendingReqFps=120 */
        assert(op1->CreateStreams_V1_5({fv15}) == 0);
        assert(dev1->UpdateSettings(make_fps_ranges_blob(0, 0)) == 0);
        assert(op1->CommitStreams(hfr, {}) == 0);
        assert(srv.hal_bridge().hw_diag().last_fps_max == 120);

        /* CommitStreams(VIDEO=2) resets last_supported_op_mode_ to 2 and prevents pre-commit 120 elevation */
        assert(op1->CommitStreams(vm, make_fps_ranges_blob(60, 60)) == 0);
        assert(op1->last_supported_op_mode() == vm);
        assert(op1->CreateStreams_V1_5({fv15}) == 0);
        {
            struct dijun_cam_settings pre{};
            assert(op1->SnapshotSharedSettings(&pre));
            assert(pre.fps_max <= 60);
        }
        stype = -1;
        assert(op1->IsStreamsSupported(hfr, make_fps_ranges_blob(240, 240),
                                       {mk_s(21, 1920, 1080, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0);
        assert(stype == 2);
        /* Inverted 0x10000006 ranges must also be rejected Fail-Closed (supportType=2) */
        stype = -1;
        assert(op1->IsStreamsSupported(vm, make_fps_ranges_blob(120, 60),
                                       {mk_s(21, 3840, 2160, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0);
        assert(stype == 2);
        stype = -1;
        assert(op1->IsStreamsSupported(hfr, make_fps_ranges_blob(240, 120),
                                       {mk_s(21, 1920, 1080, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0);
        assert(stype == 2);
        stype = -1;
        assert(op1->IsStreamsSupported(vm, make_fps_ranges_blob(120, 0),
                                       {mk_s(21, 1920, 1080, DIJUN_STREAM_INTENT_VIDEO)}, stype) == 0);
        assert(stype == 2);

        assert(op1->ReleaseStreams({20, 21}) == 0);
        assert(dev1->Close() == 0);
        close(fbuf);
        cli.Disconnect();
    }
    usleep(15000);
    assert(count_open_fds() == fd_before);
    __atomic_store_n(&stop_srv, 1, __ATOMIC_RELEASE);
    pthread_join(srv_tid, nullptr);
    unlink(cam_sock.c_str());

    /* T8d: Standalone Os4HalBridge front ultrawide guard (2336x1080 & 2400x1080 downscaled to 1920x1080)
     * must still evaluate hw_req_w_/hw_req_h_ and clamp mode 6 & 13 @120 down to 0x8004 / 60fps / ~16.66ms. */
    {
        struct HookRec {
            int calls;
            int32_t last_min;
            int32_t last_max;
        } hrec{0, 0, 0};
        auto hook_cb = [](void *ctx, uint32_t /*tag*/, int32_t fmin, int32_t fmax) {
            auto *r = static_cast<HookRec *>(ctx);
            ++r->calls;
            r->last_min = fmin;
            r->last_max = fmax;
        };

        Os4HalBridge br;
        br.Init(&pcfg);
        br.SetFpsUpdateHook(hook_cb, &hrec);
        uint32_t seq = 1u;
        for (uint32_t op_m : {6u, 13u}) {
            for (auto [uw, uh] : std::vector<std::pair<uint32_t, uint32_t>>{{2336u, 1080u}, {2400u, 1080u}}) {
                struct dijun_cam_settings bs{};
                bs.operation_mode = op_m;
                bs.capture_intent = 3u;
                bs.fps_min = 120;
                bs.fps_max = 120;
                br.Update3ASettings(bs);
                (void)br.UpdateFpsRange(120, 120);
                struct dijun_isp_render_params rp{};
                rp.sensor_id = 1u;
                rp.width = uw;
                rp.height = uh;
                rp.frame_number = seq++;
                rp.fps_min = 120;
                rp.fps_max = 120;
                const size_t bsz = static_cast<size_t>(uw) * uh * 3u / 2u;
                std::vector<uint8_t> buf(bsz, 0u);
                assert(br.RenderOrCaptureFrame(&rp, buf.data(), buf.size(), -1) == 0);
                auto hd = br.hw_diag();
                assert(hd.last_hal_op_mode == 0x8004);
                assert(hd.last_frame_duration_ns >= 16000000LL && hd.last_frame_duration_ns <= 17000000LL);
                hrec = {0, 0, 0};
                (void)br.UpdateFpsRange(120, 120);
                assert(hrec.calls > 0 && hrec.last_max == 60);
            }
        }
        br.SetFpsUpdateHook(nullptr, nullptr);
        br.StopStream();
    }
    dlclose(mh);
    printf("[R3-SLOWMO-T8c/d] PASS: 0x10000006 HDI + zero-IsStreamsSupported front 120 + explicit_fps_gen + Capture guard + front ultrawide 60fps clamp\n");
}

} // namespace

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <libmock_rcam_live_provider.so> <short_work_dir>\n", argv[0]);
        return 2;
    }
    const int proc_fd_start = count_open_fds();
    test_t1_six_sensor_metadata_integrity();
    test_t2_dot115_validate_output_profile_replay();
    test_t3_negative_and_malformed_metadata();
    test_t4_compat_fps_matrix_mode6_and_mode13();
    test_t5_t6_t7_live_hdi_stack(argv[1], argv[2]);
    test_t8_adversarial_dot115_fps_and_guards(argv[1], argv[2]);
    const int proc_fd_end = count_open_fds();
    printf("PROC_FD_DELTA=%d\n", proc_fd_end - proc_fd_start);
    assert(proc_fd_end == proc_fd_start);
    printf("FIX_R3_CAMERA_SLOWMO_PROFILE_ALL_PASS\n");
    return 0;
}
