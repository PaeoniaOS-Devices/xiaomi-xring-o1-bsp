/* SPDX-License-Identifier: Apache-2.0 */
#include "ohos_metadata_codec.h"

#include <string.h>

namespace OHOS {
namespace Camera {

namespace {

void push_u32(std::vector<uint8_t> &dst, uint32_t v)
{
    uint8_t b[4];
    memcpy(b, &v, 4);
    dst.insert(dst.end(), b, b + 4);
}

bool read_u32(const uint8_t *src, size_t len, size_t &off, uint32_t &out)
{
    if (off + 4u > len) {
        return false;
    }
    memcpy(&out, src + off, 4);
    off += 4u;
    return true;
}

void add_u8(std::vector<MetaEntry> &list, uint32_t tag, const uint8_t *vals, size_t count)
{
    MetaEntry e;
    e.tag_id = tag;
    e.data_type = OHOS_META_TYPE_BYTE;
    e.count = static_cast<uint32_t>(count);
    e.raw.assign(vals, vals + count);
    list.push_back(e);
}

void add_i32(std::vector<MetaEntry> &list, uint32_t tag, const int32_t *vals, size_t count)
{
    MetaEntry e;
    e.tag_id = tag;
    e.data_type = OHOS_META_TYPE_INT32;
    e.count = static_cast<uint32_t>(count);
    const uint8_t *p = reinterpret_cast<const uint8_t *>(vals);
    e.raw.assign(p, p + count * 4u);
    list.push_back(e);
}

void add_u32(std::vector<MetaEntry> &list, uint32_t tag, const uint32_t *vals, size_t count)
{
    MetaEntry e;
    e.tag_id = tag;
    e.data_type = OHOS_META_TYPE_UINT32;
    e.count = static_cast<uint32_t>(count);
    const uint8_t *p = reinterpret_cast<const uint8_t *>(vals);
    e.raw.assign(p, p + count * 4u);
    list.push_back(e);
}

void add_f32(std::vector<MetaEntry> &list, uint32_t tag, const float *vals, size_t count)
{
    MetaEntry e;
    e.tag_id = tag;
    e.data_type = OHOS_META_TYPE_FLOAT;
    e.count = static_cast<uint32_t>(count);
    const uint8_t *p = reinterpret_cast<const uint8_t *>(vals);
    e.raw.assign(p, p + count * 4u);
    list.push_back(e);
}

void add_i64(std::vector<MetaEntry> &list, uint32_t tag, const int64_t *vals, size_t count)
{
    MetaEntry e;
    e.tag_id = tag;
    e.data_type = OHOS_META_TYPE_INT64;
    e.count = static_cast<uint32_t>(count);
    const uint8_t *p = reinterpret_cast<const uint8_t *>(vals);
    e.raw.assign(p, p + count * 8u);
    list.push_back(e);
}

void add_rational(std::vector<MetaEntry> &list, uint32_t tag, const int32_t *num_den_pairs, size_t rational_count)
{
    MetaEntry e;
    e.tag_id = tag;
    e.data_type = OHOS_META_TYPE_RATIONAL;
    e.count = static_cast<uint32_t>(rational_count);
    const uint8_t *p = reinterpret_cast<const uint8_t *>(num_den_pairs);
    e.raw.assign(p, p + rational_count * 8u);
    list.push_back(e);
}

void append_stream_cfg_unique(std::vector<int32_t> &cfgs, int32_t meta_fmt, int32_t w, int32_t h)
{
    if (w <= 0 || h <= 0) {
        return;
    }
    for (size_t i = 0; i + 2u < cfgs.size(); i += 3u) {
        if (cfgs[i] == meta_fmt && cfgs[i + 1u] == w && cfgs[i + 2u] == h) {
            return;
        }
    }
    cfgs.push_back(meta_fmt);
    cfgs.push_back(w);
    cfgs.push_back(h);
}

void extract_zoom_x100_entry(const MetaEntry &e, uint32_t &io_zoom_x100)
{
    if (e.raw.size() < 4u) {
        return;
    }
    const size_t avail = e.raw.size() / 4u;
    const size_t cnt = (e.count > 0u && static_cast<size_t>(e.count) <= avail)
                           ? static_cast<size_t>(e.count)
                           : avail;
    if ((e.tag_id == OHOS_CONTROL_ZOOM_RATIO || e.tag_id == OHOS_CONTROL_CAMERA_TARGET_ZOOM) &&
        e.data_type == OHOS_META_TYPE_FLOAT) {
        float z = 1.0f;
        memcpy(&z, e.raw.data(), 4u);
        if (z >= OhosMetadataCodec::kMinZoomRatio && z <= OhosMetadataCodec::kMaxZoomRatio) {
            io_zoom_x100 = static_cast<uint32_t>(z * 100.0f + 0.5f);
        }
    } else if (e.tag_id == OHOS_CONTROL_SMOOTH_ZOOM_RATIOS ||
               e.tag_id == OHOS_CONTROL_TARGET_ZOOM_RATIOS) {
        if (e.data_type == OHOS_META_TYPE_UINT32 || e.data_type == OHOS_META_TYPE_INT32) {
            /* SetSmoothZoom / ProcessMetaZoomArray packs (zoom_x100, wait_ms) pairs;
             * final target zoom ratio resides at ui32[count - 2] (or ui32[0] if scalar). */
            const size_t target_idx = (cnt >= 2u) ? (cnt - 2u) : 0u;
            uint32_t z100 = 100u;
            memcpy(&z100, e.raw.data() + target_idx * 4u, 4u);
            if (z100 >= OhosMetadataCodec::kMinZoomRatioX100 && z100 <= OhosMetadataCodec::kMaxZoomRatioX100) {
                io_zoom_x100 = z100;
            }
        } else if (e.data_type == OHOS_META_TYPE_FLOAT) {
            const size_t target_idx = (cnt >= 1u) ? (cnt - 1u) : 0u;
            float z = 1.0f;
            memcpy(&z, e.raw.data() + target_idx * 4u, 4u);
            if (z >= OhosMetadataCodec::kMinZoomRatio && z <= OhosMetadataCodec::kMaxZoomRatio) {
                io_zoom_x100 = static_cast<uint32_t>(z * 100.0f + 0.5f);
            }
        }
    } else if (e.tag_id == OHOS_STATUS_CAMERA_CURRENT_ZOOM_RATIO &&
               (e.data_type == OHOS_META_TYPE_UINT32 || e.data_type == OHOS_META_TYPE_INT32)) {
        uint32_t z100 = 100u;
        memcpy(&z100, e.raw.data(), 4u);
        if (z100 >= OhosMetadataCodec::kMinZoomRatioX100 && z100 <= OhosMetadataCodec::kMaxZoomRatioX100) {
            io_zoom_x100 = z100;
        }
    }
}

void build_zoom_result_blob(
    const struct dijun_cam_frame_meta &meta,
    uint32_t current_zoom_x100,
    uint8_t video_stab_mode,
    float zoom_range_min,
    float zoom_range_max,
    std::vector<uint8_t> &out,
    bool include_zoom_perf = false)
{
    std::vector<MetaEntry> entries;
    const uint8_t stab_mode = (video_stab_mode <= 4u) ? video_stab_mode : 0u;
    const uint8_t auto_fps_off = 0u;
    const uint8_t focus_mode =
        (meta.af_mode == 0u) ? 0u : ((meta.af_mode == 1u || meta.af_mode == 2u) ? 2u : 1u);
    const uint8_t focus_state = (meta.focus_state <= 2u) ? meta.focus_state : 1u;
    const uint8_t flash_mode = (meta.flash_mode <= 3u) ? meta.flash_mode : 0u;
    /* W38-R2: Encode `.115` `CaptureSession::metaFlashStateMap_` (@ 0xdc57c) exact raw bytes:
     *   internal 0 (UNAVAILABLE) -> raw 0u (-> FW 0 UNAVAILABLE)
     *   internal 1 (READY)       -> raw 2u (-> FW 1 READY)
     *   internal 2 (FLASHING)    -> raw 3u (-> FW 2 FLASHING) */
    const uint8_t flash_state =
        (meta.flash_state == 2u)
            ? OHOS_META_FLASH_STATE_FLASHING
            : ((meta.flash_state == 1u) ? OHOS_META_FLASH_STATE_READY : OHOS_META_FLASH_STATE_UNAVAILABLE);
    /* W38-R2: Encode `.115` `CaptureSession::metaExposureStateMap_` (@ 0xdc5a8) exact raw bytes:
     *   internal 1 (SCAN)        -> raw 4u (-> FW 4 EXPOSURE_STATE_SCAN)
     *   internal 0/2 (CONVERGED) -> raw 5u (-> FW 1 EXPOSURE_STATE_CONVERGED) */
    const uint8_t exp_state =
        (meta.exposure_state == 1u) ? OHOS_META_EXPOSURE_STATE_SCAN : OHOS_META_EXPOSURE_STATE_CONVERGED;
    /* W38-CAM-FLASH-AE: 0x10060002 cameraLightStatus (0=NORMAL/sufficient, 1=INSUFFICIENT/low-light) */
    uint8_t light_status = 0u;
    if (meta.light_status == 1u) {
        light_status = 1u;
    } else if (meta.light_status == 2u) {
        light_status = 0u;
    } else {
        light_status = OhosMetadataCodec::IsLowLightAmbient(
                           meta.exposure_us, meta.analog_gain_iso, meta.ae_state, meta.mean_luma_y)
                           ? 1u
                           : 0u;
    }
    const uint32_t flash_suggestion = (light_status != 0u) ? 1u : 0u;
    const uint32_t snap_dur_ms = meta.snapshot_duration_ms;
    const int32_t live_iso = (meta.analog_gain_iso > 0u) ? static_cast<int32_t>(meta.analog_gain_iso) : 100;
    const int32_t live_exp_us = (meta.exposure_us > 0u) ? static_cast<int32_t>(meta.exposure_us) : 16666;
    const int32_t live_exp_rat[2] = {live_exp_us, 1000000};
    /* Verified .115 CaptureSession::GetExposureMode (0x255758) reads 0x10010003 (exMode, BYTE):
     *   0=LOCKED, 1=AUTO, 2=CONTINUOUS_AUTO, 3=MANUAL */
    const uint8_t exposure_mode = (meta.ae_mode == 0u) ? 3u : 2u;
    /* Verified .115 HCaptureSession::QueryFpsAndZoomRatio (0x210e34) reads 0x10000021 (currentFps, UINT32) */
    const uint32_t live_fps = (meta.current_fps >= 1u && meta.current_fps <= 240u) ? meta.current_fps : 30u;

    add_u32(entries, OHOS_STATUS_CUSTOM_SNAPSHOT_DURATION, &snap_dur_ms, 1);
    add_u32(entries, OHOS_STATUS_FLASH_SUGGESTION, &flash_suggestion, 1);
    add_u8(entries, OHOS_CONTROL_AE_MODE, &meta.ae_mode, 1);
    add_u8(entries, OHOS_CONTROL_EXPOSURE_MODE, &exposure_mode, 1);
    add_u32(entries, OHOS_STATUS_CAMERA_CURRENT_FPS, &live_fps, 1);
    if (include_zoom_perf) {
        /* Verified .115 HCaptureSession::QueryFpsAndZoomRatio (0x210ee0..0x210fa4) and
         * QueryZoomPerformance (0x212e80..0x213050): expects 0x1005000B (UINT32[]) encoded as
         * [opMode, entryCount, (3*entryCount u32s)...]. Emit entryCount=0 (zero extra switch wait)
         * for all active OHOS operation modes plus meta.operation_mode so QueryFpsAndZoomRatio returns true. */
        static const uint32_t kPerfModes[] = {
            0u, 1u, 2u, 3u, 4u, 6u, 8u, 9u, 11u, 12u, 13u,
            14u, 15u, 16u, 17u, 18u, 19u, 20u, 21u, 23u, 24u,
        };
        std::vector<uint32_t> zperf;
        zperf.reserve(sizeof(kPerfModes) / sizeof(kPerfModes[0]) * 2u + 2u);
        bool saw_cur_mode = false;
        for (size_t i = 0; i < sizeof(kPerfModes) / sizeof(kPerfModes[0]); ++i) {
            if (kPerfModes[i] == meta.operation_mode) {
                saw_cur_mode = true;
            }
            zperf.push_back(kPerfModes[i]);
            zperf.push_back(0u);
        }
        if (!saw_cur_mode) {
            zperf.push_back(meta.operation_mode);
            zperf.push_back(0u);
        }
        add_u32(entries, OHOS_STATUS_CAMERA_ZOOM_PERFORMANCE, zperf.data(), zperf.size());
    }
    add_u8(entries, OHOS_CONTROL_AF_MODE, &meta.af_mode, 1);
    add_u8(entries, OHOS_CONTROL_FOCUS_MODE, &focus_mode, 1);
    add_u8(entries, OHOS_CONTROL_FOCUS_STATE, &focus_state, 1);
    add_u8(entries, OHOS_CONTROL_EXPOSURE_STATE, &exp_state, 1);
    add_u8(entries, OHOS_CONTROL_AWB_MODE, &meta.awb_mode, 1);
    add_i32(entries, OHOS_STATUS_ISO_VALUE, &live_iso, 1);
    add_rational(entries, OHOS_STATUS_SENSOR_EXPOSURE_TIME, live_exp_rat, 1);
    add_u8(entries, OHOS_CONTROL_FLASH_MODE, &flash_mode, 1);
    add_u8(entries, OHOS_CONTROL_FLASH_RECOVERY_MODE, &flash_mode, 1);
    add_u8(entries, OHOS_CONTROL_FLASH_STATE, &flash_state, 1);
    add_u8(entries, OHOS_STATUS_LIGHT_STATUS, &light_status, 1);
    int32_t crop[4] = {
        static_cast<int32_t>(meta.crop_x),
        static_cast<int32_t>(meta.crop_y),
        static_cast<int32_t>(meta.crop_w),
        static_cast<int32_t>(meta.crop_h),
    };
    add_i32(entries, OHOS_CONTROL_ZOOM_CROP_REGION, crop, 4);
    uint32_t z100 = current_zoom_x100;
    if (z100 == 0u) {
        z100 = 100u;
    } else if (z100 < OhosMetadataCodec::kMinZoomRatioX100) {
        z100 = OhosMetadataCodec::kMinZoomRatioX100;
    } else if (z100 > OhosMetadataCodec::kMaxZoomRatioX100) {
        z100 = OhosMetadataCodec::kMaxZoomRatioX100;
    }
    const float zf = static_cast<float>(z100) / 100.0f;
    const uint8_t antibanding = (meta.antibanding_mode <= 3u) ? meta.antibanding_mode : 3u;
    const int32_t tof_abnormal = (meta.tof_available != 0u) ? 0 : 1;
    const uint8_t bayer_cfa = (meta.bayer_cfa_pattern <= 3u)
                                  ? meta.bayer_cfa_pattern
                                  : static_cast<uint8_t>(OHOS_BAYER_CFA_RGGB);
    const float spectrum_info[2] = {
        static_cast<float>(meta.flicker_detected_hz),
        static_cast<float>(meta.wb_kelvin > 0 ? meta.wb_kelvin : 5500),
    };
    /* Report both 0x10050001 (FLOAT) for OnResult and 0x10050005 (UINT32) for GetStatus */
    add_u8(entries, OHOS_CONTROL_AE_ANTIBANDING_MODE, &antibanding, 1);
    add_i32(entries, OHOS_STATUS_TOF_SENSOR_ABNORMAL, &tof_abnormal, 1);
    add_f32(entries, OHOS_STATUS_CAMERA_SPECTRUM_INFO, spectrum_info, 2);
    add_u8(entries, OHOS_SENSOR_INFO_COLOR_FILTER_ARRANGEMENT, &bayer_cfa, 1);
    add_f32(entries, OHOS_CONTROL_ZOOM_RATIO, &zf, 1);
    add_u32(entries, OHOS_STATUS_CAMERA_CURRENT_ZOOM_RATIO, &z100, 1);
    /* R3.3-C (#394 Issue 4B): Emit verified .115 zoom info range (0x1005000D, f32[2]) and
     * superSlowMotionStatus (0x20000026, u8[1]=0 DISABLED) to stop 30..240Hz ProcessZoomInfoChange
     * return-code-3 spam in VideoSessionForSys & SlowMotionSession. */
    const float zr_min = (zoom_range_min >= OhosMetadataCodec::kMinZoomRatio && zoom_range_min <= 10.0f)
                             ? zoom_range_min
                             : 1.0f;
    const float zr_max = (zoom_range_max >= zr_min && zoom_range_max <= OhosMetadataCodec::kMaxZoomRatio)
                             ? zoom_range_max
                             : 10.0f;
    const float zoom_info_range[2] = {zr_min, zr_max};
    const uint8_t slow_mo_state_disabled = 0u;
    const uint8_t active_phys_cam_id = (z100 < 95u) ? 2u : ((z100 >= 480u) ? 3u : 4u);
    add_f32(entries, OHOS_STATUS_CAMERA_ZOOM_INFO, zoom_info_range, 2);
    add_u8(entries, OHOS_STATUS_SLOW_MOTION_DETECTION, &slow_mo_state_disabled, 1);
    add_u8(entries, OHOS_STATUS_PREVIEW_PHYSICAL_CAMERA_ID, &active_phys_cam_id, 1);
    const uint8_t capture_mirror_off = 0u;
    add_u8(entries, OHOS_CONTROL_CAPTURE_MIRROR, &capture_mirror_off, 1);
    add_u8(entries, OHOS_CONTROL_AUTO_VIDEO_FRAME_RATE, &auto_fps_off, 1);
    add_u8(entries, OHOS_CONTROL_VIDEO_STABILIZATION_MODE, &stab_mode, 1);
    /* R4-A4: Report live Filter (0x20000001 BYTE), XMAGE (0x50000002 BYTE), and
     * ColorStyleSettingStatus (0x50000006 FLOAT[7]). NEVER emit 0x50000005 in result! */
    const uint8_t applied_filter = (meta.applied_filter_type <= 8u) ? meta.applied_filter_type : 0u;
    const uint8_t applied_xmage = (meta.applied_xmage_effect <= 3u) ? meta.applied_xmage_effect : 0u;
    add_u8(entries, OHOS_CONTROL_FILTER_TYPE, &applied_filter, 1);
    add_u8(entries, OHOS_CONTROL_COLOR_EFFECT, &applied_xmage, 1);
    if (meta.applied_color_style_valid != 0u) {
        float cs_status[7] = {0.0f, 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f};
        for (size_t ci = 0u; ci < 7u; ++ci) {
            uint32_t bits = 0u;
            memcpy(&bits, &meta.applied_color_style[ci], 4u);
            if ((bits & 0x7F800000u) != 0x7F800000u) {
                cs_status[ci] = meta.applied_color_style[ci];
            }
        }
        add_f32(entries, OHOS_STATUS_COLOR_STYLE_SETTING_STATUS, cs_status, 7);
    }
    /* Verified .130 libmetadata.z.so schema: do NOT emit 0x1002000d as FLOAT (official BYTE focusRangeTypes),
     * 0x50000005 as BYTE (official FLOAT colorStyleSetting), or 0x30010004 (out of 0x30010000..0x30010003 bounds). */
    (void)OhosMetadataCodec::EncodeEntries(entries, out);
}

} // namespace

size_t OhosMetadataCodec::ElementSize(uint32_t data_type)
{
    switch (data_type) {
    case OHOS_META_TYPE_BYTE:     return 1u;
    case OHOS_META_TYPE_INT32:    return 4u;
    case OHOS_META_TYPE_UINT32:   return 4u;
    case OHOS_META_TYPE_FLOAT:    return 4u;
    case OHOS_META_TYPE_INT64:    return 8u;
    case OHOS_META_TYPE_DOUBLE:   return 8u;
    case OHOS_META_TYPE_RATIONAL: return 8u;
    default:                      return 0u;
    }
}

bool OhosMetadataCodec::EncodeEntries(const std::vector<MetaEntry> &entries, std::vector<uint8_t> &out)
{
    out.clear();
    if (entries.size() > kMaxMetadataItemCount) {
        return false;
    }
    uint32_t data_bytes = 0u;
    size_t wire_bytes = 12u;
    for (size_t i = 0; i < entries.size(); ++i) {
        size_t esz = ElementSize(entries[i].data_type);
        /* Enforce `.115` `libmetadata.z.so` `ConvertVecToMetadata` @ 0x14d88 per-tag `count <= 48000` (0xbb80) */
        if (esz == 0u || entries[i].count > kMaxMetadataPerTagCount ||
            entries[i].raw.size() != entries[i].count * esz) {
            return false;
        }
        uint32_t aligned = (entries[i].raw.size() > 4u)
            ? static_cast<uint32_t>((entries[i].raw.size() + 7u) & ~7u)
            : 0u;
        if (aligned > kMaxMetadataDataCapacity - data_bytes) {
            return false;
        }
        data_bytes += aligned;
        wire_bytes += 16u + entries[i].raw.size();
    }
    uint32_t item_count = static_cast<uint32_t>(entries.size());
    /* Reserve generous in-memory headroom (512 items + 128 KB data, strictly <= 1,000,000 B `.115` cap)
     * so `camera_service::SetSwitchCameraInfo` / `UpdateCameraAbility` `AddCameraMetadataItem` never
     * overflows or truncates tail tags such as `OHOS_ABILITY_ZOOM_BEZIER_CURVE_POINT` (0x1005000C). */
    uint32_t item_cap = item_count + 512u;
    if (item_cap > kMaxMetadataItemCapacity) {
        item_cap = kMaxMetadataItemCapacity;
    }
    uint32_t data_cap = (data_bytes + 131072u + 7u) & ~7u;
    if (data_cap > kMaxMetadataDataCapacity) {
        if (data_bytes + 4096u <= kMaxMetadataDataCapacity) {
            data_cap = kMaxMetadataDataCapacity;
        } else {
            return false;
        }
    }

    out.reserve(wire_bytes);
    push_u32(out, item_count);
    push_u32(out, item_cap);
    push_u32(out, data_cap);

    for (uint32_t i = 0; i < item_count; ++i) {
        const MetaEntry &e = entries[i];
        push_u32(out, i);
        push_u32(out, e.tag_id);
        push_u32(out, e.data_type);
        push_u32(out, e.count);
        if (!e.raw.empty()) {
            out.insert(out.end(), e.raw.begin(), e.raw.end());
        }
    }
    return true;
}

bool OhosMetadataCodec::DecodeEntries(const std::vector<uint8_t> &blob, std::vector<MetaEntry> &out)
{
    out.clear();
    if (blob.size() < 12u) {
        return false;
    }
    size_t off = 0u;
    uint32_t item_count = 0, item_cap = 0, data_cap = 0;
    if (!read_u32(blob.data(), blob.size(), off, item_count) ||
        !read_u32(blob.data(), blob.size(), off, item_cap) ||
        !read_u32(blob.data(), blob.size(), off, data_cap)) {
        return false;
    }
    if (item_count > kMaxMetadataItemCount ||
        item_cap < item_count ||
        item_cap > kMaxMetadataItemCapacity ||
        data_cap > kMaxMetadataDataCapacity) {
        return false;
    }

    for (uint32_t i = 0; i < item_count; ++i) {
        uint32_t idx = 0, tag = 0, dtype = 0, cnt = 0;
        if (!read_u32(blob.data(), blob.size(), off, idx) ||
            !read_u32(blob.data(), blob.size(), off, tag) ||
            !read_u32(blob.data(), blob.size(), off, dtype) ||
            !read_u32(blob.data(), blob.size(), off, cnt)) {
            out.clear();
            return false;
        }
        size_t esz = ElementSize(dtype);
        if (esz == 0u || cnt > kMaxMetadataPerTagCount) {
            out.clear();
            return false;
        }
        size_t bytes = static_cast<size_t>(cnt) * esz;
        if (bytes > blob.size() - off) {
            out.clear();
            return false;
        }
        MetaEntry e;
        e.tag_id = tag;
        e.data_type = dtype;
        e.count = cnt;
        e.raw.assign(blob.data() + off, blob.data() + off + bytes);
        off += bytes;
        out.push_back(e);
    }
    return true;
}

const MetaEntry *OhosMetadataCodec::FindEntry(const std::vector<MetaEntry> &entries, uint32_t tag_id)
{
    for (size_t i = 0; i < entries.size(); ++i) {
        if (entries[i].tag_id == tag_id) {
            return &entries[i];
        }
    }
    return nullptr;
}

void OhosMetadataCodec::BuildCameraAbility(const struct dijun_cam_sensor_desc &desc, std::vector<uint8_t> &out)
{
    std::vector<MetaEntry> entries;
    entries.reserve(128u);

    /* OHOS meta position (metaToFwCameraPosition_ @ 0xdbcb4):
     *   0 = FRONT (-> FW CAMERA_POSITION_FRONT = 2)
     *   1 = BACK  (-> FW CAMERA_POSITION_BACK  = 1)
     */
    const uint8_t pos = (desc.facing == DIJUN_CAM_FACING_FRONT) ? 0u : 1u;

    /* OHOS meta cameraType (metaToFwCameraType_ in libcamera_framework.z.so):
     *   5 = UNSPECIFIED -> FW 0 (CAMERA_TYPE_DEFAULT): back main (device/0) & front main (device/1);
     *                      MUST remain DEFAULT so stock Camera.hap CameraDeviceManager matches
     *                      cameraPosition + CAMERA_TYPE_DEFAULT instead of throwing TypeError.
     *   0 = WIDE_ANGLE  -> FW 1 (CAMERA_TYPE_WIDE_ANGLE): physical wide aliases (device/4, device/5)
     *   1 = ULTRA_WIDE  -> FW 2 (CAMERA_TYPE_ULTRA_WIDE): back ultra-wide 14mm (device/2)
     *   2 = TELEPHOTO   -> FW 3 (CAMERA_TYPE_TELEPHOTO):  back periscope 120mm (device/3)
     */
    uint8_t cam_type = OHOS_META_CAMERA_TYPE_UNSPECIFIED;
    int32_t eq_focal_mm = 24;
    float phys_size[2] = {7.3f, 5.5f};
    float zoom_range[2] = {1.0f, 10.0f};
    if (desc.sensor_id == 0u) {
        cam_type = OHOS_META_CAMERA_TYPE_UNSPECIFIED; /* -> FW 0 (CAMERA_TYPE_DEFAULT, logical triple-cam) */
        eq_focal_mm = 24;
        phys_size[0] = 7.3f;
        phys_size[1] = 5.5f;
        zoom_range[0] = 0.5f;
        zoom_range[1] = OhosMetadataCodec::kMaxZoomRatio; /* 120.0x logical SAT zoom */
    } else if (desc.sensor_id == 4u) {
        cam_type = OHOS_META_CAMERA_TYPE_WIDE_ANGLE; /* -> FW 1 (WIDE_ANGLE physical) */
        eq_focal_mm = 24;
        phys_size[0] = 7.3f;
        phys_size[1] = 5.5f;
        zoom_range[0] = 1.0f;
        zoom_range[1] = 10.0f;
    } else if (desc.sensor_id == 5u) {
        /* W42-CAM: Front physical WIDE_ANGLE alias (device/5 -> ov32b) required by
         * `CameraManagerNapi::GetCameraDevices(FRONT, [WIDE_ANGLE, ...], BUILT_IN)` */
        cam_type = OHOS_META_CAMERA_TYPE_WIDE_ANGLE; /* -> FW 1 (WIDE_ANGLE physical) */
        eq_focal_mm = 26;
        phys_size[0] = 4.6f;
        phys_size[1] = 3.5f;
        zoom_range[0] = 1.0f;
        zoom_range[1] = 2.0f;
    } else if (desc.sensor_id == 1u || desc.facing == DIJUN_CAM_FACING_FRONT) {
        cam_type = OHOS_META_CAMERA_TYPE_UNSPECIFIED; /* -> FW 0 (CAMERA_TYPE_DEFAULT, front) */
        eq_focal_mm = 26;
        phys_size[0] = 4.6f;
        phys_size[1] = 3.5f;
        zoom_range[0] = 1.0f;
        zoom_range[1] = 2.0f;
    } else if (desc.sensor_id == 2u) {
        cam_type = OHOS_META_CAMERA_TYPE_ULTRA_WIDE; /* -> FW 2 (ULTRA_WIDE) */
        eq_focal_mm = 14;
        phys_size[0] = 5.6f;
        phys_size[1] = 4.2f;
        zoom_range[0] = 0.5f;
        zoom_range[1] = 2.0f;
    } else if (desc.sensor_id == 3u) {
        cam_type = OHOS_META_CAMERA_TYPE_TELEPHOTO; /* -> FW 3 (TELEPHOTO 5x periscope) */
        eq_focal_mm = 120;
        phys_size[0] = 5.8f;
        phys_size[1] = 4.3f;
        zoom_range[0] = 1.0f;
        zoom_range[1] = 24.0f; /* 5x optical * 24x = 120.0x global zoom */
    }

    const uint8_t conn_type = 0u; /* built-in */
    const uint8_t flash = desc.flash_available;
    const uint8_t flash_adjust = (flash != 0u) ? 1u : 0u;
    const uint8_t is_retractable = 1u; /* Tag 0x00000007 = OHOS_ABILITY_PRELAUNCH_AVAILABLE (1=supported) */
    const uint8_t foldscreen_type = 0u;
    const int32_t variable_orientation = 0;
    /* R3-I: 21 active `.115` `g_metaToFwSupportedMode_` (@ 0xdbb6c) OperationModes,
     * including `HIGH_FRAME_RATE(13)` activated by `CaptureSession::AdaptOutputVideoHighFrameRate`
     * (@ 0x239014) on 120/240fps SLOW-MO sessions. `SCAN(7)` remains deferred. */
    const uint8_t modes[] = {
        0u, 1u, 2u, 3u, 4u, 6u, 8u, 9u, 11u, 12u, 13u,
        14u, 15u, 16u, 17u, 18u, 19u, 20u, 21u, 23u, 24u,
    };
    /* Mode-indexed ability tables cover dense 0..24 so BOTH SceneMode(0..19) and OperationMode(0..24) parsers hit! */
    constexpr int32_t kMaxModeId = 24;

    const uint8_t ae_modes[] = {0u, 1u, 2u};
    const uint8_t exposure_modes[] = {0u, 1u, 2u, 3u}; /* LOCKED=0, AUTO=1, CONT_AUTO=2, MANUAL=3 */
    const uint8_t metering_modes[] = {0u, 1u, 2u, 3u}; /* SPOT=0, CENTER=1, MATRIX=2, OVERALL=3 */
    const uint8_t af_modes[] = {0u, 1u, 2u, 3u};
    const uint8_t awb_avail_modes[] = {0u, 1u, 2u, 3u, 4u, 5u, 6u}; /* 5=MANUAL */

    /* Post-With 256B DMA row-stride fixed end-to-end, front ov32b (cam=1/5) unlocks
     * 1080p@[30,60] & 4K (3840x2160)@[30,60] EIS video while keeping 8K=0 & DNG/RAW=0;
     * Rear sensors (cam=0/2/3/4) expose 8K@[24,30], 4K60 stabilized video, 10-bit P010 HDR Vivid, and Bayer DNG. */
    const bool is_front = (desc.sensor_id == 1u || desc.sensor_id == 5u || desc.facing == DIJUN_CAM_FACING_FRONT);
    const bool is_uw = (desc.sensor_id == 2u);
    const int32_t fps_ranges_rear[] = {
        15, 30, 24, 24, 30, 30, 15, 60, 30, 60, 60, 60,
        30, 120, 120, 120, 30, 240, 60, 240, 120, 240, 240, 240,
    };
    const int32_t fps_ranges_front[] = {
        15, 30, 30, 30, 15, 60, 30, 60, 60, 60, 30, 120, 120, 120,
    };
    const int32_t *fps_ranges_ptr = is_front ? fps_ranges_front : fps_ranges_rear;
    const size_t fps_ranges_cnt = is_front
        ? (sizeof(fps_ranges_front) / sizeof(fps_ranges_front[0]))
        : (sizeof(fps_ranges_rear) / sizeof(fps_ranges_rear[0]));
    const int32_t orient = desc.orientation;
    const int32_t aw = (desc.active_width > 0u) ? static_cast<int32_t>(desc.active_width) : 4096;
    const int32_t ah = (desc.active_height > 0u) ? static_cast<int32_t>(desc.active_height) : 3072;
    const int32_t pw = (desc.preview_width > 0u) ? static_cast<int32_t>(desc.preview_width) : 1920;
    const int32_t ph = (desc.preview_height > 0u) ? static_cast<int32_t>(desc.preview_height) : 1080;

    const int32_t active_arr[4] = {0, 0, aw, ah};
    const int32_t pixel_arr[2] = {aw, ah};

    const float lens_distortion[5] = {0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    const float fx = static_cast<float>(aw) * (static_cast<float>(eq_focal_mm) / 36.0f);
    const float fy = fx;
    const float cx = static_cast<float>(aw) * 0.5f;
    const float cy = static_cast<float>(ah) * 0.5f;
    const float lens_intrinsic[5] = {fx, fy, cx, cy, 0.0f};

    std::vector<int32_t> stream_cfgs;
    stream_cfgs.reserve(320u);
    struct ResPair {
        int32_t w;
        int32_t h;
    };
    const ResPair kPreviewRes[] = {
        {pw, ph}, {2400, 1080}, {2336, 1080}, {1920, 1440}, {1920, 1080}, {1440, 1440}, {1440, 1080}, {1280, 720}, {1088, 1088}, {640, 480},
    };
    const ResPair kVideoResRear[] = {
        {7680, 4320}, {3840, 2160}, {2720, 1536}, {2400, 1080}, {2336, 1080}, {1920, 1080}, {1280, 720}, {640, 480},
    };
    const ResPair kVideoResFront[] = {
        {3840, 2160}, {2400, 1080}, {2336, 1080}, {1920, 1080}, {1440, 1080}, {1280, 720}, {640, 480},
    };
    const ResPair *vid_res_ptr = is_front ? kVideoResFront : kVideoResRear;
    const size_t vid_res_cnt = is_front
        ? (sizeof(kVideoResFront) / sizeof(kVideoResFront[0]))
        : (sizeof(kVideoResRear) / sizeof(kVideoResRear[0]));
    const ResPair kPhotoResRear[] = {
        {8192, 6144}, {8192, 3072}, {4160, 3120}, {4096, 3072}, {aw, ah},
        {4160, 1928}, {4096, 2304}, {4096, 1888}, {4080, 3072}, {3840, 2160},
        {3264, 2448}, {3072, 3072}, {2336, 1080}, {1920, 1080}, {1440, 1080},
        {1280, 720},  {640, 480},
    };
    const ResPair kRawResRear[] = {
        {8192, 6144}, {4096, 3072}, {aw, ah}, {4160, 1928}, {3072, 3072},
    };
    const ResPair kPhotoResFront[] = {
        {6528, 4896}, {4576, 2576}, {4592, 2128}, {4160, 3120}, {3840, 2160},
        {3440, 3440}, {3120, 3120}, {aw, ah}, {4160, 1928}, {3264, 2448},
        {2448, 2448}, {2336, 1080}, {1920, 1080}, {1440, 1080}, {1280, 720},
        {640, 480},
    };
    const ResPair *photo_res_ptr = is_front ? kPhotoResFront : kPhotoResRear;
    const size_t photo_res_cnt = is_front
        ? (sizeof(kPhotoResFront) / sizeof(kPhotoResFront[0]))
        : (sizeof(kPhotoResRear) / sizeof(kPhotoResRear[0]));

    /* b000038 Track-B P0-2 Phase 1: unify video modes on SDR 8-bit YUV_420_SP until
     * 0x8004 + 10-bit P010 HDR Vivid is silicon-verified end-to-end. */
    const bool enable_hdr_vivid_p010 = false;
    for (const auto &r : kPreviewRes) {
        append_stream_cfg_unique(stream_cfgs, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, r.w, r.h);
        append_stream_cfg_unique(stream_cfgs, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, r.w, r.h);
        if (enable_hdr_vivid_p010 && !is_front && r.w <= 3840) {
            append_stream_cfg_unique(stream_cfgs, OHOS_META_CAMERA_FORMAT_YCBCR_P010, r.w, r.h);
        }
    }
    for (size_t vi = 0u; vi < vid_res_cnt; ++vi) {
        append_stream_cfg_unique(stream_cfgs, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, vid_res_ptr[vi].w, vid_res_ptr[vi].h);
        append_stream_cfg_unique(stream_cfgs, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, vid_res_ptr[vi].w, vid_res_ptr[vi].h);
        if (enable_hdr_vivid_p010 && !is_front && vid_res_ptr[vi].w <= 3840) {
            append_stream_cfg_unique(stream_cfgs, OHOS_META_CAMERA_FORMAT_YCBCR_P010, vid_res_ptr[vi].w, vid_res_ptr[vi].h);
        }
    }
    for (size_t pi = 0u; pi < photo_res_cnt; ++pi) {
        append_stream_cfg_unique(stream_cfgs, OHOS_META_CAMERA_FORMAT_JPEG, photo_res_ptr[pi].w, photo_res_ptr[pi].h);
    }
    if (!is_front && (desc.sensor_id == 0u || desc.sensor_id == 2u)) {
        append_stream_cfg_unique(stream_cfgs, OHOS_META_CAMERA_FORMAT_JPEG, 8160, 6144);
    }
    if (!is_front) {
        for (const auto &rr : kRawResRear) {
            append_stream_cfg_unique(stream_cfgs, OHOS_META_CAMERA_FORMAT_DNG, rr.w, rr.h);
        }
        if (desc.sensor_id == 0u || desc.sensor_id == 2u) {
            append_stream_cfg_unique(stream_cfgs, OHOS_META_CAMERA_FORMAT_DNG, 8160, 6144);
        }
    }

    /* MOD05 Closure Zero-Downgrade Mirror Builder (`< 58,000 B` & `count <= 48,000`):
     *   Emits BOTH `0x30000002` (`streamExtendConfigurations`, 3-level `-1` sentinels) AND
     *   `0x2000003e` (`availableProfileLevel`, 4-level `-1` sentinels with `specId=0`) from the exact
     *   same per-mode profile table so `.115` `isSupportSpecSearch_` (`CaptureSession+0x7c8`) becomes 1
     *   (fixing `NightSession::GetSupportedNightSubModeTypes` `{143} spec search not support` ->
     *   `Operation not allowed`) while preserving 100% legacy compatibility and zero mode regressions.
     *   Sentinel contract verified from `.115` `libcamera_framework.z.so`:
     *     - `GetModeInfo`   (0x15d914): 4x `-1` ends mode; calls `GetSpecInfo(modeStart+1, i+2)`
     *     - `GetSpecInfo`   (0x15da14): 3x `-1` ends spec; calls `GetStreamInfo(specStart+1, j-1)`
     *     - `GetStreamInfo` (0x15de40): 2x `-1` ends stream; calls `GetDetailInfo(streamStart+1, k-1)`
     *     - `GetDetailInfo` (0x15e294): 1x `-1` ends detail; ALWAYS >=6 payload ints (prevents `abort()`)
     *   Also fixes rear `SLOW_MOTION(6)` missing `3840x2160@[30,60]` / `2336x1080@[30,60]` / `2400x1080@[30,60]`
     *   and `TIME-LAPSE(19)` JPEG snapshot sizes (`3840x2160`, `2336x1080`, `1280x720`). */
    std::vector<int32_t> extend_cfgs;
    extend_cfgs.reserve(6400u);
    std::vector<int32_t> profile_levels;
    profile_levels.reserve(6464u);
    auto append_ext_unique = [](std::vector<int32_t> &vec, size_t block_start,
                                int32_t fmt, int32_t w, int32_t h,
                                int32_t min_fps, int32_t max_fps) {
        if (w <= 0 || h <= 0 || min_fps < 0 || max_fps < min_fps) {
            return;
        }
        for (size_t i = block_start; i + 6u < vec.size(); i += 7u) {
            if (vec[i] == fmt && vec[i + 1u] == w && vec[i + 2u] == h &&
                vec[i + 4u] == min_fps && vec[i + 5u] == max_fps) {
                return;
            }
        }
        vec.push_back(fmt);
        vec.push_back(w);
        vec.push_back(h);
        vec.push_back(0);
        vec.push_back(min_fps);
        vec.push_back(max_fps);
        vec.push_back(-1);
    };
    struct FpsPair {
        int32_t min_fps;
        int32_t max_fps;
    };
    const FpsPair kVideoFpsRearCore[] = {
        {15, 30}, {24, 24}, {30, 30}, {15, 60}, {30, 60}, {60, 60},
    };
    const FpsPair kVideoFpsRearStd[] = {
        {15, 60}, {30, 30}, {60, 60},
    };
    const FpsPair kVideoFps30Only[] = {
        {15, 30}, {30, 30},
    };
    const FpsPair kVideoFpsCinema[] = {
        {24, 24}, {30, 30},
    };
    const FpsPair kVideoFps8kRear[] = {
        {24, 24}, {30, 30},
    };
    const FpsPair kVideoFpsCompact60[] = {
        {15, 60},
    };
    const FpsPair kVideoFpsCompact30[] = {
        {15, 30},
    };
    /* R3.1-F1 (#10-C): Eliminate `{30, 60}` from SLOW_MOTION(6) and HIGH_FRAME_RATE(13) profiles
     * (`SlowMotionUtil: is error case:[30,60]`). VIDEO(2) keeps `{30, 60}` via kVideoFpsRearCore /
     * kVideoFpsFrontStd, while mode 6 & 13 `<=1080p` emit legal HFR ranges only and `>1080p`
     * ratio sizes emit discrete `{30, 30}` / `{60, 60}`. */
    const FpsPair kVideoFpsSlowMoStd[] = {
        {15, 30}, {30, 30}, {60, 60},
    };
    const FpsPair kVideoFpsSlowMoRatio13[] = {
        {30, 30}, {60, 60},
    };
    const FpsPair kVideoFpsSlowMoRearHfrFull[] = {
        {30, 120}, {120, 120}, {30, 240}, {60, 240}, {120, 240}, {240, 240},
    };
    const FpsPair kVideoFpsSlowMoFrontHfr[] = {
        {30, 120}, {120, 120},
    };
    const FpsPair kVideoFpsFrontStd[] = {
        {15, 30}, {30, 30}, {30, 60}, {60, 60},
    };
    const ResPair kPreviewNv12CompatRes[] = {
        {2400, 1080}, {2336, 1080}, {1920, 1080}, {1440, 1080}, {1280, 720},
    };
    const ResPair kVideoPreviewP010Res[] = {
        {2400, 1080}, {2336, 1080}, {1920, 1080}, {1280, 720},
    };
    const ResPair kVideoResCore[] = {
        {7680, 4320}, {3840, 2160}, {2336, 1080}, {1920, 1080}, {1280, 720},
    };
    const ResPair kVideoResSlowMoRear[] = {
        {3840, 2160}, {2400, 1080}, {2336, 1080}, {1920, 1080}, {1280, 720}, {640, 480},
    };
    const ResPair kVideoResSlowMoFront[] = {
        {3840, 2160}, {2336, 1080}, {1920, 1080}, {1280, 720},
    };
    const ResPair kPhotoResRearStd[] = {
        {4096, 3072}, {aw, ah}, {4160, 1928}, {3072, 3072}, {1920, 1080},
    };
    const ResPair kPhotoResRearVidSnap[] = {
        {4096, 2304}, {4160, 1928}, {4096, 1888}, {3840, 2160}, {3072, 3072},
        {2336, 1080}, {1920, 1080}, {1280, 720},
    };
    const ResPair kPhotoResFrontStd[] = {
        {3264, 2448}, {2448, 2448}, {4160, 1928}, {aw, ah}, {1920, 1080}, {1440, 1080}, {640, 480},
    };
    const ResPair kPhotoResFrontVidSnap[] = {
        {4576, 2576}, {4592, 2128}, {3440, 3440}, {3840, 2160}, {2336, 1080},
        {1920, 1080}, {1280, 720},
    };
    /* b000027 Track-2 rear video cyan-green tint fix (b000026 R:G:B = 0.76:0.93:1.00):
     * Only advertise OHOS_META_CAMERA_FORMAT_YCBCR_P010 (6 -> FW 2001 -> Surface fmt 35 ->
     * DRM_FORMAT_P010 true YCbCr UV order) in .130 extended/profile-level video matrices.
     * Advertising YCRCB_P010 (7 -> FW 2002 -> Surface fmt 36) caused Camera.hap to pick fmt 36,
     * where dijun_buffer_producer_ipc swapped U/V into VU while dijun_drm mapped fmt 36 to
     * DRM_FORMAT_P016 (YCbCr UV), flipping Cr/Cb and producing a cyan-green cast. */
    const int32_t kP010Fmts[] = {
        OHOS_META_CAMERA_FORMAT_YCBCR_P010,
    };

    for (size_t mi = 0u; mi < sizeof(modes) / sizeof(modes[0]); ++mi) {
        const int32_t mode_val = static_cast<int32_t>(modes[mi]);
        const bool is_core_mode =
            (mode_val == static_cast<int32_t>(OHOS_OP_MODE_NORMAL) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_CAPTURE) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_VIDEO));
        const bool is_hfr_mode = (mode_val == static_cast<int32_t>(OHOS_OP_MODE_HIGH_FRAME_RATE));
        const bool is_slowmo_mode = (mode_val == static_cast<int32_t>(OHOS_OP_MODE_SLOW_MOTION));
        const bool mode_has_video =
            (is_core_mode ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_PORTRAIT) ||
             is_slowmo_mode ||
             is_hfr_mode ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_VIDEO_MACRO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_VIDEO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_TIMELAPSE_PHOTO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_APERTURE_VIDEO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_CINEMA_VIDEO));
        const bool mode_has_hdr_p010 =
            enable_hdr_vivid_p010 &&
            (!is_front) &&
            (is_core_mode ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_VIDEO_MACRO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_VIDEO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_TIMELAPSE_PHOTO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_APERTURE_VIDEO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_CINEMA_VIDEO));
        const bool mode_has_8k =
            (!is_front) && (desc.sensor_id != 2u) &&
            (mode_val == static_cast<int32_t>(OHOS_OP_MODE_NORMAL) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_VIDEO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_VIDEO));
        const bool mode_has_dng =
            (!is_front) &&
            (mode_val == static_cast<int32_t>(OHOS_OP_MODE_NORMAL) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_CAPTURE) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_PHOTO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_HIGH_RES_PHOTO));
        const bool mode_has_high_res_photo =
            (mode_val == static_cast<int32_t>(OHOS_OP_MODE_NORMAL) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_CAPTURE) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_PHOTO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_HIGH_RES_PHOTO));
        const bool mode_has_stitch_photo =
            (!is_front) &&
            (mode_val == static_cast<int32_t>(OHOS_OP_MODE_NORMAL) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_CAPTURE) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_PANORAMA_PHOTO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_STITCHING_PHOTO));
        const bool mode_has_vidsnap_photo =
            (is_core_mode ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_TIMELAPSE_PHOTO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_VIDEO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_VIDEO_MACRO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_APERTURE_VIDEO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_CINEMA_VIDEO) ||
             mode_val == static_cast<int32_t>(OHOS_OP_MODE_SLOW_MOTION));

        std::vector<int32_t> mode_streams;
        mode_streams.reserve(384u);

        mode_streams.push_back(0); /* OutputCapStreamType::PREVIEW */
        size_t blk = mode_streams.size();
        for (const auto &r : kPreviewRes) {
            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, r.w, r.h, 15, 30);
        }
        if (is_slowmo_mode || is_hfr_mode) {
            /* Symmetric full-coverage NV21(meta=3->FW 1003) + NV12(meta=4->FW 1004) preview matrix for
             * SLOW_MOTION(6) and HIGH_FRAME_RATE(13): literal 30/60/120/240fps without `{30, 60}`
             * (front ov32b strictly <=120fps, >1080p aspect ratios strictly <=60fps). */
            const ResPair kHfrPrevSizes[] = {{1920, 1080}, {1280, 720}};
            for (const auto &hr : kHfrPrevSizes) {
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, hr.w, hr.h, 30, 30);
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, hr.w, hr.h, 60, 60);
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, hr.w, hr.h, 120, 120);
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, hr.w, hr.h, 30, 30);
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, hr.w, hr.h, 60, 60);
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, hr.w, hr.h, 120, 120);
                if (!is_front) {
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, hr.w, hr.h, 120, 240);
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, hr.w, hr.h, 240, 240);
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, hr.w, hr.h, 120, 240);
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, hr.w, hr.h, 240, 240);
                }
            }
            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, 2336, 1080, 30, 30);
            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, 2336, 1080, 60, 60);
            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, 2400, 1080, 30, 30);
            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, 2400, 1080, 60, 60);
            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, 2336, 1080, 30, 30);
            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, 2336, 1080, 60, 60);
            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, 2400, 1080, 30, 30);
            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, 2400, 1080, 60, 60);
        } else if (is_core_mode) {
            for (const auto &r : kPreviewNv12CompatRes) {
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, r.w, r.h, 15, 30);
            }
        }
        if (mode_has_hdr_p010) {
            for (const auto &r : kVideoPreviewP010Res) {
                for (int32_t pfmt : kP010Fmts) {
                    append_ext_unique(mode_streams, blk, pfmt, r.w, r.h, 15, 30);
                }
            }
        }
        mode_streams.push_back(-1); /* end of PREVIEW (2x -1 with last detail) */

        if (mode_has_video) {
            mode_streams.push_back(1); /* OutputCapStreamType::VIDEO_STREAM */
            blk = mode_streams.size();
            if (is_hfr_mode) {
                /* HIGH_FRAME_RATE(13): merged into VIDEO(2) by `.115` `ParseProfileLevel` (@ 0x18c6e4).
                 * Rear <=1080p emits full literal NV21+NV12 HFR pairs up to 240fps; front ov32b strictly <=120fps;
                 * >1080p aspect ratios (`3840x2160`, `2400x1080`, `2336x1080`) stay strictly <=60fps. */
                const ResPair kHfrSizes[] = {{1920, 1080}, {1280, 720}};
                const ResPair kRatioSizes[] = {{3840, 2160}, {2400, 1080}, {2336, 1080}};
                if (!is_front) {
                    for (const auto &hr : kHfrSizes) {
                        for (const auto &hfp : kVideoFpsSlowMoRearHfrFull) {
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                              hr.w, hr.h, hfp.min_fps, hfp.max_fps);
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                              hr.w, hr.h, hfp.min_fps, hfp.max_fps);
                        }
                    }
                    for (const auto &rr : kRatioSizes) {
                        for (const auto &rfp : kVideoFpsSlowMoRatio13) {
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                              rr.w, rr.h, rfp.min_fps, rfp.max_fps);
                        }
                        if (rr.w < 3840) {
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                              rr.w, rr.h, 30, 30);
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                              rr.w, rr.h, 60, 60);
                        }
                    }
                } else {
                    for (const auto &hr : kHfrSizes) {
                        for (const auto &hfp : kVideoFpsSlowMoFrontHfr) {
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                              hr.w, hr.h, hfp.min_fps, hfp.max_fps);
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                              hr.w, hr.h, hfp.min_fps, hfp.max_fps);
                        }
                    }
                    for (const auto &rr : kRatioSizes) {
                        for (const auto &rfp : kVideoFpsSlowMoStd) {
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                              rr.w, rr.h, rfp.min_fps, rfp.max_fps);
                        }
                        if (rr.w < 3840) {
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                              rr.w, rr.h, 30, 30);
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                              rr.w, rr.h, 60, 60);
                        }
                    }
                }
            } else if (is_slowmo_mode) {
                if (!is_front) {
                    for (const auto &r : kVideoResSlowMoRear) {
                        if (r.w == 640 && r.h == 480) {
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, r.w, r.h, 15, 30);
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, r.w, r.h, 30, 30);
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP, r.w, r.h, 60, 60);
                            continue;
                        }
                        if ((r.w == 1920 && r.h == 1080) || (r.w == 1280 && r.h == 720)) {
                            for (const auto &hfp : kVideoFpsSlowMoRearHfrFull) {
                                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                                  r.w, r.h, hfp.min_fps, hfp.max_fps);
                                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                                  r.w, r.h, hfp.min_fps, hfp.max_fps);
                            }
                            continue;
                        }
                        for (const auto &sfp : kVideoFpsSlowMoStd) {
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                              r.w, r.h, sfp.min_fps, sfp.max_fps);
                        }
                        if (r.w == 2400 || r.w == 2336) {
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                              r.w, r.h, 30, 30);
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                              r.w, r.h, 60, 60);
                        }
                    }
                } else {
                    for (const auto &r : kVideoResSlowMoFront) {
                        if (r.w <= 1920 && r.h <= 1080) {
                            for (const auto &hfp : kVideoFpsSlowMoFrontHfr) {
                                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                                  r.w, r.h, hfp.min_fps, hfp.max_fps);
                                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                                  r.w, r.h, hfp.min_fps, hfp.max_fps);
                            }
                        } else {
                            for (const auto &sfp : kVideoFpsSlowMoStd) {
                                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                                  r.w, r.h, sfp.min_fps, sfp.max_fps);
                            }
                            if (r.w < 3840) {
                                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                                  r.w, r.h, 30, 30);
                                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                                  r.w, r.h, 60, 60);
                            }
                        }
                    }
                    for (const auto &sfp : kVideoFpsSlowMoStd) {
                        append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                          2400, 1080, sfp.min_fps, sfp.max_fps);
                    }
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, 2400, 1080, 30, 30);
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP, 2400, 1080, 60, 60);
                }
            } else {
                const bool is_30_only =
                    (mode_val == static_cast<int32_t>(OHOS_OP_MODE_TIMELAPSE_PHOTO) ||
                     mode_val == static_cast<int32_t>(OHOS_OP_MODE_APERTURE_VIDEO) ||
                     mode_val == static_cast<int32_t>(OHOS_OP_MODE_PORTRAIT));
                const bool is_cinema = (mode_val == static_cast<int32_t>(OHOS_OP_MODE_CINEMA_VIDEO));
                const bool is_capture_photo = (mode_val == static_cast<int32_t>(OHOS_OP_MODE_CAPTURE));
                const bool is_primary_vid =
                    (mode_val == static_cast<int32_t>(OHOS_OP_MODE_NORMAL) ||
                     mode_val == static_cast<int32_t>(OHOS_OP_MODE_VIDEO));
                const FpsPair *cur_fps_ptr = nullptr;
                size_t cur_fps_cnt = 0u;
                if (is_30_only) {
                    cur_fps_ptr = kVideoFps30Only;
                    cur_fps_cnt = sizeof(kVideoFps30Only) / sizeof(kVideoFps30Only[0]);
                } else if (is_cinema) {
                    cur_fps_ptr = kVideoFpsCinema;
                    cur_fps_cnt = sizeof(kVideoFpsCinema) / sizeof(kVideoFpsCinema[0]);
                } else if (is_front) {
                    cur_fps_ptr = kVideoFpsFrontStd;
                    cur_fps_cnt = sizeof(kVideoFpsFrontStd) / sizeof(kVideoFpsFrontStd[0]);
                } else if (is_capture_photo) {
                    /* Interval-inclusion exact coverage ([15,60] covers 15..60 incl. 30 & 60 per `.115`
                     * IsMatchVideoProfiles @ 0x1cd1e8) keeps all photo-mode video formats intact while
                     * preserving healthy headroom below kCameraAbilitySoftBudgetBytes (58,000 B). */
                    cur_fps_ptr = kVideoFpsCompact60;
                    cur_fps_cnt = sizeof(kVideoFpsCompact60) / sizeof(kVideoFpsCompact60[0]);
                } else if (is_primary_vid) {
                    cur_fps_ptr = kVideoFpsRearCore;
                    cur_fps_cnt = sizeof(kVideoFpsRearCore) / sizeof(kVideoFpsRearCore[0]);
                } else {
                    cur_fps_ptr = kVideoFpsRearStd;
                    cur_fps_cnt = sizeof(kVideoFpsRearStd) / sizeof(kVideoFpsRearStd[0]);
                }
                for (const auto &vr : kVideoResCore) {
                    const bool is_8k_res = (vr.w >= 7680);
                    if (is_8k_res && !mode_has_8k) {
                        continue;
                    }
                    const bool allow_4k120_here =
                        (!is_front && !is_uw && vr.w == 3840 && vr.h == 2160 &&
                         (is_primary_vid || mode_val == static_cast<int32_t>(OHOS_OP_MODE_PROFESSIONAL_VIDEO)));
                    const FpsPair *rfps = is_8k_res ? kVideoFps8kRear : cur_fps_ptr;
                    const size_t rcnt = is_8k_res
                        ? (sizeof(kVideoFps8kRear) / sizeof(kVideoFps8kRear[0]))
                        : cur_fps_cnt;
                    for (size_t fpi = 0u; fpi < rcnt; ++fpi) {
                        append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                          vr.w, vr.h, rfps[fpi].min_fps, rfps[fpi].max_fps);
                    }
                    if (allow_4k120_here) {
                        /* Wave C3 P1-1: Rear Main OVX9100 & 5x Tele IMX858 support unlimited 4K@120;
                         * UW S5KJN1 (sid=2) & Front OV32B strictly avoid 4K@120. */
                        append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                          vr.w, vr.h, 30, 120);
                        append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                          vr.w, vr.h, 120, 120);
                    }
                    if (is_primary_vid) {
                        const FpsPair *nv12_fps = is_8k_res ? kVideoFps8kRear
                            : (is_front ? kVideoFpsFrontStd : kVideoFpsRearCore);
                        const size_t nv12_cnt = is_8k_res
                            ? (sizeof(kVideoFps8kRear) / sizeof(kVideoFps8kRear[0]))
                            : (is_front
                                   ? (sizeof(kVideoFpsFrontStd) / sizeof(kVideoFpsFrontStd[0]))
                                   : (sizeof(kVideoFpsRearCore) / sizeof(kVideoFpsRearCore[0])));
                        for (size_t fpi = 0u; fpi < nv12_cnt; ++fpi) {
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                              vr.w, vr.h, nv12_fps[fpi].min_fps, nv12_fps[fpi].max_fps);
                        }
                        if (allow_4k120_here) {
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                              vr.w, vr.h, 30, 120);
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                              vr.w, vr.h, 120, 120);
                        }
                    }
                    if (mode_has_hdr_p010 && !is_8k_res) {
                        /* Keep full literal P010 tuples on VIDEO(2) & CINEMA(24); secondary modes use
                         * zero-downgrade interval-inclusion ranges ({15,30}/{15,60}) matching `.115`
                         * IsMatchVideoProfiles (@ 0x1cd1e8) & canSetFrameRateRange (@ 0x216234). */
                        const bool is_video_mode = (mode_val == static_cast<int32_t>(OHOS_OP_MODE_VIDEO));
                        const FpsPair *pfps = is_video_mode ? kVideoFpsRearStd
                                            : (is_cinema ? cur_fps_ptr
                                            : (is_30_only ? kVideoFpsCompact30 : kVideoFpsCompact60));
                        const size_t pcnt = is_video_mode ? (sizeof(kVideoFpsRearStd) / sizeof(kVideoFpsRearStd[0]))
                                          : (is_cinema ? cur_fps_cnt : 1u);
                        for (int32_t pfmt : kP010Fmts) {
                            for (size_t fpi = 0u; fpi < pcnt; ++fpi) {
                                append_ext_unique(mode_streams, blk, pfmt,
                                                  vr.w, vr.h, pfps[fpi].min_fps, pfps[fpi].max_fps);
                            }
                            if (is_primary_vid) {
                                append_ext_unique(mode_streams, blk, pfmt, vr.w, vr.h, 24, 24);
                                if (is_video_mode) {
                                    append_ext_unique(mode_streams, blk, pfmt, vr.w, vr.h, 15, 30);
                                }
                            }
                        }
                    }
                }
                if (is_primary_vid) {
                    const ResPair kExtraVidRes[] = {{2400, 1080}, {640, 480}};
                    const FpsPair *ex_fps = is_front ? kVideoFpsFrontStd : kVideoFpsRearCore;
                    const size_t ex_cnt = is_front
                        ? (sizeof(kVideoFpsFrontStd) / sizeof(kVideoFpsFrontStd[0]))
                        : (sizeof(kVideoFpsRearCore) / sizeof(kVideoFpsRearCore[0]));
                    for (const auto &er : kExtraVidRes) {
                        for (size_t fpi = 0u; fpi < ex_cnt; ++fpi) {
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCRCB_420_SP,
                                              er.w, er.h, ex_fps[fpi].min_fps, ex_fps[fpi].max_fps);
                            append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_YCBCR_420_SP,
                                              er.w, er.h, ex_fps[fpi].min_fps, ex_fps[fpi].max_fps);
                        }
                        if (mode_has_hdr_p010 && er.w == 2400) {
                            const bool is_video_mode = (mode_val == static_cast<int32_t>(OHOS_OP_MODE_VIDEO));
                            for (int32_t pfmt : kP010Fmts) {
                                append_ext_unique(mode_streams, blk, pfmt, er.w, er.h, 15, 30);
                                append_ext_unique(mode_streams, blk, pfmt, er.w, er.h, 24, 24);
                                append_ext_unique(mode_streams, blk, pfmt, er.w, er.h, 30, 30);
                                append_ext_unique(mode_streams, blk, pfmt, er.w, er.h, 60, 60);
                                if (is_video_mode) {
                                    append_ext_unique(mode_streams, blk, pfmt, er.w, er.h, 15, 60);
                                    append_ext_unique(mode_streams, blk, pfmt, er.w, er.h, 30, 60);
                                }
                            }
                        }
                    }
                }
            }
            mode_streams.push_back(-1); /* end of VIDEO_STREAM (2x -1 with last detail) */
        }

        mode_streams.push_back(2); /* OutputCapStreamType::STILL_CAPTURE */
        blk = mode_streams.size();
        if (is_hfr_mode) {
            /* Full video snapshot JPEG sizes for HIGH_FRAME_RATE(13) matching VIDEO(2) snapshots */
            if (!is_front) {
                for (const auto &pr : kPhotoResRearVidSnap) {
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_JPEG, pr.w, pr.h, 0, 0);
                }
            } else {
                for (const auto &pr : kPhotoResFrontVidSnap) {
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_JPEG, pr.w, pr.h, 0, 0);
                }
            }
        } else if (!is_front) {
            for (const auto &pr : kPhotoResRearStd) {
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_JPEG, pr.w, pr.h, 0, 0);
            }
            if (is_core_mode) {
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_JPEG, 1440, 1080, 0, 0);
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_JPEG, 640, 480, 0, 0);
            }
            if (mode_has_vidsnap_photo) {
                for (const auto &pr : kPhotoResRearVidSnap) {
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_JPEG, pr.w, pr.h, 0, 0);
                }
            }
            if (mode_has_high_res_photo) {
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_JPEG, 8192, 6144, 0, 0);
                if (desc.sensor_id == 0u || desc.sensor_id == 2u) {
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_JPEG, 8160, 6144, 0, 0);
                }
            }
            if (mode_has_stitch_photo) {
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_JPEG, 8192, 3072, 0, 0);
            }
            if (mode_has_dng) {
                for (const auto &rr : kRawResRear) {
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_DNG, rr.w, rr.h, 0, 0);
                }
                if (desc.sensor_id == 0u || desc.sensor_id == 2u) {
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_DNG, 8160, 6144, 0, 0);
                }
            }
        } else {
            for (const auto &pr : kPhotoResFrontStd) {
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_JPEG, pr.w, pr.h, 0, 0);
            }
            if (mode_has_vidsnap_photo) {
                for (const auto &pr : kPhotoResFrontVidSnap) {
                    append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_JPEG, pr.w, pr.h, 0, 0);
                }
            }
            if (mode_has_high_res_photo) {
                append_ext_unique(mode_streams, blk, OHOS_META_CAMERA_FORMAT_JPEG, 6528, 4896, 0, 0);
            }
        }
        mode_streams.push_back(-1); /* end of STILL_CAPTURE (2x -1 with last detail) */

        /* Mirror into 0x30000002 (3-level: mode, streams..., -1) -> ends with 3x -1 */
        extend_cfgs.push_back(mode_val);
        extend_cfgs.insert(extend_cfgs.end(), mode_streams.begin(), mode_streams.end());
        extend_cfgs.push_back(-1);

        /* Mirror into 0x2000003e (4-level: mode, specId=0, streams..., -1, -1) -> ends with 4x -1 */
        profile_levels.push_back(mode_val);
        profile_levels.push_back(0); /* specId = 0 */
        profile_levels.insert(profile_levels.end(), mode_streams.begin(), mode_streams.end());
        profile_levels.push_back(-1); /* end of spec (3x -1) */
        profile_levels.push_back(-1); /* end of mode (4x -1) */
    }

    std::vector<int32_t> photo_formats;
    photo_formats.reserve((kMaxModeId + 1) * 4u);
    for (int32_t mode_val = 0; mode_val <= kMaxModeId; ++mode_val) {
        photo_formats.push_back(mode_val);
        photo_formats.push_back(OHOS_META_CAMERA_FORMAT_JPEG);
        if (!is_front) {
            photo_formats.push_back(OHOS_META_CAMERA_FORMAT_DNG);
        }
        photo_formats.push_back(-1);
    }

    std::vector<float> raw_scene_zoom_cap;
    if (!is_front) {
        raw_scene_zoom_cap.reserve((kMaxModeId + 1) * 3u);
        for (int32_t mode_val = 0; mode_val <= kMaxModeId; ++mode_val) {
            raw_scene_zoom_cap.push_back(static_cast<float>(mode_val));
            raw_scene_zoom_cap.push_back(zoom_range[0]);
            raw_scene_zoom_cap.push_back(zoom_range[1]);
        }
    }

    const int32_t min_z100 = static_cast<int32_t>(zoom_range[0] * 100.0f + 0.5f);
    const int32_t max_z100 = static_cast<int32_t>(zoom_range[1] * 100.0f + 0.5f);
    std::vector<int32_t> scene_zoom_cap;
    scene_zoom_cap.reserve((kMaxModeId + 1) * 6u);
    std::vector<int32_t> equiv_focus_pairs;
    equiv_focus_pairs.reserve((kMaxModeId + 1) * 2u);
    std::vector<int32_t> typical_zoom_pts;
    typical_zoom_pts.reserve((kMaxModeId + 1) * 14u);
    std::vector<int32_t> color_spaces;
    color_spaces.reserve((kMaxModeId + 1) * 11u);

    const uint8_t flash_modes_full[] = {0u, 1u, 2u, 3u};
    const uint8_t flash_modes_close[] = {0u};
    const uint8_t *flash_modes_ptr = (flash != 0u) ? flash_modes_full : flash_modes_close;
    const size_t flash_modes_cnt = (flash != 0u) ? sizeof(flash_modes_full) : sizeof(flash_modes_close);
    std::vector<int32_t> scene_flash_modes;
    scene_flash_modes.reserve((kMaxModeId + 1) * 8u);
    std::vector<int32_t> scene_macro_cap;
    scene_macro_cap.reserve((kMaxModeId + 1) * 5u);
    std::vector<int32_t> scene_color_styles;
    scene_color_styles.reserve((kMaxModeId + 1) * 8u);
    const int32_t rear_macro_sup = (!is_front && (desc.sensor_id == 0u || desc.sensor_id == 2u)) ? 1 : 0;

    /* With 0x2000003e (availableProfileLevel) enabled, `.115` `CameraAbilityParseUtil::GetAbilityInfo`
     * (0x15f800..0x15fc98) requires EVERY spec-search ability tag to follow:
     *   `[modeId, specId=0, val0, val1, ..., -1, -1]` (NEVER an empty spec, which triggers `abort()`). */
    for (int32_t mode_val = 0; mode_val <= kMaxModeId; ++mode_val) {
        scene_zoom_cap.push_back(mode_val);
        scene_zoom_cap.push_back(0); /* specId = 0 */
        scene_zoom_cap.push_back(min_z100);
        scene_zoom_cap.push_back(max_z100);
        scene_zoom_cap.push_back(-1);
        scene_zoom_cap.push_back(-1);

        equiv_focus_pairs.push_back(mode_val);
        equiv_focus_pairs.push_back(eq_focal_mm);

        typical_zoom_pts.push_back(mode_val);
        if (desc.sensor_id == 0u) {
            if (mode_val == 3 /* PORTRAIT SceneMode/OpMode: 24mm/35mm/48mm/120mm (1x/1.5x/2x/5x) */) {
                typical_zoom_pts.push_back(4);
                typical_zoom_pts.push_back(100); typical_zoom_pts.push_back(2400);
                typical_zoom_pts.push_back(150); typical_zoom_pts.push_back(3500);
                typical_zoom_pts.push_back(200); typical_zoom_pts.push_back(4800);
                typical_zoom_pts.push_back(500); typical_zoom_pts.push_back(12000);
            } else {
                /* True physical + ISZ optical zoom steps: 0.6x (14mm) / 1x (24mm) / 2x ISZ (48mm) / 5x (120mm) / 10x ISZ (240mm) */
                typical_zoom_pts.push_back(5);
                typical_zoom_pts.push_back(60);   typical_zoom_pts.push_back(1400);
                typical_zoom_pts.push_back(100);  typical_zoom_pts.push_back(eq_focal_mm * 100);
                typical_zoom_pts.push_back(200);  typical_zoom_pts.push_back(eq_focal_mm * 200);
                typical_zoom_pts.push_back(500);  typical_zoom_pts.push_back(12000);
                typical_zoom_pts.push_back(1000); typical_zoom_pts.push_back(24000);
            }
        } else if (desc.sensor_id == 2u) {
            typical_zoom_pts.push_back(2);
            typical_zoom_pts.push_back(60);  typical_zoom_pts.push_back(eq_focal_mm * 100);
            typical_zoom_pts.push_back(100); typical_zoom_pts.push_back(2400);
        } else if (desc.sensor_id == 3u) {
            typical_zoom_pts.push_back(2);
            typical_zoom_pts.push_back(500);  typical_zoom_pts.push_back(12000);
            typical_zoom_pts.push_back(1000); typical_zoom_pts.push_back(24000);
        } else if (desc.sensor_id == 4u) {
            typical_zoom_pts.push_back(3);
            typical_zoom_pts.push_back(100); typical_zoom_pts.push_back(eq_focal_mm * 100);
            typical_zoom_pts.push_back(200); typical_zoom_pts.push_back(eq_focal_mm * 200);
            typical_zoom_pts.push_back(500); typical_zoom_pts.push_back(12000);
        } else {
            typical_zoom_pts.push_back(2);
            typical_zoom_pts.push_back(100); typical_zoom_pts.push_back(eq_focal_mm * 100);
            typical_zoom_pts.push_back(200); typical_zoom_pts.push_back(eq_focal_mm * 200);
        }

        /* Complete SDR/Video/HDR Vivid ColorSpaces incl. BT709_LIMIT (4260097 -> FW 15) & BT2020_HLG_LIMIT (4457732 -> FW 16) */
        color_spaces.push_back(mode_val);
        color_spaces.push_back(0); /* specId = 0 */
        color_spaces.push_back(OHOS_META_COLOR_SPACE_SRGB);
        color_spaces.push_back(OHOS_META_COLOR_SPACE_DISPLAY_P3);
        color_spaces.push_back(OHOS_META_COLOR_SPACE_BT709);
        color_spaces.push_back(OHOS_META_COLOR_SPACE_BT709_LIMIT);
        color_spaces.push_back(OHOS_META_COLOR_SPACE_SRGB_LIMIT);
        color_spaces.push_back(OHOS_META_COLOR_SPACE_DISPLAY_P3_LIMIT);
        if (enable_hdr_vivid_p010 && !is_front) {
            color_spaces.push_back(OHOS_META_COLOR_SPACE_BT2020_HLG_LIMIT);
        }
        color_spaces.push_back(-1);
        color_spaces.push_back(-1);

        scene_flash_modes.push_back(mode_val);
        scene_flash_modes.push_back(0); /* specId = 0 */
        for (size_t fi = 0; fi < flash_modes_cnt; ++fi) {
            scene_flash_modes.push_back(static_cast<int32_t>(flash_modes_ptr[fi]));
        }
        scene_flash_modes.push_back(-1);
        scene_flash_modes.push_back(-1);

        scene_macro_cap.push_back(mode_val);
        scene_macro_cap.push_back(0); /* specId = 0 */
        scene_macro_cap.push_back(rear_macro_sup);
        scene_macro_cap.push_back(-1);
        scene_macro_cap.push_back(-1);

        /* 0x50000001 sceneXmageSupportMode: preserves Hald8Color/XMAGE 4-style colorEffects when isSupportSpecSearch_==1 */
        scene_color_styles.push_back(mode_val);
        scene_color_styles.push_back(0); /* specId = 0 */
        scene_color_styles.push_back(0);
        scene_color_styles.push_back(1);
        scene_color_styles.push_back(2);
        scene_color_styles.push_back(3);
        scene_color_styles.push_back(-1);
        scene_color_styles.push_back(-1);
    }

    const uint8_t light_status_supported = 1u;
    const uint8_t capture_dur_supported = 1u;
    const uint8_t beauty_types_none[1] = {0u};
    const uint8_t macro_supported_bytes[4] = {
        static_cast<uint8_t>(rear_macro_sup ? 1u : 0u), 0u, 0u, 0u
    };
    const int32_t lcd_flash_unsupported = 0;
    const uint8_t color_style_supported = 1u;
    const uint8_t color_style_support_photo_type = 1u;
    const uint8_t color_style_setting_stride = 7u; /* Verified .130 0x5000000E = colorStyleSettingStride (BYTE) */
    const uint8_t avail_filter_types[9] = {0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    const int32_t hald8_color_color_styles[4] = {0, 1, 2, 3};
    /* Verified .130 SetColorStyleSetting (@ 0x290ee4..0x290f2c):
     * 7-float stride [type(0..10), hue(0..1), sat(0..1), tone(0..1), vignette(-1..1), noise(-1..1), lambency(-1..1)] */
    const float color_style_defaults[5u * 7u] = {
        0.0f, 0.50f, 0.50f, 0.50f, 0.00f, 0.00f, 0.00f, /* 0: Natural */
        1.0f, 0.50f, 0.65f, 0.55f, 0.00f, 0.00f, 0.00f, /* 1: Vivid */
        2.0f, 0.52f, 0.58f, 0.45f, 0.15f, 0.00f, 0.05f, /* 2: Film / Classic */
        3.0f, 0.50f, 0.00f, 0.52f, 0.20f, 0.10f, 0.00f, /* 3: Monochrome Natural */
        4.0f, 0.46f, 0.48f, 0.60f, 0.00f, 0.00f, 0.15f, /* 4: Soft / Luminous */
    };
    /* Verified .130 PhotoOutput::IsQuickThumbnailSupported (@ 0x1edd84) & Camera.hap:
     * Without OHOS_ABILITY_DEFERRED_IMAGE_DELIVERY asset merging, advertising 1 puts
     * Camera.hap into SINGLE_STAGE SHOT2SEE saveThumbnail, causing Camera.hap to save
     * an unrotated 512x384 EXIF-less JPEG while camera_service saves a second full-res
     * 4096x3072 JPEG. Advertising 0 routes Camera.hap onto its single-asset branch
     * (ignoreUriChange=false, MediaLibrary generates the thumbnail from the full JPEG)
     * while keeping OHOS_ABILITY_AVAILABLE_EXTENDED_STREAM_INFO_TYPES intact for callers
     * that explicitly attach ExtendedStreamInfo(type=0 or 2). */
    const uint8_t quick_thumbnail_available = 0u;
    const uint8_t is_camera_public = 1u;
    const uint8_t focus_modes[] = {0u, 1u, 2u, 3u};
    const uint8_t default_focus_mode = 1u;
    /* Verified .115 (0x2107f8) & .130 (0x227c20..0x227ec8) libcamera_service.z.so::supportHalCalSmoothZoom:
     * when OHOS_ABILITY_CAMERA_NEED_SET_SMOOTH == 1, both .115 and .130 allocate CameraMetadata(1, 1)
     * (@ .130 0x227e10 mov w1,#1; mov w2,#1) and invoke addEntry twice (tag 0x49 then tag 0x7),
     * overflowing item_capacity=1. Keeping need_set_smooth = 0 safely routes SetSmoothZoom through
     * QueryFpsAndZoomRatio + Bezier updates while Os4AidlHalBackend injects xiaomi.sat.targetzoom. */
    const uint32_t need_set_smooth = 0u;
    /* Verified .130 libcamera_service.z.so SmoothZoom::SetBezierValue (@ 0x2bc27c) &
     * CubicBezier .data defaults (@ 0x33d3b8..0x33d3c4):
     *   [0] = mBaseDuration (ms, stock 450.0f; 0.0f caused total_ms < frameInterval -> empty
     *         zoom array -> HCaptureSession::SetSmoothZoom err=11 on small/same-zoom steps!)
     *   [1..4] = cubic bezier control points (x1=0.40, y1=0.0, x2=0.20, y2=1.0). */
    const float zoom_bezier_curve[5] = {450.0f, 0.40f, 0.0f, 0.20f, 1.0f};
    const uint8_t is_logical_camera = (desc.sensor_id == 0u) ? 1u : 0u;
    const uint8_t constituent_rear_devices[3] = {4u, 2u, 3u}; /* 24mm wide, 14mm UW, 120mm tele */
    /* Verified .130 libcamera_framework.z.so PhotoOutput::IsMirrorSupported (@ 0x1ed658..0x1ed684):
     *   0x10000018 (OHOS_CONTROL_CAPTURE_MIRROR_SUPPORTED) with count > 1 is parsed as
     *   (sceneMode, supportFlag) u8 pairs where supportFlag in {1=CAPTURE, 2=CAPTURE_VIDEO}.
     *   The prior {0, 1} pair only matched mode=0 (NORMAL), breaking PORTRAIT(3) & CAPTURE(1)! */
    std::vector<uint8_t> mirror_supported;
    mirror_supported.reserve(sizeof(modes) * 2u);
    for (size_t mi = 0u; mi < sizeof(modes) / sizeof(modes[0]); ++mi) {
        mirror_supported.push_back(modes[mi]);
        mirror_supported.push_back(2u); /* OHOS_CAMERA_MIRROR_CAPTURE_VIDEO (valid for photo & video) */
    }
    const uint8_t portrait_types[2] = {0u, 1u};
    const uint8_t bokeh_delivery_caps[2] = {0u, 1u};

    /* Pro / Aperture / Night static capability ladders */
    const uint8_t mute_modes_off[1] = {0u};
    const int32_t ae_comp_range[2] = {-12, 12}; /* -4.0 EV .. +4.0 EV @ 1/3 EV step */
    const int32_t ae_comp_step[2] = {1, 3};
    const int32_t sens_range[2] = {50, 12800};
    const int32_t iso_ladder[] = {0, 50, 100, 200, 400, 800, 1600, 3200, 6400, 12800};
    /* Verified .115 CaptureSession::GetSensorExposureTimeRange (0x26e0c0..0x26e144):
     * requires |denominator| >= 1,000,000 and computes value_us = numerator / (denominator / 1000000).
     * Encoding {us, 1000000} prevents divide-by-0 while representing exact 1/8000s (125us) .. 30s. */
    const int32_t exp_rat_range[4] = {125, 1000000, 30000000, 1000000};
    const int32_t exp_rat_ladder[] = {
        125, 1000000,      250, 1000000,      500, 1000000,      1000, 1000000,
        2000, 1000000,     4000, 1000000,     8000, 1000000,     16667, 1000000,
        33333, 1000000,    66667, 1000000,    125000, 1000000,   250000, 1000000,
        500000, 1000000,   1000000, 1000000,  2000000, 1000000,  4000000, 1000000,
        8000000, 1000000,  15000000, 1000000, 30000000, 1000000,
    };
    const int32_t wb_kelvin_range[2] = {2800, 10000};
    const float min_focus_diopters = is_front ? 0.0f : 10.0f;
    const float virtual_apertures[] = {0.95f, 1.4f, 2.0f, 2.8f, 4.0f, 5.6f, 8.0f, 11.0f, 16.0f};
    /* .115 libmetadata.z.so + CameraAbilityBuilder spec-search contract (isSupportSpecSearch_ == 1):
     *   - 0x0000000f nightModeSupportedExposureTime = [mode=4, spec=0, ms_vals..., -1, -1] (FillNightModeExposureTime @ 0x15c278)
     *   - 0x20000033 supportedNightSubModes         = [mode=4, spec=0, subModes..., -1, -1] (FillNightSubModes @ 0x15bc0c)
     *   - 0x20000043 availableConfigurations        = [mode, spec=0, tagIds..., -1, -1] for ALL 21 supported modes. */
    const int32_t night_exp_times_ms[] = {
        static_cast<int32_t>(OHOS_OP_MODE_NIGHT), 0,
        0, 1000, 2000, 4000, 8000, 15000, 30000,
        -1, -1,
    };
    const int32_t night_sub_modes_rear[] = {
        static_cast<int32_t>(OHOS_OP_MODE_NIGHT), 0, 0, 1, 2, -1, -1,
    };
    const int32_t night_sub_modes_front[] = {
        static_cast<int32_t>(OHOS_OP_MODE_NIGHT), 0, 0, -1, -1,
    };
    /* .130 libcamera_framework.z.so CameraAbilityBuilder::GetExecuteFunctions() (0x33bae8)
     * strictly contains 10 INT32/FLOAT mode-spec tags: 0x10050004, 0x2000001b, 0x20000033,
     * 0x0000000e, 0x50000001, 0x20000036, 0x10040005, 0x0000000f, 0x0000000a, 0x0000000b.
     * GetAbilityInfo (0x16406c) only accepts INT32(1)/FLOAT(3). Flat BYTE(0) tags 0x20000000
     * (sceneAvailableFilterTypes) and 0x50000003 (colorStyleAvailable) are read directly via
     * FindCameraMetadataItem + ldrb (0x26ef90, 0x28d1b0) and MUST NOT be listed here. */
    std::vector<int32_t> avail_configs;
    avail_configs.reserve(sizeof(modes) * 12u);
    for (size_t mi = 0u; mi < sizeof(modes) / sizeof(modes[0]); ++mi) {
        const int32_t mode_val = static_cast<int32_t>(modes[mi]);
        avail_configs.push_back(mode_val);
        avail_configs.push_back(0); /* specId = 0 */
        avail_configs.push_back(static_cast<int32_t>(OHOS_ABILITY_SCENE_ZOOM_CAP));
        avail_configs.push_back(static_cast<int32_t>(OHOS_ABILITY_SCENE_MACRO_CAP));
        avail_configs.push_back(static_cast<int32_t>(OHOS_ABILITY_AVAILABLE_COLOR_SPACES));
        avail_configs.push_back(static_cast<int32_t>(OHOS_ABILITY_SCENE_FLASH_SUPPORTIVE_MODES));
        avail_configs.push_back(static_cast<int32_t>(OHOS_ABILITY_SCENE_COLOR_STYLES));
        if (mode_val == static_cast<int32_t>(OHOS_OP_MODE_NIGHT)) {
            avail_configs.push_back(static_cast<int32_t>(OHOS_ABILITY_NIGHT_SUB_MODES));
            avail_configs.push_back(static_cast<int32_t>(OHOS_ABILITY_NIGHT_MODE_SUPPORTED_EXPOSURE_TIME));
        }
        avail_configs.push_back(-1);
        avail_configs.push_back(-1);
    }
    /* .115 PhotoOutput::IsAutoExtendedGainmapDeliverySupported (0x1f2a80) compares each u8 entry
     * against current SceneMode (0=NORMAL..19=CINEMA_VIDEO). Writing {0} falsely enables gainmap in
     * NORMAL mode; sentinel {0xFF} keeps FindCameraMetadataItem(0x43)==0 while returning false for all modes. */
    const uint8_t auto_ext_gainmap_unsupported = 0xFFu;

    float focal_len_mm = 6.80f;
    if (desc.sensor_id == 1u || desc.sensor_id == 5u) {
        focal_len_mm = 2.40f;
    } else if (desc.sensor_id == 2u) {
        focal_len_mm = 2.02f;
    } else if (desc.sensor_id == 3u) {
        focal_len_mm = 19.60f;
    }
    const uint8_t auto_video_fps_caps[2] = {0u, 1u};
    const bool has_hw_ois = (desc.sensor_id == 0u || desc.sensor_id == 3u || desc.sensor_id == 4u);
    /* Expose full 3-level stabilization ladder (OFF=0, LOW=1, MIDDLE=2, HIGH=3, AUTO=4) matching CameraProfiles */
    const uint8_t video_stab_modes_ois[5] = {0u, 1u, 2u, 3u, 4u};
    const uint8_t video_stab_modes_eis[4] = {0u, 1u, 2u, 3u};
    const uint8_t *video_stab_ptr = has_hw_ois ? video_stab_modes_ois : video_stab_modes_eis;
    const size_t video_stab_cnt = has_hw_ois ? sizeof(video_stab_modes_ois) : sizeof(video_stab_modes_eis);

    const uint8_t antibanding_avail[4] = {0u, 1u, 2u, 3u};
    const uint8_t bayer_cfa = OHOS_BAYER_CFA_RGGB;
    const uint8_t spectrum_avail = is_front ? 0u : 1u;
    const int64_t max_frame_dur_ns = is_front ? 66666666LL : 30000000000LL;
    const int32_t ext_stream_types_rear[2] = {0, 2};  /* QUICK_THUMBNAIL=0, RAW=2 */
    const int32_t ext_stream_types_front[1] = {0};    /* QUICK_THUMBNAIL=0 only */
    const uint8_t orig_img_modes_rear[6] = {0u, 1u, 3u, 4u, 11u, 14u}; /* NORMAL/CAPTURE/PORTRAIT/NIGHT/PRO_PHOTO/HIGH_RES_PHOTO */
    const uint8_t orig_img_modes_front[4] = {0u, 1u, 3u, 4u};
    const int32_t empty_double_term[2] = {-1, -1}; /* Valid double -1 terminator for 0x20000043 / 0x20000044 */
    /* Valid empty double -1.0f terminator for spec-search FLOAT tags 0x0A/0x0B (GetAbilityInfo @ 0x1640ec..0x164160,
     * 0x1642e0; SketchWrapper::UpdateSpecSketchEnableRatio @ 0x217550 returns empty map -> IsSketchSupported()=false). */
    const float empty_double_term_f[2] = {-1.0f, -1.0f};

    add_u8(entries, OHOS_ABILITY_CAMERA_POSITION, &pos, 1);
    add_u8(entries, OHOS_ABILITY_CAMERA_TYPE, &cam_type, 1);
    add_u8(entries, OHOS_ABILITY_CAMERA_CONNECTION_TYPE, &conn_type, 1);
    add_i32(entries, OHOS_ABILITY_FPS_RANGES, fps_ranges_ptr, fps_ranges_cnt);
    add_u8(entries, OHOS_ABILITY_FLASH_AVAILABLE, &flash, 1);
    add_u8(entries, OHOS_ABILITY_FLASH_ADJUST_AVAILABLE, &flash_adjust, 1);
    add_u8(entries, OHOS_ABILITY_AUTO_EXTENDED_GAINMAP_DELIVERY, &auto_ext_gainmap_unsupported, 1);
    add_u8(entries, OHOS_ABILITY_CAMERA_SPECTRUM_AVAILABLE, &spectrum_avail, 1);
    add_i32(entries, OHOS_ABILITY_AVAILABLE_EXTENDED_STREAM_INFO_TYPES,
            is_front ? ext_stream_types_front : ext_stream_types_rear,
            is_front ? 1u : 2u);
    add_u8(entries, OHOS_ABILITY_CAMERA_IS_RETRACTABLE, &is_retractable, 1);
    add_u8(entries, OHOS_ABILITY_CAMERA_MODES, modes, sizeof(modes));
    add_f32(entries, OHOS_ABILITY_SKETCH_ENABLE_RATIO, empty_double_term_f, 2);
    add_f32(entries, OHOS_ABILITY_SKETCH_REFERENCE_FOV_RATIO, empty_double_term_f, 2);
    add_u8(entries, OHOS_ABILITY_CAMERA_FOLDSCREEN_TYPE, &foldscreen_type, 1);
    add_i32(entries, OHOS_ABILITY_AVAILABLE_COLOR_SPACES, color_spaces.data(), color_spaces.size());
    add_i32(entries, OHOS_ABILITY_NIGHT_MODE_SUPPORTED_EXPOSURE_TIME, night_exp_times_ms,
            sizeof(night_exp_times_ms) / sizeof(night_exp_times_ms[0]));
    add_u8(entries, OHOS_ABILITY_CAPTURE_DURATION_SUPPORTED, &capture_dur_supported, 1);
    add_i32(entries, OHOS_SENSOR_ORIENTATION, &orient, 1);
    add_u8(entries, OHOS_ABILITY_MUTE_MODES, mute_modes_off, sizeof(mute_modes_off));
    add_i32(entries, OHOS_CONTROL_VARIABLE_ORIENTATION, &variable_orientation, 1);
    add_i32(entries, OHOS_SENSOR_INFO_ACTIVE_ARRAY_SIZE, active_arr, 4);
    add_i32(entries, OHOS_SENSOR_INFO_SENSITIVITY_RANGE, sens_range, 2);
    add_i64(entries, OHOS_SENSOR_INFO_MAX_FRAME_DURATION, &max_frame_dur_ns, 1);
    add_f32(entries, OHOS_SENSOR_INFO_PHYSICAL_SIZE, phys_size, 2);
    add_i32(entries, OHOS_SENSOR_INFO_PIXEL_ARRAY_SIZE, pixel_arr, 2);
    add_u8(entries, OHOS_CONTROL_AE_AVAILABLE_ANTIBANDING_MODES, antibanding_avail, sizeof(antibanding_avail));
    add_u8(entries, OHOS_CONTROL_AE_AVAILABLE_MODES, ae_modes, sizeof(ae_modes));
    add_i32(entries, OHOS_ABILITY_AE_COMPENSATION_RANGE, ae_comp_range, 2);
    add_rational(entries, OHOS_ABILITY_AE_COMPENSATION_STEP, ae_comp_step, 1);
    add_u8(entries, OHOS_CONTROL_AF_AVAILABLE_MODES, af_modes, sizeof(af_modes));
    add_u8(entries, OHOS_CONTROL_AWB_AVAILABLE_MODES, awb_avail_modes, sizeof(awb_avail_modes));
    add_u8(entries, OHOS_CONTROL_CAPTURE_MIRROR_SUPPORTED, mirror_supported.data(), mirror_supported.size());
    add_i32(entries, OHOS_ABILITY_ISO_VALUES, iso_ladder, sizeof(iso_ladder) / sizeof(iso_ladder[0]));
    add_rational(entries, OHOS_ABILITY_SENSOR_EXPOSURE_TIME_RANGE, exp_rat_range, 2);
    add_rational(entries, OHOS_ABILITY_SENSOR_EXPOSURE_TIME_VALUES,
                 exp_rat_ladder, sizeof(exp_rat_ladder) / (2u * sizeof(exp_rat_ladder[0])));
    add_i32(entries, OHOS_ABILITY_SENSOR_WB_VALUES, wb_kelvin_range, 2);
    add_u8(entries, OHOS_ABILITY_ORIGINAL_IMAGE_SUPPORTED,
           is_front ? orig_img_modes_front : orig_img_modes_rear,
           is_front ? sizeof(orig_img_modes_front) : sizeof(orig_img_modes_rear));
    add_u8(entries, OHOS_ABILITY_EXPOSURE_MODES, exposure_modes, sizeof(exposure_modes));
    add_u8(entries, OHOS_ABILITY_METERING_MODES, metering_modes, sizeof(metering_modes));
    add_u8(entries, OHOS_ABILITY_FOCUS_MODES, focus_modes, sizeof(focus_modes));
    add_u8(entries, OHOS_CONTROL_FOCUS_MODE, &default_focus_mode, 1);
    add_f32(entries, OHOS_ABILITY_FOCAL_LENGTH, &focal_len_mm, 1);
    add_f32(entries, OHOS_ABILITY_LENS_INFO_MINIMUM_FOCUS_DISTANCE, &min_focus_diopters, 1);
    add_i32(entries, OHOS_ABILITY_EQUIVALENT_FOCUS, equiv_focus_pairs.data(), equiv_focus_pairs.size());
    add_i32(entries, OHOS_ABILITY_LENS_EQUIVALENT_FOCAL_LENGTH, &eq_focal_mm, 1);
    add_i32(entries, OHOS_ABILITY_TYPICAL_SCENE_ZOOM_POINTS, typical_zoom_pts.data(), typical_zoom_pts.size());
    add_u8(entries, OHOS_ABILITY_AWB_MODES, awb_avail_modes, sizeof(awb_avail_modes));
    add_u8(entries, OHOS_ABILITY_FLASH_MODES, flash_modes_ptr, flash_modes_cnt);
    add_u8(entries, OHOS_ABILITY_FLASH_SUPPORTIVE_MODES, flash_modes_ptr, flash_modes_cnt);
    add_i32(entries, OHOS_ABILITY_SCENE_FLASH_SUPPORTIVE_MODES, scene_flash_modes.data(), scene_flash_modes.size());
    add_f32(entries, OHOS_ABILITY_ZOOM_RATIO_RANGE, zoom_range, 2);
    add_i32(entries, OHOS_ABILITY_SCENE_ZOOM_CAP, scene_zoom_cap.data(), scene_zoom_cap.size());
    add_u32(entries, OHOS_ABILITY_CAMERA_NEED_SET_SMOOTH, &need_set_smooth, 1);
    add_f32(entries, OHOS_ABILITY_ZOOM_BEZIER_CURVE_POINT, zoom_bezier_curve, 5);
    add_u8(entries, OHOS_ABILITY_LIGHT_STATUS_SUPPORTED, &light_status_supported, 1);
    add_u8(entries, OHOS_ABILITY_AUTO_BOKEH_DATA_DELIVERY, bokeh_delivery_caps, sizeof(bokeh_delivery_caps));
    add_u8(entries, OHOS_ABILITY_SCENE_AVAILABLE_FILTER_TYPES, avail_filter_types, sizeof(avail_filter_types));
    add_u8(entries, OHOS_ABILITY_SCENE_AVAILABLE_PORTRAIT_TYPES, portrait_types, sizeof(portrait_types));
    add_u8(entries, OHOS_ABILITY_SCENE_AVAILABLE_BEAUTY_TYPES, beauty_types_none, sizeof(beauty_types_none));
    add_u8(entries, OHOS_ABILITY_MACRO_SUPPORTED_VALUE, macro_supported_bytes, sizeof(macro_supported_bytes));
    add_i32(entries, OHOS_ABILITY_SCENE_MACRO_CAP, scene_macro_cap.data(), scene_macro_cap.size());
    add_f32(entries, OHOS_ABILITY_VIRTUAL_APERTURES, virtual_apertures, sizeof(virtual_apertures) / sizeof(virtual_apertures[0]));
    /* R3.3-C (#394 Issue 4B): Declare motionDetectionSupportValue (0x20000027, u8=0 honest Fail-Closed)
     * so SlowMotionSession::IsSlowMotionDetectionSupported returns false cleanly instead of err=3! */
    const uint8_t motion_detect_unsupported = 0u;
    add_u8(entries, OHOS_ABILITY_MOTION_DETECTION_SUPPORT, &motion_detect_unsupported, 1);
    add_i32(entries, OHOS_ABILITY_NIGHT_SUB_MODES,
            is_front ? night_sub_modes_front : night_sub_modes_rear,
            is_front ? (sizeof(night_sub_modes_front) / sizeof(night_sub_modes_front[0]))
                     : (sizeof(night_sub_modes_rear) / sizeof(night_sub_modes_rear[0])));
    add_i32(entries, OHOS_ABILITY_AVAILABLE_PROFILE_LEVEL, profile_levels.data(), profile_levels.size());
    add_i32(entries, OHOS_ABILITY_AVAILABLE_CONFIGURATIONS, avail_configs.data(), avail_configs.size());
    add_i32(entries, OHOS_ABILITY_CONFLICT_CONFIGURATIONS, empty_double_term, 2);
    add_i32(entries, OHOS_ABILITY_LCD_FLASH, &lcd_flash_unsupported, 1);
    /* Verified .130 CameraDevice::init (@ 0x16fc3c) & CameraManager::SetConstituentCameraDevices
     * (@ 0x189ab4): emit 0x2000006C isLogicalCamera and 0x2000006D constituentCameraDevices so
     * Camera.hap getPhysicalCameraLensRatios resolves 0.6x/1x/5x physical lenses & focal ratios. */
    add_u8(entries, OHOS_ABILITY_IS_LOGICAL_CAMERA, &is_logical_camera, 1);
    if (is_logical_camera != 0u) {
        add_u8(entries, OHOS_ABILITY_CONSTITUENT_CAMERA_DEVICES,
               constituent_rear_devices, sizeof(constituent_rear_devices));
    }
    add_f32(entries, OHOS_ABILITY_LENS_DISTORTION, lens_distortion, 5);
    add_f32(entries, OHOS_ABILITY_LENS_INTRINSIC_CALIBRATION, lens_intrinsic, 5);
    add_u8(entries, OHOS_SENSOR_INFO_COLOR_FILTER_ARRANGEMENT, &bayer_cfa, 1);
    add_u8(entries, OHOS_ABILITY_IS_CAMERA_PUBLIC, &is_camera_public, 1);
    if (!raw_scene_zoom_cap.empty()) {
        add_f32(entries, OHOS_ABILITY_RAW_CAPTURE_SCENE_ZOOM_CAP,
                raw_scene_zoom_cap.data(), raw_scene_zoom_cap.size());
    }
    add_i32(entries, OHOS_ABILITY_STREAM_AVAILABLE_BASIC_CONFIGS, stream_cfgs.data(), stream_cfgs.size());
    add_i32(entries, OHOS_ABILITY_SUPPORTED_PHOTO_FORMATS, photo_formats.data(), photo_formats.size());
    add_i32(entries, OHOS_ABILITY_STREAM_AVAILABLE_EXTEND_CONFIGURATIONS, extend_cfgs.data(), extend_cfgs.size());
    add_u8(entries, OHOS_ABILITY_STREAM_QUICK_THUMBNAIL_AVAILABLE, &quick_thumbnail_available, 1);
    add_u8(entries, OHOS_ABILITY_AUTO_VIDEO_FRAME_RATE, auto_video_fps_caps, sizeof(auto_video_fps_caps));
    add_u8(entries, OHOS_ABILITY_VIDEO_STABILIZATION_MODES, video_stab_ptr, video_stab_cnt);
    add_i32(entries, OHOS_ABILITY_CUSTOM_COLOR_STYLES, hald8_color_color_styles,
            sizeof(hald8_color_color_styles) / sizeof(hald8_color_color_styles[0]));
    add_i32(entries, OHOS_ABILITY_SCENE_COLOR_STYLES, scene_color_styles.data(), scene_color_styles.size());
    add_u8(entries, OHOS_ABILITY_COLOR_STYLE_AVAILABLE, &color_style_supported, 1);
    add_f32(entries, OHOS_ABILITY_COLOR_STYLE_DEFAULT_SETTINGS, color_style_defaults,
            sizeof(color_style_defaults) / sizeof(color_style_defaults[0]));
    add_u8(entries, OHOS_ABILITY_COLOR_STYLE_SUPPORT_PHOTO_TYPE, &color_style_support_photo_type, 1);
    add_u8(entries, OHOS_ABILITY_COLOR_STYLE_SETTING_STRIDE, &color_style_setting_stride, 1);

    (void)EncodeEntries(entries, out);
}

void OhosMetadataCodec::BuildDefaultSettings(const struct dijun_cam_sensor_desc &desc, std::vector<uint8_t> &out)
{
    std::vector<MetaEntry> entries;
    uint8_t ae = 1u, af = 3u, awb = 1u;
    uint8_t exposure_mode = 2u; /* EXPOSURE_MODE_CONTINUOUS_AUTO */
    int32_t ae_comp_zero = 0;
    uint8_t antibanding = 3u; /* AE_ANTIBANDING_MODE_AUTO */
    uint8_t focus_mode = 1u, af_trigger = 0u, awb_lock = 0u;
    uint8_t auto_video_fps = 0u, video_stab_mode = 0u, capture_mirror = 0u;
    uint8_t flash_mode = 0u; /* FLASH_MODE_CLOSE */
    uint8_t pre_zoom_off = 0u;
    float default_zoom_ratio = 1.0f;
    uint8_t flash_state = (desc.flash_available != 0u)
                              ? OHOS_META_FLASH_STATE_READY
                              : OHOS_META_FLASH_STATE_UNAVAILABLE;
    int32_t fps[2] = {24, 30};
    int32_t crop[4] = {0, 0, static_cast<int32_t>(desc.active_width), static_cast<int32_t>(desc.active_height)};
    int32_t jpeg_orient = desc.orientation;

    add_u8(entries, OHOS_CONTROL_AE_ANTIBANDING_MODE, &antibanding, 1);
    add_i32(entries, OHOS_CONTROL_AE_EXPOSURE_COMPENSATION, &ae_comp_zero, 1);
    add_u8(entries, OHOS_CONTROL_AE_MODE, &ae, 1);
    add_u8(entries, OHOS_CONTROL_EXPOSURE_MODE, &exposure_mode, 1);
    add_i32(entries, OHOS_CONTROL_AE_TARGET_FPS_RANGE, fps, 2);
    add_u8(entries, OHOS_CONTROL_AF_MODE, &af, 1);
    add_u8(entries, OHOS_CONTROL_FOCUS_MODE, &focus_mode, 1);
    add_u8(entries, OHOS_CONTROL_AF_TRIGGER, &af_trigger, 1);
    add_u8(entries, OHOS_CONTROL_AWB_MODE, &awb, 1);
    add_u8(entries, OHOS_CONTROL_AWB_LOCK, &awb_lock, 1);
    add_u8(entries, OHOS_CONTROL_CAPTURE_MIRROR, &capture_mirror, 1);
    add_u8(entries, OHOS_CONTROL_FLASH_RECOVERY_MODE, &flash_mode, 1);
    add_u8(entries, OHOS_CONTROL_FLASH_STATE, &flash_state, 1);
    add_f32(entries, OHOS_CONTROL_ZOOM_RATIO, &default_zoom_ratio, 1);
    add_i32(entries, OHOS_CONTROL_ZOOM_CROP_REGION, crop, 4);
    add_u8(entries, OHOS_CONTROL_PREPARE_ZOOM, &pre_zoom_off, 1);
    add_u8(entries, OHOS_CONTROL_AUTO_VIDEO_FRAME_RATE, &auto_video_fps, 1);
    add_i32(entries, OHOS_JPEG_ORIENTATION, &jpeg_orient, 1);
    add_u8(entries, OHOS_CONTROL_VIDEO_STABILIZATION_MODE, &video_stab_mode, 1);
    uint8_t filter_type_none = 0u;
    uint8_t xmage_effect_std = 0u;
    add_u8(entries, OHOS_CONTROL_FILTER_TYPE, &filter_type_none, 1);
    add_u8(entries, OHOS_CONTROL_COLOR_EFFECT, &xmage_effect_std, 1);

    (void)EncodeEntries(entries, out);
}

bool OhosMetadataCodec::DecodeControlSettings(const std::vector<uint8_t> &blob, struct dijun_cam_settings &io_settings)
{
    std::vector<MetaEntry> entries;
    if (!DecodeEntries(blob, entries)) {
        return false;
    }
    bool has_fla_0003 = false;
    uint8_t val_fla_0003 = 0u;
    bool has_flash_0001 = false;
    uint8_t val_flash_0001 = 0u;
    bool has_fps_0006 = false;
    int32_t fps_0006_min = 0;
    int32_t fps_0006_max = 0;
    bool has_fps_0005 = false;
    int32_t fps_0005_min = 0;
    int32_t fps_0005_max = 0;
    bool explicit_manual_exp_in_blob = false;
    bool explicit_manual_focus_in_blob = false;
    bool explicit_manual_wb_in_blob = false;
    bool explicit_legacy_hald8_color_in_blob = false;
    auto is_finite_f32 = [](float v) -> bool {
        uint32_t bits = 0u;
        memcpy(&bits, &v, 4u);
        return (bits & 0x7F800000u) != 0x7F800000u;
    };

    for (size_t i = 0; i < entries.size(); ++i) {
        const MetaEntry &e = entries[i];
        if (e.tag_id == OHOS_CONTROL_AE_ANTIBANDING_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            if (e.raw[0] <= 3u) {
                io_settings.antibanding_mode = e.raw[0];
                io_settings.antibanding_mode_set = 1u;
            }
        } else if (e.tag_id == OHOS_CONTROL_AE_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            io_settings.ae_mode = e.raw[0];
        } else if (e.tag_id == OHOS_CONTROL_EXPOSURE_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            const uint8_t exm = e.raw[0];
            /* OHOS ExposureMode: 0=LOCKED, 1=AUTO, 2=CONTINUOUS_AUTO, 3=MANUAL */
            if (exm == 3u) {
                io_settings.ae_mode = 0u;
            } else {
                io_settings.ae_mode = 1u;
                io_settings.ae_lock = (exm == 0u) ? 1u : 0u;
                if (!explicit_manual_exp_in_blob) {
                    io_settings.manual_exposure_ns = 0ULL;
                    io_settings.pro_manual_flags &= static_cast<uint8_t>(~DIJUN_PRO_FLAG_MANUAL_EXP);
                }
            }
        } else if (e.tag_id == OHOS_CONTROL_AE_EXPOSURE_COMPENSATION &&
                   e.data_type == OHOS_META_TYPE_INT32 && e.raw.size() >= 4u) {
            memcpy(&io_settings.ae_exposure_comp, e.raw.data(), 4u);
        } else if (e.tag_id == OHOS_CONTROL_AE_LOCK && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            io_settings.ae_lock = e.raw[0] ? 1u : 0u;
        } else if ((e.tag_id == OHOS_CONTROL_ISO_VALUE || e.tag_id == OHOS_CONTROL_SENSOR_SENSITIVITY) &&
                   (e.data_type == OHOS_META_TYPE_INT32 || e.data_type == OHOS_META_TYPE_UINT32) &&
                   e.raw.size() >= 4u) {
            int32_t iso = 0;
            memcpy(&iso, e.raw.data(), 4u);
            if (iso > 0) {
                if (iso < 50) iso = 50;
                if (iso > 12800) iso = 12800;
                io_settings.manual_iso = static_cast<uint32_t>(iso);
                io_settings.pro_manual_flags |= DIJUN_PRO_FLAG_MANUAL_ISO;
            } else {
                io_settings.manual_iso = 0u;
                io_settings.pro_manual_flags &= static_cast<uint8_t>(~DIJUN_PRO_FLAG_MANUAL_ISO);
            }
        } else if (e.tag_id == OHOS_CONTROL_SENSOR_EXPOSURE_TIME_RATIONAL &&
                   e.data_type == OHOS_META_TYPE_RATIONAL && e.raw.size() >= 8u) {
            int32_t num = 0, den = 0;
            memcpy(&num, e.raw.data(), 4u);
            memcpy(&den, e.raw.data() + 4u, 4u);
            if (num > 0 && den > 0) {
                uint64_t ns = (static_cast<uint64_t>(num) * 1000000000ULL) / static_cast<uint64_t>(den);
                if (ns < 50000ULL) ns = 50000ULL;
                if (ns > 30000000000ULL) ns = 30000000000ULL;
                io_settings.manual_exposure_ns = ns;
                io_settings.pro_manual_flags |= DIJUN_PRO_FLAG_MANUAL_EXP;
                explicit_manual_exp_in_blob = true;
            } else {
                io_settings.manual_exposure_ns = 0ULL;
                io_settings.pro_manual_flags &= static_cast<uint8_t>(~DIJUN_PRO_FLAG_MANUAL_EXP);
            }
        } else if (e.tag_id == OHOS_CONTROL_EXPOSURE_TIME &&
                   (e.data_type == OHOS_META_TYPE_UINT32 || e.data_type == OHOS_META_TYPE_INT32) &&
                   e.raw.size() >= 4u) {
            uint32_t exp_val = 0u;
            memcpy(&exp_val, e.raw.data(), 4u);
            if (exp_val > 0u && exp_val != 0xFFFFFFFFu) {
                /* NightSession::SetExposure writes 0x10000020 in milliseconds (1..30000 ms);
                 * values > 30000 are interpreted as microseconds for legacy callers. */
                uint64_t ns = (exp_val <= 30000u)
                                  ? (static_cast<uint64_t>(exp_val) * 1000000ULL)
                                  : (static_cast<uint64_t>(exp_val) * 1000ULL);
                if (ns < 50000ULL) ns = 50000ULL;
                if (ns > 30000000000ULL) ns = 30000000000ULL;
                io_settings.manual_exposure_ns = ns;
                io_settings.pro_manual_flags |= DIJUN_PRO_FLAG_MANUAL_EXP;
                explicit_manual_exp_in_blob = true;
            } else {
                io_settings.manual_exposure_ns = 0ULL;
                io_settings.pro_manual_flags &= static_cast<uint8_t>(~DIJUN_PRO_FLAG_MANUAL_EXP);
            }
        } else if (e.tag_id == OHOS_CONTROL_SENSOR_EXPOSURE_TIME &&
                   e.data_type == OHOS_META_TYPE_INT64 && e.raw.size() >= 8u) {
            int64_t exp_ns = 0;
            memcpy(&exp_ns, e.raw.data(), 8u);
            if (exp_ns > 0) {
                uint64_t ns = static_cast<uint64_t>(exp_ns);
                if (ns < 50000ULL) ns = 50000ULL;
                if (ns > 30000000000ULL) ns = 30000000000ULL;
                io_settings.manual_exposure_ns = ns;
                io_settings.pro_manual_flags |= DIJUN_PRO_FLAG_MANUAL_EXP;
                explicit_manual_exp_in_blob = true;
            } else {
                io_settings.manual_exposure_ns = 0ULL;
                io_settings.pro_manual_flags &= static_cast<uint8_t>(~DIJUN_PRO_FLAG_MANUAL_EXP);
            }
        } else if ((e.tag_id == OHOS_CONTROL_FOCUS_DISTANCE ||
                    e.tag_id == OHOS_CONTROL_MANUAL_FOCUS_DISTANCE ||
                    e.tag_id == OHOS_CONTROL_LENS_FOCUS_DISTANCE) &&
                   e.data_type == OHOS_META_TYPE_FLOAT && e.raw.size() >= 4u) {
            float fd = -1.0f;
            memcpy(&fd, e.raw.data(), 4u);
            if (fd >= 0.0f && fd <= 50.0f) {
                io_settings.manual_focus_distance = fd;
                io_settings.pro_manual_flags |= DIJUN_PRO_FLAG_MANUAL_FOCUS;
                io_settings.af_mode = 0u;
                explicit_manual_focus_in_blob = true;
            } else {
                io_settings.manual_focus_distance = 0.0f;
                io_settings.pro_manual_flags &= static_cast<uint8_t>(~DIJUN_PRO_FLAG_MANUAL_FOCUS);
            }
        } else if (e.tag_id == OHOS_CONTROL_SENSOR_WB_VALUE &&
                   (e.data_type == OHOS_META_TYPE_INT32 || e.data_type == OHOS_META_TYPE_UINT32) &&
                   e.raw.size() >= 4u) {
            int32_t wb_k = 0;
            memcpy(&wb_k, e.raw.data(), 4u);
            if (wb_k >= 1800 && wb_k <= 15000) {
                io_settings.manual_wb_kelvin = wb_k;
                io_settings.pro_manual_flags |= DIJUN_PRO_FLAG_MANUAL_WB;
                explicit_manual_wb_in_blob = true;
            } else {
                io_settings.manual_wb_kelvin = 0;
                io_settings.pro_manual_flags &= static_cast<uint8_t>(~DIJUN_PRO_FLAG_MANUAL_WB);
            }
        } else if (e.tag_id == OHOS_CONTROL_WHITE_BALANCE_MODE &&
                   e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            /* W42-P1 AWB Fix: `.115` camera_awb_mode_t is 0=OFF, 1=AUTO, 2=INCANDESCENT,
             * 3=FLUORESCENT, 4=WARM_FLUORESCENT, 5=DAYLIGHT, 6=CLOUDY_DAYLIGHT, 7=TWILIGHT, 8=SHADE.
             * Never mis-map 5 (DAYLIGHT) to 0 (OFF)! Map 6..8 -> 5 (max OS4 SetDataFromMeta value). */
            const uint8_t wbm = e.raw[0];
            if (wbm == 0u) {
                io_settings.awb_mode = 0u;
            } else {
                io_settings.awb_mode = (wbm <= 5u) ? wbm : ((wbm <= 8u) ? 5u : 1u);
                if (!explicit_manual_wb_in_blob) {
                    io_settings.manual_wb_kelvin = 0;
                    io_settings.pro_manual_flags &= static_cast<uint8_t>(~DIJUN_PRO_FLAG_MANUAL_WB);
                }
            }
        } else if (e.tag_id == OHOS_CONTROL_VIRTUAL_APERTURE_VALUE &&
                   e.data_type == OHOS_META_TYPE_FLOAT && e.raw.size() >= 4u) {
            float va = 0.0f;
            memcpy(&va, e.raw.data(), 4u);
            if (va >= 0.5f && va <= 32.0f) {
                io_settings.virtual_aperture = va;
            }
        } else if (e.tag_id == OHOS_CONTROL_METERING_MODE &&
                   e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            io_settings.metering_mode = e.raw[0];
        } else if ((e.tag_id == OHOS_CONTROL_NIGHT_SUB_MODE ||
                    e.tag_id == OHOS_CONTROL_NIGHT_SUB_MODE_LEGACY) &&
                   e.raw.size() >= 1u) {
            io_settings.night_sub_mode = e.raw[0];
        } else if (e.tag_id == OHOS_CONTROL_LIGHT_STATUS && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            io_settings.light_status_ctrl = e.raw[0];
        } else if (e.tag_id == OHOS_CONTROL_FLASH_SUGGESTION_SWITCH &&
                   e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            io_settings.flash_suggestion_ctrl = e.raw[0];
        } else if (e.tag_id == OHOS_CONTROL_FLASH_RECOVERY_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            if (e.raw[0] <= 3u) {
                has_fla_0003 = true;
                val_fla_0003 = e.raw[0];
            }
        } else if (e.tag_id == OHOS_CONTROL_FLASH_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            if (e.raw[0] <= 3u) {
                has_flash_0001 = true;
                val_flash_0001 = e.raw[0];
            }
        } else if (e.tag_id == OHOS_CONTROL_AF_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            io_settings.af_mode = e.raw[0];
            if (e.raw[0] != 0u && !explicit_manual_focus_in_blob) {
                io_settings.pro_manual_flags &= static_cast<uint8_t>(~DIJUN_PRO_FLAG_MANUAL_FOCUS);
            }
        } else if (e.tag_id == OHOS_CONTROL_FOCUS_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            const uint8_t fm = e.raw[0];
            io_settings.af_mode = (fm == 1u) ? 3u : ((fm == 2u) ? 1u : 0u);
            if (fm != 0u && !explicit_manual_focus_in_blob) {
                io_settings.pro_manual_flags &= static_cast<uint8_t>(~DIJUN_PRO_FLAG_MANUAL_FOCUS);
            }
        } else if (e.tag_id == OHOS_CONTROL_AF_TRIGGER && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            io_settings.af_trigger = e.raw[0];
        } else if (e.tag_id == OHOS_CONTROL_AF_REGIONS && e.data_type == OHOS_META_TYPE_FLOAT && e.raw.size() >= 8u) {
            float nx = 0.5f, ny = 0.5f;
            memcpy(&nx, e.raw.data(), 4u);
            memcpy(&ny, e.raw.data() + 4u, 4u);
            if (nx >= 0.0f && nx <= 1.0f && ny >= 0.0f && ny <= 1.0f) {
                const int32_t cx = static_cast<int32_t>(nx * 4096.0f + 0.5f);
                const int32_t cy = static_cast<int32_t>(ny * 3072.0f + 0.5f);
                const int32_t hw = 256;
                const int32_t hh = 192;
                int32_t x0 = (cx > hw) ? (cx - hw) : 0;
                int32_t y0 = (cy > hh) ? (cy - hh) : 0;
                int32_t x1 = (cx + hw < 4096) ? (cx + hw) : 4095;
                int32_t y1 = (cy + hh < 3072) ? (cy + hh) : 3071;
                if (x1 <= x0) x1 = x0 + 1;
                if (y1 <= y0) y1 = y0 + 1;
                io_settings.af_region[0] = x0;
                io_settings.af_region[1] = y0;
                io_settings.af_region[2] = x1;
                io_settings.af_region[3] = y1;
                io_settings.af_region[4] = 1000;
            }
        } else if (e.tag_id == OHOS_CONTROL_AWB_LOCK && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            io_settings.awb_lock = e.raw[0];
        } else if (e.tag_id == OHOS_CONTROL_AWB_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            const uint8_t awb_v = e.raw[0];
            if (awb_v == 0u) {
                io_settings.awb_mode = 0u;
            } else {
                io_settings.awb_mode = (awb_v <= 5u) ? awb_v : ((awb_v <= 8u) ? 5u : 1u);
                if (!explicit_manual_wb_in_blob) {
                    io_settings.manual_wb_kelvin = 0;
                    io_settings.pro_manual_flags &= static_cast<uint8_t>(~DIJUN_PRO_FLAG_MANUAL_WB);
                }
            }
        } else if ((e.tag_id == OHOS_CONTROL_FPS_RANGES ||
                    e.tag_id == OHOS_CONTROL_AE_TARGET_FPS_RANGE) &&
                   e.data_type == OHOS_META_TYPE_INT32 && e.raw.size() >= 8u) {
            /* `.115` HStreamRepeat::SetFrameRate (@ 0x27b248, 0x281d98), UpdateFrameRateSettings
             * (@ 0x282134), and CaptureSession::SetFrameRateRange (@ 0x23c684) all emit
             * OHOS_CONTROL_FPS_RANGES (0x10000006). Accept legacy 0x10000005 as fallback, prefer
             * 0x10000006 regardless of entry order, and ignore unset [0,0] / negative sentinels. */
            int32_t rmin = 0;
            int32_t rmax = 0;
            memcpy(&rmin, e.raw.data(), 4u);
            memcpy(&rmax, e.raw.data() + 4u, 4u);
            if (rmin >= 0 && rmax >= 0 && (rmin > 0 || rmax > 0)) {
                if (e.tag_id == OHOS_CONTROL_FPS_RANGES) {
                    has_fps_0006 = true;
                    fps_0006_min = rmin;
                    fps_0006_max = rmax;
                } else {
                    has_fps_0005 = true;
                    fps_0005_min = rmin;
                    fps_0005_max = rmax;
                }
            }
        } else if (e.tag_id == OHOS_CONTROL_ZOOM_CROP_REGION && e.data_type == OHOS_META_TYPE_INT32 && e.raw.size() >= 16u) {
            int32_t rect[4];
            memcpy(rect, e.raw.data(), 16);
            io_settings.crop_x = (rect[0] >= 0) ? static_cast<uint32_t>(rect[0]) : 0u;
            io_settings.crop_y = (rect[1] >= 0) ? static_cast<uint32_t>(rect[1]) : 0u;
            io_settings.crop_w = (rect[2] >= 0) ? static_cast<uint32_t>(rect[2]) : 0u;
            io_settings.crop_h = (rect[3] >= 0) ? static_cast<uint32_t>(rect[3]) : 0u;
        } else if (e.tag_id == OHOS_JPEG_ORIENTATION && e.data_type == OHOS_META_TYPE_INT32 && e.raw.size() >= 4u) {
            memcpy(&io_settings.jpeg_orientation, e.raw.data(), 4);
        } else if (e.tag_id == OHOS_CONTROL_AUTO_VIDEO_FRAME_RATE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            io_settings.auto_video_fps = e.raw[0];
        } else if (e.tag_id == OHOS_CONTROL_HDR_VIVID_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            io_settings.hdr_vivid_enable = e.raw[0] ? 1u : 0u;
        } else if (e.tag_id == OHOS_CONTROL_FILTER_TYPE && e.raw.size() >= 1u) {
            uint8_t ftype = 0u;
            bool valid_f = false;
            if (e.data_type == OHOS_META_TYPE_BYTE) {
                ftype = e.raw[0];
                valid_f = true;
            } else if ((e.data_type == OHOS_META_TYPE_INT32 || e.data_type == OHOS_META_TYPE_UINT32) &&
                       e.raw.size() >= 4u) {
                uint32_t fv = 0u;
                memcpy(&fv, e.raw.data(), 4u);
                ftype = (fv <= 8u) ? static_cast<uint8_t>(fv) : 0u;
                valid_f = true;
            }
            if (valid_f) {
                io_settings.filter_type = (ftype <= 8u) ? ftype : 0u;
                io_settings.filter_type_set = 1u;
            }
        } else if (e.tag_id == OHOS_CONTROL_COLOR_EFFECT && e.raw.size() >= 1u) {
            uint8_t xmode = 0u;
            bool valid_x = false;
            if (e.data_type == OHOS_META_TYPE_BYTE) {
                xmode = e.raw[0];
                valid_x = true;
            } else if ((e.data_type == OHOS_META_TYPE_INT32 || e.data_type == OHOS_META_TYPE_UINT32) &&
                       e.raw.size() >= 4u) {
                int32_t xv = 0;
                memcpy(&xv, e.raw.data(), 4u);
                xmode = (xv < 0 || xv == 255) ? 0xFFu : static_cast<uint8_t>(xv & 0xFF);
                valid_x = true;
            }
            if (valid_x && (xmode <= 3u || xmode == 0xFFu)) {
                io_settings.xmage_color_effect = (xmode <= 3u) ? xmode : 0u;
                io_settings.xmage_color_effect_set = 1u;
                if (!explicit_legacy_hald8_color_in_blob) {
                    io_settings.hald8_color_color_style = xmode;
                    io_settings.hald8_color_style_set = 1u;
                }
            }
        } else if (e.tag_id == OHOS_CONTROL_COLOR_STYLE_PARAMS &&
                   e.data_type == OHOS_META_TYPE_FLOAT && e.raw.size() >= 16u) {
            /* Verified .130 SetColorStyleSetting (@ 0x290ee4..0x290f2c):
             * 7-float layout [type(0..10), hue(0..1), sat(0..1), tone(0..1), vignette(-1..1), noise(-1..1), lambency(-1..1)],
             * with backward-compatible 4-float layout [type, hue, sat, tone] (f4..f6 defaulted to 0.0f). */
            const size_t avail_f = e.raw.size() / 4u;
            const size_t cnt = (e.count > 0u && static_cast<size_t>(e.count) <= avail_f)
                                   ? static_cast<size_t>(e.count)
                                   : avail_f;
            if (cnt == 4u || cnt >= 7u) {
                const size_t use_cnt = (cnt >= 7u) ? 7u : 4u;
                float vals[7] = {0.0f, 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f};
                bool all_finite = true;
                for (size_t fi = 0u; fi < use_cnt; ++fi) {
                    memcpy(&vals[fi], e.raw.data() + fi * 4u, 4u);
                    if (!is_finite_f32(vals[fi])) {
                        all_finite = false;
                        break;
                    }
                }
                const bool range_ok = all_finite &&
                                      (vals[0] >= 0.0f && vals[0] <= 10.5f) &&
                                      (vals[1] >= 0.0f && vals[1] <= 1.0f) &&
                                      (vals[2] >= 0.0f && vals[2] <= 1.0f) &&
                                      (vals[3] >= 0.0f && vals[3] <= 1.0f) &&
                                      (vals[4] >= -1.0f && vals[4] <= 1.0f) &&
                                      (vals[5] >= -1.0f && vals[5] <= 1.0f) &&
                                      (vals[6] >= -1.0f && vals[6] <= 1.0f);
                static constexpr float kNeutralColorStyle[7] = {
                    0.0f, 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f
                };
                if (range_ok) {
                    const uint32_t cs_type = static_cast<uint32_t>(vals[0] + 0.5f);
                    if (cs_type >= 1u && cs_type <= 10u) {
                        vals[0] = static_cast<float>(cs_type);
                        memcpy(io_settings.color_style_params, vals, sizeof(vals));
                        io_settings.color_style_type = static_cast<uint8_t>(cs_type);
                        io_settings.color_style_stride = static_cast<uint8_t>(use_cnt);
                        io_settings.color_style_active = 1u;
                    } else {
                        /* Verified .130 CaptureSession::SetColorStyleSetting (@ 0x290e4c):
                         * type == 0 disables ColorStyle (isColorStyleWorking checks type > 0.0f).
                         * Resetting params to neutral prevents zero-filled reset payloads
                         * {0,0,0,0,...} from forcing monochrome (sat=0) or clipped luma. */
                        memcpy(io_settings.color_style_params, kNeutralColorStyle, sizeof(kNeutralColorStyle));
                        io_settings.color_style_type = 0u;
                        io_settings.color_style_stride = static_cast<uint8_t>(use_cnt);
                        io_settings.color_style_active = 0u;
                    }
                } else {
                    memcpy(io_settings.color_style_params, kNeutralColorStyle, sizeof(kNeutralColorStyle));
                    io_settings.color_style_active = 0u;
                    io_settings.color_style_type = 0u;
                    io_settings.color_style_stride = 0u;
                }
            }
        } else if (e.tag_id == OHOS_CONTROL_COLOR_STYLE_SETTING && e.raw.size() >= 1u) {
            uint8_t s = 0u;
            if (e.data_type == OHOS_META_TYPE_BYTE) {
                s = e.raw[0];
            } else if ((e.data_type == OHOS_META_TYPE_INT32 || e.data_type == OHOS_META_TYPE_UINT32) && e.raw.size() >= 4u) {
                int32_t sv = 0;
                memcpy(&sv, e.raw.data(), 4u);
                s = (sv < 0 || sv == 255) ? 0xFFu : static_cast<uint8_t>(sv & 0xFF);
            } else if (e.data_type == OHOS_META_TYPE_FLOAT && e.raw.size() >= 4u) {
                float fv = 0.0f;
                memcpy(&fv, e.raw.data(), 4u);
                s = (is_finite_f32(fv) && fv >= 0.0f && fv <= 255.0f)
                        ? static_cast<uint8_t>(static_cast<int>(fv + 0.5f) & 0xFF)
                        : 0xFFu;
            }
            if (s <= 4u || s == 0xFFu) {
                io_settings.hald8_color_color_style = s;
                io_settings.hald8_color_style_set = 1u;
                explicit_legacy_hald8_color_in_blob = true;
            }
        } else if (e.tag_id == OHOS_CONTROL_VIDEO_STABILIZATION_MODE && e.raw.size() >= 1u) {
            uint8_t raw_stab = 0xFFu;
            bool valid_stab_type = false;
            if (e.data_type == OHOS_META_TYPE_BYTE) {
                raw_stab = e.raw[0];
                valid_stab_type = true;
            } else if ((e.data_type == OHOS_META_TYPE_INT32 || e.data_type == OHOS_META_TYPE_UINT32) &&
                       e.raw.size() >= 4u) {
                uint32_t sv = 0u;
                memcpy(&sv, e.raw.data(), 4u);
                raw_stab = (sv <= 4u) ? static_cast<uint8_t>(sv) : 0xFFu;
                valid_stab_type = true;
            }
            if (valid_stab_type) {
                io_settings.video_stab_mode = (raw_stab <= 4u) ? raw_stab : 0u;
                io_settings.stab_mode_set = 1u;
                io_settings.ois_mode = (io_settings.video_stab_mode != 0u) ? 1u : 0u;
            }
        } else if (e.tag_id == OHOS_CONTROL_PREPARE_ZOOM && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            io_settings.zoom_prepare_state = (e.raw[0] != 0u) ? 1u : 0u;
        } else if (e.tag_id == OHOS_CONTROL_ZOOM_DIRECTION && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            io_settings.zoom_direction = (e.raw[0] <= 2u) ? e.raw[0] : 0u;
        } else if (e.tag_id == OHOS_DIJUN_EXT_HALD8_COLOR_STYLE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            const uint8_t st = e.raw[0];
            if (st <= 3u || st == 0xFFu) {
                io_settings.hald8_color_color_style = st;
                io_settings.hald8_color_style_set = 1u;
                io_settings.wave_c1_ext_flags |= DIJUN_C1_EXT_FLAG_HALD8_COLOR_STYLE;
                explicit_legacy_hald8_color_in_blob = true;
            }
        } else if (e.tag_id == OHOS_DIJUN_EXT_MASTER_LENS_MM &&
                   (e.data_type == OHOS_META_TYPE_INT32 || e.data_type == OHOS_META_TYPE_UINT32) &&
                   e.raw.size() >= 4u) {
            int32_t mm = 0;
            memcpy(&mm, e.raw.data(), 4u);
            if (mm == 0 || mm == 35 || mm == 50 || mm == 75 || mm == 90) {
                io_settings.master_lens_mm = static_cast<uint8_t>(mm);
                io_settings.wave_c1_ext_flags |= DIJUN_C1_EXT_FLAG_MASTER_LENS;
            }
        } else if (e.tag_id == OHOS_DIJUN_EXT_SPATIAL_DAP_VISION_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            if (e.raw[0] <= 2u) {
                io_settings.spatial_dap_vision_mode = e.raw[0];
                if (e.raw[0] != 0u) {
                    io_settings.hdr_vivid_enable = 1u;
                }
                io_settings.wave_c1_ext_flags |= DIJUN_C1_EXT_FLAG_SPATIAL_DAP_VISION;
            }
        } else if (e.tag_id == OHOS_DIJUN_EXT_HFR_SLMT_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            if (e.raw[0] <= 3u) {
                io_settings.hfr_slmt_mode = e.raw[0];
                io_settings.wave_c1_ext_flags |= DIJUN_C1_EXT_FLAG_HFR_SLMT;
            }
        } else if (e.tag_id == OHOS_DIJUN_EXT_ULTRARAW_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            if (e.raw[0] <= 2u) {
                io_settings.ultraraw_mode = e.raw[0];
                io_settings.raw_dng_requested = (e.raw[0] != 0u) ? 1u : 0u;
                io_settings.wave_c1_ext_flags |= DIJUN_C1_EXT_FLAG_ULTRARAW;
            }
        } else if (e.tag_id == OHOS_DIJUN_EXT_SDSR_120X_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            if (e.raw[0] <= 2u) {
                io_settings.sdsr_mode = e.raw[0];
                io_settings.wave_c1_ext_flags |= DIJUN_C1_EXT_FLAG_SDSR;
            }
        } else if (e.tag_id == OHOS_DIJUN_EXT_DPS_STAGE_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            if (e.raw[0] <= 2u) {
                io_settings.dps_stage_mode = e.raw[0];
                io_settings.wave_c1_ext_flags |= DIJUN_C1_EXT_FLAG_DPS_STAGE;
            }
        } else if (e.tag_id == OHOS_DIJUN_EXT_WATERMARK_MODE && e.data_type == OHOS_META_TYPE_BYTE && e.raw.size() >= 1u) {
            if (e.raw[0] <= 2u) {
                io_settings.watermark_mode = e.raw[0];
                io_settings.wave_c1_ext_flags |= DIJUN_C1_EXT_FLAG_WATERMARK;
            }
        } else {
            extract_zoom_x100_entry(e, io_settings.zoom_ratio_x100);
        }
    }
    if (io_settings.awb_mode == 0u &&
        ((io_settings.pro_manual_flags & DIJUN_PRO_FLAG_MANUAL_WB) == 0u ||
         io_settings.manual_wb_kelvin < 1800)) {
        /* Guard against stale AWB=OFF without a valid manual Kelvin target leaving ISP AWB frozen */
        io_settings.awb_mode = 1u;
    }
    if (has_fps_0006) {
        io_settings.fps_min = fps_0006_min;
        io_settings.fps_max = fps_0006_max;
    } else if (has_fps_0005) {
        io_settings.fps_min = fps_0005_min;
        io_settings.fps_max = fps_0005_max;
    }
    if (has_fla_0003 || has_flash_0001) {
        io_settings.flash_mode = has_fla_0003 ? val_fla_0003 : val_flash_0001;
        io_settings.flash_mode_set = 1u;
    }
    return true;
}

bool OhosMetadataCodec::ExtractControlFpsRange(
    const std::vector<uint8_t> &blob,
    int32_t &out_min,
    int32_t &out_max,
    bool *out_from_fps_ranges_tag)
{
    if (out_from_fps_ranges_tag) {
        *out_from_fps_ranges_tag = false;
    }
    if (blob.empty()) {
        return false;
    }
    std::vector<MetaEntry> entries;
    if (!DecodeEntries(blob, entries)) {
        return false;
    }
    bool has_0006 = false;
    int32_t min_0006 = 0, max_0006 = 0;
    bool has_0005 = false;
    int32_t min_0005 = 0, max_0005 = 0;
    for (size_t i = 0u; i < entries.size(); ++i) {
        const MetaEntry &e = entries[i];
        if ((e.tag_id == OHOS_CONTROL_FPS_RANGES ||
             e.tag_id == OHOS_CONTROL_AE_TARGET_FPS_RANGE) &&
            e.data_type == OHOS_META_TYPE_INT32 && e.raw.size() >= 8u) {
            int32_t rmin = 0, rmax = 0;
            memcpy(&rmin, e.raw.data(), 4u);
            memcpy(&rmax, e.raw.data() + 4u, 4u);
            if (rmin >= 0 && rmax >= 0 && (rmin > 0 || rmax > 0)) {
                if (e.tag_id == OHOS_CONTROL_FPS_RANGES) {
                    has_0006 = true;
                    min_0006 = rmin;
                    max_0006 = rmax;
                } else {
                    has_0005 = true;
                    min_0005 = rmin;
                    max_0005 = rmax;
                }
            }
        }
    }
    if (has_0006) {
        out_min = min_0006;
        out_max = max_0006;
        if (out_from_fps_ranges_tag) *out_from_fps_ranges_tag = true;
        return true;
    }
    if (has_0005) {
        out_min = min_0005;
        out_max = max_0005;
        return true;
    }
    return false;
}

bool OhosMetadataCodec::DecodeZoomRatioSetting(const std::vector<uint8_t> &blob, uint32_t &io_zoom_x100)
{
    std::vector<MetaEntry> entries;
    if (!DecodeEntries(blob, entries)) {
        return false;
    }
    for (size_t i = 0; i < entries.size(); ++i) {
        extract_zoom_x100_entry(entries[i], io_zoom_x100);
    }
    return true;
}

void OhosMetadataCodec::ResolveSensorZoomRange(uint32_t sensor_id, float &out_min, float &out_max)
{
    if (sensor_id == 0u) {
        out_min = kMinZoomRatio; /* 0.5x logical rear SAT */
        out_max = kMaxZoomRatio; /* 120.0x logical rear SAT */
    } else if (sensor_id == 1u || sensor_id == 5u) {
        out_min = 1.0f;
        out_max = 2.0f;
    } else if (sensor_id == 2u) {
        out_min = kMinZoomRatio;
        out_max = 2.0f;
    } else if (sensor_id == 3u) {
        out_min = 1.0f;
        out_max = 24.0f; /* 5x periscope optical * 24x = 120.0x global zoom, matching BuildCameraAbility(3u) */
    } else {
        out_min = 1.0f;
        out_max = 10.0f;
    }
}

bool OhosMetadataCodec::IsZoomOnlyControlBlob(
    const std::vector<uint8_t> &blob,
    bool *out_has_zoom,
    bool *out_has_prepare,
    uint8_t *out_prepare_val)
{
    if (out_has_zoom) *out_has_zoom = false;
    if (out_has_prepare) *out_has_prepare = false;
    if (out_prepare_val) *out_prepare_val = 0u;
    if (blob.empty()) {
        return false;
    }
    std::vector<MetaEntry> entries;
    if (!DecodeEntries(blob, entries) || entries.empty()) {
        return false;
    }
    bool saw_zoom = false;
    bool saw_prepare = false;
    uint8_t prep_v = 0u;
    for (size_t i = 0; i < entries.size(); ++i) {
        const MetaEntry &e = entries[i];
        switch (e.tag_id) {
        case OHOS_CONTROL_ZOOM_RATIO:
        case OHOS_CONTROL_ZOOM_CROP_REGION:
        case OHOS_CONTROL_SMOOTH_ZOOM_RATIOS:
        case OHOS_CONTROL_TARGET_ZOOM_RATIOS:
        case OHOS_CONTROL_CAMERA_TARGET_ZOOM:
        case OHOS_STATUS_CAMERA_CURRENT_ZOOM_RATIO:
        case OHOS_CONTROL_ZOOM_DIRECTION:
            saw_zoom = true;
            break;
        case OHOS_CONTROL_PREPARE_ZOOM:
            if (e.data_type != OHOS_META_TYPE_BYTE || e.raw.empty()) {
                return false;
            }
            saw_prepare = true;
            prep_v = (e.raw[0] != 0u) ? 1u : 0u;
            break;
        default:
            return false;
        }
    }
    if (out_has_zoom) *out_has_zoom = saw_zoom;
    if (out_has_prepare) *out_has_prepare = saw_prepare;
    if (out_prepare_val) *out_prepare_val = prep_v;
    return saw_zoom || saw_prepare;
}

bool OhosMetadataCodec::IsLowLightAmbient(
    uint32_t exposure_us,
    uint32_t iso_gain,
    uint8_t ae_state,
    uint8_t mean_luma_y)
{
    if (ae_state == 4u) {
        return true;
    }
    if (exposure_us == 0u && iso_gain == 0u) {
        return false;
    }
    const uint64_t exp_iso_prod = static_cast<uint64_t>(exposure_us) * static_cast<uint64_t>(iso_gain);
    if (exp_iso_prod >= 16000000ULL) {
        return true;
    }
    if (exposure_us >= 26000u && iso_gain >= 450u) {
        return true;
    }
    if (mean_luma_y > 0u && mean_luma_y < 42u && exposure_us >= 20000u) {
        return true;
    }
    return false;
}

void OhosMetadataCodec::BuildCaptureResult(
    const struct dijun_cam_frame_meta &meta,
    std::vector<uint8_t> &out,
    uint32_t current_zoom_x100,
    uint8_t video_stab_mode,
    float zoom_range_min,
    float zoom_range_max)
{
    build_zoom_result_blob(meta, current_zoom_x100, video_stab_mode, zoom_range_min, zoom_range_max, out);
}

void OhosMetadataCodec::BuildDeviceStatus(
    const struct dijun_cam_frame_meta &meta,
    uint32_t current_zoom_x100,
    std::vector<uint8_t> &out,
    uint8_t video_stab_mode,
    float zoom_range_min,
    float zoom_range_max)
{
    build_zoom_result_blob(meta, current_zoom_x100, video_stab_mode, zoom_range_min, zoom_range_max, out, true);
}

bool OhosMetadataCodec::EncodeWaveC1ExtControl(const struct dijun_cam_settings &settings, std::vector<uint8_t> &out)
{
    std::vector<MetaEntry> entries;
    if ((settings.wave_c1_ext_flags & DIJUN_C1_EXT_FLAG_HALD8_COLOR_STYLE) != 0u || settings.hald8_color_style_set != 0u) {
        const uint8_t st = (settings.hald8_color_color_style <= 3u || settings.hald8_color_color_style == 0xFFu)
                               ? settings.hald8_color_color_style
                               : 0xFFu;
        add_u8(entries, OHOS_DIJUN_EXT_HALD8_COLOR_STYLE, &st, 1u);
    }
    if ((settings.wave_c1_ext_flags & DIJUN_C1_EXT_FLAG_MASTER_LENS) != 0u) {
        const int32_t mm = static_cast<int32_t>(settings.master_lens_mm);
        if (mm == 0 || mm == 35 || mm == 50 || mm == 75 || mm == 90) {
            add_i32(entries, OHOS_DIJUN_EXT_MASTER_LENS_MM, &mm, 1u);
        }
    }
    if ((settings.wave_c1_ext_flags & DIJUN_C1_EXT_FLAG_SPATIAL_DAP_VISION) != 0u && settings.spatial_dap_vision_mode <= 2u) {
        add_u8(entries, OHOS_DIJUN_EXT_SPATIAL_DAP_VISION_MODE, &settings.spatial_dap_vision_mode, 1u);
    }
    if ((settings.wave_c1_ext_flags & DIJUN_C1_EXT_FLAG_HFR_SLMT) != 0u && settings.hfr_slmt_mode <= 3u) {
        add_u8(entries, OHOS_DIJUN_EXT_HFR_SLMT_MODE, &settings.hfr_slmt_mode, 1u);
    }
    if ((settings.wave_c1_ext_flags & DIJUN_C1_EXT_FLAG_ULTRARAW) != 0u && settings.ultraraw_mode <= 2u) {
        add_u8(entries, OHOS_DIJUN_EXT_ULTRARAW_MODE, &settings.ultraraw_mode, 1u);
    }
    if ((settings.wave_c1_ext_flags & DIJUN_C1_EXT_FLAG_SDSR) != 0u && settings.sdsr_mode <= 2u) {
        add_u8(entries, OHOS_DIJUN_EXT_SDSR_120X_MODE, &settings.sdsr_mode, 1u);
    }
    if ((settings.wave_c1_ext_flags & DIJUN_C1_EXT_FLAG_DPS_STAGE) != 0u && settings.dps_stage_mode <= 2u) {
        add_u8(entries, OHOS_DIJUN_EXT_DPS_STAGE_MODE, &settings.dps_stage_mode, 1u);
    }
    if ((settings.wave_c1_ext_flags & DIJUN_C1_EXT_FLAG_WATERMARK) != 0u && settings.watermark_mode <= 2u) {
        add_u8(entries, OHOS_DIJUN_EXT_WATERMARK_MODE, &settings.watermark_mode, 1u);
    }
    return EncodeEntries(entries, out);
}

void OhosMetadataCodec::BuildWaveC1ExtStatus(const struct dijun_cam_frame_meta &meta, std::vector<uint8_t> &out)
{
    std::vector<MetaEntry> entries;
    const uint8_t ai_flag = meta.ai_interpolated ? 1u : 0u;
    const uint32_t nat_fps = meta.native_sensor_fps ? meta.native_sensor_fps
                                                    : (meta.current_fps ? meta.current_fps : 30u);
    /* Honest invariant: effective_output_fps > 240 is ONLY permitted when ai_interpolated == 1 */
    uint32_t eff_fps = meta.effective_output_fps ? meta.effective_output_fps : nat_fps;
    if (ai_flag == 0u && eff_fps > 240u) {
        eff_fps = 240u;
    }
    add_u8(entries, OHOS_DIJUN_EXT_AI_INTERP_STATUS, &ai_flag, 1u);
    add_u32(entries, OHOS_DIJUN_EXT_NATIVE_SENSOR_FPS, &nat_fps, 1u);
    add_u32(entries, OHOS_DIJUN_EXT_EFFECTIVE_OUTPUT_FPS, &eff_fps, 1u);
    if (meta.active_master_lens_mm == 35u || meta.active_master_lens_mm == 50u ||
        meta.active_master_lens_mm == 75u || meta.active_master_lens_mm == 90u) {
        const int32_t mm = static_cast<int32_t>(meta.active_master_lens_mm);
        add_i32(entries, OHOS_DIJUN_EXT_MASTER_LENS_MM, &mm, 1u);
    }
    if (meta.active_spatial_dap_vision <= 2u) {
        add_u8(entries, OHOS_DIJUN_EXT_SPATIAL_DAP_VISION_MODE, &meta.active_spatial_dap_vision, 1u);
    }
    if (meta.active_ultraraw <= 2u) {
        add_u8(entries, OHOS_DIJUN_EXT_ULTRARAW_MODE, &meta.active_ultraraw, 1u);
    }
    (void)EncodeEntries(entries, out);
}

} // namespace Camera
} // namespace OHOS
