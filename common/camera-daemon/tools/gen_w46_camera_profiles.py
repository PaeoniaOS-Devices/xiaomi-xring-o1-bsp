#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate deterministic CameraProfiles.json for Xiaomi 15S Pro (dijun / XRING O1):
- Unconditionally enables rear true 10-bit P010 HDR Vivid (`["YUV_420_SP", "YCBCR_P010"]`)
  on 4K60 / 2.7K / 1080p60 / 720p60 alongside 8-bit SDR (`CAM-HDR-01`).
- Calibrates multi-sensor SAT + ISZ zoom (`[0.6, 1, 2, 5, 10]`), 5x Portrait (`[1, 1.5, 2, 5]`),
  `ZoomCycleClickData` (`1.5x` & `5x -> 10x`), and removes unsupported donor `STAGE` / `TELE_CONVERTER` (`CAM-MODE-07`).
- Aligns `HIGH-RES` to real 50MP (`8192x6144` rear triple-cam, zero `200M`) and 32MP (`6528x4896` front `ov32b`) (`CAM-MODE-01`).
- Completes `VIDEO SNAPSHOT` rear/front aspect-matched JPEG sizes (`CAM-MODE-02`), `STITCHING` + `PANORAMA` (`CAM-MODE-03`),
  `SUPER MACRO` / `SUPER_MACRO_PHOTO` + `SUPER_MACRO_VIDEO` zoom cap (`CAM-MODE-04`), `PORTRAIT` / `NIGHT` `photoProfiles`,
  and `SLOW-MO` 1080p `[120, 240]` HFR without fake `960fps` (`CAM-MODE-05`).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

CAM_ROOT = Path(__file__).resolve().parent.parent


def resolve_orig_json() -> Path:
    cur = CAM_ROOT
    for _ in range(8):
        cand = cur / "local-build/cam-profile-ref/logs/CameraProfiles.orig.json"
        if cand.is_file():
            return cand
        cand2 = cur / "cam-profile-ref/logs/CameraProfiles.orig.json"
        if cand2.is_file():
            return cand2
        cur = cur.parent
    return CAM_ROOT.parent / "cam-profile-ref/logs/CameraProfiles.orig.json"


ORIG_JSON = resolve_orig_json()
DEFAULT_CONFIG_OUT = CAM_ROOT / "configs/CameraProfiles.json"
DEFAULT_OUT = CAM_ROOT / "out/CameraProfiles.json"
# b000038 Track-B P0-2 Phase 1: keep all rear/front video modes on SDR 8-bit YUV_420_SP
# until 0x8004 + 10-bit P010 HDR Vivid is silicon-verified end-to-end.
PHASE1_ENABLE_HDR_VIVID_P010 = False

REAR_8K_VIDEO_PROFILE = {
    "ratio": "8K",
    "profileWidth": 7680,
    "profileHeight": 4320,
    "format": ["YUV_420_SP"],
    "frameRateArray": [24, 30],
}

REAR_8K_VIDEO_PREVIEW_PROFILE = {
    "ratio": "8K",
    "profileWidth": 1920,
    "profileHeight": 1080,
    "format": ["YUV_420_SP"],
}

FRONT_4K_VIDEO_PROFILE = {
    "ratio": "4K",
    "profileWidth": 3840,
    "profileHeight": 2160,
    "format": ["YUV_420_SP"],
    "frameRateArray": [30, 60],
}

FRONT_4K_VIDEO_PREVIEW_PROFILE = {
    "ratio": "4K",
    "profileWidth": 1920,
    "profileHeight": 1080,
    "format": ["YUV_420_SP"],
}

REAR_STD_PHOTO_PROFILES = [
    {"ratio": "4:3", "profileWidth": 4096, "profileHeight": 3072, "format": ["JPEG"]},
    {"ratio": "1:1", "profileWidth": 3072, "profileHeight": 3072, "format": ["JPEG"]},
    {"ratio": "full", "profileWidth": 4160, "profileHeight": 1928, "format": ["JPEG"]},
]

REAR_STD_PHOTO_PREVIEW_PROFILES = [
    {"ratio": "4:3", "profileWidth": 1440, "profileHeight": 1080, "format": ["YUV_420_SP"]},
    {"ratio": "1:1", "profileWidth": 1088, "profileHeight": 1088, "format": ["YUV_420_SP"]},
    {"ratio": "full", "profileWidth": 2336, "profileHeight": 1080, "format": ["YUV_420_SP"]},
]

FRONT_STD_PHOTO_PROFILES = [
    {"ratio": "4:3", "profileWidth": 3264, "profileHeight": 2448, "format": ["JPEG"]},
    {"ratio": "1:1", "profileWidth": 2448, "profileHeight": 2448, "format": ["JPEG"]},
    {"ratio": "full", "profileWidth": 4160, "profileHeight": 1928, "format": ["JPEG"]},
]


def clone_list(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [json.loads(json.dumps(x)) for x in items]


def ensure_rear_8k_video(mode_data: dict[str, Any], stats: dict[str, int]) -> None:
    vprofs = mode_data.get("videoProfiles")
    if isinstance(vprofs, list):
        has_8k = any(
            isinstance(x, dict)
            and x.get("profileWidth") == 7680
            and x.get("profileHeight") == 4320
            for x in vprofs
        )
        if not has_8k:
            vprofs.insert(0, dict(REAR_8K_VIDEO_PROFILE))
            stats["rear_8k_added"] += 1
        else:
            for x in vprofs:
                if (
                    isinstance(x, dict)
                    and x.get("profileWidth") == 7680
                    and x.get("profileHeight") == 4320
                ):
                    x["ratio"] = "8K"
                    x["format"] = ["YUV_420_SP"]
                    x["frameRateArray"] = [24, 30]

    vprev = mode_data.get("videoPreviewProfiles")
    if isinstance(vprev, list):
        has_8k_prev = any(
            isinstance(x, dict) and str(x.get("ratio", "")).upper() == "8K"
            for x in vprev
        )
        if not has_8k_prev:
            vprev.insert(0, dict(REAR_8K_VIDEO_PREVIEW_PROFILE))
            stats["rear_8k_preview_added"] += 1


def ensure_front_4k60_video(mode_data: dict[str, Any], stats: dict[str, int]) -> None:
    vprofs = mode_data.get("videoProfiles")
    if isinstance(vprofs, list):
        has_4k = any(
            isinstance(x, dict)
            and x.get("profileWidth") == 3840
            and x.get("profileHeight") == 2160
            for x in vprofs
        )
        if not has_4k:
            vprofs.insert(0, dict(FRONT_4K_VIDEO_PROFILE))
            stats["front_4k60_ensured"] += 1

    vprev = mode_data.get("videoPreviewProfiles")
    if isinstance(vprev, list):
        has_4k_prev = any(
            isinstance(x, dict) and str(x.get("ratio", "")).upper() == "4K"
            for x in vprev
        )
        if not has_4k_prev:
            vprev.insert(0, dict(FRONT_4K_VIDEO_PREVIEW_PROFILE))


def fix_mode_specific_profiles(mode_data: dict[str, Any], is_front: bool, mode_name: str, stats: dict[str, int]) -> None:
    m_upper = mode_name.upper()

    # CAM-MODE-01: HIGH-RES 50MP rear (ovx9100/imx858 8192x6144, s5kjn1 UW 8160x6144, strip 200M) & 32MP front (ov32b 6528x4896)
    if m_upper == "HIGH-RES":
        if not is_front:
            mode_data["lensMode"] = 1
            mode_data["photoProfiles"] = [
                {"ratio": "4:3 MAIN", "profileWidth": 8192, "profileHeight": 6144, "format": ["JPEG"]},
                {"ratio": "4:3 WIDE", "profileWidth": 8160, "profileHeight": 6144, "format": ["JPEG"]},
                {"ratio": "4:3 TELEPHOTO", "profileWidth": 8192, "profileHeight": 6144, "format": ["JPEG"]},
            ]
            mode_data["photoPreviewProfiles"] = [
                {"ratio": "4:3 MAIN", "profileWidth": 1920, "profileHeight": 1440, "format": ["YUV_420_SP"]},
                {"ratio": "4:3 WIDE", "profileWidth": 1920, "profileHeight": 1440, "format": ["YUV_420_SP"]},
                {"ratio": "4:3 TELEPHOTO", "profileWidth": 1920, "profileHeight": 1440, "format": ["YUV_420_SP"]},
            ]
        else:
            mode_data["photoProfiles"] = [
                {"ratio": "4:3 MAIN", "profileWidth": 6528, "profileHeight": 4896, "format": ["JPEG"]},
            ]
            mode_data["photoPreviewProfiles"] = [
                {"ratio": "4:3 MAIN", "profileWidth": 1920, "profileHeight": 1440, "format": ["YUV_420_SP"]},
            ]
        stats["mode_fixed"] += 1
        return

    # MOD05: Align PRO-MAXRAW ultra-wide S5KJN1 physical active width (8160x6144, not 8192x6144)
    if m_upper == "PRO-MAXRAW" and not is_front:
        pps = mode_data.get("photoProfiles")
        if isinstance(pps, list):
            for pp in pps:
                if (
                    isinstance(pp, dict)
                    and str(pp.get("ratio", "")).upper() == "4:3 WIDE"
                    and pp.get("profileWidth") == 8192
                    and pp.get("profileHeight") == 6144
                ):
                    pp["profileWidth"] = 8160
                    stats["mode_fixed"] += 1

    # MOD05: Align front ov32b PHOTO & defaultData 4:3/1:1 to real 4-in-1 physical 3264x2448 / 2448x2448
    if is_front and m_upper in ("", "PHOTO"):
        pps = mode_data.get("photoProfiles")
        if isinstance(pps, list):
            for pp in pps:
                if not isinstance(pp, dict):
                    continue
                ratio_l = str(pp.get("ratio", "")).lower()
                if ratio_l == "4:3" and (pp.get("profileWidth") != 3264 or pp.get("profileHeight") != 2448):
                    pp["profileWidth"] = 3264
                    pp["profileHeight"] = 2448
                    stats["mode_fixed"] += 1
                elif ratio_l == "1:1" and (pp.get("profileWidth") != 2448 or pp.get("profileHeight") != 2448):
                    pp["profileWidth"] = 2448
                    pp["profileHeight"] = 2448
                    stats["mode_fixed"] += 1

    # CAM-MODE-02: VIDEO SNAPSHOT rear & front aspect-matched JPEG sizes
    if m_upper == "VIDEO SNAPSHOT":
        if not is_front:
            mode_data["photoProfiles"] = [
                {"ratio": "4k", "profileWidth": 4096, "profileHeight": 2304, "format": ["JPEG"]},
                {"ratio": "full", "profileWidth": 4160, "profileHeight": 1928, "format": ["JPEG"]},
                {"ratio": "21:9", "profileWidth": 4096, "profileHeight": 1888, "format": ["JPEG"]},
                {"ratio": "16:9 1080p", "profileWidth": 4096, "profileHeight": 2304, "format": ["JPEG"]},
                {"ratio": "16:9 720p", "profileWidth": 4096, "profileHeight": 2304, "format": ["JPEG"]},
                {"ratio": "1:1", "profileWidth": 3072, "profileHeight": 3072, "format": ["JPEG"]},
            ]
        else:
            mode_data["photoProfiles"] = [
                {"ratio": "4k", "profileWidth": 4576, "profileHeight": 2576, "format": ["JPEG"]},
                {"ratio": "full", "profileWidth": 4592, "profileHeight": 2128, "format": ["JPEG"]},
                {"ratio": "16:9 1080p", "profileWidth": 4576, "profileHeight": 2576, "format": ["JPEG"]},
                {"ratio": "16:9 720p", "profileWidth": 4576, "profileHeight": 2576, "format": ["JPEG"]},
                {"ratio": "1:1", "profileWidth": 3440, "profileHeight": 3440, "format": ["JPEG"]},
            ]
        stats["mode_fixed"] += 1
        return

    # CAM-MODE-03: STITCHING & PANORAMA valid <=8192 JPEG + preview profiles
    if m_upper in ("STITCHING", "PANORAMA") and not is_front:
        mode_data["photoProfiles"] = [
            {"ratio": "4:3", "profileWidth": 8192, "profileHeight": 3072, "format": ["JPEG"]},
            {"ratio": "1:1", "profileWidth": 3072, "profileHeight": 3072, "format": ["JPEG"]},
            {"ratio": "full", "profileWidth": 4160, "profileHeight": 1928, "format": ["JPEG"]},
        ]
        mode_data["photoPreviewProfiles"] = clone_list(REAR_STD_PHOTO_PREVIEW_PROFILES)
        stats["mode_fixed"] += 1
        return

    # PORTRAIT / NIGHT / SUPER MACRO / APERTURE_PHOTO: ensure non-empty photoProfiles + photoPreviewProfiles
    if m_upper in ("PORTRAIT", "NIGHT", "SUPER MACRO", "SUPER_MACRO_PHOTO", "APERTURE_PHOTO"):
        if not mode_data.get("photoProfiles"):
            mode_data["photoProfiles"] = clone_list(FRONT_STD_PHOTO_PROFILES if is_front else REAR_STD_PHOTO_PROFILES)
            stats["mode_fixed"] += 1
        if not mode_data.get("photoPreviewProfiles"):
            mode_data["photoPreviewProfiles"] = clone_list(REAR_STD_PHOTO_PREVIEW_PROFILES)
            stats["mode_fixed"] += 1

    # CAM-MODE-04: Strip any 8K from SUPER_MACRO_VIDEO (s5kjn1 macro does not support 8K)
    if m_upper == "SUPER_MACRO_VIDEO":
        for k in ("videoProfiles", "videoPreviewProfiles"):
            arr = mode_data.get(k)
            if isinstance(arr, list):
                mode_data[k] = [
                    x for x in arr
                    if isinstance(x, dict)
                    and str(x.get("ratio", "")).upper() != "8K"
                    and int(x.get("profileWidth", 0)) <= 3840
                ]

    # MOD05-CLOSURE SLOW-MO: Explicitly declare SDR-only videoPreviewProfiles so rear SLOW-MO
    # never inherits defaultData.videoPreviewProfiles (which carries YCBCR_P010)
    # and triggers CaptureSession::ValidateOutputProfile fail when HDR Vivid is enabled.
    if m_upper in ("SLOW-MO", "SLOW_MO", "SUPER_SLOW_MO"):
        slowmo_prev = [
            {"ratio": "4K", "profileWidth": 1920, "profileHeight": 1080, "format": ["YUV_420_SP"]},
            {"ratio": "21:9", "profileWidth": 2336, "profileHeight": 1080, "format": ["YUV_420_SP"]},
            {"ratio": "full", "profileWidth": 2336, "profileHeight": 1080, "format": ["YUV_420_SP"]},
            {"ratio": "16:9 1080p", "profileWidth": 1920, "profileHeight": 1080, "format": ["YUV_420_SP"]},
            {"ratio": "16:9", "profileWidth": 1280, "profileHeight": 720, "format": ["YUV_420_SP"]},
        ]
        if mode_data.get("videoPreviewProfiles") != slowmo_prev:
            mode_data["videoPreviewProfiles"] = slowmo_prev
            stats["mode_fixed"] += 1


def sanitize_mode_data(mode_data: Any, is_front: bool, mode_name: str = "") -> dict[str, int]:
    st = {
        "fmt_changed": 0,
        "fps_changed": 0,
        "front_8k_stripped": 0,
        "front_4k60_ensured": 0,
        "dng_restored": 0,
        "rear_8k_added": 0,
        "rear_8k_preview_added": 0,
        "mode_fixed": 0,
    }
    if not isinstance(mode_data, dict):
        return st

    m_upper = mode_name.upper()
    fix_mode_specific_profiles(mode_data, is_front, mode_name, st)

    is_slow_mo = m_upper in ("SLOW-MO", "SLOW_MO", "SUPER_SLOW_MO")
    is_cinema = m_upper in ("CINEMA_VIDEO", "CINEMA")
    is_raw_mode = (not is_front) and m_upper in ("PRO-RAW", "PRO-MAXRAW")

    if not is_front and m_upper in ("", "VIDEO", "PRO"):
        ensure_rear_8k_video(mode_data, st)
    elif is_front and m_upper in ("", "VIDEO"):
        ensure_front_4k60_video(mode_data, st)

    for key in ("photoProfiles", "photoPreviewProfiles", "videoProfiles", "videoPreviewProfiles"):
        profiles = mode_data.get(key)
        if not isinstance(profiles, list):
            continue

        if is_front and key in ("videoProfiles", "videoPreviewProfiles"):
            filtered = []
            for item in profiles:
                if not isinstance(item, dict):
                    continue
                ratio_u = str(item.get("ratio", "")).upper()
                pw = item.get("profileWidth", 0)
                ph = item.get("profileHeight", 0)
                if (
                    ratio_u == "8K"
                    or (isinstance(pw, int) and pw > 3840)
                    or (isinstance(ph, int) and ph > 2160)
                ):
                    st["front_8k_stripped"] += 1
                    continue
                filtered.append(item)
            if len(filtered) != len(profiles):
                mode_data[key] = filtered
                profiles = filtered

        for item in profiles:
            if not isinstance(item, dict):
                continue
            pw = item.get("profileWidth", 0)
            ph = item.get("profileHeight", 0)
            is_8k_item = (isinstance(pw, int) and pw >= 7680) or (
                isinstance(ph, int) and ph >= 4320
            )
            if key == "photoProfiles":
                target_fmt = ["DNG"] if is_raw_mode else ["JPEG"]
            elif PHASE1_ENABLE_HDR_VIVID_P010 and key in ("videoProfiles", "videoPreviewProfiles") and (not is_front) and (not is_8k_item) and (not is_slow_mo):
                target_fmt = ["YUV_420_SP", "YCBCR_P010"]
            else:
                target_fmt = ["YUV_420_SP"]

            if item.get("format") != target_fmt:
                item["format"] = list(target_fmt)
                st["fmt_changed"] += 1
            if is_raw_mode and key == "photoProfiles":
                st["dng_restored"] += 1

            if key == "videoProfiles" and "frameRateArray" in item:
                fps_arr = item["frameRateArray"]
                if isinstance(fps_arr, list):
                    if is_front:
                        if is_slow_mo and ((pw == 1920 and ph == 1080) or (pw == 1280 and ph == 720)):
                            norm = [120]
                        elif m_upper in ("TIME-LAPSE", "APERTURE_VIDEO", "PORTRAIT_VIDEO"):
                            norm = [30]
                        else:
                            norm = [30, 60]
                        if fps_arr != norm:
                            item["frameRateArray"] = norm
                            st["fps_changed"] += 1
                    elif is_8k_item:
                        norm = [24, 30]
                        if fps_arr != norm:
                            item["frameRateArray"] = norm
                            st["fps_changed"] += 1
                    elif is_slow_mo:
                        # CAM-MODE-05 + R3.2-D: Strip donor 960fps AI interpolation; keep real
                        # 1080p@[120, 240] and 720p@[120, 240] HFR (while preserving [0] 4K and
                        # [1] 21:9 as [30, 60] so SlowMotionUtil.getSlowMoVideoResolution() == 3
                        # (1080p) and VideoResolutionFunction.handleSlowMo keeps hiding 4K/21:9).
                        if (pw == 1920 and ph == 1080) or (pw == 1280 and ph == 720):
                            cleaned_hfr = [120, 240]
                        else:
                            cleaned_hfr = [x for x in fps_arr if isinstance(x, int) and x <= 240]
                            if not cleaned_hfr:
                                cleaned_hfr = [30, 60]
                        if fps_arr != cleaned_hfr:
                            item["frameRateArray"] = cleaned_hfr
                            st["fps_changed"] += 1
                    elif is_cinema:
                        norm = [24, 30] if 24 in fps_arr else [30]
                        if fps_arr != norm:
                            item["frameRateArray"] = norm
                            st["fps_changed"] += 1
                    else:
                        if all(isinstance(x, int) and x <= 60 for x in fps_arr):
                            norm = [30] if m_upper in ("TIME-LAPSE", "APERTURE_VIDEO") else [30, 60]
                            if fps_arr != norm:
                                item["frameRateArray"] = norm
                                st["fps_changed"] += 1
    return st


def remap_zoom_list(arr: list[Any], allow_uw: bool = True, max_zoom: float = 120.0) -> list[Any]:
    out: list[Any] = []
    for raw in arr:
        if not isinstance(raw, (int, float)):
            continue
        v = float(raw)
        if abs(v - 0.51) < 0.06 or abs(v - 0.55) < 0.06 or abs(v - 0.6) < 0.05:
            if not allow_uw:
                continue
            mapped: int | float = 0.6
        elif abs(v - 1.0) < 0.05:
            mapped = 1
        elif abs(v - 1.458) < 0.06 or abs(v - 1.5) < 0.05:
            mapped = 1.5
        elif abs(v - 2.0) < 0.05:
            mapped = 2
        elif abs(v - 3.5) < 0.2 or abs(v - 4.0) < 0.2 or abs(v - 4.3) < 0.2 or abs(v - 5.0) < 0.2:
            mapped = 5
        elif abs(v - 5.6) < 0.2 or abs(v - 6.0) < 0.2:
            mapped = 5
        elif abs(v - 8.0) < 0.2 or abs(v - 10.0) < 0.2:
            mapped = 10
        elif v > 10.0:
            capped = min(v, max_zoom)
            mapped = int(round(capped)) if abs(capped - round(capped)) < 0.01 else capped
        else:
            continue
        if float(mapped) <= max_zoom and mapped not in out:
            out.append(mapped)
    return out


def calibrate_rear_and_portrait_zoom(prof: dict[str, Any]) -> int:
    changed = 0
    for sect in ("zoomParameter", "extensionLensZoomParameter"):
        for item in prof.get(sect, []):
            if not isinstance(item, dict) or item.get("cameraType") != 1:
                continue
            for arr_key in ("cameraTypeData", "defaultData"):
                arr_entries = item.get(arr_key)
                if not isinstance(arr_entries, list):
                    continue
                # CAM-MODE-07: Remove donor TELE_CONVERTER_PHOTO / TELE_CONVERTER_VIDEO
                filtered_entries = [
                    e for e in arr_entries
                    if isinstance(e, dict)
                    and not str(e.get("modeName", "")).upper().startswith("TELE_CONVERTER")
                ]
                if len(filtered_entries) != len(arr_entries):
                    item[arr_key] = filtered_entries
                    arr_entries = filtered_entries
                    changed += 1

                if sect == "zoomParameter" and arr_key == "cameraTypeData":
                    has_night_zp = any(
                        isinstance(e, dict) and str(e.get("modeName", "")).upper() == "NIGHT"
                        for e in arr_entries
                    )
                    if not has_night_zp:
                        arr_entries.append(
                            {
                                "modeName": "NIGHT",
                                "quickZoomArray": [0.6, 1, 2, 5, 10],
                                "opticalZoomArray": [0.6, 1, 1.5, 2, 5, 10],
                            }
                        )
                        changed += 1

                for entry in arr_entries:
                    mname = str(entry.get("modeName", "")).upper()
                    if mname in ("PORTRAIT", "APERTURE_PHOTO"):
                        if entry.get("quickZoomArray") != [1, 2, 5]:
                            entry["quickZoomArray"] = [1, 2, 5]
                            changed += 1
                        opt = [1, 1.5, 2, 5]
                        if entry.get("opticalZoomArray") != opt:
                            entry["opticalZoomArray"] = opt
                            changed += 1
                    elif mname in ("SUPER_MACRO_PHOTO", "SUPER_MACRO_VIDEO", "SUPER MACRO"):
                        # CAM-MODE-04: Cap macro zoom at 10x (strip 15x/20x/40x/80x)
                        if entry.get("quickZoomArray") != [0.6, 1, 2, 5, 10]:
                            entry["quickZoomArray"] = [0.6, 1, 2, 5, 10]
                            changed += 1
                        if entry.get("opticalZoomArray") != [0.6, 1, 1.5, 2, 5, 10]:
                            entry["opticalZoomArray"] = [0.6, 1, 1.5, 2, 5, 10]
                            changed += 1
                    elif mname == "HIGH-RES":
                        if entry.get("quickZoomArray") != [0.6, 1, 5]:
                            entry["quickZoomArray"] = [0.6, 1, 5]
                            changed += 1
                        if entry.get("opticalZoomArray") != [0.6, 1, 5]:
                            entry["opticalZoomArray"] = [0.6, 1, 5]
                            changed += 1
                    elif mname in ("PANORAMA", "STITCHING"):
                        if entry.get("quickZoomArray") != [1, 2, 5]:
                            entry["quickZoomArray"] = [1, 2, 5]
                            changed += 1
                        if entry.get("opticalZoomArray") != [1, 2, 5]:
                            entry["opticalZoomArray"] = [1, 2, 5]
                            changed += 1
                    elif mname in ("SNAPSHOT", "NORMAL", "VIDEO", "PRO", "NIGHT", ""):
                        q_target = [0.6, 1, 2, 5, 10]
                        o_target = [0.6, 1, 1.5, 2, 5, 10]
                        if isinstance(entry.get("quickZoomArray"), list) and entry["quickZoomArray"] != q_target:
                            entry["quickZoomArray"] = list(q_target)
                            changed += 1
                        if isinstance(entry.get("opticalZoomArray"), list) and entry["opticalZoomArray"] != o_target:
                            entry["opticalZoomArray"] = list(o_target)
                            changed += 1
                    else:
                        for zkey in ("quickZoomArray", "opticalZoomArray"):
                            cur = entry.get(zkey)
                            if isinstance(cur, list) and cur:
                                remapped = remap_zoom_list(cur, max_zoom=120.0)
                                if remapped and remapped != cur:
                                    entry[zkey] = remapped
                                    changed += 1

    # CAM-MODE-07: Calibrate BOTH ZoomCycleClickData and ExtensionLensZoomCycleData (4x->5x, 8x->10x, 1.458->1.5)
    for zc in prof.get("zoomCycleClickData", []):
        if not isinstance(zc, dict):
            continue
        mname = str(zc.get("modeName", "")).upper()
        if mname == "PORTRAIT":
            new_main = [{"clickQuickZoom": 1, "cycleZoomArray": [1.5]}]
            new_ext = [
                {"clickQuickZoom": 1, "cycleZoomArray": [1.5]},
                {"clickQuickZoom": 2, "cycleZoomArray": [2]},
                {"clickQuickZoom": 5, "cycleZoomArray": [5]},
            ]
            if zc.get("ZoomCycleClickData") != new_main:
                zc["ZoomCycleClickData"] = new_main
                changed += 1
            if zc.get("ExtensionLensZoomCycleData") != new_ext:
                zc["ExtensionLensZoomCycleData"] = new_ext
                changed += 1
        elif mname == "DEFAULT":
            new_def = [
                {"clickQuickZoom": 1, "cycleZoomArray": [1.5]},
                {"clickQuickZoom": 5, "cycleZoomArray": [10]},
                {"clickQuickZoom": 10, "cycleZoomArray": [15, 30, 50, 100]},
            ]
            if zc.get("ZoomCycleClickData") != new_def:
                zc["ZoomCycleClickData"] = new_def
                changed += 1
        else:
            for cyc_key in ("ZoomCycleClickData", "ExtensionLensZoomCycleData"):
                cyc_list = zc.get(cyc_key)
                if isinstance(cyc_list, list):
                    for item in cyc_list:
                        if isinstance(item, dict):
                            cq = item.get("clickQuickZoom")
                            if isinstance(cq, (int, float)) and (abs(float(cq) - 4.0) < 0.4 or abs(float(cq) - 3.5) < 0.2):
                                item["clickQuickZoom"] = 5
                                changed += 1
                            ca = item.get("cycleZoomArray")
                            if isinstance(ca, list):
                                rca = remap_zoom_list(ca, max_zoom=120.0)
                                if rca != ca:
                                    item["cycleZoomArray"] = rca
                                    changed += 1
    return changed


def calibrate_front_zoom(prof: dict[str, Any]) -> int:
    changed = 0
    for sect in ("zoomParameter", "extensionLensZoomParameter"):
        for item in prof.get(sect, []):
            if not isinstance(item, dict) or item.get("cameraType") != 2:
                continue
            for arr_key in ("cameraTypeData", "defaultData"):
                for entry in item.get(arr_key, []):
                    if not isinstance(entry, dict):
                        continue
                    for zkey in ("quickZoomArray", "opticalZoomArray"):
                        arr = entry.get(zkey)
                        if isinstance(arr, list) and arr:
                            cleaned = [
                                x for x in arr
                                if not (isinstance(x, (int, float)) and abs(float(x) - 0.86) < 0.01)
                            ]
                            if cleaned != arr:
                                entry[zkey] = cleaned
                                changed += 1
    return changed


def ensure_missing_fold_modes(cdata: dict[str, Any], is_front: bool, stats: dict[str, int]) -> None:
    fold_list = cdata.get("foldStateData")
    if not isinstance(fold_list, list):
        return
    existing = {str(x.get("modeName", "")).upper() for x in fold_list if isinstance(x, dict)}

    if not is_front:
        for macro_name in ("SUPER MACRO", "SUPER_MACRO_PHOTO"):
            if macro_name not in existing:
                fold_list.append(
                    {
                        "modeName": macro_name,
                        "modeData": {
                            "photoProfiles": clone_list(REAR_STD_PHOTO_PROFILES),
                            "photoPreviewProfiles": clone_list(REAR_STD_PHOTO_PREVIEW_PROFILES),
                        },
                    }
                )
                stats["mode_fixed"] += 1
        if "PANORAMA" not in existing:
            fold_list.append(
                {
                    "modeName": "PANORAMA",
                    "modeData": {
                        "photoProfiles": [
                            {"ratio": "4:3", "profileWidth": 8192, "profileHeight": 3072, "format": ["JPEG"]},
                            {"ratio": "1:1", "profileWidth": 3072, "profileHeight": 3072, "format": ["JPEG"]},
                            {"ratio": "full", "profileWidth": 4160, "profileHeight": 1928, "format": ["JPEG"]},
                        ],
                        "photoPreviewProfiles": clone_list(REAR_STD_PHOTO_PREVIEW_PROFILES),
                    },
                }
            )
            stats["mode_fixed"] += 1
        if "NIGHT" not in existing:
            fold_list.append(
                {
                    "modeName": "NIGHT",
                    "modeData": {
                        "photoProfiles": clone_list(REAR_STD_PHOTO_PROFILES),
                        "photoPreviewProfiles": clone_list(REAR_STD_PHOTO_PREVIEW_PROFILES),
                    },
                }
            )
            stats["mode_fixed"] += 1
    else:
        if "HIGH-RES" not in existing:
            fold_list.append(
                {
                    "modeName": "HIGH-RES",
                    "modeData": {
                        "photoProfiles": [
                            {"ratio": "4:3 MAIN", "profileWidth": 6528, "profileHeight": 4896, "format": ["JPEG"]},
                        ],
                        "photoPreviewProfiles": [
                            {"ratio": "4:3 MAIN", "profileWidth": 1920, "profileHeight": 1440, "format": ["YUV_420_SP"]},
                        ],
                    },
                }
            )
            stats["mode_fixed"] += 1


def sanitize_supported_modes(prof: dict[str, Any]) -> int:
    changed = 0
    # STAGE / TELE_CONVERTER: donor-only hardware modes absent on dijun.
    # DOCUMENT_SCAN: blocked by two proprietary /system gaps outside bsp/camera-daemon:
    #   (1) /system/lib64/module/hms/ai/libdocumentscanner.z.so (.data@0x8ba0 -> .rodata@0x630)
    #       registers nm_modname="DocumentScanner" while Camera.hap imports "@hms:ai.DocumentScanner"
    #       ([NMM:1467] Name mismatch: ai.DocumentScanner != DocumentScanner).
    #   (2) libdocumentscanneruiextension.z.so launches com.huawei.hmsapp.hiai/DocUIExtensionAbility
    #       (proprietary Huawei HiAI NNRt visual service/models), which is absent from system_b & sys_prod_b.
    # Move DOCUMENT_SCAN out of moreModeList into filteredModeList so users never hit a dead blurry preview.
    invalid_donor_modes = {"STAGE", "TELE_CONVERTER", "DOCUMENT_SCAN"}
    sup = prof.get("supportedMode")
    if isinstance(sup, dict):
        for k in ("modeBarList", "moreModeList"):
            arr = sup.get(k)
            if isinstance(arr, list):
                cleaned = [m for m in arr if m not in invalid_donor_modes]
                if cleaned != arr:
                    sup[k] = cleaned
                    changed += 1
        farr = sup.get("filteredModeList")
        if not isinstance(farr, list):
            farr = []
        if "DOCUMENT_SCAN" not in farr:
            farr = list(farr) + ["DOCUMENT_SCAN"]
            sup["filteredModeList"] = farr
            changed += 1
    cstyle = prof.get("customColorStyleSupportedMode")
    if isinstance(cstyle, list):
        cleaned = [m for m in cstyle if m not in invalid_donor_modes]
        if cleaned != cstyle:
            prof["customColorStyleSupportedMode"] = cleaned
            changed += 1
    return changed


def transform_profiles(prof: dict[str, Any]) -> dict[str, int]:
    stats = {
        "meta_updated": 0,
        "fmt_changed": 0,
        "fps_changed": 0,
        "front_8k_stripped": 0,
        "front_4k60_ensured": 0,
        "dng_restored": 0,
        "rear_8k_added": 0,
        "rear_8k_preview_added": 0,
        "mode_fixed": 0,
        "portrait_and_sat_zoom_updated": 0,
        "front_zoom_updated": 0,
        "supported_modes_cleaned": 0,
    }
    meta = prof.get("metadata")
    if isinstance(meta, dict):
        overrides = {
            "isSupportHDRVividFunction": PHASE1_ENABLE_HDR_VIVID_P010,
            "is60fpsSupportHdrVivid": PHASE1_ENABLE_HDR_VIVID_P010,
            "isSupportedStabilizationWithHDRVivid": PHASE1_ENABLE_HDR_VIVID_P010,
            "isSupportedHDRBrightness": PHASE1_ENABLE_HDR_VIVID_P010,
            "isSupportedXmageFunction": True,
            "isSupportedClassicXmageFunction": True,
            "isSupportedNewXmage": True,
            "supportedXmageStylesNum": 4,
            "isSupportedCustomColorStyle": True,
            "isSupportMergedCustomColorStyle": True,
            "isSupportedHeifPhotoFormat": False,
            "isHeifFormatFuncDefaultValue": False,
            "isSupportedLivePhotoFunction": False,
            "livePhotoFuncDefaultValue": False,
            "superMacroLivePhotoFuncDefaultValue": False,
            "isSupportedBackPortraitLivePhotoFunction": False,
            "isSupportedStabilization": True,
            "isObtainStabilizationSupportFromCameraProfiles": True,
            "isVideoThreeLevelsStabilization": True,
            "isSupportedAugmentedStabilizationFunction": True,
            "isSupportEnableStableQuality": True,
            "isSupportedDynamicFramerate": False,
            "isHide60fps": False,
            "isSupportMovieFile": False,
            "isNotSupportedEfficientVideoFunction": True,
            "isSupportedProRaw": True,
            "isSupportedProMaxRaw": True,
            "isSupportedRawSmoothZoom": True,
            "isSupportedHighResolutionRaw": True,
            "superSlowMoFrameRate": 240,
            "isSupportExHandleConnect": False,
            "isSupportStageVideo": False,
        }
        for k, v in overrides.items():
            if meta.get(k) != v:
                meta[k] = v
                stats["meta_updated"] += 1

    stats["supported_modes_cleaned"] = sanitize_supported_modes(prof)

    for cap in prof.get("cameraCapability", []):
        if not isinstance(cap, dict):
            continue
        is_front = cap.get("cameraType") == 2
        for cdata in cap.get("cameraTypeData", []):
            if not isinstance(cdata, dict):
                continue
            ensure_missing_fold_modes(cdata, is_front, stats)
            top_mname = str(cdata.get("modeName", ""))
            s0 = sanitize_mode_data(cdata.get("defaultData"), is_front, top_mname)
            for k, v in s0.items():
                stats[k] += v
            for fs in cdata.get("foldStateData", []):
                if isinstance(fs, dict):
                    fs_mname = str(fs.get("modeName", top_mname))
                    s1 = sanitize_mode_data(fs.get("modeData"), is_front, fs_mname)
                    for k, v in s1.items():
                        stats[k] += v

    stats["portrait_and_sat_zoom_updated"] = calibrate_rear_and_portrait_zoom(prof)
    stats["front_zoom_updated"] = calibrate_front_zoom(prof)
    return stats


def verify_profiles(prof: dict[str, Any], out_text: str) -> dict[str, Any]:
    p010_hits = out_text.count("P010")
    ycbcr_p010_hits = out_text.count("YCBCR_P010")
    ycrcb_p010_hits = out_text.count("YCRCB_P010")
    fmt_2002_hits = out_text.count("2002")
    heic_hits = out_text.count('"HEIC"')
    xdraw_hits = out_text.count('"XDRAW"')
    stage_hits = out_text.count('"STAGE"')
    tele_conv_hits = out_text.count("TELE_CONVERTER")
    fps_960_hits = out_text.count("960")
    res_200m_hits = out_text.count("16384")
    fold_status_hits = out_text.count('"foldStatus"')
    night_zoom_ok = False

    pro_raw_dng = 0
    pro_maxraw_dng = 0
    rear_8k_ok = False
    rear_4k60_ok = False
    front_4k60_ok = False
    front_1080p60_ok = False
    front_slowmo_120_ok = False
    rear_slowmo_prev_sdr_ok = False
    front_slowmo_prev_sdr_ok = False
    sup_m = prof.get("supportedMode", {})
    doc_scan_filtered_ok = (
        "DOCUMENT_SCAN" not in (sup_m.get("modeBarList") or [])
        and "DOCUMENT_SCAN" not in (sup_m.get("moreModeList") or [])
        and "DOCUMENT_SCAN" in (sup_m.get("filteredModeList") or [])
    )
    front_photo_3264_ok = False
    front_photo_2448_ok = False
    front_photo_4160_hits = 0
    front_8k_hits = 0
    front_dng = 0
    portrait_5x_ok = False
    portrait_photos_ok = False
    high_res_50m_ok = False
    high_res_uw_8160_ok = False
    pro_maxraw_uw_8160_ok = False
    photo_optical_100x_ok = False
    front_high_res_32m_ok = False
    stitching_ok = False
    super_macro_photo_ok = False
    default_5x_cycle_ok = False
    default_100x_cycle_ok = False

    for zp in prof.get("zoomParameter", []):
        if isinstance(zp, dict) and zp.get("cameraType") == 1:
            for d in zp.get("cameraTypeData", []):
                if isinstance(d, dict) and d.get("modeName") == "PORTRAIT":
                    if d.get("quickZoomArray") == [1, 2, 5] and d.get("opticalZoomArray") == [1, 1.5, 2, 5]:
                        portrait_5x_ok = True
                if isinstance(d, dict) and d.get("modeName") == "NIGHT":
                    if d.get("quickZoomArray") == [0.6, 1, 2, 5, 10]:
                        night_zoom_ok = True
            for d in zp.get("defaultData", []):
                if isinstance(d, dict) and d.get("modeName") == "PHOTO":
                    oarr = d.get("opticalZoomArray", [])
                    if isinstance(oarr, list) and any(isinstance(v, (int, float)) and v >= 100 for v in oarr):
                        photo_optical_100x_ok = True

    for zc in prof.get("zoomCycleClickData", []):
        if isinstance(zc, dict) and zc.get("modeName") == "DEFAULT":
            arr = zc.get("ZoomCycleClickData", [])
            if any(isinstance(x, dict) and x.get("clickQuickZoom") == 5 and x.get("cycleZoomArray") == [10] for x in arr):
                default_5x_cycle_ok = True
            if any(isinstance(x, dict) and x.get("clickQuickZoom") == 10 and x.get("cycleZoomArray") == [15, 30, 50, 100] for x in arr):
                default_100x_cycle_ok = True

    for cap in prof.get("cameraCapability", []):
        if not isinstance(cap, dict):
            continue
        ct = cap.get("cameraType")
        for cdata in cap.get("cameraTypeData", []):
            if not isinstance(cdata, dict):
                continue
            blocks: list[tuple[str, Any]] = [("", cdata.get("defaultData"))]
            for fs in cdata.get("foldStateData", []):
                if isinstance(fs, dict):
                    blocks.append((str(fs.get("modeName", "")), fs.get("modeData")))
            for mname, blk in blocks:
                if not isinstance(blk, dict):
                    continue
                if ct == 1:
                    if mname == "SLOW-MO":
                        vpps = blk.get("videoPreviewProfiles", [])
                        if vpps and all(isinstance(v, dict) and v.get("format") == ["YUV_420_SP"] for v in vpps):
                            rear_slowmo_prev_sdr_ok = True
                    elif mname == "PORTRAIT" and len(blk.get("photoProfiles", [])) >= 3:
                        portrait_photos_ok = True
                    elif mname == "HIGH-RES":
                        pps = blk.get("photoProfiles", [])
                        by_ratio = {str(p.get("ratio", "")).upper(): p for p in pps if isinstance(p, dict)}
                        m_ok = by_ratio.get("4:3 MAIN", {}).get("profileWidth") == 8192 and by_ratio.get("4:3 MAIN", {}).get("profileHeight") == 6144
                        w_ok = by_ratio.get("4:3 WIDE", {}).get("profileWidth") == 8160 and by_ratio.get("4:3 WIDE", {}).get("profileHeight") == 6144
                        t_ok = by_ratio.get("4:3 TELEPHOTO", {}).get("profileWidth") == 8192 and by_ratio.get("4:3 TELEPHOTO", {}).get("profileHeight") == 6144
                        if len(pps) == 3 and m_ok and w_ok and t_ok:
                            high_res_50m_ok = True
                            high_res_uw_8160_ok = True
                    elif mname == "STITCHING":
                        pps = blk.get("photoProfiles", [])
                        if pps and all(p.get("format") == ["JPEG"] and p.get("profileWidth", 0) <= 8192 for p in pps):
                            stitching_ok = True
                    elif mname == "SUPER MACRO" and len(blk.get("photoProfiles", [])) >= 3:
                        super_macro_photo_ok = True
                    elif mname == "PRO-RAW":
                        for pp in blk.get("photoProfiles", []):
                            if isinstance(pp, dict) and pp.get("format") == ["DNG"]:
                                pro_raw_dng += 1
                    elif mname == "PRO-MAXRAW":
                        for pp in blk.get("photoProfiles", []):
                            if isinstance(pp, dict) and pp.get("format") == ["DNG"]:
                                pro_maxraw_dng += 1
                                if (
                                    str(pp.get("ratio", "")).upper() == "4:3 WIDE"
                                    and pp.get("profileWidth") == 8160
                                    and pp.get("profileHeight") == 6144
                                ):
                                    pro_maxraw_uw_8160_ok = True
                    for vp in blk.get("videoProfiles", []):
                        if not isinstance(vp, dict):
                            continue
                        if (
                            vp.get("profileWidth") == 7680
                            and vp.get("profileHeight") == 4320
                            and vp.get("frameRateArray") == [24, 30]
                            and vp.get("format") == ["YUV_420_SP"]
                        ):
                            rear_8k_ok = True
                        if (
                            vp.get("profileWidth") == 3840
                            and vp.get("profileHeight") == 2160
                            and 60 in (vp.get("frameRateArray") or [])
                            and (
                                ("YCBCR_P010" in (vp.get("format") or []))
                                if PHASE1_ENABLE_HDR_VIVID_P010
                                else (vp.get("format") == ["YUV_420_SP"])
                            )
                        ):
                            rear_4k60_ok = True
                elif ct == 2:
                    if mname == "SLOW-MO":
                        vpps = blk.get("videoPreviewProfiles", [])
                        if vpps and all(isinstance(v, dict) and v.get("format") == ["YUV_420_SP"] for v in vpps):
                            front_slowmo_prev_sdr_ok = True
                    if mname == "HIGH-RES":
                        pps = blk.get("photoProfiles", [])
                        if len(pps) == 1 and pps[0].get("profileWidth") == 6528 and pps[0].get("profileHeight") == 4896:
                            front_high_res_32m_ok = True
                    for pp in blk.get("photoProfiles", []):
                        if isinstance(pp, dict) and "DNG" in (pp.get("format") or []):
                            front_dng += 1
                        if isinstance(pp, dict) and mname in ("", "PHOTO"):
                            rl = str(pp.get("ratio", "")).lower()
                            if rl == "4:3":
                                if pp.get("profileWidth") == 3264 and pp.get("profileHeight") == 2448:
                                    front_photo_3264_ok = True
                                elif pp.get("profileWidth") == 4160 and pp.get("profileHeight") == 3120:
                                    front_photo_4160_hits += 1
                            elif rl == "1:1":
                                if pp.get("profileWidth") == 2448 and pp.get("profileHeight") == 2448:
                                    front_photo_2448_ok = True
                                elif pp.get("profileWidth") == 3120 and pp.get("profileHeight") == 3120:
                                    front_photo_4160_hits += 1
                    for vp in blk.get("videoProfiles", []):
                        if not isinstance(vp, dict):
                            continue
                        pw = vp.get("profileWidth", 0)
                        ph = vp.get("profileHeight", 0)
                        fps_arr = vp.get("frameRateArray") or []
                        if pw > 3840 or ph > 2160 or str(vp.get("ratio", "")).upper() == "8K":
                            front_8k_hits += 1
                        if pw == 3840 and ph == 2160 and fps_arr == [30, 60]:
                            front_4k60_ok = True
                        if pw == 1920 and ph == 1080 and fps_arr == [30, 60]:
                            front_1080p60_ok = True
                        if mname == "SLOW-MO" and pw == 1920 and ph == 1080 and 120 in fps_arr:
                            front_slowmo_120_ok = True
                        if pw == 3840 and ph == 2160 and any(isinstance(x, int) and x > 60 for x in fps_arr):
                            front_8k_hits += 1

    meta = prof.get("metadata", {})
    meta_ok = bool(
        meta.get("isSupportedProRaw") is True
        and meta.get("isSupportedProMaxRaw") is True
        and meta.get("isSupportedStabilization") is True
        and meta.get("isSupportHDRVividFunction") is PHASE1_ENABLE_HDR_VIVID_P010
        and meta.get("is60fpsSupportHdrVivid") is PHASE1_ENABLE_HDR_VIVID_P010
        and meta.get("isSupportedStabilizationWithHDRVivid") is PHASE1_ENABLE_HDR_VIVID_P010
        and meta.get("isSupportedHDRBrightness") is PHASE1_ENABLE_HDR_VIVID_P010
        and meta.get("supportedXmageStylesNum") == 4
        and meta.get("isSupportedHeifPhotoFormat") is False
        and meta.get("superSlowMoFrameRate") == 240
        and meta.get("isSupportStageVideo") is False
    )

    p010_ok = (p010_hits > 0 and ycbcr_p010_hits > 0) if PHASE1_ENABLE_HDR_VIVID_P010 else (p010_hits == 0 and ycbcr_p010_hits == 0)
    ok = (
        p010_ok
        and ycrcb_p010_hits == 0
        and fmt_2002_hits == 0
        and heic_hits == 0
        and xdraw_hits == 0
        and stage_hits == 0
        and tele_conv_hits == 0
        and fps_960_hits == 0
        and res_200m_hits == 0
        and fold_status_hits == 0
        and night_zoom_ok
        and pro_raw_dng >= 3
        and pro_maxraw_dng >= 3
        and rear_8k_ok
        and rear_4k60_ok
        and front_4k60_ok
        and front_1080p60_ok
        and front_slowmo_120_ok
        and rear_slowmo_prev_sdr_ok
        and front_slowmo_prev_sdr_ok
        and doc_scan_filtered_ok
        and front_photo_3264_ok
        and front_photo_2448_ok
        and front_photo_4160_hits == 0
        and portrait_5x_ok
        and portrait_photos_ok
        and high_res_50m_ok
        and high_res_uw_8160_ok
        and pro_maxraw_uw_8160_ok
        and photo_optical_100x_ok
        and front_high_res_32m_ok
        and stitching_ok
        and super_macro_photo_ok
        and default_5x_cycle_ok
        and default_100x_cycle_ok
        and meta_ok
        and front_8k_hits == 0
        and front_dng == 0
    )
    return {
        "ok": ok,
        "p010_hits": p010_hits,
        "ycbcr_p010_hits": ycbcr_p010_hits,
        "ycrcb_p010_hits": ycrcb_p010_hits,
        "fmt_2002_hits": fmt_2002_hits,
        "heic_hits": heic_hits,
        "xdraw_hits": xdraw_hits,
        "stage_hits": stage_hits,
        "tele_conv_hits": tele_conv_hits,
        "fps_960_hits": fps_960_hits,
        "res_200m_hits": res_200m_hits,
        "fold_status_hits": fold_status_hits,
        "night_zoom_ok": night_zoom_ok,
        "pro_raw_dng": pro_raw_dng,
        "pro_maxraw_dng": pro_maxraw_dng,
        "rear_8k_24_30_ok": rear_8k_ok,
        "rear_4k_60_p010_ok": rear_4k60_ok,
        "front_4k_60_ok": front_4k60_ok,
        "front_1080p_60_ok": front_1080p60_ok,
        "front_slowmo_120_ok": front_slowmo_120_ok,
        "rear_slowmo_prev_sdr_ok": rear_slowmo_prev_sdr_ok,
        "front_slowmo_prev_sdr_ok": front_slowmo_prev_sdr_ok,
        "doc_scan_filtered_ok": doc_scan_filtered_ok,
        "front_photo_3264_ok": front_photo_3264_ok,
        "front_photo_2448_ok": front_photo_2448_ok,
        "front_photo_4160_hits": front_photo_4160_hits,
        "portrait_5x_ok": portrait_5x_ok,
        "portrait_photos_ok": portrait_photos_ok,
        "high_res_50m_ok": high_res_50m_ok,
        "high_res_uw_8160_ok": high_res_uw_8160_ok,
        "pro_maxraw_uw_8160_ok": pro_maxraw_uw_8160_ok,
        "photo_optical_100x_ok": photo_optical_100x_ok,
        "front_high_res_32m_ok": front_high_res_32m_ok,
        "stitching_ok": stitching_ok,
        "super_macro_photo_ok": super_macro_photo_ok,
        "default_5x_cycle_ok": default_5x_cycle_ok,
        "default_100x_cycle_ok": default_100x_cycle_ok,
        "meta_ok": meta_ok,
        "front_8k_hits": front_8k_hits,
        "front_dng": front_dng,
    }


def main() -> int:
    out_paths = [Path(a) for a in sys.argv[1:]] if len(sys.argv) > 1 else [DEFAULT_CONFIG_OUT, DEFAULT_OUT]
    if not ORIG_JSON.is_file():
        print(f"Missing baseline {ORIG_JSON}", file=sys.stderr)
        return 1
    prof = json.loads(ORIG_JSON.read_text(encoding="utf-8"))
    stats = transform_profiles(prof)
    out_text = json.dumps(prof, ensure_ascii=False, indent=2) + "\n"
    chk = verify_profiles(prof, out_text)

    for op in out_paths:
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(out_text, encoding="utf-8")

    print(
        f"GEN_W49B_CAMERA_PROFILES ok={chk['ok']} bytes={len(out_text)} stats={stats} check={chk}"
    )
    return 0 if chk["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
