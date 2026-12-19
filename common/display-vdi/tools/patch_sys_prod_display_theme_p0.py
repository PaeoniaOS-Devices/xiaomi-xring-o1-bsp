#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic offline config patcher & validator for P2-1 (rounded corners) & P2-3 (safe AOD):
  1. sys_prod_b:/etc/param/hw_defaults.para
       - Restore Xiaomi 15S Pro physical corner radius (OS4.0.5.0 140.00px / vpr 4.0 = 35 vp):
           const.product.device_radius=35
           const.product.real_device_radius=35
       - Strictly preserve persist.rosen.screenroundcornerrcd.enabled=0 (hardware DDIC
         mi,ddic-round-corner-enabled handles physical mask; no software RCD double-mask).
       - NOTE: Deliberately does NOT touch parent_cust.cfg or mount region_comm/china
         (which would pollute slotCount=3 and satellite/NearLink parameters).
  2. sys_prod_b:/etc/window/resources/display_manager_config.xml
       - Strictly validate XML schema (<dpi>640</dpi>, punch-hole <defaultDisplayCutoutPath>),
         and record the 140px / 35vp physical corner-radius calibration note.
  3. vendor_b:/etc/dijun/aod_default.conf & smart_aod.conf.default
       - Emit comment-sanitized defaults containing zero literal force_off=1 /
         force_aod_off=1 / enable=0 tokens inside '#' comment headers so even legacy
         substring tools cannot falsely latch force_aod_off=1.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.dont_write_bytecode = True

DIJUN_RADIUS_VP = "35"  # 140.00px (OS4.0.5.0) / 4.0 vpr (DPI=640) = 35.0 vp
EXPECTED_DPI = "640"
EXPECTED_CUTOUT_PATH = "M 680 44 L 760 44 v 80 h -80 Z"

AOD_DEFAULT_CONF_SAFE = (
    "# dijun (XRING O1 / TCL CSOT M9 o2s) Hardware 1Hz GRAM AOD Default Contract\n"
    "# Sequence: DOZE(1,30Hz) -> mi_disp doze_brightness(LBM=2/HBM=1) ->\n"
    "#   34ms VBlank -> DOZE_SUSPEND(2, CRTC_ACTIVE=0, 1Hz GRAM, panel0-backlight=0).\n"
    "# Default converged on-demand mode: omitting active enable key keeps lockscreen\n"
    "# strictly OFF on POWER_STATUS_OFF while preserving HarmonyOS AOD opt-in,\n"
    "# gesture tap-wake (when aod_service is active), and blind-unlock FP (782/92px).\n"
    "# To seal AOD off manually, set the force_off key below to one.\n"
    "version=r4p9_hw_aod_ondemand_v2\n"
    "force_off=0\n"
    "max_hw_bl=327\n"
    "max_dwell_ms=180000\n"
    "doze_mode=lbm\n"
)

SMART_AOD_CONF_DEFAULT_SAFE = (
    "# dijun Smart AOD Default Configuration (/vendor/etc/dijun/smart_aod.conf.default)\n"
    "# Unified 180s (180000ms) default dwell aligned with aod_default.conf.\n"
    "# BRI=0, oled_blank.lock, or an active force-off key always takes highest priority.\n"
    "version=r4p9_smart_aod_ondemand_v2\n"
    "aod_enabled=1\n"
    "force_off=0\n"
    "force_aod_off=0\n"
    "raise_to_wake_aod=1\n"
    "single_tap_aod_5s=1\n"
    "pocket_guard=1\n"
    "aod_duration_ms=180000\n"
    "aod_max_bri_hw=327\n"
    "pixel_shift_px=8\n"
    "fp_ring_x_permil=500\n"
    "fp_ring_y_permil=782\n"
    "fp_ring_radius_px=92\n"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def patch_hw_defaults_para(text: str) -> tuple[str, dict]:
    if "\r" in text:
        raise ValueError("Unexpected CRLF in hw_defaults.para")
    lines = text.splitlines(keepends=True)
    found_dev = 0
    found_real = 0
    found_rcd = 0
    prev: dict[str, str] = {}
    out_lines: list[str] = []

    for ln in lines:
        if ln.startswith("const.product.device_radius="):
            prev["const.product.device_radius"] = ln.strip().split("=", 1)[1]
            out_lines.append(f"const.product.device_radius={DIJUN_RADIUS_VP}\n")
            found_dev += 1
        elif ln.startswith("const.product.real_device_radius="):
            prev["const.product.real_device_radius"] = ln.strip().split("=", 1)[1]
            out_lines.append(f"const.product.real_device_radius={DIJUN_RADIUS_VP}\n")
            found_real += 1
        elif ln.startswith("persist.rosen.screenroundcornerrcd.enabled="):
            prev["persist.rosen.screenroundcornerrcd.enabled"] = ln.strip().split("=", 1)[1]
            out_lines.append("persist.rosen.screenroundcornerrcd.enabled=0\n")
            found_rcd += 1
        else:
            out_lines.append(ln)

    if found_dev != 1 or found_real != 1:
        raise ValueError(
            f"Expected exactly 1 device_radius and 1 real_device_radius line, got ({found_dev}, {found_real})"
        )
    if found_rcd != 1:
        raise ValueError(f"Expected exactly 1 screenroundcornerrcd.enabled line, got {found_rcd}")

    out_text = "".join(out_lines)
    assert f"const.product.device_radius={DIJUN_RADIUS_VP}\n" in out_text
    assert f"const.product.real_device_radius={DIJUN_RADIUS_VP}\n" in out_text
    assert "persist.rosen.screenroundcornerrcd.enabled=0\n" in out_text
    return out_text, {
        "previous": prev,
        "patched": {
            "const.product.device_radius": DIJUN_RADIUS_VP,
            "const.product.real_device_radius": DIJUN_RADIUS_VP,
            "persist.rosen.screenroundcornerrcd.enabled": "0",
        },
        "input_sha256": sha256_bytes(text.encode("utf-8")),
        "output_sha256": sha256_bytes(out_text.encode("utf-8")),
    }


def validate_and_annotate_display_xml(text: str) -> tuple[str, dict]:
    if "\r" in text:
        raise ValueError("Unexpected CRLF in display_manager_config.xml")
    root = ET.fromstring(text)
    if root.tag != "Configs":
        raise ValueError(f"Expected root <Configs>, got <{root.tag}>")
    dpi_el = root.find("dpi")
    cutout_el = root.find("defaultDisplayCutoutPath")
    if dpi_el is None or (dpi_el.text or "").strip() != EXPECTED_DPI:
        raise ValueError(f"Unexpected <dpi>: {dpi_el.text if dpi_el is not None else None}")
    if cutout_el is None or (cutout_el.text or "").strip() != EXPECTED_CUTOUT_PATH:
        raise ValueError(f"Unexpected <defaultDisplayCutoutPath>: {cutout_el.text if cutout_el is not None else None}")

    radius_note = (
        "     4. Physical corner radius (140.00px / vpr 4.0 = 35 vp) is supplied via\n"
        "        sys_prod:/etc/param/hw_defaults.para (const.product.device_radius=35,\n"
        "        const.product.real_device_radius=35; screenroundcornerrcd.enabled=0)."
    )
    if "const.product.real_device_radius=35" in text:
        out_text = text
    elif "cast service bindings. -->" in text:
        out_text = text.replace(
            "cast service bindings. -->",
            "cast service bindings.\n" + radius_note + " -->",
            1,
        )
    else:
        out_text = text.replace("<Configs>", f"<!-- {radius_note.strip()} -->\n<Configs>", 1)

    # Re-parse XML after annotation to guarantee strict XML well-formedness
    root2 = ET.fromstring(out_text)
    assert root2.findtext("dpi").strip() == EXPECTED_DPI
    assert root2.findtext("defaultDisplayCutoutPath").strip() == EXPECTED_CUTOUT_PATH
    assert "\u00b7" not in out_text
    return out_text, {
        "dpi": EXPECTED_DPI,
        "cutout_path": EXPECTED_CUTOUT_PATH,
        "input_sha256": sha256_bytes(text.encode("utf-8")),
        "output_sha256": sha256_bytes(out_text.encode("utf-8")),
    }


def validate_safe_aod_conf(text: str, label: str) -> None:
    if "\r" in text or "\u00b7" in text:
        raise ValueError(f"Invalid control/middle-dot char in {label}")
    for forbidden in ("force_off=1", "force_aod_off=1", "enable=0", "aod_enabled=0", "AOD=OFF"):
        if forbidden in text:
            raise ValueError(f"Forbidden literal '{forbidden}' found in {label} (including comments)")
    assert re.search(r"^force_off=0$", text, re.M), f"Missing active force_off=0 in {label}"
    if label == "aod_default.conf":
        assert re.search(r"^version=r4p9_hw_aod_ondemand_v2$", text, re.M), (
            f"Missing version=r4p9_hw_aod_ondemand_v2 in {label}"
        )
        if re.search(r"^enable\s*=", text, re.M):
            raise ValueError(
                f"Active enable= key must be omitted in converged on-demand {label}"
            )
    else:
        assert re.search(r"^(?:enable|aod_enabled)=1$", text, re.M), f"Missing active aod_enabled=1 in {label}"
        if label == "smart_aod.conf.default":
            assert re.search(r"^fp_ring_x_permil=500$", text, re.M), f"FP x anchor drifted in {label}"
            assert re.search(r"^fp_ring_y_permil=782$", text, re.M), f"FP y anchor drifted in {label}"
            assert re.search(r"^fp_ring_radius_px=92$", text, re.M), f"FP radius drifted in {label}"


def main() -> int:
    ap = argparse.ArgumentParser(description="Patch sys_prod display/theme configs and safe AOD defaults.")
    ap.add_argument("--hw-defaults-in", required=True, type=Path)
    ap.add_argument("--hw-defaults-out", required=True, type=Path)
    ap.add_argument("--display-xml-in", required=True, type=Path)
    ap.add_argument("--display-xml-out", required=True, type=Path)
    ap.add_argument("--aod-default-out", required=True, type=Path)
    ap.add_argument("--smart-aod-default-out", required=True, type=Path)
    ap.add_argument("--report-json", type=Path, default=None)
    args = ap.parse_args()

    hw_out, hw_meta = patch_hw_defaults_para(args.hw_defaults_in.read_text(encoding="utf-8"))
    args.hw_defaults_out.parent.mkdir(parents=True, exist_ok=True)
    args.hw_defaults_out.write_text(hw_out, encoding="utf-8")

    xml_out, xml_meta = validate_and_annotate_display_xml(args.display_xml_in.read_text(encoding="utf-8"))
    args.display_xml_out.parent.mkdir(parents=True, exist_ok=True)
    args.display_xml_out.write_text(xml_out, encoding="utf-8")

    validate_safe_aod_conf(AOD_DEFAULT_CONF_SAFE, "aod_default.conf")
    validate_safe_aod_conf(SMART_AOD_CONF_DEFAULT_SAFE, "smart_aod.conf.default")
    args.aod_default_out.parent.mkdir(parents=True, exist_ok=True)
    args.aod_default_out.write_text(AOD_DEFAULT_CONF_SAFE, encoding="utf-8")
    args.smart_aod_default_out.parent.mkdir(parents=True, exist_ok=True)
    args.smart_aod_default_out.write_text(SMART_AOD_CONF_DEFAULT_SAFE, encoding="utf-8")

    rep = {
        "hw_defaults_para": hw_meta,
        "display_manager_config_xml": xml_meta,
        "aod_default_conf": {
            "bytes": len(AOD_DEFAULT_CONF_SAFE.encode("utf-8")),
            "sha256": sha256_bytes(AOD_DEFAULT_CONF_SAFE.encode("utf-8")),
        },
        "smart_aod_conf_default": {
            "bytes": len(SMART_AOD_CONF_DEFAULT_SAFE.encode("utf-8")),
            "sha256": sha256_bytes(SMART_AOD_CONF_DEFAULT_SAFE.encode("utf-8")),
        },
    }
    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
