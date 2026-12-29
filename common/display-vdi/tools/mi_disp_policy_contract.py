#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Shared /data/vendor/display/mi_disp_policy.conf + wave_h2 contract validator
and .130 Settings.hap ColorAdjustSettingPage native hook boundary auditor.

Used by b000028 Track-3 (display backend) and Track-6 (PaeoniaOSDeviceServices)
so both layers read/write the exact same atomic policy contract with zero conflict
and zero duplication of Settings.hap resigning ownership.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

POLICY_DEFAULT_PATH = "/data/vendor/display/mi_disp_policy.conf"
COLOR_STATE_DEFAULT_PATH = "/data/vendor/display/display_color.state"
AOD_IPC_SOCK_DISPLAY = "/data/vendor/display/aod_ipc.sock"

# Canonical schema matching bsp/display-vdi/src/composer_vdi/dijun_drm.c::dijun_vdi_reload_mi_disp_policy
POLICY_SCHEMA: dict[str, tuple[int, int, str]] = {
    "dc_enable": (0, 1, "DC dimming (DISP_FEATURE_DC=8, wave_h2 feat 1)"),
    "dc_backlight": (0, 16383, "DC backlight threshold DBV (DISP_FEATURE_DC_BACKLIGHT=18)"),
    "gir_policy": (0, 2, "GIR uniformity policy: 0=OFF, 1=ON, 2=AUTO_BL(<=411/>460) (wave_h2 feat 2)"),
    "dbi_enable": (0, 1, "DBI shell-thermal compensation (DISP_FEATURE_DBI=20, wave_h2 feat 3)"),
    "dbi_raw": (0, 52, "Manual DBI temp band: 0 or 20..52 degC"),
    "multi_screen_same_color": (0, 1, "Xiaomi Multi-Panel Same-Color CIE 2015 3DLUT + flat_mode"),
    "color_mode_preset": (0, 3, "Color mode preset: 0=Pro CIE2015, 1=Vivid, 2=Bright, 3=sRGB"),
    "cie2015_d75": (0, 1, "CIE 2015 whitepoint: 0=D65, 1=D75 (wave_h2 feat 4)"),
    "truetone_enable": (0, 1, "Natural Color Temperature real-time ambient CCT (wave_h2 feat 5)"),
    "nonblank_bl_floor_hw": (0, 411, "Non-blanking backlight floor DBV: 0 (default 15) or 15..411 (wave_h2 feat 6)"),
    "paper_matte_ebook": (0, 1, "Paper-matte e-book assist flag (wave_h2 feat 7)"),
}

# Verified .130 SP10 Settings.hap Display / ColorAdjustSettingPage static descriptors
EXPECTED_SETTINGS_COLOR_PAGE_KEY = "color_adjustment_and_color_temperature_entry"
EXPECTED_SETTINGS_DISPLAY_PAGE_KEY = "display_settings"


def validate_policy_dict(values: dict[str, int]) -> None:
    """Validate key/value pairs against exact composer_host mi_disp_policy.conf bounds."""
    for key, val in values.items():
        if key not in POLICY_SCHEMA:
            raise ValueError(f"Unknown mi_disp_policy.conf key: {key!r}")
        if isinstance(val, bool) or not isinstance(val, int):
            raise ValueError(f"Key {key!r} requires int value, got {val!r}")
        lo, hi, _desc = POLICY_SCHEMA[key]
        if not (lo <= val <= hi):
            raise ValueError(f"Key {key!r}={val} out of bounds [{lo}, {hi}]")
        if key == "dbi_raw" and val != 0 and not (20 <= val <= 52):
            raise ValueError(f"Key 'dbi_raw'={val} must be 0 or in [20, 52]")
        if key == "nonblank_bl_floor_hw" and val != 0 and not (15 <= val <= 411):
            raise ValueError(f"Key 'nonblank_bl_floor_hw'={val} must be 0 or in [15, 411]")


def parse_policy_text(text: str) -> dict[str, int]:
    """Parse mi_disp_policy.conf text identically to dijun_drm.c::dijun_vdi_reload_mi_disp_policy."""
    out: dict[str, int] = {}
    for line_no, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if "=" not in s:
            raise ValueError(f"Line {line_no} missing '=': {raw!r}")
        k, v = s.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k == "dc":
            k = "dc_enable"
        elif k == "cie2015_enable":
            k = "multi_screen_same_color"
        if not v.isdigit():
            raise ValueError(f"Line {line_no} non-integer value for {k!r}: {v!r}")
        out[k] = int(v, 10)
    validate_policy_dict(out)
    return out


def render_policy_text(values: dict[str, int]) -> str:
    """Render deterministic, sorted mi_disp_policy.conf text (< 2048 bytes)."""
    validate_policy_dict(values)
    lines = [
        "# Shared Xiaomi 15S Pro (dijun) display policy contract",
        "# Consumers: composer_host (dijun_drm.c) + Track-6 PaeoniaOSDeviceServices",
    ]
    for k in sorted(values.keys()):
        lines.append(f"{k}={values[k]}")
    rendered = "\n".join(lines) + "\n"
    if len(rendered.encode("utf-8")) >= 2048:
        raise ValueError("Rendered mi_disp_policy.conf exceeds 2048-byte parser buffer")
    return rendered


def write_policy_atomic(path: Path, values: dict[str, int]) -> None:
    """Atomically write mi_disp_policy.conf with 0644 permissions (no partial reads)."""
    text = render_policy_text(values)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_name = tf.name
            tf.write(text)
            tf.flush()
            os.fsync(tf.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
        tmp_name = None
    finally:
        if tmp_name is not None:
            Path(tmp_name).unlink(missing_ok=True)


def audit_settings_hap_display_hooks(hap_path: Path) -> dict[str, Any]:
    """Read-only audit of .130 Settings.hap Display / ColorAdjustSettingPage hook surface.

    Uses verified real .130 schemas:
      - resources/rawfile/searchConfig/pageInfo.json: pageInfos[].{entryKey, parentKey, isVisible, permission}
      - resources/rawfile/searchConfig/externalInfo.json: externalInfos[].{bundleName, moduleName, entryKey[]}
      - resources/rawfile/searchConfig/phone/searchPage.json: searchPages[].{entryKey, pageTitle, path, searchItems}
      - resources/rawfile/settings_item_config.json: [].{itemName, itemDesc, itemType, itemValues, parentKey}
    """
    if not hap_path.is_file():
        raise FileNotFoundError(f"Settings.hap not found: {hap_path}")
    with zipfile.ZipFile(hap_path, "r") as zf:
        names = set(zf.namelist())
        ext_json = json.loads(zf.read("resources/rawfile/searchConfig/externalInfo.json").decode("utf-8"))
        page_json = json.loads(zf.read("resources/rawfile/searchConfig/pageInfo.json").decode("utf-8"))
        item_json = json.loads(zf.read("resources/rawfile/settings_item_config.json").decode("utf-8"))
        search_page_json: Any = {}
        if "resources/rawfile/searchConfig/phone/searchPage.json" in names:
            search_page_json = json.loads(
                zf.read("resources/rawfile/searchConfig/phone/searchPage.json").decode("utf-8")
            )

    page_list = (
        page_json.get("pageInfos", page_json.get("pageInfo", page_json))
        if isinstance(page_json, dict)
        else page_json
    )
    pages = [p for p in (page_list if isinstance(page_list, list) else []) if isinstance(p, dict)]

    # Build recursive subtree rooted at display_settings via real entryKey/parentKey fields
    by_parent: dict[str, list[dict[str, Any]]] = {}
    for p in pages:
        by_parent.setdefault(str(p.get("parentKey", "")), []).append(p)

    display_subtree_pages: list[dict[str, Any]] = []
    display_subtree_keys: set[str] = set()
    queue: list[str] = []
    for p in pages:
        ek = str(p.get("entryKey", ""))
        if ek == EXPECTED_SETTINGS_DISPLAY_PAGE_KEY:
            display_subtree_pages.append(p)
            if ek not in display_subtree_keys:
                display_subtree_keys.add(ek)
                queue.append(ek)
    while queue:
        cur = queue.pop(0)
        for child in by_parent.get(cur, []):
            display_subtree_pages.append(child)
            cek = str(child.get("entryKey", ""))
            if cek and cek not in display_subtree_keys:
                display_subtree_keys.add(cek)
                queue.append(cek)

    # Also capture any color/display page outside display_settings if present
    display_or_color_pages: list[dict[str, Any]] = list(display_subtree_pages)
    seen_ids = {id(p) for p in display_or_color_pages}
    for p in pages:
        if id(p) in seen_ids:
            continue
        ek_l = str(p.get("entryKey", "")).lower()
        pk_l = str(p.get("parentKey", "")).lower()
        if "display" in ek_l or "color" in ek_l or "display" in pk_l or "color" in pk_l:
            display_or_color_pages.append(p)
            seen_ids.add(id(p))

    color_pages = [
        p
        for p in display_subtree_pages
        if "color" in str(p.get("entryKey", "")).lower()
        or "color" in str(p.get("parentKey", "")).lower()
    ]
    color_page_keys = {str(p.get("entryKey", "")) for p in color_pages if p.get("entryKey")}
    color_page_keys.add(EXPECTED_SETTINGS_COLOR_PAGE_KEY)

    ext_list = (
        ext_json.get("externalInfos", ext_json.get("externalInfo", ext_json))
        if isinstance(ext_json, dict)
        else ext_json
    )
    exts = [e for e in (ext_list if isinstance(ext_list, list) else []) if isinstance(e, dict)]

    display_ext: list[dict[str, Any]] = []
    color_ext: list[dict[str, Any]] = []
    paeonia_ext: list[dict[str, Any]] = []
    for e in exts:
        raw_eks = e.get("entryKey", [])
        eks = [raw_eks] if isinstance(raw_eks, str) else [str(x) for x in raw_eks if isinstance(x, str)]
        bn = str(e.get("bundleName", ""))
        mn = str(e.get("moduleName", ""))
        if bn == "org.paeoniaos.device.services":
            paeonia_ext.append({"bundleName": bn, "moduleName": mn, "entryKey": eks})
        disp_hits = [
            k
            for k in eks
            if k in display_subtree_keys or "display" in k.lower() or "color" in k.lower()
        ]
        if disp_hits:
            display_ext.append({
                "bundleName": bn,
                "moduleName": mn,
                "matchedEntryKeys": disp_hits,
                "entryKeyCount": len(eks),
            })
        color_hits = [
            k
            for k in eks
            if k in color_page_keys or "color_adjustment" in k.lower() or "color_temperature" in k.lower()
        ]
        if color_hits:
            color_ext.append({
                "bundleName": bn,
                "moduleName": mn,
                "matchedEntryKeys": color_hits,
            })

    sp_list = (
        search_page_json.get("searchPages", [])
        if isinstance(search_page_json, dict)
        else []
    )
    color_search_pages = [
        {
            "entryKey": str(sp.get("entryKey", "")),
            "pageTitle": str(sp.get("pageTitle", "")),
            "searchItemNames": [
                str(si.get("itemName", ""))
                for si in sp.get("searchItems", [])
                if isinstance(si, dict)
            ],
        }
        for sp in (sp_list if isinstance(sp_list, list) else [])
        if isinstance(sp, dict) and str(sp.get("entryKey", "")) in color_page_keys
    ]

    item_list = item_json if isinstance(item_json, list) else []
    color_settings_items = [
        {
            "itemName": str(it.get("itemName", "")),
            "itemDesc": str(it.get("itemDesc", "")),
            "itemType": str(it.get("itemType", "")),
            "itemValues": list(it.get("itemValues", [])) if isinstance(it.get("itemValues"), list) else [],
            "parentKey": str(it.get("parentKey", "")),
        }
        for it in item_list
        if isinstance(it, dict) and str(it.get("parentKey", "")) in color_page_keys
    ]

    has_abc = "ets/modules.abc" in names
    has_color_external_slot = len(color_ext) > 0

    return {
        "hap_path": str(hap_path),
        "has_ets_modules_abc": has_abc,
        "external_info_total": len(exts),
        "page_info_total": len(pages),
        "settings_item_config_keys": len(item_json) if isinstance(item_json, (dict, list)) else 0,
        "display_subtree_page_count": len(display_subtree_pages),
        "display_subtree_unique_keys": sorted(display_subtree_keys),
        "display_or_color_pages": len(display_or_color_pages),
        "color_pages": color_pages,
        "display_external_entries": display_ext,
        "color_external_entries": color_ext,
        "paeonia_external_entries": paeonia_ext,
        "color_search_pages": color_search_pages,
        "color_settings_items": color_settings_items,
        "has_dormant_color_adjust_external_slot": has_color_external_slot,
        "safe_option_a_recommended_path": (
            "Track-6 coordinated Settings.hap search/resign + PaeoniaOSDeviceServices UI "
            "sharing /data/vendor/display/mi_disp_policy.conf + DIJUN_AOD_CMD_COLOR_UPDATE"
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate dijun mi_disp_policy.conf & audit Settings.hap hooks")
    parser.add_argument("--validate-policy", type=Path, default=None, help="Validate an existing mi_disp_policy.conf")
    parser.add_argument("--audit-settings-hap", type=Path, default=None, help="Audit Settings.hap display/color hooks")
    args = parser.parse_args(argv)

    if args.validate_policy is not None:
        parsed = parse_policy_text(args.validate_policy.read_text(encoding="utf-8"))
        print(json.dumps({"policy_valid": True, "values": parsed}, indent=2, sort_keys=True))
    if args.audit_settings_hap is not None:
        report = audit_settings_hap_display_hooks(args.audit_settings_hap)
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
