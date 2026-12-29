#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Idempotent offline merger and schema/neverallow validator for B-2 Type-C safety popups.

Reads bsp/peripherals/battery-hdi/configs/sys_prod_battery_config.json STRICTLY READ-ONLY
and merges bsp/typec-charging/configs/typec_safety_popup_overlay.json into a caller-specified
output path without modifying battery-hdi/ or pack_super_*.py.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

REQUIRED_EVENTS = (
    "WIRELESS_TX_STATUS=19",
    "TYPEC_SAFETY_ALERT=LPD",
    "TYPEC_SAFETY_ALERT=ANTIBURN",
    "TYPEC_SAFETY_ALERT=LPD_ANTIBURN",
    "TYPEC_SAFETY_ALERT=CLEAR",
)
BASE_NOTIF_FIELDS = ("name", "icon", "title", "text", "button")
OVERLAY_REQUIRED_KEYS = (
    "schema",
    "target_config",
    "selinux_delta_required",
    "neverallow_delta",
    "authorized_sender_domain",
    "state_source_domain",
    "popup",
    "notification",
)
FORBIDDEN_OUT_PREFIXES = ("/tmp/", "/dev/shm/")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_base_config(base: Any) -> None:
    if not isinstance(base, dict):
        raise ValueError("base config must be a JSON object")
    if not isinstance(base.get("popup"), dict):
        raise ValueError("base config missing object field 'popup'")
    if not isinstance(base.get("notification"), list):
        raise ValueError("base config missing array field 'notification'")
    if "WIRELESS_TX_STATUS=19" not in base["popup"]:
        raise ValueError("base config missing WIRELESS_TX_STATUS=19 popup")
    for idx, entry in enumerate(base["notification"]):
        if not isinstance(entry, dict):
            raise ValueError(f"base notification[{idx}] must be an object")
        for key in BASE_NOTIF_FIELDS:
            if key not in entry:
                raise ValueError(f"base notification[{idx}] missing field '{key}'")


def validate_overlay_config(overlay: Any) -> None:
    if not isinstance(overlay, dict):
        raise ValueError("overlay config must be a JSON object")
    for key in OVERLAY_REQUIRED_KEYS:
        if key not in overlay:
            raise ValueError(f"overlay missing required key '{key}'")
    if overlay["schema"] != "dijun.typec_safety.popup_overlay.v1":
        raise ValueError(f"unexpected overlay schema: {overlay['schema']!r}")
    if overlay["selinux_delta_required"] is not False:
        raise ValueError("overlay must keep selinux_delta_required == false")
    if overlay["neverallow_delta"] != "+0/+0":
        raise ValueError(f"overlay neverallow_delta must be '+0/+0', got {overlay['neverallow_delta']!r}")
    popup = overlay["popup"]
    if not isinstance(popup, dict):
        raise ValueError("overlay 'popup' must be an object")
    for ev in REQUIRED_EVENTS:
        items = popup.get(ev)
        if not isinstance(items, list) or not items:
            raise ValueError(f"overlay popup missing non-empty event '{ev}'")
        for it in items:
            if not isinstance(it, dict) or not isinstance(it.get("name"), str) or not it["name"]:
                raise ValueError(f"overlay popup '{ev}' has invalid item {it!r}")
            if not isinstance(it.get("action"), int) or it["action"] not in (0, 1):
                raise ValueError(f"overlay popup '{ev}' action must be 0 or 1")
    notifs = overlay["notification"]
    if not isinstance(notifs, list) or not notifs:
        raise ValueError("overlay 'notification' must be a non-empty array")
    seen: set[str] = set()
    for idx, entry in enumerate(notifs):
        if not isinstance(entry, dict):
            raise ValueError(f"overlay notification[{idx}] must be an object")
        for key in BASE_NOTIF_FIELDS:
            if key not in entry:
                raise ValueError(f"overlay notification[{idx}] missing field '{key}'")
        name = entry["name"]
        if not isinstance(name, str) or not name or name in seen:
            raise ValueError(f"overlay notification duplicate/invalid name {name!r}")
        if not isinstance(entry["icon"], str) or not entry["icon"].startswith("/etc/battery/"):
            raise ValueError(f"overlay notification '{name}' invalid icon path")
        if not isinstance(entry["button"], list) or len(entry["button"]) != 2:
            raise ValueError(f"overlay notification '{name}' button must have length 2")
        for b in entry["button"]:
            if not isinstance(b, dict) or "name" not in b or "action" not in b:
                raise ValueError(f"overlay notification '{name}' button entry invalid")
        seen.add(name)


def merge_configs(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    validate_base_config(base)
    validate_overlay_config(overlay)
    out = copy.deepcopy(base)

    # Merge popup entries idempotently while preserving existing base entries untouched.
    out_popup: dict[str, list[dict[str, Any]]] = out["popup"]
    for ev, items in overlay["popup"].items():
        if ev not in out_popup:
            out_popup[ev] = []
        existing_pairs = {(it.get("name"), it.get("action")) for it in out_popup[ev]}
        for it in items:
            clean = {"name": it["name"], "action": it["action"]}
            pair = (clean["name"], clean["action"])
            if pair not in existing_pairs:
                out_popup[ev].append(clean)
                existing_pairs.add(pair)

    # Merge notification entries using the exact base sys_prod_battery_config.json schema.
    out_notifs: list[dict[str, Any]] = out["notification"]
    idx_by_name = {entry["name"]: i for i, entry in enumerate(out_notifs)}
    for entry in overlay["notification"]:
        clean_notif = {
            "name": entry["name"],
            "icon": entry["icon"],
            "title": entry["title"],
            "text": entry["text"],
            "button": [{"name": b["name"], "action": b["action"]} for b in entry["button"]],
        }
        if clean_notif["name"] in idx_by_name:
            # Keep base definition if present unless identical; overlay must not clobber base alerts.
            continue
        idx_by_name[clean_notif["name"]] = len(out_notifs)
        out_notifs.append(clean_notif)

    # Verify cross-references: every action==0 popup name must exist in notification list.
    notif_names = {entry["name"] for entry in out_notifs}
    for ev, items in out_popup.items():
        for it in items:
            if it["action"] == 0 and it["name"] not in notif_names:
                raise ValueError(f"merged popup event '{ev}' references missing notification '{it['name']}'")

    return out


def render_json(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, indent=4) + "\n"


def check_zero_neverallow(typec_root: Path, overlay: dict[str, Any]) -> dict[str, Any]:
    if overlay.get("selinux_delta_required") is not False or overlay.get("neverallow_delta") != "+0/+0":
        raise ValueError("overlay violates zero SELinux/neverallow policy")
    selinux_files: list[str] = []
    neverallow_hits: list[str] = []
    for p in sorted(typec_root.rglob("*")):
        if not p.is_file():
            continue
        rel = str(p.relative_to(typec_root))
        if p.suffix in (".te", ".cil"):
            selinux_files.append(rel)
            txt = p.read_text(encoding="utf-8", errors="replace")
            if re.search(r"(^|\s)\(?neverallow\b", txt, re.M):
                neverallow_hits.append(rel)
    if neverallow_hits:
        raise ValueError(f"neverallow rules found under {typec_root}: {neverallow_hits}")
    return {
        "selinux_files_scanned": len(selinux_files),
        "neverallow_hits": neverallow_hits,
        "neverallow_delta": overlay["neverallow_delta"],
        "authorized_sender_domain": overlay["authorized_sender_domain"],
        "state_source_domain": overlay["state_source_domain"],
        "status": "PASS",
    }


def guard_output_path(out_path: Path, base_path: Path) -> None:
    rp = str(out_path.resolve())
    for pfx in FORBIDDEN_OUT_PREFIXES:
        if rp.startswith(pfx) or rp == pfx.rstrip("/"):
            raise ValueError(f"refusing to write output inside RAM disk: {rp}")
    if out_path.resolve() == base_path.resolve():
        raise ValueError("refusing to overwrite read-only --base config in place")
    if "bsp/peripherals/battery-hdi" in rp.replace("\\", "/"):
        raise ValueError(f"refusing to write inside protected battery-hdi path: {rp}")


def run_self_test(base_path: Path, overlay_path: Path, typec_root: Path) -> int:
    base_sha_before = sha256_file(base_path)
    base = json.loads(base_path.read_text(encoding="utf-8"))
    overlay = json.loads(overlay_path.read_text(encoding="utf-8"))

    r1 = merge_configs(base, overlay)
    r2 = merge_configs(r1, overlay)
    s1 = render_json(r1)
    s2 = render_json(r2)
    assert s1 == s2, "merge is not idempotent (R1 != R2)"
    assert r1["popup"]["WIRELESS_TX_STATUS=19"] == base["popup"]["WIRELESS_TX_STATUS=19"], "base popup mutated"
    for ev in REQUIRED_EVENTS:
        assert ev in r1["popup"], f"missing event {ev}"
    notif_names = {n["name"] for n in r1["notification"]}
    for nname in (
        "wireless_reverse_charge_timeout_close",
        "typec_liquid_detected_alert",
        "typec_connector_antiburn_alert",
        "typec_liquid_and_antiburn_alert",
    ):
        assert nname in notif_names, f"missing notification {nname}"

    # Verify negative schema rejection cases.
    bad_sel = copy.deepcopy(overlay)
    bad_sel["neverallow_delta"] = "+1/+0"
    try:
        merge_configs(base, bad_sel)
        raise AssertionError("expected rejection of neverallow_delta=+1/+0")
    except ValueError:
        pass

    bad_ref = copy.deepcopy(overlay)
    bad_ref["popup"]["TYPEC_SAFETY_ALERT=LPD"] = [{"name": "nonexistent_notif", "action": 0}]
    try:
        merge_configs(base, bad_ref)
        raise AssertionError("expected rejection of dangling popup notification ref")
    except ValueError:
        pass

    bad_icon = copy.deepcopy(overlay)
    bad_icon["notification"][0].pop("icon")
    try:
        merge_configs(base, bad_icon)
        raise AssertionError("expected rejection of missing notification icon")
    except ValueError:
        pass

    base_sha_after = sha256_file(base_path)
    assert base_sha_before == base_sha_after, "read-only base config SHA-256 changed!"
    nl = check_zero_neverallow(typec_root, overlay)
    report = {
        "schema": "dijun.typec_safety.popup_merge_verify.v1",
        "idempotent_r1_eq_r2": True,
        "base_sha256": base_sha_after,
        "merged_sha256": hashlib.sha256(s1.encode("utf-8")).hexdigest(),
        "popup_events": sorted(r1["popup"].keys()),
        "notification_count": len(r1["notification"]),
        "negative_schema_checks": 3,
        "neverallow_check": nl,
        "status": "PASS",
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    script_dir = Path(__file__).resolve().parent
    typec_root = script_dir.parent
    bsp_root = typec_root.parent.parent
    ap = argparse.ArgumentParser(description="Idempotently merge Type-C safety popup overlay into battery_config.json.")
    ap.add_argument(
        "--base",
        type=Path,
        default=bsp_root / "bsp/peripherals/battery-hdi/configs/sys_prod_battery_config.json",
    )
    ap.add_argument(
        "--overlay",
        type=Path,
        default=typec_root / "configs/typec_safety_popup_overlay.json",
    )
    ap.add_argument("--output", type=Path, default=None)
    ap.add_argument("--check-neverallow", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test(args.base, args.overlay, typec_root)

    base_sha = sha256_file(args.base)
    base = json.loads(args.base.read_text(encoding="utf-8"))
    overlay = json.loads(args.overlay.read_text(encoding="utf-8"))
    merged = merge_configs(base, overlay)
    merged_twice = merge_configs(merged, overlay)
    rendered = render_json(merged)
    if render_json(merged_twice) != rendered:
        raise SystemExit("ERROR: merge is not idempotent (R1 != R2)")
    nl = check_zero_neverallow(typec_root, overlay) if args.check_neverallow else None
    if args.output is not None:
        guard_output_path(args.output, args.base)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    if sha256_file(args.base) != base_sha:
        raise SystemExit("ERROR: read-only base config SHA-256 changed")
    summary: dict[str, Any] = {
        "status": "PASS",
        "idempotent_r1_eq_r2": True,
        "base_sha256": base_sha,
        "merged_sha256": hashlib.sha256(rendered.encode("utf-8")).hexdigest(),
        "popup_events": sorted(merged["popup"].keys()),
        "notification_count": len(merged["notification"]),
        "output": str(args.output) if args.output is not None else "",
    }
    if nl is not None:
        summary["neverallow_check"] = nl
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
