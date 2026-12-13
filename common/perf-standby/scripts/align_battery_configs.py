#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
align_battery_configs.py -- #10B (10B.6) Unified 3-Partition battery_config.json Aligner & Verifier.

Aligns the `soc` threshold block across all three HarmonyOS partitions:
  - VB  : vendor_b:/etc/battery/battery_config.json
  - SB  : system_b:/system/etc/battery/battery_config.json
  - SPB : sys_prod_b:/etc/battery/battery_config.json

Target unified `soc` thresholds (per PLAN-CARD-MOD10B-10S 10B.6):
  {"shutdown": 1, "critical": 5, "warning": 10, "low": 15, "normal": 90, "high": 99, "full": 100}

Hard redlines (#102 errata):
  1. Updates ONLY the `soc` object in-place on each partition's own JSON tree.
  2. Strictly preserves SPB's unique `popup` (WIRELESS_TX_STATUS=19) and `notification`
     (wireless_reverse_charge_timeout_close) keys and all other partition-specific keys
     (VB `telemetry`, SB `boot_actions`/`wirelesscharger`, SPB `charge_scene`/`uevent`, etc.).
  3. Deterministic output (R1 == R2), strict JSON validity, zero U+00B7 characters.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

UNIFIED_SOC: dict[str, int] = {
    "shutdown": 1,
    "critical": 5,
    "warning": 10,
    "low": 15,
    "normal": 90,
    "high": 99,
    "full": 100,
}

REQUIRED_PARTITION_KEYS: dict[str, set[str]] = {
    "vb": {"light", "temperature", "soc", "charger"},
    "sb": {"light", "boot_actions", "temperature", "soc", "charger", "wirelesscharger"},
    "spb": {"light", "popup", "notification", "temperature", "soc", "charger", "charge_scene", "uevent"},
}

EROFS_PATHS: dict[str, str] = {
    "vb": "/etc/battery/battery_config.json",
    "sb": "/system/etc/battery/battery_config.json",
    "spb": "/etc/battery/battery_config.json",
}

OUT_FILENAMES: dict[str, str] = {
    "vb": "vendor_b_battery_config.json",
    "sb": "system_b_battery_config.json",
    "spb": "sys_prod_b_battery_config.json",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_soc_block(soc: Any, label: str) -> None:
    if not isinstance(soc, dict):
        raise ValueError(f"{label}: soc is not a JSON object")
    if soc != UNIFIED_SOC:
        raise ValueError(f"{label}: soc mismatch got={soc!r} expected={UNIFIED_SOC!r}")
    vals = [soc[k] for k in ("shutdown", "critical", "warning", "low", "normal", "high", "full")]
    if not (0 < vals[0] < vals[1] < vals[2] < vals[3] < vals[4] < vals[5] < vals[6] == 100):
        raise ValueError(f"{label}: soc thresholds not strictly monotone: {vals}")


def align_single_doc(base_doc: dict[str, Any], partition: str) -> dict[str, Any]:
    if partition not in REQUIRED_PARTITION_KEYS:
        raise ValueError(f"Unknown partition {partition!r}")
    missing_req = REQUIRED_PARTITION_KEYS[partition] - set(base_doc.keys())
    if missing_req:
        raise ValueError(f"{partition}: input missing required keys {sorted(missing_req)}")

    out = copy.deepcopy(base_doc)
    out["soc"] = dict(UNIFIED_SOC)
    verify_single_doc(base_doc, out, partition)
    return out


def verify_single_doc(
    base_doc: dict[str, Any] | None,
    aligned_doc: dict[str, Any],
    partition: str,
) -> dict[str, Any]:
    if partition not in REQUIRED_PARTITION_KEYS:
        raise ValueError(f"Unknown partition {partition!r}")
    missing_req = REQUIRED_PARTITION_KEYS[partition] - set(aligned_doc.keys())
    if missing_req:
        raise ValueError(f"{partition}: aligned JSON missing required keys {sorted(missing_req)}")

    validate_soc_block(aligned_doc.get("soc"), partition)

    if partition == "spb":
        popup = aligned_doc.get("popup")
        notif = aligned_doc.get("notification")
        if not isinstance(popup, dict) or not popup:
            raise ValueError("spb: popup key missing or empty (#102 wireless reverse-charge redline!)")
        if not isinstance(notif, list) or not notif:
            raise ValueError("spb: notification key missing or empty (#102 wireless reverse-charge redline!)")

    if base_doc is not None:
        if list(base_doc.keys()) != list(aligned_doc.keys()):
            raise ValueError(
                f"{partition}: top-level key set/order drifted: "
                f"base={list(base_doc.keys())} aligned={list(aligned_doc.keys())}"
            )
        for k in base_doc:
            if k == "soc":
                continue
            if base_doc[k] != aligned_doc[k]:
                raise ValueError(f"{partition}: non-soc key {k!r} mutated during alignment!")

    return {
        "partition": partition,
        "keys": list(aligned_doc.keys()),
        "soc": aligned_doc["soc"],
        "spb_popup_keys": sorted(aligned_doc["popup"].keys()) if partition == "spb" else [],
        "spb_notification_count": len(aligned_doc["notification"]) if partition == "spb" else 0,
    }


def serialize_deterministic(doc: dict[str, Any]) -> bytes:
    txt = json.dumps(doc, indent=4, ensure_ascii=False) + "\n"
    if "\u00b7" in txt:
        raise ValueError("Forbidden U+00B7 middle dot found in serialized battery_config.json")
    return txt.encode("utf-8")


def extract_from_erofs(dump_erofs: Path, img_path: Path, inner_path: str) -> dict[str, Any]:
    proc = subprocess.run(
        [str(dump_erofs), "--cat", f"--path={inner_path}", str(img_path)],
        capture_output=True,
        check=True,
    )
    return json.loads(proc.stdout.decode("utf-8"))


def apply_single_file(in_path: Path, out_path: Path, partition: str) -> dict[str, Any]:
    base_doc = json.loads(in_path.read_text(encoding="utf-8"))
    aligned = align_single_doc(base_doc, partition)
    b1 = serialize_deterministic(aligned)
    b2 = serialize_deterministic(align_single_doc(base_doc, partition))
    if b1 != b2:
        raise RuntimeError(f"{partition}: non-deterministic serialization R1 != R2")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(b1)
    out_path.chmod(0o644)
    rep = verify_single_doc(base_doc, json.loads(b1.decode("utf-8")), partition)
    rep["bytes"] = len(b1)
    rep["sha256"] = sha256_bytes(b1)
    rep["r1_eq_r2"] = True
    return rep


def apply_from_erofs_triple(
    dump_erofs: Path,
    vb_img: Path,
    sb_img: Path,
    spb_img: Path,
    out_dir: Path,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    imgs = {"vb": vb_img, "sb": sb_img, "spb": spb_img}
    report: dict[str, Any] = {"unified_soc": dict(UNIFIED_SOC), "partitions": {}}
    for part in ("vb", "sb", "spb"):
        base_doc = extract_from_erofs(dump_erofs, imgs[part], EROFS_PATHS[part])
        aligned = align_single_doc(base_doc, part)
        b1 = serialize_deterministic(aligned)
        b2 = serialize_deterministic(align_single_doc(base_doc, part))
        if b1 != b2:
            raise RuntimeError(f"{part}: non-deterministic R1 != R2")
        out_p = out_dir / OUT_FILENAMES[part]
        out_p.write_bytes(b1)
        out_p.chmod(0o644)
        rep = verify_single_doc(base_doc, json.loads(b1.decode("utf-8")), part)
        rep["erofs_inner_path"] = EROFS_PATHS[part]
        rep["output_file"] = out_p.name
        rep["bytes"] = len(b1)
        rep["sha256"] = sha256_bytes(b1)
        rep["base_soc"] = base_doc["soc"]
        rep["r1_eq_r2"] = True
        report["partitions"][part] = rep
    # Cross-partition equality proof
    socs = [report["partitions"][p]["soc"] for p in ("vb", "sb", "spb")]
    assert socs[0] == socs[1] == socs[2] == UNIFIED_SOC
    report["all_three_soc_aligned"] = True
    return report


def run_self_test() -> None:
    vb_base = {
        "light": {"low": {"rgb": [255, 0, 0]}},
        "temperature": {"high": 600},
        "soc": {"shutdown": 1, "critical": 5, "warning": 10, "low": 20, "normal": 90, "high": 99, "full": 100},
        "charger": {"current_limit_path": "/sys/class/power_supply/battery/constant_charge_current_max"},
        "charge_scene": {"support": True},
        "telemetry": {"enable": True},
        "uevent": {"chg": "1"},
    }
    sb_base = {
        "light": {"low": {"rgb": [255, 0, 0]}},
        "boot_actions": {"sendcommonevent": True},
        "temperature": {"high": 600},
        "soc": {"shutdown": 1, "critical": 5, "warning": 10, "low": 20, "normal": 90, "high": 99, "full": 100},
        "charger": {"voltage_limit_path": "/sys/class/power_supply/battery/constant_charge_voltage_max"},
        "wirelesscharger": {"enable": True},
    }
    spb_base = {
        "light": {"low": {"rgb": [255, 0, 0]}},
        "popup": {"WIRELESS_TX_STATUS=19": [{"name": "wireless_reverse_charge_timeout_close", "action": 0}]},
        "notification": [{"name": "wireless_reverse_charge_timeout_close", "icon": "/etc/battery/icon.png"}],
        "temperature": {"high": 600},
        "soc": {"shutdown": 1, "critical": 3, "warning": 5, "low": 10, "normal": 90, "high": 99, "full": 100},
        "charger": {"current_limit_path": "/sys/class/power_supply/battery/constant_charge_current_max"},
        "charge_scene": {"support": True},
        "uevent": {"WIRELESS_TX_STATUS=19": "1"},
    }

    with tempfile.TemporaryDirectory(prefix="align_batt_ut_") as td:
        td_p = Path(td)
        for part, doc in (("vb", vb_base), ("sb", sb_base), ("spb", spb_base)):
            inp = td_p / f"{part}_in.json"
            outp = td_p / f"{part}_out.json"
            inp.write_text(json.dumps(doc), encoding="utf-8")
            rep = apply_single_file(inp, outp, part)
            assert rep["soc"] == UNIFIED_SOC
            if part == "spb":
                assert rep["spb_popup_keys"] == ["WIRELESS_TX_STATUS=19"]
                assert rep["spb_notification_count"] == 1

        # Negative test 1: SPB missing popup MUST fail hard!
        bad_spb = copy.deepcopy(spb_base)
        del bad_spb["popup"]
        try:
            align_single_doc(bad_spb, "spb")
            raise AssertionError("Expected missing SPB popup to fail!")
        except ValueError:
            pass

        # Negative test 2: SPB missing notification MUST fail hard!
        bad_spb2 = copy.deepcopy(spb_base)
        bad_spb2["soc"] = dict(UNIFIED_SOC)
        del bad_spb2["notification"]
        try:
            verify_single_doc(spb_base, bad_spb2, "spb")
            raise AssertionError("Expected missing SPB notification to fail!")
        except ValueError:
            pass

        # Negative test 3: Mutated non-soc key MUST fail hard!
        bad_spb3 = copy.deepcopy(spb_base)
        bad_spb3["soc"] = dict(UNIFIED_SOC)
        bad_spb3["popup"] = {"MUTATED": []}
        try:
            verify_single_doc(spb_base, bad_spb3, "spb")
            raise AssertionError("Expected mutated SPB popup to fail!")
        except ValueError:
            pass


def main() -> int:
    ap = argparse.ArgumentParser(description="#10B 3-partition battery_config.json aligner & verifier")
    ap.add_argument("--self-test", action="store_true", help="Run built-in positive & negative unit tests")
    ap.add_argument("--apply-erofs", nargs=3, metavar=("VB_IMG", "SB_IMG", "SPB_IMG"), type=Path,
                    help="Extract from EROFS images, align soc, and write 3 JSONs into --out-dir")
    ap.add_argument("--dump-erofs", type=Path, default=Path("tools/erofs-utils-1.9.4/dump.erofs"),
                    help="Path to dump.erofs binary")
    ap.add_argument("--out-dir", type=Path, help="Output directory for --apply-erofs")
    ap.add_argument("--report", type=Path, help="Optional JSON verification report output path")
    ap.add_argument("--apply", nargs=2, metavar=("IN_JSON", "OUT_JSON"), type=Path,
                    help="Align a single battery_config.json file")
    ap.add_argument("--partition", choices=("vb", "sb", "spb"), help="Partition type for --apply")
    ap.add_argument("--verify", nargs=3, metavar=("VB_JSON", "SB_JSON", "SPB_JSON"), type=Path,
                    help="Verify 3 already-aligned battery_config.json files")
    ap.add_argument("--spb-base", type=Path, default=None,
                    help="Optional original donor SPB JSON to verify exact non-soc key preservation")
    args = ap.parse_args()

    if args.self_test:
        run_self_test()
        print("ALIGN_BATTERY_CONFIGS_SELF_TEST=PASS")
        if not (args.apply_erofs or args.apply or args.verify):
            return 0

    if args.apply_erofs:
        if not args.out_dir:
            ap.error("--out-dir is required with --apply-erofs")
        rep = apply_from_erofs_triple(
            args.dump_erofs,
            args.apply_erofs[0],
            args.apply_erofs[1],
            args.apply_erofs[2],
            args.out_dir,
        )
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(
            "ALIGN_BATTERY_CONFIGS_EROFS=PASS "
            f"vb={rep['partitions']['vb']['sha256'][:12]} "
            f"sb={rep['partitions']['sb']['sha256'][:12]} "
            f"spb={rep['partitions']['spb']['sha256'][:12]} "
            f"spb_popup={rep['partitions']['spb']['spb_popup_keys']}"
        )
        return 0

    if args.apply:
        if not args.partition:
            ap.error("--partition is required with --apply")
        rep = apply_single_file(args.apply[0], args.apply[1], args.partition)
        print(f"ALIGN_BATTERY_CONFIG_SINGLE=PASS part={args.partition} sha256={rep['sha256'][:12]}")
        return 0

    if args.verify:
        spb_base_doc = json.loads(args.spb_base.read_text(encoding="utf-8")) if args.spb_base else None
        for part, path in zip(("vb", "sb", "spb"), args.verify):
            doc = json.loads(path.read_text(encoding="utf-8"))
            verify_single_doc(spb_base_doc if part == "spb" else None, doc, part)
        print("ALIGN_BATTERY_CONFIGS_VERIFY=PASS")
        return 0

    ap.error("Specify one of --self-test, --apply-erofs, --apply, or --verify")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
