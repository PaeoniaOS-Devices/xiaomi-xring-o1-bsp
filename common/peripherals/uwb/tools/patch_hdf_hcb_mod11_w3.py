#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
patch_hdf_hcb_mod11_w3.py - MOD11-W3 Deterministic Wave B R3 hdf_default.hcb Patcher & Bi-Directional Verifier.

Performs strictly deterministic patching on Wave B R3 VB:/etc/hdfconfig/hdf_default.hcb:
  1. Verifies existing [00]..[43] host topology is intact (including audio_device preload=2,
     audio_pnp_device preload=2, consumerir_device preload=0, and [41] wiseplay_device preload=2).
  2. Appends `uwb` host at exact index [44] (`hostName="uwb_host"`, `uid="uwb_host"`,
     `gid=["uwb_host","system"]`, `uwb_device/device0`: `policy=2, priority=100, preload=2,
     permission=436, moduleName="libuwb_driver.z.so", serviceName="uwb_interface_service"`).
  3. Runs a two-round determinism check (R1 == R2) and bi-directional re-parse verification
     proving [00]..[43] and all non-device_info subtrees remain byte-identical.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True


def load_base_hcb_module(helper_path: Path):
    spec = importlib.util.spec_from_file_location("patch_hdf_default_hcb", str(helper_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load HCB helper: {helper_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_uwb_host_node() -> dict[str, Any]:
    return {
        "name": "uwb",
        "items": [
            ("attr", "hostName", ("str", "uwb_host")),
            ("attr", "priority", ("u8", 50)),
            ("attr", "uid", ("str", "uwb_host")),
            ("attr", "gid", ("arr", [("str", "uwb_host"), ("str", "system")])),
            ("attr", "caps", ("arr", [("str", "")])),
            (
                "node",
                {
                    "name": "uwb_device",
                    "items": [
                        (
                            "node",
                            {
                                "name": "device0",
                                "items": [
                                    ("attr", "policy", ("u8", 2)),
                                    ("attr", "priority", ("u8", 100)),
                                    ("attr", "preload", ("u8", 2)),
                                    ("attr", "permission", ("u16", 436)),
                                    ("attr", "moduleName", ("str", "libuwb_driver.z.so")),
                                    ("attr", "serviceName", ("str", "uwb_interface_service")),
                                    ("attr", "deviceMatchAttr", ("str", "")),
                                ],
                            },
                        ),
                    ],
                },
            ),
        ],
    }


def list_hosts(dev_info: dict[str, Any]) -> list[dict[str, Any]]:
    return [it[1] for it in dev_info["items"] if it[0] == "node"]


def find_device_attr(ph, host: dict[str, Any], dev_name: str, attr_name: str):
    dev = ph._get_child(host, dev_name)
    if dev is None:
        return None
    d0 = ph._get_child(dev, "device0")
    if d0 is None:
        return None
    return ph._get_attr(d0, attr_name)


def patch_and_verify(in_hcb: Path, out_hcb: Path, helper_path: Path) -> dict[str, Any]:
    ph = load_base_hcb_module(helper_path)
    raw_in = in_hcb.read_bytes()

    # Baseline roundtrip sanity check on unmodified input
    base_hdr, base_tree = ph.parse_hcb(raw_in)
    base_rt = ph.encode_hcb(base_hdr, base_tree)
    if base_rt != raw_in:
        raise AssertionError("Baseline HCB roundtrip mismatch before patching!")

    def build_once() -> bytes:
        hdr, tree = ph.parse_hcb(raw_in)
        dev_info = ph._get_child(tree, "device_info")
        if dev_info is None:
            raise AssertionError("device_info missing from hdf_default.hcb")

        hosts = list_hosts(dev_info)
        if len(hosts) != 44:
            raise AssertionError(f"Expected 44 baseline hosts ([00]..[43]), got {len(hosts)}")

        # Guard index [41] = wiseplay_host, ensure preload=2 (on-demand zero-resident)
        h41 = hosts[41]
        if ph._get_attr(h41, "hostName") != ("str", "wiseplay_host"):
            raise AssertionError(f"Expected host[41]=wiseplay_host, got {ph._get_attr(h41, 'hostName')}")
        wp_dev = ph._get_child(h41, "wiseplay_device")
        wp_d0 = ph._get_child(wp_dev, "device0") if wp_dev else None
        if wp_d0 is None:
            raise AssertionError("wiseplay_device/device0 missing at host[41]")
        ph._set_attr(wp_d0, "preload", ("u8", 2))

        # Reject unexpected duplicate uwb host before appending at exact index [44]
        for idx, h in enumerate(hosts):
            if h["name"] == "uwb" or ph._get_attr(h, "hostName") == ("str", "uwb_host"):
                raise AssertionError(f"Unexpected pre-existing uwb host at index {idx}")

        dev_info["items"].append(("node", make_uwb_host_node()))
        return ph.encode_hcb(hdr, tree)

    r1 = build_once()
    r2 = build_once()
    if r1 != r2:
        raise AssertionError("HCB patch output is not deterministic (R1 != R2)!")

    # Bi-directional re-parse verification
    rep_hdr, reparsed = ph.parse_hcb(r1)
    re_encoded = ph.encode_hcb(rep_hdr, reparsed)
    if re_encoded != r1:
        raise AssertionError("Patched HCB re-parse -> re-encode mismatch!")

    # Verify non-device_info top-level items are 100% byte-identical to baseline
    def enc_item(it):
        if it[0] == "node":
            return ("node", ph._encode_node(it[1]))
        return it

    base_other = [enc_item(it) for it in base_tree["items"] if not (it[0] == "node" and it[1]["name"] == "device_info")]
    new_other = [enc_item(it) for it in reparsed["items"] if not (it[0] == "node" and it[1]["name"] == "device_info")]
    if base_other != new_other:
        raise AssertionError("Non-device_info subtrees were altered!")

    base_di = ph._get_child(base_tree, "device_info")
    new_di = ph._get_child(reparsed, "device_info")
    base_hosts = list_hosts(base_di)
    new_hosts = list_hosts(new_di)
    if len(new_hosts) != 45:
        raise AssertionError(f"Expected 45 hosts after patch, got {len(new_hosts)}")

    # Verify every single host [00]..[43] remained byte-identical
    for i in range(44):
        if ph._encode_node(base_hosts[i]) != ph._encode_node(new_hosts[i]):
            raise AssertionError(f"Host [{i:02d}] ({base_hosts[i]['name']}) drifted unexpectedly!")

    # Verify critical dijun baseline invariants
    h0 = new_hosts[0]
    if find_device_attr(ph, h0, "audio_device", "preload") != ("u8", 2):
        raise AssertionError("audio_device preload != 2")
    if find_device_attr(ph, h0, "audio_pnp_device", "preload") != ("u8", 2):
        raise AssertionError("audio_pnp_device preload != 2")
    if find_device_attr(ph, new_hosts[5], "consumerir_device", "preload") != ("u8", 0):
        raise AssertionError("consumerir_device preload != 0")

    # Verify [41] wiseplay_host
    if ph._get_attr(new_hosts[41], "hostName") != ("str", "wiseplay_host"):
        raise AssertionError("Host [41] hostName != wiseplay_host")
    if find_device_attr(ph, new_hosts[41], "wiseplay_device", "preload") != ("u8", 2):
        raise AssertionError("Host [41] wiseplay_device preload != 2")
    if find_device_attr(ph, new_hosts[41], "wiseplay_device", "serviceName") != ("str", "wiseplay_service"):
        raise AssertionError("Host [41] wiseplay_device serviceName != wiseplay_service")

    # Verify [44] uwb_host
    h44 = new_hosts[44]
    if h44["name"] != "uwb" or ph._get_attr(h44, "hostName") != ("str", "uwb_host"):
        raise AssertionError("Host [44] is not uwb_host")
    if ph._get_attr(h44, "uid") != ("str", "uwb_host"):
        raise AssertionError("Host [44] uid != uwb_host")
    if ph._get_attr(h44, "gid") != ("arr", [("str", "uwb_host"), ("str", "system")]):
        raise AssertionError("Host [44] gid mismatch")
    if find_device_attr(ph, h44, "uwb_device", "preload") != ("u8", 2):
        raise AssertionError("Host [44] uwb_device preload != 2")
    if find_device_attr(ph, h44, "uwb_device", "policy") != ("u8", 2):
        raise AssertionError("Host [44] uwb_device policy != 2")
    if find_device_attr(ph, h44, "uwb_device", "permission") != ("u16", 436):
        raise AssertionError("Host [44] uwb_device permission != 436")
    if find_device_attr(ph, h44, "uwb_device", "moduleName") != ("str", "libuwb_driver.z.so"):
        raise AssertionError("Host [44] uwb_device moduleName != libuwb_driver.z.so")
    if find_device_attr(ph, h44, "uwb_device", "serviceName") != ("str", "uwb_interface_service"):
        raise AssertionError("Host [44] uwb_device serviceName != uwb_interface_service")

    out_hcb.parent.mkdir(parents=True, exist_ok=True)
    out_hcb.write_bytes(r1)

    return {
        "input_sha256": sha256_bytes(raw_in),
        "input_bytes": len(raw_in),
        "output_sha256": sha256_bytes(r1),
        "output_bytes": len(r1),
        "r1_eq_r2": True,
        "roundtrip_exact": True,
        "host_count_before": len(base_hosts),
        "host_count_after": len(new_hosts),
        "host_41": {
            "name": new_hosts[41]["name"],
            "hostName": "wiseplay_host",
            "serviceName": "wiseplay_service",
            "moduleName": "libwiseplay_driver.z.so",
            "preload": 2,
        },
        "host_44": {
            "name": h44["name"],
            "hostName": "uwb_host",
            "serviceName": "uwb_interface_service",
            "moduleName": "libuwb_driver.z.so",
            "preload": 2,
            "policy": 2,
            "permission": 436,
        },
        "invariants": {
            "hosts_00_43_byte_identical": True,
            "non_device_info_identical": True,
            "audio_device_preload_2": True,
            "audio_pnp_device_preload_2": True,
            "consumerir_preload_0": True,
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="MOD11-W3 hdf_default.hcb deterministic patcher")
    ap.add_argument("--in-hcb", required=True, type=Path)
    ap.add_argument("--out-hcb", required=True, type=Path)
    ap.add_argument("--helper", required=True, type=Path)
    ap.add_argument("--report-json", type=Path, default=None)
    args = ap.parse_args()

    res = patch_and_verify(args.in_hcb, args.out_hcb, args.helper)
    txt = json.dumps(res, indent=2, sort_keys=True)
    if args.report_json is not None:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(txt + "\n", encoding="utf-8")
    print(txt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
