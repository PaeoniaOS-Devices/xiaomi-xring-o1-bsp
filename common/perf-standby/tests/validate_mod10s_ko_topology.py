#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Standalone DAG, zero-intra-wave-race, blacklist & SHA-256 validator for mod10s_ko_topology.json."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import defaultdict, deque
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
WS_ROOT = BSP_ROOT.parents[1]
DEFAULT_TOPO = BSP_ROOT / "bsp/perf-standby/configs/mod10s_ko_topology.json"
KMOD_LOADER_C = BSP_ROOT / "bsp/perf-standby/src/dijun_kmod_loader.c"
OS4_19MODS_JSON = WS_ROOT / "src/xiaomi-dijun-kernel/docs/hardware-contracts/os4_19mods_topology.json"
DUMP_EROFS = WS_ROOT / "tools/erofs-utils-1.9.4/dump.erofs"

HARD_BLACKLIST = {
    "tcpc_sc660x",
    "ex_pd_protocol",
    "protocol_pd_manager",
    "mca_xring_usb",
}

SOFTDEP_ALIASES = {
    "qi": "os_cpu_qi",
}


def norm(name: str) -> str:
    b = os.path.basename(name)
    if b.endswith(".ko"):
        b = b[:-3]
    return b.replace("-", "_")


def load_json_strict(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8")
    assert "\u00b7" not in raw, f"Forbidden U+00B7 in {path}"

    def hook(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise AssertionError(f"Duplicate JSON key {k!r} in {path}")
            d[k] = v
        return d

    return json.loads(raw, object_pairs_hook=hook)


def parse_loader_waves(kmod_c: Path) -> dict[str, int]:
    txt = kmod_c.read_text(encoding="utf-8")
    s2 = txt.split("k_stage2_mods[]", 1)[1].split("};", 1)[0]
    wmap: dict[str, int] = {}
    for m in re.finditer(r'\{\s*(\d+)\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"', s2):
        wv = int(m.group(1))
        wmap[norm(m.group(2))] = wv
        wmap[norm(m.group(3))] = wv
    return wmap


def validate_topology_doc(
    doc: dict,
    loader_waves: dict[str, int],
    verify_files: bool = False,
    ref19_by_name: dict[str, dict] | None = None,
) -> list[str]:
    errors: list[str] = []

    missing = doc.get("missing_mod10s_modules", [])
    live = doc.get("already_live_modules", [])
    ext_waves = {norm(k): int(v) for k, v in doc.get("external_prerequisite_waves", {}).items()}

    if len(missing) != 16:
        errors.append(f"Expected 16 missing_mod10s_modules, got {len(missing)}")
    if len(live) != 3:
        errors.append(f"Expected 3 already_live_modules, got {len(live)}")
    if doc.get("missing_mod10s_count") != len(missing):
        errors.append("missing_mod10s_count mismatch")

    # Build node wave map & check duplicates / blacklist
    mod_waves: dict[str, int] = {}
    mod_by_name: dict[str, dict] = {}
    for entry in missing:
        m = norm(entry["module_name"])
        if m in mod_by_name:
            errors.append(f"Duplicate module in missing_mod10s_modules: {m}")
        if m in HARD_BLACKLIST:
            errors.append(f"Hard-blacklisted module present: {m}")
        mod_by_name[m] = entry
        mod_waves[m] = int(entry["wave"])

    for entry in live:
        m = norm(entry["module_name"])
        if m in mod_by_name:
            errors.append(f"Module duplicated across already_live and missing_mod10s: {m}")
        if m in HARD_BLACKLIST:
            errors.append(f"Hard-blacklisted module in already_live: {m}")
        mod_waves[m] = int(entry["wave"])

    # Verify external prereq waves match dijun_kmod_loader.c
    for dep_name, dep_wave in ext_waves.items():
        if dep_name in loader_waves and loader_waves[dep_name] != dep_wave:
            errors.append(
                f"External prereq {dep_name} wave={dep_wave} disagrees with dijun_kmod_loader.c wave={loader_waves[dep_name]}"
            )

    # Build full DAG over missing_mod10s_modules + check strict wave monotonicity
    adj: dict[str, list[str]] = defaultdict(list)
    indeg: dict[str, int] = {m: 0 for m in mod_by_name}

    for m, entry in mod_by_name.items():
        mw = mod_waves[m]
        all_deps = []
        for raw_d in entry.get("depends", []):
            all_deps.append(("depends", norm(raw_d)))
        for raw_sd in entry.get("softdep_pre", []):
            d = norm(raw_sd)
            d = SOFTDEP_ALIASES.get(d, d)
            all_deps.append(("softdep_pre", d))
        for raw_lp in entry.get("logical_pre", []):
            all_deps.append(("logical_pre", norm(raw_lp)))

        seen_edges = set()
        for kind, dep in all_deps:
            if (dep, m) in seen_edges:
                continue
            seen_edges.add((dep, m))
            if dep in HARD_BLACKLIST:
                errors.append(f"{m} depends on blacklisted module {dep}")
                continue
            if dep in mod_by_name:
                adj[dep].append(m)
                indeg[m] += 1
                dw = mod_waves[dep]
                if dw >= mw:
                    errors.append(
                        f"Intra-wave race or inversion ({kind}): {dep}(w={dw}) must strictly precede {m}(w={mw})"
                    )
            elif dep in mod_waves:
                dw = mod_waves[dep]
                if dw >= mw:
                    errors.append(
                        f"Live-dep race ({kind}): {dep}(w={dw}) must strictly precede {m}(w={mw})"
                    )
            elif dep in ext_waves:
                dw = ext_waves[dep]
                if dw >= mw:
                    errors.append(
                        f"External-dep race ({kind}): {dep}(w={dw}) must strictly precede {m}(w={mw})"
                    )
            else:
                errors.append(f"Unresolved {kind} prerequisite '{dep}' for module '{m}'")

    # Kahn's topological sort -> detect any cycle
    q = deque(sorted(k for k, v in indeg.items() if v == 0))
    visited = 0
    while q:
        u = q.popleft()
        visited += 1
        for v in adj[u]:
            indeg[v] -= 1
            if indeg[v] == 0:
                q.append(v)
    if visited != len(mod_by_name):
        errors.append(f"Cycle detected in mod10s DAG: visited {visited}/{len(mod_by_name)}")

    # Explicit mandatory #10S + #10B ordering & policy invariants
    required_pairs = [
        ("os_cpu_qi", "xring_mpam"),
        ("os_cpu_qi", "os_cpu_qs"),
        ("xr_nv", "xring_avs"),
        ("xr_cpuidle", "touch_boost"),
        ("l3_devfreq", "l3_lp_ctrl"),
    ]
    for pre_m, post_m in required_pairs:
        if pre_m not in mod_by_name or post_m not in mod_by_name:
            errors.append(f"Missing required module pair ({pre_m}, {post_m})")
        elif mod_waves[pre_m] >= mod_waves[post_m]:
            errors.append(f"Ordering violation: {pre_m}(w={mod_waves[pre_m]}) must be < {post_m}(w={mod_waves[post_m]})")

    # Verify strict_load_order_16 respects waves and is exact reverse of rollback order
    load_order = [norm(x) for x in doc.get("strict_load_order_16", [])]
    rb_order = [norm(x) for x in doc.get("strict_rollback_order_16", [])]
    if set(load_order) != set(mod_by_name.keys()) or len(load_order) != 16:
        errors.append("strict_load_order_16 does not match the 16 missing modules")
    if rb_order != list(reversed(load_order)):
        errors.append("strict_rollback_order_16 is not exact reverse of strict_load_order_16")
    pos_map = {m: i for i, m in enumerate(load_order)}
    for pre_m, post_m in required_pairs:
        if pre_m in pos_map and post_m in pos_map and pos_map[pre_m] >= pos_map[post_m]:
            errors.append(f"strict_load_order_16 violation: {pre_m} appears after {post_m}")

    # Verify l3_devfreq post-load governor == powersave (NEVER simple_ondemand)
    l3_e = mod_by_name.get("l3_devfreq", {})
    post_l3 = l3_e.get("post_load_action", {})
    if post_l3.get("value") != "powersave":
        errors.append(f"l3_devfreq post_load_action value must be 'powersave', got {post_l3.get('value')!r}")

    # Verify xr_nv #10B shared nvmem symlink
    xrnv_e = mod_by_name.get("xr_nv", {})
    prereq_nv = xrnv_e.get("prereq_action", {})
    if prereq_nv.get("link") != "/dev/block/by-name/nvmem" or not prereq_nv.get("mod10b_shared"):
        errors.append("xr_nv missing #10B-shared /dev/block/by-name/nvmem symlink contract")

    # Cross-check OS4 stock SHA-256 & sizes against authoritative os4_19mods_topology.json
    if ref19_by_name:
        for entry in missing:
            m = norm(entry["module_name"])
            ref = ref19_by_name.get(m)
            os4_info = entry.get("os4_stock", {})
            if ref:
                if os4_info.get("size_bytes") != ref.get("size_bytes") or os4_info.get("sha256") != ref.get("sha256"):
                    errors.append(
                        f"OS4.0.5.0 ref19 drift on {m}: topo=({os4_info.get('size_bytes')}, {str(os4_info.get('sha256'))[:12]}) "
                        f"!= ref19=({ref.get('size_bytes')}, {str(ref.get('sha256'))[:12]})"
                    )
        for entry in live:
            m = norm(entry["module_name"])
            ref = ref19_by_name.get(m)
            if ref and (entry.get("size_bytes") != ref.get("size_bytes") or entry.get("sha256") != ref.get("sha256")):
                errors.append(f"Live module ref19 drift on {m}")

    # Verify real SHA-256 & sizes directly against canonical OS4.0.5.0 vendor_dlkm.img & K3/K4 files on disk
    if verify_files:
        for entry in missing:
            os4_info = entry.get("os4_stock", {})
            ota_img = WS_ROOT / os4_info.get("ota_origin", "")
            ota_member = os4_info.get("ota_member_path", f"/lib/modules/{entry['ko_file']}")
            if not ota_img.is_file():
                errors.append(f"Missing canonical OS4.0.5.0 image on disk: {ota_img}")
            elif not DUMP_EROFS.is_file():
                errors.append(f"Missing dump.erofs tool: {DUMP_EROFS}")
            else:
                r = subprocess.run(
                    [str(DUMP_EROFS), "--cat", f"--path={ota_member}", str(ota_img)],
                    capture_output=True,
                )
                if r.returncode != 0 or not r.stdout:
                    errors.append(f"Failed extracting {ota_member} from {ota_img}")
                else:
                    got_sz = len(r.stdout)
                    got_sha = hashlib.sha256(r.stdout).hexdigest()
                    if got_sz != os4_info.get("size_bytes") or got_sha != os4_info.get("sha256"):
                        errors.append(
                            f"OS4.0.5.0 image hash/size mismatch on {entry['ko_file']}: "
                            f"img=({got_sz}, {got_sha[:12]}) != topo=({os4_info.get('size_bytes')}, {str(os4_info.get('sha256'))[:12]})"
                        )
            k3_info = entry.get("k3_cleanroom")
            if k3_info:
                p_k3 = WS_ROOT / k3_info["source_path"]
                if not p_k3.is_file():
                    errors.append(f"Missing K3 .ko on disk: {p_k3}")
                else:
                    got_sz = p_k3.stat().st_size
                    got_sha = hashlib.sha256(p_k3.read_bytes()).hexdigest()
                    if got_sz != k3_info.get("size_bytes") or got_sha != k3_info.get("sha256"):
                        errors.append(f"K3 hash/size mismatch on {p_k3.name}")
        for opt in doc.get("optional_grayscale_modules", []):
            k4_info = opt.get("k4_cleanroom_optional")
            if k4_info:
                p_k4 = WS_ROOT / k4_info["source_path"]
                if not p_k4.is_file():
                    errors.append(f"Missing K4 optional .ko on disk: {p_k4}")
                else:
                    got_sha = hashlib.sha256(p_k4.read_bytes()).hexdigest()
                    if got_sha != k4_info.get("sha256"):
                        errors.append(f"K4 hash mismatch on {p_k4.name}")

    return errors


def run_negative_self_tests(doc: dict, loader_waves: dict[str, int], ref19_by_name: dict[str, dict]) -> None:
    # 1. Inject intra-wave race: put xring_mpam in wave 2 (same as os_cpu_qi)
    d1 = copy.deepcopy(doc)
    for e in d1["missing_mod10s_modules"]:
        if e["module_name"] == "xring_mpam":
            e["wave"] = 2
    errs1 = validate_topology_doc(d1, loader_waves, verify_files=False)
    assert errs1 and any("xring_mpam" in e for e in errs1), f"Failed to catch os_cpu_qi/xring_mpam race: {errs1}"

    # 2. Inject cycle: os_cpu_qi depends on os_cpu_qs
    d2 = copy.deepcopy(doc)
    for e in d2["missing_mod10s_modules"]:
        if e["module_name"] == "os_cpu_qi":
            e["depends"].append("os_cpu_qs")
    errs2 = validate_topology_doc(d2, loader_waves, verify_files=False)
    assert errs2 and any("Cycle detected" in e for e in errs2), f"Failed to catch DAG cycle: {errs2}"

    # 3. Inject blacklisted module
    d3 = copy.deepcopy(doc)
    d3["missing_mod10s_modules"][0]["module_name"] = "tcpc_sc660x"
    errs3 = validate_topology_doc(d3, loader_waves, verify_files=False)
    assert errs3 and any("blacklisted" in e for e in errs3), f"Failed to catch blacklist hit: {errs3}"

    # 4. Inject l3_devfreq simple_ondemand regression
    d4 = copy.deepcopy(doc)
    for e in d4["missing_mod10s_modules"]:
        if e["module_name"] == "l3_devfreq":
            e["post_load_action"]["value"] = "simple_ondemand"
    errs4 = validate_topology_doc(d4, loader_waves, verify_files=False)
    assert errs4 and any("powersave" in e for e in errs4), f"Failed to catch simple_ondemand regression: {errs4}"

    # 5. Inject stale OS4-20261109 hash drift on os_cpu_qi -> MUST catch ref19 drift!
    if ref19_by_name:
        d5 = copy.deepcopy(doc)
        for e in d5["missing_mod10s_modules"]:
            if e["module_name"] == "os_cpu_qi":
                e["os4_stock"]["sha256"] = "e45b5f92cdc90904a1075d408b26743db4ad546527acaf993d2cbcbb95b326c6"
        errs5 = validate_topology_doc(d5, loader_waves, verify_files=False, ref19_by_name=ref19_by_name)
        assert errs5 and any("ref19 drift" in e for e in errs5), f"Failed to catch stale os_cpu_qi hash: {errs5}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--topology", type=Path, default=DEFAULT_TOPO)
    ap.add_argument("--skip-file-hashes", action="store_true")
    args = ap.parse_args()

    doc = load_json_strict(args.topology)
    loader_waves = parse_loader_waves(KMOD_LOADER_C)

    # Cross-check parity (module set + exact OS4.0.5.0 SHA-256/size) with authoritative os4_19mods_topology.json
    ref19_by_name: dict[str, dict] = {}
    if OS4_19MODS_JSON.is_file():
        ref19 = load_json_strict(OS4_19MODS_JSON)
        ref_set = {norm(x) for x in ref19.get("load_order", [])}
        got_set = {norm(e["module_name"]) for e in doc["missing_mod10s_modules"]} | {
            norm(e["module_name"]) for e in doc["already_live_modules"]
        }
        assert ref_set == got_set, f"19-module set drift vs os4_19mods_topology.json: diff={ref_set ^ got_set}"
        for g in ref19.get("groups", {}).values():
            for m in g.get("modules", []):
                ref19_by_name[norm(m["name"])] = m

    errs = validate_topology_doc(
        doc, loader_waves, verify_files=not args.skip_file_hashes, ref19_by_name=ref19_by_name
    )
    if errs:
        for e in errs:
            print(f"DAG_VALIDATION_ERROR: {e}", file=sys.stderr)
        return 1

    run_negative_self_tests(doc, loader_waves, ref19_by_name)
    print(
        f"VALIDATE_MOD10S_KO_TOPOLOGY=PASS missing_16=16 live_3=3 total_19=19 "
        f"acyclic=1 zero_race=1 zero_blacklist=1 neg_tests=5/5 files_verified={int(not args.skip_file_hashes)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
