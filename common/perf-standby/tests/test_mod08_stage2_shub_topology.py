#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Full 200-module Stage-2 DAG & SHUB/ISP/ADE/VPU topological invariant validator for dijun_kmod_loader.c."""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_KMOD_C = BSP_ROOT / "bsp/perf-standby/src/dijun_kmod_loader.c"

# Runtime/hardware barriers beyond ELF symbol deps (verified from stock .ko disassembly & modinfo):
REQUIRED_STAGE2_EDGES = [
    ("shub_boot_prepare", "shub_ipc_drv"),
    ("shub_ipc_drv", "shub_sensor"),
    ("shub_ipc_drv", "shub_dfx"),
    ("xr_firq", "shub_dfx"),
    ("shub_sensor", "shub_boot"),
    ("shub_dfx", "shub_boot"),
    ("xring_drm", "shub_boot"),
    # Critical silicon SHM barrier: shub_app_router::shm_manager_init polls readl(0x4547802c)==1 set by shub_boot
    ("shub_boot", "shub_app_router"),
    ("shub_app_router", "xr_isp"),
    ("xr_isp", "xring_ade"),
    ("xr_isp", "xring_audio_asoc"),
    ("xring_ade", "xring_vdec"),
    ("xring_ade", "xring_venc"),
    ("media_dvfs", "xring_vdec"),
    ("media_dvfs", "xring_venc"),
    ("xring_drm", "xring_ade"),
    ("xring_drm", "xring_audio_asoc"),
    ("xring_audio_hw_third", "xring_audio_asoc"),
    ("xr_regulator", "xring_audio_asoc"),
]


def norm(name: str) -> str:
    b = os.path.basename(name.strip())
    if b.endswith(".ko"):
        b = b[:-3]
    return b.replace("-", "_")


def parse_stage2_table(kmod_c: Path) -> tuple[list[tuple[int, str, str, str]], dict[str, int]]:
    txt = kmod_c.read_text(encoding="utf-8")
    assert "\u00b7" not in txt, f"Forbidden U+00B7 in {kmod_c}"
    s2 = txt.split("k_stage2_mods[]", 1)[1].split("};", 1)[0]
    rows: list[tuple[int, str, str, str]] = []
    wmap: dict[str, int] = {}
    for m in re.finditer(r'\{\s*(\d+)\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*"[^"]*"\s*,\s*([^}]+)\}', s2):
        w = int(m.group(1))
        mn = norm(m.group(2))
        kf = m.group(3)
        fl = m.group(4).strip()
        rows.append((w, mn, kf, fl))
        wmap[mn] = w
        wmap[norm(kf)] = w
    return rows, wmap


def validate_edges(
    rows: list[tuple[int, str, str, str]],
    wmap: dict[str, int],
    dep_files: list[Path],
    softdep_files: list[Path],
) -> list[str]:
    errs: list[str] = []
    # 1. Monotonicity & uniqueness
    seen: set[str] = set()
    prev_w = -1
    for w, mn, kf, _ in rows:
        if w < prev_w:
            errs.append(f"Non-monotonic wave at {mn} ({w} < {prev_w})")
        prev_w = w
        if mn in seen:
            errs.append(f"Duplicate module {mn}")
        seen.add(mn)

    # 2. Required SHUB/ISP/ADE/VPU & silicon SHM edges
    for pre, post in REQUIRED_STAGE2_EDGES:
        if pre not in wmap or post not in wmap:
            errs.append(f"Missing required module in edge {pre} -> {post}")
        elif wmap[pre] >= wmap[post]:
            errs.append(f"Inversion/intra-wave race: {pre}(w={wmap[pre]}) >= {post}(w={wmap[post]})")

    # 3. Full modules.dep validation (fail closed if explicit file is missing)
    for df in dep_files:
        if not df.is_file():
            errs.append(f"Missing --modules-dep file: {df}")
            continue
        for ln in df.read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" not in ln:
                continue
            lhs, rhs = ln.split(":", 1)
            m = norm(lhs)
            if m not in wmap:
                continue
            for raw_d in rhs.split():
                d = norm(raw_d)
                if d in wmap and wmap[d] >= wmap[m]:
                    errs.append(f"{df.name} dep violation: {d}(w={wmap[d]}) >= {m}(w={wmap[m]})")

    # 4. Full modules.softdep validation (both pre: and post:, fail closed if missing)
    for sf in softdep_files:
        if not sf.is_file():
            errs.append(f"Missing --modules-softdep file: {sf}")
            continue
        for ln in sf.read_text(encoding="utf-8", errors="replace").splitlines():
            if not ln.startswith("softdep "):
                continue
            parts = ln.split()
            if len(parts) < 4:
                continue
            m = norm(parts[1])
            if m not in wmap:
                continue
            if "pre:" in parts:
                idx = parts.index("pre:")
                for tok in parts[idx + 1:]:
                    if tok.endswith(":"):
                        break
                    d = norm(tok)
                    if d in wmap and wmap[d] >= wmap[m]:
                        errs.append(f"{sf.name} softdep violation: pre:{d}(w={wmap[d]}) >= {m}(w={wmap[m]})")
            if "post:" in parts:
                idx = parts.index("post:")
                for tok in parts[idx + 1:]:
                    if tok.endswith(":"):
                        break
                    d = norm(tok)
                    if d in wmap and wmap[m] >= wmap[d]:
                        errs.append(f"{sf.name} softdep violation: {m}(w={wmap[m]}) >= post:{d}(w={wmap[d]})")

    return errs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kmod-c", type=Path, default=DEFAULT_KMOD_C)
    ap.add_argument("--modules-dep", type=Path, action="append", default=[])
    ap.add_argument("--modules-softdep", type=Path, action="append", default=[])
    args = ap.parse_args()

    rows, wmap = parse_stage2_table(args.kmod_c)
    errs = validate_edges(rows, wmap, args.modules_dep, args.modules_softdep)
    if errs:
        for e in errs:
            print(f"STAGE2_SHUB_TOPO_FAIL: {e}", file=sys.stderr)
        return 1

    # Negative self-tests: prove shub_app_router(5) < shub_boot(8) AND same-wave race are caught
    bad_wmap = dict(wmap)
    bad_wmap["shub_app_router"] = 5
    neg1 = validate_edges(rows, bad_wmap, args.modules_dep, args.modules_softdep)
    assert any("shub_boot" in e and "shub_app_router" in e for e in neg1), f"Neg1 failed: {neg1}"

    bad_wmap2 = dict(wmap)
    bad_wmap2["xring_vdec"] = bad_wmap2["xring_ade"]
    neg2 = validate_edges(rows, bad_wmap2, args.modules_dep, args.modules_softdep)
    assert any("xring_ade" in e and "xring_vdec" in e for e in neg2), f"Neg2 failed: {neg2}"

    neg3 = validate_edges(rows, wmap, [Path("/nonexistent/modules.dep.sentinel")], [])
    assert any("Missing --modules-dep" in e for e in neg3), f"Neg3 failed: {neg3}"

    print(
        f"TEST_MOD08_STAGE2_SHUB_TOPOLOGY=PASS total={len(rows)} "
        f"shub_boot=W{wmap['shub_boot']} shub_app_router=W{wmap['shub_app_router']} "
        f"xr_isp=W{wmap['xr_isp']} xring_ade=W{wmap['xring_ade']} "
        f"xring_audio_asoc=W{wmap['xring_audio_asoc']} xring_vdec=W{wmap['xring_vdec']} "
        f"xring_venc=W{wmap['xring_venc']} neg_tests=3/3"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
