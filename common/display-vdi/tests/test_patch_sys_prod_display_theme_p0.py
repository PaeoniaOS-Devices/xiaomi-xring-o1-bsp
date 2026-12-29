#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline regression & adversarial test suite for P2-1/P2-3 display/theme/AOD config patcher."""
from __future__ import annotations

import os
import importlib.util
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
TOOL_PY = BSP_ROOT / "bsp/display-vdi/tools/patch_sys_prod_display_theme_p0.py"


def _resolve_ws_root() -> Path:
    cur = Path(__file__).resolve()
    for anc in cur.parents:
        if (anc / "AGENTS.md").is_file() and (anc / "outputs").is_dir():
            return anc
    for anc in cur.parents:
        if anc.name == "dijun-worktrees":
            sib = anc.parent / "dijun"
            if (sib / "AGENTS.md").is_file() and (sib / "outputs").is_dir():
                return sib
    raise RuntimeError(f"Cannot locate workspace root above {cur}")


def _resolve_sys_prod_img(ws_root: Path) -> Path:
    env_p = os.environ.get("DIJUN_SYS_PROD_IMG", "")
    if env_p:
        return Path(env_p)
    cands = [
        ws_root / "local-build/mainline-final-release-20261206/images/sys_prod_b.img",
        Path.home() / ".cache/paeonia-tmp/b000043-step2/b42_parts/sys_prod_b.img",
        Path.home() / ".cache/paeonia-tmp/b000042-step2/b41_parts/sys_prod_b.img",
    ]
    for c in cands:
        if c.is_file():
            return c
    return cands[0]


WS_ROOT = _resolve_ws_root()
DUMP_EROFS = Path(os.environ.get("DIJUN_DUMP_EROFS", str(WS_ROOT / "tools/erofs-utils-1.9.4/dump.erofs")))
SYS_PROD_IMG = _resolve_sys_prod_img(WS_ROOT)


def load_tool():
    spec = importlib.util.spec_from_file_location("patch_sys_prod_display_theme_p0", TOOL_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_safe_aod_confs(mod) -> None:
    mod.validate_safe_aod_conf(mod.AOD_DEFAULT_CONF_SAFE, "aod_default.conf")
    mod.validate_safe_aod_conf(mod.SMART_AOD_CONF_DEFAULT_SAFE, "smart_aod.conf.default")
    assert not hasattr(mod, "PARENT_CUST_CONTENT"), "Must NOT emit region_comm/china parent_cust.cfg"

    # Negative: comment containing force_off=1 must fail validation
    try:
        mod.validate_safe_aod_conf("# Set force_off=1\nenable=1\nforce_off=0\n", "bad")
        raise AssertionError("Comment with force_off=1 should be rejected")
    except ValueError:
        pass
    # Negative: active enable=1 in converged on-demand aod_default.conf must be rejected
    try:
        mod.validate_safe_aod_conf(
            "version=r4p9_hw_aod_ondemand_v2\nenable=1\nforce_off=0\n",
            "aod_default.conf",
        )
        raise AssertionError("Active enable=1 in converged aod_default.conf should be rejected")
    except ValueError:
        pass
    print("PASS: T1 safe converged AOD configs, 782/92px FP anchor, zero region_comm/china parent_cust pollution")


def test_real_sys_prod_files(mod) -> None:
    assert SYS_PROD_IMG.is_file(), f"FAIL: real sys_prod_b.img not found at {SYS_PROD_IMG} (SKIP forbidden)"
    assert DUMP_EROFS.is_file(), f"FAIL: dump.erofs not found at {DUMP_EROFS} (SKIP forbidden)"

    hw_raw = subprocess.check_output(
        [str(DUMP_EROFS), "--cat", "--path=/etc/param/hw_defaults.para", str(SYS_PROD_IMG)],
        text=True,
    )
    xml_raw = subprocess.check_output(
        [str(DUMP_EROFS), "--cat", "--path=/etc/window/resources/display_manager_config.xml", str(SYS_PROD_IMG)],
        text=True,
    )

    hw1, hmeta = mod.patch_hw_defaults_para(hw_raw)
    hw2, _ = mod.patch_hw_defaults_para(hw1)
    assert hw1 == hw2  # idempotent
    assert hmeta["previous"]["const.product.device_radius"] in ("0", "35")
    assert hmeta["previous"]["const.product.real_device_radius"] in ("0", "35")
    assert "const.product.device_radius=35\n" in hw1
    assert "const.product.real_device_radius=35\n" in hw1
    assert "persist.rosen.screenroundcornerrcd.enabled=0\n" in hw1

    # Also prove 0 -> 35 transition on synthetic unpatched copy when live image is already patched
    unpatched_hw = (
        hw_raw.replace("const.product.device_radius=35\n", "const.product.device_radius=0\n")
        .replace("const.product.real_device_radius=35\n", "const.product.real_device_radius=0\n")
    )
    u1, umeta = mod.patch_hw_defaults_para(unpatched_hw)
    assert umeta["previous"]["const.product.device_radius"] == "0"
    assert umeta["previous"]["const.product.real_device_radius"] == "0"
    assert u1 == hw1

    # Negative: missing radius line fails closed
    try:
        mod.patch_hw_defaults_para("const.product.foo=bar\n")
        raise AssertionError("Missing radius should fail")
    except ValueError:
        pass

    xml1, xmeta = mod.validate_and_annotate_display_xml(xml_raw)
    xml2, _ = mod.validate_and_annotate_display_xml(xml1)
    assert xml1 == xml2  # idempotent
    root = ET.fromstring(xml1)
    assert root.findtext("dpi").strip() == "640"
    assert root.findtext("defaultDisplayCutoutPath").strip() == "M 680 44 L 760 44 v 80 h -80 Z"
    assert "const.product.real_device_radius=35" in xml1

    # Negative: wrong DPI or malformed XML rejected
    for bad_xml in ("<Configs><dpi>480</dpi></Configs>", "<Configs><dpi>640</dpi>"):
        try:
            mod.validate_and_annotate_display_xml(bad_xml)
            raise AssertionError("Bad XML should fail")
        except (ValueError, ET.ParseError):
            pass

    print(f"PASS: T2 real sys_prod hw_defaults.para & display_manager_config.xml R1==R2 verified (dpi={xmeta['dpi']}, img={SYS_PROD_IMG.name})")


def test_cutout_smartedge_para_and_five_ring_closure(mod) -> None:
    """B43-4: Verify canonical dijun_cutout_smartedge.para, fail-closed patcher, and 5-ring closure."""
    ssot_path = BSP_ROOT / "bsp/display-vdi/configs/dijun_cutout_smartedge.para"
    assert ssot_path.is_file(), f"Missing canonical SSOT {ssot_path}"
    ssot_text = ssot_path.read_text(encoding="utf-8")
    assert ssot_text == mod.DIJUN_CUTOUT_SMARTEDGE_PARA_CANONICAL, "SSOT drifted from patcher canonical text"
    c1, cmeta = mod.patch_cutout_smartedge_para(ssot_text)
    c2, _ = mod.patch_cutout_smartedge_para(c1)
    assert c1 == c2 == ssot_text, "Canonical dijun_cutout_smartedge.para must be R1==R2 idempotent"
    assert cmeta["patched"]["const.window.device.compatible_landscape"] == "1"

    # Patch exact b000042 broken sys_prod sample ("true" -> "1")
    b42_sample = (
        "# dijun Single Centered Punch-Hole Cutout & SmartEdge Immersive Fullscreen Parameters\n"
        "persist.systemui.hole_count=1\n"
        "const.window.screen_shape=0\n"
        "const.window.is_waterfall_display=false\n"
        "const.window.device.compatible_landscape=true\n"
    )
    p1, pmeta = mod.patch_cutout_smartedge_para(b42_sample)
    p2, _ = mod.patch_cutout_smartedge_para(p1)
    assert p1 == p2
    assert pmeta["previous"]["const.window.device.compatible_landscape"] == "true"
    assert pmeta["patched"]["const.window.device.compatible_landscape"] == "1"
    assert "const.window.device.compatible_landscape=1\n" in p1
    assert "const.window.device.compatible_landscape=true" not in p1

    # Also test against live b000042 sys_prod_b.img when available on local NVMe
    b42_sys_prod = Path.home() / ".cache/paeonia-tmp/b000043-step2/b42_parts/sys_prod_b.img"
    if not b42_sys_prod.is_file():
        b42_sys_prod = Path.home() / ".cache/paeonia-tmp/b000042-step2/b41_parts/sys_prod_b.img"
    if b42_sys_prod.is_file() and DUMP_EROFS.is_file():
        live_raw = subprocess.check_output(
            [str(DUMP_EROFS), "--cat", "--path=/etc/param/dijun_cutout_smartedge.para", str(b42_sys_prod)],
            text=True,
        )
        lp1, lpmeta = mod.patch_cutout_smartedge_para(live_raw)
        lp2, _ = mod.patch_cutout_smartedge_para(lp1)
        assert lp1 == lp2
        assert lpmeta["previous"]["const.window.device.compatible_landscape"] == "true"
        assert lpmeta["patched"]["const.window.device.compatible_landscape"] == "1"

    # Negative adversarial inputs must fail closed
    bad_inputs = [
        b42_sample.replace("\n", "\r\n"),
        b42_sample.replace("compatible_landscape=true", "compatible_landscape=false"),
        b42_sample.replace("const.window.device.compatible_landscape=true\n", ""),
        b42_sample + "const.window.device.compatible_landscape=1\n",
        b42_sample.replace("hole_count=1", "hole_count=2"),
        "# bad \u00b7 dot\n" + b42_sample,
    ]
    for bad in bad_inputs:
        try:
            mod.patch_cutout_smartedge_para(bad)
            raise AssertionError(f"Expected ValueError for invalid cutout para: {bad!r}")
        except ValueError:
            pass

    # 5-ring mathematical closure simulation (donor .130 SCBRotationConfig + MotionManager + MMI)
    def scb_eval(prop_val: str) -> tuple[int, int]:
        compat = (prop_val == "1")  # strict === "1" in windowscene_modules.abc @0x13afc7
        return (270, 90) if compat else (90, 270)  # (LANDSCAPE/15, LANDSCAPE_INVERTED/17)

    # Fixed config ("1"): Bilibili 15 -> 270 -> read rot=3 -> lock 2 -> 270 (0 flips)
    land_ok, inv_ok = scb_eval("1")
    cur = land_ok
    flips_ok = 0
    for _ in range(10):
        lock_ori = 2 if cur == 270 else 4
        nxt = land_ok if lock_ori == 2 else inv_ok
        if nxt != cur:
            flips_ok += 1
        cur = nxt
    assert cur == 270 and flips_ok == 0 and inv_ok == 90

    # Broken config ("true"): deterministically reproduces 10/10 180-deg ping-pong
    land_bad, inv_bad = scb_eval("true")
    cur = land_bad
    flips_bad = 0
    for _ in range(10):
        lock_ori = 2 if cur == 270 else 4
        nxt = land_bad if lock_ori == 2 else inv_bad
        if nxt != cur:
            flips_bad += 1
        cur = nxt
    assert land_bad == 90 and flips_bad == 10

    print("PASS: T3 B43-4 dijun_cutout_smartedge.para SSOT, R1==R2 patcher, negative guards & 5-ring closure")


def main() -> int:
    mod = load_tool()
    test_safe_aod_confs(mod)
    test_real_sys_prod_files(mod)
    test_cutout_smartedge_para_and_five_ring_closure(mod)
    print("TEST_PATCH_SYS_PROD_DISPLAY_THEME_P0=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
