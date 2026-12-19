#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline regression & adversarial test suite for P2-1/P2-3 display/theme/AOD config patcher."""
from __future__ import annotations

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
    raise RuntimeError(f"Cannot locate workspace root above {cur}")


WS_ROOT = _resolve_ws_root()
DUMP_EROFS = WS_ROOT / "tools/erofs-utils-1.9.4/dump.erofs"
SYS_PROD_IMG = WS_ROOT / "local-build/mainline-final-release-20261206/images/sys_prod_b.img"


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
    if not SYS_PROD_IMG.is_file() or not DUMP_EROFS.is_file():
        print("SKIP: real sys_prod_b.img not present")
        return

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
    assert hmeta["previous"]["const.product.device_radius"] == "0"
    assert hmeta["previous"]["const.product.real_device_radius"] == "0"
    assert "const.product.device_radius=35\n" in hw1
    assert "const.product.real_device_radius=35\n" in hw1
    assert "persist.rosen.screenroundcornerrcd.enabled=0\n" in hw1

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

    print(f"PASS: T2 real sys_prod hw_defaults.para & display_manager_config.xml R1==R2 verified (dpi={xmeta['dpi']})")


def main() -> int:
    mod = load_tool()
    test_safe_aod_confs(mod)
    test_real_sys_prod_files(mod)
    print("TEST_PATCH_SYS_PROD_DISPLAY_THEME_P0=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
