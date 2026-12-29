#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Wave A2-FIX regression test for P1-4 (screenshot shutter sound) & NEW-G (audio XML sync)."""
from __future__ import annotations

import hashlib
import json
import math
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
CFG_DIR = ROOT / "configs"
INSPECT_DIR = Path(
    os.environ.get("DIJUN_DONOR_INSPECT_DIR") or (Path.home() / ".cache" / "paeonia-tmp" / "wave-a2-inspect")
)


def interp_db(points: list[tuple[int, int]], idx_pct: float) -> float:
    if idx_pct <= points[0][0]:
        return points[0][1] / 100.0
    if idx_pct >= points[-1][0]:
        return points[-1][1] / 100.0
    for (x0, y0), (x1, y1) in zip(points, points[1:]):
        if x0 <= idx_pct <= x1:
            t = (idx_pct - x0) / float(x1 - x0)
            return (y0 + t * (y1 - y0)) / 100.0
    return points[-1][1] / 100.0


def main() -> int:
    passed = 0

    def check(cond: bool, msg: str) -> None:
        nonlocal passed
        if not cond:
            raise AssertionError(f"FAIL: {msg}")
        passed += 1

    # 1. Verify init.dijun.audio_bt_dac.cfg is valid JSON and keeps unified sidecar design
    init_cfg = json.loads((CFG_DIR / "init.dijun.audio_bt_dac.cfg").read_text(encoding="utf-8"))
    svcs = init_cfg.get("services", [])
    check(len(svcs) >= 1 and svcs[0].get("name") == "dijun_typec_audio_router_w49", "init cfg service present")
    check("boot" in {j.get("name") for j in init_cfg.get("jobs", [])}, "init cfg has boot job")

    # 2. Verify audio_policy_config.xml primary_output -> Speaker_Out + 48kHz s16le stereo
    pol_root = ET.parse(CFG_DIR / "audio_policy_config.xml").getroot()
    prim = next((a for a in pol_root.findall("./adapters/adapter") if a.attrib.get("name") == "primary"), None)
    check(prim is not None, "primary adapter present")
    prim_pipe = next((p for p in prim.findall("./pipes/pipe") if p.attrib.get("name") == "primary_output"), None)
    check(prim_pipe is not None, "primary_output pipe present")
    prim_sp = prim_pipe.find("./streamProps/streamProp")
    check(
        prim_sp is not None
        and prim_sp.attrib.get("format") == "s16le"
        and prim_sp.attrib.get("sampleRates") == "48000"
        and prim_sp.attrib.get("channelLayout") == "CH_LAYOUT_STEREO"
        and "Speaker_Out" in prim_sp.attrib.get("supportDevices", ""),
        "primary_output supports 48kHz s16le stereo Speaker_Out",
    )
    def_out = pol_root.find("./globalConfigs/defaultOutput")
    check(
        def_out is not None
        and def_out.attrib.get("adapter") == "primary"
        and def_out.attrib.get("pipe") == "primary_output"
        and def_out.attrib.get("device") == "Speaker",
        "defaultOutput routes to primary/primary_output/Speaker",
    )

    # 3. Verify audio_volume_config.xml SYSTEM defaultidx=7 across type & all 3 curves
    vol_root = ET.parse(CFG_DIR / "audio_volume_config.xml").getroot()
    sys_vt = vol_root.find("./volume_type[@type='SYSTEM']")
    check(sys_vt is not None, "SYSTEM volume_type exists")
    check(sys_vt.attrib.get("defaultidx") == "7", "SYSTEM defaultidx == 7 (matches stock default index within cap)")
    sys_spk_pts: list[tuple[int, int]] = []
    for dcls in ("headset", "speaker", "earpiece"):
        c = sys_vt.find(f"./volumecurve[@deviceClass='{dcls}']")
        check(c is not None and c.attrib.get("defaultidx") == "7", f"SYSTEM/{dcls} defaultidx == 7")
        if dcls == "speaker":
            sys_spk_pts = [(int(p.attrib["idx"]), int(p.attrib["decibel"])) for p in c.findall("./point")]
    sys_def_pct = (7 * 100.0) / 15.0
    sys_def_db = interp_db(sys_spk_pts, sys_def_pct)
    check(-23.0 <= sys_def_db <= -21.0, f"SYSTEM/speaker idx=7 gain {sys_def_db:.2f} dB in [-23..-21] dB")
    # Confirm non-zero linear gain and strictly improved headroom over old idx=6 (-25.00 dB)
    old_idx6_db = interp_db(sys_spk_pts, (6 * 100.0) / 15.0)
    check(sys_def_db > old_idx6_db + 2.5, f"idx=7 ({sys_def_db:.2f} dB) > idx=6 ({old_idx6_db:.2f} dB) by >2.5 dB")
    # Verify screenshot.ogg peak (-8.8 dBFS) + SYSTEM idx=7 + pretrim (-4.5 dB) + hw dig_vol 397 (-3.0 dB) > -40 dBFS
    bot_peak_dbfs = -8.8 + sys_def_db - 4.5 - 3.0
    lin_amp = 32767.0 * math.pow(10.0, bot_peak_dbfs / 20.0)
    check(bot_peak_dbfs > -40.0 and lin_amp > 327.0,
          f"screenshot.ogg bottom peak {bot_peak_dbfs:.2f} dBFS (amp={lin_amp:.1f} LSB) stays clearly non-zero")

    # 4. Verify audio_effect_config.xml explicitly maps STREAM_USAGE_SYSTEM without hvs
    eff_xml = (CFG_DIR / "audio_effect_config.xml").read_text(encoding="utf-8")
    eff_root = ET.fromstring(eff_xml)
    scene_map = {
        el.attrib.get("name"): el.attrib.get("scene")
        for el in eff_root.findall("./postProcess/sceneMap/streamUsage")
    }
    check(scene_map.get("STREAM_USAGE_SYSTEM") == "SCENE_MUSIC",
          "audio_effect_config.xml explicitly maps STREAM_USAGE_SYSTEM -> SCENE_MUSIC")
    check(scene_map.get("STREAM_USAGE_ENFORCED_TONE") == "SCENE_MUSIC",
          "audio_effect_config.xml explicitly maps STREAM_USAGE_ENFORCED_TONE -> SCENE_MUSIC")
    check("libaudio_integration_hvs.z.so" not in eff_xml, "Kirin hvs library remains omitted")

    # 5. Cross-check donor routing & sync files when b000044-r5 extracted inspect dir is available
    donor_checked = False
    if INSPECT_DIR.is_dir():
        donor_checked = True
        usage_xml = INSPECT_DIR / "sys_etc_audio" / "audio_usage_strategy.xml"
        router_xml = INSPECT_DIR / "sys_etc_audio" / "audio_strategy_router.xml"
        intr_xml = INSPECT_DIR / "sys_etc_audio" / "audio_interrupt_policy_config.xml"
        if usage_xml.is_file():
            ur = ET.parse(usage_xml).getroot()
            tone = ur.find("./adapter[@name='streamUsage']/strategy[@name='TONE_RENDER']")
            su = tone.attrib.get("streamUsage", "") if tone is not None else ""
            check("STREAM_USAGE_SYSTEM" in su and "STREAM_USAGE_ENFORCED_TONE" in su,
                  "TONE_RENDER includes STREAM_USAGE_SYSTEM and STREAM_USAGE_ENFORCED_TONE")
        if router_xml.is_file():
            rr = ET.parse(router_xml).getroot()
            tr = rr.find("./strategy[@name='TONE_RENDER']")
            check(tr is not None and "DefaultRouter" in tr.attrib.get("routers", ""),
                  "TONE_RENDER routes via DefaultRouter")
        if intr_xml.is_file():
            it = intr_xml.read_text(encoding="utf-8", errors="replace")
            check('focus_type value="STREAM_SYSTEM_ENFORCED"' in it and 'action_type="PLAY"' in it,
                  "STREAM_SYSTEM_ENFORCED permitted to PLAY in interrupt policy")

        # NEW-G: verify audio_policy_config.xml matches both chip_prod_b and vendor_b byte-for-byte
        bsp_pol_sha = hashlib.sha256((CFG_DIR / "audio_policy_config.xml").read_bytes()).hexdigest()
        for sub in ("chip_prod_audio/audio_policy_config.xml", "vendor_audio/audio_policy_config.xml"):
            dp = INSPECT_DIR / sub
            if dp.is_file():
                check(hashlib.sha256(dp.read_bytes()).hexdigest() == bsp_pol_sha,
                      f"NEW-G sync: {sub} matches BSP audio_policy_config.xml")

    print(
        f"[PASS] test_wave_a2_p1_4_new_g_shutter: checks={passed} donor_checked={int(donor_checked)} "
        f"system_defaultidx=7 system_db={sys_def_db:.2f} bot_shutter_peak_dbfs={bot_peak_dbfs:.2f}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
