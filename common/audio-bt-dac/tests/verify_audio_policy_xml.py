#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""MOD11-W5 audio_policy_config.xml strict schema & AudioPolicyParser contract verifier.

Verifies against disassembly-proven OHOS 7.0 AudioPolicyParser rules
(libaudio_policy_service.z.so .rodata 0x51914 SUPPORTED_SAMPLING_RATES):
  1. Well-formed XML with zero duplicate or dangling pipe/device references.
  2. L91 `tts_out` pipe is 100% byte-identical to 238e3d7 baseline.
  3. `a2dp_output` exposes s24le 44100/48000/88200/96000 for LDAC/L2HC negotiation.
  4. `usb_arm_output` + `usb_direct_output` expose up to 384000 Hz, STRICTLY ZERO 352800 Hz,
     and `Usb_Arm_Speaker_Out` supportPipes includes `usb_direct_output`.
  5. `dp_output` exposes s16le/s24le/s32le up to 192000 Hz and STEREO/5POINT1/7POINT1.
  6. Every <streamProp> uses a single integer sampleRates in OHOS 7.0 SUPPORTED_SAMPLING_RATES
     and exact 20ms frame-aligned bufferSize on all MOD11-W5 pipes.
"""

import sys
import xml.etree.ElementTree as ET

SUPPORTED_SAMPLING_RATES = {
    8000, 11025, 12000, 16000, 22050, 24000, 32000,
    44100, 48000, 64000, 88200, 96000, 176400, 192000, 384000,
}

FORMAT_BYTES = {
    "s16le": 2,
    "s24le": 3,
    "s32le": 4,
    "f32le": 4,
}

LAYOUT_CHANNELS = {
    "CH_LAYOUT_MONO": 1,
    "CH_LAYOUT_STEREO": 2,
    "CH_LAYOUT_2POINT1": 3,
    "CH_LAYOUT_3POINT0": 3,
    "CH_LAYOUT_QUAD": 4,
    "CH_LAYOUT_3POINT1": 4,
    "CH_LAYOUT_4POINT0": 4,
    "CH_LAYOUT_2POINT1POINT2": 5,
    "CH_LAYOUT_5POINT0": 5,
    "CH_LAYOUT_3POINT1POINT2": 6,
    "CH_LAYOUT_5POINT1": 6,
    "CH_LAYOUT_7POINT0": 7,
    "CH_LAYOUT_5POINT1POINT2": 8,
    "CH_LAYOUT_7POINT1": 8,
    "CH_LAYOUT_5POINT1POINT4": 10,
    "CH_LAYOUT_7POINT1POINT2": 10,
    "CH_LAYOUT_7POINT1POINT4": 12,
    "CH_LAYOUT_10POINT2": 12,
    "CH_LAYOUT_9POINT1POINT4": 14,
    "CH_LAYOUT_9POINT1POINT6": 16,
    "CH_LAYOUT_HOA_ORDER1_ACN_N3D": 4,
    "CH_LAYOUT_HOA_ORDER1_ACN_SN3D": 4,
    "CH_LAYOUT_HOA_ORDER1_FUMA": 4,
    "CH_LAYOUT_HOA_ORDER2_ACN_N3D": 9,
    "CH_LAYOUT_HOA_ORDER2_ACN_SN3D": 9,
    "CH_LAYOUT_HOA_ORDER2_FUMA": 9,
    "CH_LAYOUT_HOA_ORDER3_ACN_N3D": 16,
    "CH_LAYOUT_HOA_ORDER3_ACN_SN3D": 16,
    "CH_LAYOUT_HOA_ORDER3_FUMA": 16,
}


def serialize_elem(el: ET.Element) -> str:
    return ET.tostring(el, encoding="unicode").strip()


def find_pipe(root: ET.Element, adapter_name: str, pipe_name: str) -> ET.Element:
    for ad in root.findall("./adapters/adapter"):
        if ad.attrib.get("name") == adapter_name:
            for p in ad.findall("./pipes/pipe"):
                if p.attrib.get("name") == pipe_name:
                    return p
    raise AssertionError(f"Missing pipe {adapter_name}/{pipe_name}")


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <baseline_xml> <modified_xml>", file=sys.stderr)
        return 2

    base_tree = ET.parse(sys.argv[1])
    mod_tree = ET.parse(sys.argv[2])
    base_root = base_tree.getroot()
    mod_root = mod_tree.getroot()

    # 1. L91 tts_out MUST remain 100% untouched
    base_tts = serialize_elem(find_pipe(base_root, "primary", "tts_out"))
    mod_tts = serialize_elem(find_pipe(mod_root, "primary", "tts_out"))
    assert base_tts == mod_tts, "FAIL: primary/tts_out was modified!"

    # 2. Global parser safety check on EVERY adapter/pipe/device/streamProp
    mod_pipes_checked = {"a2dp_output", "usb_arm_output", "usb_direct_output", "dp_output"}
    total_props = 0
    for ad in mod_root.findall("./adapters/adapter"):
        ad_name = ad.attrib.get("name", "<unknown>")
        pipes = {p.attrib["name"]: p for p in ad.findall("./pipes/pipe")}
        devs = {d.attrib["name"]: d for d in ad.findall("./devices/device")}
        assert len(pipes) == len(ad.findall("./pipes/pipe")), f"Duplicate pipe in adapter {ad_name}"
        assert len(devs) == len(ad.findall("./devices/device")), f"Duplicate device in adapter {ad_name}"

        for dname, dev in devs.items():
            sp_list = [x.strip() for x in dev.attrib.get("supportPipes", "").split(",") if x.strip()]
            for pn in sp_list:
                assert pn in pipes, f"Dangling pipe '{pn}' referenced by device {ad_name}/{dname}"

        for pname, pipe in pipes.items():
            for sp in pipe.findall("./streamProps/streamProp"):
                total_props += 1
                fmt = sp.attrib["format"]
                sr_str = sp.attrib["sampleRates"]
                lay = sp.attrib["channelLayout"]
                assert "," not in sr_str and " " not in sr_str, (
                    f"Non-single sampleRates '{sr_str}' in {ad_name}/{pname}"
                )
                sr = int(sr_str)
                assert sr != 352800, f"Forbidden unsupported rate 352800 in {ad_name}/{pname}"
                assert sr in SUPPORTED_SAMPLING_RATES, (
                    f"Rate {sr} not in OHOS 7.0 SUPPORTED_SAMPLING_RATES ({ad_name}/{pname})"
                )
                assert fmt in FORMAT_BYTES, f"Unknown format '{fmt}' in {ad_name}/{pname}"
                assert lay in LAYOUT_CHANNELS, f"Unknown layout '{lay}' in {ad_name}/{pname}"
                for dref in [x.strip() for x in sp.attrib.get("supportDevices", "").split(",") if x.strip()]:
                    assert dref in devs, f"Dangling device '{dref}' in {ad_name}/{pname}"

                if pname in mod_pipes_checked:
                    bs = int(sp.attrib["bufferSize"])
                    expected = (sr // 50) * LAYOUT_CHANNELS[lay] * FORMAT_BYTES[fmt]
                    assert bs == expected, (
                        f"20ms bufferSize mismatch in {ad_name}/{pname} ({fmt} {sr} {lay}): "
                        f"got {bs}, expected {expected}"
                    )

    # 3. Specific MOD11-W5 capability checks
    def collect_props(ad_name: str, pipe_name: str):
        p = find_pipe(mod_root, ad_name, pipe_name)
        return {
            (sp.attrib["format"], int(sp.attrib["sampleRates"]), sp.attrib["channelLayout"])
            for sp in p.findall("./streamProps/streamProp")
        }

    a2dp = collect_props("a2dp", "a2dp_output")
    for req in [
        ("s16le", 44100, "CH_LAYOUT_STEREO"),
        ("s16le", 48000, "CH_LAYOUT_STEREO"),
        ("s24le", 44100, "CH_LAYOUT_STEREO"),
        ("s24le", 48000, "CH_LAYOUT_STEREO"),
        ("s24le", 88200, "CH_LAYOUT_STEREO"),
        ("s24le", 96000, "CH_LAYOUT_STEREO"),
    ]:
        assert req in a2dp, f"Missing A2DP streamProp {req}"

    usb_norm = collect_props("usb", "usb_arm_output")
    for fmt in ("s16le", "s24le", "s32le"):
        for sr in (44100, 48000, 88200, 96000, 176400, 192000, 384000):
            assert (fmt, sr, "CH_LAYOUT_STEREO") in usb_norm, f"Missing usb_arm_output {(fmt, sr)}"

    usb_dir = collect_props("usb", "usb_direct_output")
    usb_dir_pipe = find_pipe(mod_root, "usb", "usb_direct_output")
    flags = {a.attrib["name"]: a.attrib["value"] for a in usb_dir_pipe.findall("./attributes/attribute")}
    assert flags.get("flag") == "AUDIO_OUTPUT_FLAG_HD|AUDIO_OUTPUT_FLAG_DIRECT"
    assert all(fmt in ("s24le", "s32le") for fmt, _, _ in usb_dir), "usb_direct_output must not list s16le"
    for fmt in ("s24le", "s32le"):
        for sr in (48000, 88200, 96000, 176400, 192000, 384000):
            for lay in ("CH_LAYOUT_STEREO", "CH_LAYOUT_MONO"):
                assert (fmt, sr, lay) in usb_dir, f"Missing usb_direct_output {(fmt, sr, lay)}"

    usb_dev = None
    for ad in mod_root.findall("./adapters/adapter"):
        if ad.attrib.get("name") == "usb":
            for d in ad.findall("./devices/device"):
                if d.attrib.get("name") == "Usb_Arm_Speaker_Out":
                    usb_dev = d
    assert usb_dev is not None
    usb_pipes = [x.strip() for x in usb_dev.attrib["supportPipes"].split(",")]
    assert "usb_direct_output" in usb_pipes, "Usb_Arm_Speaker_Out missing usb_direct_output"

    dp_props = collect_props("dp", "dp_output")
    for req in [
        ("s16le", 48000, "CH_LAYOUT_STEREO"),
        ("s24le", 192000, "CH_LAYOUT_STEREO"),
        ("s32le", 192000, "CH_LAYOUT_STEREO"),
        ("s24le", 96000, "CH_LAYOUT_5POINT1"),
        ("s24le", 96000, "CH_LAYOUT_7POINT1"),
        ("s32le", 96000, "CH_LAYOUT_7POINT1"),
    ]:
        assert req in dp_props, f"Missing dp_output streamProp {req}"

    print(
        f"[PASS] audio_policy_config.xml verified: {total_props} streamProps, "
        f"tts_out=UNTOUCHED, 352800=0, max_usb_rate=384000, usb_direct_output=WIRED, dp=8ch/192kHz"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
