#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""b000030 T3: audio_volume_config.xml OS4-aligned speaker curve, 16-stream & parser hygiene verifier."""

import sys
import xml.etree.ElementTree as ET

# Exact 16 stream type strings registered by .130 libaudio_policy_service.z.so AudioVolumeParser.
REQUIRED_TYPES = {
    "VOICE_CALL",
    "MUSIC",
    "RING",
    "VOICE_ASSISTANT",
    "SYSTEM",
    "ALARM",
    "NOTIFICATION",
    "ACCESSIBILITY",
    "MOVIE",
    "GAME",
    "SPEECH",
    "ULTRASONIC",
    "VOICE_MESSAGE",
    "NAVIGATION",
    "VOICE_RING",
    "APP",
}

MAX_COMFORT_DEFAULT = {
    "VOICE_CALL": 7,
    "RING": 7,
    "MUSIC": 7,
    "ALARM": 7,
    "VOICE_ASSISTANT": 7,
    "ACCESSIBILITY": 7,
    "SYSTEM": 7,
    "NOTIFICATION": 7,
    "SPEECH": 7,
    "VOICE_MESSAGE": 7,
    "VOICE_RING": 7,
    "GAME": 7,
    "MOVIE": 7,
    "NAVIGATION": 7,
}

# Streams expected to use the smooth -45 dB ~ 0 dB single-layer speaker curve.
SPEAKER_45DB_TYPES = {
    "RING",
    "MUSIC",
    "ALARM",
    "VOICE_ASSISTANT",
    "ACCESSIBILITY",
    "APP",
    "SYSTEM",
    "NOTIFICATION",
    "SPEECH",
    "VOICE_MESSAGE",
    "VOICE_RING",
    "GAME",
    "MOVIE",
    "NAVIGATION",
}

EXPECTED_SPEAKER_TOP7_PTS = [
    (60, -1650),
    (66, -1400),
    (73, -1150),
    (80, -850),
    (86, -575),
    (93, -275),
    (100, 0),
]

EXPECTED_NON_SPEAKER_ANCHORS = {
    ("MUSIC", "headset"): [(0, -6600), (60, -2100), (80, -1050), (100, -400)],
    ("MUSIC", "earpiece"): [(0, -6600), (60, -2100), (80, -1050), (100, 0)],
    ("RING", "bluetooth_nearlink"): [(0, -4950), (60, -2000), (80, -1000), (100, 0)],
    ("VOICE_CALL", "speaker"): [(0, -3000), (60, -1200), (80, -600), (100, 0)],
}

EXPECTED_LOWER_VOLUME_IN_CALL = {
    "MUSIC",
    "SPEECH",
    "ALARM",
    "VOICE_MESSAGE",
    "VOICE_RING",
    "RING",
    "NOTIFICATION",
    "SYSTEM",
    "GAME",
    "MOVIE",
    "NAVIGATION",
}


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <audio_volume_config.xml>", file=sys.stderr)
        return 2

    root = ET.parse(sys.argv[1]).getroot()
    assert root.tag == "audio_volume_config", f"bad root tag: {root.tag}"

    found = {}
    curve_count = 0
    for vt in root.findall("./volume_type"):
        tname = vt.attrib["type"]
        assert tname not in found, f"duplicate volume_type: {tname}"
        found[tname] = vt
        min_i = int(vt.attrib["minidx"])
        max_i = int(vt.attrib["maxidx"])
        def_i = int(vt.attrib["defaultidx"])
        assert 0 <= min_i <= def_i <= max_i, f"invalid idx bounds on {tname}"

        if tname in MAX_COMFORT_DEFAULT:
            cap = MAX_COMFORT_DEFAULT[tname]
            assert def_i <= cap, f"{tname} defaultidx={def_i} exceeds comfort cap {cap}"
        elif tname == "ULTRASONIC":
            assert def_i == max_i == 15, f"ULTRASONIC must stay at maxidx=15, got {def_i}/{max_i}"
        elif tname == "APP":
            assert (min_i, max_i, def_i) == (0, 100, 100), f"APP bounds mismatch: {(min_i, max_i, def_i)}"

        curves = vt.findall("./volumecurve")
        assert len(curves) >= 3, f"{tname} missing device curves"
        devs = set()
        for c in curves:
            curve_count += 1
            dcls = c.attrib["deviceClass"]
            assert dcls not in devs, f"duplicate deviceClass {tname}/{dcls}"
            devs.add(dcls)
            for req_attr in ("minidx", "maxidx", "defaultidx"):
                assert req_attr in c.attrib, f"{tname}/{dcls} missing explicit {req_attr} (triggers GetProp Fail)"
            cmin = int(c.attrib["minidx"])
            cmax = int(c.attrib["maxidx"])
            cdef = int(c.attrib["defaultidx"])
            assert 0 <= cmin <= cdef <= cmax, f"{tname}/{dcls} invalid curve bounds {(cmin, cdef, cmax)}"
            assert cmin == min_i and cmax == max_i, f"{tname}/{dcls} min/max differs from parent"
            if tname in MAX_COMFORT_DEFAULT:
                assert cdef <= MAX_COMFORT_DEFAULT[tname], (
                    f"{tname}/{dcls} override defaultidx={cdef} exceeds cap {MAX_COMFORT_DEFAULT[tname]}"
                )
            pts_raw = [(p.attrib["idx"], p.attrib["decibel"]) for p in c.findall("./point")]
            assert all(db_s != "-0" for _, db_s in pts_raw), f"{tname}/{dcls} contains '-0' decibel string"
            pts = [(int(i_s), int(db_s)) for i_s, db_s in pts_raw]
            assert len(pts) >= 4, f"{tname}/{dcls} too few curve points: {len(pts)}"
            idxs = [x[0] for x in pts]
            dbs = [x[1] for x in pts]
            assert idxs[0] == 0, f"{tname}/{dcls} missing idx=0 anchor (starts at {idxs[0]})"
            assert idxs[-1] == 100, f"{tname}/{dcls} missing idx=100 anchor (ends at {idxs[-1]})"
            assert all(idxs[i] < idxs[i + 1] for i in range(len(idxs) - 1)), (
                f"{tname}/{dcls} idx not strictly ascending"
            )
            assert all(dbs[i] <= dbs[i + 1] for i in range(len(dbs) - 1)), (
                f"{tname}/{dcls} decibel not monotonic"
            )
            assert dbs[-1] <= 0, f"{tname}/{dcls} positive dB point {dbs[-1]}"
            if dcls == "speaker" and tname in SPEAKER_45DB_TYPES:
                assert dbs[0] == -4500 and dbs[-1] == 0, (
                    f"{tname}/speaker expected [-4500..0], got [{dbs[0]}..{dbs[-1]}]"
                )
                assert all(dbs[i] < dbs[i + 1] for i in range(len(dbs) - 1)), (
                    f"{tname}/speaker decibel should be strictly ascending"
                )
                assert pts[-7:] == EXPECTED_SPEAKER_TOP7_PTS, (
                    f"{tname}/speaker top-7 OS4-aligned points mismatch: got {pts[-7:]}, want {EXPECTED_SPEAKER_TOP7_PTS}"
                )
            if (tname, dcls) in EXPECTED_NON_SPEAKER_ANCHORS:
                pts_map = dict(pts)
                for a_idx, a_db in EXPECTED_NON_SPEAKER_ANCHORS[(tname, dcls)]:
                    assert pts_map.get(a_idx) == a_db, (
                        f"{tname}/{dcls} preserved anchor idx={a_idx} drifted: got {pts_map.get(a_idx)}, want {a_db}"
                    )
            if tname == "VOICE_CALL" and dcls == "speaker":
                assert dbs[0] == -3000 and dbs[-1] == 0, f"VOICE_CALL/speaker range changed: {dbs[0]}..{dbs[-1]}"
            if tname == "ULTRASONIC" and dcls == "speaker":
                assert dbs[0] == -2700 and dbs[-1] == 0, f"ULTRASONIC/speaker range changed: {dbs[0]}..{dbs[-1]}"
        for req_d in ("headset", "speaker", "earpiece"):
            assert req_d in devs, f"{tname} missing curve for {req_d}"
        if tname == "RING":
            assert "bluetooth_nearlink" in devs, "RING missing bluetooth_nearlink curve"

    missing = REQUIRED_TYPES - set(found)
    assert not missing, f"missing volume_type(s): {sorted(missing)}"

    # Confirm MUSIC/earpiece preserves defaultidx=6 override
    music_ep = found["MUSIC"].find("./volumecurve[@deviceClass='earpiece']")
    assert music_ep is not None and music_ep.attrib["defaultidx"] == "6", "MUSIC/earpiece defaultidx != 6"

    vfix = root.find("./volume_fix[@type='LOWER_VOLUME_IN_CALL']")
    assert vfix is not None and vfix.attrib.get("enable") == "1", "missing enabled LOWER_VOLUME_IN_CALL"
    vfix_types = {el.attrib["type"]: int(el.attrib["decibel"]) for el in vfix.findall("./volume_type")}
    assert set(vfix_types) == EXPECTED_LOWER_VOLUME_IN_CALL, (
        f"LOWER_VOLUME_IN_CALL set mismatch: {sorted(vfix_types)}"
    )
    assert all(val <= 0 for val in vfix_types.values()), "positive volume_fix entry"

    print(
        "[PASS] audio_volume_config.xml verified (b000030-t3): "
        f"types={len(found)}/{len(REQUIRED_TYPES)} curves={curve_count} "
        f"speaker_range=[-4500..0] top7=[-1650,-1400,-1150,-850,-575,-275,0] "
        f"non_speaker_preserved=OK idx0_anchors=ALL explicit_curve_attrs=ALL "
        f"VOICE_CALL={found['VOICE_CALL'].attrib['defaultidx']} "
        f"RING={found['RING'].attrib['defaultidx']} "
        f"MUSIC={found['MUSIC'].attrib['defaultidx']} "
        f"APP={found['APP'].attrib['defaultidx']} "
        f"ULTRASONIC={found['ULTRASONIC'].attrib['defaultidx']} "
        f"LOWER_VOLUME_IN_CALL={len(vfix_types)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
