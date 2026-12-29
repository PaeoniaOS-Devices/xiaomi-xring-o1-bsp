#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline regression suite for P0-8 (T53) wireless hdc DP-1 acceptance pack (R2)."""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

PACK_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACK_DIR))
import t53_wireless_dp1_verify as t53  # noqa: E402


def _make_probe_out(status: str, ws_alive: int, *, dev_type: int = 1, bri_now: int = 2048,
                    ws_status_json: str = '{"bri_zero_write_disabled":true,"idle_resident":0}') -> str:
    return (
        "MODEL=dijun\n"
        "WLAN_OPER=up\n"
        "TCP_LISTEN_DBG=2\n"
        "DP_CONN=card0-DP-1\n"
        f"DP_STATUS={status}\n"
        f"DP_ENABLED={'enabled' if status == 'connected' else 'disabled'}\n"
        "DP_MODES=3840x2160,1920x1080\n"
        "DP_EDID_BYTES=256\n"
        "DP_EDID_SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "D_STATE_CNT=0\n"
        "OOPS_CNT=0\n"
        "DPCD_ERR_CNT=0\n"
        "FLIP_TIMEOUT_CNT=0\n"
        "HOTPLUG_CB_DEV1=1\n"
        "SYS_CAST_BUNDLE=<castBundleName>com.huawei.hmos.huaweicast</castBundleName>\n"
        "SYSPROD_CAST_BUNDLE=<castBundleName>com.huawei.hmos.huaweicast</castBundleName>\n"
        "SYS_CAST_ABILITY=<castAbilityName>CastSourceServiceAbility</castAbilityName>\n"
        "SYSPROD_CAST_ABILITY=<castAbilityName>CastSourceServiceAbility</castAbilityName>\n"
        "P_EXPAND=1\n"
        "P_PCMODE_SW=unset\n"
        "P_EXT_LIST=4\n"
        "P_SUPPORT_EXPAND=true\n"
        "P_VTP_ENABLED=true\n"
        "P_VTP_ISEXPAND=0\n"
        "PKG_HUAWEICAST=1\n"
        "PKG_PCMODE=1\n"
        "PKG_VTP=1\n"
        "DP_AUDIO_DEV_NAME=2\n"
        f"DP_AUDIO_DEV_TYPE={dev_type}\n"
        "DP_AUDIO_PIN=1\n"
        "DP_AUDIO_STATE=connected=1,audio_sink=1\n"
        "DP_AUDIO_POLICY_CONF=1\n"
        "MI2S0_ACTIVE=1\n"
        f"SMART_CHG_MODE={'dp' if status == 'connected' else 'auto'}\n"
        f"DP_WS_STATUS={ws_status_json}\n"
        f"DP_WS_ALIVE={ws_alive}\n"
        f"BRI_NOW={bri_now}\n"
    )


class TestT53WirelessDp1Verify(unittest.TestCase):
    def setUp(self) -> None:
        self.fixtures = json.loads((PACK_DIR / "t53_mock_fixtures.json").read_text(encoding="utf-8"))

    def test_pass_4k60_full_and_redacted_archive(self) -> None:
        res = t53.evaluate_t53_bundle(self.fixtures["pass_4k60_full"])
        self.assertEqual(res["overall_verdict"], t53.STATUS_PASS, res)
        self.assertEqual(res["hotplug_transitions"], 2)
        self.assertTrue(res["wireless_hdc"])
        self.assertNotIn("192.0.2.10", json.dumps(res))
        with tempfile.TemporaryDirectory(prefix="dijun-t53-") as td:
            jp, mp = t53.write_evidence_archive(res, Path(td))
            self.assertTrue(jp.is_file() and mp.is_file())
            self.assertIn("`PASS`", mp.read_text(encoding="utf-8"))
            self.assertNotIn("192.0.2.10", jp.read_text(encoding="utf-8"))

    def test_blocked_usb_serial_never_passes(self) -> None:
        res = t53.evaluate_t53_bundle(self.fixtures["blocked_usb_serial"])
        self.assertEqual(res["overall_verdict"], t53.STATUS_BLOCKED_HW)
        self.assertEqual(res["stages"]["escape_hatch"]["verdict"], t53.STATUS_BLOCKED_HW)
        self.assertEqual(res["stages"]["hotplug_drm"]["verdict"], t53.STATUS_BLOCKED_HW)

    def test_fail_legacy_locks_audio_unplug_and_bri0(self) -> None:
        res = t53.evaluate_t53_bundle(self.fixtures["fail_legacy_locks_and_bri0"])
        self.assertEqual(res["overall_verdict"], t53.STATUS_FAIL)
        for st in t53.STAGE_ORDER:
            self.assertEqual(res["stages"][st]["verdict"], t53.STATUS_FAIL, st)
        ep_failed = res["stages"]["edid_and_hmos7_params"]["failed_checks"]
        self.assertIn("raw_edid_blob_forbidden", ep_failed)
        self.assertIn("sys_missing_castBundleName", ep_failed)
        self.assertIn("forbidden_pcmode_switch:true", ep_failed)
        self.assertIn("ext_list_bad:15", ep_failed)
        self.assertIn("vtp_isexpand_stuck_false", ep_failed)
        bp_failed = res["stages"]["bypass_and_zero_resident"]["failed_checks"]
        self.assertIn("dp_workstation_forced_bri_zero", bp_failed)
        self.assertIn("idle_resident_nonzero", bp_failed)
        self.assertIn("unplug_exit_gt_3000ms:4200", bp_failed)
        self.assertIn("backlight_zero_or_unreadable:0", bp_failed)

    def test_p1_b_plugged_bri_zero_recovered_after_unplug_must_fail(self) -> None:
        # Plugged snapshot hits BRI_NOW=0, then unplug snapshot recovers to 512 -> MUST FAIL!
        seq_plugged_bri0 = [
            _make_probe_out("disconnected", 0, bri_now=512),
            _make_probe_out("connected", 1, bri_now=0),
            _make_probe_out("disconnected", 1, bri_now=512),
            _make_probe_out("disconnected", 0, bri_now=512),
        ]
        times = iter([0.0, 1.0, 2.0, 3.1])
        with mock.patch.object(t53, "_hdc_shell", side_effect=seq_plugged_bri0):
            b = t53.collect_live_bundle(
                "hdc", "192.0.2.10:5555", 4, 0.0,
                monotonic_fn=lambda: next(times), sleep_fn=lambda _s: None,
            )
        self.assertEqual(b["bypass_and_zero_resident"]["bri_now"], 512)
        self.assertEqual(b["bypass_and_zero_resident"]["bri_plugged"], 0)
        self.assertEqual(b["bypass_and_zero_resident"]["bri_min_all_snapshots"], 0)
        r = t53.evaluate_t53_bundle(b)
        self.assertEqual(r["overall_verdict"], t53.STATUS_FAIL)
        self.assertEqual(r["stages"]["bypass_and_zero_resident"]["verdict"], t53.STATUS_FAIL)
        self.assertIn(
            "backlight_min_zero_or_unreadable:min=0,plugged=0",
            r["stages"]["bypass_and_zero_resident"]["failed_checks"],
        )

        # Unreadable (-1) BRI_NOW during connected snapshot must also FAIL
        seq_unreadable = [
            _make_probe_out("disconnected", 0, bri_now=512),
            _make_probe_out("connected", 1, bri_now=-1),
            _make_probe_out("disconnected", 0, bri_now=512),
        ]
        times2 = iter([0.0, 1.0, 2.0])
        with mock.patch.object(t53, "_hdc_shell", side_effect=seq_unreadable):
            b2 = t53.collect_live_bundle(
                "hdc", "192.0.2.10:5555", 3, 0.0,
                monotonic_fn=lambda: next(times2), sleep_fn=lambda _s: None,
            )
        self.assertEqual(t53.evaluate_t53_bundle(b2)["overall_verdict"], t53.STATUS_FAIL)

        # Any pre-plug snapshot with BRI_NOW=0 must also FAIL even when conn_snap and last are 512
        seq_first_zero = [
            _make_probe_out("disconnected", 0, bri_now=0),
            _make_probe_out("connected", 1, bri_now=512),
            _make_probe_out("disconnected", 0, bri_now=512),
        ]
        times3 = iter([0.0, 1.0, 2.0])
        with mock.patch.object(t53, "_hdc_shell", side_effect=seq_first_zero):
            b3 = t53.collect_live_bundle(
                "hdc", "192.0.2.10:5555", 3, 0.0,
                monotonic_fn=lambda: next(times3), sleep_fn=lambda _s: None,
            )
        self.assertEqual(b3["bypass_and_zero_resident"]["bri_min_all_snapshots"], 0)
        self.assertEqual(t53.evaluate_t53_bundle(b3)["overall_verdict"], t53.STATUS_FAIL)

    def test_p0_4_probe_script_posix_toybox_clean(self) -> None:
        s = t53.T53_PROBE_SCRIPT
        for forbidden in ("awk ", "paste ", "tr ", "\\b"):
            self.assertNotIn(forbidden, s, f"forbidden token {forbidden!r} in probe script")
        r = subprocess.run(["sh", "-n"], input=s, text=True, capture_output=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        # Confirm MI2S0 POSIX ERE extracted from T53_PROBE_SCRIPT matches real tinymix On/Off/1/>On/>Off outputs
        m_ere = re.search(r"_m2s=\"\$\(tinymix.*?grep -acE '([^']+)'", s)
        self.assertIsNotNone(m_ere, "missing MI2S0 grep -acE pattern in T53_PROBE_SCRIPT")
        ere = m_ere.group(1)
        for should_match in (
            "XR_MI2S0_RX Mixer XR_media1\tOn",
            "XR_MI2S0_RX Mixer XR_media1 1",
            "XR_MI2S0_RX Mixer XR_media1: On",
            "XR_MI2S0_RX Mixer XR_media1\tOff >On",
            "XR_MI2S0_RX Mixer XR_media1\t>1 0",
        ):
            gm = subprocess.run(["grep", "-acE", ere], input=should_match + "\n", text=True, capture_output=True, check=False)
            self.assertEqual(gm.stdout.strip(), "1", f"expected match for {should_match!r} with {ere!r}")
        for should_reject in (
            "XR_MI2S0_RX Mixer XR_media1\tOff",
            "XR_MI2S0_RX Mixer XR_media1 0",
            "XR_MI2S0_RX Mixer XR_media1\t>Off On",
            "XR_MI2S0_RX Mixer XR_media1\t10",
            "XR_MI2S0_RX Mixer XR_media1\tOnOff",
        ):
            gm = subprocess.run(["grep", "-acE", ere], input=should_reject + "\n", text=True, capture_output=True, check=False)
            self.assertEqual(gm.stdout.strip(), "0", f"expected reject for {should_reject!r} with {ere!r}")

    def test_p0_4_hdc_shell_sentinel_enforcement(self) -> None:
        def fake_ok(cmd, **_kw):
            m = re.search(r"(__T53_SENTINEL_[0-9a-f]+=)", cmd[-1])
            assert m
            return subprocess.CompletedProcess(cmd, 0, stdout=f"A=1\n{m.group(1)}0\n", stderr="")

        with mock.patch("subprocess.run", side_effect=fake_ok):
            out = t53._hdc_shell("hdc", "192.0.2.1:5555", "echo ok")
            self.assertEqual(out.strip(), "A=1")

        # Missing sentinel MUST fail even when returncode==0
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout="A=1\n", stderr="")):
            with self.assertRaises(RuntimeError):
                t53._hdc_shell("hdc", "192.0.2.1:5555", "echo ok")

        # Nonzero sentinel exit code MUST fail even when returncode==0
        def fake_bad_rc(cmd, **_kw):
            m = re.search(r"(__T53_SENTINEL_[0-9a-f]+=)", cmd[-1])
            assert m
            return subprocess.CompletedProcess(cmd, 0, stdout=f"ERR\n{m.group(1)}127\n", stderr="")

        with mock.patch("subprocess.run", side_effect=fake_bad_rc):
            with self.assertRaises(RuntimeError):
                t53._hdc_shell("hdc", "192.0.2.1:5555", "bad")

    def test_p0_4_collect_live_bundle_timing_and_fail_closed(self) -> None:
        # 1. Valid live cycle: disconnected(0.0) -> connected/alive=1(1.0) -> disconnected/alive=1(2.0) -> alive=0(3.4)
        seq = [
            _make_probe_out("disconnected", 0),
            _make_probe_out("connected", 1),
            _make_probe_out("disconnected", 1),
            _make_probe_out("disconnected", 0),
        ]
        times = iter([0.0, 1.0, 2.0, 3.4])
        with mock.patch.object(t53, "_hdc_shell", side_effect=seq):
            bundle = t53.collect_live_bundle(
                "hdc", "192.0.2.10:5555", 4, 0.0,
                monotonic_fn=lambda: next(times), sleep_fn=lambda _s: None,
            )
        self.assertEqual(bundle["bypass_and_zero_resident"]["unplug_exit_ms"], 1400)
        res = t53.evaluate_t53_bundle(bundle)
        self.assertEqual(res["overall_verdict"], t53.STATUS_PASS, res)

        # 2. Daemon never seen alive while connected -> MUST fail unplug_exit_ms == -1 (no fake 0ms!)
        seq_dead = [
            _make_probe_out("disconnected", 0),
            _make_probe_out("connected", 0),
            _make_probe_out("disconnected", 0),
        ]
        with mock.patch.object(t53, "_hdc_shell", side_effect=seq_dead):
            b_dead = t53.collect_live_bundle("hdc", "192.0.2.10:5555", 3, 0.0, sleep_fn=lambda _s: None)
        self.assertEqual(b_dead["bypass_and_zero_resident"]["unplug_exit_ms"], -1)
        self.assertEqual(t53.evaluate_t53_bundle(b_dead)["overall_verdict"], t53.STATUS_FAIL)

        # 3. Missing bri_zero_write_disabled & BRI_NOW=0 & missing DEVICE_TYPE_DP -> FAIL (fail-closed!)
        seq_bad = [
            _make_probe_out("disconnected", 0, dev_type=0, bri_now=0, ws_status_json="{}"),
            _make_probe_out("connected", 1, dev_type=0, bri_now=0, ws_status_json="{}"),
            _make_probe_out("disconnected", 0, dev_type=0, bri_now=0, ws_status_json="{}"),
        ]
        with mock.patch.object(t53, "_hdc_shell", side_effect=seq_bad):
            b_bad = t53.collect_live_bundle("hdc", "192.0.2.10:5555", 3, 0.0, sleep_fn=lambda _s: None)
        r_bad = t53.evaluate_t53_bundle(b_bad)
        self.assertEqual(r_bad["stages"]["dp_audio_mi2s0"]["verdict"], t53.STATUS_FAIL)
        self.assertIn("missing_DEVICE_TYPE_DP", r_bad["stages"]["dp_audio_mi2s0"]["failed_checks"])
        self.assertTrue(b_bad["bypass_and_zero_resident"]["dp_ws_forced_bri_zero"])
        self.assertIn("backlight_zero_or_unreadable:0", r_bad["stages"]["bypass_and_zero_resident"]["failed_checks"])

    def test_new_aj_pcmode_switch_true_always_fails(self) -> None:
        for bad_val in ("true", "True", '"true"', "'true'", "TRUE", " True ", "1", '"1"', "yes", "y", "on", "FALSE", "", '"unset"'):
            fx = json.loads(json.dumps(self.fixtures["pass_4k60_full"]))
            fx["edid_and_hmos7_params"]["const.window.support_window_pcmode_switch"] = bad_val
            res = t53.evaluate_t53_bundle(fx)
            self.assertEqual(res["overall_verdict"], t53.STATUS_FAIL, bad_val)
            self.assertTrue(
                any(c.startswith("forbidden_pcmode_switch:") for c in res["stages"]["edid_and_hmos7_params"]["failed_checks"]),
                (bad_val, res["stages"]["edid_and_hmos7_params"]["failed_checks"]),
            )
        for ok_val in ("unset", "false", None):
            fx = json.loads(json.dumps(self.fixtures["pass_4k60_full"]))
            if ok_val is None:
                fx["edid_and_hmos7_params"].pop("const.window.support_window_pcmode_switch", None)
            else:
                fx["edid_and_hmos7_params"]["const.window.support_window_pcmode_switch"] = ok_val
            res = t53.evaluate_t53_bundle(fx)
            self.assertEqual(res["overall_verdict"], t53.STATUS_PASS, (ok_val, res))

    def test_cli_dry_run_and_wrapper(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dijun-t53-cli-") as td:
            r = subprocess.run(
                ["sh", str(PACK_DIR / "run_t53_dryrun.sh"), "--dry-run", "--out-dir", td],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["overall_verdict"], "PASS")
            self.assertTrue((Path(td) / "t53_evidence_bundle.json").is_file())
            self.assertTrue((Path(td) / "t53_summary.md").is_file())

    def test_no_interpunct_in_pack(self) -> None:
        for p in PACK_DIR.rglob("*"):
            if p.is_file() and p.suffix in {".py", ".json", ".sh", ".md"}:
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn("\u00b7", txt, str(p))
                self.assertNotIn("\u30fb", txt, str(p))


if __name__ == "__main__":
    unittest.main(verbosity=2)
