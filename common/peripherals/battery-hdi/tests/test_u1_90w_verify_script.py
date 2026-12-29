#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline mock tests & POSIX/Toybox static lint for:
  1. verify_u1_90w_fastcharge.sh (U-1 90W stock fast-charge live verification script, P1-7)
  2. repair_soh_preferences_idempotent.sh (P1-2 --keep-data SOH preferences repair tool, P0-2)
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[4]
U1_SCRIPT = BSP_ROOT / "bsp/peripherals/battery-hdi/scripts/verify_u1_90w_fastcharge.sh"
SOH_REPAIR = BSP_ROOT / "bsp/peripherals/battery-hdi/scripts/repair_soh_preferences_idempotent.sh"
SEED_JSON = BSP_ROOT / "bsp/peripherals/battery-hdi/configs/soh_shared_preferences.json.default"


def _write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _seed_u1_90w_sysroot(root: Path) -> None:
    _write(root, "sys/class/xm_power/fuelgauge/strategy_fg/authentic", "1\n")
    _write(root, "sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n")
    _write(root, "sys/class/xm_power/charger/charger_common/real_type", "PD_PPS\n")
    _write(root, "sys/class/xm_power/charger/charger_common/power_max", "90\n")
    _write(root, "sys/class/xm_power/charger/charger_common/quick_charge_type", "4\n")
    _write(root, "sys/class/power_supply/battery/capacity", "42\n")
    _write(root, "sys/class/power_supply/battery/status", "Charging\n")
    _write(root, "sys/class/power_supply/battery/temp", "335\n")
    _write(root, "sys/class/power_supply/battery/voltage_now", "4320000\n")
    _write(root, "sys/class/power_supply/battery/current_now", "-15500000\n")
    _write(root, "sys/class/power_supply/usb/voltage_now", "19800000\n")
    _write(root, "sys/class/power_supply/usb/current_now", "4250000\n")
    _write(root, "data/vendor/dijun/charge_policy.state", "cap_pct=100\nbypass=0\n")


def _make_mock_tools(tdir: Path, fail_chown: bool = False, fail_restorecon: bool = False) -> tuple[Path, Path, Path]:
    log_file = tdir / "tool_calls.log"
    chown_sh = tdir / "mock_chown.sh"
    rc_sh = tdir / "mock_restorecon.sh"
    chown_sh.write_text(
        f"#!/bin/sh\necho \"CHOWN $*\" >> \"{log_file}\"\nexit {1 if fail_chown else 0}\n",
        encoding="utf-8",
    )
    rc_sh.write_text(
        f"#!/bin/sh\necho \"RESTORECON $*\" >> \"{log_file}\"\nexit {1 if fail_restorecon else 0}\n",
        encoding="utf-8",
    )
    os.chmod(chown_sh, 0o755)
    os.chmod(rc_sh, 0o755)
    return chown_sh, rc_sh, log_file


class TestU1AndSohScripts(unittest.TestCase):
    def test_01_posix_toybox_lint_and_hygiene(self) -> None:
        for p in (U1_SCRIPT, SOH_REPAIR):
            raw = p.read_text(encoding="utf-8")
            self.assertNotIn("\u00b7", raw, f"interpunct in {p}")
            self.assertNotIn("\u30fb", raw, f"interpunct in {p}")
            self.assertNotIn("/" + "home/", raw, f"host path leak in {p}")
            subprocess.run(["sh", "-n", str(p)], check=True)
            for idx, ln in enumerate(raw.splitlines(), 1):
                if ln.lstrip().startswith("#"):
                    continue
                self.assertIsNone(
                    re.search(r"(?:^|[;&|]\s*)local\s+|\[\[|\bawk\b|\bsed\b|\bperl\b|\\\||10#", ln),
                    f"Forbidden bashism at {p.name}:{idx}: {ln}",
                )

    def test_02_u1_90w_pass_verified_and_charger_common_mv_ma_fallback(self) -> None:
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="u1_90w_ok_", dir=str(tmp_base)) as td:
            r = Path(td)
            _seed_u1_90w_sysroot(r)
            res = subprocess.run(
                ["sh", str(U1_SCRIPT), "--sysroot", str(r), "--samples", "3", "--interval", "0"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("U1_90W_VERDICT=PASS_90W_VERIFIED", res.stdout)
            self.assertIn("peak_vbus_mw=84150", res.stdout)

            # Test charger_common/{vbus,ibus} mV/mA fallback (scales * 1000 only on charger_common!)
            (r / "sys/class/power_supply/usb/voltage_now").unlink()
            (r / "sys/class/power_supply/usb/current_now").unlink()
            _write(r, "sys/class/xm_power/charger/charger_common/vbus", "19800\n")
            _write(r, "sys/class/xm_power/charger/charger_common/ibus", "4250\n")
            res2 = subprocess.run(
                ["sh", str(U1_SCRIPT), "--sysroot", str(r), "--samples", "1", "--interval", "0"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
            self.assertIn("U1_90W_VERDICT=PASS_90W_VERIFIED", res2.stdout)
            self.assertIn("peak_vbus_mw=84150", res2.stdout)

    def test_03_u1_90w_trickle_15ma_and_leading_zeros(self) -> None:
        """P1-7 regression: 15mA trickle (15000 uA) MUST NOT be multiplied x1000 into 15A FAIL_SAFETY,
        and leading zeros (008/009/00335/-0015000) MUST NOT trigger octal arithmetic errors."""
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="u1_90w_trickle_", dir=str(tmp_base)) as td:
            r = Path(td)
            _seed_u1_90w_sysroot(r)
            _write(r, "sys/class/power_supply/battery/capacity", "099\n")
            _write(r, "sys/class/power_supply/battery/temp", "00335\n")
            _write(r, "sys/class/power_supply/battery/current_now", "-0015000\n")
            _write(r, "sys/class/power_supply/usb/voltage_now", "05000000\n")
            _write(r, "sys/class/power_supply/usb/current_now", "0015000\n")
            res = subprocess.run(
                ["sh", str(U1_SCRIPT), "--sysroot", str(r), "--samples", "002", "--interval", "000"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("U1_90W_VERDICT=PASS_AUTH_POWER_LIMITED", res.stdout)
            self.assertIn("max_ibus_ua=15000", res.stdout)
            self.assertIn("safety_fail=NONE", res.stdout)

    def test_04_u1_90w_fail_auth_and_fail_missing_telemetry(self) -> None:
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="u1_90w_noauth_", dir=str(tmp_base)) as td:
            r = Path(td)
            _seed_u1_90w_sysroot(r)
            _write(r, "sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n")
            res = subprocess.run(
                ["sh", str(U1_SCRIPT), "--sysroot", str(r), "--samples", "1", "--interval", "0"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("U1_90W_VERDICT=FAIL_AUTH_OR_NEGOTIATION", res.stdout)
        # Missing battery voltage/current (0 valid samples) -> Fail-Closed exit 4
        with tempfile.TemporaryDirectory(prefix="u1_90w_nosamp_", dir=str(tmp_base)) as td:
            r = Path(td)
            _seed_u1_90w_sysroot(r)
            (r / "sys/class/power_supply/battery/voltage_now").unlink()
            res = subprocess.run(
                ["sh", str(U1_SCRIPT), "--sysroot", str(r), "--samples", "1", "--interval", "0"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 4, res.stdout + res.stderr)
            self.assertIn("U1_90W_VERDICT=FAIL_TELEMETRY_MISSING", res.stdout)
        # Missing battery temperature -> Fail-Closed exit 4
        with tempfile.TemporaryDirectory(prefix="u1_90w_notemp_", dir=str(tmp_base)) as td:
            r = Path(td)
            _seed_u1_90w_sysroot(r)
            (r / "sys/class/power_supply/battery/temp").unlink()
            res = subprocess.run(
                ["sh", str(U1_SCRIPT), "--sysroot", str(r), "--samples", "1", "--interval", "0"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 4, res.stdout + res.stderr)
            self.assertIn("U1_90W_VERDICT=FAIL_TELEMETRY_MISSING", res.stdout)

    def test_05_u1_90w_fail_safety_overtemp_and_local_keys(self) -> None:
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="u1_90w_safe1_", dir=str(tmp_base)) as td:
            r = Path(td)
            _seed_u1_90w_sysroot(r)
            _write(r, "sys/class/power_supply/battery/temp", "510\n")
            res = subprocess.run(
                ["sh", str(U1_SCRIPT), "--sysroot", str(r), "--samples", "1", "--interval", "0"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 3)
            self.assertIn("U1_90W_VERDICT=FAIL_SAFETY", res.stdout)
            self.assertIn("overtemp_dc=510", res.stdout)
        with tempfile.TemporaryDirectory(prefix="u1_90w_safe2_", dir=str(tmp_base)) as td:
            r = Path(td)
            _seed_u1_90w_sysroot(r)
            _write(r, "data/vendor/dijun/uf_gray/open_batterysecret/local.keys", "LEAK\n")
            res = subprocess.run(
                ["sh", str(U1_SCRIPT), "--sysroot", str(r), "--samples", "1", "--interval", "0"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 3)
            self.assertIn("U1_90W_VERDICT=FAIL_SAFETY", res.stdout)
            self.assertIn("local_keys_in_data", res.stdout)

    def test_06_soh_repair_chown_restorecon_json_null_nested_and_symlinks(self) -> None:
        """P0-2 full regression: chown/restorecon per soh_deploy_contract.json,
        repairs "SOH":null/non-object and nested fake keys, rejects symlink target/parent,
        and fails closed on chown/restorecon failure."""
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="p2_soh_rep_", dir=str(tmp_base)) as td:
            tdir = Path(td)
            r = tdir / "sysroot"
            r.mkdir()
            chown_sh, rc_sh, log_file = _make_mock_tools(tdir)
            t0 = r / "data/service/el1/public/batterycare_service/shared_preferences.json"
            t1 = r / "data/service/el1/public/batterycare_service/log_soh/shared_preferences.json"

            # Case A: Fresh seed enforces exact T0/T1 owners + restorecon
            out_a = subprocess.check_output(
                [
                    "sh", str(SOH_REPAIR), "--sysroot", str(r), "--seed", str(SEED_JSON),
                    "--chown-bin", str(chown_sh), "--restorecon-bin", str(rc_sh),
                ],
                text=True,
            )
            self.assertIn("SOH_REPAIR_DONE=PASS", out_a)
            self.assertEqual(t0.read_bytes(), SEED_JSON.read_bytes())
            self.assertEqual(t1.read_bytes(), SEED_JSON.read_bytes())
            calls = log_file.read_text(encoding="utf-8")
            self.assertIn("CHOWN batterycare_service:batterycare_service ", calls)
            self.assertIn("CHOWN batterycare_service:system ", calls)
            self.assertIn("CHOWN system:system ", calls)
            self.assertGreaterEqual(calls.count("RESTORECON "), 4)

            # Case B: "SOH": null and "ASW": [] MUST be repaired to {}, preserving valid "system"
            t0.write_text('{"system":{"boot_cnt":"7"},"SOH":null,"ASW":[]}\n', encoding="utf-8")
            out_b = subprocess.check_output(
                [
                    "sh", str(SOH_REPAIR), "--sysroot", str(r), "--seed", str(SEED_JSON),
                    "--chown-bin", str(chown_sh), "--restorecon-bin", str(rc_sh),
                ],
                text=True,
            )
            self.assertIn("SOH_REPAIR_BACKFILLED", out_b)
            self.assertIn("SOH(bad_prim)", out_b)
            self.assertIn("ASW(bad_arr)", out_b)
            d0 = json.loads(t0.read_text(encoding="utf-8"))
            self.assertEqual(d0["system"], {"boot_cnt": "7"})
            self.assertEqual(d0["SOH"], {})
            self.assertEqual(d0["ASW"], {})
            self.assertEqual(len(d0), 14)

            # Case C: Nested fake "SOH" inside "system" MUST NOT fool top-level check!
            t0.write_text('{"system":{"SOH":{"nested":"keep"},"flag":"ok"}}\n', encoding="utf-8")
            out_c = subprocess.check_output(
                [
                    "sh", str(SOH_REPAIR), "--sysroot", str(r), "--seed", str(SEED_JSON),
                    "--chown-bin", str(chown_sh), "--restorecon-bin", str(rc_sh),
                ],
                text=True,
            )
            self.assertIn("SOH(missing)", out_c)
            d0c = json.loads(t0.read_text(encoding="utf-8"))
            self.assertEqual(d0c["SOH"], {})
            self.assertEqual(d0c["system"], {"SOH": {"nested": "keep"}, "flag": "ok"})
            self.assertEqual(len(d0c), 14)

            # Case D: Already valid file with user SOH state -> untouched byte-for-byte
            d0c["SOH"] = {"cycle_count": "42"}
            user_raw = json.dumps(d0c, indent=2) + "\n"
            t0.write_text(user_raw, encoding="utf-8")
            out_d = subprocess.check_output(
                [
                    "sh", str(SOH_REPAIR), "--sysroot", str(r), "--seed", str(SEED_JSON),
                    "--chown-bin", str(chown_sh), "--restorecon-bin", str(rc_sh),
                ],
                text=True,
            )
            self.assertIn("action=unchanged", out_d)
            self.assertEqual(t0.read_text(encoding="utf-8"), user_raw)

            # Case E: Failing chown or restorecon MUST Fail-Closed (non-zero)
            bad_chown, good_rc, _ = _make_mock_tools(tdir, fail_chown=True)
            res_fc = subprocess.run(
                [
                    "sh", str(SOH_REPAIR), "--sysroot", str(r), "--seed", str(SEED_JSON),
                    "--chown-bin", str(bad_chown), "--restorecon-bin", str(good_rc),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_fc.returncode, 0)
            self.assertIn("chown_failed", res_fc.stderr)

            # Case F: Symlink parent dir refused Fail-Closed (outside victim untouched)
            r_sym = tdir / "sysroot_sym"
            victim = tdir / "victim_dir"
            victim.mkdir(parents=True)
            (r_sym / "data/service/el1/public").mkdir(parents=True)
            os.symlink(str(victim), str(r_sym / "data/service/el1/public/batterycare_service"))
            res_sym = subprocess.run(
                [
                    "sh", str(SOH_REPAIR), "--sysroot", str(r_sym), "--seed", str(SEED_JSON),
                    "--chown-bin", str(chown_sh), "--restorecon-bin", str(rc_sh),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_sym.returncode, 0)
            self.assertIn("parent_symlink_refused", res_sym.stderr)
            self.assertFalse((victim / "shared_preferences.json").exists())


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestU1AndSohScripts)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    if not res.wasSuccessful():
        raise SystemExit(1)
    print(f"TEST_U1_AND_SOH_SCRIPTS=PASS tests={res.testsRun}")
