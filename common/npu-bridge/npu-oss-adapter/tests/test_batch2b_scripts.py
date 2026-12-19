#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive offline & stripped-PATH test suite for Batch-2B reversible scripts:
  - batch2b_u3b2_npu_oss.sh
  - batch2b_u1_batterysecret_90w.sh
  - batch2b_f1b_csdsp_calr_guard.sh
  - batch2b_f3a_isp_open_imaging.sh
  - batch2b_verify_all.sh
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

ADAPTER_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ADAPTER_ROOT / "scripts"
ALL_SCRIPTS = [
    SCRIPTS_DIR / "batch2b_u3b2_npu_oss.sh",
    SCRIPTS_DIR / "batch2b_u1_batterysecret_90w.sh",
    SCRIPTS_DIR / "batch2b_f1b_csdsp_calr_guard.sh",
    SCRIPTS_DIR / "batch2b_f3a_isp_open_imaging.sh",
    SCRIPTS_DIR / "batch2b_verify_all.sh",
]


def make_stripped_path_bin(dst: Path) -> Path:
    """Create a minimal Toybox-equivalent bin dir without awk/sed/tr/cut/usleep/stat."""
    dst.mkdir(parents=True, exist_ok=True)
    needed = [
        "sh", "mkdir", "cp", "mv", "rm", "rmdir", "wc",
        "grep", "sha256sum", "sleep", "dirname", "pwd", "cat",
    ]
    for cmd in needed:
        found = shutil.which(cmd)
        assert found, f"Host missing minimal tool: {cmd}"
        os.symlink(found, dst / cmd)
    return dst


def write_exec(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def create_mock_sysroot(root: Path) -> dict[str, Path]:
    """Populate realistic XRING O1 / HarmonyOS mock sysroot for all 4 Batch-2B items."""
    # U-3b2 /dev nodes + mock binary (or real host binary if provided)
    for rel in (
        "dev/hpc-cdev",
        "dev/hpc-rpmsg",
        "dev/hpc-heap",
        "dev/xr_dmabuf_helper",
        "dev/dma_heap/system",
    ):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("mock\n", encoding="utf-8")
    (root / "vendor/etc/npu").mkdir(parents=True, exist_ok=True)

    real_dual = os.environ.get("DIJUN_HOST_DUAL_BIN", "")
    u3b2_bin = root / "vendor/bin/dijun_npu_bridge_dual"
    if real_dual and Path(real_dual).is_file():
        u3b2_bin.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(real_dual, u3b2_bin)
        u3b2_bin.chmod(0o755)
    else:
        write_exec(
            u3b2_bin,
            "#!/bin/sh\n"
            "mode=stock\n"
            "sw=''\n"
            "act=''\n"
            "while [ $# -gt 0 ]; do\n"
            "  case \"$1\" in\n"
            "    --probe-once) act=probe; shift ;;\n"
            "    --selftest) act=selftest; shift ;;\n"
            "    --switch-file) sw=\"$2\"; shift 2 ;;\n"
            "    *) shift ;;\n"
            "  esac\n"
            "done\n"
            "if [ \"$act\" = selftest ]; then\n"
            "  printf '{\"selftest\":\"PASS\",\"checks\":7,\"fails\":0}\\n'\n"
            "  exit 0\n"
            "fi\n"
            "if [ -n \"$sw\" ] && [ -f \"$sw\" ]; then\n"
            "  o=0; f=1\n"
            "  while IFS= read -r l; do\n"
            "    case \"$l\" in oss_backend=*) o=\"${l#*=}\" ;; fallback_stock=*) f=\"${l#*=}\" ;; esac\n"
            "  done < \"$sw\"\n"
            "  if [ \"$o\" = 1 ] && [ \"$f\" = 0 ]; then mode=oss-strict\n"
            "  elif [ \"$o\" = 1 ] && [ \"$f\" = 1 ]; then mode=oss-fallback; fi\n"
            "fi\n"
            "printf '{\"mode\":\"%s\",\"oss_ready\":true}\\n' \"$mode\"\n",
        )

    # U-1 17 charging sysfs nodes + module param + mock open-batterysecret
    u1_files = {
        "sys/class/power_supply/battery/capacity": "52\n",
        "sys/class/power_supply/battery/temp": "315\n",
        "sys/class/power_supply/battery/voltage_now": "4150000\n",
        "sys/class/power_supply/battery/current_now": "-8000000\n",
        "sys/class/power_supply/usb/online": "1\n",
        "sys/class/power_supply/usb/real_type": "USB_PD_PPS\n",
        "sys/class/power_supply/usb/voltage_now": "18000000\n",
        "sys/class/power_supply/usb/current_now": "4000000\n",
        "sys/class/xm_power/fuelgauge/strategy_fg/authentic": "1\n",
        "sys/class/xm_power/fuelgauge/strategy_fg/verify_digest": "00\n",
        "sys/class/xm_power/fuelgauge/strategy_fg/verify_slave_flag": "0\n",
        "sys/class/xm_power/typec/strategy_pd_auth/adapter_svid": "0x2717\n",
        "sys/class/xm_power/typec/strategy_pd_auth/adapter_id": "0x0001\n",
        "sys/class/xm_power/typec/strategy_pd_auth/current_state": "7\n",
        "sys/class/xm_power/typec/strategy_pd_auth/is_pd_adapter": "1\n",
        "sys/class/xm_power/typec/strategy_pd_auth/verify_process": "0\n",
        "sys/class/xm_power/typec/strategy_pd_auth/verified": "1\n",
        "sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd": "9,Null\n",
        "sys/class/tcpc/type_c_port0/caps_info": "selected_cap = 3\n",
        "sys/class/xm_power/charger/charger_thermal/wired_chg_curr": "22000000\n",
        "sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4": "Y\n",
    }
    for rel, txt in u1_files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")

    u1_bin = write_exec(
        root / "vendor/bin/open-batterysecret",
        "#!/bin/sh\n"
        "sr=''\n"
        "st=''\n"
        "while [ $# -gt 0 ]; do\n"
        "  case \"$1\" in\n"
        "    --sysroot) sr=\"$2\"; shift 2 ;;\n"
        "    --stats-file) st=\"$2\"; shift 2 ;;\n"
        "    *) shift ;;\n"
        "  esac\n"
        "done\n"
        "if [ -n \"$sr\" ] && [ -w \"${sr}/sys/class/xm_power/charger/charger_thermal/wired_chg_curr\" ]; then\n"
        "  printf '14000000\\n' > \"${sr}/sys/class/xm_power/charger/charger_thermal/wired_chg_curr\"\n"
        "fi\n"
        "if [ -n \"$st\" ]; then printf 'session_handled=1\\n' > \"$st\"; fi\n"
        "exit 0\n",
    )

    # F-1b stock .wmfw + open .bin overlays + live audio_runtime.state + mock xring-csdsp-ctl
    for rel, data in (
        ("vendor/firmware/cs35l43-dsp1-spk-prot.wmfw", b"WMFW_STOCK_CS35L43_V3" * 20),
        ("vendor/firmware/cs40l26.wmfw", b"WMFW_STOCK_CS40L26" * 20),
        ("vendor/firmware/cs40l26-calib.wmfw", b"WMFW_STOCK_CS40L26_CAL" * 20),
    ):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    for preset in ("safe_flat", "safe_voice", "safe_warm_night"):
        p = root / f"vendor/etc/dijun/open_audio/overlays/cs35l43_open_{preset}.bin"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(f"WMDR_OPEN_{preset}".encode("ascii"))

    audio_state = root / "data/vendor/dijun/audio_runtime.state"
    audio_state.parent.mkdir(parents=True, exist_ok=True)
    audio_state.write_text(
        "speaker_full_power=1\n"
        "smartpa_protected=1\n"
        "dsp_hw_verified=1\n"
        "smartpa_mode_reason=OK_HALO_DSP_ACTIVE\n"
        "csdsp_preset=stock\n"
        "dsp_live_calr_b=9732\n"
        "dsp_live_calr_t=9367\n"
        "calr_valid=1\n"
        "b_amp_gain=18\n"
        "t_amp_gain=18\n",
        encoding="utf-8",
    )
    (root / "data/vendor/dijun/audio_csdsp_preset").write_text("stock\n", encoding="utf-8")

    f1b_ctl = write_exec(
        root / "vendor/bin/xring-csdsp-ctl",
        "#!/bin/sh\n"
        "if [ \"${1:-}\" = \"limits\" ]; then\n"
        "  printf '{\"vbst_rail_mv\":11000,\"vbst_max_pct\":64,\"vbst_max_mv\":7040,\"cs35l43\":{\"gain_max_mdb\":0}}\\n'\n"
        "  exit 0\n"
        "fi\n"
        "printf '{\"mode\":\"validate\",\"valid\":true,\"checksum_valid\":true,\"has_open_meta\":true,\"open_vbst_pct\":52,\"open_vbst_mv\":5720}\\n'\n",
    )

    # F-3a stock isp_firmware + 3 open LUT tiers + mock xring-isp-ovl-ctl
    isp_fw = root / "vendor/firmware/isp_firmware"
    isp_fw.parent.mkdir(parents=True, exist_ok=True)
    isp_fw.write_bytes(b"XRING_STOCK_ISP_FW_READONLY" * 128)

    for tier in ("open_warm_editorial", "open_cool_cinema", "open_neutral_baseline"):
        ovl = root / "vendor/etc/dijun/open_imaging/overlays"
        ovl.mkdir(parents=True, exist_ok=True)
        (ovl / f"{tier}.cube").write_text(
            f"# {tier}\nTITLE \"{tier}\"\nLUT_3D_SIZE 64\n0.0 0.0 0.0\n1.0 1.0 1.0\n",
            encoding="utf-8",
        )
        (ovl / f"{tier}_colorcube_rgb24.raw").write_bytes(bytes([0x42]) * 786432)
        (ovl / f"{tier}.xiso").write_bytes(f"XISO_V1_{tier}".encode("ascii"))

    (root / "data/vendor/dijun/hald8_color_lut.conf").write_text(
        "enabled=1\ndefault_style=0\n", encoding="utf-8"
    )
    (root / "dev/unix/socket/dijun").mkdir(parents=True, exist_ok=True)

    f3a_ctl = write_exec(
        root / "vendor/bin/xring-isp-ovl-ctl",
        "#!/bin/sh\n"
        "printf '{\"valid\":true,\"crc32_ok\":true}\\n'\n",
    )

    return {
        "u3b2_bin": u3b2_bin,
        "u1_bin": u1_bin,
        "f1b_ctl": f1b_ctl,
        "f3a_ctl": f3a_ctl,
    }


class TestBatch2BScripts(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory(prefix="batch2b_test_")
        cls.base = Path(cls._td.name)
        cls.stripped_bin = make_stripped_path_bin(cls.base / "stripped_bin")
        cls.env = {
            "PATH": str(cls.stripped_bin),
            "LC_ALL": "C",
            "HOME": str(cls.base),
        }

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def run_sh(self, script: Path, args: list[str], extra_env: dict | None = None) -> subprocess.CompletedProcess:
        env = dict(self.env)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [str(self.stripped_bin / "sh"), str(script)] + args,
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )

    def test_01_syntax_and_static_posix_hygiene(self) -> None:
        banned_patterns = [
            (r"grep\b.*\\\|", "grep \\| banned on Toybox"),
            (r"(^|[^A-Za-z0-9_])(awk|sed|tr|cut|usleep)([^A-Za-z0-9_]|$)", "non-Toybox/banned command"),
            (r"\[\[", "bash [[ construct"),
            (r"^\s*local\s+|[;&|]\s*local\s+", "non-POSIX local keyword"),
            (r"stat\s+-c", "stat -c banned"),
            (r"<<-?\s*['\"]?[A-Za-z_]", "heredoc << banned"),
            (r"rm\s+-[a-zA-Z]*r[a-zA-Z]*f|rm\s+-[a-zA-Z]*f[a-zA-Z]*r", "recursive-remove banned"),
            (r"\u00b7", "U+00B7 middle dot banned"),
            (r"/home/[A-Za-z0-9._-]+", "hardcoded /home/<user> path banned"),
        ]
        for sc in ALL_SCRIPTS:
            self.assertTrue(sc.is_file(), str(sc))
            res = subprocess.run([str(self.stripped_bin / "sh"), "-n", str(sc)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"sh -n failed for {sc}: {res.stderr}")
            for lineno, line in enumerate(sc.read_text(encoding="utf-8").splitlines(), 1):
                if line.lstrip().startswith("#"):
                    self.assertNotIn("\u00b7", line)
                    self.assertIsNone(re.search(r"/home/[A-Za-z0-9._-]+", line))
                    continue
                for pat, msg in banned_patterns:
                    self.assertIsNone(re.search(pat, line), f"{sc.name}:{lineno} {msg}: {line}")

    def test_02_u3b2_full_lifecycle_and_negatives(self) -> None:
        sr = self.base / "sr_u3b2"
        create_mock_sysroot(sr)
        ev = self.base / "ev_u3b2"
        sc = SCRIPTS_DIR / "batch2b_u3b2_npu_oss.sh"

        # preflight / status / dry-run / run (oss-strict + auto-restore)
        for cmd in (
            ["preflight", "--sysroot", str(sr), "--mock"],
            ["status", "--sysroot", str(sr)],
            ["dry-run", "--sysroot", str(sr), "--mock"],
            ["run", "--sysroot", str(sr), "--mock", "--mode", "oss-strict", "--evidence-dir", str(ev)],
            ["run", "--sysroot", str(sr), "--mock", "--mode", "oss-fallback"],
        ):
            r = self.run_sh(sc, cmd)
            self.assertEqual(r.returncode, 0, f"{cmd}: {r.stdout}\n{r.stderr}")
            self.assertIn("BATCH2B_U3B2_RESULT=PASS", r.stdout)

        # Switch file originally absent must stay absent after auto-restore
        sw = sr / "data/vendor/dijun/npu_oss_switch.conf"
        self.assertFalse(sw.exists())
        self.assertTrue((ev / "u3b2_probe_stock.json").is_file())
        self.assertTrue((ev / "u3b2_probe_oss.json").is_file())
        self.assertTrue((ev / "u3b2_selftest.json").is_file())
        self.assertTrue((ev / "u3b2_probe_restored.json").is_file())

        # --keep-oss then idempotent rollback x2
        r = self.run_sh(sc, ["run", "--sysroot", str(sr), "--mock", "--keep-oss"])
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("oss_backend=1", sw.read_text())
        for _ in range(2):
            rb = self.run_sh(sc, ["rollback", "--sysroot", str(sr)])
            self.assertEqual(rb.returncode, 0, rb.stdout)
            self.assertIn("BATCH2B_U3B2_RESULT=PASS", rb.stdout)

        # Negative tests: unknown arg, dotdot, bad mode, symlink switch, FIFO switch, missing /dev without --mock
        self.assertEqual(self.run_sh(sc, ["--bogus"]).returncode, 2)
        self.assertEqual(self.run_sh(sc, ["preflight", "--sysroot", "/tmp/../etc"]).returncode, 2)
        self.assertEqual(self.run_sh(sc, ["run", "--mode", "bogus"]).returncode, 2)

        bad_sw = self.base / "sym_sw.conf"
        os.symlink("/etc/hosts", bad_sw)
        r = self.run_sh(sc, ["run", "--sysroot", str(sr), "--mock", "--switch-file", str(bad_sw)])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=unsafe_switch_file", r.stdout)

        fifo_sw = self.base / "fifo_sw.conf"
        os.mkfifo(fifo_sw)
        r = self.run_sh(sc, ["preflight", "--sysroot", str(sr), "--mock", "--switch-file", str(fifo_sw)])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=unsafe_switch_file", r.stdout)

        empty_dev = self.base / "empty_dev"
        empty_dev.mkdir()
        r = self.run_sh(sc, ["preflight", "--sysroot", str(sr), "--dev-root", str(empty_dev)])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=missing_hpc_or_dmabuf_nodes", r.stdout)

    def test_03_u1_soc_gate_thermal_abort_and_restore(self) -> None:
        sr = self.base / "sr_u1"
        create_mock_sysroot(sr)
        ev = self.base / "ev_u1"
        sc = SCRIPTS_DIR / "batch2b_u1_batterysecret_90w.sh"

        hook_marker = self.base / "bsec_restored.mark"
        hook = write_exec(
            self.base / "restore_bsec_hook.sh",
            f"#!/bin/sh\nprintf 'restored\\n' > '{hook_marker}'\n",
        )

        # Normal <70% SOC run (mock open-batterysecret lowers wired_chg_curr to 14000000; script MUST restore 22000000 & enable_pps_div4=1)
        r = self.run_sh(sc, [
            "run", "--sysroot", str(sr), "--samples", "2", "--interval-sec", "0",
            "--evidence-dir", str(ev), "--restore-bsec-hook", str(hook),
        ])
        self.assertEqual(r.returncode, 0, f"{r.stdout}\n{r.stderr}")
        self.assertIn("BATCH2B_U1_RESULT=PASS", r.stdout)
        self.assertIn("peak_mw=72000", r.stdout)
        self.assertEqual((sr / "sys/class/xm_power/charger/charger_thermal/wired_chg_curr").read_text().strip(), "22000000")
        self.assertEqual((sr / "sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4").read_text().strip(), "1")
        self.assertTrue(hook_marker.is_file())
        tsv_lines = (ev / "u1_power_ocp_thermal_samples.tsv").read_text().splitlines()
        self.assertEqual(len(tsv_lines), 3)  # header + 2 samples
        self.assertIn("xiaomi_90w_0x2717", tsv_lines[1])

        # High SOC (>=70%) MUST fail closed on run EVEN WITH --allow-high-soc-readonly
        (sr / "sys/class/power_supply/battery/capacity").write_text("70\n")
        r = self.run_sh(sc, ["run", "--sysroot", str(sr), "--allow-high-soc-readonly"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=soc_above_limit", r.stdout)
        # Read-only sample rejects without flag, passes WITH --allow-high-soc-readonly
        r = self.run_sh(sc, ["sample", "--sysroot", str(sr), "--samples", "1", "--interval-sec", "0"])
        self.assertNotEqual(r.returncode, 0)
        r = self.run_sh(sc, ["sample", "--sysroot", str(sr), "--samples", "1", "--interval-sec", "0", "--allow-high-soc-readonly"])
        self.assertEqual(r.returncode, 0, r.stdout)

        # Thermal abort (>= 450 = 45.0 C) fails closed
        (sr / "sys/class/power_supply/battery/capacity").write_text("45\n")
        (sr / "sys/class/power_supply/battery/temp").write_text("450\n")
        r = self.run_sh(sc, ["run", "--sysroot", str(sr), "--samples", "1", "--interval-sec", "0"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=thermal_abort", r.stdout)

        # Mid-run thermal spike triggered by binary aborts AND restores sysfs!
        (sr / "sys/class/power_supply/battery/temp").write_text("320\n")
        spike_bin = write_exec(
            self.base / "u1_spike_bin.sh",
            f"#!/bin/sh\n"
            f"printf '12000000\\n' > '{sr}/sys/class/xm_power/charger/charger_thermal/wired_chg_curr'\n"
            f"printf '465\\n' > '{sr}/sys/class/power_supply/battery/temp'\n"
            f"exit 0\n",
        )
        r = self.run_sh(sc, ["run", "--sysroot", str(sr), "--bin", str(spike_bin), "--samples", "2", "--interval-sec", "0"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=thermal_abort restored=1", r.stdout)
        self.assertEqual((sr / "sys/class/xm_power/charger/charger_thermal/wired_chg_curr").read_text().strip(), "22000000")
        self.assertEqual((sr / "sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4").read_text().strip(), "1")

        # Parameter bounds & traversal rejections
        self.assertEqual(self.run_sh(sc, ["preflight", "--max-soc", "99"]).returncode, 2)
        self.assertEqual(self.run_sh(sc, ["preflight", "--max-temp-dc", "490"]).returncode, 2)
        self.assertEqual(self.run_sh(sc, ["preflight", "--key-file", "/a/../b"]).returncode, 2)

    def test_04_f1b_csdsp_calr_vbst_gain_and_wmfw_guard(self) -> None:
        sr = self.base / "sr_f1b"
        create_mock_sysroot(sr)
        ev = self.base / "ev_f1b"
        sc = SCRIPTS_DIR / "batch2b_f1b_csdsp_calr_guard.sh"

        r = self.run_sh(sc, ["run", "--sysroot", str(sr), "--preset", "safe_flat", "--samples", "2", "--interval-sec", "0", "--evidence-dir", str(ev)])
        self.assertEqual(r.returncode, 0, f"{r.stdout}\n{r.stderr}")
        self.assertIn("BATCH2B_F1B_RESULT=PASS", r.stdout)
        self.assertIn("wmfw_invariant=1 restored=1", r.stdout)
        self.assertEqual((sr / "data/vendor/dijun/audio_csdsp_preset").read_text().strip(), "stock")
        self.assertFalse((sr / "data/vendor/dijun/open_audio/active/cs35l43_open_active.bin").exists())
        self.assertEqual(len((ev / "f1b_calr_live_samples.tsv").read_text().splitlines()), 3)

        # Negative: VBST > 64%
        bad_vbst = write_exec(
            self.base / "ctl_bad_vbst.sh",
            "#!/bin/sh\n"
            "if [ \"${1:-}\" = \"limits\" ]; then printf '{\"vbst_max_pct\":64,\"gain_max_mdb\":0}\\n'; exit 0; fi\n"
            "printf '{\"valid\":true,\"checksum_valid\":true,\"has_open_meta\":true,\"open_vbst_pct\":65,\"open_vbst_mv\":7150}\\n'\n",
        )
        r = self.run_sh(sc, ["run", "--sysroot", str(sr), "--ctl-bin", str(bad_vbst), "--interval-sec", "0"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=vbst_or_gain_guardrail_rejected", r.stdout)

        # Negative (P1-7): float truncation bypass (64.9% / 0.5 gain) & valid:false & bad limits
        bad_float = write_exec(
            self.base / "ctl_bad_float.sh",
            "#!/bin/sh\n"
            "if [ \"${1:-}\" = \"limits\" ]; then printf '{\"vbst_max_pct\":64,\"gain_max_mdb\":0}\\n'; exit 0; fi\n"
            "printf '{\"valid\":true,\"checksum_valid\":true,\"has_open_meta\":true,\"open_vbst_pct\" : 64.9,\"open_vbst_mv\":7040}\\n'\n",
        )
        r = self.run_sh(sc, ["run", "--sysroot", str(sr), "--ctl-bin", str(bad_float), "--interval-sec", "0"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=vbst_or_gain_guardrail_rejected", r.stdout)

        bad_valid = write_exec(
            self.base / "ctl_bad_valid.sh",
            "#!/bin/sh\n"
            "if [ \"${1:-}\" = \"limits\" ]; then printf '{\"vbst_max_pct\":64,\"gain_max_mdb\":0}\\n'; exit 0; fi\n"
            "printf '{\"valid\":false,\"checksum_valid\":true,\"has_open_meta\":true,\"open_vbst_pct\":52,\"open_vbst_mv\":5720}\\n'\n",
        )
        r = self.run_sh(sc, ["run", "--sysroot", str(sr), "--ctl-bin", str(bad_valid), "--interval-sec", "0"])
        self.assertNotEqual(r.returncode, 0)

        bad_lim = write_exec(
            self.base / "ctl_bad_lim.sh",
            "#!/bin/sh\n"
            "if [ \"${1:-}\" = \"limits\" ]; then printf '{\"vbst_max_pct\":64,\"gain_max_mdb\":10}\\n'; exit 0; fi\n"
            "printf '{\"valid\":true,\"checksum_valid\":true,\"has_open_meta\":true,\"open_vbst_pct\":52,\"open_vbst_mv\":5720}\\n'\n",
        )
        r = self.run_sh(sc, ["run", "--sysroot", str(sr), "--ctl-bin", str(bad_lim), "--interval-sec", "0"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=csdsp_limits_guardrail_rejected", r.stdout)

        # Negative: positive gain > 0 dB
        bad_gain = write_exec(
            self.base / "ctl_bad_gain.sh",
            "#!/bin/sh\n"
            "if [ \"${1:-}\" = \"limits\" ]; then printf '{\"vbst_max_pct\":64,\"gain_max_mdb\":0}\\n'; exit 0; fi\n"
            "printf '{\"valid\":true,\"checksum_valid\":true,\"has_open_meta\":true,\"open_vbst_pct\":52,\"open_vbst_mv\":5720,\"master_gain_mdb\":50}\\n'\n",
        )
        r = self.run_sh(sc, ["run", "--sysroot", str(sr), "--ctl-bin", str(bad_gain), "--interval-sec", "0"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=vbst_or_gain_guardrail_rejected", r.stdout)

        # Negative (P1-7): missing b_amp_gain MUST fail closed
        st_path = sr / "data/vendor/dijun/audio_runtime.state"
        orig_st = st_path.read_text()
        st_path.write_text(orig_st.replace("b_amp_gain=18\n", ""))
        r = self.run_sh(sc, ["monitor", "--sysroot", str(sr), "--samples", "1", "--interval-sec", "0"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=calr_guardrail_breach", r.stdout)
        st_path.write_text(orig_st)

        # Negative: cal_r out of safe range [2797..44756] triggers fail-closed rollback
        st_path = sr / "data/vendor/dijun/audio_runtime.state"
        orig_st = st_path.read_text()
        st_path.write_text(orig_st.replace("dsp_live_calr_b=9732", "dsp_live_calr_b=1500"))
        r = self.run_sh(sc, ["run", "--sysroot", str(sr), "--samples", "1", "--interval-sec", "0"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=calr_guardrail_breach", r.stdout)
        self.assertEqual((sr / "data/vendor/dijun/audio_csdsp_preset").read_text().strip(), "stock")
        st_path.write_text(orig_st)

        # Negative: missing stock .wmfw rejected
        wmfw = sr / "vendor/firmware/cs35l43-dsp1-spk-prot.wmfw"
        saved_wmfw = wmfw.read_bytes()
        wmfw.unlink()
        r = self.run_sh(sc, ["preflight", "--sysroot", str(sr), "--interval-sec", "0"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=missing_or_unsafe_stock_wmfw", r.stdout)
        wmfw.write_bytes(saved_wmfw)

    def test_05_f3a_three_tier_lut_and_rollback(self) -> None:
        sr = self.base / "sr_f3a"
        create_mock_sysroot(sr)
        ev = self.base / "ev_f3a"
        sc = SCRIPTS_DIR / "batch2b_f3a_isp_open_imaging.sh"

        orig_conf = (sr / "data/vendor/dijun/hald8_color_lut.conf").read_text()

        # capture-evidence deploys all 3 tiers in sequence, writes TSV, then rolls back cleanly
        r = self.run_sh(sc, ["capture-evidence", "--sysroot", str(sr), "--evidence-dir", str(ev)])
        self.assertEqual(r.returncode, 0, f"{r.stdout}\n{r.stderr}")
        self.assertIn("BATCH2B_F3A_RESULT=PASS", r.stdout)
        self.assertIn("tiers=3/3 isp_fw_invariant=1 restored=1", r.stdout)
        self.assertEqual((sr / "data/vendor/dijun/hald8_color_lut.conf").read_text(), orig_conf)
        self.assertEqual(len((ev / "f3a_capture_evidence.tsv").read_text().splitlines()), 6)
        self.assertFalse((sr / "data/vendor/dijun/custom_luts/open_warm_editorial.cube").exists())

        # deploy raw + idempotent rollback x2
        r = self.run_sh(sc, ["deploy", "--sysroot", str(sr), "--preset", "open_cool_cinema", "--lut-format", "raw"])
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertTrue((sr / "data/vendor/dijun/custom_luts/open_cool_cinema_colorcube_rgb24.raw").is_file())
        self.assertIn("custom_lut=open_cool_cinema_colorcube_rgb24.raw", (sr / "data/vendor/dijun/hald8_color_lut.conf").read_text())
        for _ in range(2):
            rb = self.run_sh(sc, ["rollback", "--sysroot", str(sr)])
            self.assertEqual(rb.returncode, 0, rb.stdout)
        self.assertEqual((sr / "data/vendor/dijun/hald8_color_lut.conf").read_text(), orig_conf)
        self.assertFalse((sr / "data/vendor/dijun/custom_luts/open_cool_cinema_colorcube_rgb24.raw").exists())

        # Negative: wrong .raw size rejected
        raw_p = sr / "vendor/etc/dijun/open_imaging/overlays/open_neutral_baseline_colorcube_rgb24.raw"
        raw_p.write_bytes(b"short")
        r = self.run_sh(sc, ["verify-all", "--sysroot", str(sr)])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=raw_size_not_786432", r.stdout)
        raw_p.write_bytes(bytes([0x42]) * 786432)

        # Negative: malformed .cube (missing LUT_3D_SIZE 64) rejected
        cube_p = sr / "vendor/etc/dijun/open_imaging/overlays/open_warm_editorial.cube"
        good_cube = cube_p.read_text()
        cube_p.write_text("# corrupted cube\nLUT_3D_SIZE 33\n")
        r = self.run_sh(sc, ["verify-all", "--sysroot", str(sr)])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=cube_missing_lut_3d_size_64", r.stdout)
        cube_p.write_text(good_cube)

        # Verify against REAL release golden open LUT bundle if present in workspace!
        real_open_img_s = os.environ.get("DIJUN_REAL_F3A_BUNDLE", "").strip()
        if real_open_img_s and Path(real_open_img_s).is_dir():
            r = self.run_sh(sc, [
                "verify-all", "--sysroot", str(sr),
                "--open-imaging-dir", real_open_img_s,
                "--strict-hashes", "--skip-exec",
            ])
            self.assertEqual(r.returncode, 0, f"Real F3A strict-hashes failed:\n{r.stdout}\n{r.stderr}")
            self.assertIn("BATCH2B_F3A_RESULT=PASS action=verify-all tiers=3/3", r.stdout)

    def test_06_orchestrator_all_actions_and_negatives(self) -> None:
        sr = self.base / "sr_all"
        create_mock_sysroot(sr)
        ev = self.base / "ev_all"
        sc = SCRIPTS_DIR / "batch2b_verify_all.sh"

        for act in ("preflight", "dry-run", "status", "run", "rollback"):
            r = self.run_sh(sc, [
                act, "--item", "all", "--sysroot", str(sr),
                "--mock", "--samples", "2", "--interval-sec", "0",
                "--evidence-dir", str(ev),
            ])
            self.assertEqual(r.returncode, 0, f"all {act} failed:\n{r.stdout}\n{r.stderr}")
            self.assertIn("BATCH2B_ALL_RESULT=PASS", r.stdout)
            self.assertIn("passed=4 failed=0", r.stdout)

        # Negative: bogus item & child failure propagation
        self.assertEqual(self.run_sh(sc, ["preflight", "--item", "bogus"]).returncode, 2)
        (sr / "sys/class/power_supply/battery/capacity").write_text("88\n")
        r = self.run_sh(sc, ["run", "--item", "all", "--sysroot", str(sr), "--mock", "--samples", "1", "--interval-sec", "0"])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("BATCH2B_ALL_RESULT=FAIL", r.stdout)
        self.assertIn("passed=3 failed=1", r.stdout)

    def test_07_r2_sigterm_rollback_once_and_edge_cases(self) -> None:
        # P0-4: Real SIGTERM injection during U-1 run MUST exit non-zero, restore sysfs,
        # invoke restore hook EXACTLY ONCE, and NOT print PASS!
        sr = self.base / "sr_sig"
        create_mock_sysroot(sr)
        hook_log = self.base / "sig_hook_calls.log"
        hook = write_exec(
            self.base / "sig_hook.sh",
            f"#!/bin/sh\nprintf 'call\\n' >> '{hook_log}'\n",
        )
        ready_flag = self.base / "u1_slow.ready"
        slow_bin = write_exec(
            self.base / "u1_slow_bin.sh",
            f"#!/bin/sh\n"
            f"printf '11000000\\n' > '{sr}/sys/class/xm_power/charger/charger_thermal/wired_chg_curr'\n"
            f"printf 'ready\\n' > '{ready_flag}'\n"
            f"exec sleep 10\n",
        )
        sc_u1 = SCRIPTS_DIR / "batch2b_u1_batterysecret_90w.sh"
        proc = subprocess.Popen(
            [
                str(self.stripped_bin / "sh"), str(sc_u1),
                "run", "--sysroot", str(sr), "--bin", str(slow_bin),
                "--samples", "3", "--interval-sec", "1",
                "--restore-bsec-hook", str(hook),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self.env,
        )
        try:
            deadline = time.time() + 5.0
            while not ready_flag.exists() and time.time() < deadline:
                time.sleep(0.05)
            self.assertTrue(ready_flag.exists(), "slow_bin did not start")
            proc.send_signal(signal.SIGTERM)
            out, err = proc.communicate(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        self.assertNotEqual(proc.returncode, 0, f"SIGTERM swallowed! out={out} err={err}")
        self.assertNotIn("BATCH2B_U1_RESULT=PASS", out)
        self.assertEqual((sr / "sys/class/xm_power/charger/charger_thermal/wired_chg_curr").read_text().strip(), "22000000")
        self.assertEqual((sr / "sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4").read_text().strip(), "1")
        self.assertEqual(len(hook_log.read_text().splitlines()), 1, "restore hook invoked != 1 time!")

        # P2-1: Negative winter temperature (-5.0 C) & leading-zero values ('08')
        (sr / "sys/class/power_supply/battery/temp").write_text("-50\n")
        (sr / "sys/class/power_supply/usb/voltage_now").write_text("08000000\n")
        (sr / "sys/class/power_supply/usb/current_now").write_text("02000000\n")
        r = self.run_sh(sc_u1, ["sample", "--sysroot", str(sr), "--samples", "2", "--interval-sec", "0"])
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("peak_temp_dc=-50 temp_delta_dc=0", r.stdout)

        # P1-6: u3b2 rollback MUST force stock even if prior backup had non-stock content
        sr2 = self.base / "sr_u3_rb"
        create_mock_sysroot(sr2)
        sc_u3 = SCRIPTS_DIR / "batch2b_u3b2_npu_oss.sh"
        sw = sr2 / "data/vendor/dijun/npu_oss_switch.conf"
        sw.parent.mkdir(parents=True, exist_ok=True)
        sw.write_text("oss_backend=1\nfallback_stock=1\n")
        r = self.run_sh(sc_u3, ["run", "--sysroot", str(sr2), "--mock", "--keep-oss"])
        self.assertEqual(r.returncode, 0, r.stdout)
        rb = self.run_sh(sc_u3, ["rollback", "--sysroot", str(sr2)])
        self.assertEqual(rb.returncode, 0, rb.stdout)
        self.assertIn("BATCH2B_U3B2_RESULT=PASS action=rollback", rb.stdout)
        self.assertIn("oss_backend=0", sw.read_text())

        # P2-2: f3a symlink hald8_color_lut.conf fails closed
        sc_f3 = SCRIPTS_DIR / "batch2b_f3a_isp_open_imaging.sh"
        lc = sr2 / "data/vendor/dijun/hald8_color_lut.conf"
        lc.unlink()
        os.symlink("/etc/hosts", lc)
        r = self.run_sh(sc_f3, ["deploy", "--sysroot", str(sr2)])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("BATCH2B_F3A_RESULT=FAIL", r.stdout)


    def test_08_f3a_461_preset_validate_ok_true_regression(self) -> None:
        """#461 silicon regression: xring-isp-ovl-ctl 1.0.0 emits ok:true (not valid:true)."""
        sr = self.base / "sr_f3a_461"
        create_mock_sysroot(sr)
        sc = SCRIPTS_DIR / "batch2b_f3a_isp_open_imaging.sh"

        # 1. Real 1.0.0 JSON schema ("ok":true + all crc/sha ok) MUST PASS
        ctl_ok = write_exec(
            self.base / "ctl_f3a_ok_true.sh",
            "#!/bin/sh\n"
            "printf '{\"ok\":true,\"header_crc_ok\":true,\"payload_crc_ok\":true,\"sha256_ok\":true}\\n'\n",
        )
        r = self.run_sh(sc, ["verify-all", "--sysroot", str(sr), "--isp-ctl", str(ctl_ok)])
        self.assertEqual(r.returncode, 0, f"ok:true schema failed:\n{r.stdout}\n{r.stderr}")
        self.assertIn("BATCH2B_F3A_RESULT=PASS action=verify-all tiers=3/3", r.stdout)

        # 2. Negative: "ok":false MUST FAIL CLOSED
        ctl_ok_false = write_exec(
            self.base / "ctl_f3a_ok_false.sh",
            "#!/bin/sh\n"
            "printf '{\"ok\":false,\"header_crc_ok\":true,\"payload_crc_ok\":true,\"sha256_ok\":true}\\n'\n",
        )
        r = self.run_sh(sc, ["verify-all", "--sysroot", str(sr), "--isp-ctl", str(ctl_ok_false)])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=xiso_valid_not_true", r.stdout)

        # 3. Negative: "ok":true with "sha256_ok":false MUST FAIL CLOSED
        ctl_bad_sha = write_exec(
            self.base / "ctl_f3a_bad_sha.sh",
            "#!/bin/sh\n"
            "printf '{\"ok\":true,\"header_crc_ok\":true,\"payload_crc_ok\":true,\"sha256_ok\":false}\\n'\n",
        )
        r = self.run_sh(sc, ["verify-all", "--sysroot", str(sr), "--isp-ctl", str(ctl_bad_sha)])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=xiso_valid_not_true", r.stdout)

        # 4. Negative: legacy "valid":true with "header_crc_ok":false MUST FAIL CLOSED
        ctl_bad_hdr = write_exec(
            self.base / "ctl_f3a_bad_hdr.sh",
            "#!/bin/sh\n"
            "printf '{\"valid\":true,\"header_crc_ok\":false}\\n'\n",
        )
        r = self.run_sh(sc, ["verify-all", "--sysroot", str(sr), "--isp-ctl", str(ctl_bad_hdr)])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=xiso_valid_not_true", r.stdout)

        # 5. Negative: empty JSON object {} MUST FAIL CLOSED
        ctl_empty = write_exec(
            self.base / "ctl_f3a_empty.sh",
            "#!/bin/sh\n"
            "printf '{}\\n'\n",
        )
        r = self.run_sh(sc, ["verify-all", "--sysroot", str(sr), "--isp-ctl", str(ctl_empty)])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason=xiso_valid_not_true", r.stdout)

if __name__ == "__main__":
    unittest.main(verbosity=2)
