#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Positive, negative, and adversarial unit tests for check_mod12_retail_seal_gate.py R6/R7/R8.

Covers:
  - R6: chipset_init scripts Gate L bare symlink applets, fake _tb wrappers,
        variable-indirection restorecon/insmod, transitive /vendor/bin/*.sh callees,
        command <applet> bypass, consumerir_host.cfg redundant insmod, and all 9
        production Q0-A scripts PASS.
  - R7: chipset_init -> dijun_userauth_data_file CIL AST + compiled binary policy
        missing-perm detection & least-privilege over-privilege (file:read/write) block.
  - R8: sys_prod/vendor battery_config.json thermal ceiling (<=600), low floor (>=-200),
        bool/range rejection, zero hw_power recursive check, SUBSYSTEM=power_supply,
        charger.type.path, invalid JSON, and stock system_b fallback non-interference.
  - Optional live-image verification when --s3p8-images-dir or DIJUN_S3P8_IMAGES_DIR
    is supplied (proves real .130 S3.8 FAILS R6/R7/R8 and Q0-A patched tree PASSES).
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

TESTS_DIR = Path(__file__).resolve().parent
AUDIT_ROOT = TESTS_DIR.parent
BSP_ROOT = AUDIT_ROOT.parents[2]
sys.path.insert(0, str(AUDIT_ROOT / "scripts"))

import check_mod12_retail_seal_gate as gate  # noqa: E402

Q0A_MIN_CIL = AUDIT_ROOT / "cil/m4_q0a_day0_enforcing_min.cil"
FUSED_BAT_CFG = BSP_ROOT / "bsp/peripherals/battery-hdi/configs/sys_prod_battery_config.json"
CONSUMERIR_CFG = BSP_ROOT / "bsp/peripherals/consumerir-dual/consumerir_host.cfg"

Q0A_SCRIPTS = [
    BSP_ROOT / "bsp/peripherals/haptics-cs40l26/apply_cs40l26_calibration.sh",
    BSP_ROOT / "bsp/perf-standby/scripts/clear_misc_bcb_safely.sh",
    BSP_ROOT / "bsp/perf-standby/scripts/dijun_ak3_boot_guard.sh",
    BSP_ROOT / "bsp/perf-standby/scripts/fix_dijun_torch_coldboot.sh",
    BSP_ROOT / "bsp/perf-standby/scripts/dijun_rtc0_alarm_s2idle_setup.sh",
    BSP_ROOT / "bsp/perf-standby/scripts/dijun_opt4_v331_tune_ae.sh",
    BSP_ROOT / "bsp/fs-v2/scripts/dijun_readahead_stage.sh",
    BSP_ROOT / "bsp/perf-standby/scripts/dijun_zram_lz4p_setup.sh",
    BSP_ROOT / "bsp/perf-standby/scripts/dijun_early_hw_once.sh",
]


def _make_minimal_sealed_tree(root: Path) -> Path:
    """Create a self-contained minimal staging tree passing R1..R8."""
    (root / "vendor_b/etc/init").mkdir(parents=True, exist_ok=True)
    (root / "vendor_b/etc/param").mkdir(parents=True, exist_ok=True)
    (root / "vendor_b/etc/selinux").mkdir(parents=True, exist_ok=True)
    (root / "vendor_b/etc/battery").mkdir(parents=True, exist_ok=True)
    (root / "vendor_b/bin").mkdir(parents=True, exist_ok=True)
    (root / "sys_prod_b/etc/battery").mkdir(parents=True, exist_ok=True)
    (root / "system_b/system/etc/param").mkdir(parents=True, exist_ok=True)
    (root / "system_b/system/etc/battery").mkdir(parents=True, exist_ok=True)

    # R4: dijun_core.para with selinux_phase=2
    (root / "vendor_b/etc/param/dijun_core.para").write_text(
        "persist.dijun.selinux_phase=2\n", encoding="utf-8"
    )
    # R3: clean hw_defaults.para (zero developermode=true)
    (root / "system_b/system/etc/param/hw_defaults.para").write_text(
        "const.product.brand=Xiaomi\n", encoding="utf-8"
    )
    # R7: minimal CIL declaring dijun_userauth_data_file + Q0-A 2 rules
    cil_txt = "(type dijun_userauth_data_file)\n" + Q0A_MIN_CIL.read_text(encoding="utf-8")
    (root / "vendor_b/etc/selinux/vendor_common.cil").write_text(cil_txt, encoding="utf-8")

    # R6: clean consumerir_host.cfg + chipset_init service invoking all 9 Q0-A scripts
    shutil.copy2(CONSUMERIR_CFG, root / "vendor_b/etc/init/consumerir_host.cfg")
    svcs = []
    for sp in Q0A_SCRIPTS:
        shutil.copy2(sp, root / "vendor_b/bin" / sp.name)
        svcs.append({
            "name": f"svc_{sp.stem}",
            "path": ["/system/bin/sh", f"/vendor/bin/{sp.name}"],
            "uid": "root",
            "secon": "u:r:chipset_init:s0",
        })
    (root / "vendor_b/etc/init/init.dijun.test_gate_l.cfg").write_text(
        json.dumps({"services": svcs}, indent=2) + "\n", encoding="utf-8"
    )

    # R8: fused safe sys_prod + vendor battery configs + untouched stock system_b (680) fallback
    bat_txt = FUSED_BAT_CFG.read_text(encoding="utf-8")
    (root / "sys_prod_b/etc/battery/battery_config.json").write_text(bat_txt, encoding="utf-8")
    (root / "vendor_b/etc/battery/battery_config.json").write_text(bat_txt, encoding="utf-8")
    (root / "system_b/system/etc/battery/battery_config.json").write_text(
        json.dumps({"temperature": {"high": 680, "low": -500}}, indent=2) + "\n",
        encoding="utf-8",
    )
    return root


class TestMod12RetailSealGateR6R7R8(unittest.TestCase):
    def setUp(self) -> None:
        base_parent = Path(os.environ.get("DIJUN_TEST_TMPDIR", str(Path.home() / ".cache/paeonia-tmp")))
        base_parent.mkdir(parents=True, exist_ok=True)
        self.td = Path(tempfile.mkdtemp(dir=base_parent, prefix="gate_r678_"))

    def tearDown(self) -> None:
        if self.td.exists():
            shutil.rmtree(self.td, ignore_errors=True)

    def _new_clean(self, name: str) -> Path:
        return _make_minimal_sealed_tree(self.td / name)

    def test_01_clean_baseline_all_9_scripts_r6_r7_r8_pass(self) -> None:
        root = self._new_clean("clean")
        rep = gate.scan_staging_tree(root)
        self.assertEqual(rep["schema_version"], "mod12p3-retail-seal-gate-v3")
        self.assertTrue(rep["gate_pass"], f"Expected clean baseline PASS, got: {rep['violations']}")
        self.assertEqual(rep["violation_count"], 0)
        self.assertEqual(rep["stats"]["chipset_init_scripts_scanned"], 9)
        self.assertEqual(rep["stats"]["battery_configs_scanned"], 2)

    def test_02_r6_bare_symlink_applet_caught(self) -> None:
        root = self._new_clean("r6_bare")
        (root / "vendor_b/bin/dijun_ak3_boot_guard.sh").write_text(
            "#!/system/bin/sh\nmkdir -p /data/unencrypted/kernel-lkg\nprintf 'ok\\n'\n",
            encoding="utf-8",
        )
        rep = gate.scan_staging_tree(root)
        self.assertFalse(rep["gate_pass"])
        self.assertGreaterEqual(rep["violations_by_rule"].get("R6_CHIPSET_INIT_BARE_SYMLINK_CMD", 0), 2)

    def test_03_r6_absolute_symlink_and_command_bypass_caught(self) -> None:
        root = self._new_clean("r6_abs_cmd")
        (root / "vendor_b/bin/dijun_zram_lz4p_setup.sh").write_text(
            "#!/system/bin/sh\n/system/bin/dd if=/dev/zero of=/dev/null bs=1 count=1\ncommand rm -f /data/vendor/x\n",
            encoding="utf-8",
        )
        rep = gate.scan_staging_tree(root)
        self.assertFalse(rep["gate_pass"])
        self.assertGreaterEqual(rep["violations_by_rule"].get("R6_CHIPSET_INIT_BARE_SYMLINK_CMD", 0), 2)

    def test_04_r6_fake_tb_wrapper_without_toybox_caught(self) -> None:
        root = self._new_clean("r6_fake_tb")
        (root / "vendor_b/bin/dijun_readahead_stage.sh").write_text(
            "#!/system/bin/sh\n_tb() {\n  \"$@\"\n}\nmkdir -p /data/vendor/x\n",
            encoding="utf-8",
        )
        rep = gate.scan_staging_tree(root)
        self.assertFalse(rep["gate_pass"])
        self.assertIn("R6_CHIPSET_INIT_BARE_SYMLINK_CMD", rep["violations_by_rule"])

    def test_05_r6_restorecon_bare_abs_var_and_via_tb_all_caught(self) -> None:
        root = self._new_clean("r6_restorecon")
        (root / "vendor_b/bin/fix_dijun_torch_coldboot.sh").write_text(
            "#!/system/bin/sh\n"
            "TB=/system/bin/toybox\n"
            "RESTORECON_BIN=\"restorecon\"\n"
            "\"$RESTORECON_BIN\" /data/service/el1/public/dijun_torch\n"
            "/system/bin/restorecon /data/vendor/dijun\n"
            "\"$TB\" restorecon /data/vendor/dijun\n",
            encoding="utf-8",
        )
        rep = gate.scan_staging_tree(root)
        self.assertFalse(rep["gate_pass"])
        self.assertEqual(rep["violations_by_rule"].get("R6_CHIPSET_INIT_BARE_RESTORECON"), 3)

    def test_06_r6_insmod_in_script_and_consumerir_cfg_caught(self) -> None:
        root = self._new_clean("r6_insmod")
        (root / "vendor_b/bin/fix_dijun_torch_coldboot.sh").write_text(
            "#!/system/bin/sh\ninsmod /vendor_dlkm/lib/modules/foo.ko\n",
            encoding="utf-8",
        )
        (root / "vendor_b/etc/init/consumerir_host.cfg").write_text(
            json.dumps({
                "jobs": [{"name": "early-boot", "cmds": ["insmod /vendor_dlkm/lib/modules/xr_spi_mmio.ko"]}]
            }),
            encoding="utf-8",
        )
        rep = gate.scan_staging_tree(root)
        self.assertFalse(rep["gate_pass"])
        self.assertEqual(rep["violations_by_rule"].get("R6_CHIPSET_INIT_BARE_INSMOD"), 1)
        self.assertEqual(rep["violations_by_rule"].get("R6_CONSUMERIR_CFG_REDUNDANT_INSMOD"), 1)

    def test_07_r6_transitive_callee_script_scanned(self) -> None:
        root = self._new_clean("r6_transitive")
        (root / "vendor_b/bin/dijun_early_hw_once.sh").write_text(
            "#!/system/bin/sh\n/system/bin/sh /vendor/bin/dijun_hidden_child.sh\n",
            encoding="utf-8",
        )
        (root / "vendor_b/bin/dijun_hidden_child.sh").write_text(
            "#!/system/bin/sh\ncat /proc/uptime >/dev/null\n",
            encoding="utf-8",
        )
        rep = gate.scan_staging_tree(root)
        self.assertFalse(rep["gate_pass"])
        self.assertIn("R6_CHIPSET_INIT_BARE_SYMLINK_CMD", rep["violations_by_rule"])
        self.assertTrue(any("dijun_hidden_child.sh" in v["path"] for v in rep["violations"]))

    def test_08_r6_legitimate_run_printf_host_wrapper_passes(self) -> None:
        root = self._new_clean("r6_host_wrapper")
        (root / "vendor_b/bin/dijun_ak3_boot_guard.sh").write_text(
            "#!/system/bin/sh\n"
            "TOYBOX_BIN=\"${DIJUN_TOYBOX_BIN:-/system/bin/toybox}\"\n"
            "run_printf() {\n"
            "    if [ \"$TOYBOX_BIN\" = \"host\" ]; then\n"
            "        printf \"$@\"\n"
            "    else\n"
            "        \"$TOYBOX_BIN\" printf \"$@\"\n"
            "    fi\n"
            "}\n"
            "run_printf 'ok\\n'\n",
            encoding="utf-8",
        )
        rep = gate.scan_staging_tree(root)
        self.assertTrue(rep["gate_pass"], f"Valid host-fallback wrapper false-positived: {rep['violations']}")

    def test_09_r7_cil_missing_userauth_perm_caught(self) -> None:
        root = self._new_clean("r7_missing")
        (root / "vendor_b/etc/selinux/vendor_common.cil").write_text(
            "(type dijun_userauth_data_file)\n"
            "(allow chipset_init_40 dijun_userauth_data_file (dir (getattr open read relabelto setattr)))\n",
            encoding="utf-8",
        )
        rep = gate.scan_staging_tree(root)
        self.assertFalse(rep["gate_pass"])
        self.assertEqual(rep["violations_by_rule"].get("R7_CIL_USERAUTH_CHIPSET_INIT_MISSING"), 1)

    def test_10_r7_cil_overpriv_userauth_file_read_write_caught(self) -> None:
        root = self._new_clean("r7_overpriv")
        cil = (
            "(type dijun_userauth_data_file)\n"
            + Q0A_MIN_CIL.read_text(encoding="utf-8")
            + "\n(allow chipset_init_40 dijun_userauth_data_file (file (read write)))\n"
        )
        (root / "vendor_b/etc/selinux/vendor_common.cil").write_text(cil, encoding="utf-8")
        rep = gate.scan_staging_tree(root)
        self.assertFalse(rep["gate_pass"])
        self.assertEqual(rep["violations_by_rule"].get("R7_CIL_USERAUTH_CHIPSET_INIT_OVERPRIV"), 1)

    def test_11_r8_battery_temp_high_and_low_and_bool_caught(self) -> None:
        base_doc = json.loads(FUSED_BAT_CFG.read_text(encoding="utf-8"))

        # Case A: high=680, low=-500 (exact .130 sys_prod regression)
        r_a = self._new_clean("r8_temp_a")
        doc_a = copy.deepcopy(base_doc)
        doc_a["temperature"] = {"high": 680, "low": -500}
        (r_a / "sys_prod_b/etc/battery/battery_config.json").write_text(json.dumps(doc_a), encoding="utf-8")
        rep_a = gate.scan_staging_tree(r_a)
        self.assertFalse(rep_a["gate_pass"])
        self.assertEqual(rep_a["violations_by_rule"].get("R8_BATTERY_TEMP_HIGH_UNSAFE"), 1)
        self.assertEqual(rep_a["violations_by_rule"].get("R8_BATTERY_TEMP_LOW_UNSAFE"), 1)

        # Case B: boundary high=601, low=-201
        r_b = self._new_clean("r8_temp_b")
        doc_b = copy.deepcopy(base_doc)
        doc_b["temperature"] = {"high": 601, "low": -201}
        (r_b / "sys_prod_b/etc/battery/battery_config.json").write_text(json.dumps(doc_b), encoding="utf-8")
        rep_b = gate.scan_staging_tree(r_b)
        self.assertFalse(rep_b["gate_pass"])
        self.assertIn("R8_BATTERY_TEMP_HIGH_UNSAFE", rep_b["violations_by_rule"])
        self.assertIn("R8_BATTERY_TEMP_LOW_UNSAFE", rep_b["violations_by_rule"])

        # Case C: bool smuggling (True == 1 <= 600 in Python if unchecked!)
        r_c = self._new_clean("r8_temp_bool")
        doc_c = copy.deepcopy(base_doc)
        doc_c["temperature"] = {"high": True, "low": False}
        (r_c / "sys_prod_b/etc/battery/battery_config.json").write_text(json.dumps(doc_c), encoding="utf-8")
        rep_c = gate.scan_staging_tree(r_c)
        self.assertFalse(rep_c["gate_pass"])
        self.assertIn("R8_BATTERY_TEMP_HIGH_UNSAFE", rep_c["violations_by_rule"])
        self.assertIn("R8_BATTERY_TEMP_LOW_UNSAFE", rep_c["violations_by_rule"])

    def test_12_r8_dead_hw_power_uevent_charger_type_and_bad_json_caught(self) -> None:
        base_doc = json.loads(FUSED_BAT_CFG.read_text(encoding="utf-8"))

        r_hw = self._new_clean("r8_hw_power")
        doc_hw = copy.deepcopy(base_doc)
        doc_hw["charger"]["type"]["path"] = "/sys/class/hw_power/power_ui/icon_type"
        doc_hw["uevent"] = {"SUBSYSTEM=hw_power": {"UI_ICON_TYPE=[0-9]": "sendcommonevent"}}
        (r_hw / "sys_prod_b/etc/battery/battery_config.json").write_text(json.dumps(doc_hw), encoding="utf-8")
        rep_hw = gate.scan_staging_tree(r_hw)
        self.assertFalse(rep_hw["gate_pass"])
        self.assertIn("R8_BATTERY_DEAD_HW_POWER_REF", rep_hw["violations_by_rule"])
        self.assertIn("R8_BATTERY_MISSING_POWER_SUPPLY_UEVENT", rep_hw["violations_by_rule"])
        self.assertIn("R8_BATTERY_CHARGER_TYPE_UNSAFE", rep_hw["violations_by_rule"])

        r_bad = self._new_clean("r8_bad_json")
        (r_bad / "vendor_b/etc/battery/battery_config.json").write_text("{not valid json", encoding="utf-8")
        rep_bad = gate.scan_staging_tree(r_bad)
        self.assertFalse(rep_bad["gate_pass"])
        self.assertEqual(rep_bad["violations_by_rule"].get("R8_BATTERY_CONFIG_INVALID_JSON"), 1)

    def test_13_r6_adversarial_parser_evasion_all_caught(self) -> None:
        evasions = [
            ("env_space_restorecon", '#!/system/bin/sh\nMSG="hello world" restorecon /data/x\n', "R6_CHIPSET_INIT_BARE_RESTORECON"),
            ("env_space_rm", '#!/system/bin/sh\nIFS=" " rm -f /data/x\n', "R6_CHIPSET_INIT_BARE_SYMLINK_CMD"),
            ("backslash_split_word", '#!/system/bin/sh\nres\\\ntorecon /data/x\n', "R6_CHIPSET_INIT_BARE_RESTORECON"),
            ("eval_restorecon", '#!/system/bin/sh\neval "restorecon /data/x"\n', "R6_CHIPSET_INIT_BARE_RESTORECON"),
            ("sh_c_rm", '#!/system/bin/sh\n/system/bin/sh -c "rm -f /data/x"\n', "R6_CHIPSET_INIT_BARE_SYMLINK_CMD"),
            ("case_arm_rparen_evasion", '#!/system/bin/sh\ncase "$1" in\n  a)\n    restorecon "/data/a)"\n    rm -f "/data/b)"\n    ;;\nesac\n', "R6_CHIPSET_INIT_BARE_RESTORECON"),
            ("default_var_evasion", '#!/system/bin/sh\nR="${X:-restorecon}"\n"$R" /data/x\n', "R6_CHIPSET_INIT_BARE_RESTORECON"),
            ("host_fn_backdoor", '#!/system/bin/sh\nTB=/system/bin/toybox\nmy_func() {\n  if [ "$mode" = "host" ]; then\n    rm -f /data/x\n  fi\n  "$TB" sync\n}\n', "R6_CHIPSET_INIT_BARE_SYMLINK_CMD"),
            ("tb_guarded_fn_backdoor", '#!/system/bin/sh\nTB=/system/bin/toybox\nmy_func2() {\n  "$TB" sync\n  command printf "sneaky\\n"\n}\n', "R6_CHIPSET_INIT_BARE_SYMLINK_CMD"),
            ("xargs_rm", '#!/system/bin/sh\necho /data/x | /system/bin/toybox xargs rm -f\n', "R6_CHIPSET_INIT_BARE_SYMLINK_CMD"),
        ]
        for label, body, exp_rule in evasions:
            with self.subTest(evasion=label):
                root = self._new_clean(f"ev_{label}")
                (root / "vendor_b/bin/dijun_ak3_boot_guard.sh").write_text(body, encoding="utf-8")
                rep = gate.scan_staging_tree(root)
                self.assertFalse(rep["gate_pass"], f"Evasion {label} bypassed R6 gate!")
                self.assertIn(exp_rule, rep["violations_by_rule"], f"Evasion {label} missed {exp_rule}: {rep['violations']}")

    def test_14_optional_real_s3p8_images_detect_and_clean_after_q0a_overlay(self) -> None:
        s3p8_dir_env = os.environ.get("DIJUN_S3P8_IMAGES_DIR", "")
        if not s3p8_dir_env:
            self.skipTest("Set DIJUN_S3P8_IMAGES_DIR to run real .130 S3.8 before/after gate test")
        s3p8_dir = Path(s3p8_dir_env)
        stage = gate.extract_images_for_scan(s3p8_dir, self.td / "s3p8_ext")
        rep_before = gate.scan_staging_tree(stage)
        self.assertFalse(rep_before["gate_pass"])
        rules_before = rep_before["violations_by_rule"]
        for expected in (
            "R6_CHIPSET_INIT_BARE_SYMLINK_CMD",
            "R6_CHIPSET_INIT_BARE_RESTORECON",
            "R6_CHIPSET_INIT_BARE_INSMOD",
            "R6_CONSUMERIR_CFG_REDUNDANT_INSMOD",
            "R7_CIL_USERAUTH_CHIPSET_INIT_MISSING",
            "R7_BINPOL_USERAUTH_CHIPSET_INIT_MISSING",
            "R8_BATTERY_TEMP_HIGH_UNSAFE",
            "R8_BATTERY_TEMP_LOW_UNSAFE",
            "R8_BATTERY_DEAD_HW_POWER_REF",
            "R8_BATTERY_MISSING_POWER_SUPPLY_UEVENT",
            "R8_BATTERY_CHARGER_TYPE_UNSAFE",
        ):
            self.assertIn(expected, rules_before, f"Real S3.8 scan missed {expected}")
        # Confirm BOTH calibration & torch scripts caught for restorecon
        self.assertGreaterEqual(rules_before["R6_CHIPSET_INIT_BARE_RESTORECON"], 2)

        # Now apply Q0-A fixes onto the unpacked S3.8 staging tree (if patched binary policies provided)
        for p in stage.rglob("*"):
            try:
                p.chmod(0o755 if p.is_dir() else 0o644)
            except OSError:
                pass
        for sp in Q0A_SCRIPTS:
            shutil.copy2(sp, stage / "vendor_b/bin" / sp.name)
        shutil.copy2(CONSUMERIR_CFG, stage / "vendor_b/etc/init/consumerir_host.cfg")
        shutil.copy2(FUSED_BAT_CFG, stage / "sys_prod_b/etc/battery/battery_config.json")
        vc = stage / "vendor_b/etc/selinux/vendor_common.cil"
        vc.write_text(
            vc.read_text(encoding="utf-8").rstrip() + "\n\n" + Q0A_MIN_CIL.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        patched_pol_dir = os.environ.get("DIJUN_Q0A_PATCHED_POL_DIR", "")
        if patched_pol_dir:
            pp = Path(patched_pol_dir)
            pb = stage / "vendor_b/etc/selinux/prebuild_sepolicy"
            shutil.copy2(pp / "policy.31", pb / "policy.31")
            shutil.copy2(pp / "developer_policy", pb / "developer_policy")
            rep_after = gate.scan_staging_tree(stage)
            self.assertTrue(rep_after["gate_pass"], f"Q0-A patched S3.8 tree unexpectedly FAILED: {rep_after['violations'][:10]}")
            self.assertEqual(rep_after["violation_count"], 0)
        else:
            # Even without recompiled binpols, R6 + R7_CIL + R8 must drop to ZERO!
            rep_after = gate.scan_staging_tree(stage)
            rem = {k: v for k, v in rep_after["violations_by_rule"].items() if k != "R7_BINPOL_USERAUTH_CHIPSET_INIT_MISSING"}
            self.assertEqual(rem, {}, f"Unexpected remaining R6/R7_CIL/R8 violations: {rem}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
