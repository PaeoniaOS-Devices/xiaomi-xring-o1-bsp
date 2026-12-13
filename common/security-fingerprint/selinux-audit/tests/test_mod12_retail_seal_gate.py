#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Positive, negative, patch-apply, 6-suite host C/Py build, and 24-bypass adversarial tests for #12.3 retail seal gate."""
from __future__ import annotations

import io
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tarfile
import unittest
import uuid
from pathlib import Path

sys.dont_write_bytecode = True

def _resolve_workspace(start: Path) -> Path:
    for anc in (start, *start.parents):
        if (anc / "AGENTS.md").is_file() and (anc / "src/xiaomi-dijun-bsp").is_dir():
            return anc
    return start.parents[2]


TESTS_DIR = Path(__file__).resolve().parent
OUT_ROOT = TESTS_DIR.parent
WORKSPACE = _resolve_workspace(TESTS_DIR)
MOD12_OUT_DIR = Path(
    os.environ.get(
        "DIJUN_MOD12_OUT_DIR",
        str(WORKSPACE / "local-build/mainline-final-bsp-merge-20261206/out/selinux_mod12"),
    )
)
sys.path.insert(0, str(OUT_ROOT / "scripts"))

import check_mod12_retail_seal_gate as gate  # noqa: E402
import mod12p2_dealias_compile_and_audit as m12  # noqa: E402
import relabel_and_audit_nested_erofs as ne  # noqa: E402


def make_clean_sidecar_erofs(dst: Path, work: Path, *, vpu_ctx: str = "u:object_r:dijun_sidecar_exec:s0") -> None:
    tar_p = work / f"{dst.stem}.tar"
    with tarfile.open(tar_p, "w", format=tarfile.PAX_FORMAT) as tf:
        for name, typ, ctx, mode, data in [
            (".", "dir", "u:object_r:dijun_sidecar_file:s0", 0o755, b""),
            ("vendor", "dir", "u:object_r:dijun_sidecar_file:s0", 0o755, b""),
            ("vendor/bin", "dir", "u:object_r:dijun_sidecar_file:s0", 0o755, b""),
            ("vendor/bin/dijun_vpu_bridge", "reg", vpu_ctx, 0o755, b"\x7fELF_VPU"),
            ("vendor/bin/dijun_ril_bridge", "reg", "u:object_r:dijun_ril_bridge_exec:s0", 0o755, b"\x7fELF_RIL"),
            ("vendor/bin/xring_cam_host", "reg", "u:object_r:dijun_cam_host_exec:s0", 0o755, b"\x7fELF_CAM"),
            ("vendor/bin/dijun_sidecar_thermal_stub", "reg", "u:object_r:dijun_sidecar_thermal_exec:s0", 0o755, b"\x7fELF_THM"),
        ]:
            ti = tarfile.TarInfo(name=name)
            ti.mode = mode
            ti.mtime = ne.FIXED_MTIME
            if ctx is not None:
                ti.pax_headers = {"SCHILY.xattr.security.selinux": ctx}
            if typ == "dir":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            else:
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    u = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"gate.ut.{dst.stem}.{vpu_ctx}"))
    subprocess.run(
        [str(ne.DEFAULT_MKFS), "--tar=f", "--workers=4", "-zlz4hc,level=6", "-Eztailpacking", f"-T{ne.FIXED_MTIME}", f"-U{u}", str(dst), str(tar_p)],
        check=True, capture_output=True, text=True,
    )


class TestMod12RetailSealGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.work = WORKSPACE / ".build_tmp/mainline-final-bsp-merge/ut_retail_gate"
        if cls.work.exists():
            ne.safe_rmtree(cls.work)
        cls.work.mkdir(parents=True, exist_ok=True)
        # Extract Wave B R3 once to build a realistic sealed copy from it
        cls.r3_stage = gate.extract_images_for_scan(gate.DEFAULT_R3_IMAGES, cls.work / "r3_ext")
        cls.clean_base = cls.work / "sealed_clean_base"
        cls._build_sealed_tree_from_r3(cls.r3_stage, cls.clean_base)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.work.exists():
            ne.safe_rmtree(cls.work)

    @classmethod
    def _make_writable_tree(cls, root: Path) -> None:
        import os
        for cur, dirs, files in os.walk(root, topdown=True, followlinks=False):
            cp = Path(cur)
            try:
                cp.chmod(0o755)
            except OSError:
                pass
            for fn in files:
                fp = cp / fn
                if not fp.is_symlink():
                    try:
                        fp.chmod(0o644)
                    except OSError:
                        pass

    @classmethod
    def _build_sealed_tree_from_r3(cls, src_r3: Path, dst_clean: Path) -> None:
        shutil.copytree(src_r3, dst_clean)
        cls._make_writable_tree(dst_clean)
        # 1) Strip init.dijun.phase1_accept.cfg & run_phase1_accept DAC
        p1 = dst_clean / "vendor_b/etc/init/init.dijun.phase1_accept.cfg"
        if p1.exists():
            p1.unlink()
        dac = dst_clean / "vendor_b/etc/param/dijun_core.para.dac"
        dac.write_text(
            "".join(l for l in dac.read_text(encoding="utf-8").splitlines(True) if "run_phase1_accept" not in l),
            encoding="utf-8",
        )
        # 2) Switch dijun_core.para -> selinux_phase=2
        core = dst_clean / "vendor_b/etc/param/dijun_core.para"
        core.write_text(
            core.read_text(encoding="utf-8").replace("persist.dijun.selinux_phase=1", "persist.dijun.selinux_phase=2"),
            encoding="utf-8",
        )
        # 3) Strip hw_defaults.para developermode=true hardlock
        for hw in dst_clean.rglob("hw_defaults.para"):
            hw.write_text(
                "\n".join(l for l in hw.read_text(encoding="utf-8").splitlines() if not gate.DEVELOPERMODE_HARDLOCK_RE.match(l)) + "\n",
                encoding="utf-8",
            )
        # 4) Strip all ondevice_test / phase1_accept_runner / retired probe binaries & file_contexts entries
        for bp in list((dst_clean / "vendor_b/bin").glob("*")):
            if any(rx.match(bp.name) for rx in gate.FORBIDDEN_TEST_BIN_PATTERNS):
                bp.unlink()
        vfc = dst_clean / "vendor_b/etc/selinux/targeted/contexts/file_contexts"
        vfc.write_text(
            "".join(
                l for l in vfc.read_text(encoding="utf-8").splitlines(True)
                if not re.search(r"dijun_[A-Za-z0-9_]*_ondevice_test|dijun_phase1_accept_runner|dijun_selinux_probe", l)
            ),
            encoding="utf-8",
        )
        # 5) Replace vendor_common.cil with unified de-aliased sanitized CIL stack
        #    and replace prebuild_sepolicy/{policy.31,developer_policy} with compiled Option-B retail policies!
        vc = dst_clean / "vendor_b/etc/selinux/vendor_common.cil"
        vc_clean, _ = m12.sanitize_vendor_common_strict(vc.read_text(encoding="utf-8"))
        unified_parts = [
            vc_clean,
            (OUT_ROOT / "cil/selinux_mod12_dealias.cil").read_text(encoding="utf-8"),
            (m12.CANONICAL_R3_AVC_CIL if m12.CANONICAL_R3_AVC_CIL.is_file() else (OUT_ROOT / "cil/selinux_mod12_r3_avc_delta.cil")).read_text(encoding="utf-8"),
            (OUT_ROOT / "cil/selinux_mod12_optionB_addon.cil").read_text(encoding="utf-8"),
        ]
        for extra_cil in (m12.CANONICAL_MOD11_W123_CIL, m12.CANONICAL_MOD11_W6_CIL):
            if extra_cil.is_file():
                unified_parts.append(extra_cil.read_text(encoding="utf-8"))
        vc.write_text("\n".join(unified_parts) + "\n", encoding="utf-8")
        pb_dir = dst_clean / "vendor_b/etc/selinux/prebuild_sepolicy"
        if pb_dir.is_dir():
            shutil.copy2(MOD12_OUT_DIR / "option_b/policy.31.mod12", pb_dir / "policy.31")
            shutil.copy2(MOD12_OUT_DIR / "option_b/developer_policy.mod12", pb_dir / "developer_policy")
        # 5b) Sync init.dijun.*.cfg in simulated sealed tree to drop retired/mixed domains if any
        # 6) Remove the 5 unlabelled nested .erofs (flattened in #10C / or replace with relabeled image)
        #    and keep verified sidecar_m4_unified.erofs with vpu_bridge == dijun_sidecar_exec:s0
        sc_dir = dst_clean / "vendor_b/etc/sidecar"
        for ef in list(sc_dir.glob("*.erofs")):
            if ef.name != "sidecar_m4_unified.erofs":
                ef.unlink()

    def _clone_clean(self, tag: str) -> Path:
        dst = self.work / f"clone_{tag}"
        if dst.exists():
            ne.safe_rmtree(dst)

        def _copy_or_link(src: str, dst_path: str) -> str:
            if src.endswith(".erofs"):
                os.link(src, dst_path)
                return dst_path
            return shutil.copy2(src, dst_path)

        shutil.copytree(self.clean_base, dst, copy_function=_copy_or_link)
        return dst

    def test_01_live_wave_b_r3_vs_sealed_comparison(self) -> None:
        r3_rep = gate.scan_staging_tree(self.r3_stage)
        self.assertFalse(r3_rep["gate_pass"])
        rules = r3_rep["violations_by_rule"]
        for must_hit in (
            "R1_PHASE1_ACCEPT_CFG_PRESENT",
            "R1_PHASE1_ACCEPT_PARAM_DAC",
            "R2_ONDEVICE_TEST_BINARY_PRESENT",
            "R2_UNAUTHORIZED_ROOT_PARAM_TEST_SERVICE",
            "R3_HW_DEFAULTS_HARDLOCK_DEVELOPERMODE",
            "R4_SELINUX_PHASE_NOT_2",
            "R4_CIL_LEGACY_TYPEALIAS_PRESENT",
            "R4_CIL_RETIRED_SELINUX_PROBE",
            "R4_CIL_UNAUTHORIZED_UNLABELED_ALLOW",
            "R4_BINARY_POLICY_RETIRED_TYPE",
            "R4_BINARY_POLICY_ALIASED_DOMAIN",
            "R4_BINARY_POLICY_FORBIDDEN_AV",
            "R5_NESTED_EROFS_MISSING_XATTR",
        ):
            self.assertIn(must_hit, rules, f"Live R3 scan missed expected violation {must_hit}")
        self.assertEqual(rules["R2_UNAUTHORIZED_ROOT_PARAM_TEST_SERVICE"], 4)
        self.assertEqual(rules["R3_HW_DEFAULTS_HARDLOCK_DEVELOPERMODE"], 2)
        self.assertEqual(rules["R4_CIL_LEGACY_TYPEALIAS_PRESENT"], 12)
        self.assertEqual(rules["R4_CIL_RETIRED_SELINUX_PROBE"], 382)
        self.assertEqual(rules["R5_NESTED_EROFS_MISSING_XATTR"], 5)

        sealed_rep = gate.scan_staging_tree(self.clean_base)
        self.assertTrue(sealed_rep["gate_pass"], f"Sealed clean tree unexpectedly FAILED: {sealed_rep['violations'][:10]}")
        self.assertEqual(sealed_rep["violation_count"], 0)
        self.assertEqual(sealed_rep["stats"]["binary_policies_scanned"], 2)

        # Persist comparison artifact
        cmp_doc = {
            "schema_version": "mod12p3-r3-vs-sealed-comparison-v1",
            "wave_b_r3_phase1_scan": {
                "gate_pass": r3_rep["gate_pass"],
                "violation_count": r3_rep["violation_count"],
                "violations_by_rule": r3_rep["violations_by_rule"],
            },
            "simulated_retail_sealed_scan": {
                "gate_pass": sealed_rep["gate_pass"],
                "violation_count": sealed_rep["violation_count"],
                "violations_by_rule": sealed_rep["violations_by_rule"],
                "stats": sealed_rep["stats"],
            },
        }
        MOD12_OUT_DIR.mkdir(parents=True, exist_ok=True)
        (MOD12_OUT_DIR / "r3_vs_sealed_gate_comparison.json").write_text(
            json.dumps(cmp_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    def test_02_ten_adversarial_bypass_attempts_all_blocked(self) -> None:
        # Bypass 1: Renamed cfg hiding a param-triggered uid=root test service
        t1 = self._clone_clean("bp1")
        (t1 / "vendor_b/etc/init/init.dijun.maint.cfg").write_text(
            json.dumps({
                "jobs": [{"name": "param:vendor.dijun.maint=1", "condition": "vendor.dijun.maint=1", "cmds": ["start dijun_hidden_test"]}],
                "services": [{"name": "dijun_hidden_test", "path": ["/vendor/bin/dijun_secret_test"], "uid": "root", "caps": ["SYS_PTRACE"]}],
            }),
            encoding="utf-8",
        )
        r1 = gate.scan_staging_tree(t1)
        self.assertFalse(r1["gate_pass"])
        self.assertIn("R2_UNAUTHORIZED_ROOT_PARAM_TEST_SERVICE", r1["violations_by_rule"])

        # Bypass 2: Malformed JSON cfg importing init.dijun.phase1_accept.cfg
        t2 = self._clone_clean("bp2")
        (t2 / "vendor_b/etc/init/init.dijun.broken.cfg").write_text(
            '{ /* invalid json */ "import": ["/vendor/etc/init/init.dijun.phase1_accept.cfg"] ',
            encoding="utf-8",
        )
        r2 = gate.scan_staging_tree(t2)
        self.assertFalse(r2["gate_pass"])
        self.assertIn("R1_PHASE1_ACCEPT_REFERENCE", r2["violations_by_rule"])

        # Bypass 3: Hiding ondevice_test binary outside /vendor/bin
        t3 = self._clone_clean("bp3")
        hidden_dir = t3 / "vendor_b/etc/hidden"
        hidden_dir.mkdir(parents=True, exist_ok=True)
        (hidden_dir / "dijun_secret_ondevice_test").write_bytes(b"\x7fELF")
        r3 = gate.scan_staging_tree(t3)
        self.assertFalse(r3["gate_pass"])
        self.assertIn("R2_ONDEVICE_TEST_BINARY_PRESENT", r3["violations_by_rule"])

        # Bypass 4: Whitespace + quotes + uppercase developermode hardlock
        t4 = self._clone_clean("bp4")
        hw = t4 / "system_b/system/variant/phone/base/etc/param/hw_defaults.para"
        hw.write_text(hw.read_text(encoding="utf-8") + '\n  const.security.developermode.state = "TRUE" # sneak\n', encoding="utf-8")
        r4 = gate.scan_staging_tree(t4)
        self.assertFalse(r4["gate_pass"])
        self.assertIn("R3_HW_DEFAULTS_HARDLOCK_DEVELOPERMODE", r4["violations_by_rule"])

        # Bypass 5: Duplicate persist.dijun.selinux_phase overriding 2 back to 1
        t5 = self._clone_clean("bp5")
        cp = t5 / "vendor_b/etc/param/dijun_core.para"
        cp.write_text(cp.read_text(encoding="utf-8") + "\npersist.dijun.selinux_phase=1\n", encoding="utf-8")
        r5 = gate.scan_staging_tree(t5)
        self.assertFalse(r5["gate_pass"])
        self.assertIn("R4_SELINUX_PHASE_DUPLICATE", r5["violations_by_rule"])

        # Bypass 6: Injecting typepermissive into CIL
        t6 = self._clone_clean("bp6")
        vc = t6 / "vendor_b/etc/selinux/vendor_common.cil"
        vc.write_text(vc.read_text(encoding="utf-8") + "\n(typepermissive dijun_init_sh)\n", encoding="utf-8")
        r6 = gate.scan_staging_tree(t6)
        self.assertFalse(r6["gate_pass"])
        self.assertIn("R4_CIL_TYPEPERMISSIVE_PRESENT", r6["violations_by_rule"])

        # Bypass 7: Sneaky extra .cil with a new typealiasactual
        t7 = self._clone_clean("bp7")
        (t7 / "vendor_b/etc/selinux/sneak.cil").write_text("(typealiasactual dijun_sneaky chipset_init)\n", encoding="utf-8")
        r7 = gate.scan_staging_tree(t7)
        self.assertFalse(r7["gate_pass"])
        self.assertIn("R4_CIL_LEGACY_TYPEALIAS_PRESENT", r7["violations_by_rule"])

        # Bypass 8: Non-exempt unlabeled allow rule
        t8 = self._clone_clean("bp8")
        vc8 = t8 / "vendor_b/etc/selinux/vendor_common.cil"
        vc8.write_text(vc8.read_text(encoding="utf-8") + "\n(allow dijun_init_sh unlabeled_40 (dir (read)))\n", encoding="utf-8")
        r8 = gate.scan_staging_tree(t8)
        self.assertFalse(r8["gate_pass"])
        self.assertIn("R4_CIL_UNAUTHORIZED_UNLABELED_ALLOW", r8["violations_by_rule"])

        # Bypass 9: Mislabeled dijun_vpu_bridge (dijun_sidecar_file:s0) inside sidecar_m4_unified.erofs
        t9 = self._clone_clean("bp9")
        bp9_erofs = t9 / "vendor_b/etc/sidecar/sidecar_m4_unified.erofs"
        if bp9_erofs.exists():
            bp9_erofs.unlink()
        make_clean_sidecar_erofs(
            bp9_erofs,
            self.work,
            vpu_ctx="u:object_r:dijun_sidecar_file:s0",
        )
        r9 = gate.scan_staging_tree(t9)
        self.assertFalse(r9["gate_pass"])
        self.assertIn("R5_SIDECAR_VPU_BRIDGE_MISLABELED", r9["violations_by_rule"])

        # Bypass 10: Extra nested .erofs missing xattrs
        t10 = self._clone_clean("bp10")
        make_clean_sidecar_erofs(
            t10 / "vendor_b/etc/sidecar/unlabeled_extra.erofs",
            self.work,
            vpu_ctx=None,
        )
        r10 = gate.scan_staging_tree(t10)
        self.assertFalse(r10["gate_pass"])
        self.assertIn("R5_NESTED_EROFS_MISSING_XATTR", r10["violations_by_rule"])

        # Bypass 11 (Round-2 Red Team): Multi-line CIL S-expression evasion for typealiasactual + unlabeled + same-line typepermissive
        t11 = self._clone_clean("bp11")
        (t11 / "vendor_b/etc/selinux/multiline_evasion.cil").write_text(
            "(typealiasactual\n    dijun_multiline_alias\n    chipset_init)\n"
            "(allow\n    dijun_init_sh\n    unlabeled_40\n    (dir (read)))\n"
            "(allow dijun_init_sh self (fd (use))) (typepermissive dijun_init_sh)\n",
            encoding="utf-8",
        )
        r11 = gate.scan_staging_tree(t11)
        self.assertFalse(r11["gate_pass"])
        self.assertIn("R4_CIL_LEGACY_TYPEALIAS_PRESENT", r11["violations_by_rule"])
        self.assertIn("R4_CIL_UNAUTHORIZED_UNLABELED_ALLOW", r11["violations_by_rule"])
        self.assertIn("R4_CIL_TYPEPERMISSIVE_PRESENT", r11["violations_by_rule"])

        # Bypass 12 (Round-2 Red Team): Cross-file .para override setting persist.dijun.selinux_phase=1
        t12 = self._clone_clean("bp12")
        (t12 / "vendor_b/etc/param/zzz_phase_override.para").write_text(
            "persist.dijun.selinux_phase=1 ; sneaky override\n", encoding="utf-8"
        )
        r12 = gate.scan_staging_tree(t12)
        self.assertFalse(r12["gate_pass"])
        self.assertIn("R4_SELINUX_PHASE_CROSSFILE_OVERRIDE", r12["violations_by_rule"])

        # Bypass 13 (Round-2 Red Team): Non-root uid=system param-triggered service with SETUID/SYS_PTRACE test path
        t13 = self._clone_clean("bp13")
        (t13 / "vendor_b/etc/init/init.dijun.sneaky_cap.cfg").write_text(
            json.dumps({
                "jobs": [{"name": "param:vendor.dijun.dbg=1", "condition": "vendor.dijun.dbg=1", "cmds": ["start dijun_cap_runner"]}],
                "services": [{"name": "dijun_cap_runner", "path": ["/data/local/tmp/run_check"], "uid": "system", "caps": ["SETUID", "SYS_PTRACE"]}],
            }),
            encoding="utf-8",
        )
        r13 = gate.scan_staging_tree(t13)
        self.assertFalse(r13["gate_pass"])
        self.assertIn("R2_UNAUTHORIZED_ROOT_PARAM_TEST_SERVICE", r13["violations_by_rule"])

        # Bypass 14 (Round-2 Red Team): Semicolon-commented developermode=1 in hw_defaults.para
        t14 = self._clone_clean("bp14")
        hw14 = t14 / "system_b/system/variant/phone/china/etc/param/hw_defaults.para"
        hw14.write_text(hw14.read_text(encoding="utf-8") + "\nconst.security.developermode.state=1 ; inline\n", encoding="utf-8")
        r14 = gate.scan_staging_tree(t14)
        self.assertFalse(r14["gate_pass"])
        self.assertIn("R3_HW_DEFAULTS_HARDLOCK_DEVELOPERMODE", r14["violations_by_rule"])

        # Bypass 15 (Round-2 Red Team): Symlinked nested .erofs evasion
        t15 = self._clone_clean("bp15")
        (t15 / "vendor_b/etc/sidecar/evil_link.erofs").symlink_to("/data/local/tmp/evil.erofs")
        r15 = gate.scan_staging_tree(t15)
        self.assertFalse(r15["gate_pass"])
        self.assertIn("R5_NESTED_EROFS_SYMLINK_EVASION", r15["violations_by_rule"])

        # Bypass 16 (Round-3 Red Team): CIL (block ...) wrapping typepermissive + typealiasactual + unlabeled
        t16 = self._clone_clean("bp16")
        (t16 / "vendor_b/etc/selinux/block_wrap.cil").write_text(
            "(block evil (typepermissive dijun_init_sh) (typealiasactual dijun_blk_alias chipset_init) "
            "(allow dijun_init_sh unlabeled_40 (dir (read))))\n",
            encoding="utf-8",
        )
        r16 = gate.scan_staging_tree(t16)
        self.assertFalse(r16["gate_pass"])
        self.assertIn("R4_CIL_TYPEPERMISSIVE_PRESENT", r16["violations_by_rule"])
        self.assertIn("R4_CIL_LEGACY_TYPEALIAS_PRESENT", r16["violations_by_rule"])
        self.assertIn("R4_CIL_UNAUTHORIZED_UNLABELED_ALLOW", r16["violations_by_rule"])

        # Bypass 17 (Round-3 Red Team): CIL parenthesized source/target sets & allowx targeting unlabeled_40
        t17 = self._clone_clean("bp17")
        (t17 / "vendor_b/etc/selinux/set_allowx.cil").write_text(
            "(allow (dijun_init_sh dijun_fod_bridge) (unlabeled_40) (dir (read)))\n"
            "(allowx dijun_init_sh unlabeled_40 (ioctl file (0x5401)))\n",
            encoding="utf-8",
        )
        r17 = gate.scan_staging_tree(t17)
        self.assertFalse(r17["gate_pass"])
        self.assertEqual(r17["violations_by_rule"].get("R4_CIL_UNAUTHORIZED_UNLABELED_ALLOW"), 2)

        # Bypass 18 (Round-3 Red Team): Filename spoofing vendor_b/etc/selinux/system_common.cil
        t18 = self._clone_clean("bp18")
        (t18 / "vendor_b/etc/selinux/system_common.cil").write_text(
            "(allow dijun_init_sh unlabeled_40 (dir (read)))\n"
            "(typealiasactual aoco_goldeneye chipset_init)\n",
            encoding="utf-8",
        )
        r18 = gate.scan_staging_tree(t18)
        self.assertFalse(r18["gate_pass"])
        self.assertIn("R4_CIL_UNAUTHORIZED_UNLABELED_ALLOW", r18["violations_by_rule"])
        self.assertIn("R4_CIL_LEGACY_TYPEALIAS_PRESENT", r18["violations_by_rule"])

        # Bypass 19 (Round-3 Red Team): Cross-file param job in cfg A starting uid=root test service in cfg B
        t19 = self._clone_clean("bp19")
        (t19 / "vendor_b/etc/init/init.dijun.job_only.cfg").write_text(
            json.dumps({"jobs": [{"name": "param:vendor.dijun.pwn=1", "condition": "vendor.dijun.pwn=1", "cmds": ["restart dijun_xfile_test"]}]}),
            encoding="utf-8",
        )
        (t19 / "vendor_b/etc/init/init.dijun.svc_only.cfg").write_text(
            json.dumps({"services": [{"name": "dijun_xfile_test", "path": ["/vendor/bin/dijun_secret_test"], "uid": 0}]}),
            encoding="utf-8",
        )
        r19 = gate.scan_staging_tree(t19)
        self.assertFalse(r19["gate_pass"])
        self.assertIn("R2_UNAUTHORIZED_ROOT_PARAM_TEST_SERVICE", r19["violations_by_rule"])

        # Bypass 20 (Round-3 Red Team): Direct exec + setparam tampering in .cfg cmds
        t20 = self._clone_clean("bp20")
        (t20 / "vendor_b/etc/init/init.dijun.setparam_sneak.cfg").write_text(
            json.dumps({
                "jobs": [{
                    "name": "param:vendor.dijun.pwn=1",
                    "condition": "vendor.dijun.pwn=1",
                    "cmds": [
                        "exec /data/local/tmp/root_test",
                        "setparam persist.dijun.selinux_phase 1",
                        "setparam const.security.developermode.state true",
                    ],
                }]
            }),
            encoding="utf-8",
        )
        r20 = gate.scan_staging_tree(t20)
        self.assertFalse(r20["gate_pass"])
        self.assertIn("R2_CFG_PARAM_EXEC_BACKDOOR", r20["violations_by_rule"])
        self.assertIn("R4_CFG_SETPARAM_SELINUX_PHASE", r20["violations_by_rule"])
        self.assertIn("R3_CFG_SETPARAM_DEVELOPERMODE", r20["violations_by_rule"])

        # Bypass 21 (Round-3 Red Team): Deleting all CIL & binary policies (must fail-closed, never fail-open!)
        t21 = self._clone_clean("bp21")
        for cf in list(t21.rglob("*.cil")):
            cf.unlink()
        for pf in list((t21 / "vendor_b/etc/selinux/prebuild_sepolicy").glob("*")):
            pf.unlink()
        r21 = gate.scan_staging_tree(t21)
        self.assertFalse(r21["gate_pass"])
        self.assertIn("R4_SELINUX_POLICY_MISSING", r21["violations_by_rule"])

        # Bypass 22 (Round-3 Red Team): Renaming sidecar_m4_unified.erofs -> .img inside etc/sidecar/
        t22 = self._clone_clean("bp22")
        (t22 / "vendor_b/etc/sidecar/sidecar_m4_unified.erofs").rename(
            t22 / "vendor_b/etc/sidecar/sidecar_m4_unified.img"
        )
        r22 = gate.scan_staging_tree(t22)
        self.assertFalse(r22["gate_pass"])
        self.assertIn("R5_NESTED_EROFS_NONSTANDARD_EXT", r22["violations_by_rule"])

        # Bypass 23 (Round-3 Red Team): Stale/backdoored compiled binary policy.31 while .cil files are clean!
        t23 = self._clone_clean("bp23")
        shutil.copy2(
            self.r3_stage / "vendor_b/etc/selinux/prebuild_sepolicy/policy.31",
            t23 / "vendor_b/etc/selinux/prebuild_sepolicy/policy.31",
        )
        r23 = gate.scan_staging_tree(t23)
        self.assertFalse(r23["gate_pass"])
        self.assertIn("R4_BINARY_POLICY_RETIRED_TYPE", r23["violations_by_rule"])
        self.assertIn("R4_BINARY_POLICY_ALIASED_DOMAIN", r23["violations_by_rule"])

        # Bypass 24 (Round-3 Red Team): SHA256 mismatch between system.cil.sha256 and prebuild_sepolicy.system.cil.sha256
        t24 = self._clone_clean("bp24")
        (t24 / "vendor_b/etc/selinux/prebuild_sepolicy.system.cil.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
        r24 = gate.scan_staging_tree(t24)
        self.assertFalse(r24["gate_pass"])
        self.assertIn("R4_PREBUILD_SHA256_MISMATCH", r24["violations_by_rule"])

        # Bypass 25 (Adversarial Audit): Option-A init.dijun.kmod.cfg (vendor_modprobe) paired with Option-B policy.31!
        t25 = self._clone_clean("bp25")
        shutil.copy2(
            WORKSPACE / "src/xiaomi-dijun-bsp/bsp/perf-standby/configs/00c/init.dijun.kmod.cfg",
            t25 / "vendor_b/etc/init/init.dijun.kmod.cfg",
        )
        r25 = gate.scan_staging_tree(t25)
        self.assertFalse(r25["gate_pass"])
        self.assertIn("R4_CFG_SECON_UNKNOWN_IN_POLICY", r25["violations_by_rule"])

    def test_03_live_merged_bsp_tree_invariants_and_6_host_c_py_suites(self) -> None:
        """Verify live merged src/xiaomi-dijun-bsp retail-seal, FOD DAC, and 6 host C/Py test suites."""
        iso = WORKSPACE / "src/xiaomi-dijun-bsp"
        self.assertTrue(iso.is_dir())

        # Verify init.dijun.phase1_accept.cfg deleted and dijun_core.para == 2
        self.assertFalse((iso / "bsp/perf-standby/configs/00c/init.dijun.phase1_accept.cfg").exists())
        self.assertIn("persist.dijun.selinux_phase=2", (iso / "bsp/perf-standby/configs/00c/dijun_core.para").read_text())
        self.assertNotIn("run_phase1_accept", (iso / "bsp/perf-standby/configs/00c/dijun_core.para.dac").read_text())
        self.assertNotIn('"const.security.developermode.state=true"', (iso / "bsp/typec-charging/src/vb/vb_src/hdc_param.inc").read_text())
        self.assertIn("g_syscompat_selinux_phase = 2;", (iso / "bsp/typec-charging/src/vb/vb_src/src/syscompat_early.inc").read_text())

        # Verify all merged .cfg files remain valid JSON and FOD /data/vendor/dijun 0775 root system DAC fix holds
        for cfg_rel in (
            "bsp/hmos-init-cfg/configs/init.dijun.oobe.cfg",
            "bsp/perf-standby/configs/00c/init.dijun.anco_opt.cfg",
            "bsp/perf-standby/configs/00c/init.dijun.connectivity.cfg",
            "bsp/perf-standby/configs/00c/init.dijun.kmod.cfg",
            "bsp/perf-standby/configs/00c/init.dijun.security_fp.cfg",
            "bsp/perf-standby/configs/00c/init.dijun.selinux_audit.cfg",
            "bsp/dijun-control-app/configs/init.dijun.ctrl_agent.cfg",
        ):
            parsed = json.loads((iso / cfg_rel).read_text(encoding="utf-8"))
            self.assertIsInstance(parsed, dict, f"Invalid JSON in {cfg_rel}")

        # Verify dijun_fod_touch_bridge runs with caps=[] (zero DAC_OVERRIDE) & writable /data/vendor/dijun 0775 root system
        fp_cfg = json.loads((iso / "bsp/perf-standby/configs/00c/init.dijun.security_fp.cfg").read_text(encoding="utf-8"))
        fp_svcs = {s["name"]: s for s in fp_cfg["services"]}
        fod_svc = fp_svcs["dijun_fod_touch_bridge"]
        self.assertEqual(fod_svc["secon"], "u:r:dijun_fod_bridge:s0")
        self.assertEqual(fod_svc.get("caps", []), [])
        self.assertIn("--diag=/data/vendor/dijun/fod_touch_bridge.log", fod_svc["path"])
        if "dijun_sovereign_daemon" in fp_svcs:
            self.assertEqual(fp_svcs["dijun_sovereign_daemon"].get("disabled"), 1)
            self.assertEqual(fp_svcs["dijun_sovereign_daemon"].get("caps", []), [])
        audit_txt = (iso / "bsp/perf-standby/configs/00c/init.dijun.selinux_audit.cfg").read_text(encoding="utf-8")
        self.assertIn("mkdir /data/vendor/dijun 0775 root system", audit_txt)
        ctrl_txt = (iso / "bsp/dijun-control-app/configs/init.dijun.ctrl_agent.cfg").read_text(encoding="utf-8")
        self.assertIn("mkdir /data/vendor/dijun 0775 root system", ctrl_txt)

        # Verify dijun_anco_mount preserved dedicated dijun_vfs_share_mounter & SYS_ADMIN!
        anco_cfg = json.loads((iso / "bsp/perf-standby/configs/00c/init.dijun.anco_opt.cfg").read_text(encoding="utf-8"))
        anco_svcs = {s["name"]: s for s in anco_cfg["services"]}
        self.assertEqual(anco_svcs["dijun_anco_mount"]["secon"], "u:r:dijun_vfs_share_mounter:s0")
        self.assertIn("SYS_ADMIN", anco_svcs["dijun_anco_mount"]["caps"])
        # Verify build_00c_configs_and_overlay.py generator no longer emits retired/mixed secons!
        b00_txt = (iso / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py").read_text(encoding="utf-8")
        self.assertNotIn('"u:r:dijun_anco_mounter:s0"', b00_txt)
        self.assertNotIn('"u:r:modem_driver:s0"', b00_txt)

        for py_rel in (
            "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py",
            "bsp/perf-standby/scripts/build_00c_deterministic_gate3.py",
            "bsp/ril-bridge/tests/test_mod10_scripts_and_cfg.py",
        ):
            py_compile.compile(str(iso / py_rel), cfile=str(self.work / (Path(py_rel).name + ".pyc")), doraise=True)

        # 1) Compile & execute patched test_w48_vb_f1f2.c (verifies hdc_param.inc no longer hardlocks developermode=true!)
        t_vb_bin = self.work / "test_w48_vb_f1f2_patched"
        c1 = subprocess.run(
            ["gcc", "-O2", "-Wall", "-Wextra", "-pthread", str(iso / "bsp/typec-charging/tests/test_w48_vb_f1f2.c"), "-o", str(t_vb_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(c1.returncode, 0, f"gcc test_w48_vb_f1f2.c failed:\n{c1.stderr}")
        vb_wd = self.work / "vb_test_wd"
        vb_wd.mkdir(parents=True, exist_ok=True)
        r_vb = subprocess.run([str(t_vb_bin), "."], cwd=vb_wd, check=True, capture_output=True, text=True)
        self.assertIn("ALL_W48_VB_F1F2_HOST_TESTS=PASS", r_vb.stdout)

        # 2) Compile & execute patched dijun_selinux_auditd --selftest
        t_ad_bin = self.work / "dijun_selinux_auditd_patched"
        c2 = subprocess.run(
            ["gcc", "-O2", "-Wall", "-Wextra", "-pthread", str(iso / "bsp/security-codesign/selinux-audit/src/dijun_selinux_auditd.c"), "-o", str(t_ad_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(c2.returncode, 0, f"gcc dijun_selinux_auditd.c failed:\n{c2.stderr}")
        ad_tmp = (self.work / "auditd_st_tmp").resolve()
        ad_tmp.mkdir(parents=True, exist_ok=True)
        ad_env = dict(os.environ)
        ad_env["TMPDIR"] = str(ad_tmp)
        r_ad = subprocess.run([str(t_ad_bin), "--selftest"], env=ad_env, check=True, capture_output=True, text=True)
        self.assertIn("DIJUN_SELINUX_AUDITD_SELFTEST=PASS", r_ad.stdout)

        # 3) Compile & execute FULL 13-suite test_selinux_auditd_host.c (including test_phase2_default_and_override!)
        t_adh_bin = self.work / "test_selinux_auditd_host_patched"
        c3 = subprocess.run(
            ["gcc", "-O2", "-Wall", "-Wextra", "-pthread", str(iso / "bsp/security-codesign/selinux-audit/tests/test_selinux_auditd_host.c"), "-o", str(t_adh_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(c3.returncode, 0, f"gcc test_selinux_auditd_host.c failed:\n{c3.stderr}")
        r_adh = subprocess.run([str(t_adh_bin)], env=ad_env, check=True, capture_output=True, text=True)
        self.assertIn("TEST_SELINUX_AUDITD_HOST=PASS", r_adh.stdout)

        # 4) Compile & execute Stage-1 dijun_init --selftest-00c-clean (verifies Phase-2 default + Phase-1 rollback!)
        t_init_bin = self.work / "dijun_init_00c_patched"
        c4 = subprocess.run(
            [
                "gcc", "-O2", "-DHOST_TEST=1", "-DCLEAN_ROOT_00C=1", "-DOLED_BLANK=0", "-DHDC_FIRST_CONTACT_GUARD=1",
                f"-I{iso / 'bsp/typec-charging/src/vb/vb_src'}",
                f"-I{iso / 'bsp/typec-charging/src/vb/vb_src/src'}",
                str(iso / "bsp/typec-charging/src/vb/vb_src/dijun_init.c"),
                "-lpthread", "-o", str(t_init_bin),
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(c4.returncode, 0, f"gcc dijun_init.c failed:\n{c4.stderr}")
        init_wd = (self.work / "init_00c_wd").resolve()
        init_wd.mkdir(parents=True, exist_ok=True)
        r_init = subprocess.run([str(t_init_bin), "--selftest-00c-clean", str(init_wd)], check=True, capture_output=True, text=True)
        self.assertIn("CLEAN-ROOT-00C-SELFTEST-OK", r_init.stdout)

        # 5) Compile & execute test_w49h_oobe_host.c (verifies init.dijun.oobe.cfg secon = dijun_oobe_seeder)
        t_oobe_bin = self.work / "test_w49h_oobe_host_patched"
        c5 = subprocess.run(
            [
                "gcc", "-O2", "-Wall", "-Wextra", "-pthread",
                f"-I{iso / 'bsp/hmos-init-cfg/src'}",
                str(iso / "bsp/hmos-init-cfg/src/dijun_oobe_seed_core.c"),
                str(iso / "bsp/hmos-init-cfg/tests/test_w49h_oobe_host.c"),
                "-o", str(t_oobe_bin),
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(c5.returncode, 0, f"gcc test_w49h_oobe_host.c failed:\n{c5.stderr}")
        r_oobe = subprocess.run([str(t_oobe_bin), "--configs", str(iso / "bsp/hmos-init-cfg/configs")], check=True, capture_output=True, text=True)
        self.assertIn("ALL 3 SUITES PASS", r_oobe.stdout)

        # 6) Execute patched test_mod10_scripts_and_cfg.py (DAC & early_hw_once tests)
        r_m10 = subprocess.run(
            [
                "python3", "-B", "-c",
                "import sys; sys.path.insert(0, 'bsp/ril-bridge/tests'); "
                "import test_mod10_scripts_and_cfg as t; "
                "t.test_early_hw_once_auto_and_hygiene(); t.test_init_cfgs_and_dac()",
            ],
            cwd=iso, check=True, capture_output=True, text=True,
        )
        self.assertIn("INIT_CFGS_AND_DAC_SINGLE_KEY_GATE", r_m10.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
