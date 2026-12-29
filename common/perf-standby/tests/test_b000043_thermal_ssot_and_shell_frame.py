#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""b000043 Track B43-1 (P0-2) Thermal SSOT, shell_frame, and ThermalAware regression suite.

Also exposes verify_sys_prod_ssot() and CLI flags so Step 2 image sealing can assert
that extracted sys_prod_b (and optional vendor_b) thermal XMLs match repository SSOT
byte-for-byte via SHA-256.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.dont_write_bytecode = True

PERF_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = PERF_ROOT.parent.parent
CONFIG_DIR = PERF_ROOT / "configs"

SVC_XML = CONFIG_DIR / "thermal_service_config.xml"
HDI_XML = CONFIG_DIR / "thermal_hdi_config.xml"
AWARE_XML = CONFIG_DIR / "thermal_aware_xring_o1.xml"
MANIFEST_JSON = CONFIG_DIR / "thermal_ssot_deploy_manifest.json"

FORBIDDEN_ACTIONS = {
    "cpu_p0",
    "cpu_p2",
    "cpu_p4",
    "cpu_p8",
    "gpu_cap",
    "npu_cap",
    "ddr_cap",
    "cpu_big",
    "cpu_med",
    "cpu_lit",
    "gpu",
    "reboot",
}
FORBIDDEN_PROTOCOLS = {"socperf_resource", "current", "voltage"}
MAX_SENSOR_TYPE_ENUM = 10
EXPECTED_CLUSTERS = {
    "little_cluster": [0, 1],
    "medium_cluster": [2, 3, 4, 5],
    "big_cluster": [6, 7],
    "prime_cluster": [8, 9],
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_xml_strict(path: Path) -> ET.Element:
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    if not raw.lstrip().startswith(b"<?xml"):
        raise AssertionError(f"{path}: expected plaintext <?xml header")
    return ET.fromstring(raw)


def _get_base_items(root: ET.Element) -> Dict[str, str]:
    items: Dict[str, str] = {}
    base = root.find("base")
    if base is None:
        return items
    for el in base.findall("item"):
        tag = el.attrib.get("tag")
        val = el.attrib.get("value")
        if tag is not None and val is not None:
            items[tag] = val
    return items


def simulate_thermal_service_level(
    svc_root: ET.Element, temps_mc: Dict[str, int]
) -> Tuple[int, bool]:
    """Simulate OHOS thermal_service upward-threshold level and shut_down evaluation."""
    level_el = svc_root.find("level")
    policy_el = svc_root.find("policy")
    if level_el is None or policy_el is None:
        raise AssertionError("thermal_service_config.xml missing <level> or <policy>")

    cluster_levels: Dict[str, int] = {}
    for cl in level_el.findall("sensor_cluster"):
        cname = cl.attrib["name"]
        sensors = [s.strip() for s in cl.attrib["sensor"].split(",") if s.strip()]
        hit = 0
        for item in cl.findall("item"):
            lv = int(item.attrib["level"])
            thresholds = [int(t.strip()) for t in item.attrib["threshold"].split(",")]
            if len(thresholds) != len(sensors):
                raise AssertionError(f"cluster {cname}: threshold arity mismatch")
            if all(temps_mc.get(s, -999999) >= th for s, th in zip(sensors, thresholds)):
                hit = max(hit, lv)
        cluster_levels[cname] = hit

    max_thermallevel = 0
    shutdown = False
    for cfg in policy_el.findall("config"):
        cname = cfg.attrib["name"]
        lv = int(cfg.attrib["level"])
        if cluster_levels.get(cname, 0) == lv:
            tl_el = cfg.find("thermallevel")
            if tl_el is not None and tl_el.text:
                max_thermallevel = max(max_thermallevel, int(tl_el.text.strip()))
            sd_el = cfg.find("shut_down")
            if sd_el is not None and sd_el.text and sd_el.text.strip() == "1":
                shutdown = True
    return max_thermallevel, shutdown


def validate_thermal_service_xml(path: Path) -> List[str]:
    errors: List[str] = []
    try:
        root = parse_xml_strict(path)
    except Exception as exc:
        return [f"thermal_service XML parse failed ({path}): {exc}"]

    if root.tag != "thermal":
        errors.append(f"thermal_service root tag must be <thermal>, got <{root.tag}>")
    if root.attrib.get("product") != "dijun":
        errors.append(f"thermal_service product must be dijun, got {root.attrib.get('product')!r}")

    base = _get_base_items(root)
    enum_raw = base.get("temperature_query_enum", "")
    enum_list = [s.strip() for s in enum_raw.split(",") if s.strip()]
    if not (1 <= len(enum_list) <= MAX_SENSOR_TYPE_ENUM):
        errors.append(
            f"temperature_query_enum count={len(enum_list)} outside [1, {MAX_SENSOR_TYPE_ENUM}] "
            "(libthermalservice InitSensorTypeMap 0x646f8 drops entire typeMap_ when > 10)"
        )
    if len(enum_list) != len(set(enum_list)):
        errors.append(f"temperature_query_enum contains duplicates: {enum_list}")
    if len(enum_list) <= 2 or enum_list[2] != "shell":
        errors.append(f"temperature_query_enum[2] must be 'shell', got {enum_list}")

    action_el = root.find("action")
    if action_el is None:
        errors.append("missing <action> section")
        action_names = set()
    else:
        action_names = set()
        for item in action_el.findall("item"):
            nm = item.attrib.get("name", "")
            proto = item.attrib.get("protocol", "")
            action_names.add(nm)
            if nm in FORBIDDEN_ACTIONS:
                errors.append(f"forbidden fighting/reboot action present: {nm}")
            if proto in FORBIDDEN_PROTOCOLS:
                errors.append(f"forbidden protocol present on action {nm}: {proto}")
        if action_names != {"thermallevel", "shut_down"}:
            errors.append(f"unexpected action set: {sorted(action_names)} (expected thermallevel, shut_down)")

    policy_el = root.find("policy")
    if policy_el is None:
        errors.append("missing <policy> section")
    else:
        for cfg in policy_el.findall("config"):
            for child in list(cfg):
                if child.tag in FORBIDDEN_ACTIONS:
                    errors.append(f"forbidden policy action <{child.tag}> in {cfg.attrib}")

    level_el = root.find("level")
    if level_el is None:
        errors.append("missing <level> section")
    else:
        for cl in level_el.findall("sensor_cluster"):
            sensors = [s.strip() for s in cl.attrib.get("sensor", "").split(",") if s.strip()]
            for bad in ("soc", "gpu", "npu", "cpu"):
                if bad in sensors:
                    errors.append(
                        f"sensor_cluster {cl.attrib.get('name')} binds die sensor {bad!r} "
                        "(risks false Level 4 on 80-85C transient die spikes)"
                    )

    if not errors:
        # 32.2 C battery + 85 C SoC + 38.5 C shell must stay Level 0 and no shutdown.
        lv, sd = simulate_thermal_service_level(
            root,
            {"battery": 32200, "soc": 85000, "gpu": 80000, "npu": 82000, "shell": 38500},
        )
        if lv != 0 or sd:
            errors.append(f"32.2C battery / 85C SoC / 38.5C shell triggered level={lv} shutdown={sd}")
        # 50.0 C shell triggers Level 4 without shutdown.
        lv_hot, sd_hot = simulate_thermal_service_level(
            root, {"battery": 36000, "soc": 85000, "shell": 50000}
        )
        if lv_hot != 4 or sd_hot:
            errors.append(f"50.0C shell expected level=4 shutdown=False, got level={lv_hot} shutdown={sd_hot}")
        # 55.0 C battery triggers safety shutdown.
        _, sd_batt = simulate_thermal_service_level(
            root, {"battery": 55000, "soc": 60000, "shell": 42000}
        )
        if not sd_batt:
            errors.append("55.0C battery failed to trigger safety shut_down=1")

    return errors


def validate_thermal_hdi_xml(path: Path) -> List[str]:
    errors: List[str] = []
    try:
        root = parse_xml_strict(path)
    except Exception as exc:
        return [f"thermal_hdi XML parse failed ({path}): {exc}"]

    if root.tag != "thermal" or root.attrib.get("product") != "dijun":
        errors.append(f"thermal_hdi root must be <thermal product='dijun'>, got <{root.tag} {root.attrib}>")

    polling = root.find("polling")
    if polling is None:
        return errors + ["missing <polling> section"]
    grp = polling.find("group")
    if grp is None:
        return errors + ["missing <polling><group>"]
    if grp.attrib.get("interval") != "10000":
        errors.append(f"polling interval must be 10000 ms (got {grp.attrib.get('interval')!r})")

    seen_keys: Dict[str, str] = {}
    quiet_replaces: List[str] = []
    for tz in grp.findall("thermal_zone"):
        t_type = tz.attrib.get("type", "")
        t_rep = tz.attrib.get("replace", "")
        if not t_type:
            errors.append("thermal_zone missing type attribute")
            continue
        key = t_rep if t_rep else t_type
        if key in seen_keys:
            errors.append(f"duplicate logical sensor key in zoneInfoMap_: {key!r}")
        seen_keys[key] = t_type
        if t_type == "quiet_therm":
            quiet_replaces.append(key)

    for required_key in ("shell", "shell_frame"):
        if seen_keys.get(required_key) != "quiet_therm":
            errors.append(
                f"expected quiet_therm mapped to {required_key!r}, got {seen_keys.get(required_key)!r}"
            )
    if "wireless_therm" not in seen_keys:
        errors.append("expected wireless_therm polling entry preserved")
    return errors


def validate_thermal_aware_xml(path: Path) -> List[str]:
    errors: List[str] = []
    try:
        root = parse_xml_strict(path)
    except Exception as exc:
        return [f"thermal_aware XML parse failed ({path}): {exc}"]

    base = _get_base_items(root)
    t_info = base.get("thermal_info", "")
    parts = [p.strip() for p in t_info.split(",") if p.strip()]
    if len(parts) != 3:
        errors.append(f"thermal_info must contain 3 comma-separated ints, got {t_info!r}")
    else:
        try:
            vals = [int(x) for x in parts]
            if vals[0] < 2 or vals[1] <= 0 or vals[2] <= 0:
                errors.append(f"thermal_info invalid values {vals} (require fittingSize>=2, threshold>0, maxTrend>0)")
        except ValueError:
            errors.append(f"thermal_info non-integer entry: {t_info!r}")

    blueair = root.find("blueair")
    if blueair is None:
        return errors + ["missing <blueair> section"]
    ver = blueair.attrib.get("version", "")
    if ver not in ("1", "2"):
        errors.append(f"<blueair version> must be '1' or '2' (libthermal_aware_plugin 0x8fb58), got {ver!r}")

    item = blueair.find("item")
    if item is None:
        return errors + ["missing <blueair><item>"]

    seen_cpus: List[int] = []
    for attr, expected in EXPECTED_CLUSTERS.items():
        raw = item.attrib.get(attr, "")
        if not raw:
            errors.append(f"missing {attr} attribute on <blueair><item>")
            continue
        try:
            cpus = [int(x.strip()) for x in raw.split(",") if x.strip()]
        except ValueError:
            errors.append(f"{attr} contains non-integer CPU id: {raw!r}")
            continue
        if any(c < 0 for c in cpus):
            errors.append(f"{attr} contains negative CPU id: {cpus}")
        if cpus != expected:
            errors.append(f"{attr} mismatch: got {cpus}, expected {expected}")
        seen_cpus.extend(cpus)

    if sorted(seen_cpus) != list(range(10)):
        errors.append(f"cluster CPUs must partition 0..9 cleanly, got {seen_cpus}")
    return errors


def _resolve_extracted_file(root_dir: Path, target_path: str) -> Path:
    rel = target_path.lstrip("/")
    p = root_dir / rel
    if p.is_file():
        return p
    # Also allow flattened extracted folder (e.g. fsck.erofs --path=/etc/thermal_config).
    flat = root_dir / Path(rel).name
    if flat.is_file():
        return flat
    return p


def resolve_thermal_aware_opt_in(
    require_flag: bool = False,
    env_val: Optional[str] = None,
    optin_file: Optional[Path] = None,
) -> bool:
    """Reversible ThermalAware OPT_IN resolver (default OFF; opt-in via flag/env/file)."""
    if require_flag:
        return True
    if optin_file is not None and optin_file.is_file():
        for raw_ln in optin_file.read_text(encoding="utf-8", errors="replace").splitlines():
            ln = raw_ln.strip()
            if not ln or ln.startswith("#"):
                continue
            if ln.startswith("thermal_aware_opt_in="):
                ln = ln.split("=", 1)[1].strip()
            elif ln.startswith("enable="):
                ln = ln.split("=", 1)[1].strip()
            tok = ln.split()[0].lower()
            if tok in ("1", "true", "on", "yes", "enable"):
                return True
            if tok in ("0", "false", "off", "no", "disable"):
                return False
    raw_env = env_val if env_val is not None else os.environ.get("DIJUN_THERMAL_AWARE_OPT_IN", "")
    return raw_env.strip().lower() in ("1", "true", "on", "yes", "enable")


def verify_sys_prod_ssot(
    extracted_dir: Path | str,
    vendor_dir: Optional[Path | str] = None,
    include_opt_in_thermal_aware: bool = False,
) -> Tuple[bool, List[str]]:
    """Step 2 image-sealing gate: assert extracted partition files match repo SSOT SHA-256."""
    ext_root = Path(extracted_dir)
    manifest = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    errors: List[str] = []

    for entry in manifest["ssot_targets"]:
        part = entry["partition"]
        policy = entry["policy"]
        target = entry["target_path"]
        repo_file = REPO_ROOT / entry["repo_relpath"]
        if not repo_file.is_file():
            errors.append(f"repo SSOT missing: {repo_file}")
            continue
        expected_sha = sha256_file(repo_file)
        if expected_sha != entry["sha256"]:
            errors.append(
                f"manifest SHA drift for {entry['id']}: file={expected_sha} manifest={entry['sha256']}"
            )

        if part == "sys_prod_b":
            if policy == "OPT_IN_CLUSTER_OVERLAY" and not include_opt_in_thermal_aware:
                continue
            cand = _resolve_extracted_file(ext_root, target)
            if not cand.is_file():
                errors.append(f"missing {part}:{target} under {ext_root}")
                continue
            actual_sha = sha256_file(cand)
            if actual_sha != expected_sha:
                errors.append(
                    f"SHA mismatch on {part}:{target}: actual={actual_sha} expected={expected_sha}"
                )
            if entry["id"] == "thermal_service_config":
                errors.extend(validate_thermal_service_xml(cand))
            elif entry["id"] == "thermal_hdi_config_sys_prod":
                errors.extend(validate_thermal_hdi_xml(cand))
            elif entry["id"] == "thermal_aware_xring_o1":
                errors.extend(validate_thermal_aware_xml(cand))
        elif part == "vendor_b" and vendor_dir is not None:
            v_root = Path(vendor_dir)
            cand = _resolve_extracted_file(v_root, target)
            if not cand.is_file():
                errors.append(f"missing {part}:{target} under {v_root}")
                continue
            actual_sha = sha256_file(cand)
            if actual_sha != expected_sha:
                errors.append(
                    f"SHA mismatch on {part}:{target}: actual={actual_sha} expected={expected_sha}"
                )
            if entry["id"] == "thermal_hdi_config_vendor":
                errors.extend(validate_thermal_hdi_xml(cand))

    return (len(errors) == 0), errors


class TestB000043ThermalSsotAndShellFrame(unittest.TestCase):
    def test_repo_thermal_service_ssot(self) -> None:
        errs = validate_thermal_service_xml(SVC_XML)
        self.assertEqual(errs, [], f"thermal_service_config.xml errors: {errs}")

    def test_repo_thermal_hdi_ssot(self) -> None:
        errs = validate_thermal_hdi_xml(HDI_XML)
        self.assertEqual(errs, [], f"thermal_hdi_config.xml errors: {errs}")

    def test_repo_thermal_aware_xring_o1_ssot(self) -> None:
        errs = validate_thermal_aware_xml(AWARE_XML)
        self.assertEqual(errs, [], f"thermal_aware_xring_o1.xml errors: {errs}")

    def test_manifest_integrity_and_hygiene(self) -> None:
        manifest = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("release_tier"), "Alpha 1")
        self.assertEqual(manifest.get("new_cil_rules"), 0)
        optin = manifest.get("thermal_aware_opt_in")
        self.assertIsInstance(optin, dict, "manifest missing thermal_aware_opt_in contract")
        self.assertIs(optin.get("default_enabled"), False)
        self.assertEqual(optin.get("opt_in_env"), "DIJUN_THERMAL_AWARE_OPT_IN")
        self.assertEqual(optin.get("opt_in_cli_flag"), "--require-thermal-aware")
        self.assertEqual(optin.get("runtime_conf_path"), "/data/vendor/dijun/thermal_aware.optin")
        self.assertIs(optin.get("emerg_wall_bypass_allowed"), False)
        self.assertEqual(
            optin.get("single_hw_writer_owners"),
            ["dijun_xring_perf_daemon", "dijun_xring_thermd"],
        )
        for entry in manifest["ssot_targets"]:
            p = REPO_ROOT / entry["repo_relpath"]
            self.assertTrue(p.is_file(), f"missing {p}")
            self.assertEqual(p.stat().st_size, entry["bytes"], entry["id"])
            self.assertEqual(sha256_file(p), entry["sha256"], entry["id"])
        for p in (SVC_XML, HDI_XML, AWARE_XML, MANIFEST_JSON):
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("\u00b7", txt, f"U+00B7 forbidden in {p}")
            self.assertNotIn("\u30fb", txt, f"U+30FB forbidden in {p}")

    def test_thermal_aware_opt_in_reversible_contract(self) -> None:
        self.assertFalse(resolve_thermal_aware_opt_in(require_flag=False, env_val=""))
        self.assertTrue(resolve_thermal_aware_opt_in(require_flag=True, env_val=""))
        self.assertTrue(resolve_thermal_aware_opt_in(require_flag=False, env_val="1"))
        self.assertFalse(resolve_thermal_aware_opt_in(require_flag=False, env_val="0"))
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "thermal_aware.optin"
            f.write_text("thermal_aware_opt_in=1\n", encoding="utf-8")
            self.assertTrue(resolve_thermal_aware_opt_in(require_flag=False, env_val="0", optin_file=f))
            f.write_text("thermal_aware_opt_in=0\n", encoding="utf-8")
            self.assertFalse(resolve_thermal_aware_opt_in(require_flag=False, env_val="1", optin_file=f))
            f.unlink()
            self.assertFalse(resolve_thermal_aware_opt_in(require_flag=False, env_val="", optin_file=f))

    def test_verify_sys_prod_ssot_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sp = root / "sys_prod" / "etc" / "thermal_config"
            vn = root / "vendor" / "etc" / "thermal_config"
            sp.mkdir(parents=True)
            vn.mkdir(parents=True)
            (sp / "thermal_service_config.xml").write_bytes(SVC_XML.read_bytes())
            (sp / "thermal_hdi_config.xml").write_bytes(HDI_XML.read_bytes())
            (vn / "thermal_hdi_config.xml").write_bytes(HDI_XML.read_bytes())

            ok, errs = verify_sys_prod_ssot(root / "sys_prod", vendor_dir=root / "vendor")
            self.assertTrue(ok, f"expected PASS on synced staging: {errs}")

            # Opt-in thermal_aware requires matching file when explicitly requested.
            ok_miss, errs_miss = verify_sys_prod_ssot(
                root / "sys_prod", include_opt_in_thermal_aware=True
            )
            self.assertFalse(ok_miss)
            self.assertTrue(any("thermal_aware_config.xml" in e for e in errs_miss))
            (sp / "thermal_aware_config.xml").write_bytes(AWARE_XML.read_bytes())
            ok_opt, errs_opt = verify_sys_prod_ssot(
                root / "sys_prod", include_opt_in_thermal_aware=True
            )
            self.assertTrue(ok_opt, f"expected PASS with opt-in thermal_aware: {errs_opt}")

            # Negative: stale W47 fighting config, >10 enum, interval=2000, missing shell_frame.
            stale_svc = SVC_XML.read_text(encoding="utf-8").replace(
                "soc,battery,shell,cpu,charger,ambient,ap,pa,gpu,npu",
                "soc,battery,shell,cpu,charger,ambient,ap,pa,gpu,npu,wireless_therm",
            ).replace(
                '<item name="thermallevel" event="1"/>',
                '<item name="cpu_p0" protocol="socperf_resource" param="1001|1795200" strict="1"/>\n'
                '        <item name="thermallevel" event="1"/>',
            )
            stale_hdi = (
                HDI_XML.read_text(encoding="utf-8")
                .replace('interval="10000"', 'interval="2000"')
                .replace('            <thermal_zone type="quiet_therm" replace="shell_frame"/>\n', "")
            )
            (sp / "thermal_service_config.xml").write_text(stale_svc, encoding="utf-8")
            (sp / "thermal_hdi_config.xml").write_text(stale_hdi, encoding="utf-8")
            ok_bad, errs_bad = verify_sys_prod_ssot(root / "sys_prod", vendor_dir=root / "vendor")
            self.assertFalse(ok_bad)
            joined = "\n".join(errs_bad)
            self.assertIn("SHA mismatch on sys_prod_b:/etc/thermal_config/thermal_service_config.xml", joined)
            self.assertIn("temperature_query_enum count=11", joined)
            self.assertIn("forbidden fighting/reboot action present: cpu_p0", joined)
            self.assertIn("polling interval must be 10000", joined)
            self.assertIn("shell_frame", joined)


def _main() -> int:
    parser = argparse.ArgumentParser(description="B43-1 thermal SSOT tests and sys_prod_b gate")
    parser.add_argument("--verify-sys-prod", help="Extracted sys_prod_b root or thermal_config dir")
    parser.add_argument("--verify-vendor", help="Optional extracted vendor_b root or thermal_config dir")
    parser.add_argument("--require-thermal-aware", action="store_true")
    args, rest = parser.parse_known_args()

    if args.verify_sys_prod:
        eff_opt_in = resolve_thermal_aware_opt_in(require_flag=args.require_thermal_aware)
        ok, errs = verify_sys_prod_ssot(
            args.verify_sys_prod,
            vendor_dir=args.verify_vendor,
            include_opt_in_thermal_aware=eff_opt_in,
        )
        if ok:
            print("SYS_PROD_THERMAL_SSOT_GATE=PASS")
            return 0
        print("SYS_PROD_THERMAL_SSOT_GATE=FAIL")
        for e in errs:
            print(f"  - {e}")
        return 1

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestB000043ThermalSsotAndShellFrame)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if res.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(_main())
