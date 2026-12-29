#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Wave S1 static regression gates for dijun privacy-apply, manifest, initHosts, and SELinux delta.

Verifies:
  1. privacy_rules_130.conf <-> kBuiltinDefaultRules130 exact parity
  2. Hard-allowlisted UIDs {0, 1202, 3060, 7788, 7995, 7996, 7997} absent from all RULE lines
  3. browser_url_check remapped to real .130 safe_browsing_service (UID 7032)
  4. Zero DROP, zero const.*, zero persist.bms.cloud.verify, zero com.huawei.hms.appverify
  5. Real .130 keys persist.hiviewdfx.hiview.ue.enable & persist.hiviewdfx.logservice.remotelog.on
  6. EXEMPT_HSP com.huawei.hmos.adshsp stub preserved; default mask strictly 0x07
  7. static_image_purify_manifest.json exact 9-HAP pruning + hianalytics.cfg ondemand + protections
  8. initHosts.dijun_purify.append exact 80 unique domains (28 pure ad + 52 telemetry) dual-stack
     and zero exact/parent/subdomain conflict against all 10 protected core domains
  9. selinux_delta_privacy_apply.cil zero drift (no bms_param, no analytics_service_hap_data_file,
     no dijun_sidecar_data_file, no privileged bypasses)
 10. Zero U+00B7 / U+30FB across privacy-apply/
 11. Optional --cli-bin end-to-end exit-code checks (0x07 -> exit 0, 0x3F unresolved -> exit 2,
     protected UID injected -> exit 1, legacy 298B migration vs user 0x3F preservation)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PRIVACY_DIR = Path(__file__).resolve().parent.parent
CFG_DIR = PRIVACY_DIR / "configs"
RULES_PATH = CFG_DIR / "privacy_rules_130.conf"
MANIFEST_PATH = CFG_DIR / "static_image_purify_manifest.json"
HOSTS_PATH = CFG_DIR / "initHosts.dijun_purify.append"
CIL_PATH = CFG_DIR / "selinux_delta_privacy_apply.cil"
INIT_CFG_PATH = CFG_DIR / "init.dijun.privacy_apply.cfg"
CORE_C_PATH = PRIVACY_DIR / "privacy_apply_core.c"

PROTECTED_UIDS = {0, 1202, 3060, 7788, 7995, 7996, 7997}
OBSOLETE_UIDS = {3111, 6104}
EXPECTED_SAFE_MASK = 0x07
EXPECTED_9_HAPS = [
    "system/app/Ads/ads_data.hap",
    "system/app/Ads/ads_service.hap",
    "system/app/Ads/ads_ui.hap",
    "system/app/Analytics/analyticsservice.hap",
    "system/app/HiViewX/HiViewX.hap",
    "system/app/FeatureAdvisor/FeatureAdvisor.hap",
    "system/app/AccountGlobalService/GiftCenter.hap",
    "system/app/Tips/Tips.hap",
    "system/app/MyHuaweiHmos/MyHuaweiHmos.hap",
]
EXPECTED_10_PROTECTED_DOMAINS = [
    "connectivitycheck.platform.hicloud.com",
    "connectivitycheck.cbg-app.huawei.com",
    "account.cloud.huawei.com",
    "store-drcn.hispace.dbankcloud.cn",
    "store-dra.hispace.dbankcloud.com",
    "store-dre.hispace.dbankcloud.com",
    "store-drru.hispace.dbankcloud.ru",
    "store.hispace.hicloud.com",
    "appgallery.cloud.huawei.com",
    "appgallery.huawei.com",
]
LEGACY_W48_298B = (
    "# Default-All-ON Privacy & Zero-Ad Purification State\n"
    "# Target path: /data/vendor/dijun/privacy_state.conf "
    "(seeded from /vendor/etc/dijun/privacy_state.conf.default)\n"
    "hiview_telemetry=1\n"
    "oaid_zero_lock=1\n"
    "security_guard_cloud=1\n"
    "install_cloud_scan=1\n"
    "browser_url_check=1\n"
    "ad_bidding_sink=1\n"
)

CLI_BIN_PATH: Path | None = None


def parse_rules_lines(text: str) -> tuple[list[str], list[str], list[str]]:
    exempts, modules, rules = [], [], []
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("EXEMPT_HSP "):
            exempts.append(s)
        elif s.startswith("MODULE "):
            modules.append(s)
        elif s.startswith("RULE "):
            rules.append(s)
        else:
            raise AssertionError(f"Unexpected directive in rules: {s}")
    return exempts, modules, rules


def extract_c_builtin_rules(c_text: str) -> str:
    m = re.search(
        r"static\s+const\s+char\s+kBuiltinDefaultRules130\[\]\s*=\s*(.*?);",
        c_text,
        re.S,
    )
    if not m:
        raise AssertionError("kBuiltinDefaultRules130 not found in privacy_apply_core.c")
    parts = re.findall(r'"((?:\\.|[^"\\])*)"', m.group(1))
    return "".join(bytes(p, "utf-8").decode("unicode_escape") for p in parts)


def find_domain_conflicts(sink_domains: list[str], protected: list[str]) -> list[tuple[str, str]]:
    hits = []
    for d in sink_domains:
        dl = d.lower().rstrip(".")
        for p in protected:
            pl = p.lower().rstrip(".")
            if dl == pl or dl.endswith("." + pl) or pl.endswith("." + dl):
                hits.append((d, p))
    return hits


def parse_hosts_file(text: str) -> tuple[list[str], list[str], dict[str, int]]:
    v4, v6 = [], []
    section = None
    sec_counts: dict[str, int] = {}
    for ln_no, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s:
            continue
        if s.startswith("#"):
            if "Pure Ad-Bidding" in s:
                section = "ad"
            elif "Telemetry / Metrics" in s:
                section = "tel"
            continue
        toks = s.split()
        if len(toks) != 2 or toks[0] not in ("0.0.0.0", "::"):
            raise AssertionError(f"Malformed hosts line {ln_no}: {raw}")
        ip, dom = toks
        if ip == "0.0.0.0":
            v4.append(dom)
            if section:
                sec_counts[section] = sec_counts.get(section, 0) + 1
        else:
            v6.append(dom)
    return v4, v6, sec_counts


class TestPrivacyStaticGates(unittest.TestCase):
    def test_01_rules_and_builtin_parity(self) -> None:
        conf_text = RULES_PATH.read_text(encoding="utf-8")
        c_text = CORE_C_PATH.read_text(encoding="utf-8")
        builtin_text = extract_c_builtin_rules(c_text)

        self.assertEqual(parse_rules_lines(conf_text), parse_rules_lines(builtin_text))
        exempts, modules, rules = parse_rules_lines(conf_text)
        self.assertEqual(exempts, ["EXEMPT_HSP com.huawei.hmos.adshsp keep_stub_for_3p_apps"])
        self.assertEqual(len(modules), 6)
        self.assertEqual(len(rules), 22)

        # Safe default mask strictly 0x07
        mask = 0
        all_params: list[str] = []
        for idx, line in enumerate(modules):
            toks = line.split()
            self.assertEqual(len(toks), 4, line)
            if toks[2] == "1":
                mask |= 1 << idx
            for kv in toks[3].split(","):
                k, _ = kv.split("=", 1)
                self.assertFalse(k.startswith("const."), f"const.* forbidden: {k}")
                all_params.append(k)
        self.assertEqual(mask, EXPECTED_SAFE_MASK)
        self.assertEqual(len(all_params), 12)
        self.assertNotIn("persist.bms.cloud.verify", all_params)
        self.assertIn("persist.hiviewdfx.hiview.ue.enable", all_params)
        self.assertIn("persist.hiviewdfx.logservice.remotelog.on", all_params)
        self.assertNotIn("hiviewdfx.hiview.ue.enable", all_params)
        self.assertNotIn("hiviewdfx.logservice.remotelog.enable", all_params)

        # Active RULE checks
        saw_7032 = set()
        for line in rules:
            self.assertNotIn("drop", line.lower())
            self.assertNotIn("appverify", line.lower())
            self.assertNotIn("adsservice.hsp", line.lower())
            toks = line.split()
            self.assertEqual(len(toks), 9, line)
            mod, proto, target_uid = toks[1], toks[2], toks[3]
            if not target_uid.startswith("dynamic:"):
                u = int(target_uid)
                self.assertNotIn(u, PROTECTED_UIDS, f"Protected UID {u} in rule: {line}")
                self.assertNotIn(u, OBSOLETE_UIDS, f"Obsolete UID {u} in rule: {line}")
                if mod == "browser_url_check" and u == 7032:
                    saw_7032.add(proto)
        self.assertEqual(saw_7032, {"tcp", "udp"})

    def test_02_manifest_9_haps_and_protections(self) -> None:
        m = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        inv = m["invariants"]
        self.assertEqual(inv["default_safe_mask"], "0x07")
        self.assertEqual(inv["preserve_ads_service_hsp_bundle"], "com.huawei.hmos.adshsp")
        self.assertEqual(inv["browser_url_check_uid"], 7032)
        prot_uids = {item["uid"] for item in inv["protected_uids_never_blocked"]}
        self.assertEqual(prot_uids, PROTECTED_UIDS)
        self.assertIn("com.huawei.hms.appverify", inv["removed_nonexistent_130_bundles"])

        hp = m["hap_pruning"]
        self.assertEqual(hp["total_removed_haps"], 9)
        self.assertEqual(hp["remove_safe"], EXPECTED_9_HAPS)
        self.assertEqual(len(set(hp["remove_safe"])), 9)
        self.assertEqual(hp["remove_optional_after_live_verify"], [])

        preserve_stubs = set(hp["must_preserve_stubs"])
        self.assertIn("system/app/appServiceFwk/AdsServiceHsp/AdsServiceHsp.hsp", preserve_stubs)
        self.assertIn("system/app/AccountGlobalService/AccountGlobalService.hap", preserve_stubs)
        self.assertTrue(preserve_stubs.isdisjoint(set(hp["remove_safe"])))

        preserve_bundles = set(hp["must_preserve_bundles"])
        for req_b in (
            "com.huawei.hmos.adshsp",
            "com.huawei.hmos.finddevice",
            "com.huawei.hmsapp.appgallery",
            "com.huawei.hms.accountglobalservice",
            "com.huawei.hms.huaweiid",
        ):
            self.assertIn(req_b, preserve_bundles)
        for p in hp["remove_safe"]:
            pl = p.lower()
            self.assertNotIn("adshsp", pl)
            self.assertNotIn("adsservicehsp", pl)
            self.assertNotIn("finddevice", pl)
            self.assertNotIn("appgallery", pl)
            self.assertNotIn("huaweiid", pl)

        demotions = m["init_cfg_demotions"]
        hi = [d for d in demotions if d["path"] == "system/etc/init/hianalytics.cfg"]
        self.assertEqual(len(hi), 1)
        self.assertIs(hi[0]["patch"]["ondemand"], True)

        self.assertEqual(m["oneshot_executor"]["default_mask"], "0x07")
        self.assertEqual(m["oneshot_executor"]["resident_ram_bytes"], 0)
        self.assertIs(m["oneshot_executor"]["null_sink_http_revived"], False)

    def test_03_inithosts_80_domains_and_10_protected(self) -> None:
        m = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        protected = m["hosts_purification"]["must_not_block_domains"]
        self.assertEqual(protected, EXPECTED_10_PROTECTED_DOMAINS)

        v4, v6, sec_counts = parse_hosts_file(HOSTS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(len(v4), 80)
        self.assertEqual(len(set(v4)), 80)
        self.assertEqual(len(v6), 80)
        self.assertEqual(len(set(v6)), 80)
        self.assertEqual(set(v4), set(v6))
        self.assertEqual(sec_counts, {"ad": 28, "tel": 52})
        self.assertEqual(find_domain_conflicts(v4, protected), [])

        # Extra core service guard
        for d in v4:
            dl = d.lower()
            self.assertNotIn("connectivitycheck", dl)
            self.assertNotIn("account.cloud.huawei.com", dl)
            self.assertNotIn("finddevice", dl)
            self.assertNotIn("store-drcn.hispace", dl)
            self.assertNotIn("appgallery.", dl)

        # Negative self-test: conflict detector MUST catch exact & subdomain collisions
        self.assertTrue(find_domain_conflicts(["appgallery.huawei.com"], protected))
        self.assertTrue(find_domain_conflicts(["sub.account.cloud.huawei.com"], protected))
        self.assertTrue(find_domain_conflicts(["huawei.com"], protected))

    def test_04_selinux_delta_zero_drift_and_hygiene(self) -> None:
        cil = CIL_PATH.read_text(encoding="utf-8")
        for forbidden in (
            "bms_param",
            "analytics_service_hap_data_file",
            "dijun_sidecar_data_file",
            "dev_tee_file",
            "dev_rpmb_file",
            "dijun_xiaomi_fp_dev",
            "dac_override",
            "sys_admin",
            "typepermissive",
            "dontaudit",
        ):
            self.assertNotIn(forbidden, cil, f"Forbidden token in SELinux delta: {forbidden}")
        for required in (
            "(type dijun_privacy_apply_exec)",
            "ohos_container_engine_plugin_service",
            "persist_param_40",
            "persist_sys_param_40",
            "hiviewdfx_hiview_param_40",
        ):
            self.assertIn(required, cil)

        # Check real .130 parameter_contexts mapping when cached locally
        pc_dir = Path.home() / ".cache/paeonia-tmp/b000043-step2/selinux_gate/merged_17cil"
        if (pc_dir / "system_parameter_contexts").is_file() and (pc_dir / "vendor_parameter_contexts").is_file():
            entries = []
            for fn in ("system_parameter_contexts", "vendor_parameter_contexts"):
                for line in (pc_dir / fn).read_text(errors="replace").splitlines():
                    s = line.strip()
                    if s and not s.startswith("#"):
                        toks = s.split()
                        if len(toks) >= 2:
                            entries.append((toks[0], toks[1].split(":")[2]))
            _, modules, _ = parse_rules_lines(RULES_PATH.read_text(encoding="utf-8"))
            allowed_types = {"persist_param", "persist_sys_param", "hiviewdfx_hiview_param", "dijun_m4_param"}
            for mod in modules:
                for kv in mod.split()[3].split(","):
                    k = kv.split("=", 1)[0]
                    best = max(
                        (e for e in entries if k == e[0] or k.startswith(e[0])),
                        key=lambda e: len(e[0]),
                    )
                    self.assertIn(best[1], allowed_types, f"{k} mapped to unexpected type {best[1]}")

        # Verify init.dijun.privacy_apply.cfg caps & paths
        init_cfg = json.loads(INIT_CFG_PATH.read_text(encoding="utf-8"))
        svc = init_cfg["services"][0]
        self.assertEqual(svc["caps"], ["CAP_NET_ADMIN", "CAP_NET_RAW"])
        self.assertEqual(svc["secon"], "u:r:ohos_container_engine_plugin_service:s0")
        self.assertEqual(svc["once"], 1)

        # Zero U+00B7 / U+30FB across privacy-apply/
        for p in PRIVACY_DIR.rglob("*"):
            if p.is_file() and p.suffix in (".c", ".h", ".conf", ".json", ".cil", ".cfg", ".append", ".py"):
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn("\u00b7", txt, str(p))
                self.assertNotIn("\u30fb", txt, str(p))

    def test_05_cli_binary_exit_codes(self) -> None:
        if CLI_BIN_PATH is None:
            self.skipTest("--cli-bin not provided")
        base_tmp = Path.home() / ".cache/paeonia-tmp/wave-s1-privacy"
        base_tmp.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base_tmp) as td:
            tdir = Path(td)
            empty_el2 = tdir / "empty_el2"
            empty_el2.mkdir()
            no_bms = tdir / "no_bms.json"
            no_map = tdir / "no_map.conf"
            missing_state = tdir / "missing_state.conf"

            # 1. --self-test -> exit 0
            r = subprocess.run([str(CLI_BIN_PATH), "--self-test"], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("SELFTEST_OK", r.stdout)
            self.assertIn("safe_mask=0x07", r.stdout)

            common_no_rules = [
                "--bms-manifest", str(no_bms),
                "--uid-map", str(no_map),
                "--ohos-app-dir", str(empty_el2),
            ]
            common = ["--rules", str(RULES_PATH), *common_no_rules]

            # 2. Default 0x07 -> exit 0, degraded=0, 16/16, 12 params
            r = subprocess.run([str(CLI_BIN_PATH), "--audit-only", "--state", str(missing_state), *common],
                               capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("mask=0x07", r.stdout)
            self.assertIn("v4_reject=16 v6_reject=16", r.stdout)
            self.assertIn("params=12", r.stdout)
            self.assertIn("degraded=0", r.stdout)

            # 3. 0x0F (install_cloud_scan) & 0x17 (browser_url_check=7032) -> exit 0, degraded=0
            for m_str, exp_rej in (("0x0f", 16), ("0x17", 18)):
                r = subprocess.run([str(CLI_BIN_PATH), "--audit-only", "--mask", m_str, *common],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn(f"v4_reject={exp_rej} v6_reject={exp_rej}", r.stdout)
                self.assertIn("degraded=0", r.stdout)

            # 4. 0x3F with missing analyticsservice -> exit 2 (degraded), NEVER exit 1
            r = subprocess.run([str(CLI_BIN_PATH), "--dry-run", "--mask", "0x3f", *common],
                               capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

            # 5. Legacy 298B file -> safe 0x07, exit 0; user 0x3F file -> kept 0x3F
            leg_f = tdir / "leg.conf"
            leg_f.write_text(LEGACY_W48_298B, encoding="utf-8")
            r = subprocess.run([str(CLI_BIN_PATH), "--audit-only", "--state", str(leg_f), *common],
                               capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("mask=0x07", r.stdout)

            usr_f = tdir / "usr.conf"
            usr_f.write_text(
                "hiview_telemetry=1\noaid_zero_lock=1\nsecurity_guard_cloud=1\n"
                "install_cloud_scan=1\nbrowser_url_check=1\nad_bidding_sink=1\n",
                encoding="utf-8",
            )
            r = subprocess.run([str(CLI_BIN_PATH), "--audit-only", "--state", str(usr_f), *common],
                               capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("mask=0x3f", r.stdout)

            # 6. Malicious rules targeting protected UIDs 7995/7996/7997/7788 -> exit 1
            for bad_uid in (7995, 7996, 7997, 7788):
                bad_r = tdir / f"bad_{bad_uid}.conf"
                bad_r.write_text(
                    f"RULE hiview_telemetry tcp {bad_uid} 0.0.0.0/0 ::/0 any tcp-reset bad\n",
                    encoding="utf-8",
                )
                r = subprocess.run([str(CLI_BIN_PATH), "--audit-only", "--rules", str(bad_r), *common_no_rules],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 1, f"UID {bad_uid} should exit 1: {r.stdout} {r.stderr}")


def main() -> int:
    global CLI_BIN_PATH
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli-bin", type=Path, default=None)
    args, rest = ap.parse_known_args()
    CLI_BIN_PATH = args.cli_bin
    sys.argv = [sys.argv[0], *rest]
    unittest.main(verbosity=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
