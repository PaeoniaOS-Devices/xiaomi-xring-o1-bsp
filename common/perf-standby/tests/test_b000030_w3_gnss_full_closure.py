#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""cross-track static closure & hygiene regression test for b000030 GNSS full-blood protocol.

Verifies:
  1. selinux_delta_b000030_gnss_full.cil contains EXACTLY the 5 minimal GNSS allow rules
     (3 F5 backlight tmpfs rules + 2 b000034 real-silicon GNSS AVC fixes),
     zero wildcards / dontaudit / permissive / new types / dac_override / sys_admin, zero U+00B7/U+30FB.
  2. DELTA_CILS.json dual-state compatibility:
     - Unregistered (drop-in not yet merged into mainline): valid schema, >=27 entries, drop-in CIL intact.
     - Registered (post-merge into mainline): exact repo_relpath, exact byte size, exact SHA-256 match.
  3. CN default agps_profiles_conf2.xml parses cleanly with supl.bd-caict.com:7275, tls=true,
     ppp.bd-caict.com:7275, aosp_profile_enable="true", and up_ssr_enable="true".
  4. nlp_config.json disables qepo_enabled and nlp_emit_hw_location.
  5. Explicit static 28-file W1+W2+W3 allowlist (decoupled from git diff ranges):
     zero U+00B7/U+30FB, and stripped production code has zero forbidden symbols/paths
     (net_handle/network_handle = 1ULL or ternary : 1ULL, /dev/aol_geofence, fchmod(, abort().
  6. Self-test for the F3 net_handle/network_handle 1ULL regression regex (all 4 positive forms + negatives).
"""
from __future__ import annotations

import hashlib
import json
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

BSP_ROOT = Path(__file__).resolve().parents[3]
W3_CIL_REL = "bsp/security-codesign/enforcing-boot-guard/configs/selinux_delta_b000030_gnss_full.cil"
W3_CIL_REPO_REL = f"src/xiaomi-dijun-bsp/{W3_CIL_REL}"
W3_CIL = BSP_ROOT / W3_CIL_REL
DELTA_CILS = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/DELTA_CILS.json"
AGPS_XML = BSP_ROOT / "bsp/peripherals/gnss-sensors/configs/agps_profiles_conf2.xml"
NLP_JSON = BSP_ROOT / "bsp/peripherals/gnss-sensors/configs/nlp_config.json"

EXPECTED_F5_RULES = [
    "(allow dijun_sidecar_init sysfs_leds_40 (dir (getattr open read search mounton)))",
    "(allow dijun_sidecar_init tmpfs_40 (dir (add_name create getattr mounton open read remove_name rmdir search setattr write)))",
    "(allow dijun_sidecar_init tmpfs_40 (file (create getattr mounton open read setattr write)))",
    "(allow dijun_sidecar_ril dijun_sidecar_data_file (file (watch)))",
    "(allow dijun_sidecar_ril vendor_etc_file_40 (file (getattr open read)))",
]

FORBIDDEN_CIL_TOKENS = (
    "*",
    "~",
    "dontaudit",
    "typepermissive",
    "permissive",
    "allowx",
    "neverallow",
    "dac_override",
    "dac_read_search",
    "sys_admin",
    "(type ",
    "(typeattribute",
    "(typeattributeset",
    "unlabeled",
)

# Explicit static 28-file allowlist covering (16) + (10) + (2)
W123_EXPLICIT_FILES = (
    "bsp/location-stack/engine/dijun_location_engine.c",
    "bsp/location-stack/engine/test_b000030_t2c_loc_engine_qnh_alt.c",
    "bsp/location-stack/hap/entry/src/main/ets/extensions/LocationParcelHelper.ets",
    "bsp/perf-standby/configs/00c/init.O1_asic.cfg",
    "bsp/perf-standby/configs/00c/init.dijun.sidecar.cfg",
    "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py",
    "bsp/perf-standby/tests/test_b000030_t1a_remotefsd_leds_agps_xml.py",
    "bsp/perf-standby/tests/test_b000030_w3_gnss_full_closure.py",
    "bsp/perf-standby/tests/test_r8r7_sys_cfg_selinux.py",
    "bsp/peripherals/gnss-sensors/configs/agps_profiles_conf2.xml",
    "bsp/peripherals/gnss-sensors/configs/nlp_config.json",
    "bsp/peripherals/gnss-sensors/gnss/dijun_agnss_proxy.c",
    "bsp/peripherals/gnss-sensors/gnss/dijun_agnss_proxy.h",
    "bsp/peripherals/gnss-sensors/gnss/dijun_baro_qnh.c",
    "bsp/peripherals/gnss-sensors/gnss/dijun_baro_qnh.h",
    "bsp/peripherals/gnss-sensors/gnss/dijun_gnss_bridge.c",
    "bsp/peripherals/gnss-sensors/gnss/dijun_gnss_proto.h",
    "bsp/peripherals/gnss-sensors/gnss/dijun_gnss_sidecar_runner.c",
    "bsp/peripherals/gnss-sensors/gnss/dijun_mtk_mnl_proto.h",
    "bsp/peripherals/gnss-sensors/gnss/dijun_nlp_resolver.c",
    "bsp/peripherals/gnss-sensors/gnss/tests/test_b000030_t1b_agnss_proxy.c",
    "bsp/peripherals/gnss-sensors/gnss/tests/test_b000030_t1c_baro_qnh.c",
    "bsp/peripherals/gnss-sensors/gnss/tests/test_b000030_t1d_gnss_meas_codec.c",
    "bsp/peripherals/gnss-sensors/gnss/tests/test_b000030_t2a_runner_meas_and_seed.c",
    "bsp/peripherals/gnss-sensors/gnss/tests/test_b000030_t2b_bridge_qnh_meas_geofence.c",
    "bsp/peripherals/gnss-sensors/gnss/vendor_gnss_adapter.c",
    "bsp/security-codesign/enforcing-boot-guard/configs/selinux_delta_b000030_gnss_full.cil",
    "bsp/sidecar-init/dijun_sidecar_init.c",
)

MIDDOT_U00B7 = "\u00b7"
MIDDOT_U30FB = "\u30fb"

# Build forbidden regexes without literal self-matches (match net_handle/network_handle = 1ULL and ternary : 1ULL)
NET_HANDLE_1ULL_RE = re.compile(
    r"\b(?:net|network)_handle\b\s*(?:=(?!=)\s*" + "1ULL" + r"\b|[^;]{0,160}?:\s*" + "1ULL" + r"\b)"
)
FORBIDDEN_CODE_PATTERNS = [
    ("net_handle_1ULL", NET_HANDLE_1ULL_RE),
    ("aol_geofence", re.compile("/dev/" + "aol_geofence")),
    ("fchmod_call", re.compile(r"\bfchmod" + r"\s*\(")),
    ("abort_call", re.compile(r"\babort" + r"\s*\(")),
]


def strip_c_like_comments(text: str) -> str:
    """Strip // and /* */ comments while preserving string/char literals and newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    state = "code"
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line_comment"
                i += 2
            elif ch == "/" and nxt == "*":
                state = "block_comment"
                i += 2
            elif ch == '"':
                out.append(ch)
                state = "dq_str"
                i += 1
            elif ch == "'":
                out.append(ch)
                state = "sq_str"
                i += 1
            else:
                out.append(ch)
                i += 1
        elif state == "line_comment":
            if ch == "\n":
                out.append("\n")
                state = "code"
            i += 1
        elif state == "block_comment":
            if ch == "*" and nxt == "/":
                out.append(" ")
                state = "code"
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        elif state == "dq_str":
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
            elif ch == '"':
                state = "code"
                i += 1
            else:
                i += 1
        elif state == "sq_str":
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
            elif ch == "'":
                state = "code"
                i += 1
            else:
                i += 1
    return "".join(out)


def validate_delta_cils_dual_state(data: dict[str, Any], cil_path: Path) -> str:
    """Validate DELTA_CILS.json in either unregistered (pre-merge) or registered (post-merge) state."""
    if not cil_path.is_file():
        raise AssertionError(f"Missing CIL file: {cil_path}")
    repo_deltas = data.get("repo_deltas")
    inline_deltas = data.get("inline_deltas", [])
    if not isinstance(repo_deltas, list) or not isinstance(inline_deltas, list):
        raise AssertionError("DELTA_CILS.json repo_deltas/inline_deltas must be lists")
    total = data.get("delta_cils_total")
    repo_cnt = data.get("repo_deltas_count")
    if repo_cnt != len(repo_deltas):
        raise AssertionError(f"repo_deltas_count={repo_cnt} != len(repo_deltas)={len(repo_deltas)}")
    if total != len(repo_deltas) + len(inline_deltas):
        raise AssertionError(f"delta_cils_total={total} != {len(repo_deltas)}+{len(inline_deltas)}")
    if total < 27:
        raise AssertionError(f"Expected delta_cils_total >= 27, got {total}")

    cil_bytes = cil_path.read_bytes()
    cil_size = len(cil_bytes)
    cil_sha = hashlib.sha256(cil_bytes).hexdigest()

    matches = [
        item for item in repo_deltas
        if isinstance(item, dict) and str(item.get("repo_relpath", "")).endswith("selinux_delta_b000030_gnss_full.cil")
    ]
    if not matches:
        return "unregistered"
    if len(matches) != 1:
        raise AssertionError(f"Expected at most 1 registration of W3 CIL, got {len(matches)}")
    entry = matches[0]
    if entry.get("repo_relpath") != W3_CIL_REPO_REL:
        raise AssertionError(f"Unexpected repo_relpath: {entry.get('repo_relpath')!r} != {W3_CIL_REPO_REL!r}")
    if entry.get("bytes") != cil_size:
        raise AssertionError(f"Registered bytes mismatch: {entry.get('bytes')} != {cil_size}")
    if entry.get("sha256") != cil_sha:
        raise AssertionError(f"Registered sha256 mismatch: {entry.get('sha256')} != {cil_sha}")
    return "registered"


def collect_w123_files() -> list[Path]:
    """Return the explicit static 28-file W1+W2+W3 allowlist."""
    assert len(W123_EXPLICIT_FILES) == 28
    assert len(set(W123_EXPLICIT_FILES)) == 28
    return [BSP_ROOT / rel for rel in W123_EXPLICIT_FILES]


class TestB000030W3GnssFullClosure(unittest.TestCase):
    def test_01_selinux_delta_strict_3_rules(self) -> None:
        self.assertTrue(W3_CIL.is_file(), f"Missing {W3_CIL}")
        raw = W3_CIL.read_text(encoding="utf-8")
        self.assertNotIn(MIDDOT_U00B7, raw)
        self.assertNotIn(MIDDOT_U30FB, raw)

        rules = [
            ln.strip()
            for ln in raw.splitlines()
            if ln.strip() and not ln.strip().startswith(";")
        ]
        self.assertEqual(
            rules,
            EXPECTED_F5_RULES,
            f"Expected exact 5 minimal GNSS rules, got {rules}",
        )
        joined = "\n".join(rules)
        for tok in FORBIDDEN_CIL_TOKENS:
            self.assertNotIn(tok, joined, f"Forbidden CIL token {tok!r} in rules")
        self.assertNotRegex(joined, r"\ball\b", "Wildcard 'all' forbidden in CIL rules")
        # b000034 least-privilege negative assertions
        self.assertNotIn("dev_null_file", joined)
        self.assertNotIn("dijun_gnss_bridge", joined)
        self.assertNotIn("ioctl", joined)
        ril_etc = [r for r in rules if "vendor_etc_file_40" in r]
        self.assertEqual(ril_etc, ["(allow dijun_sidecar_ril vendor_etc_file_40 (file (getattr open read)))"])
        self.assertNotIn("(dir ", ril_etc[0])
        for bad_perm in ("write", "execute", "append", "unlink", "setattr", "search"):
            self.assertNotIn(bad_perm, ril_etc[0])
        ril_watch = [r for r in rules if "dijun_sidecar_data_file" in r]
        self.assertEqual(ril_watch, ["(allow dijun_sidecar_ril dijun_sidecar_data_file (file (watch)))"])

    def test_02_delta_cils_json_dual_state(self) -> None:
        self.assertTrue(DELTA_CILS.is_file())
        data = json.loads(DELTA_CILS.read_text(encoding="utf-8"))
        state = validate_delta_cils_dual_state(data, W3_CIL)
        self.assertIn(state, ("unregistered", "registered"))

        # Self-test dual-state validator against synthetic registered/tampered/duplicate cases
        raw_bytes = W3_CIL.read_bytes()
        good_entry = {
            "label": "b000030_gnss_full_f5_backlight",
            "repo_relpath": W3_CIL_REPO_REL,
            "bytes": len(raw_bytes),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        }
        base_repos = [
            x for x in data["repo_deltas"]
            if not str(x.get("repo_relpath", "")).endswith("selinux_delta_b000030_gnss_full.cil")
        ]
        inline = data.get("inline_deltas", [])
        unreg = {
            "repo_deltas": list(base_repos),
            "repo_deltas_count": len(base_repos),
            "inline_deltas": inline,
            "delta_cils_total": len(base_repos) + len(inline),
        }
        self.assertEqual(validate_delta_cils_dual_state(unreg, W3_CIL), "unregistered")

        reg_ok = {
            "repo_deltas": [*base_repos, good_entry],
            "repo_deltas_count": len(base_repos) + 1,
            "inline_deltas": inline,
            "delta_cils_total": len(base_repos) + 1 + len(inline),
        }
        self.assertEqual(validate_delta_cils_dual_state(reg_ok, W3_CIL), "registered")

        reg_bad_sha = {
            "repo_deltas": [*base_repos, {**good_entry, "sha256": "0" * 64}],
            "repo_deltas_count": len(base_repos) + 1,
            "inline_deltas": inline,
            "delta_cils_total": len(base_repos) + 1 + len(inline),
        }
        with self.assertRaises(AssertionError):
            validate_delta_cils_dual_state(reg_bad_sha, W3_CIL)

        reg_bad_sz = {
            "repo_deltas": [*base_repos, {**good_entry, "bytes": len(raw_bytes) + 1}],
            "repo_deltas_count": len(base_repos) + 1,
            "inline_deltas": inline,
            "delta_cils_total": len(base_repos) + 1 + len(inline),
        }
        with self.assertRaises(AssertionError):
            validate_delta_cils_dual_state(reg_bad_sz, W3_CIL)

        reg_dup = {
            "repo_deltas": [*base_repos, good_entry, good_entry],
            "repo_deltas_count": len(base_repos) + 2,
            "inline_deltas": inline,
            "delta_cils_total": len(base_repos) + 2 + len(inline),
        }
        with self.assertRaises(AssertionError):
            validate_delta_cils_dual_state(reg_dup, W3_CIL)

    def test_03_cn_agps_profiles_conf2_xml(self) -> None:
        self.assertTrue(AGPS_XML.is_file(), f"Missing {AGPS_XML}")
        raw = AGPS_XML.read_text(encoding="utf-8")
        self.assertNotIn(MIDDOT_U00B7, raw)
        self.assertNotIn(MIDDOT_U30FB, raw)

        root = ET.fromstring(raw)
        self.assertEqual(root.tag, "mtk_agps_profiles")

        cur_supl = root.find("cur_supl_profile")
        self.assertIsNotNone(cur_supl)
        assert cur_supl is not None
        self.assertEqual(cur_supl.attrib.get("addr"), "supl.bd-caict.com")
        self.assertEqual(cur_supl.attrib.get("port"), "7275")
        self.assertEqual(cur_supl.attrib.get("tls"), "true")

        cur_ssr = root.find("cur_up_ssr_profile")
        self.assertIsNotNone(cur_ssr)
        assert cur_ssr is not None
        self.assertEqual(cur_ssr.attrib.get("addr"), "ppp.bd-caict.com")
        self.assertEqual(cur_ssr.attrib.get("port"), "7275")
        self.assertEqual(cur_ssr.attrib.get("tls"), "true")

        up_set = root.find("up_setting")
        self.assertIsNotNone(up_set)
        assert up_set is not None
        self.assertEqual(up_set.attrib.get("aosp_profile_enable"), "true")
        self.assertEqual(up_set.attrib.get("up_ssr_enable"), "true")

    def test_04_nlp_config_json(self) -> None:
        self.assertTrue(NLP_JSON.is_file(), f"Missing {NLP_JSON}")
        raw = NLP_JSON.read_text(encoding="utf-8")
        self.assertNotIn(MIDDOT_U00B7, raw)
        self.assertNotIn(MIDDOT_U30FB, raw)

        cfg = json.loads(raw)
        self.assertIs(cfg.get("qepo_enabled"), False)
        self.assertIs(cfg.get("nlp_emit_hw_location"), False)
        for key_name in (
            "geolocate_api_key",
            "amap_network_api_key",
            "tencent_network_api_key",
            "tencent_ip_api_key",
            "amap_ip_api_key",
        ):
            self.assertEqual(cfg.get(key_name, ""), "")

    def test_05_all_w123_files_hygiene_and_forbidden_patterns(self) -> None:
        files = collect_w123_files()
        self.assertEqual(len(files), 28)
        this_file = Path(__file__).resolve()

        violations: list[str] = []
        for fp in files:
            self.assertTrue(fp.is_file(), f"Missing allowlisted file: {fp}")
            raw = fp.read_text(encoding="utf-8")
            if MIDDOT_U00B7 in raw:
                violations.append(f"{fp.relative_to(BSP_ROOT)}: contains U+00B7")
            if MIDDOT_U30FB in raw:
                violations.append(f"{fp.relative_to(BSP_ROOT)}: contains U+30FB")

            if fp.resolve() == this_file:
                continue

            if fp.suffix in (".c", ".h", ".cpp", ".hpp", ".ets", ".ts", ".js", ".mjs"):
                body = strip_c_like_comments(raw)
            else:
                body = raw

            for label, rx in FORBIDDEN_CODE_PATTERNS:
                for m in rx.finditer(body):
                    lineno = body.count("\n", 0, m.start()) + 1
                    snippet = m.group(0).replace("\n", " ").strip()[:100]
                    violations.append(
                        f"{fp.relative_to(BSP_ROOT)}:{lineno}: forbidden {label}: {snippet}"
                    )

        self.assertEqual(violations, [], "Hygiene/forbidden pattern violations:\n" + "\n".join(violations))

    def test_06_f3_net_handle_regex_self_test(self) -> None:
        lit = "1" + "ULL"
        positives = [
            f"net_handle = {lit};",
            f"network_handle = {lit};",
            f"net_handle = connected ? 0ULL : {lit};",
            f"network_handle = has_net ? 123ULL : {lit};",
            f"cfg.net_handle = ready\n    ? 0ULL\n    : {lit};",
            f"uint64_t h = (net_handle != 0ULL) ? net_handle : {lit};",
        ]
        negatives = [
            "net_handle = 0ULL;",
            "network_handle = 0ULL;",
            f"g_agnss_last_try_ms = now_ms ? now_ms : {lit};",
            f"uint64_t mask = {lit} << 3;",
            f"net_handle = (flags & {lit}) ? 0ULL : 2ULL;",
            "int ok = ready ? 0 : 1;",
        ]
        for sample in positives:
            self.assertRegex(sample, NET_HANDLE_1ULL_RE, f"Failed to detect forbidden form: {sample}")
        for sample in negatives:
            self.assertNotRegex(sample, NET_HANDLE_1ULL_RE, f"False positive on allowed form: {sample}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
