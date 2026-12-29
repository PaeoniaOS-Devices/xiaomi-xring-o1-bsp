#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Offline validation tests for b000040 Step 2-R4 VIP9000 NPU/HPC DAC rules
in bsp/perf-standby/configs/00c/ueventd.O1_asic.cfg and merged vendor_b:/etc/ueventd.config.

Verifies:
  1) Exact 7 OS4.0.5.0 vendor:/etc/ueventd.rc entries (lines 65-66, 70, 72-74, 77).
  2) Strict OpenHarmony startup_init ueventd_read_cfg.c grammar (section, 4/5 space-delimited
     columns, octal mode, no 0777, /dev/ or /sys/ prefix, numeric or passwd/group uid/gid).
  3) Zero duplicate device rules inside ueventd.O1_asic.cfg.
  4) Resolution of "system" user/group to UID=1000 / GID=1000 (via provided or default map).
  5) Existing u:object_r:dijun_npu_device:s0 SELinux labels for all 7 nodes in file_contexts
     (zero new CIL required).
  6) Hygiene: LF endings, trailing newline, zero middot (U+00B7 / U+30FB).
  7) Negative parser cases: missing node, wrong mode, wrong uid/gid, duplicate rule,
     0777 mode, unknown section, bad prefix, unknown uid/gid name.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
from pathlib import Path

BSP_ROOT = Path(__file__).resolve().parents[3]
UEVENTD_O1_PATH = BSP_ROOT / "bsp/perf-standby/configs/00c/ueventd.O1_asic.cfg"
FILE_CONTEXTS_PATH = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/file_contexts"

EXPECTED_NPU_DAC_RULES: dict[str, tuple[str, str, str]] = {
    "/dev/npu_freq_qos_min": ("0666", "system", "system"),
    "/dev/npu_freq_qos_max": ("0666", "system", "system"),
    "/dev/hpc-rpmsg": ("0666", "system", "system"),
    "/dev/hpc-cdev": ("0444", "system", "system"),
    "/dev/hpc-heap": ("0444", "system", "system"),
    "/dev/hpc-mitee-crypto": ("0444", "system", "system"),
    "/dev/ocm-buf": ("0444", "system", "system"),
}

EXPECTED_NPU_SELINUX_TYPE = "u:object_r:dijun_npu_device:s0"
VALID_SECTIONS = {"device", "sysfs", "firmware"}


def load_id_map(path: Path) -> dict[str, int]:
    mapping: dict[str, int] = {}
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        cols = line.split(":")
        if len(cols) >= 3 and cols[2].isdigit():
            mapping[cols[0]] = int(cols[2])
    return mapping


def decode_ug(token: str, table: dict[str, int]) -> int | None:
    if token.isdigit():
        return int(token, 10)
    return table.get(token)


def parse_ueventd_cfg(
    text: str,
    uids: dict[str, int],
    gids: dict[str, int],
    *,
    allow_duplicates: bool = False,
) -> tuple[list[tuple[str, str, str, str, str | None]], list[str]]:
    errors: list[str] = []
    entries: list[tuple[str, str, str, str, str | None]] = []
    seen_nodes: dict[str, int] = {}
    section: str | None = None

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                errors.append(f"L{lineno}: missing closing bracket in section header: {line}")
                section = None
                continue
            sec = line[1:-1].strip()
            if sec not in VALID_SECTIONS:
                errors.append(f"L{lineno}: unknown section [{sec}]")
                section = None
                continue
            section = sec
            continue
        if section is None:
            errors.append(f"L{lineno}: rule outside any valid section: {line}")
            continue
        if section != "device":
            continue

        # OHOS ueventd_read_cfg.c uses SplitStringExt(p, " ", &count, 5) with strtok_r
        cols = [tok for tok in line.split(" ") if tok]
        if "\t" in line:
            errors.append(f"L{lineno}: tab delimiter unsupported by OHOS SplitStringExt(' '): {line!r}")
            continue
        if len(cols) not in (4, 5):
            errors.append(f"L{lineno}: device rule must have 4 or 5 columns, got {len(cols)}: {line}")
            continue
        node, mode_s, uid_s, gid_s = cols[0], cols[1], cols[2], cols[3]
        param = cols[4] if len(cols) == 5 else None
        if not (node.startswith("/dev/") or node.startswith("/sys/")):
            errors.append(f"L{lineno}: invalid node prefix: {node}")
        if not re.fullmatch(r"0[0-7]{3}", mode_s) or mode_s == "0777":
            errors.append(f"L{lineno}: invalid or forbidden mode {mode_s} for {node}")
        if decode_ug(uid_s, uids) is None:
            errors.append(f"L{lineno}: unknown uid {uid_s!r} for {node}")
        if decode_ug(gid_s, gids) is None:
            errors.append(f"L{lineno}: unknown gid {gid_s!r} for {node}")
        if node in seen_nodes and not allow_duplicates:
            errors.append(f"L{lineno}: duplicate device rule for {node} (first at L{seen_nodes[node]})")
        else:
            seen_nodes[node] = lineno
        entries.append((node, mode_s, uid_s, gid_s, param))

    return entries, errors


def check_expected_npu_rules(
    entries: list[tuple[str, str, str, str, str | None]],
    uids: dict[str, int],
    gids: dict[str, int],
    *,
    label: str,
) -> list[str]:
    errors: list[str] = []
    by_node: dict[str, list[tuple[str, str, str, str, str | None]]] = {}
    for ent in entries:
        by_node.setdefault(ent[0], []).append(ent)

    for node, (exp_mode, exp_uid, exp_gid) in EXPECTED_NPU_DAC_RULES.items():
        hits = by_node.get(node, [])
        if len(hits) != 1:
            errors.append(f"{label}: expected exactly 1 rule for {node}, found {len(hits)}: {hits}")
            continue
        _n, mode_s, uid_s, gid_s, param = hits[0]
        if (mode_s, uid_s, gid_s, param) != (exp_mode, exp_uid, exp_gid, None):
            errors.append(
                f"{label}: rule mismatch for {node}: got {(mode_s, uid_s, gid_s, param)}, "
                f"expected {(exp_mode, exp_uid, exp_gid, None)}"
            )
        if decode_ug(uid_s, uids) != 1000 or decode_ug(gid_s, gids) != 1000:
            errors.append(
                f"{label}: {node} owner {uid_s}:{gid_s} did not resolve to 1000:1000"
            )
    return errors


def check_first_match_precedence(
    entries: list[tuple[str, str, str, str, str | None]],
    *,
    label: str,
) -> list[str]:
    """Ensure no earlier wildcard pattern shadows any of the 7 NPU/HPC nodes."""
    import fnmatch

    errors: list[str] = []
    for node, (exp_mode, exp_uid, exp_gid) in EXPECTED_NPU_DAC_RULES.items():
        matched = None
        for ent in entries:
            if fnmatch.fnmatchcase(node, ent[0]):
                matched = ent
                break
        if matched is None:
            errors.append(f"{label}: no rule matches {node}")
        elif (matched[0], matched[1], matched[2], matched[3]) != (node, exp_mode, exp_uid, exp_gid):
            errors.append(f"{label}: {node} shadowed by earlier rule {matched}")
    return errors


def check_file_contexts(fc_path: Path) -> list[str]:
    errors: list[str] = []
    labels: dict[str, list[str]] = {}
    for raw in fc_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        cols = line.split()
        if len(cols) >= 2:
            labels.setdefault(cols[0], []).append(cols[1])
    for node in EXPECTED_NPU_DAC_RULES:
        got = labels.get(node, [])
        if got != [EXPECTED_NPU_SELINUX_TYPE]:
            errors.append(
                f"{fc_path}: expected {[EXPECTED_NPU_SELINUX_TYPE]} for {node}, got {got}"
            )
    return errors


def run_negative_tests(uids: dict[str, int], gids: dict[str, int]) -> int:
    passed = 0

    def expect_fail(name: str, errs: list[str]) -> None:
        nonlocal passed
        assert errs, f"Negative test {name!r} unexpectedly passed!"
        passed += 1

    # 1. Missing node
    txt_missing = "[device]\n" + "\n".join(
        f"{n} {m} {u} {g}"
        for n, (m, u, g) in EXPECTED_NPU_DAC_RULES.items()
        if n != "/dev/ocm-buf"
    )
    ents, perrs = parse_ueventd_cfg(txt_missing, uids, gids)
    assert not perrs
    expect_fail("missing_node", check_expected_npu_rules(ents, uids, gids, label="neg"))

    # 2. Wrong mode
    txt_bad_mode = txt_missing + "\n/dev/ocm-buf 0660 system system\n"
    ents, perrs = parse_ueventd_cfg(txt_bad_mode, uids, gids)
    assert not perrs
    expect_fail("wrong_mode", check_expected_npu_rules(ents, uids, gids, label="neg"))

    # 3. Wrong owner (root instead of system)
    txt_bad_owner = txt_missing + "\n/dev/ocm-buf 0444 root system\n"
    ents, perrs = parse_ueventd_cfg(txt_bad_owner, uids, gids)
    assert not perrs
    expect_fail("wrong_owner", check_expected_npu_rules(ents, uids, gids, label="neg"))

    # 4. Duplicate entry
    txt_dup = txt_missing + "\n/dev/ocm-buf 0444 system system\n/dev/ocm-buf 0444 system system\n"
    _ents, perrs = parse_ueventd_cfg(txt_dup, uids, gids)
    expect_fail("duplicate_entry", perrs)

    # 5. Forbidden 0777 mode
    _ents, perrs = parse_ueventd_cfg("[device]\n/dev/ocm-buf 0777 system system\n", uids, gids)
    expect_fail("forbidden_0777", perrs)

    # 6. Unknown uid/gid name
    _ents, perrs = parse_ueventd_cfg("[device]\n/dev/ocm-buf 0444 nosuchuser system\n", uids, gids)
    expect_fail("unknown_uid", perrs)

    # 7. Unknown section
    _ents, perrs = parse_ueventd_cfg("[bogus]\n/dev/ocm-buf 0444 system system\n", uids, gids)
    expect_fail("unknown_section", perrs)

    # 8. Invalid node prefix
    _ents, perrs = parse_ueventd_cfg("[device]\n/etc/foo 0444 system system\n", uids, gids)
    expect_fail("invalid_prefix", perrs)

    # 9. Tab delimiter rejected (OHOS SplitStringExt splits on " " only)
    _ents, perrs = parse_ueventd_cfg("[device]\n/dev/ocm-buf\t0444\tsystem\tsystem\n", uids, gids)
    expect_fail("tab_delimiter", perrs)

    # 10. Wildcard shadowing detected
    txt_shadow = "[device]\n/dev/hpc-* 0600 0 0\n" + "\n".join(
        f"{n} {m} {u} {g}" for n, (m, u, g) in EXPECTED_NPU_DAC_RULES.items()
    )
    ents, perrs = parse_ueventd_cfg(txt_shadow, uids, gids)
    assert not perrs
    expect_fail("wildcard_shadow", check_first_match_precedence(ents, label="neg"))

    # 11. Synthetic id-map check for non-1000 system uid/gid
    with tempfile.TemporaryDirectory() as td:
        tp = Path(td)
        pw = tp / "passwd"
        gr = tp / "group"
        pw.write_text("root:x:0:0:::/bin/false\nsystem:x:999:999:::/bin/false\n", encoding="utf-8")
        gr.write_text("root:x:0:\nsystem:x:999:\n", encoding="utf-8")
        bad_u, bad_g = load_id_map(pw), load_id_map(gr)
        txt_ok = "[device]\n" + "\n".join(
            f"{n} {m} {u} {g}" for n, (m, u, g) in EXPECTED_NPU_DAC_RULES.items()
        )
        ents, perrs = parse_ueventd_cfg(txt_ok, bad_u, bad_g)
        assert not perrs
        expect_fail("system_not_1000", check_expected_npu_rules(ents, bad_u, bad_g, label="neg"))

    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ueventd-o1", type=Path, default=UEVENTD_O1_PATH)
    ap.add_argument("--merged-vendor-ueventd", type=Path, default=None)
    ap.add_argument("--file-contexts", type=Path, default=FILE_CONTEXTS_PATH)
    ap.add_argument("--passwd", type=Path, default=None)
    ap.add_argument("--group", type=Path, default=None)
    args = ap.parse_args()

    if args.passwd and args.group:
        uids = load_id_map(args.passwd)
        gids = load_id_map(args.group)
    else:
        uids = {"root": 0, "system": 1000}
        gids = {"root": 0, "system": 1000}

    assert uids.get("system") == 1000 and gids.get("system") == 1000

    raw = args.ueventd_o1.read_bytes()
    assert b"\r" not in raw, f"CRLF found in {args.ueventd_o1}"
    assert raw.endswith(b"\n"), f"Missing trailing LF in {args.ueventd_o1}"
    text = raw.decode("utf-8")
    assert "\u00b7" not in text and "\u30fb" not in text, f"Middot found in {args.ueventd_o1}"

    entries, perrs = parse_ueventd_cfg(text, uids, gids, allow_duplicates=False)
    assert not perrs, f"ueventd.O1_asic.cfg parse errors: {perrs}"
    npu_errs = check_expected_npu_rules(entries, uids, gids, label="ueventd.O1_asic.cfg")
    assert not npu_errs, f"NPU DAC errors: {npu_errs}"
    sh_errs = check_first_match_precedence(entries, label="ueventd.O1_asic.cfg")
    assert not sh_errs, f"Shadow errors: {sh_errs}"

    fc_errs = check_file_contexts(args.file_contexts)
    assert not fc_errs, f"file_contexts errors: {fc_errs}"

    # b000041 Track T4: Verify dijun_npu_bridge.c aligns open() flags with stock 0444/0666 DAC
    npu_bridge_c = BSP_ROOT / "bsp/npu-bridge/src/bridge/dijun_npu_bridge.c"
    if npu_bridge_c.is_file():
        nb_txt = npu_bridge_c.read_text(encoding="utf-8")
        for ro_dev in ("/dev/hpc-cdev", "/dev/hpc-heap", "/dev/ocm-buf"):
            assert f'"{ro_dev}", O_RDWR' not in nb_txt and f'"{ro_dev}",         DIJUN_NPU_DEV_' not in nb_txt or (
                f'"{ro_dev}"' in nb_txt and f'"{ro_dev}", O_RDWR' not in nb_txt
            ), f"dijun_npu_bridge.c must not open 0444 node {ro_dev} with O_RDWR"
        assert '"/dev/hpc-cdev", O_RDONLY | O_CLOEXEC' in nb_txt, (
            "dijun_npu_bridge.c must open /dev/hpc-cdev with O_RDONLY | O_CLOEXEC"
        )
        assert '"/dev/hpc-heap",         DIJUN_NPU_DEV_HPC_HEAP,      O_RDONLY | O_CLOEXEC' in nb_txt, (
            "dijun_npu_bridge.c must probe /dev/hpc-heap with O_RDONLY | O_CLOEXEC"
        )
        assert '"/dev/ocm-buf",          DIJUN_NPU_DEV_OCM_BUF,       O_RDONLY | O_CLOEXEC' in nb_txt, (
            "dijun_npu_bridge.c must probe /dev/ocm-buf with O_RDONLY | O_CLOEXEC"
        )

    neg_ok = run_negative_tests(uids, gids)

    merged_note = "merged_vendor=skipped"
    if args.merged_vendor_ueventd is not None:
        mraw = args.merged_vendor_ueventd.read_bytes()
        assert b"\r" not in mraw and mraw.endswith(b"\n")
        mtext = mraw.decode("utf-8")
        # Merged donor vendor_b:/etc/ueventd.config carries pre-existing named users/groups
        # (e.g., atcmdserver, nfc_host) and pre-existing duplicates for unrelated nodes;
        # validate every rule line strictly on NPU/HPC 7 nodes and syntax/columns.
        all_lines = mtext.splitlines()
        m_entries: list[tuple[str, str, str, str, str | None]] = []
        sec = None
        for ln, rline in enumerate(all_lines, 1):
            s = rline.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("[") and s.endswith("]"):
                sec = s[1:-1].strip()
                assert sec in VALID_SECTIONS, f"merged L{ln}: bad section {sec}"
                continue
            if sec == "device":
                cols = [t for t in s.split(" ") if t]
                assert len(cols) in (4, 5), f"merged L{ln}: bad col count {cols}"
                m_entries.append((cols[0], cols[1], cols[2], cols[3], cols[4] if len(cols) == 5 else None))
        me1 = check_expected_npu_rules(m_entries, uids, gids, label="vendor_b:/etc/ueventd.config")
        assert not me1, f"merged NPU rule errors: {me1}"
        me2 = check_first_match_precedence(m_entries, label="vendor_b:/etc/ueventd.config")
        assert not me2, f"merged shadow errors: {me2}"
        merged_note = f"merged_vendor_rules={len(m_entries)}_7_of_7_unshadowed"

    print(
        f"TEST_B000040_R4_UEVENTD_NPU_DAC=PASS total_rules={len(entries)} "
        f"npu_dac=7/7 file_contexts=7/7(dijun_npu_device) system_ug=1000:1000 "
        f"negative={neg_ok}/11 {merged_note}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
