#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
verify_enforcing_avc_43_gate.py -- Wave R3 (P1-12 / NEW-C) Enforcing AVC
7-Category Classifier, HMOS Stock Noise Whitelist, and 7-Neverallow + NEW-C
Zero-Relaxation Gate.

Capabilities:
  1. Parses Enforcing kernel dmesg logs for BOTH standard `audit(...): avc: denied`
     lines and non-audit `[T1] avc: denied { set } for parameter=...` lines (e.g.
     R6 boot L9143 hisecd parameter_service), while ignoring `avc: granted` entries.
  2. Classifies 100% of denied AVCs into the 7 canonical Wave R3 categories and
     rejects any unclassified AVC, any `permissive=1` denial, or any forbidden
     regression (such as `dijun_xring_perf_daemon` capability:kill / signull).
  3. Supports two gate modes:
       - `r6_baseline`: verifies historical R6 boot (43) / post (187) captures.
       - `r3_post_fix_strict`: enforces post-Wave-R3 convergence (0 perf_daemon
         system-domain blind /proc scans, 0 sidecar_cam/sm debugfs/tracefs/PSI
         probes, 0 regressions, 0 unclassified).
  4. Audits all repo SELinux `.cil` files against the 7 `neverallow` + `NEW-C`
     write-protection + `memmgrservice` isolation forbidden-allow matrix.
  5. Optionally audits compiled `policy.31` / `developer_policy` binary AVTABs
     via `newc_min_av_inspect` to prove all 34 MUST_DENY invariants hold in binary.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
GUARD_ROOT = SCRIPT_DIR.parent
DEFAULT_CONFIG_PATH = GUARD_ROOT / "configs" / "avc_regression_whitelist_r3.json"

AVC_LINE_RE = re.compile(
    r"(?:audit\((?P<audit_ts>[^:]+):(?P<serial>\d+)\):\s*)?"
    r"avc:\s+(?P<decision>denied|granted)\s+\{\s*(?P<perm>[^}]+?)\s*\}\s+for\s+(?P<rest>.*)"
)
KV_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')
TS_RE = re.compile(r"^\[\s*([0-9]+(?:\.[0-9]+)?)\]")

CIL_TOKEN_RE = re.compile(r'\(|\)|"[^"]*"|[^\s()]+')


def extract_selinux_type(context: str) -> str:
    if not context:
        return ""
    parts = context.split(":")
    if len(parts) >= 3:
        return parts[2]
    return context


def normalize_perm(perm: str) -> str:
    return " ".join(perm.strip().split())


def parse_avc_lines(lines: list[str]) -> dict[str, Any]:
    denied: list[dict[str, Any]] = []
    granted_ignored = 0
    for lineno, raw in enumerate(lines, 1):
        m = AVC_LINE_RE.search(raw)
        if not m:
            continue
        if m.group("decision") == "granted":
            granted_ignored += 1
            continue
        kv = {k: v.strip('"') for k, v in KV_RE.findall(m.group("rest"))}
        ts_m = TS_RE.match(raw)
        sc_raw = kv.get("scontext", "")
        tc_raw = kv.get("tcontext", "")
        denied.append(
            {
                "line": lineno,
                "ts": float(ts_m.group(1)) if ts_m else None,
                "serial": int(m.group("serial")) if m.group("serial") else None,
                "has_audit_prefix": m.group("serial") is not None,
                "perm": normalize_perm(m.group("perm")),
                "scontext": sc_raw,
                "tcontext": tc_raw,
                "sc": extract_selinux_type(sc_raw),
                "tc": extract_selinux_type(tc_raw),
                "tclass": kv.get("tclass", ""),
                "comm": kv.get("comm", ""),
                "name": kv.get("name", ""),
                "path": kv.get("path", ""),
                "parameter": kv.get("parameter", ""),
                "ioctlcmd": kv.get("ioctlcmd", ""),
                "capability": kv.get("capability", ""),
                "permissive": kv.get("permissive", ""),
            }
        )
    return {"denied": denied, "granted_ignored": granted_ignored}


def _match_list(val: str, allowed: list[str]) -> bool:
    return "*" in allowed or val in allowed


def _match_rule(evt: dict[str, Any], rule: dict[str, Any]) -> bool:
    exact_tuples = rule.get("exact_tuples")
    if exact_tuples is not None:
        tup = [evt["sc"], evt["tc"], evt["tclass"], evt["perm"]]
        return tup in exact_tuples
    if not _match_list(evt["sc"], rule.get("scontext", [])):
        return False
    if not _match_list(evt["tc"], rule.get("tcontext", [])):
        return False
    if not _match_list(evt["tclass"], rule.get("tclass", [])):
        return False
    allowed_perms = rule.get("perms", [])
    if "*" in allowed_perms or evt["perm"] in allowed_perms:
        return True
    evt_tokens = evt["perm"].split()
    return bool(evt_tokens) and all(tok in allowed_perms for tok in evt_tokens)


def evaluate_events(
    events: list[dict[str, Any]],
    cfg: dict[str, Any],
    mode: str,
    log_kind: str,
) -> dict[str, Any]:
    if mode not in cfg["modes"]:
        raise ValueError(f"Unknown mode: {mode}")
    mode_cfg = cfg["modes"][mode]
    allow_fixed = bool(mode_cfg["allow_source_fixed_categories"])

    cat_counts: Counter[str] = Counter()
    rule_counts: Counter[str] = Counter()
    forbidden_hits: list[dict[str, Any]] = []
    unclassified: list[dict[str, Any]] = []
    permissive_1_hits: list[dict[str, Any]] = []
    strict_violations: list[dict[str, Any]] = []
    by_tuple: Counter[tuple[str, str, str, str, str]] = Counter()

    for evt in events:
        if evt.get("permissive") == "1":
            permissive_1_hits.append(evt)

        is_forbidden = False
        for freg in cfg.get("forbidden_regressions", []):
            if _match_rule(evt, freg):
                forbidden_hits.append({"rule_id": freg["id"], "event": evt})
                is_forbidden = True
                break
        if is_forbidden:
            continue

        matched_cat = None
        matched_rule = None
        for cat in cfg.get("categories", []):
            for rule in cat.get("rules", []):
                if _match_rule(evt, rule):
                    matched_cat = cat
                    matched_rule = rule
                    break
            if matched_cat is not None:
                break

        if matched_cat is None or matched_rule is None:
            unclassified.append(evt)
            continue

        cat_id = matched_cat["id"]
        rule_id = matched_rule["id"]
        cat_counts[cat_id] += 1
        rule_counts[rule_id] += 1
        by_tuple[(cat_id, evt["sc"], evt["tc"], evt["tclass"], evt["perm"])] += 1

    if not allow_fixed:
        for cat in cfg.get("categories", []):
            if cat.get("disposition") != "SOURCE_FIXED_WAVE_R3":
                continue
            for rule in cat.get("rules", []):
                smax = rule.get("strict_max")
                if smax is not None and rule_counts[rule["id"]] > int(smax):
                    strict_violations.append(
                        {
                            "category": cat["id"],
                            "rule_id": rule["id"],
                            "observed": rule_counts[rule["id"]],
                            "strict_max": int(smax),
                        }
                    )

    max_key = "max_boot_total" if log_kind == "boot" else "max_post_total"
    max_total = int(mode_cfg[max_key])
    failures: list[str] = []
    if len(events) > max_total:
        failures.append(f"{log_kind}: denied_total={len(events)} > max={max_total}")
    if len(forbidden_hits) > int(mode_cfg["max_forbidden_regressions"]):
        failures.append(f"{log_kind}: forbidden_regressions={len(forbidden_hits)} > 0")
    if len(permissive_1_hits) > int(mode_cfg["max_permissive_1"]):
        failures.append(f"{log_kind}: permissive_1_avcs={len(permissive_1_hits)} > 0")
    if len(unclassified) > int(mode_cfg["max_unclassified"]):
        failures.append(f"{log_kind}: unclassified_avcs={len(unclassified)} > 0")
    if strict_violations:
        failures.append(
            f"{log_kind}: strict_source_fixed_violations={len(strict_violations)} "
            + str(strict_violations)
        )

    return {
        "log_kind": log_kind,
        "mode": mode,
        "ok": len(failures) == 0,
        "denied_total": len(events),
        "unique_rules": len(by_tuple),
        "category_counts": dict(sorted(cat_counts.items())),
        "rule_counts": dict(sorted(rule_counts.items())),
        "forbidden_hits": forbidden_hits,
        "permissive_1_count": len(permissive_1_hits),
        "unclassified_count": len(unclassified),
        "unclassified_samples": unclassified[:10],
        "strict_violations": strict_violations,
        "failures": failures,
    }


def strip_cil_comments(text: str) -> str:
    out_lines: list[str] = []
    for line in text.splitlines():
        in_quote = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if ch == '"':
                in_quote = not in_quote
            elif ch == ";" and not in_quote:
                cut = idx
                break
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def parse_cil_sexprs(cleaned: str) -> tuple[list[Any], list[str]]:
    tokens = CIL_TOKEN_RE.findall(cleaned)
    stack: list[list[Any]] = [[]]
    errors: list[str] = []
    for tok in tokens:
        if tok == "(":
            node: list[Any] = []
            stack[-1].append(node)
            stack.append(node)
        elif tok == ")":
            if len(stack) == 1:
                errors.append("unexpected closing parenthesis in CIL")
            else:
                stack.pop()
        else:
            stack[-1].append(tok)
    if len(stack) != 1:
        errors.append(f"unclosed CIL S-expression (depth={len(stack) - 1})")
    return stack[0], errors


def _format_sexpr(node: Any) -> str:
    if isinstance(node, list):
        return "(" + " ".join(_format_sexpr(x) for x in node) + ")"
    return str(node)


def _flatten_atoms(node: Any) -> list[str]:
    if isinstance(node, list):
        out: list[str] = []
        for item in node:
            out.extend(_flatten_atoms(item))
        return out
    return [str(node)]


def _walk_cil_nodes(nodes: list[Any]):
    for node in nodes:
        if not isinstance(node, list) or not node:
            continue
        yield node
        for child in node:
            if isinstance(child, list):
                yield from _walk_cil_nodes([child])


def audit_cil_text_with_errors(
    text: str, source_label: str, cfg: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[str]]:
    cleaned = strip_cil_comments(text)
    trees, parse_errors = parse_cil_sexprs(cleaned)
    guard_cfg = cfg["seven_neverallow_and_newc_guards"]
    allow_guards = [
        (
            g,
            re.compile(g["sc_regex"]),
            re.compile(g["tc_regex"]),
            set(g["perms"]),
        )
        for g in guard_cfg.get("forbidden_cil_allows", [])
    ]
    allowx_guards = [
        (
            g,
            re.compile(g["sc_regex"]),
            re.compile(g["tc_regex"]),
            re.compile(g["cls_regex"]),
            str(g.get("xperm_kind", "ioctl")),
        )
        for g in guard_cfg.get("forbidden_cil_allowx", [])
    ]
    violations: list[dict[str, Any]] = []

    for node in _walk_cil_nodes(trees):
        head = node[0]
        if not isinstance(head, str):
            continue
        if head == "allow" and len(node) >= 4:
            sc_raw, tc_raw, perm_spec = node[1], node[2], node[3]
            if not isinstance(sc_raw, str) or not isinstance(tc_raw, str):
                continue
            effective_tc = sc_raw if tc_raw == "self" else tc_raw
            if isinstance(perm_spec, list) and len(perm_spec) >= 2 and isinstance(perm_spec[0], str):
                cls = perm_spec[0]
                atoms = _flatten_atoms(perm_spec[1:])
                perm_set = set(atoms)
                wildcard = ("all" in perm_set) or ("not" in perm_set)
                for g, sc_re, tc_re, bad_perms in allow_guards:
                    if cls != g["cls"]:
                        continue
                    if not sc_re.match(sc_raw) or not tc_re.match(effective_tc):
                        continue
                    overlap = sorted(bad_perms) if wildcard else sorted(perm_set & bad_perms)
                    if overlap:
                        violations.append(
                            {
                                "guard_id": g["id"],
                                "kind": "allow",
                                "source": source_label,
                                "rule": _format_sexpr(node),
                                "resolved_tc": effective_tc,
                                "matched_perms": overlap,
                            }
                        )
            elif isinstance(perm_spec, str):
                # Named classpermissionset reference: Fail-Closed when (sc, tc) hits a guard
                for g, sc_re, tc_re, bad_perms in allow_guards:
                    if sc_re.match(sc_raw) and tc_re.match(effective_tc):
                        violations.append(
                            {
                                "guard_id": g["id"],
                                "kind": "allow_named_permset",
                                "source": source_label,
                                "rule": _format_sexpr(node),
                                "resolved_tc": effective_tc,
                                "matched_perms": sorted(bad_perms),
                            }
                        )
        elif head == "allowx" and len(node) >= 4:
            sc_raw, tc_raw, xspec = node[1], node[2], node[3]
            if not isinstance(sc_raw, str) or not isinstance(tc_raw, str):
                continue
            effective_tc = sc_raw if tc_raw == "self" else tc_raw
            if isinstance(xspec, list) and len(xspec) >= 2 and isinstance(xspec[0], str) and isinstance(xspec[1], str):
                xkind, cls = xspec[0], xspec[1]
                for g, sc_re, tc_re, cls_re, want_xkind in allowx_guards:
                    if xkind != want_xkind or not cls_re.match(cls):
                        continue
                    if sc_re.match(sc_raw) and tc_re.match(effective_tc):
                        violations.append(
                            {
                                "guard_id": g["id"],
                                "kind": "allowx",
                                "source": source_label,
                                "rule": _format_sexpr(node),
                                "resolved_tc": effective_tc,
                                "matched_perms": [xkind],
                            }
                        )
                for g, sc_re, tc_re, bad_perms in allow_guards:
                    if cls != g["cls"] or xkind not in bad_perms:
                        continue
                    if sc_re.match(sc_raw) and tc_re.match(effective_tc):
                        violations.append(
                            {
                                "guard_id": g["id"],
                                "kind": "allowx_hits_allow_guard",
                                "source": source_label,
                                "rule": _format_sexpr(node),
                                "resolved_tc": effective_tc,
                                "matched_perms": [xkind],
                            }
                        )
            elif isinstance(xspec, str):
                # Named permissionx reference: Fail-Closed on forbidden (sc, tc)
                for g, sc_re, tc_re, _cls_re, want_xkind in allowx_guards:
                    if sc_re.match(sc_raw) and tc_re.match(effective_tc):
                        violations.append(
                            {
                                "guard_id": g["id"],
                                "kind": "allowx_named_permset",
                                "source": source_label,
                                "rule": _format_sexpr(node),
                                "resolved_tc": effective_tc,
                                "matched_perms": [want_xkind],
                            }
                        )

    return violations, [f"{source_label}: {err}" for err in parse_errors]


def audit_cil_text(text: str, source_label: str, cfg: dict[str, Any]) -> list[dict[str, Any]]:
    violations, _ = audit_cil_text_with_errors(text, source_label, cfg)
    return violations


def _candidate_workspace_roots(bsp_root: Path, workspace_root: Path | None = None) -> list[Path]:
    cands: list[Path] = []
    if workspace_root is not None:
        cands.append(workspace_root.resolve())
        return cands
    for env_key in ("UNIOHOS_WORKSPACE_ROOT", "DIJUN_REPO_ROOT"):
        val = os.environ.get(env_key, "").strip()
        if val:
            cands.append(Path(val).resolve())
    # Standard checkout: <workspace>/src/xiaomi-dijun-bsp
    if len(bsp_root.parents) >= 2:
        cands.append(bsp_root.parents[1].resolve())
    # Sibling main workspace when running inside a git worktree:
    # <parent>/dijun-worktrees/<wt>/src/xiaomi-dijun-bsp -> <parent>/dijun
    for anc in bsp_root.parents:
        cands.append(anc.resolve())
        sibling_dijun = anc.parent / "dijun"
        if sibling_dijun.is_dir():
            cands.append(sibling_dijun.resolve())
    uniq: list[Path] = []
    seen: set[Path] = set()
    for c in cands:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    return uniq


def discover_default_cil_files_strict(
    bsp_root: Path,
    workspace_root: Path | None = None,
    delta_json_path: Path | None = None,
) -> tuple[list[Path], list[str]]:
    found: set[Path] = set()
    missing: list[str] = []
    delta_json = delta_json_path if delta_json_path is not None else (GUARD_ROOT / "configs" / "DELTA_CILS.json")
    if not delta_json.is_file():
        missing.append(f"missing_delta_registry:{delta_json}")
        return [], missing

    meta = json.loads(delta_json.read_text(encoding="utf-8"))
    ws_roots = _candidate_workspace_roots(bsp_root.resolve(), workspace_root=workspace_root)
    prefix = "src/xiaomi-dijun-bsp/"
    repo_deltas = meta.get("repo_deltas", [])
    if not repo_deltas:
        missing.append("empty_delta_registry:repo_deltas")

    for item in repo_deltas:
        rel = str(item.get("repo_relpath", "")).strip()
        if not rel:
            missing.append("malformed_delta_entry:empty_repo_relpath")
            continue
        resolved: Path | None = None
        if rel.startswith(prefix):
            p = bsp_root / rel[len(prefix) :]
            if p.is_file():
                resolved = p.resolve()
        else:
            for ws in ws_roots:
                p = ws / rel
                if p.is_file():
                    resolved = p.resolve()
                    break
        if resolved is not None:
            found.add(resolved)
        else:
            missing.append(rel)

    for subdir in [
        bsp_root / "bsp/security-codesign/enforcing-boot-guard/configs",
        bsp_root / "bsp/perf-standby/selinux",
        bsp_root / "bsp/camera-daemon/selinux",
    ]:
        if subdir.is_dir():
            for p in subdir.glob("*.cil"):
                if p.is_file():
                    found.add(p.resolve())

    return sorted(found), sorted(set(missing))


def discover_default_cil_files(
    bsp_root: Path, workspace_root: Path | None = None
) -> list[Path]:
    found, _ = discover_default_cil_files_strict(bsp_root, workspace_root=workspace_root)
    return found


def audit_cil_files(
    cil_files: list[Path],
    cfg: dict[str, Any],
    missing_files: list[str] | None = None,
) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []
    parse_errors: list[str] = []
    missing: list[str] = list(missing_files or [])
    scanned = 0
    for p in cil_files:
        if not p.is_file():
            missing.append(str(p))
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        viols, perrs = audit_cil_text_with_errors(text, str(p), cfg)
        violations.extend(viols)
        parse_errors.extend(perrs)
        scanned += 1
    failures: list[str] = []
    if scanned == 0:
        failures.append("zero_cil_files_scanned (Fail-Closed)")
    if missing:
        failures.append(f"missing_cil_files={len(missing)}: {missing[:5]}")
    if parse_errors:
        failures.append(f"cil_parse_errors={len(parse_errors)}: {parse_errors[:5]}")
    if violations:
        failures.append(f"cil_guard_violations={len(violations)}")
    return {
        "ok": len(failures) == 0,
        "files_scanned": scanned,
        "missing_files": sorted(set(missing)),
        "parse_errors": parse_errors,
        "violations": violations,
        "failures": failures,
    }


def load_and_evaluate_log(
    log_path: Path,
    cfg: dict[str, Any],
    mode: str,
    log_kind: str,
) -> dict[str, Any]:
    if not log_path.is_file():
        return {
            "log_kind": log_kind,
            "mode": mode,
            "ok": False,
            "denied_total": 0,
            "unique_rules": 0,
            "category_counts": {},
            "rule_counts": {},
            "forbidden_hits": [],
            "permissive_1_count": 0,
            "unclassified_count": 0,
            "unclassified_samples": [],
            "strict_violations": [],
            "granted_ignored": 0,
            "error": f"missing_log_file: {log_path}",
            "failures": [f"{log_kind}: missing_log_file ({log_path})"],
        }
    raw_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    non_empty = [ln for ln in raw_lines if ln.strip()]
    if not non_empty:
        return {
            "log_kind": log_kind,
            "mode": mode,
            "ok": False,
            "denied_total": 0,
            "unique_rules": 0,
            "category_counts": {},
            "rule_counts": {},
            "forbidden_hits": [],
            "permissive_1_count": 0,
            "unclassified_count": 0,
            "unclassified_samples": [],
            "strict_violations": [],
            "granted_ignored": 0,
            "error": f"empty_log_file: {log_path}",
            "failures": [f"{log_kind}: empty_log_file (0 non-empty lines)"],
        }
    has_dmesg_or_avc = any(TS_RE.match(ln) or AVC_LINE_RE.search(ln) for ln in non_empty)
    if not has_dmesg_or_avc:
        return {
            "log_kind": log_kind,
            "mode": mode,
            "ok": False,
            "denied_total": 0,
            "unique_rules": 0,
            "category_counts": {},
            "rule_counts": {},
            "forbidden_hits": [],
            "permissive_1_count": 0,
            "unclassified_count": 0,
            "unclassified_samples": [],
            "strict_violations": [],
            "granted_ignored": 0,
            "error": f"invalid_log_format: {log_path}",
            "failures": [f"{log_kind}: invalid_log_format (no kernel timestamp or avc lines)"],
        }
    parsed = parse_avc_lines(raw_lines)
    ev = evaluate_events(parsed["denied"], cfg, mode, log_kind)
    ev["granted_ignored"] = parsed["granted_ignored"]
    ev["total_non_empty_lines"] = len(non_empty)
    return ev


def audit_binary_policies(
    policies: list[Path],
    av_inspect_bin: Path,
    cfg: dict[str, Any],
) -> dict[str, Any]:
    must_deny = cfg["seven_neverallow_and_newc_guards"]["binary_policy_must_deny"]
    query_blob = "\n".join(" ".join(row) for row in must_deny) + "\n"
    results: list[dict[str, Any]] = []
    all_ok = True
    for pol in policies:
        proc = subprocess.run(
            [str(av_inspect_bin), str(pol)],
            input=query_blob,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            all_ok = False
            results.append(
                {
                    "policy": str(pol),
                    "ok": False,
                    "error": f"av_inspect rc={proc.returncode}: {proc.stderr.strip()}",
                }
            )
            continue
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        bad_allows = []
        checked = 0
        for ln in lines:
            if ln.startswith("AV "):
                checked += 1
                parts = ln.split()
                decision = parts[-1] if parts else ""
                if decision != "DENY":
                    bad_allows.append(ln)
        pol_ok = checked == len(must_deny) and len(bad_allows) == 0
        if not pol_ok:
            all_ok = False
        results.append(
            {
                "policy": str(pol),
                "ok": pol_ok,
                "checked": checked,
                "expected": len(must_deny),
                "unexpected_allows": bad_allows,
            }
        )
    return {"ok": all_ok, "policies": results}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Wave R3 Enforcing 43-AVC & 7-Neverallow Gate")
    ap.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    ap.add_argument("--boot-log", type=Path, default=None)
    ap.add_argument("--post-log", type=Path, default=None)
    ap.add_argument("--cil-only", action="store_true", help="Explicitly permit CIL/policy-only run without dmesg logs")
    ap.add_argument("--workspace-root", type=Path, default=None, help="Explicit parent workspace root for sibling repo CIL resolution")
    ap.add_argument("--mode", choices=["r6_baseline", "r3_post_fix_strict"], default="r3_post_fix_strict")
    ap.add_argument("--cil-file", type=Path, action="append", default=[])
    ap.add_argument("--skip-default-cils", action="store_true")
    ap.add_argument("--policy", type=Path, action="append", default=[])
    ap.add_argument("--av-inspect", type=Path, default=None)
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args(argv)

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    bsp_root = GUARD_ROOT.parent.parent.parent
    report: dict[str, Any] = {
        "schema": "dijun.selinux.enforcing_avc_43_gate_report.v1",
        "mode": args.mode,
        "ok": True,
        "logs": {},
        "log_guard_errors": [],
    }

    if not args.cil_only and args.boot_log is None and args.post_log is None:
        report["log_guard_errors"].append(
            "no_log_provided: specify --boot-log and/or --post-log (or pass --cil-only)"
        )
        report["ok"] = False

    if args.boot_log is not None:
        ev = load_and_evaluate_log(args.boot_log, cfg, args.mode, "boot")
        report["logs"]["boot"] = ev
        if not ev["ok"]:
            report["ok"] = False

    if args.post_log is not None:
        ev = load_and_evaluate_log(args.post_log, cfg, args.mode, "post")
        report["logs"]["post"] = ev
        if not ev["ok"]:
            report["ok"] = False

    cil_files: list[Path] = []
    missing_cils: list[str] = []
    if not args.skip_default_cils:
        default_cils, default_missing = discover_default_cil_files_strict(
            bsp_root, workspace_root=args.workspace_root
        )
        cil_files.extend(default_cils)
        missing_cils.extend(default_missing)
    for p in args.cil_file:
        rp = p.resolve()
        if rp.is_file():
            cil_files.append(rp)
        else:
            missing_cils.append(str(p))
    cil_files = sorted(set(cil_files))
    cil_res = audit_cil_files(cil_files, cfg, missing_files=missing_cils)
    report["cil_guard"] = cil_res
    if not cil_res["ok"]:
        report["ok"] = False

    if args.policy:
        if args.av_inspect is None or not args.av_inspect.is_file():
            report["binary_policy_guard"] = {
                "ok": False,
                "error": "missing --av-inspect binary",
            }
            report["ok"] = False
        else:
            bpol_res = audit_binary_policies(args.policy, args.av_inspect, cfg)
            report["binary_policy_guard"] = bpol_res
            if not bpol_res["ok"]:
                report["ok"] = False

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    summary_parts = [
        f"mode={args.mode}",
        f"cil_files={cil_res['files_scanned']}",
        f"cil_missing={len(cil_res['missing_files'])}",
        f"cil_violations={len(cil_res['violations'])}",
    ]
    if report["log_guard_errors"]:
        summary_parts.append(f"log_err={len(report['log_guard_errors'])}")
    for kind, ev in report["logs"].items():
        summary_parts.append(
            f"{kind}_denied={ev['denied_total']}({ev['unique_rules']}u,uncls={ev['unclassified_count']},ok={int(ev['ok'])})"
        )
    if "binary_policy_guard" in report:
        bpg = report["binary_policy_guard"]
        summary_parts.append(f"bpol_ok={int(bpg['ok'])}")
    status = "PASS" if report["ok"] else "FAIL"
    print(f"ENFORCING_AVC_43_GATE {status}: " + " ".join(summary_parts))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
