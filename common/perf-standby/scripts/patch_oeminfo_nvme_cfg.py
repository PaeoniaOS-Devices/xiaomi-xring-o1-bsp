#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Idempotent vendor_b:/etc/init/oeminfo_nvme.cfg disabler and Fail-Closed verifier.

Follows the exact disabled-service convention used by vendor_b:/etc/init/mhcserver.cfg:
  1. Removes obsolete early-fs/job commands targeting non-existent Huawei partitions
     or launching oeminfo_nvme_server (start oeminfo_nvme_server, wait proinfo/oeminfo/
     nvme//dev/nve0, chown ... /dev/nve0, mkdir /dev/oeminfo), dropping empty jobs.
  2. Rejects any command creating a symlink to /dev/block/by-name/oeminfo (Fail-Closed).
  3. Marks the oeminfo_nvme_server service entry with "start-mode": "condition",
     "disabled": 1, "once": 1 (and strips "critical" if present), preserving
     /etc/group membership references in all other service .cfg files untouched.
  4. Supports --verify-only for read-only cold-unpack packaging gates (b000046+).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import shlex
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

FORBIDDEN_WAIT_PATHS: frozenset[str] = frozenset(
    {
        "/dev/block/by-name/proinfo",
        "/dev/block/by-name/oeminfo",
        "/dev/block/by-name/nvme",
        "/dev/nve0",
    }
)
OEMINFO_BY_NAME_PATH = "/dev/block/by-name/oeminfo"
SERVICE_NAME = "oeminfo_nvme_server"
SERVICE_NAME_LOWER = SERVICE_NAME.lower()
SERVICE_BINARY_PATH = "/vendor/bin/oeminfo_nvme_server"
_SHELL_SEP_RE = re.compile(r"[;&|()]+")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _norm_posix_path(raw: str) -> str:
    norm = posixpath.normpath(raw)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm


def _is_oeminfo_by_name_path(tok: str) -> bool:
    cleaned = tok.strip("'\"")
    if not cleaned:
        return False
    norm = _norm_posix_path(cleaned)
    return norm == OEMINFO_BY_NAME_PATH or norm.endswith("/by-name/oeminfo")


def _is_oeminfo_service_tok(tok: str) -> bool:
    cleaned = tok.strip("'\"")
    if not cleaned:
        return False
    if cleaned.lower() == SERVICE_NAME_LOWER:
        return True
    norm = _norm_posix_path(cleaned)
    return norm == SERVICE_BINARY_PATH or posixpath.basename(norm).lower() == SERVICE_NAME_LOWER


def _is_link_verb(tok: str) -> bool:
    cleaned = tok.strip("'\"")
    if not cleaned:
        return False
    base = posixpath.basename(_norm_posix_path(cleaned)).lower()
    return base in ("symlink", "ln")


def _service_targets_oeminfo(svc: dict[str, Any]) -> bool:
    name = svc.get("name")
    if isinstance(name, str) and name.strip().lower() == SERVICE_NAME_LOWER:
        return True
    raw_path = svc.get("path")
    path_items: list[Any]
    if isinstance(raw_path, list):
        path_items = raw_path
    elif isinstance(raw_path, str):
        path_items = [raw_path]
    else:
        path_items = []
    for item in path_items:
        if isinstance(item, str) and _is_oeminfo_service_tok(item):
            return True
    return False


def reject_symlink(path: Path, label: str) -> None:
    """Reject symlinks at path itself or any ancestor directory component up to '/'."""
    raw = os.fspath(path)
    if os.path.isabs(raw):
        cur = Path("/")
    else:
        cur = Path(os.getcwd())
        for anc in (cur, *cur.parents):
            if os.path.islink(anc):
                raise ValueError(f"Refusing symlink in {label} cwd ancestor: {anc} (target={path})")
    for part in path.parts:
        if part in ("", "/", "."):
            continue
        if part == "..":
            cur = cur.parent
            if os.path.islink(cur):
                raise ValueError(f"Refusing symlink in {label} ancestor: {cur} (target={path})")
            continue
        cur = cur / part
        if os.path.islink(cur):
            raise ValueError(f"Refusing symlink in {label} path hierarchy: {cur} (target={path})")


def _load_json_strict(text: str) -> Any:
    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key: {k!r}")
            obj[k] = v
        return obj

    return json.loads(text, object_pairs_hook=_no_dup_pairs)


def _expand_cmd_tokens(cmd: str) -> list[str]:
    """Split a command and expand embedded shell segments for exec/syncexec inspection."""
    try:
        tokens = shlex.split(cmd, posix=True)
    except ValueError:
        tokens = cmd.split()
    expanded: list[str] = []
    for tok in tokens:
        expanded.append(tok)
        if any(sep in tok for sep in (" ", "\t", ";", "&", "|", "(", ")")):
            for seg in _SHELL_SEP_RE.split(tok):
                seg = seg.strip()
                if not seg:
                    continue
                try:
                    expanded.extend(shlex.split(seg, posix=True))
                except ValueError:
                    expanded.extend(seg.split())
    return expanded


def _is_forbidden_oeminfo_symlink_cmd(tokens: list[str]) -> bool:
    if not tokens:
        return False
    if _is_link_verb(tokens[0]):
        return any(_is_oeminfo_by_name_path(tok) for tok in tokens[1:])
    if tokens[0] in ("exec", "syncexec"):
        sub = tokens[1:]
        has_link = any(_is_link_verb(tok) for tok in sub)
        has_oeminfo = any(_is_oeminfo_by_name_path(tok) for tok in sub)
        return has_link and has_oeminfo
    return False


def _is_obsolete_oeminfo_cmd(cmd: str) -> tuple[bool, str]:
    raw_tokens = cmd.split()
    if not raw_tokens:
        return False, ""
    verb = raw_tokens[0]
    tokens = _expand_cmd_tokens(cmd) if verb in ("exec", "syncexec") else raw_tokens
    if _is_forbidden_oeminfo_symlink_cmd(tokens):
        raise ValueError(f"Refusing symlink targeting {OEMINFO_BY_NAME_PATH}: {cmd!r}")
    if verb in ("start", "reset") and len(raw_tokens) >= 2:
        if raw_tokens[1].strip("'\"").lower() == SERVICE_NAME_LOWER:
            return True, f"{verb}_oeminfo_nvme_server"
    if verb in ("exec", "syncexec"):
        if any(_is_oeminfo_service_tok(tok) for tok in tokens[1:]):
            return True, f"{verb}_oeminfo_nvme_server"
    if verb == "wait" and len(raw_tokens) >= 2:
        norm_wait = _norm_posix_path(raw_tokens[1].strip("'\""))
        if norm_wait in FORBIDDEN_WAIT_PATHS or norm_wait.endswith("/by-name/oeminfo"):
            return True, f"wait_{norm_wait}"
    if verb == "chown" and len(raw_tokens) >= 4:
        if _norm_posix_path(raw_tokens[3].strip("'\"")) == "/dev/nve0":
            return True, "chown_nve0"
    if verb == "mkdir" and len(raw_tokens) >= 2:
        dst = _norm_posix_path(raw_tokens[1].strip("'\""))
        if dst == "/dev/oeminfo" or dst.startswith("/dev/oeminfo/"):
            return True, "mkdir_dev_oeminfo"
    return False, ""


def verify_oeminfo_nvme_cfg_text(text: str) -> dict[str, Any]:
    """Fail-Closed verifier for disabled vendor_b:/etc/init/oeminfo_nvme.cfg."""
    errors: list[str] = []
    if "\u00b7" in text or "\u30fb" in text:
        errors.append("Forbidden middle-dot character (U+00B7/U+30FB) present")

    doc: Any = None
    try:
        doc = _load_json_strict(text)
    except (json.JSONDecodeError, ValueError) as exc:
        errors.append(f"Invalid JSON: {exc}")

    job_count = 0
    service_count = 0
    service_disabled = False

    if doc is not None:
        if not isinstance(doc, dict):
            errors.append("Root JSON value must be an object")
        else:
            if "jobs" not in doc or not isinstance(doc["jobs"], list):
                errors.append("Missing or non-list top-level 'jobs' field")
            else:
                jobs = doc["jobs"]
                job_count = len(jobs)
                for j_idx, job in enumerate(jobs):
                    if not isinstance(job, dict):
                        errors.append(f"jobs[{j_idx}] must be an object")
                        continue
                    jname = job.get("name", f"#{j_idx}")
                    cmds = job.get("cmds", [])
                    if not isinstance(cmds, list):
                        errors.append(f"job {jname!r} cmds must be a list")
                        continue
                    for c_idx, raw_cmd in enumerate(cmds):
                        if not isinstance(raw_cmd, str):
                            errors.append(f"job {jname!r} cmds[{c_idx}] must be a string")
                            continue
                        try:
                            obsolete, reason = _is_obsolete_oeminfo_cmd(raw_cmd)
                        except ValueError as exc:
                            errors.append(f"job {jname!r}: {exc}")
                            continue
                        if obsolete:
                            errors.append(
                                f"job {jname!r} retains forbidden command ({reason}): {raw_cmd!r}"
                            )

            if "services" not in doc or not isinstance(doc["services"], list):
                errors.append("Missing or non-list top-level 'services' field")
            else:
                services = doc["services"]
                service_count = len(services)
                services_ok = True
                seen_names: set[str] = set()
                for s_idx, svc in enumerate(services):
                    if not isinstance(svc, dict):
                        errors.append(f"services[{s_idx}] must be an object")
                        services_ok = False
                        continue
                    raw_name = svc.get("name")
                    if isinstance(raw_name, str):
                        norm_name = raw_name.strip().lower()
                        if norm_name in seen_names:
                            errors.append(
                                f"services[{s_idx}] duplicate service name (case-insensitive): {raw_name!r}"
                            )
                            services_ok = False
                        seen_names.add(norm_name)
                    if _service_targets_oeminfo(svc):
                        label = str(raw_name if raw_name is not None else f"#{s_idx}")
                        if "critical" in svc:
                            errors.append(f"service {label!r} must not declare 'critical'")
                            services_ok = False
                        if "ondemand" in svc and svc.get("ondemand") is not False:
                            errors.append(
                                f"service {label!r} must not enable 'ondemand': {svc.get('ondemand')!r}"
                            )
                            services_ok = False
                        disabled_val = svc.get("disabled")
                        if not (isinstance(disabled_val, int) and not isinstance(disabled_val, bool) and disabled_val == 1):
                            errors.append(f"service {label!r} must set 'disabled': 1 (int)")
                            services_ok = False
                        once_val = svc.get("once")
                        if not (isinstance(once_val, int) and not isinstance(once_val, bool) and once_val == 1):
                            errors.append(f"service {label!r} must set 'once': 1 (int)")
                            services_ok = False
                        if svc.get("start-mode") != "condition":
                            errors.append(f"service {label!r} must set 'start-mode': 'condition'")
                            services_ok = False
                service_disabled = services_ok and not errors

    return {
        "status": "PASS" if not errors else "FAIL",
        "ok": not errors,
        "job_count": job_count,
        "service_count": service_count,
        "service_disabled": service_disabled,
        "sha256": sha256_bytes(text.encode("utf-8")),
        "errors": errors,
    }


def patch_oeminfo_nvme_cfg_obj(doc: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (patched_doc, metadata) disabling oeminfo_nvme_server cleanly."""
    if not isinstance(doc, dict):
        raise ValueError("oeminfo_nvme.cfg root must be a JSON object")

    raw_jobs = doc.get("jobs", [])
    raw_services = doc.get("services", [])
    if not isinstance(raw_jobs, list):
        raise ValueError("oeminfo_nvme.cfg 'jobs' must be a list")
    if not isinstance(raw_services, list):
        raise ValueError("oeminfo_nvme.cfg 'services' must be a list")

    removed_cmds: list[dict[str, str]] = []
    dropped_jobs: list[str] = []
    new_jobs: list[dict[str, Any]] = []

    for job in raw_jobs:
        if not isinstance(job, dict):
            raise ValueError("Each entry in 'jobs' must be a JSON object")
        jname = str(job.get("name", ""))
        cmds = job.get("cmds", [])
        if not isinstance(cmds, list):
            raise ValueError(f"Job {jname!r} 'cmds' must be a list")
        kept_cmds: list[Any] = []
        for c_idx, cmd in enumerate(cmds):
            if not isinstance(cmd, str):
                raise ValueError(f"Job {jname!r} cmds[{c_idx}] must be a string, got {type(cmd).__name__}")
            obsolete, reason = _is_obsolete_oeminfo_cmd(cmd)
            if obsolete:
                removed_cmds.append({"job": jname, "reason": reason, "cmd": cmd})
                continue
            kept_cmds.append(cmd)
        if not kept_cmds:
            dropped_jobs.append(jname)
            continue
        new_job = dict(job)
        new_job["cmds"] = kept_cmds
        new_jobs.append(new_job)

    updated_services: list[str] = []
    new_services: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for s_idx, svc in enumerate(raw_services):
        if not isinstance(svc, dict):
            raise ValueError(f"services[{s_idx}] must be a JSON object")
        raw_name = svc.get("name")
        if isinstance(raw_name, str):
            norm_name = raw_name.strip().lower()
            if norm_name in seen_names:
                raise ValueError(f"Duplicate service name (case-insensitive): {raw_name!r}")
            seen_names.add(norm_name)
        new_svc = dict(svc)
        if _service_targets_oeminfo(new_svc):
            changed_svc = False
            if "critical" in new_svc:
                del new_svc["critical"]
                changed_svc = True
            if "ondemand" in new_svc:
                del new_svc["ondemand"]
                changed_svc = True
            for k, want in (("start-mode", "condition"), ("disabled", 1), ("once", 1)):
                cur = new_svc.get(k)
                if type(cur) is not type(want) or cur != want:
                    new_svc[k] = want
                    changed_svc = True
            if changed_svc:
                updated_services.append(str(raw_name if raw_name is not None else SERVICE_NAME))
        new_services.append(new_svc)

    patched_doc: dict[str, Any] = {}
    for k, v in doc.items():
        if k == "jobs":
            patched_doc["jobs"] = new_jobs
        elif k == "services":
            patched_doc["services"] = new_services
        else:
            patched_doc[k] = v
    if "jobs" not in patched_doc:
        patched_doc["jobs"] = new_jobs
    if "services" not in patched_doc:
        patched_doc["services"] = new_services

    meta = {
        "removed_cmds_count": len(removed_cmds),
        "removed_cmds": removed_cmds,
        "dropped_jobs": dropped_jobs,
        "updated_services": updated_services,
    }
    return patched_doc, meta


def patch_oeminfo_nvme_cfg_text(text: str) -> tuple[str, dict[str, Any]]:
    """Idempotently disable oeminfo_nvme_server in oeminfo_nvme.cfg text."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if "\u00b7" in normalized or "\u30fb" in normalized:
        raise ValueError("Forbidden middle-dot character (U+00B7/U+30FB) present in input")
    doc = _load_json_strict(normalized)
    patched_doc, op_meta = patch_oeminfo_nvme_cfg_obj(doc)
    patched_text = json.dumps(patched_doc, indent=4, ensure_ascii=False) + "\n"
    verify_res = verify_oeminfo_nvme_cfg_text(patched_text)
    if not verify_res["ok"]:
        raise AssertionError(f"Post-patch verification failed: {verify_res['errors']}")

    meta = {
        "changed": patched_text != normalized,
        "sha256_before": sha256_bytes(normalized.encode("utf-8")),
        "sha256_after": verify_res["sha256"],
        **op_meta,
        "verify": verify_res,
    }
    return patched_text, meta


def atomic_write_text(dst: Path, content: str, mode: int = 0o644) -> None:
    reject_symlink(dst, "output")
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".oeminfo_nvme_", dir=str(dst.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dst)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Idempotent vendor_b:/etc/init/oeminfo_nvme.cfg disabler and verifier."
    )
    ap.add_argument("--input", "-i", type=Path, required=True, help="Source oeminfo_nvme.cfg path")
    ap.add_argument("--output", "-o", type=Path, default=None, help="Output oeminfo_nvme.cfg path")
    ap.add_argument("--in-place", action="store_true", help="Atomically patch --input in place")
    ap.add_argument(
        "--verify-only",
        action="store_true",
        help="Read-only cold-unpack verification mode (no writes)",
    )
    ap.add_argument("--json", action="store_true", help="Emit JSON summary only")
    args = ap.parse_args(argv)

    if args.verify_only and (args.output is not None or args.in_place):
        ap.error("--verify-only cannot be combined with --output or --in-place")
    if not args.verify_only and (args.output is None) == (not args.in_place):
        ap.error("Specify exactly one of --output <path>, --in-place, or --verify-only")

    reject_symlink(args.input, "input")
    if not args.input.is_file():
        print(f"ERROR: input file not found: {args.input}", file=sys.stderr)
        return 2

    raw_text = args.input.read_text(encoding="utf-8")

    if args.verify_only:
        res = verify_oeminfo_nvme_cfg_text(raw_text)
        print(json.dumps(res, indent=2))
        if not args.json:
            print(f"OEMINFO_NVME_CFG_GATE={res['status']}")
        return 0 if res["ok"] else 1

    dst = args.input if args.in_place else args.output
    assert dst is not None
    reject_symlink(dst, "output")
    patched, meta = patch_oeminfo_nvme_cfg_text(raw_text)
    file_mode = stat.S_IMODE(args.input.stat().st_mode) if args.in_place else 0o644
    atomic_write_text(dst, patched, mode=file_mode)

    print(json.dumps(meta, indent=2))
    if not args.json:
        print("OEMINFO_NVME_CFG_PATCH=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
