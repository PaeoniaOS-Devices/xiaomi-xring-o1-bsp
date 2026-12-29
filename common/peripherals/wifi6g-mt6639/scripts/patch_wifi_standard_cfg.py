#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic, idempotent in-place JSON patcher for donor .130 wifi_standard.cfg.

Uses donor .130 system_b:/system/etc/init/wifi_standard.cfg as the single source of truth
instead of replacing it with an isolated static file. Injects a bounded child-process wait
gate on the volatile devtmpfs sentinel /dev/.dijun_wifi_hdi.ready at the end of
jobs["services:wifi_manager_service"].cmds (total cap <= 10s, zero PID-1 boot block,
safe degradation on timeout).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True

DEFAULT_SENTINEL = "/dev/.dijun_wifi_hdi.ready"
LEGACY_SENTINELS = ("/data/vendor/dijun/.wlan_ready",)
OHOS_WAIT_MAX_SEC = 5
MAX_TOTAL_WAIT_SEC = 10


def _reject_hygiene(raw: str, label: str) -> None:
    if "\u00b7" in raw or "\u30fb" in raw:
        raise ValueError(f"forbidden interpunct in {label}")
    for tok in ("/" + "home/", "/" + "Users/"):
        if tok in raw:
            raise ValueError(f"host path token {tok!r} in {label}")


def load_json_strict(raw: str, label: str) -> dict:
    _reject_hygiene(raw, label)

    def _no_dup(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r} in {label}")
            out[k] = v
        return out

    doc = json.loads(raw, object_pairs_hook=_no_dup)
    if not isinstance(doc, dict):
        raise ValueError(f"{label} root must be a JSON object")
    return doc


def validate_sentinel_and_wait(sentinel: str, wait_count: int, wait_sec: int) -> None:
    if not sentinel.startswith("/dev/") or ".." in sentinel or " " in sentinel:
        raise ValueError(f"sentinel must be a volatile /dev/ path without spaces or '..', got {sentinel!r}")
    if wait_sec < 1 or wait_sec > OHOS_WAIT_MAX_SEC:
        raise ValueError(f"wait_sec must be in [1, {OHOS_WAIT_MAX_SEC}], got {wait_sec}")
    if wait_count < 1 or wait_count * wait_sec > MAX_TOTAL_WAIT_SEC:
        raise ValueError(
            f"total wait must be in [1, {MAX_TOTAL_WAIT_SEC}] seconds, got {wait_count}x{wait_sec}s"
        )


def patch_wifi_standard_doc(
    doc: dict,
    sentinel: str = DEFAULT_SENTINEL,
    wait_count: int = 2,
    wait_sec: int = 5,
) -> tuple[dict, dict]:
    validate_sentinel_and_wait(sentinel, wait_count, wait_sec)
    jobs = doc.get("jobs")
    services = doc.get("services")
    if not isinstance(jobs, list) or not isinstance(services, list):
        raise ValueError("donor wifi_standard.cfg must contain list 'jobs' and list 'services'")

    wms_job = None
    for j in jobs:
        if isinstance(j, dict) and j.get("name") == "services:wifi_manager_service":
            wms_job = j
            break
    if wms_job is None or not isinstance(wms_job.get("cmds"), list):
        raise ValueError("missing jobs['services:wifi_manager_service'].cmds")

    wms_svc = None
    for s in services:
        if isinstance(s, dict) and s.get("name") == "wifi_manager_service":
            wms_svc = s
            break
    if wms_svc is None:
        raise ValueError("missing services['wifi_manager_service']")

    # Ensure no PID-1 job contains wait on the wifi HDI sentinel.
    for j in jobs:
        jname = j.get("name", "") if isinstance(j, dict) else ""
        if jname in ("pre-init", "init", "fs", "post-fs", "late-fs", "post-fs-data", "boot", "early-boot"):
            for cmd in j.get("cmds", []):
                if isinstance(cmd, str) and cmd.startswith("wait ") and sentinel in cmd:
                    raise ValueError(f"forbidden sentinel wait in PID-1 job {jname!r}")

    wait_cmd = f"wait {sentinel} {wait_sec}"
    orig_cmds = wms_job["cmds"]
    removed_legacy = 0
    cleaned: list[str] = []
    for cmd in orig_cmds:
        if not isinstance(cmd, str):
            raise ValueError("all cmds entries must be strings")
        if cmd.startswith("wait ") and (
            sentinel in cmd or any(leg in cmd for leg in LEGACY_SENTINELS)
        ):
            removed_legacy += 1
            continue
        cleaned.append(cmd)

    # Append wait gate strictly after restorecon and directory setup (child process u:r:init:s0).
    cleaned.extend([wait_cmd] * wait_count)
    wms_job["cmds"] = cleaned

    # Audit donor traits transparently (do not silently mask them as absent).
    restorecon_r_cnt = sum(1 for c in cleaned if c.startswith("restorecon -R "))
    perms = wms_svc.get("permission", [])
    dup_perms = sorted({p for p in perms if perms.count(p) > 1}) if isinstance(perms, list) else []

    meta = {
        "sentinel": sentinel,
        "wait_cmd": wait_cmd,
        "wait_count": wait_count,
        "total_wait_cap_s": wait_count * wait_sec,
        "removed_prior_waits": removed_legacy,
        "wms_job_cmd_count": len(cleaned),
        "donor_restorecon_r_count": restorecon_r_cnt,
        "donor_duplicate_permissions": dup_perms,
    }
    return doc, meta


def render_json_deterministic(doc: dict) -> bytes:
    return (json.dumps(doc, indent=4, ensure_ascii=False) + "\n").encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", type=Path, required=True, help="Donor .130 wifi_standard.cfg")
    ap.add_argument("--output", type=Path, help="Output patched JSON path")
    ap.add_argument("--check", action="store_true", help="Verify --output (or --input if no --output) is already patched")
    ap.add_argument("--sentinel", default=DEFAULT_SENTINEL)
    ap.add_argument("--wait-count", type=int, default=2)
    ap.add_argument("--wait-sec", type=int, default=5)
    ap.add_argument("--summary-json", type=Path, help="Optional path to write verification summary JSON")
    ns = ap.parse_args(argv)

    src_raw = ns.input.read_text(encoding="utf-8")
    doc = load_json_strict(src_raw, str(ns.input))
    patched_doc, meta = patch_wifi_standard_doc(
        doc, sentinel=ns.sentinel, wait_count=ns.wait_count, wait_sec=ns.wait_sec
    )
    rendered = render_json_deterministic(patched_doc)
    meta["input_sha256"] = hashlib.sha256(src_raw.encode("utf-8")).hexdigest()
    meta["output_sha256"] = hashlib.sha256(rendered).hexdigest()
    meta["output_bytes"] = len(rendered)

    if ns.check:
        target = ns.output if ns.output else ns.input
        cur_bytes = target.read_bytes()
        if cur_bytes != rendered:
            sys.stderr.write(
                f"CHECK_FAIL: {target} sha256={hashlib.sha256(cur_bytes).hexdigest()} "
                f"!= expected={meta['output_sha256']}\n"
            )
            return 1
        print(f"WIFI_STANDARD_PATCH_CHECK=PASS sha256={meta['output_sha256']} total_wait_s={meta['total_wait_cap_s']}")
    else:
        if ns.output is None:
            ap.error("--output is required when not using --check")
        ns.output.parent.mkdir(parents=True, exist_ok=True)
        ns.output.write_bytes(rendered)
        print(f"WIFI_STANDARD_PATCH_OK sha256={meta['output_sha256']} bytes={meta['output_bytes']} total_wait_s={meta['total_wait_cap_s']}")

    if ns.summary_json is not None:
        ns.summary_json.parent.mkdir(parents=True, exist_ok=True)
        ns.summary_json.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
