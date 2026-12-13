#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mod10 Call-Capture Dual-Blocker Reversible Host Patcher.

Addresses two HarmonyOS call-recording blockers verified on R2 system_b:
  1. /system/lib64/libtel_call_manager.z.so:
     AudioCapturer::Create literal pool @ file offset 0x2dd68 (VA 0x2dd68) holds
     capturerInfo.sourceType (low u32) and capturerFlags (high u32 = 0), loaded by:
       VA 0x63c48 (file 0x62c48): adrp x8, 0x2d000      (d0fffe48)
       VA 0x63c5c (file 0x62c5c): ldr  d0, [x8, #0xd68] (fd46b500)
       VA 0x63c70 (file 0x62c70): stur d0, [x24, #0x44] (fc044300)
       VA 0x63c74 (file 0x62c74): bl   AudioCapturer::Create@plt (9404c2a7)
     R2 has sourceType=0x07 (SOURCE_TYPE_VOICE_COMMUNICATION); R1 Stock had 0x09.
     Patching 0x2dd68 to 0x04 (SOURCE_TYPE_VOICE_CALL) routes directly into
     libaudio_utils.z.so:0x368b0 whitelist {2, 4, 11} and pcmC0D15c incall capture.
  2. /system/etc/init/foundation.cfg:
     Appends "ohos.permission.RECORD_VOICE_CALL" to BOTH "permission" AND
     "permission_acls" of the "foundation" service (idempotent & byte-reversible).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
from pathlib import Path

SO_TARGET_SOURCE_TYPE = 0x04
SO_R2_ORIG_SOURCE_TYPE = 0x07
SO_R1_ORIG_SOURCE_TYPE = 0x09

SO_LITERAL_OFFSET = 0x2DD68
SO_CODE_ANCHORS: tuple[tuple[int, bytes, str], ...] = (
    (0x62C48, struct.pack("<I", 0xD0FFFE48), "adrp x8, 0x2d000 (VA 0x63c48)"),
    (0x62C5C, struct.pack("<I", 0xFD46B500), "ldr d0, [x8, #0xd68] (VA 0x63c5c)"),
    (0x62C70, struct.pack("<I", 0xFC044300), "stur d0, [x24, #0x44] (VA 0x63c70)"),
    (0x62C74, struct.pack("<I", 0x9404C2A7), "bl AudioCapturer::Create@plt (VA 0x63c74)"),
)

KNOWN_SO_SHA256 = {
    "r2": "a85906973ddc8d69acefa501906b8efb41c41a45bcd2ff819f893763d96bfec5",
    "r1_stock": "e7eb31f33df23a160786e38f5923495558c218200094ff9197d6fc50d64fb25d",
}

KNOWN_CFG_SHA256 = {
    "r2": "81a5b99ef211686e88ceae9d7da073581d2bce577a0e3d95fbdf927b6603a2b8",
    "r1_stock": "5db6177ae0051696644dbc1af626aeceb5c5dba35e92642a98f5f2947e1dc579",
}

PERM_RECORD_VOICE_CALL = "ohos.permission.RECORD_VOICE_CALL"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def validate_so_anchors(data: bytes) -> tuple[int, int]:
    if len(data) < 0x64000 or data[:4] != b"\x7fELF":
        raise ValueError(f"Not a valid target ELF binary (len={len(data)})")
    for off, expected, desc in SO_CODE_ANCHORS:
        actual = data[off : off + 4]
        if actual != expected:
            raise ValueError(
                f"Code anchor mismatch at file 0x{off:x} ({desc}): "
                f"got {actual.hex()}, expected {expected.hex()}"
            )
    src_type, cap_flags = struct.unpack_from("<II", data, SO_LITERAL_OFFSET)
    if cap_flags != 0:
        raise ValueError(
            f"Unexpected capturerFlags at 0x{SO_LITERAL_OFFSET + 4:x}: {cap_flags:#x} (expected 0)"
        )
    if src_type not in (SO_TARGET_SOURCE_TYPE, SO_R2_ORIG_SOURCE_TYPE, SO_R1_ORIG_SOURCE_TYPE):
        raise ValueError(
            f"Unexpected sourceType at 0x{SO_LITERAL_OFFSET:x}: {src_type:#x}"
        )
    return src_type, cap_flags


def patch_call_manager_so(
    in_bytes: bytes,
    action: str,
    revert_source_type: int = SO_R2_ORIG_SOURCE_TYPE,
) -> tuple[bytes, dict]:
    in_sha = sha256_bytes(in_bytes)
    cur_src, cap_flags = validate_so_anchors(in_bytes)

    if action == "verify":
        ok = cur_src == SO_TARGET_SOURCE_TYPE and cap_flags == 0
        return in_bytes, {
            "action": "verify",
            "ok": ok,
            "source_type": cur_src,
            "capturer_flags": cap_flags,
            "sha256": in_sha,
        }

    if action == "apply":
        target_val = SO_TARGET_SOURCE_TYPE
    elif action == "revert":
        if revert_source_type not in (SO_R2_ORIG_SOURCE_TYPE, SO_R1_ORIG_SOURCE_TYPE):
            raise ValueError(f"Unsupported revert_source_type: {revert_source_type}")
        target_val = revert_source_type
    else:
        raise ValueError(f"Unknown action: {action}")

    out = bytearray(in_bytes)
    struct.pack_into("<I", out, SO_LITERAL_OFFSET, target_val)
    out_bytes = bytes(out)
    out_sha = sha256_bytes(out_bytes)
    post_src, post_flags = validate_so_anchors(out_bytes)
    if post_src != target_val or post_flags != 0:
        raise RuntimeError("Post-patch validation failed")
    return out_bytes, {
        "action": action,
        "changed": out_bytes != in_bytes,
        "before_source_type": cur_src,
        "after_source_type": post_src,
        "input_sha256": in_sha,
        "output_sha256": out_sha,
    }


def _find_foundation_service_span(text: str) -> tuple[int, int]:
    """Locate the character span of the foundation service object inside foundation.cfg."""
    m = re.search(r'"name"\s*:\s*"foundation"', text)
    if not m:
        raise ValueError('Could not locate service "name": "foundation" in foundation.cfg')
    start = text.rfind("{", 0, m.start())
    if start < 0:
        raise ValueError("Malformed JSON before foundation service")
    depth = 0
    in_str = False
    esc = False
    for idx in range(start, len(text)):
        ch = text[idx]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return start, idx + 1
    raise ValueError("Unclosed foundation service JSON object")


def _edit_json_string_array_in_span(
    text: str,
    span_start: int,
    span_end: int,
    key: str,
    perm: str,
    add: bool,
) -> str:
    segment = text[span_start:span_end]
    pat = re.compile(rf'("{re.escape(key)}"\s*:\s*\[)(.*?)(\])', re.DOTALL)
    m = pat.search(segment)
    if not m:
        raise ValueError(f'Missing "{key}" array in foundation service')

    prefix, body, suffix = m.group(1), m.group(2), m.group(3)
    item_pat = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')
    items = list(item_pat.finditer(body))
    values = [im.group(1) for im in items]

    if add:
        if perm in values:
            return text
        if not items:
            new_body = f'\n                "{perm}"\n            '
        else:
            last = items[-1]
            # Detect indentation of last element line
            line_start = body.rfind("\n", 0, last.start())
            indent = body[line_start + 1 : last.start()] if line_start >= 0 else "                "
            insert_pos = last.end()
            new_body = body[:insert_pos] + f',\n{indent}"{perm}"' + body[insert_pos:]
    else:
        if perm not in values:
            return text
        target_idx = values.index(perm)
        if len(items) == 1:
            new_body = ""
        elif target_idx == len(items) - 1:
            prev_end = items[target_idx - 1].end()
            cur_end = items[target_idx].end()
            new_body = body[:prev_end] + body[cur_end:]
        else:
            cur_start = items[target_idx].start()
            next_start = items[target_idx + 1].start()
            # Remove from start of line containing target through start of next item line
            cur_line = body.rfind("\n", 0, cur_start)
            next_line = body.rfind("\n", 0, next_start)
            if cur_line >= 0 and next_line >= 0:
                new_body = body[:cur_line] + body[next_line:]
            else:
                new_body = body[:cur_start] + body[next_start:]

    replaced = segment[: m.start()] + prefix + new_body + suffix + segment[m.end() :]
    return text[:span_start] + replaced + text[span_end:]


def patch_foundation_cfg(in_bytes: bytes, action: str) -> tuple[bytes, dict]:
    in_sha = sha256_bytes(in_bytes)
    text = in_bytes.decode("utf-8")
    parsed = json.loads(text)

    found_svc = None
    for svc in parsed.get("services", []):
        if svc.get("name") == "foundation":
            found_svc = svc
            break
    if not isinstance(found_svc, dict):
        raise ValueError('foundation service missing in JSON')
    if not isinstance(found_svc.get("permission"), list) or not isinstance(
        found_svc.get("permission_acls"), list
    ):
        raise ValueError('foundation service missing "permission" or "permission_acls" arrays')

    if action == "verify":
        has_perm = PERM_RECORD_VOICE_CALL in found_svc["permission"]
        has_acls = PERM_RECORD_VOICE_CALL in found_svc["permission_acls"]
        dup_perm = found_svc["permission"].count(PERM_RECORD_VOICE_CALL) > 1
        dup_acls = found_svc["permission_acls"].count(PERM_RECORD_VOICE_CALL) > 1
        return in_bytes, {
            "action": "verify",
            "ok": has_perm and has_acls and not dup_perm and not dup_acls,
            "has_permission": has_perm,
            "has_permission_acls": has_acls,
            "sha256": in_sha,
        }

    if action not in ("apply", "revert"):
        raise ValueError(f"Unknown action: {action}")
    add = action == "apply"

    cur_text = text
    for key in ("permission", "permission_acls"):
        s0, s1 = _find_foundation_service_span(cur_text)
        cur_text = _edit_json_string_array_in_span(
            cur_text, s0, s1, key, PERM_RECORD_VOICE_CALL, add=add
        )

    post_parsed = json.loads(cur_text)
    post_svc = next(s for s in post_parsed["services"] if s.get("name") == "foundation")
    has_perm = PERM_RECORD_VOICE_CALL in post_svc["permission"]
    has_acls = PERM_RECORD_VOICE_CALL in post_svc["permission_acls"]
    if add:
        if not (has_perm and has_acls):
            raise RuntimeError("Post-apply JSON verification failed: missing RECORD_VOICE_CALL")
        if (
            post_svc["permission"].count(PERM_RECORD_VOICE_CALL) != 1
            or post_svc["permission_acls"].count(PERM_RECORD_VOICE_CALL) != 1
        ):
            raise RuntimeError("Post-apply JSON verification failed: duplicate entries")
    else:
        if has_perm or has_acls:
            raise RuntimeError("Post-revert JSON verification failed: entry still present")

    out_bytes = cur_text.encode("utf-8")
    return out_bytes, {
        "action": action,
        "changed": out_bytes != in_bytes,
        "has_permission": has_perm,
        "has_permission_acls": has_acls,
        "input_sha256": in_sha,
        "output_sha256": sha256_bytes(out_bytes),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Mod10 reversible host patcher for libtel_call_manager.z.so & foundation.cfg"
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--apply", action="store_true", help="Apply Mod10 call-capture patches")
    mode.add_argument("--revert", action="store_true", help="Revert Mod10 call-capture patches")
    mode.add_argument("--verify", action="store_true", help="Verify patched outputs")

    ap.add_argument("--call-manager-in", type=Path, help="Input libtel_call_manager.z.so")
    ap.add_argument("--call-manager-out", type=Path, help="Output libtel_call_manager.z.so (default: in-place)")
    ap.add_argument(
        "--orig-source-type",
        type=int,
        default=SO_R2_ORIG_SOURCE_TYPE,
        choices=[SO_R2_ORIG_SOURCE_TYPE, SO_R1_ORIG_SOURCE_TYPE],
        help="Original sourceType value to restore on --revert (default: 7 for R2, 9 for R1 stock)",
    )
    ap.add_argument("--foundation-in", type=Path, help="Input foundation.cfg")
    ap.add_argument("--foundation-out", type=Path, help="Output foundation.cfg (default: in-place)")
    ap.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")

    args = ap.parse_args(argv)
    if not args.call_manager_in and not args.foundation_in:
        ap.error("At least one of --call-manager-in or --foundation-in must be provided")

    action = "apply" if args.apply else ("revert" if args.revert else "verify")
    report: dict[str, object] = {"action": action}
    all_ok = True

    if args.call_manager_in:
        so_in = args.call_manager_in.read_bytes()
        so_out, so_meta = patch_call_manager_so(
            so_in, action=action, revert_source_type=args.orig_source_type
        )
        if action in ("apply", "revert"):
            dst = args.call_manager_out or args.call_manager_in
            atomic_write_bytes(dst, so_out, mode=0o644)
            so_meta["output_path"] = str(dst)
        else:
            all_ok = all_ok and bool(so_meta.get("ok"))
        report["libtel_call_manager"] = so_meta

    if args.foundation_in:
        cfg_in = args.foundation_in.read_bytes()
        cfg_out, cfg_meta = patch_foundation_cfg(cfg_in, action=action)
        if action in ("apply", "revert"):
            dst = args.foundation_out or args.foundation_in
            atomic_write_bytes(dst, cfg_out, mode=0o644)
            cfg_meta["output_path"] = str(dst)
        else:
            all_ok = all_ok and bool(cfg_meta.get("ok"))
        report["foundation_cfg"] = cfg_meta

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(json.dumps(report, sort_keys=True))

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
