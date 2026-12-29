#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline automated test & audit suite for MAINLINE-FINAL-R3.5.1 dual-slot flasher kit.

100% offline: uses temporary mock images and a mock fastboot binary; never invokes real
adb/hdc/fastboot/serial commands and never copies 8 GiB release images.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

TESTS_DIR = Path(__file__).resolve().parent
KIT_DIR = TESTS_DIR.parent
MANIFEST_PATH = KIT_DIR / "RELEASE-MANIFEST.json"
SH_SCRIPT = KIT_DIR / "flash_mainline_final_r3p5p1.sh"
BAT_SCRIPT = KIT_DIR / "flash_mainline_final_r3p5p1.bat"
GUIDE_MD = KIT_DIR / "FLASH-GUIDE.zh-CN.md"


def _find_workspace_root(start: Path) -> Path | None:
    for p in (start, *start.parents):
        if (p / "AGENTS.md").is_file() and (p / "outputs").is_dir():
            return p
    return None


WORKSPACE = _find_workspace_root(KIT_DIR)
HAS_SIBLING_RELEASE_IMAGES = (
    WORKSPACE is not None
    and (KIT_DIR / "../release-bundle/images/boot_b.img").is_file()
)

# Strict zero-occurrence forbidden tokens across .sh and .bat (including comments)
FORBIDDEN_SCRIPT_TOKENS = (
    "flash_all_lock",
    "oem lock",
    "flashing lock",
    "fastboot reboot recovery",
    "reboot recovery",
    "fastboot reboot fastboot",
    "reboot fastboot",
    "xloader",
    "bl2",
    "uefi",
    "tee",
    "boot_logo",
    "persist",
    "frp",
)

# Generic host home-directory PII patterns (avoid hardcoding local usernames in test code)
HOST_HOME_PATH_RE = re.compile(r"(/home/[A-Za-z0-9_.-]+/|/Users/[A-Za-z0-9_.-]+/|C:\\Users\\[A-Za-z0-9_.-]+)")

EXPECTED_ROLES = ("boot", "vendor_boot", "init_boot", "recovery", "super")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_mock_kit(root: Path, *, images_subdir: bool = True) -> tuple[Path, Path, dict[str, Path]]:
    """Create a temporary manifest + 5 small mock images without touching real 8 GiB files."""
    manifest_file = root / "RELEASE-MANIFEST.json"
    img_dir = root / "images" if images_subdir else root / "custom_imgs"
    img_dir.mkdir(parents=True, exist_ok=True)

    payloads = {
        "boot": ("boot_b.img", b"MOCK_BOOT_V337_R351_0001"),
        "vendor_boot": ("vendor_boot_b.img", b"MOCK_VENDOR_BOOT_R351_0002"),
        "init_boot": ("init_boot_b.img", b"MOCK_INIT_BOOT_R351_0003"),
        "recovery": ("recovery_b.img", b"MOCK_PAEONIAOS_RECOVERY_390_0004"),
        "super": ("super.img", b"MOCK_SUPER_DUAL_AB_R351_0005"),
    }

    images_meta = []
    paths: dict[str, Path] = {}
    for order, role in enumerate(EXPECTED_ROLES, start=1):
        fname, content = payloads[role]
        p = img_dir / fname
        p.write_bytes(content)
        paths[role] = p
        entry = {
            "role": role,
            "order": order,
            "stage": "dynamic_super" if role == "super" else "small_physical",
            "partition_template": "super" if role == "super" else f"{role}_<slot>",
            "optional_skip_flag": "--skip-recovery" if role == "recovery" else "",
            "filename": fname,
            "kit_relpath": f"{img_dir.name}/{fname}",
            "workspace_relpath": f"mock/{fname}",
            "bytes": len(content),
            "sha256": sha256_bytes(content),
            "anchor": f"mock-{role}",
        }
        if role == "super":
            entry["raw_bytes"] = len(content) * 2
            entry["raw_sha256"] = sha256_bytes(content + b"RAW")
        images_meta.append(entry)

    manifest = {
        "schema_version": "dijun-release-bundle-kit/v1",
        "build_version": "MAINLINE-FINAL-R3P5P1-MOCK-TEST",
        "generated_date": "2026-12-08",
        "device_product": "dijun",
        "device_model": "Xiaomi 15S Pro",
        "required_base_rom": "HyperOS OS4.0.5.0.XODCNXM",
        "slot_policy": {
            "supported_slots": ["a", "b"],
            "recommended_default_slot": "b",
            "super_metadata_slots": 2,
            "super_layout": "dual-ab",
            "super_shared_physical_extents": True,
            "userdata_default_policy": "preserve",
        },
        "images": images_meta,
    }
    manifest_file.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest_file, img_dir, paths


def make_mock_fastboot(bin_path: Path, log_path: Path, state_dir: Path) -> Path:
    script = f"""#!/usr/bin/env bash
set -euo pipefail
LOG="{log_path}"
STATE="{state_dir}"
printf '%s\\n' "$*" >> "$LOG"

ARGS=("$@")
IDX=0
if [[ "${{ARGS[0]:-}}" == "-s" ]]; then
  IDX=2
fi
CMD="${{ARGS[$IDX]:-}}"
ARG1="${{ARGS[$((IDX+1))]:-}}"

if [[ "$CMD" == "reboot-bootloader" ]]; then
  if [[ "${{MOCK_REBOOT_FAIL:-0}}" == "1" ]]; then
    echo "FAILED (remote: reboot-bootloader failed)" >&2
    exit 1
  fi
  echo "1" > "$STATE/rebooted"
  echo "Rebooting into bootloader                          OKAY [  0.001s]" >&2
  exit 0
fi

if [[ "$CMD" == "devices" ]]; then
  REBOOTED=0
  [[ -f "$STATE/rebooted" ]] && REBOOTED=1
  if [[ "$REBOOTED" -eq 0 ]]; then
    if [[ "${{MOCK_PRE_DEVICES_FAIL:-0}}" == "1" ]]; then
      exit 1
    fi
    if [[ "${{MOCK_PRE_DEVICES_EMPTY:-0}}" == "1" ]]; then
      exit 0
    fi
    if [[ "${{MOCK_PRE_DEVICES_MULTI:-0}}" == "1" ]]; then
      printf 'MOCK_SER_01\\tfastboot\\nMOCK_SER_02\\tfastboot\\n'
      exit 0
    fi
    if [[ -n "${{MOCK_PRE_DEVICES_OUTPUT:-}}" ]]; then
      printf '%b' "${{MOCK_PRE_DEVICES_OUTPUT}}"
      exit 0
    fi
    printf '%s\\tfastboot\\n' "${{MOCK_DEVICE_SERIAL:-DIJUN_MOCK_01}}"
    exit 0
  fi

  DEV_CNT_F="$STATE/dev_cnt"
  DC=0
  [[ -f "$DEV_CNT_F" ]] && DC="$(cat "$DEV_CNT_F")"
  DC=$((DC + 1))
  echo "$DC" > "$DEV_CNT_F"
  if [[ "${{MOCK_DEVICES_ALWAYS_EMPTY:-0}}" == "1" ]]; then
    exit 0
  fi
  if [[ "${{MOCK_DEVICES_MULTI:-0}}" == "1" ]]; then
    printf 'MOCK_SER_01\\tfastboot\\nMOCK_SER_02\\tfastboot\\n'
    exit 0
  fi
  FAIL_N="${{MOCK_DEVICES_FAIL_COUNT:-0}}"
  if (( DC <= FAIL_N )); then
    exit 0
  fi
  if [[ -n "${{MOCK_DEVICES_OUTPUT:-}}" ]]; then
    printf '%b' "${{MOCK_DEVICES_OUTPUT}}"
    exit 0
  fi
  printf '%s\\tfastboot\\n' "${{MOCK_DEVICE_SERIAL:-DIJUN_MOCK_01}}"
  exit 0
fi

if [[ "$CMD" == "getvar" ]]; then
  REBOOTED=0
  [[ -f "$STATE/rebooted" ]] && REBOOTED=1
  if [[ "$ARG1" == "product" ]]; then
    CNT_F="$STATE/prod_cnt"
    CNT=0
    [[ -f "$CNT_F" ]] && CNT="$(cat "$CNT_F")"
    CNT=$((CNT + 1))
    echo "$CNT" > "$CNT_F"
    if [[ "$CNT" -eq 1 && -n "${{MOCK_PROD1:-}}" ]]; then
      echo "(bootloader) product: ${{MOCK_PROD1}}" >&2
    elif [[ "$CNT" -eq 2 && -n "${{MOCK_PROD2:-}}" ]]; then
      echo "product: ${{MOCK_PROD2}}" >&2
    elif [[ "$CNT" -eq 3 && -n "${{MOCK_PROD3:-}}" ]]; then
      echo "(bootloader) product: ${{MOCK_PROD3}}" >&2
    elif [[ "$CNT" -eq 4 && -n "${{MOCK_PROD4:-}}" ]]; then
      echo "product: ${{MOCK_PROD4}}" >&2
    else
      echo "product: dijun" >&2
    fi
    echo "Finished. Total time: 0.001s" >&2
    exit 0
  elif [[ "$ARG1" == "unlocked" ]]; then
    if [[ "$REBOOTED" -eq 1 && -n "${{MOCK_POST_UNLOCKED:-}}" ]]; then
      echo "unlocked: ${{MOCK_POST_UNLOCKED}}" >&2
    else
      echo "unlocked: ${{MOCK_UNLOCKED:-yes}}" >&2
    fi
    exit 0
  elif [[ "$ARG1" == "is-userspace" ]]; then
    if [[ "$REBOOTED" -eq 1 && -n "${{MOCK_POST_USERSPACE:-}}" ]]; then
      echo "is-userspace: ${{MOCK_POST_USERSPACE}}" >&2
    else
      echo "is-userspace: ${{MOCK_USERSPACE:-no}}" >&2
    fi
    exit 0
  fi
fi

echo "OKAY [ 0.001s]" >&2
exit 0
"""
    bin_path.write_text(script, encoding="utf-8")
    bin_path.chmod(0o755)
    return bin_path


def simulate_bat_manifest_parser(text: str) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    """Exact mirror of flash_mainline_final_r3p5p1.bat :parse_manifest_line state machine."""
    if "!" in text:
        raise ValueError("forbidden exclamation mark")
    meta = {"device_product": "", "build_version": "", "super_layout": ""}
    parsed: dict[str, dict[str, str]] = {}
    started = False
    depth = 0
    root_closed = False
    saw_images = False
    in_images = False
    in_obj = False
    cur = {"role": "", "filename": "", "kit_relpath": "", "bytes": "", "sha256": ""}

    for raw_line in text.splitlines():
        if raw_line.startswith("@"):
            continue
        trim = raw_line.strip(" \t")
        if not trim:
            continue
        clean = trim.replace('"', "")
        if clean.endswith(","):
            clean = clean[:-1].rstrip(" \t")
        if not clean:
            continue

        if not started:
            if clean != "{":
                raise ValueError("missing root open brace")
            started = True
            depth = 1
            continue
        if root_closed:
            raise ValueError("trailing content after root close")

        if not in_images:
            if clean == "}":
                depth -= 1
                if depth < 0:
                    raise ValueError("brace underflow")
                if depth == 0:
                    root_closed = True
                continue
            if clean == "{":
                depth += 1
                continue
            jk, jv = "", ""
            if ":" in clean:
                jk, jv = clean.split(":", 1)
                jk = jk.rstrip(" \t")
                jv = jv.strip(" \t")
            if jv == "{":
                depth += 1
                continue
            if jk == "images" and jv == "[":
                if depth != 1 or saw_images:
                    raise ValueError("invalid images array placement")
                saw_images = True
                in_images = True
                continue
            if jk in meta:
                meta[jk] = jv
            continue

        if clean == "]":
            if in_obj:
                raise ValueError("unclosed object before ]")
            in_images = False
            continue
        if clean == "{":
            if in_obj:
                raise ValueError("nested { inside object")
            in_obj = True
            cur = {"role": "", "filename": "", "kit_relpath": "", "bytes": "", "sha256": ""}
            continue
        if clean == "}":
            if not in_obj:
                raise ValueError("unexpected } inside images array")
            in_obj = False
            role = cur["role"]
            if role not in EXPECTED_ROLES:
                raise ValueError(f"unauthorized role {role}")
            if role in parsed:
                raise ValueError(f"duplicate role {role}")
            parsed[role] = dict(cur)
            continue
        if not in_obj:
            raise ValueError("unexpected token in images array")
        if ":" in clean:
            jk, jv = clean.split(":", 1)
            jk = jk.rstrip(" \t")
            jv = jv.strip(" \t")
            if jk in cur:
                cur[jk] = jv

    if not (started and depth == 0 and root_closed and saw_images and not in_images and not in_obj):
        raise ValueError("truncated json")
    if meta["device_product"] != "dijun" or len(parsed) != 5:
        raise ValueError("invalid product or role count")
    return meta, parsed


def simulate_bat_trim_trailing_slash(val: str) -> str:
    """Exact mirror of flash_mainline_final_r3p5p1.bat :trim_trailing_slash."""
    if not val:
        return val
    val = val.replace("/", "\\")
    while val and val.endswith("\\"):
        if len(val) >= 2 and val[1] == ":":
            if len(val) > 3:
                val = val[:-1]
                continue
            break
        if val != "\\":
            val = val[:-1]
            continue
        break
    return val


def simulate_bat_wait_reconnect(timeout_sec: int, poll_sec: int, succeed_on_attempt: int | None) -> tuple[bool, int, list[int]]:
    """Exact mirror of flash_mainline_final_r3p5p1.bat :wait_for_bootloader_reconnect loop."""
    rem = timeout_sec
    tries = 0
    sleeps: list[int] = []
    while True:
        tries += 1
        if succeed_on_attempt is not None and tries >= succeed_on_attempt:
            return True, tries, sleeps
        if poll_sec > 0:
            if rem <= 0:
                return False, tries, sleeps
            step = min(poll_sec, rem)
            sleeps.append(step)
            rem -= step
        else:
            if tries >= timeout_sec:
                return False, tries, sleeps


class TestDualSlotReleaseKit(unittest.TestCase):
    def setUp(self) -> None:
        if WORKSPACE is not None and (WORKSPACE / ".build_tmp").is_dir():
            tmp_base = (WORKSPACE / ".build_tmp").resolve()
        else:
            tmp_base = Path(tempfile.gettempdir())
        self.ut_root = Path(tempfile.mkdtemp(prefix="ut-r3p5p1-flash-", dir=str(tmp_base)))
        self.addCleanup(shutil.rmtree, self.ut_root, ignore_errors=True)
        self.mock_root = self.ut_root / "kit"
        self.mock_root.mkdir()
        self.manifest, self.img_dir, self.imgs = make_mock_kit(self.mock_root)
        self.state = self.ut_root / "state"
        self.state.mkdir()
        self.log = self.ut_root / "fb.log"
        self.fb = make_mock_fastboot(self.ut_root / "mock_fastboot", self.log, self.state)

    def reset_mock_state(self) -> None:
        self.log.unlink(missing_ok=True)
        for fn in ("prod_cnt", "dev_cnt", "rebooted"):
            (self.state / fn).unlink(missing_ok=True)

    def run_sh(
        self,
        args: list[str],
        *,
        manifest: Path | None = None,
        images_dir: Path | None = None,
        env_extra: dict[str, str] | None = None,
        stdin_text: str | None = None,
        use_real_kit: bool = False,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["FASTBOOT_BIN"] = str(self.fb)
        env.setdefault("REBOOT_SETTLE_SEC", "0")
        env.setdefault("REBOOT_POLL_INTERVAL_SEC", "0")
        env.setdefault("REBOOT_WAIT_TIMEOUT_SEC", "5")
        if env_extra:
            env.update(env_extra)
        cmd = ["bash", str(SH_SCRIPT)]
        if not use_real_kit:
            cmd.extend(["--manifest", str(manifest or self.manifest)])
            if images_dir is not None:
                cmd.extend(["--images-dir", str(images_dir)])
        cmd.extend(args)
        return subprocess.run(
            cmd,
            env=env,
            cwd=str(cwd) if cwd is not None else None,
            input=stdin_text,
            text=True,
            capture_output=True,
            check=False,
        )

    def read_fb_calls(self) -> list[str]:
        if not self.log.exists():
            return []
        return [ln for ln in self.log.read_text(encoding="utf-8").splitlines() if ln.strip()]

    # ---- 1. Manifest & Zero-Copy Real Image Reference Audit ----

    def test_01_manifest_schema_and_real_referenced_images(self) -> None:
        raw = MANIFEST_PATH.read_bytes()
        self.assertEqual([b for b in raw if b >= 0x80], [], "RELEASE-MANIFEST.json must be pure 7-bit ASCII")
        self.assertNotIn(b"!", raw, "RELEASE-MANIFEST.json must not contain exclamation marks")
        data = json.loads(raw.decode("ascii"))
        self.assertEqual(data["device_product"], "dijun")
        self.assertEqual(data["slot_policy"]["supported_slots"], ["a", "b"])
        self.assertEqual(data["slot_policy"]["super_metadata_slots"], 2)
        self.assertEqual(data["slot_policy"]["super_layout"], "dual-ab")
        self.assertEqual(data["slot_policy"]["userdata_default_policy"], "preserve")

        imgs = data["images"]
        self.assertEqual([x["role"] for x in imgs], list(EXPECTED_ROLES))
        self.assertEqual([x["order"] for x in imgs], [1, 2, 3, 4, 5])
        for item in imgs:
            self.assertRegex(item["sha256"], r"^[0-9a-f]{64}$")
            self.assertGreater(item["bytes"], 0)
            self.assertIsNone(HOST_HOME_PATH_RE.search(json.dumps(item)))
            if HAS_SIBLING_RELEASE_IMAGES:
                p_kit = (KIT_DIR / item["kit_relpath"]).resolve()
                p_ws = (WORKSPACE / item["workspace_relpath"]).resolve()
                self.assertEqual(p_kit, p_ws, f"kit_relpath and workspace_relpath mismatch for {item['role']}")
                self.assertTrue(p_kit.is_file(), f"Missing referenced image: {p_kit}")
                self.assertEqual(p_kit.stat().st_size, item["bytes"], f"Size mismatch for {item['role']}")

        copied_imgs = list(KIT_DIR.glob("*.img")) + (
            list((KIT_DIR / "images").glob("*.img")) if (KIT_DIR / "images").exists() else []
        )
        self.assertEqual(copied_imgs, [], f"Release kit must not copy large .img files: {copied_imgs}")

    # ---- 2. Strict Windows .bat Byte-Level, Structural & Logic Mirror Audit ----

    def test_02_bat_byte_level_ascii_crlf_syntax_and_order_audit(self) -> None:
        raw = BAT_SCRIPT.read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "BAT must have 0 UTF-8 BOM")
        non_ascii = [(i, b) for i, b in enumerate(raw) if b >= 0x80]
        self.assertEqual(non_ascii, [], f"BAT must be 100% 7-bit ASCII, found {non_ascii[:10]}")
        self.assertTrue(raw.endswith(b"\r\n"), "BAT must end with CRLF")
        stripped = raw.replace(b"\r\n", b"")
        self.assertNotIn(b"\n", stripped, "BAT must contain 0 bare LF")
        self.assertNotIn(b"\r", stripped, "BAT must contain 0 bare CR")

        txt = raw.decode("ascii")
        low = txt.lower()
        self.assertNotIn("chcp 65001", low, "BAT must never invoke chcp 65001")
        self.assertIsNone(HOST_HOME_PATH_RE.search(txt), "BAT must not contain host home path")

        for tok in FORBIDDEN_SCRIPT_TOKENS:
            self.assertNotIn(tok, low, f"BAT contains forbidden token: {tok}")

        lines = txt.splitlines()
        # No caret inside quoted set /p "..."
        for ln_no, ln in enumerate(lines, start=1):
            m = re.match(r'^\s*set\s+/p\s+"([^"]*)"', ln, re.IGNORECASE)
            if m:
                self.assertNotIn("^", m.group(1), f"BAT line {ln_no} has caret inside quoted set /p: {ln}")

        # Verify label integrity (no duplicate labels, no dangling goto/call :label)
        defined_list = [
            m.group(1).lower()
            for m in re.finditer(r"^\s*:([A-Za-z0-9_]+)\s*$", txt, re.MULTILINE)
        ]
        self.assertEqual(len(defined_list), len(set(defined_list)), f"BAT has duplicate labels: {defined_list}")
        defined = set(defined_list)
        for ln_no, ln in enumerate(lines, start=1):
            if ln.strip().upper().startswith("REM"):
                continue
            for m in re.finditer(r"\b(goto|call)\s+(:?)([A-Za-z0-9_]+)\b", ln, re.IGNORECASE):
                kw, colon, lbl = m.group(1).lower(), m.group(2), m.group(3).lower()
                if kw == "call" and not colon:
                    continue
                if lbl == "eof":
                    continue
                self.assertIn(lbl, defined, f"BAT line {ln_no} references undefined label '{lbl}': {ln}")

        # Strict parenthesis balance including echo lines inside (...) blocks
        depth = 0
        for ln_no, ln in enumerate(lines, start=1):
            s = ln.strip()
            if not s or s.upper().startswith("REM"):
                continue
            if s.lower().startswith("echo"):
                if depth > 0:
                    # Inside a parenthesized block, unescaped ) terminates the block prematurely
                    no_esc = re.sub(r"\^[()]", "", s)
                    self.assertNotIn(")", no_esc, f"BAT line {ln_no} echo inside (...) block has unescaped ')': {ln}")
                continue
            cleaned = re.sub(r'"[^"]*"', '""', s)
            cleaned = re.sub(r"\^[()]", "", cleaned)
            depth += cleaned.count("(") - cleaned.count(")")
            self.assertGreaterEqual(depth, 0, f"BAT parenthesis underflow at line {ln_no}: {ln}")
        self.assertEqual(depth, 0, f"BAT unclosed parenthesis block (final depth={depth})")

        # Ensure live commands never use signed 'if errorlevel 1' (must check !ERRORLEVEL! == 0)
        live_start = txt.index("\r\necho [STEP 2]")
        live_end = txt.index("\r\n:interactive_menu\r\n")
        live_block = txt[live_start:live_end]
        self.assertNotIn("if errorlevel 1", live_block.lower(), "Live block must check !ERRORLEVEL! against 0 to catch negative exit codes")

        # Anti-regression static gates for R2 P0-A, P0-B, and P1-A
        self.assertNotIn("for %%A in (%*)", txt, "BAT must not pre-scan via wildcard/quote-unsafe 'for %%A in (%*)'")
        self.assertNotIn('delims=="', txt, "BAT must not split --opt=val via quote-unsafe 'delims=='")
        self.assertIn(":check_manifest_no_bang", txt)
        self.assertIn(":abort_parse_arg", txt)

        # Enforce zero odd '!' counts across every non-REM line while EnableDelayedExpansion is active
        # (prevents cmd.exe cross-token '!' pairing bugs such as findstr /c:"!" "!VAR!")
        delayed_stack: list[bool] = [False]
        for ln_no, ln in enumerate(lines, start=1):
            s = ln.strip()
            if not s or s.upper().startswith("REM"):
                continue
            low_s = s.lower()
            if low_s.startswith("setlocal "):
                if "enabledelayedexpansion" in low_s:
                    delayed_stack.append(True)
                elif "disabledelayedexpansion" in low_s:
                    delayed_stack.append(False)
                else:
                    delayed_stack.append(delayed_stack[-1])
                continue
            if low_s == "endlocal":
                if len(delayed_stack) > 1:
                    delayed_stack.pop()
                continue
            if delayed_stack[-1]:
                bangs = s.count("!")
                self.assertEqual(
                    bangs % 2,
                    0,
                    f"BAT line {ln_no} inside EnableDelayedExpansion has odd '!' count ({bangs}): {ln}",
                )
                self.assertNotIn(
                    '/c:"!"',
                    low_s,
                    f"BAT line {ln_no} runs findstr /c:\"!\" inside EnableDelayedExpansion: {ln}",
                )

        # Required flags, menu, certutil SHA256, and subroutines
        for req in (
            "--slot",
            "--slot=",
            "--skip-recovery",
            "--super-only",
            "--wipe-data",
            "--confirm-wipe-data",
            "--images-dir",
            "--images-dir=",
            "--manifest",
            "--manifest=",
            "--dry-run",
            "--yes",
            "--no-reboot",
            "--no-pause",
            "--help",
            "FASTBOOT_BIN",
            "REBOOT_SETTLE_SEC",
            "REBOOT_WAIT_TIMEOUT_SEC",
            "REBOOT_POLL_INTERVAL_SEC",
            "certutil -hashfile",
            "SHA256",
            "RELEASE-MANIFEST.json",
            "FLASH-GUIDE.zh-CN.md",
            ":interactive_menu",
            ":parse_manifest_line",
            ":assert_no_symlink_chain",
            ":assert_no_symlink_rel_walk",
            ":assert_single_fastboot_device",
            ":verify_bootloader_sentinels",
            ":wait_for_bootloader_reconnect",
            "reboot-bootloader",
        ):
            self.assertIn(req, txt, f"BAT missing required token: {req}")

        # Verify strict execution sequence in BAT live flashing block
        expected_order = [
            "call :assert_single_fastboot_device",
            "call :verify_bootloader_sentinels pre-flash",
            'call :fb_flash_guarded "boot_!SLOT!" BOOT_PATH',
            'call :fb_flash_guarded "vendor_boot_!SLOT!" VBOOT_PATH',
            'call :fb_flash_guarded "init_boot_!SLOT!" IBOOT_PATH',
            'call :fb_flash_guarded "recovery_!SLOT!" REC_PATH',
            "call :fb_flash_guarded super SUPER_PATH",
            '"!FASTBOOT_BIN!" !SERIAL_ARGS! reboot-bootloader',
            "call :wait_for_bootloader_reconnect",
            "call :verify_bootloader_sentinels post-super",
            "call :fb_erase_guarded userdata",
            '"!FASTBOOT_BIN!" !SERIAL_ARGS! set_active !SLOT!',
            '"!FASTBOOT_BIN!" !SERIAL_ARGS! reboot',
        ]
        prev = -1
        for tok in expected_order:
            pos = live_block.find(tok, prev + 1)
            self.assertGreater(pos, prev, f"BAT live order violation at: {tok}")
            prev = pos

    def test_03_bat_state_machine_timeout_and_path_mirrors(self) -> None:
        # 1. Real manifest parsing
        raw_text = MANIFEST_PATH.read_text(encoding="ascii")
        meta, parsed = simulate_bat_manifest_parser(raw_text)
        truth = json.loads(raw_text)
        self.assertEqual(meta["device_product"], truth["device_product"])
        self.assertEqual(meta["build_version"], truth["build_version"])
        self.assertEqual(meta["super_layout"], truth["slot_policy"]["super_layout"])
        for item in truth["images"]:
            r = item["role"]
            self.assertEqual(parsed[r]["filename"], item["filename"])
            self.assertEqual(parsed[r]["kit_relpath"], item["kit_relpath"])
            self.assertEqual(parsed[r]["bytes"], str(item["bytes"]))
            self.assertEqual(parsed[r]["sha256"], item["sha256"])

        # 2. Spacing variants accepted: "images":[
        variant = raw_text.replace('"images": [', '"images":[')
        _, parsed_v = simulate_bat_manifest_parser(variant)
        self.assertEqual(len(parsed_v), 5)

        # 3. Malformed / truncated / exclamation manifests rejected
        for bad_json in (
            raw_text[: raw_text.rfind("]")],  # truncated before ] }
            raw_text[:-3],  # missing root }
            raw_text.replace("dijun", "di!jun", 1),  # exclamation injection
            raw_text + "\n{}\n",  # trailing garbage after root close
            raw_text.replace('"images": [', '"images": [\n    {\n      {'),  # nested {
        ):
            with self.assertRaises(ValueError):
                simulate_bat_manifest_parser(bad_json)

        # 4. Drive-root & forward-slash trimming mirror
        self.assertEqual(simulate_bat_trim_trailing_slash("C:\\"), "C:\\")
        self.assertEqual(simulate_bat_trim_trailing_slash("C:\\\\"), "C:\\")
        self.assertEqual(simulate_bat_trim_trailing_slash("C:/dijun/images/"), "C:\\dijun\\images")
        self.assertEqual(simulate_bat_trim_trailing_slash("D:\\a\\b\\\\"), "D:\\a\\b")
        self.assertEqual(simulate_bat_trim_trailing_slash("\\"), "\\")
        self.assertEqual(simulate_bat_trim_trailing_slash("\\rel\\dir\\"), "\\rel\\dir")

        # 5. Reconnect wait timeout clamping mirror (poll > timeout and uneven division)
        ok1, tries1, sleeps1 = simulate_bat_wait_reconnect(timeout_sec=1, poll_sec=5, succeed_on_attempt=2)
        self.assertTrue(ok1)
        self.assertEqual((tries1, sleeps1), (2, [1]))
        ok2, tries2, sleeps2 = simulate_bat_wait_reconnect(timeout_sec=1, poll_sec=5, succeed_on_attempt=None)
        self.assertFalse(ok2)
        self.assertEqual((tries2, sleeps2), (2, [1]))
        ok3, tries3, sleeps3 = simulate_bat_wait_reconnect(timeout_sec=5, poll_sec=4, succeed_on_attempt=None)
        self.assertFalse(ok3)
        self.assertEqual((tries3, sleeps3), (3, [4, 1]))

    # ---- 3. Full-Kit Hygiene Audit (Including Test Suite Itself) ----

    def test_04_sh_guide_and_full_kit_hygiene(self) -> None:
        sh_raw = SH_SCRIPT.read_bytes()
        self.assertNotIn(b"\r", sh_raw, "SH must use Unix LF only")
        self.assertTrue(os.access(SH_SCRIPT, os.X_OK), "SH must have executable permission (0755)")
        sh_txt = sh_raw.decode("utf-8")
        sh_low = sh_txt.lower()
        for tok in FORBIDDEN_SCRIPT_TOKENS:
            self.assertNotIn(tok, sh_low, f"SH contains forbidden token: {tok}")
        syn = subprocess.run(["bash", "-n", str(SH_SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(syn.returncode, 0, f"bash -n failed: {syn.stderr}")

        # Audit ALL kit text files including this test file itself for U+00B7, disallowed words, and host home PII
        for target in (MANIFEST_PATH, SH_SCRIPT, BAT_SCRIPT, GUIDE_MD, Path(__file__).resolve()):
            txt = target.read_text(encoding="utf-8")
            self.assertNotIn("\u00b7", txt, f"{target.name} contains U+00B7")
            self.assertNotIn("\u5b89\u53ef", txt, f"{target.name} contains disallowed legacy term")
            self.assertIsNone(HOST_HOME_PATH_RE.search(txt), f"{target.name} leaks host home directory path")

        md_txt = GUIDE_MD.read_text(encoding="utf-8")
        for req in (
            "--slot",
            "--skip-recovery",
            "--super-only",
            "--wipe-data",
            "--images-dir",
            "--dry-run",
            "reboot-bootloader",
            "RELEASE-MANIFEST.json",
            "flash_mainline_final_r3p5p1.sh",
            "flash_mainline_final_r3p5p1.bat",
            ".\\flash_mainline_final_r3p5p1.bat",
            "boot_b.img",
            "abf89a4f020a2f8d65f84ef6c17354494434fa91fbfceb5440a5ba1fb11eb2c8",
            "9c140e29c5f89446aee53fb156ee80fa8b4316a714113faefb70b920936e800e",
        ):
            self.assertIn(req, md_txt, f"FLASH-GUIDE.zh-CN.md missing required info: {req}")

    # ---- 4. Dynamic Mock Fastboot Execution Coverage (.sh) ----

    def test_05_help_and_dry_run_modes(self) -> None:
        r = self.run_sh(["--help"])
        self.assertEqual(r.returncode, 0, r.stderr)
        for opt in ("--slot", "--skip-recovery", "--super-only", "--wipe-data", "--images-dir", "--dry-run"):
            self.assertIn(opt, r.stdout)

        r = self.run_sh(["--slot", "b", "--dry-run"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[DRY-RUN PASS]", r.stdout)
        self.assertIn("flash boot_b", r.stdout)
        self.assertIn("flash recovery_b", r.stdout)
        self.assertIn("flash super", r.stdout)
        self.assertIn("reboot-bootloader", r.stdout)
        self.assertEqual(self.read_fb_calls(), [])

        r = self.run_sh(["--slot", "a", "--skip-recovery", "--dry-run"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[SKIP] recovery_a", r.stdout)
        self.assertIn("set_active a", r.stdout)
        self.assertEqual(self.read_fb_calls(), [])

        r = self.run_sh(["--super-only", "--dry-run"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("slot=keep", r.stdout)
        self.assertIn("[SKIP] all small physical partitions", r.stdout)
        self.assertEqual(self.read_fb_calls(), [])

    def test_06_slot_b_and_slot_a_full_flash_strict_order(self) -> None:
        for slot_arg, slot in ((["--slot", "b", "--yes"], "b"), (["--slot=a", "--yes"], "a")):
            self.reset_mock_state()
            r = self.run_sh(slot_arg)
            self.assertEqual(r.returncode, 0, r.stderr)
            calls = self.read_fb_calls()
            pairs = [c.split()[:2] for c in calls]
            self.assertEqual(
                pairs,
                [
                    ["devices"],
                    ["getvar", "product"],
                    ["getvar", "product"],
                    ["getvar", "unlocked"],
                    ["getvar", "is-userspace"],
                    ["flash", f"boot_{slot}"],
                    ["flash", f"vendor_boot_{slot}"],
                    ["flash", f"init_boot_{slot}"],
                    ["flash", f"recovery_{slot}"],
                    ["flash", "super"],
                    ["reboot-bootloader"],
                    ["devices"],
                    ["getvar", "product"],
                    ["getvar", "product"],
                    ["getvar", "unlocked"],
                    ["getvar", "is-userspace"],
                    ["set_active", slot],
                    ["reboot"],
                ],
            )
            idx_super = pairs.index(["flash", "super"])
            for small in (
                ["flash", f"boot_{slot}"],
                ["flash", f"vendor_boot_{slot}"],
                ["flash", f"init_boot_{slot}"],
                ["flash", f"recovery_{slot}"],
            ):
                self.assertLess(pairs.index(small), idx_super)
            self.assertEqual(pairs[idx_super + 1], ["reboot-bootloader"])
            self.assertEqual(
                pairs[idx_super + 2 : idx_super + 7],
                [
                    ["devices"],
                    ["getvar", "product"],
                    ["getvar", "product"],
                    ["getvar", "unlocked"],
                    ["getvar", "is-userspace"],
                ],
            )
            self.assertFalse(any("erase" in c for c in calls))

    def test_07_skip_recovery_and_super_only_modes(self) -> None:
        r = self.run_sh(
            ["--slot", "a", "--skip-recovery", "--yes", "-s", "MOCK_SER_01"],
            env_extra={
                "MOCK_PRE_DEVICES_OUTPUT": "OTHER_DEV\tfastboot\nMOCK_SER_01\tfastboot\n",
                "MOCK_DEVICES_FAIL_COUNT": "2",
                "MOCK_DEVICES_OUTPUT": "OTHER_DEV\tfastboot\nMOCK_SER_01\tfastboot\n",
            },
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.read_fb_calls()
        non_dev = [c for c in calls if c != "devices"]
        self.assertEqual(calls.count("devices"), 4)  # 1 pre-flash + 3 post-super
        self.assertTrue(all(c.startswith("-s MOCK_SER_01 ") for c in non_dev))
        pairs = [c[len("-s MOCK_SER_01 ") :].split()[:2] for c in non_dev]
        self.assertEqual(
            pairs,
            [
                ["getvar", "product"],
                ["getvar", "product"],
                ["getvar", "unlocked"],
                ["getvar", "is-userspace"],
                ["flash", "boot_a"],
                ["flash", "vendor_boot_a"],
                ["flash", "init_boot_a"],
                ["flash", "super"],
                ["reboot-bootloader"],
                ["getvar", "product"],
                ["getvar", "product"],
                ["getvar", "unlocked"],
                ["getvar", "is-userspace"],
                ["set_active", "a"],
                ["reboot"],
            ],
        )

        # --super-only without --slot
        self.reset_mock_state()
        r_so = self.run_sh(["--super-only", "--yes"])
        self.assertEqual(r_so.returncode, 0, r_so.stderr)
        self.assertEqual(
            [c.split()[:2] for c in self.read_fb_calls()],
            [
                ["devices"],
                ["getvar", "product"],
                ["getvar", "product"],
                ["getvar", "unlocked"],
                ["getvar", "is-userspace"],
                ["flash", "super"],
                ["reboot-bootloader"],
                ["devices"],
                ["getvar", "product"],
                ["getvar", "product"],
                ["getvar", "unlocked"],
                ["getvar", "is-userspace"],
                ["reboot"],
            ],
        )

        # --super-only with --slot b and --no-reboot
        self.reset_mock_state()
        r_sob = self.run_sh(["--super-only", "--slot", "b", "--no-reboot", "--yes"])
        self.assertEqual(r_sob.returncode, 0, r_sob.stderr)
        pairs_sob = [c.split()[:2] for c in self.read_fb_calls()]
        self.assertEqual(pairs_sob[-1], ["set_active", "b"])
        self.assertNotIn(["reboot"], pairs_sob)

    def test_08_wipe_data_double_confirm_and_interactive_paths(self) -> None:
        # --wipe-data --yes without --confirm-wipe-data rejected
        r_reject = self.run_sh(["--slot", "b", "--wipe-data", "--yes"])
        self.assertNotEqual(r_reject.returncode, 0)
        self.assertEqual(self.read_fb_calls(), [])

        # --confirm-wipe-data without --wipe-data rejected
        r_orphan = self.run_sh(["--slot", "b", "--confirm-wipe-data", "--dry-run"])
        self.assertNotEqual(r_orphan.returncode, 0)
        self.assertEqual(self.read_fb_calls(), [])

        # Interactive abort if WIPE_DATA not typed
        r_abort = self.run_sh(["--slot", "b", "--wipe-data"], stdin_text="NOPE\nYES\n")
        self.assertNotEqual(r_abort.returncode, 0)
        self.assertEqual(self.read_fb_calls(), [])

        # Interactive accept WIPE_DATA + YES
        r_ok = self.run_sh(["--slot", "b", "--wipe-data"], stdin_text="WIPE_DATA\nYES\n")
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        pairs = [c.split()[:2] for c in self.read_fb_calls()]
        self.assertIn(["erase", "userdata"], pairs)
        self.assertGreater(pairs.index(["erase", "userdata"]), pairs.index(["reboot-bootloader"]))
        self.assertLess(pairs.index(["erase", "userdata"]), pairs.index(["set_active", "b"]))
        self.assertFalse(any("metadata" in c for c in self.read_fb_calls()))

        # Non-interactive --wipe-data --yes --confirm-wipe-data
        self.reset_mock_state()
        r_ni = self.run_sh(["--slot", "b", "--wipe-data", "--yes", "--confirm-wipe-data"])
        self.assertEqual(r_ni.returncode, 0, r_ni.stderr)
        self.assertIn("erase userdata", self.read_fb_calls())

        # Non-interactive --yes without --slot in full mode MUST fail
        self.reset_mock_state()
        r_noslot = self.run_sh(["--yes"])
        self.assertNotEqual(r_noslot.returncode, 0)
        self.assertEqual(self.read_fb_calls(), [])

        # Interactive slot prompt choosing 'a'
        self.reset_mock_state()
        r_ia = self.run_sh([], stdin_text="a\nYES\n")
        self.assertEqual(r_ia.returncode, 0, r_ia.stderr)
        self.assertIn("set_active a", self.read_fb_calls())

    def test_09_negative_guardrails_pre_devices_args_env_hash_and_post_super(self) -> None:
        # Invalid slots, mutex options, empty values, bad serials
        for bad_args in (
            ["--slot", "c", "--dry-run"],
            ["--slot", "A", "--dry-run"],
            ["--slot", "ab", "--dry-run"],
            ["--slot", "", "--dry-run"],
            ["--dry-run", "--yes", "--slot", "b"],
            ["--images-dir", "", "--dry-run"],
            ["--images-dir=", "--dry-run"],
            ["-s", "", "--dry-run"],
            ["--serial=", "--dry-run"],
            ["-s", "-bad", "--dry-run"],
            ["-s", "bad serial", "--dry-run"],
        ):
            self.reset_mock_state()
            r = self.run_sh(bad_args)
            self.assertNotEqual(r.returncode, 0, f"Expected failure for args={bad_args}")
            self.assertEqual(self.read_fb_calls(), [])

        # Invalid REBOOT_*_SEC env values (including octal-trap leading zero)
        for bad_env in (
            {"REBOOT_SETTLE_SEC": "08"},
            {"REBOOT_SETTLE_SEC": "-1"},
            {"REBOOT_WAIT_TIMEOUT_SEC": "0"},
            {"REBOOT_WAIT_TIMEOUT_SEC": "abc"},
            {"REBOOT_POLL_INTERVAL_SEC": "09"},
        ):
            self.reset_mock_state()
            r = self.run_sh(["--slot", "b", "--dry-run"], env_extra=bad_env)
            self.assertNotEqual(r.returncode, 0, f"Expected failure for env={bad_env}")

        # Pre-flash 0 devices & multi-device conflict MUST abort BEFORE any getvar or flash
        for env_pre in (
            {"MOCK_PRE_DEVICES_EMPTY": "1"},
            {"MOCK_PRE_DEVICES_MULTI": "1"},
            {"MOCK_PRE_DEVICES_FAIL": "1"},
        ):
            self.reset_mock_state()
            r = self.run_sh(["--slot", "b", "--yes"], env_extra=env_pre)
            self.assertNotEqual(r.returncode, 0, f"Expected pre-devices abort for {env_pre}")
            calls = self.read_fb_calls()
            self.assertEqual(calls, ["devices"], f"Pre-devices abort leaked calls: {calls}")

        # Pre-flash sentinel failures MUST abort with zero flash calls
        for env_bad in (
            {"MOCK_PROD1": "other"},
            {"MOCK_PROD1": "dijun", "MOCK_PROD2": "wrong_phone"},
            {"MOCK_UNLOCKED": "no"},
            {"MOCK_USERSPACE": "yes"},
        ):
            self.reset_mock_state()
            r = self.run_sh(["--slot", "b", "--yes"], env_extra=env_bad)
            self.assertNotEqual(r.returncode, 0, f"Expected sentinel failure for {env_bad}")
            self.assertFalse(any("flash" in c for c in self.read_fb_calls()), env_bad)

        # Post-super failures MUST abort before erase userdata / set_active / reboot
        for env_post in (
            {"MOCK_REBOOT_FAIL": "1"},
            {"MOCK_DEVICES_ALWAYS_EMPTY": "1", "REBOOT_WAIT_TIMEOUT_SEC": "2"},
            {"MOCK_DEVICES_MULTI": "1"},
            {"MOCK_PROD3": "other"},
            {"MOCK_PROD3": "dijun", "MOCK_PROD4": "other"},
            {"MOCK_POST_UNLOCKED": "no"},
            {"MOCK_POST_USERSPACE": "yes"},
        ):
            self.reset_mock_state()
            r = self.run_sh(
                ["--slot", "b", "--wipe-data", "--yes", "--confirm-wipe-data"],
                env_extra=env_post,
            )
            self.assertNotEqual(r.returncode, 0, f"Expected post-super abort for {env_post}")
            calls = self.read_fb_calls()
            self.assertIn("reboot-bootloader", calls)
            self.assertFalse(
                any(c.startswith("erase ") or c.startswith("set_active ") or c == "reboot" for c in calls),
                f"Post-super failure {env_post} leaked finalize ops: {calls}",
            )

        # Reconnect poll clamp when REBOOT_POLL_INTERVAL_SEC > REBOOT_WAIT_TIMEOUT_SEC
        self.reset_mock_state()
        t0 = time.monotonic()
        r_to = self.run_sh(
            ["--slot", "b", "--yes"],
            env_extra={
                "MOCK_DEVICES_ALWAYS_EMPTY": "1",
                "REBOOT_SETTLE_SEC": "0",
                "REBOOT_WAIT_TIMEOUT_SEC": "1",
                "REBOOT_POLL_INTERVAL_SEC": "5",
            },
        )
        self.assertNotEqual(r_to.returncode, 0)
        self.assertLess(time.monotonic() - t0, 3.0)

        # Hash tamper (same length, 1 byte flipped) & size mismatch rejected before fastboot
        self.reset_mock_state()
        orig = self.imgs["boot"].read_bytes()
        self.imgs["boot"].write_bytes(b"X" + orig[1:])
        r_tamper = self.run_sh(["--slot", "b", "--yes"])
        self.assertNotEqual(r_tamper.returncode, 0)
        self.assertEqual(self.read_fb_calls(), [])
        self.imgs["boot"].write_bytes(orig)

        self.reset_mock_state()
        self.imgs["super"].write_bytes(self.imgs["super"].read_bytes() + b"Z")
        r_sz = self.run_sh(["--super-only", "--yes"])
        self.assertNotEqual(r_sz.returncode, 0)
        self.assertEqual(self.read_fb_calls(), [])

    def test_10_symlink_chains_fifo_broken_symlink_and_cwd_fastboot_dir(self) -> None:
        # 1. Symlink image rejected
        k1 = self.ut_root / "k_sym_img"
        k1.mkdir()
        m1, d1, p1 = make_mock_kit(k1)
        real_rec = d1 / "real_rec.img"
        p1["recovery"].rename(real_rec)
        p1["recovery"].symlink_to(real_rec)
        self.assertNotEqual(self.run_sh(["--slot", "b", "--dry-run"], manifest=m1, images_dir=d1).returncode, 0)

        # 2. Trailing slash on symlink --images-dir rejected
        sym_dir = self.ut_root / "sym_imgs_dir"
        sym_dir.symlink_to(self.img_dir)
        self.assertNotEqual(self.run_sh(["--slot", "b", "--dry-run", "--images-dir", f"{sym_dir}/"]).returncode, 0)

        # 3. Multi-level parent symlink: --images-dir sym_parent/sub
        real_parent = self.ut_root / "real_parent"
        real_sub = real_parent / "sub"
        real_sub.mkdir(parents=True)
        for fn in self.img_dir.iterdir():
            shutil.copy2(fn, real_sub / fn.name)
        sym_parent = self.ut_root / "sym_parent"
        sym_parent.symlink_to(real_parent)
        self.assertNotEqual(
            self.run_sh(["--slot", "b", "--dry-run"], images_dir=sym_parent / "sub").returncode,
            0,
            "Multi-level parent symlink for --images-dir MUST be rejected",
        )

        # 4. Symlink parent of --manifest rejected
        sym_mroot = self.ut_root / "sym_mroot"
        sym_mroot.symlink_to(self.mock_root)
        self.assertNotEqual(
            self.run_sh(["--slot", "b", "--dry-run"], manifest=sym_mroot / "RELEASE-MANIFEST.json").returncode,
            0,
            "Symlink parent directory of --manifest MUST be rejected",
        )

        # 5. kit_relpath traversing symlink parent directory rejected
        k_rel = self.ut_root / "k_rel_sym"
        k_rel.mkdir()
        m_rel, _, _ = make_mock_kit(k_rel, images_subdir=False)
        data = json.loads(m_rel.read_text(encoding="utf-8"))
        for item in data["images"]:
            item["kit_relpath"] = f"../sym_parent/sub/{item['filename']}"
        m_rel.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        self.assertNotEqual(
            self.run_sh(["--slot", "b", "--dry-run"], manifest=m_rel).returncode,
            0,
            "kit_relpath traversing symlink parent MUST be rejected",
        )

        # 6. Broken symlink recovery_b.img with fallback recovery.img MUST NOT silently fall through
        k_brk = self.ut_root / "k_broken_sym"
        k_brk.mkdir()
        m_brk, d_brk, p_brk = make_mock_kit(k_brk)
        shutil.copy2(p_brk["recovery"], d_brk / "recovery.img")
        p_brk["recovery"].unlink()
        p_brk["recovery"].symlink_to(d_brk / "does_not_exist.img")
        self.assertNotEqual(
            self.run_sh(["--slot", "b", "--dry-run"], manifest=m_brk, images_dir=d_brk).returncode,
            0,
            "Broken symlink candidate MUST fail closed instead of falling back to recovery.img",
        )

        # 7. Bundle images/ symlink MUST fail closed instead of silently falling back
        k_bimg = self.ut_root / "k_bundle_sym"
        k_bimg.mkdir()
        m_bimg, d_bimg, _ = make_mock_kit(k_bimg, images_subdir=False)
        (k_bimg / "images").symlink_to(d_bimg)
        self.assertNotEqual(
            self.run_sh(["--slot", "b", "--dry-run"], manifest=m_bimg).returncode,
            0,
            "Symlinked bundle images/ directory MUST fail closed",
        )

        # 8. FIFO named pipe image rejected
        k_fifo = self.ut_root / "k_fifo"
        k_fifo.mkdir()
        m_fifo, d_fifo, p_fifo = make_mock_kit(k_fifo)
        p_fifo["boot"].unlink()
        os.mkfifo(p_fifo["boot"])
        self.assertNotEqual(self.run_sh(["--slot", "b", "--dry-run"], manifest=m_fifo, images_dir=d_fifo).returncode, 0)

        # 9. CWD containing a subdirectory named 'fastboot/' MUST NOT break PATH-resolved FASTBOOT_BIN=fastboot
        cwd_trap = self.ut_root / "cwd_trap"
        (cwd_trap / "fastboot").mkdir(parents=True)
        fb_path_dir = self.ut_root / "fb_on_path"
        fb_path_dir.mkdir()
        shutil.copy2(self.fb, fb_path_dir / "fastboot")
        self.reset_mock_state()
        r_cwd = self.run_sh(
            ["--slot", "b", "--yes"],
            cwd=cwd_trap,
            env_extra={"FASTBOOT_BIN": "fastboot", "PATH": f"{fb_path_dir}:{os.environ['PATH']}"},
        )
        self.assertEqual(r_cwd.returncode, 0, f"CWD fastboot/ dir falsely broke PATH lookup: {r_cwd.stderr}")

    def test_11_special_paths_cdpath_and_all_three_manifest_parsers(self) -> None:
        # 1. Path with spaces, parentheses, exclamation mark, and ampersand
        sp_root = self.ut_root / "kit dir (v2) ! & test"
        sp_root.mkdir()
        sp_man, sp_imgs, _ = make_mock_kit(sp_root, images_subdir=False)
        sp_fb_dir = self.ut_root / "fb tools (v2) ! & bin"
        sp_fb_dir.mkdir()
        sp_log = self.ut_root / "sp_fb.log"
        sp_state = self.ut_root / "sp_state"
        sp_state.mkdir()
        sp_fb = make_mock_fastboot(sp_fb_dir / "fastboot", sp_log, sp_state)

        r = self.run_sh(
            ["--slot", "b", "--yes"],
            manifest=sp_man,
            images_dir=sp_imgs,
            env_extra={"FASTBOOT_BIN": str(sp_fb)},
        )
        self.assertEqual(r.returncode, 0, r.stderr)

        # 2. CDPATH pollution with relative --images-dir & --manifest MUST succeed
        r_cd = self.run_sh(
            ["--slot", "b", "--dry-run", "--manifest", "RELEASE-MANIFEST.json", "--images-dir", "custom_imgs"],
            use_real_kit=True,
            cwd=sp_root,
            env_extra={"CDPATH": f".:{self.ut_root}"},
        )
        self.assertEqual(r_cd.returncode, 0, f"CDPATH broke relative path resolution: {r_cd.stderr}")

        # 3. Verify ALL THREE parser tiers: python3, jq, and pure POSIX awk
        base_tools = ("bash", "awk", "tr", "stat", "sha256sum", "dirname", "basename", "sleep", "cat", "printf")
        bin_awk = self.ut_root / "bin_awk_only"
        bin_awk.mkdir()
        for t in base_tools:
            src = shutil.which(t)
            if src:
                (bin_awk / t).symlink_to(src)

        r_awk = self.run_sh(
            ["--slot", "a", "--dry-run"],
            manifest=sp_man,
            images_dir=sp_imgs,
            env_extra={"PATH": str(bin_awk)},
        )
        self.assertEqual(r_awk.returncode, 0, f"awk fallback failed: {r_awk.stderr}")

        jq_bin = shutil.which("jq")
        bin_jq = self.ut_root / "bin_jq_only"
        if jq_bin:
            bin_jq.mkdir()
            for t in (*base_tools, "jq"):
                src = shutil.which(t)
                if src:
                    (bin_jq / t).symlink_to(src)
            r_jq = self.run_sh(
                ["--slot", "a", "--dry-run"],
                manifest=sp_man,
                images_dir=sp_imgs,
                env_extra={"PATH": str(bin_jq)},
            )
            self.assertEqual(r_jq.returncode, 0, f"jq parser failed: {r_jq.stderr}")

        # 4. Truncated JSON and newline-injected JSON MUST fail across ALL parser tiers
        trunc_man = sp_root / "TRUNCATED.json"
        raw_sp = sp_man.read_text(encoding="utf-8")
        trunc_man.write_text(raw_sp[: raw_sp.rfind("]")], encoding="utf-8")

        nl_man = sp_root / "NL_INJECT.json"
        nl_obj = json.loads(raw_sp)
        nl_obj["build_version"] = "BAD\nIMG|boot|x|y|1|00"
        nl_man.write_text(json.dumps(nl_obj, indent=2) + "\n", encoding="utf-8")

        tiers = [("python3", os.environ["PATH"]), ("awk", str(bin_awk))]
        if jq_bin:
            tiers.append(("jq", str(bin_jq)))
        for tier_name, tier_path in tiers:
            rt = self.run_sh(["--slot", "b", "--dry-run"], manifest=trunc_man, images_dir=sp_imgs, env_extra={"PATH": tier_path})
            self.assertNotEqual(rt.returncode, 0, f"Tier {tier_name} accepted truncated JSON!")
            rn = self.run_sh(["--slot", "b", "--dry-run"], manifest=nl_man, images_dir=sp_imgs, env_extra={"PATH": tier_path})
            self.assertNotEqual(rn.returncode, 0, f"Tier {tier_name} accepted newline-injected JSON!")

    def test_12_real_workspace_zero_copy_dry_run(self) -> None:
        if not HAS_SIBLING_RELEASE_IMAGES:
            self.skipTest("Sibling release images absent in pure source tree")
        r = self.run_sh(["--slot", "b", "--dry-run"], use_real_kit=True)
        self.assertEqual(r.returncode, 0, f"Real zero-copy dry-run failed:\n{r.stdout}\n{r.stderr}")
        for role in EXPECTED_ROLES:
            self.assertIn(f"[VERIFY OK] {role} ", r.stdout)
        self.assertIn("[DRY-RUN PASS]", r.stdout)
        self.assertEqual(self.read_fb_calls(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
