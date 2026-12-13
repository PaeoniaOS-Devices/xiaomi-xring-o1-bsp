#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
patch_libchipset_vsync.py - Reversible, fail-closed, Cross-DSO-CFI-safe in-place AArch64
patcher for system_b:/system/lib64/libchipset_vsync.z.so on Xiaomi 15S Pro (dijun / XRING O1).

Stops render_service 1Hz TryInitChipsetVsync retry spin (#09 thermal reduction) WITHOUT
replacing the library or touching Cross-DSO CFI metadata:
  - Anchors exact R2 stock binary size (38,608 B) and SHA-256 (f6c034c18918ea31...).
  - Guards __cfi_check @ VA 0x8000..0x840c (file 0x7000..0x740c, 1,036 B) byte-for-byte.
  - Guards CFI jump table @ VA 0x8584..0x858c (file 0x7584..0x758c, 8 B) byte-for-byte:
      InitChipsetVsyncImpl @ VA 0x8584: b 0x840c (a2 ff ff 17)
      SetVsyncImpl         @ VA 0x8588: b 0x84c4 (cf ff ff 17)
  - Patches ONLY the first 8 bytes of the two target function bodies to `mov w0, #0; ret`
    (00 00 80 52 c0 03 5f d6), 16 bytes total:
      file 0x740c (VA 0x840c, InitChipsetVsyncImpl body): 7f 23 03 d5 fd 7b be a9 -> 00 00 80 52 c0 03 5f d6
      file 0x74c4 (VA 0x84c4, SetVsyncImpl body)        : 0f 00 00 d0 ef 1d 43 f9 -> 00 00 80 52 c0 03 5f d6
  - Direct branch from CFI jump table -> body never triggers AArch64 BTI fault and bypasses
    pacibsp, so unsigned x30 returns cleanly via plain `ret`.
  - Modes: --apply | --revert | --verify (with optional --expect stock|patched|any).
  - Strictly idempotent and fail-closed on any unknown SHA-256, partial patch, size mismatch,
    ELF header anomaly, CFI modification, or symlink output target.
"""
from __future__ import annotations

import argparse
import hashlib
import errno
import json
import os
import pathlib
import stat
import struct
import sys
import tempfile
from typing import NamedTuple

sys.dont_write_bytecode = True

EXPECTED_SIZE = 38_608
STOCK_SHA256 = "f6c034c18918ea319aba3aac13bcd321c278b8a4fd707b82dd949a57f304c42d"
PATCHED_SHA256 = "9dc8848f48494a4925d8c9098569c0e2e70b665824c0f45144a2a8be33490d6c"

TEXT_VA = 0x5000
TEXT_FILE_OFF = 0x4000
TEXT_SIZE = 0x358C
TEXT_VMA_DELTA = TEXT_VA - TEXT_FILE_OFF  # 0x1000

CFI_CHECK_FILE_OFF = 0x7000
CFI_CHECK_VA = 0x8000
CFI_CHECK_SIZE = 1036  # 0x40c (ends right at 0x740c / VA 0x840c)
CFI_CHECK_SHA256 = "b3890b3abc1b2eabf23673d6cf11852fdf8685076a52cbea5a78841a82e35a22"

CFI_JMPTAB_FILE_OFF = 0x7584
CFI_JMPTAB_VA = 0x8584
CFI_JMPTAB_BYTES = bytes.fromhex("a2ffff17cfffff17")  # b 0x840c; b 0x84c4

RET_ZERO_STUB = bytes.fromhex("00008052c0035fd6")  # mov w0, #0; ret

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_DYN = 3
EM_AARCH64 = 183


class PatchSite(NamedTuple):
    name: str
    file_off: int
    va: int
    orig_bytes: bytes
    new_bytes: bytes


PATCH_SITES: tuple[PatchSite, ...] = (
    PatchSite(
        name="InitChipsetVsyncImpl",
        file_off=0x740C,
        va=0x840C,
        orig_bytes=bytes.fromhex("7f2303d5fd7bbea9"),
        new_bytes=RET_ZERO_STUB,
    ),
    PatchSite(
        name="SetVsyncImpl",
        file_off=0x74C4,
        va=0x84C4,
        orig_bytes=bytes.fromhex("0f0000d0ef1d43f9"),
        new_bytes=RET_ZERO_STUB,
    ),
)


class PatchError(RuntimeError):
    """Fail-closed validation error."""


def sha256_hex(data: bytes | bytearray) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_elf_and_cfi_guards(data: bytes | bytearray) -> None:
    if len(data) != EXPECTED_SIZE:
        raise PatchError(f"size mismatch: got {len(data)} B, expected {EXPECTED_SIZE} B")
    if data[:4] != ELF_MAGIC or data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
        raise PatchError("invalid ELF64 little-endian header")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_type != ET_DYN or e_machine != EM_AARCH64:
        raise PatchError(f"unexpected ELF type/machine: type={e_type} machine={e_machine}")

    # Parse section headers to confirm .text mapping (VA 0x5000, offset 0x4000, size 0x358c)
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    if e_shoff == 0 or e_shentsize < 64 or e_shnum == 0 or e_shstrndx >= e_shnum:
        raise PatchError("missing or malformed ELF section header table")
    sh_end = e_shoff + e_shentsize * e_shnum
    if sh_end > len(data):
        raise PatchError("ELF section header table exceeds file size")
    shstr_off, shstr_size = struct.unpack_from("<QQ", data, e_shoff + e_shstrndx * e_shentsize + 24)
    if shstr_off + shstr_size > len(data):
        raise PatchError("ELF .shstrtab exceeds file size")
    shstr = bytes(data[shstr_off : shstr_off + shstr_size])

    found_text = False
    for idx in range(e_shnum):
        base = e_shoff + idx * e_shentsize
        sh_name = struct.unpack_from("<I", data, base)[0]
        if sh_name >= len(shstr):
            continue
        nul = shstr.find(b"\x00", sh_name)
        name = shstr[sh_name : nul if nul != -1 else len(shstr)]
        if name == b".text":
            sh_addr, sh_offset, sh_size = struct.unpack_from("<QQQ", data, base + 16)
            if (sh_addr, sh_offset, sh_size) != (TEXT_VA, TEXT_FILE_OFF, TEXT_SIZE):
                raise PatchError(
                    f".text layout mismatch: got ({hex(sh_addr)}, {hex(sh_offset)}, {hex(sh_size)}), "
                    f"expected ({hex(TEXT_VA)}, {hex(TEXT_FILE_OFF)}, {hex(TEXT_SIZE)})"
                )
            found_text = True
            break
    if not found_text:
        raise PatchError(".text section not found in ELF")

    # Guard __cfi_check @ VA 0x8000 (file 0x7000..0x740c)
    cfi_chunk = bytes(data[CFI_CHECK_FILE_OFF : CFI_CHECK_FILE_OFF + CFI_CHECK_SIZE])
    cfi_sha = sha256_hex(cfi_chunk)
    if cfi_sha != CFI_CHECK_SHA256:
        raise PatchError(f"__cfi_check guard violated: sha256={cfi_sha}, expected {CFI_CHECK_SHA256}")

    # Guard CFI jump table @ VA 0x8584..0x858c (file 0x7584..0x758c)
    jmptab = bytes(data[CFI_JMPTAB_FILE_OFF : CFI_JMPTAB_FILE_OFF + len(CFI_JMPTAB_BYTES)])
    if jmptab != CFI_JMPTAB_BYTES:
        raise PatchError(
            f"CFI jump table guard violated at 0x{CFI_JMPTAB_FILE_OFF:x}: "
            f"got {jmptab.hex(' ')}, expected {CFI_JMPTAB_BYTES.hex(' ')}"
        )


def classify_state(data: bytes | bytearray) -> str:
    validate_elf_and_cfi_guards(data)
    site_states: list[str] = []
    for site in PATCH_SITES:
        if site.va - site.file_off != TEXT_VMA_DELTA:
            raise PatchError(f"internal VA/offset delta mismatch for {site.name}")
        cur = bytes(data[site.file_off : site.file_off + len(site.orig_bytes)])
        if cur == site.orig_bytes:
            site_states.append("stock")
        elif cur == site.new_bytes:
            site_states.append("patched")
        else:
            raise PatchError(
                f"unexpected bytes at {site.name} (file 0x{site.file_off:x} / VA 0x{site.va:x}): "
                f"{cur.hex(' ')}"
            )
    if len(set(site_states)) != 1:
        raise PatchError(f"partial patch detected across sites: {dict(zip((s.name for s in PATCH_SITES), site_states))}")

    digest = sha256_hex(data)
    state = site_states[0]
    if state == "stock":
        if digest != STOCK_SHA256:
            raise PatchError(f"non-stock bytes outside patch sites: sha256={digest}, expected {STOCK_SHA256}")
        return "stock"
    if digest != PATCHED_SHA256:
        raise PatchError(f"unexpected patched SHA-256: got {digest}, expected {PATCHED_SHA256}")
    return "patched"


def transform_bytes(data: bytes, target_state: str) -> tuple[bytes, str, bool]:
    """Return (out_bytes, initial_state, changed)."""
    cur_state = classify_state(data)
    if cur_state == target_state:
        return data, cur_state, False

    buf = bytearray(data)
    for site in PATCH_SITES:
        repl = site.new_bytes if target_state == "patched" else site.orig_bytes
        buf[site.file_off : site.file_off + len(repl)] = repl

    out_bytes = bytes(buf)
    post_state = classify_state(out_bytes)
    if post_state != target_state:
        raise PatchError(f"post-transform state mismatch: got {post_state}, expected {target_state}")
    return out_bytes, cur_state, True


def read_regular_file_exact(path: pathlib.Path, expected_size: int) -> bytes:
    """Open regular file without following symlinks and read bounded bytes (fail-closed)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PatchError(f"refusing to read symlink input: {path}") from exc
        if exc.errno == errno.ENOENT:
            raise PatchError(f"input file not found: {path}") from exc
        raise PatchError(f"failed to open input {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            raise PatchError(f"refusing to read directory input: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise PatchError(f"refusing to read non-regular input: {path}")
        if st.st_size != expected_size:
            raise PatchError(f"size mismatch: got {st.st_size} B, expected {expected_size} B")
        chunks: list[bytes] = []
        total = 0
        limit = expected_size + 1
        while total < limit:
            chunk = os.read(fd, limit - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
        if len(data) != expected_size:
            raise PatchError(f"size mismatch: read {len(data)} B, expected {expected_size} B")
        return data
    except OSError as exc:
        raise PatchError(f"failed to read input {path}: {exc}") from exc
    finally:
        os.close(fd)


def atomic_write_file(dest: pathlib.Path, content: bytes, mode: int = 0o644) -> None:
    try:
        st_dest = os.lstat(dest)
    except FileNotFoundError:
        st_dest = None
    except OSError as exc:
        raise PatchError(f"failed to inspect output target {dest}: {exc}") from exc
    if st_dest is not None:
        if stat.S_ISLNK(st_dest.st_mode):
            raise PatchError(f"refusing to write through symlink output target: {dest}")
        if stat.S_ISDIR(st_dest.st_mode):
            raise PatchError(f"refusing to overwrite directory output target: {dest}")
        if not stat.S_ISREG(st_dest.st_mode):
            raise PatchError(f"refusing to overwrite non-regular output target: {dest}")
    parent = dest.parent
    try:
        st_parent = os.lstat(parent)
    except FileNotFoundError:
        st_parent = None
    except OSError as exc:
        raise PatchError(f"failed to inspect output parent {parent}: {exc}") from exc
    if st_parent is not None and stat.S_ISLNK(st_parent.st_mode):
        raise PatchError(f"refusing to write into symlink parent directory: {parent}")
    try:
        parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.tmp.", dir=str(parent))
    except OSError as exc:
        raise PatchError(f"failed to create temp output in {parent}: {exc}") from exc
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(content)
            fp.flush()
            os.fsync(fp.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dest)
        try:
            dir_fd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception as exc:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        if isinstance(exc, PatchError):
            raise
        raise PatchError(f"atomic write failed for {dest}: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Reversible Cross-DSO-CFI-safe in-place patcher for libchipset_vsync.z.so"
    )
    mode_grp = ap.add_mutually_exclusive_group(required=True)
    mode_grp.add_argument("--apply", action="store_true", help="Apply mov w0,#0; ret stub to 2 target bodies")
    mode_grp.add_argument("--revert", action="store_true", help="Revert 2 target bodies back to stock R2 bytes")
    mode_grp.add_argument("--verify", action="store_true", help="Verify ELF, CFI guards, patch sites, and SHA-256")
    ap.add_argument("input", nargs="?", type=pathlib.Path, help="Input libchipset_vsync.z.so path")
    ap.add_argument("--in", dest="in_path", type=pathlib.Path, default=None, help="Input libchipset_vsync.z.so path")
    ap.add_argument(
        "--out",
        dest="out_path",
        type=pathlib.Path,
        default=None,
        help="Output path (default: modify input atomically in place)",
    )
    ap.add_argument(
        "--expect",
        choices=("any", "stock", "patched"),
        default="any",
        help="Expected state for --verify (default: any)",
    )
    ap.add_argument("--json-report", type=pathlib.Path, default=None, help="Optional JSON report output path")
    args = ap.parse_args(argv)

    src = args.in_path or args.input
    if src is None:
        ap.error("input path is required (positional or --in)")
    if args.in_path is not None and args.input is not None:
        ap.error("specify input either positionally or via --in, not both")
    if args.verify and args.out_path is not None:
        ap.error("--out is not allowed with --verify")

    try:
        raw = read_regular_file_exact(src, EXPECTED_SIZE)
    except PatchError as exc:
        print(f"PATCH_LIBCHIPSET_VSYNC=FAIL reason={exc}", file=sys.stderr)
        return 1

    dst = args.out_path if args.out_path is not None else src

    try:
        if args.verify:
            state = classify_state(raw)
            if args.expect != "any" and state != args.expect:
                raise PatchError(f"verify state mismatch: got '{state}', expected '{args.expect}'")
            report = {
                "action": "verify",
                "input": str(src),
                "size_bytes": len(raw),
                "state": state,
                "sha256": sha256_hex(raw),
                "stock_sha256": STOCK_SHA256,
                "patched_sha256": PATCHED_SHA256,
                "cfi_check_sha256": CFI_CHECK_SHA256,
                "cfi_jmptab_hex": CFI_JMPTAB_BYTES.hex(" "),
                "sites": [
                    {
                        "name": s.name,
                        "file_off": hex(s.file_off),
                        "va": hex(s.va),
                        "bytes_hex": raw[s.file_off : s.file_off + len(s.orig_bytes)].hex(" "),
                    }
                    for s in PATCH_SITES
                ],
                "result": "PASS",
            }
            if args.json_report is not None:
                atomic_write_file(args.json_report, (json.dumps(report, indent=2) + "\n").encode("utf-8"))
            print(f"PATCH_LIBCHIPSET_VSYNC=PASS action=verify state={state} sha256={report['sha256']}")
            return 0

        target_state = "patched" if args.apply else "stock"
        action = "apply" if args.apply else "revert"
        out_bytes, init_state, changed = transform_bytes(raw, target_state)

        try:
            st_dst = os.lstat(dst)
        except FileNotFoundError:
            st_dst = None
        except OSError as exc:
            raise PatchError(f"failed to inspect output target {dst}: {exc}") from exc
        if st_dst is not None:
            if stat.S_ISLNK(st_dst.st_mode):
                raise PatchError(f"refusing to write through symlink output target: {dst}")
            if stat.S_ISDIR(st_dst.st_mode):
                raise PatchError(f"refusing to overwrite directory output target: {dst}")
            if not stat.S_ISREG(st_dst.st_mode):
                raise PatchError(f"refusing to overwrite non-regular output target: {dst}")
        try:
            same_file = st_dst is not None and os.path.samefile(src, dst)
        except OSError as exc:
            raise PatchError(f"failed to compare input and output paths: {exc}") from exc
        wrote = False
        if changed or not same_file:
            atomic_write_file(dst, out_bytes, mode=0o644)
            wrote = True

        # Re-read output via O_NOFOLLOW to double-check persisted bytes
        verify_bytes = read_regular_file_exact(dst, EXPECTED_SIZE)
        if verify_bytes != out_bytes or classify_state(verify_bytes) != target_state:
            raise PatchError("post-write readback verification failed")

        report = {
            "action": action,
            "input": str(src),
            "output": str(dst),
            "size_bytes": len(out_bytes),
            "initial_state": init_state,
            "final_state": target_state,
            "changed": changed,
            "wrote": wrote,
            "patch_window_bytes": sum(len(s.new_bytes) for s in PATCH_SITES) if changed else 0,
            "bytes_modified": sum(1 for a, b in zip(raw, out_bytes) if a != b),
            "sha256": sha256_hex(out_bytes),
            "stock_sha256": STOCK_SHA256,
            "patched_sha256": PATCHED_SHA256,
            "cfi_check_sha256": CFI_CHECK_SHA256,
            "cfi_jmptab_hex": CFI_JMPTAB_BYTES.hex(" "),
            "sites": [
                {
                    "name": s.name,
                    "file_off": hex(s.file_off),
                    "va": hex(s.va),
                    "orig_hex": s.orig_bytes.hex(" "),
                    "new_hex": s.new_bytes.hex(" "),
                }
                for s in PATCH_SITES
            ],
            "result": "PASS",
        }
        if args.json_report is not None:
            atomic_write_file(args.json_report, (json.dumps(report, indent=2) + "\n").encode("utf-8"))
        print(
            f"PATCH_LIBCHIPSET_VSYNC=PASS action={action} from={init_state} to={target_state} "
            f"changed={int(changed)} sha256={report['sha256']}"
        )
        return 0
    except PatchError as exc:
        print(f"PATCH_LIBCHIPSET_VSYNC=FAIL reason={exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
