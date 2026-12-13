#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""#12.2 Nested EROFS On-Disk Xattr Auditor & Deterministic Relabel/Repack Engine.

Pure Python 3 + tools/erofs-utils-1.9.4/{mkfs,fsck,dump}.erofs (zero root privileges,
zero dependency on erofs-export or host filesystem setxattr):
  1. ErofsOnDiskReader: Direct on-disk Linux fs/erofs/erofs_fs.h reader supporting
     compact (32B) & extended (64B) inodes, inline & shared xattrs, long xattr name
     prefixes (0x80 | idx), 48-bit rootnid, and full xattr dictionary decoding.
  2. audit_nested_erofs(): Audits sidecar_m4_unified.erofs (specifically verifying
     R3.7 Finding #3: /vendor/bin/dijun_vpu_bridge == u:object_r:dijun_sidecar_exec:s0
     and all executables carry *_exec:s0) plus the remaining 5 nested .erofs images
     under /etc/sidecar/ in vendor_b.img.
  3. relabel_erofs_image(): Deterministically repacks any nested .erofs via PAX tar
     (SCHILY.xattr.security.selinux) + mkfs.erofs --tar=f with fixed timestamp & UUIDv5,
     then performs bidirectional verification via real fsck.erofs + ErofsOnDiskReader.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

def _resolve_workspace(start: Path) -> Path:
    for anc in (start, *start.parents):
        if (anc / "AGENTS.md").is_file() and (anc / "src/xiaomi-dijun-bsp").is_dir():
            return anc
    return start.parents[2]


SCRIPT_DIR = Path(__file__).resolve().parent
OUT_ROOT = SCRIPT_DIR.parent
WORKSPACE = _resolve_workspace(SCRIPT_DIR)

DEFAULT_MKFS = WORKSPACE / "tools/erofs-utils-1.9.4/mkfs.erofs"
DEFAULT_FSCK = WORKSPACE / "tools/erofs-utils-1.9.4/fsck.erofs"
DEFAULT_DUMP = WORKSPACE / "tools/erofs-utils-1.9.4/dump.erofs"
DEFAULT_R3_VENDOR = WORKSPACE / "local-build/wave-b-build-20261206/images/vendor_b.img"
DEFAULT_WORK = WORKSPACE / ".build_tmp/mod12-23-work/nested_erofs_work"

FIXED_MTIME = 1700000000
NESTED_UUID_NS = uuid.uuid5(uuid.NAMESPACE_DNS, "uniohos.dijun.nested-erofs.v1")

# Standard EROFS short xattr prefix indices (Linux fs/erofs/erofs_fs.h)
EROFS_XATTR_SHORT_PREFIXES: dict[int, str] = {
    1: "user.",
    2: "system.posix_acl_access",
    3: "system.posix_acl_default",
    4: "trusted.",
    5: "lustre.",
    6: "security.",
}

EROFS_FEATURE_INCOMPAT_48BIT = 0x00000080

# Mandatory specialized exec labels inside sidecar_m4_unified.erofs
SIDECAR_M4_REQUIRED_LABELS: dict[str, str] = {
    "/vendor/bin/dijun_vpu_bridge": "u:object_r:dijun_sidecar_exec:s0",
    "/vendor/bin/dijun_euicc_bridge": "u:object_r:dijun_sidecar_exec:s0",
    "/vendor/bin/dijun_sec_fp_bridge": "u:object_r:dijun_sidecar_exec:s0",
    "/vendor/bin/dijun_ril_bridge": "u:object_r:dijun_ril_bridge_exec:s0",
    "/vendor/bin/dijun_sidecar_thermal_stub": "u:object_r:dijun_sidecar_thermal_exec:s0",
    "/vendor/bin/xring_cam_host": "u:object_r:dijun_cam_host_exec:s0",
}

# Retired / forbidden SELinux types that MUST NEVER be preserved on nested EROFS inodes
RETIRED_FORBIDDEN_LABEL_TOKENS: tuple[str, ...] = (
    ":unlabeled:",
    ":dijun_selinux_probe",
    ":dijun_anco_mounter",
)

# EROFS directory entry ftype codes (Linux fs/erofs/erofs_fs.h)
EROFS_FT_MAP: dict[int, str] = {
    1: "reg",
    2: "dir",
    3: "chr",
    4: "blk",
    5: "fifo",
    6: "sock",
    7: "lnk",
}

# SELinux file_contexts file-type specifier mapping
FC_FTYPE_MAP: dict[str, str] = {
    "--": "reg",
    "-d": "dir",
    "-l": "lnk",
    "-c": "chr",
    "-b": "blk",
    "-s": "sock",
    "-p": "fifo",
}


def is_shared_library(basename: str) -> bool:
    """Match both unversioned (*.so) and versioned (*.so.1, *.so.15.0) shared objects."""
    return basename.endswith(".so") or ".so." in basename


def is_forbidden_selinux_label(ctx: str) -> bool:
    if not ctx or ctx == "-":
        return True
    return any(tok in ctx for tok in RETIRED_FORBIDDEN_LABEL_TOKENS)

# Per-archive default labeling policy for the 6 nested EROFS images under vendor_b:/etc/sidecar/
NESTED_ARCHIVE_POLICIES: dict[str, dict[str, str]] = {
    "sidecar_m4_unified.erofs": {
        "mount_prefix": "",
        "default_file_ctx": "u:object_r:dijun_sidecar_file:s0",
        "default_dir_ctx": "u:object_r:dijun_sidecar_file:s0",
        "default_exec_ctx": "u:object_r:dijun_sidecar_exec:s0",
        "default_lib_ctx": "u:object_r:dijun_sidecar_file:s0",
    },
    "camera_os4050_assets.erofs": {
        "mount_prefix": "/vendor/sidecar_camera",
        "default_file_ctx": "u:object_r:dijun_sidecar_file:s0",
        "default_dir_ctx": "u:object_r:dijun_sidecar_file:s0",
        "default_exec_ctx": "u:object_r:dijun_sidecar_exec:s0",
        "default_lib_ctx": "u:object_r:vendor_lib_file:s0",
    },
    "npu_runtime.erofs": {
        "mount_prefix": "/vendor/sidecar_npu",
        "default_file_ctx": "u:object_r:dijun_sidecar_file:s0",
        "default_dir_ctx": "u:object_r:dijun_sidecar_file:s0",
        "default_exec_ctx": "u:object_r:dijun_sidecar_exec:s0",
        "default_lib_ctx": "u:object_r:vendor_lib_file:s0",
    },
    "uwb_fw.erofs": {
        "mount_prefix": "/vendor/firmware/uwb",
        "default_file_ctx": "u:object_r:vendor_file:s0",
        "default_dir_ctx": "u:object_r:vendor_file:s0",
        "default_exec_ctx": "u:object_r:dijun_sidecar_exec:s0",
        "default_lib_ctx": "u:object_r:vendor_lib_file:s0",
    },
    "hyper_fusion.erofs": {
        "mount_prefix": "/vendor/sidecar_optional/hyper_fusion",
        "default_file_ctx": "u:object_r:dijun_sidecar_file:s0",
        "default_dir_ctx": "u:object_r:dijun_sidecar_file:s0",
        "default_exec_ctx": "u:object_r:dijun_sidecar_exec:s0",
        "default_lib_ctx": "u:object_r:vendor_lib_file:s0",
    },
    "anco_engine_r5.erofs": {
        "mount_prefix": "/vendor/sidecar_optional/anco_engine_r5",
        "default_file_ctx": "u:object_r:dijun_sidecar_file:s0",
        "default_dir_ctx": "u:object_r:dijun_sidecar_file:s0",
        "default_exec_ctx": "u:object_r:dijun_sidecar_exec:s0",
        "default_lib_ctx": "u:object_r:vendor_lib_file:s0",
    },
}


def safe_rmtree(path: Path) -> None:
    """Safely remove a directory tree without shell recursive-remove (handles 0555 EROFS extractions)."""
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or path.is_file():
        path.unlink()
        return
    for root, dirs, _ in os.walk(path, topdown=True, followlinks=False):
        rp = Path(root)
        try:
            rp.chmod(0o700)
        except OSError:
            pass
        for dn in dirs:
            dp = rp / dn
            if not dp.is_symlink():
                try:
                    dp.chmod(0o700)
                except OSError:
                    pass
    shutil.rmtree(path)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_path(p: str) -> str:
    if not p:
        return "/"
    if not p.startswith("/"):
        p = "/" + p
    parts: list[str] = []
    for seg in p.split("/"):
        if not seg or seg == ".":
            continue
        if seg == ".." or "\x00" in seg:
            raise ValueError(f"Unsafe path rejected: {p!r}")
        parts.append(seg)
    return "/" + "/".join(parts)


class ErofsOnDiskReader:
    """Direct on-disk EROFS superblock, inode & full xattr reader aligned with Linux erofs_fs.h."""

    EROFS_SUPER_OFFSET = 1024
    EROFS_MAGIC = 0xE0F5E1E2
    EROFS_XATTR_LONG_PREFIX = 0x80
    EROFS_XATTR_LONG_PREFIX_MASK = 0x7F

    def __init__(self, img_path: Path) -> None:
        self._path = img_path
        self._fp = img_path.open("rb")
        self._img_size = img_path.stat().st_size
        self._valid = False
        self._blksz = 4096
        self._meta_off = 0
        self._xattr_off = 0
        self._root_nid = 0
        self._uuid = ""
        self._volume_name = ""
        self._feature_incompat = 0
        self._packed_nid = 0
        self._inos = 0
        self._prefixes: list[tuple[int, bytes]] = []
        self._init_superblock()

    def close(self) -> None:
        try:
            self._fp.close()
        except OSError:
            pass

    def __enter__(self) -> "ErofsOnDiskReader":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    @property
    def valid(self) -> bool:
        return self._valid

    @property
    def superblock_info(self) -> dict[str, Any]:
        return {
            "valid": self._valid,
            "image": self._path.name,
            "size_bytes": self._img_size,
            "block_size": self._blksz,
            "root_nid": self._root_nid,
            "inos": self._inos,
            "uuid": self._uuid,
            "volume_name": self._volume_name,
            "feature_incompat": self._feature_incompat,
            "packed_nid": self._packed_nid,
            "long_xattr_prefix_count": len(self._prefixes),
        }

    def _init_superblock(self) -> None:
        if self._img_size < self.EROFS_SUPER_OFFSET + 128:
            return
        self._fp.seek(self.EROFS_SUPER_OFFSET)
        sb = self._fp.read(128)
        if len(sb) < 128:
            return
        magic = struct.unpack_from("<I", sb, 0)[0]
        if magic != self.EROFS_MAGIC:
            return
        blkszbits = sb[12]
        if blkszbits < 9 or blkszbits > 16:
            return
        self._blksz = 1 << blkszbits
        rootnid_2b = struct.unpack_from("<H", sb, 14)[0]
        self._inos = struct.unpack_from("<Q", sb, 16)[0]
        meta_blkaddr, xattr_blkaddr = struct.unpack_from("<II", sb, 40)
        self._meta_off = meta_blkaddr * self._blksz
        self._xattr_off = xattr_blkaddr * self._blksz
        self._uuid = str(uuid.UUID(bytes=sb[48:64]))
        self._volume_name = sb[64:80].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        self._feature_incompat = struct.unpack_from("<I", sb, 80)[0]
        self._packed_nid = struct.unpack_from("<Q", sb, 96)[0]
        if self._feature_incompat & EROFS_FEATURE_INCOMPAT_48BIT:
            self._root_nid = struct.unpack_from("<Q", sb, 112)[0]
        else:
            self._root_nid = rootnid_2b

        pfx_cnt = sb[91]
        pfx_start = struct.unpack_from("<I", sb, 92)[0]
        if pfx_cnt > 0:
            pos = self._meta_off + (pfx_start << 2)
            for _ in range(pfx_cnt):
                if pos + 2 > self._img_size:
                    break
                self._fp.seek(pos)
                sz = struct.unpack("<H", self._fp.read(2))[0]
                if sz < 1 or pos + 2 + sz > self._img_size:
                    break
                body = self._fp.read(sz)
                if len(body) < sz:
                    break
                self._prefixes.append((body[0], body[1:]))
                pos += (2 + sz + 3) & ~3
        self._valid = True

    def _read_xattr_entry(self, off: int) -> tuple[tuple[str, bytes] | None, int]:
        if off < 0 or off + 4 > self._img_size:
            return None, 0
        self._fp.seek(off)
        hdr = self._fp.read(4)
        if len(hdr) < 4:
            return None, 0
        nlen, nidx, vsz = struct.unpack("<BBH", hdr)
        if off + 4 + nlen + vsz > self._img_size:
            return None, 0
        raw = self._fp.read(nlen + vsz)
        if len(raw) < nlen + vsz:
            return None, 0
        name = raw[:nlen]
        val = raw[nlen:nlen + vsz]
        if nidx & self.EROFS_XATTR_LONG_PREFIX:
            pidx = nidx & self.EROFS_XATTR_LONG_PREFIX_MASK
            if pidx >= len(self._prefixes):
                return None, (4 + nlen + vsz + 3) & ~3
            base_idx, infix = self._prefixes[pidx]
            nidx = base_idx
            name = infix + name
        base_pfx = EROFS_XATTR_SHORT_PREFIXES.get(nidx)
        if base_pfx is None:
            full_name = f"idx{nidx}.{name.decode('utf-8', errors='replace')}"
        else:
            full_name = base_pfx + name.decode("utf-8", errors="replace")
        step = (4 + nlen + vsz + 3) & ~3
        return (full_name, val), step

    def read_inode_full(self, nid: int) -> tuple[int, int, int, int, dict[str, bytes]]:
        """Return (mode_full, uid, gid, size, xattrs_dict) directly from on-disk inode."""
        if not self._valid or nid < 0:
            return 0, 0, 0, 0, {}
        iloc = self._meta_off + (nid << 5)
        if iloc + 32 > self._img_size:
            return 0, 0, 0, 0, {}
        self._fp.seek(iloc)
        head32 = self._fp.read(32)
        if len(head32) < 32:
            return 0, 0, 0, 0, {}
        i_fmt, i_xcnt, i_mode = struct.unpack_from("<HHH", head32, 0)
        is_ext = bool(i_fmt & 1)
        if is_ext:
            if iloc + 64 > self._img_size:
                return 0, 0, 0, 0, {}
            rest32 = self._fp.read(32)
            if len(rest32) < 32:
                return 0, 0, 0, 0, {}
            full64 = head32 + rest32
            size = struct.unpack_from("<Q", full64, 8)[0]
            uid, gid = struct.unpack_from("<II", full64, 24)
            inode_sz = 64
        else:
            size = struct.unpack_from("<I", head32, 8)[0]
            uid, gid = struct.unpack_from("<HH", head32, 24)
            inode_sz = 32

        xattrs: dict[str, bytes] = {}
        if i_xcnt > 0:
            ibody_sz = 12 + 4 * (i_xcnt - 1)
            xbase = iloc + inode_sz
            if xbase + 12 <= self._img_size:
                self._fp.seek(xbase)
                ibh = self._fp.read(12)
                if len(ibh) == 12:
                    shared_cnt = ibh[4]
                    if xbase + 12 + shared_cnt * 4 <= self._img_size:
                        s_ids = (
                            struct.unpack(f"<{shared_cnt}I", self._fp.read(shared_cnt * 4))
                            if shared_cnt
                            else ()
                        )
                        for sid in s_ids:
                            ent, _ = self._read_xattr_entry(self._xattr_off + (sid << 2))
                            if ent is not None:
                                xattrs[ent[0]] = ent[1]
                    pos = xbase + 12 + shared_cnt * 4
                    end = min(xbase + ibody_sz, self._img_size)
                    while pos + 4 <= end:
                        ent, step = self._read_xattr_entry(pos)
                        if step <= 0:
                            break
                        if ent is not None:
                            xattrs[ent[0]] = ent[1]
                        pos += step
        return i_mode, uid, gid, size, xattrs

    def read_inode_meta_and_selinux(self, nid: int) -> tuple[int, int, int, int, str]:
        mode, uid, gid, size, xattrs = self.read_inode_full(nid)
        raw = xattrs.get("security.selinux")
        if raw is None:
            return mode, uid, gid, size, "-"
        scon = raw.decode("utf-8", errors="ignore").rstrip("\x00")
        return mode, uid, gid, size, (scon if scon else "-")


@dataclass
class ErofsInodeEntry:
    path: str
    ftype: str  # "dir", "reg", "lnk", "chr", "blk", "fifo", "sock"
    nid: int
    mode: int
    uid: int
    gid: int
    size: int
    selinux_ctx: str
    xattrs: dict[str, str] = field(default_factory=dict)
    xattrs_raw: dict[str, bytes] = field(default_factory=dict)

    @property
    def is_executable(self) -> bool:
        return self.ftype == "reg" and bool(self.mode & 0o111)

    @property
    def basename(self) -> str:
        return os.path.basename(self.path)


def enumerate_erofs_entries(img_path: Path, dump_erofs: Path = DEFAULT_DUMP) -> tuple[dict[str, Any], list[ErofsInodeEntry]]:
    """Walk all entries of an EROFS image combining dump.erofs directory walk + ErofsOnDiskReader xattrs."""
    entries: list[ErofsInodeEntry] = []
    queue = ["/"]
    visited: set[str] = set()

    with ErofsOnDiskReader(img_path) as erdr:
        if not erdr.valid:
            raise ValueError(f"Invalid EROFS superblock: {img_path}")
        sb_info = erdr.superblock_info
        while queue:
            cur_dir = queue.pop(0)
            if cur_dir in visited:
                continue
            visited.add(cur_dir)
            out = subprocess.check_output([str(dump_erofs), "--ls", f"--path={cur_dir}", str(img_path)], text=True)
            d_nid = sb_info["root_nid"] if cur_dir == "/" else -1
            for ln in out.splitlines():
                m_nid = re.search(r"NID:\s*(\d+)", ln)
                if m_nid:
                    d_nid = int(m_nid.group(1))
                    break
            d_mode, d_uid, d_gid, d_size, d_xraw = erdr.read_inode_full(d_nid)
            d_xstr = {k: v.decode("utf-8", errors="replace").rstrip("\x00") for k, v in d_xraw.items()}
            entries.append(ErofsInodeEntry(
                path=cur_dir,
                ftype="dir",
                nid=d_nid,
                mode=d_mode,
                uid=d_uid,
                gid=d_gid,
                size=d_size,
                selinux_ctx=d_xstr.get("security.selinux", "-") or "-",
                xattrs=d_xstr,
                xattrs_raw=d_xraw,
            ))

            in_table = False
            for ln in out.splitlines():
                if ln.strip().startswith("NID ") and "FILENAME" in ln:
                    in_table = True
                    continue
                if not in_table or not ln.strip():
                    continue
                m = re.match(r"^\s*(\d+)\s+(\d+)\s+(.+)$", ln)
                if not m:
                    continue
                cnid, ctype, cname = int(m.group(1)), int(m.group(2)), m.group(3)
                if cname in (".", ".."):
                    continue
                child_path = normalize_path(cur_dir.rstrip("/") + "/" + cname)
                if ctype == 2:
                    queue.append(child_path)
                elif ctype in EROFS_FT_MAP:
                    cmode, cuid, cgid, csize, cxraw = erdr.read_inode_full(cnid)
                    cxstr = {k: v.decode("utf-8", errors="replace").rstrip("\x00") for k, v in cxraw.items()}
                    entries.append(ErofsInodeEntry(
                        path=child_path,
                        ftype=EROFS_FT_MAP[ctype],
                        nid=cnid,
                        mode=cmode,
                        uid=cuid,
                        gid=cgid,
                        size=csize,
                        selinux_ctx=cxstr.get("security.selinux", "-") or "-",
                        xattrs=cxstr,
                        xattrs_raw=cxraw,
                    ))
    entries.sort(key=lambda e: e.path)
    return sb_info, entries


def load_file_contexts(fc_paths: list[Path]) -> list[tuple[re.Pattern[str], str, str, str | None]]:
    """Parse SELinux file_contexts files (last-match-wins with file-type specifiers per libselinux)."""
    rules: list[tuple[re.Pattern[str], str, str, str | None]] = []
    for p in fc_paths:
        if not p.is_file():
            continue
        for raw_ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            ln = raw_ln.strip()
            if not ln or ln.startswith("#"):
                continue
            toks = ln.split()
            if len(toks) < 2:
                continue
            pat_s = toks[0]
            rule_ftype: str | None = None
            if len(toks) >= 3 and toks[1] in FC_FTYPE_MAP:
                rule_ftype = FC_FTYPE_MAP[toks[1]]
            ctx = toks[-1]
            if not ctx.startswith("u:object_r:"):
                continue
            try:
                rx = re.compile(f"^(?:{pat_s})$")
            except re.error:
                continue
            rules.append((rx, ctx, pat_s, rule_ftype))
    return rules


def lookup_file_context(
    rules: list[tuple[re.Pattern[str], str, str, str | None]],
    path: str,
    ftype: str | None = None,
) -> tuple[str | None, bool]:
    matched_ctx: str | None = None
    matched_pat = ""
    for rx, ctx, pat_s, rule_ftype in rules:
        if rule_ftype is not None and ftype is not None and rule_ftype != ftype:
            continue
        if rx.match(path):
            matched_ctx = ctx
            matched_pat = pat_s
    is_generic = matched_pat in ("/(.*)?", "/.*", "/vendor(/.*)?", "/system(/.*)?")
    return matched_ctx, is_generic


def audit_single_nested_erofs(
    img_path: Path,
    archive_name: str | None = None,
    dump_erofs: Path = DEFAULT_DUMP,
    fsck_erofs: Path = DEFAULT_FSCK,
) -> dict[str, Any]:
    """Audit a single nested EROFS archive for fsck integrity, xattr completeness, and exec alignment."""
    name = archive_name or img_path.name
    fchk = subprocess.run([str(fsck_erofs), str(img_path)], capture_output=True, text=True)
    sb_info, entries = enumerate_erofs_entries(img_path, dump_erofs)

    xattr_hist: dict[str, int] = {}
    missing_xattrs: list[str] = []
    unlabeled_paths: list[str] = []
    retired_label_paths: list[dict[str, str]] = []
    exec_misaligned: list[dict[str, str]] = []
    vpu_bridge_ctx: str | None = None
    exec_entries: list[dict[str, Any]] = []

    for e in entries:
        xattr_hist[e.selinux_ctx] = xattr_hist.get(e.selinux_ctx, 0) + 1
        if e.selinux_ctx == "-" or not e.selinux_ctx:
            missing_xattrs.append(e.path)
        elif ":unlabeled:" in e.selinux_ctx:
            unlabeled_paths.append(e.path)
        elif is_forbidden_selinux_label(e.selinux_ctx):
            retired_label_paths.append({"path": e.path, "actual": e.selinux_ctx})

        if e.path == "/vendor/bin/dijun_vpu_bridge":
            vpu_bridge_ctx = e.selinux_ctx

        is_bin_exec = e.ftype == "reg" and (
            e.is_executable
            or e.path.startswith("/vendor/bin/")
            or e.path.startswith("/system/bin/")
            or "/bin/" in e.path
        )
        if is_bin_exec and not is_shared_library(e.basename):
            exec_entries.append({
                "path": e.path,
                "mode": oct(e.mode),
                "uid": e.uid,
                "gid": e.gid,
                "selinux_ctx": e.selinux_ctx,
            })
            if name == "sidecar_m4_unified.erofs":
                req = SIDECAR_M4_REQUIRED_LABELS.get(e.path)
                if req is not None:
                    if e.selinux_ctx != req:
                        exec_misaligned.append({
                            "path": e.path,
                            "actual": e.selinux_ctx,
                            "expected": req,
                            "reason": "required_specialized_label_mismatch",
                        })
                elif "_exec:" not in e.selinux_ctx:
                    exec_misaligned.append({
                        "path": e.path,
                        "actual": e.selinux_ctx,
                        "expected": "u:object_r:dijun_sidecar_exec:s0",
                        "reason": "executable_missing_exec_type",
                    })
            else:
                if e.selinux_ctx == "-" or ":unlabeled:" in e.selinux_ctx or "_exec:" not in e.selinux_ctx:
                    exec_misaligned.append({
                        "path": e.path,
                        "actual": e.selinux_ctx,
                        "expected": "u:object_r:dijun_sidecar_exec:s0",
                        "reason": "nested_executable_missing_exec_label",
                    })

    vpu_ok = (vpu_bridge_ctx == "u:object_r:dijun_sidecar_exec:s0") if name == "sidecar_m4_unified.erofs" else True
    passed = (
        fchk.returncode == 0
        and len(missing_xattrs) == 0
        and len(unlabeled_paths) == 0
        and len(retired_label_paths) == 0
        and len(exec_misaligned) == 0
        and vpu_ok
    )

    return {
        "archive": name,
        "size_bytes": img_path.stat().st_size,
        "sha256": sha256_file(img_path),
        "fsck_erofs_pass": (fchk.returncode == 0),
        "superblock": sb_info,
        "total_inodes": len(entries),
        "regular_files": sum(1 for e in entries if e.ftype == "reg"),
        "directories": sum(1 for e in entries if e.ftype == "dir"),
        "symlinks": sum(1 for e in entries if e.ftype == "lnk"),
        "special_inodes": sum(1 for e in entries if e.ftype not in ("reg", "dir", "lnk")),
        "xattr_present_count": len(entries) - len(missing_xattrs),
        "xattr_missing_count": len(missing_xattrs),
        "unlabeled_count": len(unlabeled_paths),
        "retired_label_count": len(retired_label_paths),
        "retired_labels": retired_label_paths[:30],
        "exec_count": len(exec_entries),
        "exec_misaligned_count": len(exec_misaligned),
        "exec_misaligned": exec_misaligned[:30],
        "vpu_bridge_selinux_ctx": vpu_bridge_ctx,
        "vpu_bridge_aligned": vpu_ok,
        "xattr_histogram": dict(sorted(xattr_hist.items())),
        "audit_pass": passed,
    }


def resolve_target_label(
    archive_name: str,
    entry: ErofsInodeEntry,
    fc_rules: list[tuple[re.Pattern[str], str, str, str | None]],
) -> str:
    """Determine canonical non-unlabeled, non-retired security.selinux context for a nested EROFS entry."""
    pol = NESTED_ARCHIVE_POLICIES.get(
        archive_name,
        {
            "mount_prefix": "",
            "default_file_ctx": "u:object_r:dijun_sidecar_file:s0",
            "default_dir_ctx": "u:object_r:dijun_sidecar_file:s0",
            "default_exec_ctx": "u:object_r:dijun_sidecar_exec:s0",
            "default_lib_ctx": "u:object_r:vendor_lib_file:s0",
        },
    )

    # 1) Mandatory sidecar_m4_unified overrides (enforces R3.7 Finding #3 alignment!)
    if archive_name == "sidecar_m4_unified.erofs" and entry.path in SIDECAR_M4_REQUIRED_LABELS:
        return SIDECAR_M4_REQUIRED_LABELS[entry.path]

    # 2) Preserve existing valid non-retired specialized labels (unless mislabeled exec!)
    existing = entry.selinux_ctx
    is_lib = entry.ftype == "reg" and is_shared_library(entry.basename)
    is_exec_bin = entry.ftype == "reg" and not is_lib and (
        entry.is_executable or entry.path.startswith("/vendor/bin/") or entry.path.startswith("/system/bin/") or "/bin/" in entry.path
    )
    if existing and not is_forbidden_selinux_label(existing):
        if is_exec_bin and "_exec:" not in existing:
            return pol["default_exec_ctx"]
        return existing

    # 3) Consult file_contexts (prefer mount_prefix + path, then raw inner path; enforce file-type specifiers)
    candidates = []
    if pol["mount_prefix"]:
        candidates.append(pol["mount_prefix"].rstrip("/") + entry.path)
    candidates.append(entry.path)
    for cand in candidates:
        fc_ctx, is_generic = lookup_file_context(fc_rules, cand, ftype=entry.ftype)
        if fc_ctx and not is_generic and not is_forbidden_selinux_label(fc_ctx):
            if is_exec_bin and "_exec:" not in fc_ctx:
                return pol["default_exec_ctx"]
            return fc_ctx

    # 4) Deterministic least-privilege fallback by inode class
    if entry.ftype == "dir":
        return pol["default_dir_ctx"]
    if is_exec_bin:
        return pol["default_exec_ctx"]
    if is_lib:
        return pol["default_lib_ctx"]
    return pol["default_file_ctx"]


def relabel_erofs_image(
    src_img: Path,
    dst_img: Path,
    fc_rules: list[tuple[re.Pattern[str], str, str, str | None]],
    work_dir: Path,
    *,
    archive_name: str | None = None,
    uuid_str: str | None = None,
    workers: int = 8,
    profile: str = "fast-dev",
    verify_r1_r2: bool = True,
    mkfs_erofs: Path = DEFAULT_MKFS,
    fsck_erofs: Path = DEFAULT_FSCK,
    dump_erofs: Path = DEFAULT_DUMP,
) -> dict[str, Any]:
    """Deterministically relabel all inodes in src_img via PAX tar -> mkfs.erofs --tar=f & verify."""
    if profile not in ("fast-dev", "release"):
        raise ValueError(f"Unsupported profile {profile!r}; expected 'fast-dev' or 'release'")
    t0 = time.time()
    name = archive_name or src_img.name
    img_uuid = uuid_str or str(uuid.uuid5(NESTED_UUID_NS, f"dijun.nested.{name}"))
    sub = work_dir / f"relabel_{Path(name).stem}"
    if sub.exists():
        safe_rmtree(sub)
    ext_dir = sub / "extracted"
    ext_dir.mkdir(parents=True, exist_ok=True)
    tar_path = sub / f"{Path(name).stem}.pax.tar"

    try:
        # 1. Enumerate original metadata & xattrs
        _, orig_entries = enumerate_erofs_entries(src_img, dump_erofs)
        # 2. Extract file payloads via fsck.erofs
        subprocess.run(
            [str(fsck_erofs), f"--extract={ext_dir}", "--overwrite", str(src_img)],
            check=True, capture_output=True, text=True,
        )

        # 3. Build deterministic PAX tar stream with SCHILY.xattr.security.selinux on EVERY inode
        #    Use surrogateescape so non-UTF8 binary xattrs (e.g., security.capability) survive bit-exact.
        relabeled_count = 0
        expected_labels: dict[str, str] = {}
        expected_raw_xattrs: dict[str, dict[str, bytes]] = {}
        orig_reg_hashes: dict[str, str] = {}

        with tarfile.open(tar_path, "w", format=tarfile.PAX_FORMAT, encoding="utf-8", errors="surrogateescape") as tf:
            for e in orig_entries:
                target_ctx = resolve_target_label(name, e, fc_rules)
                assert target_ctx.startswith("u:object_r:") and not is_forbidden_selinux_label(target_ctx), (
                    f"Refusing invalid/retired label {target_ctx!r} for {e.path}"
                )
                if target_ctx != e.selinux_ctx:
                    relabeled_count += 1
                expected_labels[e.path] = target_ctx

                tar_name = "." if e.path == "/" else e.path.lstrip("/")
                ti = tarfile.TarInfo(name=tar_name)
                ti.uid = e.uid
                ti.gid = e.gid
                ti.uname = ""
                ti.gname = ""
                ti.mtime = FIXED_MTIME
                ti.mode = stat.S_IMODE(e.mode) if e.mode else (0o755 if e.ftype == "dir" else 0o644)

                # Preserve any non-selinux xattrs bit-exact (including binary security.capability),
                # and set canonical security.selinux
                pax: dict[str, str] = {}
                kept_raw: dict[str, bytes] = {}
                for xk, xv_raw in sorted(e.xattrs_raw.items()):
                    if xk != "security.selinux":
                        pax[f"SCHILY.xattr.{xk}"] = xv_raw.decode("utf-8", errors="surrogateescape")
                        kept_raw[xk] = xv_raw
                pax["SCHILY.xattr.security.selinux"] = target_ctx
                ti.pax_headers = pax
                if kept_raw:
                    expected_raw_xattrs[e.path] = kept_raw

                if e.ftype == "dir":
                    ti.type = tarfile.DIRTYPE
                    ti.size = 0
                    tf.addfile(ti)
                elif e.ftype == "lnk":
                    local_l = ext_dir / e.path.lstrip("/")
                    if not local_l.is_symlink():
                        raise RuntimeError(f"Expected symlink missing after extract: {local_l}")
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = os.readlink(local_l)
                    ti.size = 0
                    tf.addfile(ti)
                elif e.ftype == "reg":
                    local_f = ext_dir / e.path.lstrip("/")
                    if not local_f.is_file() or local_f.is_symlink():
                        raise RuntimeError(f"Expected regular file missing after extract: {local_f}")
                    orig_reg_hashes[e.path] = sha256_file(local_f)
                    ti.type = tarfile.REGTYPE
                    ti.size = local_f.stat().st_size
                    with local_f.open("rb") as fobj:
                        tf.addfile(ti, fobj)
                elif e.ftype == "fifo":
                    ti.type = tarfile.FIFOTYPE
                    ti.size = 0
                    tf.addfile(ti)
                else:
                    raise RuntimeError(f"Unsupported special inode type {e.ftype!r} at {e.path} (requires explicit device table)")

        dst_img.parent.mkdir(parents=True, exist_ok=True)
        if profile == "release":
            comp_flags = ["-zlz4hc,level=12:zstd,level=15", "-Ededupe,ztailpacking"]
        else:
            comp_flags = ["-zlz4hc,level=6", "-Eztailpacking"]
        cmd_base = [
            str(mkfs_erofs),
            "--tar=f",
            f"--workers={workers}",
            *comp_flags,
            f"-T{FIXED_MTIME}",
            f"-U{img_uuid}",
        ]
        subprocess.run([*cmd_base, str(dst_img), str(tar_path)], check=True, capture_output=True, text=True)
        h_r1 = sha256_file(dst_img)
        r1_eq_r2 = True
        if verify_r1_r2:
            r2_img = sub / f"{Path(name).stem}.r2.erofs"
            subprocess.run([*cmd_base, str(r2_img), str(tar_path)], check=True, capture_output=True, text=True)
            h_r2 = sha256_file(r2_img)
            r1_eq_r2 = (h_r1 == h_r2)
            assert r1_eq_r2, f"Relabeled EROFS non-deterministic R1 != R2 for {name}: {h_r1} vs {h_r2}"

        # 4. Bidirectional verification: fsck.erofs + ErofsOnDiskReader + raw xattr & payload hash parity!
        after_audit = audit_single_nested_erofs(dst_img, archive_name=name, dump_erofs=dump_erofs, fsck_erofs=fsck_erofs)
        assert after_audit["audit_pass"], f"Post-relabel audit FAILED for {name}: {after_audit}"
        assert after_audit["superblock"]["uuid"] == img_uuid, "UUIDv5 mismatch on repacked EROFS"

        # Verify every single inode xattr matches expected_labels AND non-selinux binary xattrs survived bit-exact
        _, new_entries = enumerate_erofs_entries(dst_img, dump_erofs)
        new_map = {e.path: e for e in new_entries}
        assert set(new_map.keys()) == set(expected_labels.keys()), (
            f"Inode set mismatch for {name}: {len(new_map)} vs {len(expected_labels)}"
        )
        for p, exp_ctx in expected_labels.items():
            got_ctx = new_map[p].selinux_ctx
            assert got_ctx == exp_ctx, f"Xattr mismatch on {name}:{p}: got={got_ctx!r} expected={exp_ctx!r}"
        for p, raw_map in expected_raw_xattrs.items():
            for xk, exp_b in raw_map.items():
                got_b = new_map[p].xattrs_raw.get(xk)
                assert got_b == exp_b, f"Binary xattr drift on {name}:{p} [{xk}]: got={got_b!r} expected={exp_b!r}"

        # Verify regular file payload integrity via fsck.erofs re-extraction
        verify_ext = sub / "verify_ext"
        verify_ext.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [str(fsck_erofs), f"--extract={verify_ext}", "--overwrite", str(dst_img)],
            check=True, capture_output=True, text=True,
        )
        for p, exp_h in orig_reg_hashes.items():
            vf = verify_ext / p.lstrip("/")
            assert vf.is_file() and sha256_file(vf) == exp_h, f"Payload SHA256 mismatch after repack: {name}:{p}"

        return {
            "archive": name,
            "profile": profile,
            "src_bytes": src_img.stat().st_size,
            "dst_bytes": dst_img.stat().st_size,
            "dst_sha256": h_r1,
            "uuid": img_uuid,
            "r1_eq_r2": r1_eq_r2,
            "total_inodes": len(expected_labels),
            "relabeled_inodes": relabeled_count,
            "payload_hashes_verified": len(orig_reg_hashes),
            "post_audit": after_audit,
            "elapsed_sec": round(time.time() - t0, 2),
        }
    finally:
        if sub.exists():
            safe_rmtree(sub)


def audit_vendor_nested_erofs(
    vendor_img: Path,
    work_dir: Path,
    *,
    repack_dir: Path | None = None,
    repack_filter: set[str] | None = None,
    workers: int = 12,
    profile: str = "fast-dev",
    mkfs_erofs: Path = DEFAULT_MKFS,
    fsck_erofs: Path = DEFAULT_FSCK,
    dump_erofs: Path = DEFAULT_DUMP,
) -> dict[str, Any]:
    """Read-only audit ALL 6 nested .erofs inside vendor_b.img, and optionally test-repack them."""
    t0 = time.time()
    sub = work_dir / "vendor_nested_extract"
    if sub.exists():
        safe_rmtree(sub)
    sidecar_dir = sub / "sidecar"
    selinux_dir = sub / "selinux"
    sidecar_dir.mkdir(parents=True, exist_ok=True)
    selinux_dir.mkdir(parents=True, exist_ok=True)

    try:
        subprocess.run(
            [str(fsck_erofs), f"--extract={sidecar_dir}", "--path=/etc/sidecar", "--overwrite", str(vendor_img)],
            check=True, capture_output=True, text=True,
        )
        subprocess.run(
            [str(fsck_erofs), f"--extract={selinux_dir}", "--path=/etc/selinux/targeted/contexts/file_contexts", "--overwrite", str(vendor_img)],
            check=True, capture_output=True, text=True,
        )
        fc_files = [selinux_dir] if selinux_dir.is_file() else list(selinux_dir.rglob("file_contexts"))
        delta_fc = OUT_ROOT / "cil/vendor_file_contexts.mod12p23.delta"
        if delta_fc.is_file():
            fc_files.append(delta_fc)
        fc_rules = load_file_contexts(fc_files)

        # Outer /bin/dijun_vpu_bridge verification
        outer_vpu_ctx = "-"
        out_bin = subprocess.check_output([str(dump_erofs), "--ls", "--path=/bin", str(vendor_img)], text=True)
        with ErofsOnDiskReader(vendor_img) as vb_rdr:
            for ln in out_bin.splitlines():
                m = re.match(r"^\s*(\d+)\s+1\s+dijun_vpu_bridge$", ln)
                if m:
                    _, _, _, _, outer_vpu_ctx = vb_rdr.read_inode_meta_and_selinux(int(m.group(1)))
                    break

        erofs_files = sorted(sidecar_dir.glob("*.erofs"))
        audits: list[dict[str, Any]] = []
        repacks: list[dict[str, Any]] = []

        for ef in erofs_files:
            rep = audit_single_nested_erofs(ef, archive_name=ef.name, dump_erofs=dump_erofs, fsck_erofs=fsck_erofs)
            audits.append(rep)
            if repack_dir is not None and (repack_filter is None or ef.name in repack_filter):
                dst_p = repack_dir / ef.name
                rk = relabel_erofs_image(
                    ef, dst_p, fc_rules, work_dir,
                    archive_name=ef.name, workers=workers, profile=profile, verify_r1_r2=True,
                    mkfs_erofs=mkfs_erofs, fsck_erofs=fsck_erofs, dump_erofs=dump_erofs,
                )
                repacks.append(rk)

        sm4_rep = next((a for a in audits if a["archive"] == "sidecar_m4_unified.erofs"), None)
        return {
            "schema_version": "mod12p2-nested-erofs-xattr-audit-v1",
            "source_vendor_img": str(vendor_img.relative_to(WORKSPACE)) if vendor_img.is_relative_to(WORKSPACE) else str(vendor_img),
            "outer_vendor_vpu_bridge_ctx": outer_vpu_ctx,
            "nested_erofs_count": len(erofs_files),
            "sidecar_m4_vpu_bridge_ctx": sm4_rep["vpu_bridge_selinux_ctx"] if sm4_rep else None,
            "sidecar_m4_vpu_bridge_matches_outer": (
                sm4_rep is not None
                and sm4_rep["vpu_bridge_selinux_ctx"] == outer_vpu_ctx == "u:object_r:dijun_sidecar_exec:s0"
            ),
            "archives_audit_before": audits,
            "archives_relabel_verified": repacks,
            "total_missing_xattrs_before": sum(a["xattr_missing_count"] for a in audits),
            "total_missing_xattrs_after_relabel": sum(r["post_audit"]["xattr_missing_count"] for r in repacks),
            "elapsed_sec": round(time.time() - t0, 2),
        }
    finally:
        if sub.exists():
            safe_rmtree(sub)


def main() -> int:
    ap = argparse.ArgumentParser(description="#12.2 Nested EROFS xattr auditor & deterministic relabel tool")
    ap.add_argument("--vendor-img", type=Path, default=DEFAULT_R3_VENDOR)
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK)
    ap.add_argument("--report-out", type=Path, default=OUT_ROOT / "out/r3_nested_erofs_audit.json")
    ap.add_argument("--verify-repack-all", action="store_true", help="Relabel & verify all 6 nested EROFS in temp work dir")
    ap.add_argument("--repack-out-dir", type=Path, default=None, help="Persist relabeled EROFS images into this directory")
    ap.add_argument("--profile", choices=("fast-dev", "release"), default="fast-dev", help="EROFS compression profile")
    ap.add_argument("--workers", type=int, default=min(16, os.cpu_count() or 8))
    args = ap.parse_args()

    work = args.work_dir
    work.mkdir(parents=True, exist_ok=True)
    tmp_repack = (work / "repacked_verify") if (args.verify_repack_all and args.repack_out_dir is None) else args.repack_out_dir
    try:
        report = audit_vendor_nested_erofs(
            args.vendor_img,
            work,
            repack_dir=tmp_repack,
            workers=args.workers,
            profile=args.profile,
        )
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(
            f"[OK] Audited {report['nested_erofs_count']} nested EROFS images "
            f"(missing_before={report['total_missing_xattrs_before']}, "
            f"relabel_verified={len(report['archives_relabel_verified'])}, "
            f"missing_after={report['total_missing_xattrs_after_relabel']}, "
            f"outer_vpu={report['outer_vendor_vpu_bridge_ctx']}, "
            f"inner_vpu={report['sidecar_m4_vpu_bridge_ctx']}) in {report['elapsed_sec']}s"
        )
        print("MOD12P2_NESTED_EROFS_AUDIT_OK=1")
        return 0
    finally:
        if tmp_repack is not None and args.repack_out_dir is None and tmp_repack.exists():
            safe_rmtree(tmp_repack)
        if work.exists() and work.resolve().is_relative_to((WORKSPACE / ".build_tmp").resolve()):
            safe_rmtree(work)


if __name__ == "__main__":
    raise SystemExit(main())
