#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cold-unpack EROFS SELinux xattr reconciliation and Sidecar/init.cfg closure gate.

Validates four fail-closed sub-gates against real EROFS images (via erofs-export
or the repository on-disk ErofsOnDiskReader) or TSV manifests, final SELinux
file_contexts, and compiled policy.31 (via libsepol-3.10) or CIL sources (with
full typeattributeset and typealiasactual expansion):

  - Gate X1: Zero proprietary-label downgrade on overlapping baseline/target paths.
  - Gate X2: 100% alignment with specific file_contexts rules for added/changed paths.
  - Gate X3: Sidecar LD_PRELOAD notrace shim placement, label, AV perm, and MS_BIND closure.
  - Gate X4: vendor_b /etc/init/*.cfg dijun_*/paeonia_* service file:entrypoint closure.

All temporary files live strictly under --work-dir (never /tmp or /dev/shm).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

GENERIC_LABEL_TYPES: frozenset[str] = frozenset({
    "vendor_bin_file",
    "vendor_lib_file",
    "vendor_file",
    "system_file",
    "system_bin_file",
})

BAD_LABEL_TYPES: frozenset[str] = frozenset({
    "",
    "-",
    "unlabeled",
})

GENERIC_FC_PATTERNS: frozenset[str] = frozenset({
    "/(.*)?",
    "/.*",
    "/vendor(/.*)?",
    "/system(/.*)?",
    "/sys_prod(/.*)?",
    "/vendor_dlkm(/.*)?",
})

DEFAULT_MOUNT_PREFIXES: dict[str, str] = {
    "vendor_b": "/vendor",
    "system_b": "/system",
    "sys_prod_b": "/sys_prod",
    "vendor_dlkm_b": "/vendor_dlkm",
    "sidecar_m4_unified": "",
}

SIDECAR_PRELOAD_DOMAINS: tuple[str, ...] = (
    "dijun_sidecar_sm",
    "dijun_sidecar_tee",
    "dijun_sidecar_bridge",
    "dijun_sidecar_cam",
)

SIDECAR_PRELOAD_PERMS: tuple[str, ...] = (
    "open",
    "read",
    "getattr",
    "map",
    "execute",
)

SIDECAR_REQUIRED_LABEL = "u:object_r:dijun_sidecar_file:s0"

SIDECAR_M4_SHIM_PATHS: tuple[str, ...] = (
    "/system/lib64/libdijun_sidecar_notrace_shim.so",
    "/vendor/lib64/libdijun_sidecar_notrace_shim.so",
)

VENDOR_ETC_SHIM_PATHS: tuple[str, ...] = (
    "/etc/sidecar/libdijun_sidecar_notrace_shim.so",
    "/etc/sidecar/libdijun_sidecar_notrace_shim_sys.so",
)

FORBIDDEN_VENDOR_LIB64_SHIM_RE = re.compile(r"^/lib64/(?:.*/)?libdijun_sidecar_notrace_shim.*\.so$")

FC_FTYPE_MAP: dict[str, str] = {
    "--": "reg",
    "-d": "dir",
    "-l": "lnk",
    "-c": "chr",
    "-b": "blk",
    "-s": "sock",
    "-p": "fifo",
}

SECON_DOMAIN_RE = re.compile(r"^u:r:([^:\s]+):s0$")
OBJ_CTX_TYPE_RE = re.compile(r"^u:object_r:([^:\s]+):s0$")
SERVICE_NAME_RE = re.compile(r"^(dijun_|paeonia_)")

BINPOL_QUERY_C = r"""
/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/symtab.h>

static int av_allowed(policydb_t *db, const char *sc, const char *tc,
                      const char *cls, const char *perm) {
    type_datum_t *sd = hashtab_search(db->p_types.table, (hashtab_key_t)sc);
    type_datum_t *td = hashtab_search(db->p_types.table, (hashtab_key_t)tc);
    class_datum_t *cd = hashtab_search(db->p_classes.table, (hashtab_key_t)cls);
    if (!sd || !td || !cd) return 0;
    perm_datum_t *pd = hashtab_search(cd->permissions.table, (hashtab_key_t)perm);
    if (!pd && cd->comdatum) {
        pd = hashtab_search(cd->comdatum->permissions.table, (hashtab_key_t)perm);
    }
    if (!pd) return 0;
    uint32_t bit = 1u << (pd->s.value - 1);
    ebitmap_t *s_attrs = &db->type_attr_map[sd->s.value - 1];
    ebitmap_t *t_attrs = &db->type_attr_map[td->s.value - 1];
    ebitmap_node_t *sn, *tn;
    unsigned int si, ti;
    avtab_key_t k;
    memset(&k, 0, sizeof(k));
    k.target_class = cd->s.value;
    k.specified = AVTAB_ALLOWED;
    ebitmap_for_each_positive_bit(s_attrs, sn, si) {
        ebitmap_for_each_positive_bit(t_attrs, tn, ti) {
            k.source_type = si + 1;
            k.target_type = ti + 1;
            avtab_datum_t *ad = avtab_search(&db->te_avtab, &k);
            if (ad && (ad->data & bit)) return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) return 3;
    policydb_t db;
    if (policydb_init(&db) < 0) {
        fclose(fp);
        return 4;
    }
    policy_file_t pf;
    policy_file_init(&pf);
    pf.type = PF_USE_STDIO;
    pf.fp = fp;
    if (policydb_read(&db, &pf, 0) != 0) {
        fclose(fp);
        policydb_destroy(&db);
        return 5;
    }
    fclose(fp);

    unsigned long perm_cnt = 0;
    ebitmap_node_t *pn;
    unsigned int pi;
    ebitmap_for_each_positive_bit(&db.permissive_map, pn, pi) {
        perm_cnt++;
    }
    printf("META vers=%u mls=%d hu=%u perm=%lu types=%u\n",
           db.policyvers, db.mls, db.handle_unknown, perm_cnt, db.p_types.nprim);

    char line[1024];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char op[32] = {0}, a[256] = {0}, b[256] = {0}, c[128] = {0}, d[128] = {0};
        int n = sscanf(line, "%31s %255s %255s %127s %127s", op, a, b, c, d);
        if (n <= 0) continue;
        if (strcmp(op, "EXISTS") == 0 && n == 2) {
            type_datum_t *td = hashtab_search(db.p_types.table, (hashtab_key_t)a);
            printf("EXISTS %s %d\n", a, (td != NULL && td->flavor == TYPE_TYPE) ? 1 : 0);
        } else if (strcmp(op, "AV") == 0 && n == 5) {
            int ok = av_allowed(&db, a, b, c, d);
            printf("AV %s %s %s %s %d\n", a, b, c, d, ok);
        } else {
            printf("ERR_BAD_QUERY\n");
            policydb_destroy(&db);
            return 6;
        }
    }
    policydb_destroy(&db);
    return 0;
}
"""


def _resolve_workspace(start: Path) -> Path:
    for anc in (start, *start.parents):
        if (anc / "AGENTS.md").is_file() and (anc / "src/xiaomi-dijun-bsp").is_dir():
            return anc
    for anc in (start, *start.parents):
        if (anc / "bsp/security-codesign/selinux-audit").is_dir():
            return anc
    return start.parent


def _default_work_dir(ws: Path) -> Path:
    env_dir = os.environ.get("DIJUN_XATTR_GATE_WORK", "").strip()
    if env_dir:
        return Path(env_dir)
    if (ws / "AGENTS.md").is_file():
        return ws / ".build_tmp/erofs_xattr_gate"
    return Path.home() / ".cache/paeonia-tmp/erofs_xattr_gate"


def _resolve_dump_erofs(ws: Path, explicit: str | None) -> Path | None:
    if explicit:
        p = Path(explicit)
        return p if p.is_file() else None
    cand_ws = ws / "tools/erofs-utils-1.9.4/dump.erofs"
    if cand_ws.is_file():
        return cand_ws
    for p_str in ("/usr/bin/dump.erofs", "/usr/local/bin/dump.erofs"):
        p = Path(p_str)
        if p.is_file():
            return p
    return None


def _resolve_erofs_export(ws: Path, explicit: str | None) -> Path | None:
    if explicit:
        p = Path(explicit)
        return p if p.is_file() else None
    cand = ws / "local-byof/tools/round22-compress-tuning/erofs-export"
    if cand.is_file():
        return cand
    return None


def _resolve_sepol_dir(explicit: str | None) -> Path | None:
    if explicit:
        p = Path(explicit)
        return p if (p / "include/sepol/policydb/policydb.h").is_file() and (p / "src/libsepol.a").is_file() else None
    env_dir = os.environ.get("DIJUN_SEPOL_DIR", "").strip()
    if env_dir:
        p = Path(env_dir)
        if (p / "include/sepol/policydb/policydb.h").is_file() and (p / "src/libsepol.a").is_file():
            return p
    cand = Path.home() / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/libsepol-3.10"
    if (cand / "include/sepol/policydb/policydb.h").is_file() and (cand / "src/libsepol.a").is_file():
        return cand
    return None


def _normalize_path(p: str) -> str:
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


def _extract_obj_type(selinux_ctx: str) -> str:
    if not selinux_ctx or selinux_ctx == "-":
        return "-"
    m = OBJ_CTX_TYPE_RE.match(selinux_ctx.strip())
    if m:
        return m.group(1)
    parts = selinux_ctx.strip().split(":")
    if len(parts) >= 3:
        return parts[2]
    return selinux_ctx.strip()


def _extract_domain(secon: str) -> str | None:
    m = SECON_DOMAIN_RE.match(secon.strip())
    return m.group(1) if m else None


def _normalize_mount_path(prefix: str, rel_path: str) -> str:
    np = _normalize_path(rel_path)
    if not prefix:
        return np
    pfx = _normalize_path(prefix).rstrip("/")
    if not pfx:
        return np
    if np == pfx or np.startswith(pfx + "/"):
        return np
    if np == "/":
        return pfx
    return pfx + np


def _normalize_part_name(raw_name: str) -> str:
    name = raw_name.strip()
    if name.endswith(".erofs"):
        return name[:-len(".erofs")]
    return name


def _safe_work_subdir(work_dir: Path, sub: str) -> Path:
    d = work_dir / sub
    d.mkdir(parents=True, exist_ok=True)
    return d


def _is_forbidden_tmp_path(p: Path) -> bool:
    rp = str(p.resolve(strict=False))
    return rp == "/tmp" or rp.startswith("/tmp/") or rp == "/dev/shm" or rp.startswith("/dev/shm/")


@dataclass
class ManifestEntry:
    path: str
    ftype: str
    mode: str
    selinux_ctx: str
    size: int = 0
    sha256: str = "-"
    link_target: str = "-"


@dataclass
class Violation:
    gate: str
    code: str
    partition: str
    path: str
    detail: str
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "gate": self.gate,
            "code": self.code,
            "partition": self.partition,
            "path": self.path,
            "detail": self.detail,
        }
        if self.extra:
            d.update(self.extra)
        return d


def _decode_selinux_from_xattrs_col(xattrs_col: str) -> str:
    if not xattrs_col or xattrs_col == "-":
        return "-"
    for kv in xattrs_col.split(","):
        if "=" not in kv:
            continue
        kh, vh = kv.split("=", 1)
        try:
            k = bytes.fromhex(kh).decode("utf-8", errors="replace")
        except ValueError:
            continue
        if k == "security.selinux":
            try:
                v = bytes.fromhex(vh).decode("utf-8", errors="replace").rstrip("\x00")
            except ValueError:
                return "-"
            return v if v else "-"
    return "-"


def load_tsv_manifest(path: Path) -> dict[str, ManifestEntry]:
    if not path.is_file():
        raise FileNotFoundError(f"Manifest not found: {path}")
    entries: dict[str, ManifestEntry] = {}
    with path.open("r", encoding="utf-8", errors="replace") as fp:
        header_line = fp.readline()
        if not header_line:
            raise ValueError(f"Empty manifest: {path}")
        hdr = [c.strip() for c in header_line.rstrip("\r\n").split("\t")]
        is_hex_fmt = ("path_hex" in hdr and "xattrs" in hdr)
        is_plain_fmt = ("path" in hdr and ("selinux_ctx" in hdr or "xattr" in hdr or "context" in hdr))
        if not is_hex_fmt and not is_plain_fmt:
            raise ValueError(f"Unrecognized TSV manifest columns in {path}: {hdr}")
        for line_no, raw in enumerate(fp, start=2):
            raw = raw.rstrip("\r\n")
            if not raw:
                continue
            cols = raw.split("\t")
            row = dict(zip(hdr, cols))
            if is_hex_fmt:
                phex = row.get("path_hex", "")
                if not phex:
                    raise ValueError(f"Missing path_hex at {path}:{line_no}")
                p = _normalize_path(bytes.fromhex(phex).decode("utf-8", errors="replace"))
                scon = _decode_selinux_from_xattrs_col(row.get("xattrs", "-"))
                lhex = row.get("link_target_hex", "-")
                link_t = "-"
                if lhex and lhex != "-":
                    try:
                        link_t = bytes.fromhex(lhex).decode("utf-8", errors="replace")
                    except ValueError:
                        link_t = "-"
                sz_s = row.get("size", "0")
                entries[p] = ManifestEntry(
                    path=p,
                    ftype=row.get("type", "reg"),
                    mode=row.get("mode", "-"),
                    selinux_ctx=scon,
                    size=int(sz_s) if sz_s.isdigit() else 0,
                    sha256=row.get("sha256", "-"),
                    link_target=link_t,
                )
            else:
                p = _normalize_path(row["path"])
                scon = (
                    row.get("selinux_ctx")
                    or row.get("context")
                    or row.get("xattr")
                    or "-"
                ).strip() or "-"
                sz_s = row.get("size", "0")
                entries[p] = ManifestEntry(
                    path=p,
                    ftype=row.get("type", row.get("ftype", "reg")).strip() or "reg",
                    mode=row.get("mode", "-").strip() or "-",
                    selinux_ctx=scon,
                    size=int(sz_s) if sz_s.isdigit() else 0,
                    sha256=row.get("sha256", "-").strip() or "-",
                    link_target=row.get("link_target", "-").strip() or "-",
                )
    return entries


def _load_erofs_ondisk_fallback(img_path: Path, dump_erofs: Path) -> dict[str, ManifestEntry]:
    scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    import relabel_and_audit_nested_erofs as rane  # type: ignore

    _, raw_entries = rane.enumerate_erofs_entries(img_path, dump_erofs)
    out: dict[str, ManifestEntry] = {}
    for e in raw_entries:
        p = _normalize_path(e.path)
        out[p] = ManifestEntry(
            path=p,
            ftype=e.ftype,
            mode=oct(e.mode)[2:],
            selinux_ctx=e.selinux_ctx or "-",
            size=e.size,
            sha256="-",
            link_target="-",
        )
    return out


def load_manifest_from_input(
    path: Path,
    work_dir: Path,
    tag: str,
    erofs_export: Path | None,
    dump_erofs: Path | None,
) -> dict[str, ManifestEntry]:
    if not path.is_file():
        raise FileNotFoundError(f"Input file not found: {path}")
    suffix = path.suffix.lower()
    if suffix == ".tsv":
        return load_tsv_manifest(path)
    if suffix in (".img", ".erofs"):
        mdir = _safe_work_subdir(work_dir, "manifests")
        if erofs_export is not None and erofs_export.is_file():
            safe_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", tag)
            digest = hashlib.sha256(str(path.resolve()).encode("utf-8")).hexdigest()[:8]
            out_tsv = mdir / f"{safe_tag}_{digest}.tsv"
            r = subprocess.run(
                [str(erofs_export), str(path), "--manifest", str(out_tsv)],
                capture_output=True,
                text=True,
            )
            if r.returncode != 0:
                raise RuntimeError(f"erofs-export failed on {path.name}: rc={r.returncode} {r.stderr.strip()}")
            return load_tsv_manifest(out_tsv)
        if dump_erofs is not None and dump_erofs.is_file():
            return _load_erofs_ondisk_fallback(path, dump_erofs)
        raise RuntimeError(f"Neither erofs-export nor dump.erofs available to read {path.name}")
    raise ValueError(f"Unsupported manifest/image suffix for {path}: expected .tsv, .img, or .erofs")


def _fc_specificity_key(pat_s: str, rule_ftype: str | None, order_idx: int) -> tuple[int, int, int, int, int]:
    """Compute libselinux-style specificity key (higher wins, last-match-wins tie-break)."""
    has_meta = False
    stem_len = 0
    fixed_len = 0
    esc = False
    for ch in pat_s:
        if esc:
            fixed_len += 1
            if not has_meta:
                stem_len += 1
            esc = False
            continue
        if ch == "\\":
            esc = True
            continue
        if ch in "^$.[*+?()|{}":
            has_meta = True
            continue
        fixed_len += 1
        if not has_meta:
            stem_len += 1
    exact_flag = 0 if has_meta else 1
    ftype_flag = 1 if rule_ftype is not None else 0
    return (exact_flag, stem_len, fixed_len, ftype_flag, order_idx)


def load_file_contexts(fc_path: Path) -> list[tuple[re.Pattern[str], str, str, str | None, tuple[int, int, int, int, int]]]:
    if not fc_path.is_file():
        raise FileNotFoundError(f"file_contexts not found: {fc_path}")
    rules: list[tuple[re.Pattern[str], str, str, str | None, tuple[int, int, int, int, int]]] = []
    for order_idx, raw_ln in enumerate(fc_path.read_text(encoding="utf-8", errors="replace").splitlines()):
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
        except re.error as exc:
            raise ValueError(f"Invalid regex in file_contexts: {pat_s!r}: {exc}") from exc
        rules.append((rx, ctx, pat_s, rule_ftype, _fc_specificity_key(pat_s, rule_ftype, order_idx)))
    if not rules:
        raise ValueError(f"No valid file_contexts rules loaded from {fc_path}")
    return rules


def lookup_file_context(
    rules: list[tuple[re.Pattern[str], str, str, str | None, tuple[int, int, int, int, int]]],
    path: str,
    ftype: str | None = None,
) -> tuple[str | None, str, bool]:
    best_key: tuple[int, int, int, int, int] | None = None
    matched_ctx: str | None = None
    matched_pat = ""
    for rx, ctx, pat_s, rule_ftype, spec_key in rules:
        if rule_ftype is not None and ftype is not None and rule_ftype != ftype:
            continue
        if rx.match(path) and (best_key is None or spec_key > best_key):
            best_key = spec_key
            matched_ctx = ctx
            matched_pat = pat_s
    is_generic = matched_ctx is None or matched_pat in GENERIC_FC_PATTERNS
    return matched_ctx, matched_pat, is_generic


def _strip_cil_comments(text: str) -> str:
    out_lines: list[str] = []
    for line in text.splitlines():
        in_str = False
        esc = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if esc:
                esc = False
                continue
            if ch == "\\" and in_str:
                esc = True
                continue
            if ch == '"':
                in_str = not in_str
                continue
            if ch == ";" and not in_str:
                cut = idx
                break
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def _parse_cil_sexprs(text: str) -> list[Any]:
    cleaned = _strip_cil_comments(text)
    tokens: list[str] = []
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if ch.isspace():
            i += 1
        elif ch in ("(", ")"):
            tokens.append(ch)
            i += 1
        elif ch == '"':
            j = i + 1
            while j < n:
                if cleaned[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if cleaned[j] == '"':
                    j += 1
                    break
                j += 1
            tokens.append(cleaned[i:j])
            i = j
        else:
            j = i
            while j < n and not cleaned[j].isspace() and cleaned[j] not in ("(", ")", '"'):
                j += 1
            tokens.append(cleaned[i:j])
            i = j

    stack: list[list[Any]] = [[]]
    for tok in tokens:
        if tok == "(":
            lst: list[Any] = []
            stack[-1].append(lst)
            stack.append(lst)
        elif tok == ")":
            if len(stack) == 1:
                raise ValueError("Unbalanced ')' in CIL")
            stack.pop()
        else:
            stack[-1].append(tok)
    if len(stack) != 1:
        raise ValueError("Unbalanced '(' in CIL")
    return stack[0]


class CilPolicyDb:
    """Pure-Python CIL policy evaluator with recursive typeattributeset & typealiasactual expansion."""

    def __init__(self, cil_paths: list[Path]) -> None:
        self.engine = "cil_python"
        self.types: set[str] = set()
        self.attributes: set[str] = set()
        self.aliases: dict[str, str] = {}
        self.raw_attr_exprs: dict[str, list[Any]] = {}
        self.attr_members: dict[str, set[str]] = {}
        self.type_to_attrs: dict[str, set[str]] = {}
        self.allow_rules: list[tuple[Any, Any, str, set[str]]] = []
        self.meta: dict[str, Any] = {"cil_files": len(cil_paths)}
        self._load(cil_paths)

    def _canon(self, name: str) -> str:
        cur = name
        seen: set[str] = set()
        while cur in self.aliases and cur not in seen:
            seen.add(cur)
            cur = self.aliases[cur]
        return cur

    def _collect_node(self, node: list[Any]) -> None:
        if not node or not isinstance(node[0], str):
            return
        head = node[0]
        if head in ("block", "optional", "in"):
            for sub in node[2:]:
                if isinstance(sub, list):
                    self._collect_node(sub)
            return
        if head == "type" and len(node) >= 2 and isinstance(node[1], str):
            self.types.add(node[1])
        elif head == "typeattribute" and len(node) >= 2 and isinstance(node[1], str):
            self.attributes.add(node[1])
        elif head == "typealiasactual" and len(node) >= 3 and isinstance(node[1], str) and isinstance(node[2], str):
            self.aliases[node[1]] = node[2]
        elif head == "typeattributeset" and len(node) >= 3 and isinstance(node[1], str):
            self.attributes.add(node[1])
            self.raw_attr_exprs.setdefault(node[1], []).append(node[2])
        elif head == "allow" and len(node) == 4 and isinstance(node[3], list) and len(node[3]) == 2:
            cls_name = node[3][0]
            perms_node = node[3][1]
            if not isinstance(cls_name, str):
                return
            if isinstance(perms_node, list):
                perms = {p for p in perms_node if isinstance(p, str)}
            elif isinstance(perms_node, str):
                perms = {perms_node}
            else:
                return
            self.allow_rules.append((node[1], node[2], cls_name, perms))

    def _eval_set_expr(self, expr: Any, resolved_attrs: dict[str, set[str]]) -> set[str]:
        if isinstance(expr, str):
            if expr == "all":
                return set(self.types)
            c = self._canon(expr)
            if c in resolved_attrs:
                return set(resolved_attrs[c])
            if c in self.types:
                return {c}
            return set()
        if not isinstance(expr, list) or not expr:
            return set()
        op = expr[0]
        if op == "and" and len(expr) >= 3:
            acc = self._eval_set_expr(expr[1], resolved_attrs)
            for sub in expr[2:]:
                acc &= self._eval_set_expr(sub, resolved_attrs)
            return acc
        if op == "or" and len(expr) >= 3:
            acc: set[str] = set()
            for sub in expr[1:]:
                acc |= self._eval_set_expr(sub, resolved_attrs)
            return acc
        if op == "xor" and len(expr) >= 3:
            acc = self._eval_set_expr(expr[1], resolved_attrs)
            for sub in expr[2:]:
                acc ^= self._eval_set_expr(sub, resolved_attrs)
            return acc
        if op == "not" and len(expr) == 2:
            return set(self.types) - self._eval_set_expr(expr[1], resolved_attrs)
        acc = set()
        for sub in expr:
            acc |= self._eval_set_expr(sub, resolved_attrs)
        return acc

    def _load(self, cil_paths: list[Path]) -> None:
        if not cil_paths:
            raise ValueError("No CIL files provided")
        for cp in cil_paths:
            if not cp.is_file():
                raise FileNotFoundError(f"CIL file not found: {cp}")
            trees = _parse_cil_sexprs(cp.read_text(encoding="utf-8", errors="replace"))
            for node in trees:
                if isinstance(node, list):
                    self._collect_node(node)

        # Resolve canonical aliases in attribute sets & types
        canon_attrs: dict[str, list[Any]] = {}
        for attr, exprs in self.raw_attr_exprs.items():
            canon_attrs.setdefault(self._canon(attr), []).extend(exprs)
        self.attr_members = {self._canon(a): set() for a in self.attributes}
        for a in canon_attrs:
            self.attr_members.setdefault(a, set())

        # Fixed-point expansion for nested attributes
        for _ in range(max(8, len(self.attr_members) + 2)):
            changed = False
            for attr, exprs in canon_attrs.items():
                cur = set(self.attr_members.get(attr, set()))
                new_set: set[str] = set()
                for ex in exprs:
                    new_set |= self._eval_set_expr(ex, self.attr_members)
                if new_set != cur:
                    self.attr_members[attr] = new_set
                    changed = True
            if not changed:
                break

        self.types = {self._canon(t) for t in self.types}
        self.type_to_attrs = {}
        for attr, members in self.attr_members.items():
            for m in members:
                self.type_to_attrs.setdefault(self._canon(m), set()).add(attr)

        # Index allow rules by (source_ident, target_ident, cls) -> perms
        self._allow_idx: dict[tuple[str, str, str], set[str]] = {}
        self._self_allow_idx: dict[tuple[str, str], set[str]] = {}
        for sc_expr, tc_expr, cls_name, perms in self.allow_rules:
            srcs = [self._canon(x) for x in (sc_expr if isinstance(sc_expr, list) else [sc_expr]) if isinstance(x, str)]
            tgts = [self._canon(x) for x in (tc_expr if isinstance(tc_expr, list) else [tc_expr]) if isinstance(x, str)]
            for s in srcs:
                for t in tgts:
                    if t == "self":
                        self._self_allow_idx.setdefault((s, cls_name), set()).update(perms)
                    else:
                        self._allow_idx.setdefault((s, t, cls_name), set()).update(perms)
        self.meta["types"] = len(self.types)
        self.meta["attributes"] = len(self.attr_members)
        self.meta["allow_rules"] = len(self.allow_rules)

    def _expand_ident(self, name: str) -> set[str]:
        c = self._canon(name)
        out = {c}
        out |= self.type_to_attrs.get(c, set())
        return out

    def query_batch(
        self,
        exists_types: set[str],
        av_queries: set[tuple[str, str, str, str]],
    ) -> tuple[dict[str, bool], dict[tuple[str, str, str, str], bool]]:
        ex_res = {t: (self._canon(t) in self.types) for t in exists_types}
        av_res: dict[tuple[str, str, str, str], bool] = {}
        for sc, tc, cls_name, perm in av_queries:
            csc = self._canon(sc)
            ctc = self._canon(tc)
            s_idents = self._expand_ident(csc)
            t_idents = self._expand_ident(ctc)
            ok = False
            if csc == ctc:
                for si in s_idents:
                    p = self._self_allow_idx.get((si, cls_name))
                    if p and (perm in p or "all" in p):
                        ok = True
                        break
            if not ok:
                for si in s_idents:
                    for ti in t_idents:
                        p = self._allow_idx.get((si, ti, cls_name))
                        if p and (perm in p or "all" in p):
                            ok = True
                            break
                    if ok:
                        break
            av_res[(sc, tc, cls_name, perm)] = ok
        return ex_res, av_res


class BinPolicyDb:
    """Authoritative binary policy.31 evaluator powered by libsepol."""

    def __init__(self, policy_path: Path, sepol_dir: Path, work_dir: Path) -> None:
        if not policy_path.is_file():
            raise FileNotFoundError(f"Binary policy not found: {policy_path}")
        self.engine = "libsepol_policy31"
        self.policy_path = policy_path
        self.sepol_dir = sepol_dir
        self.work_dir = work_dir
        self.meta: dict[str, Any] = {}
        self.exe = self._ensure_helper()

    def _ensure_helper(self) -> Path:
        hdir = _safe_work_subdir(self.work_dir, "sepol_helper")
        digest = hashlib.sha256(BINPOL_QUERY_C.encode("utf-8")).hexdigest()[:12]
        src = hdir / f"binpol_query_{digest}.c"
        exe = hdir / f"binpol_query_{digest}"
        if not exe.is_file():
            src.write_text(BINPOL_QUERY_C, encoding="utf-8")
            inc = self.sepol_dir / "include"
            liba = self.sepol_dir / "src/libsepol.a"
            r = subprocess.run(
                ["gcc", "-O2", "-Wall", "-Wextra", f"-I{inc}", str(src), str(liba), "-o", str(exe)],
                capture_output=True,
                text=True,
            )
            if r.returncode != 0:
                raise RuntimeError(f"Failed to compile libsepol helper: {r.stderr.strip()}")
        return exe

    def query_batch(
        self,
        exists_types: set[str],
        av_queries: set[tuple[str, str, str, str]],
    ) -> tuple[dict[str, bool], dict[tuple[str, str, str, str], bool]]:
        lines: list[str] = []
        for t in sorted(exists_types):
            lines.append(f"EXISTS {t}")
        for sc, tc, cls_name, perm in sorted(av_queries):
            lines.append(f"AV {sc} {tc} {cls_name} {perm}")
        payload = ("\n".join(lines) + "\n") if lines else ""
        r = subprocess.run(
            [str(self.exe), str(self.policy_path)],
            input=payload,
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            raise RuntimeError(
                f"libsepol query failed on {self.policy_path.name}: rc={r.returncode} {r.stderr.strip()} {r.stdout.strip()}"
            )
        ex_res: dict[str, bool] = {}
        av_res: dict[tuple[str, str, str, str], bool] = {}
        for ln in r.stdout.splitlines():
            toks = ln.split()
            if not toks:
                continue
            if toks[0] == "META":
                for kv in toks[1:]:
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        self.meta[k] = int(v) if v.isdigit() else v
            elif toks[0] == "EXISTS" and len(toks) == 3:
                ex_res[toks[1]] = (toks[2] == "1")
            elif toks[0] == "AV" and len(toks) == 6:
                av_res[(toks[1], toks[2], toks[3], toks[4])] = (toks[5] == "1")
            else:
                raise RuntimeError(f"Unexpected libsepol helper output: {ln!r}")
        for t in exists_types:
            if t not in ex_res:
                raise RuntimeError(f"Missing EXISTS response for {t}")
        for q in av_queries:
            if q not in av_res:
                raise RuntimeError(f"Missing AV response for {q}")
        return ex_res, av_res


def _strip_json_comments_and_trailing_commas(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    esc = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    return re.sub(r",\s*([}\]])", r"\1", cleaned)


def _parse_init_cfg_json(text: str) -> dict[str, Any]:
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        obj = json.loads(_strip_json_comments_and_trailing_commas(text))
    if not isinstance(obj, dict):
        raise ValueError("init cfg root JSON must be an object")
    return obj


def _collect_cfgs_from_dir(cfg_dir: Path) -> list[tuple[str, str]]:
    if not cfg_dir.is_dir():
        raise FileNotFoundError(f"init cfg directory not found: {cfg_dir}")
    out: list[tuple[str, str]] = []
    for p in sorted(cfg_dir.rglob("*.cfg")):
        if p.is_file():
            rel = "/" + p.relative_to(cfg_dir).as_posix()
            out.append((rel, p.read_text(encoding="utf-8", errors="replace")))
    return out


def _collect_cfgs_from_vendor_img(vendor_img: Path, dump_erofs: Path) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    queue = ["/etc/init"]
    visited: set[str] = set()
    while queue:
        cur = queue.pop(0)
        if cur in visited:
            continue
        visited.add(cur)
        r = subprocess.run(
            [str(dump_erofs), "--ls", f"--path={cur}", str(vendor_img)],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            raise RuntimeError(f"dump.erofs --ls failed for {cur} in {vendor_img.name}: {r.stderr.strip()}")
        in_table = False
        for ln in r.stdout.splitlines():
            if ln.strip().startswith("NID ") and "FILENAME" in ln:
                in_table = True
                continue
            if not in_table or not ln.strip():
                continue
            m = re.match(r"^\s*(\d+)\s+(\d+)\s+(.+)$", ln)
            if not m:
                continue
            _, ctype_s, cname = m.group(1), m.group(2), m.group(3)
            if cname in (".", ".."):
                continue
            ctype = int(ctype_s)
            child = _normalize_path(cur.rstrip("/") + "/" + cname)
            if ctype == 2:
                queue.append(child)
            elif ctype == 1 and child.endswith(".cfg"):
                rc = subprocess.run(
                    [str(dump_erofs), "--cat", f"--path={child}", str(vendor_img)],
                    capture_output=True,
                    text=True,
                    errors="replace",
                )
                if rc.returncode != 0 or "<E> erofs:" in rc.stderr:
                    raise RuntimeError(f"dump.erofs --cat failed for {child}: {rc.stderr.strip()}")
                out.append((child, rc.stdout))
    out.sort(key=lambda item: item[0])
    return out


def _load_exemptions(path: Path | None) -> dict[str, dict[tuple[str, str], dict[str, str]]]:
    empty: dict[str, dict[tuple[str, str], dict[str, str]]] = {
        "x1": {},
        "x2": {},
        "x4_entrypoint": {},
    }
    if path is None:
        return empty
    if not path.is_file():
        raise FileNotFoundError(f"Exemptions file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Exemptions JSON must be an object")
    for bucket in empty:
        items = data.get(bucket, [])
        if not isinstance(items, list):
            raise ValueError(f"Exemptions bucket {bucket!r} must be a list")
        for idx, it in enumerate(items):
            if not isinstance(it, dict):
                raise ValueError(f"Exemption {bucket}[{idx}] must be an object")
            part = _normalize_part_name(str(it.get("partition", "vendor_b")))
            epath = _normalize_path(str(it.get("path", "")))
            reason = str(it.get("reason", "")).strip()
            owner = str(it.get("owner", "")).strip()
            if not epath or not reason or not owner:
                raise ValueError(f"Exemption {bucket}[{idx}] requires non-empty path, reason, and owner")
            empty[bucket][(part, epath)] = {"reason": reason, "owner": owner}
    return empty


def _resolve_vendor_entry_following_symlink(
    vendor_map: dict[str, ManifestEntry],
    rel_path: str,
    max_hops: int = 4,
) -> ManifestEntry | None:
    cur = _normalize_path(rel_path)
    for _ in range(max_hops):
        ent = vendor_map.get(cur)
        if ent is None:
            return None
        if ent.ftype != "lnk":
            return ent
        tgt = ent.link_target
        if not tgt or tgt == "-":
            return ent
        if tgt.startswith("/vendor/"):
            cur = _normalize_path(tgt[len("/vendor"):])
        elif tgt.startswith("/"):
            return None
        else:
            parent = os.path.dirname(cur)
            joined = os.path.normpath(os.path.join(parent, tgt))
            if joined.startswith(".."):
                return None
            cur = _normalize_path(joined)
    return None


def _parse_target_spec(spec: str) -> tuple[str, str, Path]:
    parts = spec.split(":", 2)
    if len(parts) == 2:
        name = _normalize_part_name(parts[0])
        prefix = DEFAULT_MOUNT_PREFIXES.get(name, "")
        return name, prefix, Path(parts[1])
    if len(parts) == 3:
        name = _normalize_part_name(parts[0])
        return name, parts[1], Path(parts[2])
    raise ValueError(f"Invalid --target spec {spec!r}; expected NAME:PATH or NAME:MOUNT_PREFIX:PATH")


def _parse_baseline_spec(spec: str) -> tuple[str, Path]:
    parts = spec.split(":", 1)
    if len(parts) != 2:
        raise ValueError(f"Invalid --baseline spec {spec!r}; expected NAME:PATH")
    return _normalize_part_name(parts[0]), Path(parts[1])


def run_gate(
    targets: dict[str, tuple[str, dict[str, ManifestEntry]]],
    baselines: dict[str, dict[str, ManifestEntry]],
    fc_rules: list[tuple[re.Pattern[str], str, str, str | None, tuple[int, int, int, int, int]]],
    policy_db: BinPolicyDb | CilPolicyDb,
    cfgs: list[tuple[str, str]],
    exemptions: dict[str, dict[tuple[str, str], dict[str, str]]],
) -> dict[str, Any]:
    violations: list[Violation] = []
    stats: dict[str, Any] = {
        "engine": policy_db.engine,
        "target_partitions": sorted(targets.keys()),
        "baseline_partitions": sorted(baselines.keys()),
        "x1_checked_paths": 0,
        "x1_bad_xattr": 0,
        "x1_downgrades": 0,
        "x1_exec_downgrades": 0,
        "x1_exempt": 0,
        "x2_checked_paths": 0,
        "x2_bad_xattr": 0,
        "x2_mismatches": 0,
        "x2_exempt": 0,
        "x3_missing_files": 0,
        "x3_bad_labels": 0,
        "x3_forbidden_vendor_lib64": 0,
        "x3_preload_av_denied": 0,
        "x3_bind_mounton_denied": 0,
        "x4_cfg_files": len(cfgs),
        "x4_services_total": 0,
        "x4_vendor_services_checked": 0,
        "x4_non_vendor_skipped": 0,
        "x4_exempt": 0,
        "x4_entrypoint_denied": 0,
        "x4_bin_missing": 0,
    }

    # --- Gate X1: Zero proprietary-label downgrade ---
    for part_name, (_, tgt_map) in sorted(targets.items()):
        base_map = baselines.get(part_name)
        if base_map is None:
            continue
        overlap = sorted(set(base_map.keys()) & set(tgt_map.keys()))
        for p in overlap:
            stats["x1_checked_paths"] += 1
            b_ctx = base_map[p].selinux_ctx
            t_ctx = tgt_map[p].selinux_ctx
            b_type = _extract_obj_type(b_ctx)
            t_type = _extract_obj_type(t_ctx)
            if t_type in BAD_LABEL_TYPES:
                stats["x1_bad_xattr"] += 1
                violations.append(Violation(
                    gate="X1",
                    code="X1_MISSING_OR_UNLABELED",
                    partition=part_name,
                    path=p,
                    detail=f"target has missing/empty/unlabeled SELinux xattr ({b_ctx} -> {t_ctx})",
                    extra={
                        "baseline_ctx": b_ctx,
                        "target_ctx": t_ctx,
                    },
                ))
                continue
            if b_type in GENERIC_LABEL_TYPES or b_type in BAD_LABEL_TYPES:
                continue
            if t_type in GENERIC_LABEL_TYPES:
                if (part_name, p) in exemptions["x1"]:
                    stats["x1_exempt"] += 1
                    continue
                is_exec_down = b_type.endswith("_exec") and not t_type.endswith("_exec")
                stats["x1_downgrades"] += 1
                if is_exec_down:
                    stats["x1_exec_downgrades"] += 1
                violations.append(Violation(
                    gate="X1",
                    code="X1_LABEL_DOWNGRADE",
                    partition=part_name,
                    path=p,
                    detail=f"SELinux label downgraded {b_ctx} -> {t_ctx}",
                    extra={
                        "baseline_ctx": b_ctx,
                        "target_ctx": t_ctx,
                        "is_exec_downgrade": is_exec_down,
                    },
                ))

    # --- Gate X2: Full file_contexts alignment on added/changed paths (and zero bad xattrs) ---
    for part_name, (mount_prefix, tgt_map) in sorted(targets.items()):
        bad_x2_paths: set[str] = set()
        for p in sorted(tgt_map.keys()):
            ent = tgt_map[p]
            t_type = _extract_obj_type(ent.selinux_ctx)
            if t_type in BAD_LABEL_TYPES:
                bad_x2_paths.add(p)
                mpath = _normalize_mount_path(mount_prefix, p)
                stats["x2_bad_xattr"] += 1
                violations.append(Violation(
                    gate="X2",
                    code="X2_MISSING_OR_UNLABELED",
                    partition=part_name,
                    path=mpath,
                    detail=f"target has missing/empty/unlabeled SELinux xattr (actual={ent.selinux_ctx})",
                    extra={
                        "part_path": p,
                        "actual_ctx": ent.selinux_ctx,
                    },
                ))

        base_map = baselines.get(part_name)
        if base_map is None:
            cand_paths = sorted(tgt_map.keys())
        else:
            cand_paths = sorted(
                p for p, ent in tgt_map.items()
                if p not in base_map or base_map[p].selinux_ctx != ent.selinux_ctx
            )
        for p in cand_paths:
            if p in bad_x2_paths:
                continue
            ent = tgt_map[p]
            mpath = _normalize_mount_path(mount_prefix, p)
            exp_ctx, matched_pat, is_generic = lookup_file_context(fc_rules, mpath, ent.ftype)
            if is_generic or exp_ctx is None:
                continue
            stats["x2_checked_paths"] += 1
            if ent.selinux_ctx != exp_ctx:
                if (part_name, p) in exemptions["x2"] or (part_name, mpath) in exemptions["x2"]:
                    stats["x2_exempt"] += 1
                    continue
                stats["x2_mismatches"] += 1
                violations.append(Violation(
                    gate="X2",
                    code="X2_FC_MISMATCH",
                    partition=part_name,
                    path=mpath,
                    detail=f"actual={ent.selinux_ctx} expected={exp_ctx} rule={matched_pat}",
                    extra={
                        "part_path": p,
                        "actual_ctx": ent.selinux_ctx,
                        "expected_ctx": exp_ctx,
                        "matched_rule": matched_pat,
                    },
                ))

    # --- Collect policy queries for Gate X3 and Gate X4 ---
    exists_types: set[str] = set()
    av_queries: set[tuple[str, str, str, str]] = set()

    sidecar_entry = targets.get("sidecar_m4_unified")
    vendor_entry = targets.get("vendor_b")

    if sidecar_entry is None:
        stats["x3_missing_files"] += 1
        violations.append(Violation(
            gate="X3",
            code="X3_MISSING_SIDECAR_IMAGE",
            partition="sidecar_m4_unified",
            path="/",
            detail="sidecar_m4_unified target manifest is required for Gate X3",
        ))
    if vendor_entry is None:
        stats["x3_missing_files"] += 1
        violations.append(Violation(
            gate="X3",
            code="X3_MISSING_VENDOR_IMAGE",
            partition="vendor_b",
            path="/",
            detail="vendor_b target manifest is required for Gate X3",
        ))

    x3_preload_targets: list[tuple[str, str, str]] = []  # (part, path, obj_type)
    x3_bind_targets: list[tuple[str, str, str]] = []     # (part, path, obj_type)

    if sidecar_entry is not None:
        sc_map = sidecar_entry[1]
        for sp in SIDECAR_M4_SHIM_PATHS:
            ent = sc_map.get(sp)
            if ent is None or ent.ftype != "reg":
                stats["x3_missing_files"] += 1
                violations.append(Violation(
                    gate="X3",
                    code="X3_SHIM_MISSING",
                    partition="sidecar_m4_unified",
                    path=sp,
                    detail="required regular file missing in sidecar_m4_unified",
                ))
            else:
                if ent.selinux_ctx != SIDECAR_REQUIRED_LABEL:
                    stats["x3_bad_labels"] += 1
                    violations.append(Violation(
                        gate="X3",
                        code="X3_SHIM_LABEL_MISMATCH",
                        partition="sidecar_m4_unified",
                        path=sp,
                        detail=f"actual={ent.selinux_ctx} expected={SIDECAR_REQUIRED_LABEL}",
                        extra={"actual_ctx": ent.selinux_ctx, "expected_ctx": SIDECAR_REQUIRED_LABEL},
                    ))
                ot = _extract_obj_type(ent.selinux_ctx)
                if ot not in BAD_LABEL_TYPES:
                    exists_types.add(ot)
                    x3_preload_targets.append(("sidecar_m4_unified", sp, ot))
                    x3_bind_targets.append(("sidecar_m4_unified", sp, ot))

    if vendor_entry is not None:
        vb_map = vendor_entry[1]
        for vp in VENDOR_ETC_SHIM_PATHS:
            ent = vb_map.get(vp)
            if ent is None or ent.ftype != "reg":
                stats["x3_missing_files"] += 1
                violations.append(Violation(
                    gate="X3",
                    code="X3_SHIM_MISSING",
                    partition="vendor_b",
                    path=vp,
                    detail="required regular file missing in vendor_b",
                ))
            else:
                if ent.selinux_ctx != SIDECAR_REQUIRED_LABEL:
                    stats["x3_bad_labels"] += 1
                    violations.append(Violation(
                        gate="X3",
                        code="X3_SHIM_LABEL_MISMATCH",
                        partition="vendor_b",
                        path=vp,
                        detail=f"actual={ent.selinux_ctx} expected={SIDECAR_REQUIRED_LABEL}",
                        extra={"actual_ctx": ent.selinux_ctx, "expected_ctx": SIDECAR_REQUIRED_LABEL},
                    ))
                ot = _extract_obj_type(ent.selinux_ctx)
                if ot not in BAD_LABEL_TYPES:
                    exists_types.add(ot)
                    x3_preload_targets.append(("vendor_b", vp, ot))

        for vp in sorted(vb_map.keys()):
            if FORBIDDEN_VENDOR_LIB64_SHIM_RE.match(vp):
                stats["x3_forbidden_vendor_lib64"] += 1
                ent = vb_map[vp]
                ot = _extract_obj_type(ent.selinux_ctx)
                violations.append(Violation(
                    gate="X3",
                    code="X3_FORBIDDEN_VENDOR_LIB64_SHIM",
                    partition="vendor_b",
                    path=vp,
                    detail=f"notrace shim must not reside under /vendor/lib64 (label={ent.selinux_ctx})",
                    extra={"actual_ctx": ent.selinux_ctx},
                ))
                if ot not in BAD_LABEL_TYPES:
                    exists_types.add(ot)
                    x3_preload_targets.append(("vendor_b", vp, ot))

    # Always verify baseline dijun_sidecar_file mounton and preload domains exist in policy
    for dom in SIDECAR_PRELOAD_DOMAINS:
        exists_types.add(dom)
    exists_types.add("dijun_sidecar_init")
    exists_types.add("dijun_sidecar_file")
    av_queries.add(("dijun_sidecar_init", "dijun_sidecar_file", "file", "mounton"))
    for _, _, ot in x3_preload_targets:
        for dom in SIDECAR_PRELOAD_DOMAINS:
            for perm in SIDECAR_PRELOAD_PERMS:
                av_queries.add((dom, ot, "file", perm))
    for _, _, ot in x3_bind_targets:
        av_queries.add(("dijun_sidecar_init", ot, "file", "mounton"))

    # --- Gate X4: Parse vendor_b /etc/init/*.cfg services ---
    x4_checks: list[tuple[str, str, str, str, str]] = []  # (cfg, svc, domain, bin_path, bin_type)
    vb_map_opt = vendor_entry[1] if vendor_entry is not None else None
    if not cfgs:
        violations.append(Violation(
            gate="X4",
            code="X4_NO_CFGS_FOUND",
            partition="vendor_b",
            path="/etc/init",
            detail="no init *.cfg files discovered for Gate X4 verification",
        ))
    for cfg_path, cfg_text in cfgs:
        try:
            obj = _parse_init_cfg_json(cfg_text)
        except Exception as exc:
            violations.append(Violation(
                gate="X4",
                code="X4_CFG_PARSE_ERROR",
                partition="vendor_b",
                path=cfg_path,
                detail=f"failed to parse init cfg JSON: {exc}",
            ))
            continue
        services = obj.get("services")
        if not isinstance(services, list):
            continue
        for svc in services:
            if not isinstance(svc, dict):
                continue
            name = str(svc.get("name", "")).strip()
            if not SERVICE_NAME_RE.match(name):
                continue
            stats["x4_services_total"] += 1
            secon = str(svc.get("secon", "")).strip()
            domain = _extract_domain(secon)
            if not domain:
                violations.append(Violation(
                    gate="X4",
                    code="X4_INVALID_SECON",
                    partition="vendor_b",
                    path=cfg_path,
                    detail=f"service={name} has invalid/missing secon={secon!r}",
                    extra={"service": name, "secon": secon},
                ))
                continue
            path_arr = svc.get("path")
            if not isinstance(path_arr, list) or not path_arr or not isinstance(path_arr[0], str) or not path_arr[0].strip():
                violations.append(Violation(
                    gate="X4",
                    code="X4_MISSING_PATH",
                    partition="vendor_b",
                    path=cfg_path,
                    detail=f"service={name} has missing path[0]",
                    extra={"service": name},
                ))
                continue
            bin_path = path_arr[0].strip()
            if ("vendor_b", bin_path) in exemptions["x4_entrypoint"]:
                stats["x4_exempt"] += 1
                continue
            if not bin_path.startswith("/vendor/"):
                if bin_path.startswith(("/system/", "/sys_prod/", "/bin/", "/chip_prod/")):
                    stats["x4_non_vendor_skipped"] += 1
                    continue
                violations.append(Violation(
                    gate="X4",
                    code="X4_UNEXPECTED_PATH",
                    partition="vendor_b",
                    path=cfg_path,
                    detail=f"service={name} uses unexpected path[0]={bin_path!r}",
                    extra={"service": name, "bin_path": bin_path},
                ))
                continue
            rel_bin = _normalize_path(bin_path[len("/vendor"):])
            if ("vendor_b", rel_bin) in exemptions["x4_entrypoint"]:
                stats["x4_exempt"] += 1
                continue
            if vb_map_opt is None:
                stats["x4_bin_missing"] += 1
                violations.append(Violation(
                    gate="X4",
                    code="X4_BIN_MISSING",
                    partition="vendor_b",
                    path=bin_path,
                    detail=f"service={name} cannot verify binary without vendor_b manifest",
                    extra={"service": name, "cfg": cfg_path},
                ))
                continue
            ent = _resolve_vendor_entry_following_symlink(vb_map_opt, rel_bin)
            if ent is None or ent.ftype != "reg":
                stats["x4_bin_missing"] += 1
                violations.append(Violation(
                    gate="X4",
                    code="X4_BIN_MISSING",
                    partition="vendor_b",
                    path=bin_path,
                    detail=f"service={name} cfg={cfg_path} binary missing or non-regular in vendor_b",
                    extra={"service": name, "cfg": cfg_path},
                ))
                continue
            bin_type = _extract_obj_type(ent.selinux_ctx)
            stats["x4_vendor_services_checked"] += 1
            exists_types.add(domain)
            if bin_type not in BAD_LABEL_TYPES:
                exists_types.add(bin_type)
                av_queries.add((domain, bin_type, "file", "entrypoint"))
            x4_checks.append((cfg_path, name, domain, bin_path, bin_type))

    ex_res, av_res = policy_db.query_batch(exists_types, av_queries)

    # Evaluate Gate X3 policy results
    if not av_res.get(("dijun_sidecar_init", "dijun_sidecar_file", "file", "mounton"), False):
        stats["x3_bind_mounton_denied"] += 1
        violations.append(Violation(
            gate="X3",
            code="X3_BIND_MOUNTON_DENIED",
            partition="policy",
            path="dijun_sidecar_init->dijun_sidecar_file",
            detail="missing allow dijun_sidecar_init dijun_sidecar_file file:mounton",
        ))

    seen_bind_fail: set[tuple[str, str, str]] = set()
    for part_name, sp, ot in x3_bind_targets:
        if not av_res.get(("dijun_sidecar_init", ot, "file", "mounton"), False):
            key = (part_name, sp, ot)
            if key not in seen_bind_fail:
                seen_bind_fail.add(key)
                stats["x3_bind_mounton_denied"] += 1
                violations.append(Violation(
                    gate="X3",
                    code="X3_BIND_MOUNTON_DENIED",
                    partition=part_name,
                    path=sp,
                    detail=f"missing allow dijun_sidecar_init {ot} file:mounton",
                    extra={"target_type": ot},
                ))

    for part_name, sp, ot in x3_preload_targets:
        for dom in SIDECAR_PRELOAD_DOMAINS:
            missing_perms = [
                perm for perm in SIDECAR_PRELOAD_PERMS
                if not av_res.get((dom, ot, "file", perm), False)
            ]
            if missing_perms:
                stats["x3_preload_av_denied"] += 1
                violations.append(Violation(
                    gate="X3",
                    code="X3_LD_PRELOAD_AV_DENIED",
                    partition=part_name,
                    path=sp,
                    detail=f"domain={dom} lacks {ot} file:({' '.join(missing_perms)})",
                    extra={
                        "domain": dom,
                        "target_type": ot,
                        "missing_perms": missing_perms,
                    },
                ))

    # Evaluate Gate X4 policy results
    for cfg_path, svc_name, domain, bin_path, bin_type in x4_checks:
        if not ex_res.get(domain, False):
            stats["x4_entrypoint_denied"] += 1
            violations.append(Violation(
                gate="X4",
                code="X4_UNKNOWN_DOMAIN",
                partition="vendor_b",
                path=bin_path,
                detail=f"service={svc_name} cfg={cfg_path} domain={domain} absent in policy",
                extra={"service": svc_name, "cfg": cfg_path, "domain": domain, "bin_type": bin_type},
            ))
            continue
        if bin_type in BAD_LABEL_TYPES or not av_res.get((domain, bin_type, "file", "entrypoint"), False):
            stats["x4_entrypoint_denied"] += 1
            violations.append(Violation(
                gate="X4",
                code="X4_ENTRYPOINT_DENIED",
                partition="vendor_b",
                path=bin_path,
                detail=f"service={svc_name} cfg={cfg_path} missing allow {domain} {bin_type} file:entrypoint",
                extra={"service": svc_name, "cfg": cfg_path, "domain": domain, "bin_type": bin_type},
            ))

    by_gate = {"X1": 0, "X2": 0, "X3": 0, "X4": 0}
    for v in violations:
        by_gate[v.gate] = by_gate.get(v.gate, 0) + 1

    return {
        "passed": len(violations) == 0,
        "violation_count": len(violations),
        "violations_by_gate": by_gate,
        "policy_meta": policy_db.meta,
        "stats": stats,
        "violations": [v.to_dict() for v in violations],
    }


def _build_policy_db(
    policy_path: Path | None,
    cil_paths: list[Path],
    engine: str,
    sepol_dir: Path | None,
    work_dir: Path,
) -> BinPolicyDb | CilPolicyDb:
    if engine == "libsepol":
        if policy_path is None:
            raise ValueError("--engine=libsepol requires --policy")
        if sepol_dir is None:
            raise RuntimeError("--engine=libsepol requires libsepol-3.10 (--sepol-dir)")
        return BinPolicyDb(policy_path, sepol_dir, work_dir)
    if engine == "cil":
        if not cil_paths:
            raise ValueError("--engine=cil requires at least one --cil")
        return CilPolicyDb(cil_paths)
    # auto: prefer authoritative binary policy.31 via libsepol, then pure-Python CIL
    if policy_path is not None and sepol_dir is not None:
        return BinPolicyDb(policy_path, sepol_dir, work_dir)
    if cil_paths:
        return CilPolicyDb(cil_paths)
    raise RuntimeError("No usable policy source: provide --policy with libsepol or --cil")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cold-unpack EROFS SELinux xattr reconciliation and Sidecar/init.cfg closure gate."
    )
    parser.add_argument("--target", action="append", default=[],
                        help="Target partition spec NAME:PATH or NAME:MOUNT_PREFIX:PATH (.tsv/.img/.erofs)")
    parser.add_argument("--baseline", action="append", default=[],
                        help="Baseline partition spec NAME:PATH (.tsv/.img/.erofs)")
    parser.add_argument("--vendor-img", help="Shortcut for --target vendor_b:/vendor:<img_path>")
    parser.add_argument("--vendor-tsv", help="Shortcut for --target vendor_b:/vendor:<tsv_path>")
    parser.add_argument("--sidecar-img", help="Shortcut for --target sidecar_m4_unified::<img_path>")
    parser.add_argument("--sidecar-tsv", help="Shortcut for --target sidecar_m4_unified::<tsv_path>")
    parser.add_argument("--system-img", help="Shortcut for --target system_b:/system:<img_path>")
    parser.add_argument("--system-tsv", help="Shortcut for --target system_b:/system:<tsv_path>")
    parser.add_argument("--sys-prod-img", help="Shortcut for --target sys_prod_b:/sys_prod:<img_path>")
    parser.add_argument("--sys-prod-tsv", help="Shortcut for --target sys_prod_b:/sys_prod:<tsv_path>")
    parser.add_argument("--vendor-dlkm-img", help="Shortcut for --target vendor_dlkm_b:/vendor_dlkm:<img_path>")
    parser.add_argument("--vendor-dlkm-tsv", help="Shortcut for --target vendor_dlkm_b:/vendor_dlkm:<tsv_path>")
    parser.add_argument("--policy", help="Path to compiled binary policy.31")
    parser.add_argument("--cil", action="append", default=[], help="Path to CIL source (repeatable)")
    parser.add_argument("--file-contexts", required=True, help="Path to final file_contexts")
    parser.add_argument("--engine", choices=("auto", "libsepol", "cil"), default="auto")
    parser.add_argument("--init-cfg-dir", help="Optional directory containing vendor /etc/init *.cfg files")
    parser.add_argument("--exemptions", help="Optional JSON exemptions file (default empty)")
    parser.add_argument("--work-dir", help="NVMe scratch directory (never /tmp or /dev/shm)")
    parser.add_argument("--erofs-export", help="Optional path to erofs-export binary")
    parser.add_argument("--dump-erofs", help="Optional path to dump.erofs binary")
    parser.add_argument("--sepol-dir", help="Optional path to libsepol-3.10 build directory")
    parser.add_argument("--json-out", help="Optional output path for JSON gate report")
    args = parser.parse_args(argv)

    try:
        ws = _resolve_workspace(Path(__file__).resolve().parent)
        work_dir = Path(args.work_dir) if args.work_dir else _default_work_dir(ws)
        if _is_forbidden_tmp_path(work_dir):
            raise ValueError(f"--work-dir must not live under /tmp or /dev/shm: {work_dir}")
        if args.json_out and _is_forbidden_tmp_path(Path(args.json_out)):
            raise ValueError(f"--json-out must not live under /tmp or /dev/shm: {args.json_out}")
        work_dir.mkdir(parents=True, exist_ok=True)

        erofs_export = _resolve_erofs_export(ws, args.erofs_export)
        dump_erofs = _resolve_dump_erofs(ws, args.dump_erofs)
        sepol_dir = _resolve_sepol_dir(args.sepol_dir)

        target_specs: list[tuple[str, str, Path]] = []
        shortcuts = [
            ("vendor_b", "/vendor", args.vendor_img),
            ("vendor_b", "/vendor", args.vendor_tsv),
            ("sidecar_m4_unified", "", args.sidecar_img),
            ("sidecar_m4_unified", "", args.sidecar_tsv),
            ("system_b", "/system", args.system_img),
            ("system_b", "/system", args.system_tsv),
            ("sys_prod_b", "/sys_prod", args.sys_prod_img),
            ("sys_prod_b", "/sys_prod", args.sys_prod_tsv),
            ("vendor_dlkm_b", "/vendor_dlkm", args.vendor_dlkm_img),
            ("vendor_dlkm_b", "/vendor_dlkm", args.vendor_dlkm_tsv),
        ]
        for sname, spfx, sval in shortcuts:
            if sval:
                target_specs.append((sname, spfx, Path(sval)))
        for raw_t in args.target:
            target_specs.append(_parse_target_spec(raw_t))
        if not target_specs:
            raise ValueError("At least one target partition must be provided")

        targets: dict[str, tuple[str, dict[str, ManifestEntry]]] = {}
        vendor_img_for_cfg: Path | None = None
        for pname, mpfx, ppath in target_specs:
            if pname in targets:
                raise ValueError(f"Duplicate target partition specified: {pname}")
            manifest = load_manifest_from_input(ppath, work_dir, f"tgt_{pname}", erofs_export, dump_erofs)
            targets[pname] = (mpfx, manifest)
            if pname == "vendor_b" and ppath.suffix.lower() in (".img", ".erofs"):
                vendor_img_for_cfg = ppath

        baselines: dict[str, dict[str, ManifestEntry]] = {}
        for raw_b in args.baseline:
            pname, ppath = _parse_baseline_spec(raw_b)
            if pname in baselines:
                raise ValueError(f"Duplicate baseline partition specified: {pname}")
            baselines[pname] = load_manifest_from_input(ppath, work_dir, f"base_{pname}", erofs_export, dump_erofs)

        fc_rules = load_file_contexts(Path(args.file_contexts))
        exemptions = _load_exemptions(Path(args.exemptions) if args.exemptions else None)
        policy_db = _build_policy_db(
            Path(args.policy) if args.policy else None,
            [Path(c) for c in args.cil],
            args.engine,
            sepol_dir,
            work_dir,
        )

        if args.init_cfg_dir:
            cfgs = _collect_cfgs_from_dir(Path(args.init_cfg_dir))
        elif vendor_img_for_cfg is not None:
            if dump_erofs is None:
                raise RuntimeError("dump.erofs is required to read /etc/init/*.cfg from vendor_b image")
            cfgs = _collect_cfgs_from_vendor_img(vendor_img_for_cfg, dump_erofs)
        else:
            raise ValueError("Gate X4 requires --init-cfg-dir or a vendor_b EROFS image")

        report = run_gate(targets, baselines, fc_rules, policy_db, cfgs, exemptions)
    except Exception as exc:
        print(f"EROFS_XATTR_CLOSURE_GATE=ERROR reason={exc}", file=sys.stderr)
        return 2

    if args.json_out:
        jout = Path(args.json_out)
        jout.parent.mkdir(parents=True, exist_ok=True)
        jout.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    st = report["stats"]
    vg = report["violations_by_gate"]
    status = "PASS" if report["passed"] else "FAIL"
    print(
        f"EROFS_XATTR_CLOSURE_GATE={status} engine={st['engine']} "
        f"X1={vg['X1']} X2={vg['X2']} X3={vg['X3']} X4={vg['X4']} "
        f"total={report['violation_count']}"
    )
    for v in report["violations"][:40]:
        print(f"  [{v['gate']}] {v['code']} {v['partition']}:{v['path']} {v['detail']}")
    if len(report["violations"]) > 40:
        print(f"  ... ({len(report['violations']) - 40} more violations)")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
