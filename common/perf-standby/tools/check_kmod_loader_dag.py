#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline mechanical DAG & softdep validator for dijun_kmod_loader.c.

Parses k_stage2_mods[] / k_late_otg_mods[] / k_blacklist[] directly from C source
(with comment- and string-aware lexing) and validates wave monotonicity, uniqueness,
late-OTG isolation (xring_xhci_hcd), 4-module Type-C PD blacklist, USB gadget
shared-module wave separation, hardware barrier edges, Kahn cycle freedom, and
zero inverted or intra-wave hard / softdep-pre dependencies against real .ko ELF64
.modinfo (plus optional __ksymtab/UND symbol cross-check), modules.dep, modules.softdep,
and/or EROFS partition images.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_KMOD_C = BSP_ROOT / "bsp/perf-standby/src/dijun_kmod_loader.c"
DEFAULT_VB_SRC = BSP_ROOT / "bsp/typec-charging/src/vb/vb_src/src"

HARD_BLACKLIST = frozenset({
    "tcpc_sc660x",
    "ex_pd_protocol",
    "protocol_pd_manager",
    "mca_xring_usb",
})

# Stage-1 USB gadget chain modules (acm_early.c k_acm_targets).
# Any subset also present in Stage-2 must live in strictly distinct waves.
USB_SHARED_MODULES = (
    "xring_usb_reset",
    "xring_usb_repeater",
    "xring_usb_phy",
    "xring_dwc3",
    "xring_usb",
    "xring_usb_adsp_stub",
)

# Authoritative aliases from acm_early.c:143-148 and all96 depmod gate.
DEFAULT_SOFTDEP_ALIASES: dict[str, str] = {
    "qi": "os_cpu_qi",
    "xr_qi": "os_cpu_qi",
    "xsp1": "xrsp_driver",
    "xring_hwspinlock": "xr_hwspinlock",
}
DEFAULT_DEP_ALIASES: dict[str, str] = {
    "bluetooth_unprot": "bluetooth",
}

# Hardware/SHM/OSS barrier edges beyond single-pool stock modinfo.
REQUIRED_STAGE2_EDGES: tuple[tuple[str, str], ...] = (
    # SHUB SHM & ISP/ADE/Audio/VPU closure
    ("shub_boot_prepare", "shub_ipc_drv"),
    ("shub_ipc_drv", "shub_sensor"),
    ("shub_ipc_drv", "shub_dfx"),
    ("xr_firq", "shub_dfx"),
    ("shub_sensor", "shub_boot"),
    ("shub_dfx", "shub_boot"),
    ("xring_drm", "shub_boot"),
    ("shub_boot", "shub_app_router"),
    ("shub_app_router", "xr_isp"),
    ("xr_isp", "xring_ade"),
    ("xr_isp", "xring_audio_asoc"),
    ("xring_ade", "xring_vdec"),
    ("xring_ade", "xring_venc"),
    ("media_dvfs", "xring_vdec"),
    ("media_dvfs", "xring_venc"),
    ("xring_drm", "xring_ade"),
    ("xring_drm", "xring_audio_asoc"),
    ("xring_audio_hw_third", "xring_audio_asoc"),
    ("xr_regulator", "xring_audio_asoc"),
    # OSS all45_v3 / all96_v1 strict DAG fixes
    ("securelib", "xr_timestamp"),
    ("xr_timestamp", "vi5301"),
    ("os_cpu_qi", "dynamic_readahead"),
    # #356 P0-F T800/GNSS timesync_eap depends on the reference baseline mtk_pcie_wwan
    ("mtk_pcie_wwan", "timesync_eap"),
    # #10S post-stage2 closure
    ("perf_actuator", "os_cpu_qi"),
    ("os_cpu_vip_sched", "os_cpu_qi"),
    ("xr_vote_mng", "l3_devfreq"),
    ("atf_shmem", "l3_devfreq"),
    ("xr_timestamp", "xring_sys_pm"),
    ("xr_pm_comm", "xring_sys_pm"),
    ("xr_doze", "xring_sys_pm"),
    ("sched_walt", "xr_cpuidle"),
    ("os_cpu_qi", "os_cpu_qs"),
    ("os_cpu_vip_sched", "os_cpu_qs"),
    ("os_cpu_plat_common", "os_cpu_qs"),
    ("securelib", "xring_mpam"),
    ("os_cpu_qi", "xring_mpam"),
    ("l3_devfreq", "l3_lp_ctrl"),
    ("dmd", "xring_avs"),
    ("xr_nv", "xring_avs"),
    ("xr_cpuidle", "touch_boost"),
    ("sched_walt", "touch_boost"),
)

ET_REL = 1
SHT_SYMTAB = 2
SHT_NOBITS = 8
SHN_UNDEF = 0
STB_GLOBAL = 1
STB_WEAK = 2


class ParseError(ValueError):
    """Fail-closed syntax/format error."""


def norm_mod(name: str) -> str:
    base = os.path.basename(name.strip())
    if base.endswith(".ko"):
        base = base[:-3]
    return base.replace("-", "_")


def strip_c_comments(text: str) -> str:
    """Remove C block and line comments while preserving string/char literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(text[i])
                    i += 1
                elif c == quote:
                    break
            else:
                raise ParseError(f"Unterminated C literal starting with {quote}")
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n:
                if text[i] == "\\" and i + 1 < n and text[i + 1] == "\n":
                    out.append("\n")
                    i += 2
                elif text[i] == "\\" and i + 2 < n and text[i + 1] == "\r" and text[i + 2] == "\n":
                    out.append("\n")
                    i += 3
                elif text[i] == "\n":
                    out.append("\n")
                    i += 1
                    break
                else:
                    i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            closed = False
            while i + 1 < n:
                if text[i] == "*" and text[i + 1] == "/":
                    out.append(" ")
                    i += 2
                    closed = True
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            if not closed:
                raise ParseError("Unterminated C block comment /*")
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _mask_c_literals(code: str) -> str:
    """Replace contents of C string/char literals with spaces, preserving exact length/offsets."""
    out = list(code)
    i = 0
    n = len(code)
    while i < n:
        c = code[i]
        if c in ('"', "'"):
            quote = c
            i += 1
            while i < n:
                ch = code[i]
                if ch == "\\" and i + 1 < n:
                    out[i] = " "
                    out[i + 1] = "\n" if code[i + 1] == "\n" else " "
                    i += 2
                elif ch == quote:
                    i += 1
                    break
                else:
                    if ch != "\n":
                        out[i] = " "
                    i += 1
            continue
        i += 1
    return "".join(out)


def _skip_ws(s: str, i: int) -> int:
    n = len(s)
    while i < n and s[i].isspace():
        i += 1
    return i


def _consume_c_string_literal(s: str, i: int) -> tuple[str, int]:
    """Parse one or more adjacent C string literals into a decoded string."""
    parts: list[str] = []
    n = len(s)
    i = _skip_ws(s, i)
    if i >= n or s[i] != '"':
        raise ParseError(f"Expected C string literal at offset {i}")
    while i < n and s[i] == '"':
        i += 1
        buf: list[str] = []
        while i < n:
            c = s[i]
            i += 1
            if c == '"':
                break
            if c == "\\":
                if i >= n:
                    raise ParseError("Truncated escape sequence in C string literal")
                esc = s[i]
                i += 1
                simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}
                if esc in simple:
                    buf.append(simple[esc])
                elif esc in "01234567":
                    oct_digits = [esc]
                    while i < n and len(oct_digits) < 3 and s[i] in "01234567":
                        oct_digits.append(s[i])
                        i += 1
                    val = int("".join(oct_digits), 8)
                    if val > 255:
                        raise ParseError(f"Out-of-range octal escape \\{''.join(oct_digits)}")
                    buf.append(chr(val))
                elif esc == "x":
                    hx = []
                    while i < n and len(hx) < 2 and s[i] in "0123456789abcdefABCDEF":
                        hx.append(s[i])
                        i += 1
                    if not hx:
                        raise ParseError("Invalid hex escape in C string literal")
                    buf.append(chr(int("".join(hx), 16)))
                else:
                    buf.append(esc)
            else:
                buf.append(c)
        else:
            raise ParseError("Unterminated C string literal")
        parts.append("".join(buf))
        i = _skip_ws(s, i)
    return "".join(parts), i


def extract_c_initializer_block(code: str, array_name: str) -> str:
    """Return contents inside `{ ... }` for `array_name[] = { ... };`, ignoring string literals."""
    masked = _mask_c_literals(code)
    pat = re.compile(rf"\b{re.escape(array_name)}\s*\[\s*[^\]]*\]\s*=\s*\{{")
    matches = list(pat.finditer(masked))
    if not matches:
        raise ParseError(f"Array definition not found: {array_name}[]")
    if len(matches) > 1:
        raise ParseError(f"Duplicate array definition: {array_name}[] ({len(matches)} matches)")
    start = matches[0].end()
    depth = 1
    i = start
    n = len(code)
    while i < n:
        c = code[i]
        if c in ('"', "'"):
            quote = c
            i += 1
            while i < n:
                ch = code[i]
                i += 1
                if ch == "\\" and i < n:
                    i += 1
                elif ch == quote:
                    break
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return code[start:i]
        i += 1
    raise ParseError(f"Unterminated initializer block for {array_name}[]")


def _split_top_level_commas(body: str) -> list[str]:
    fields: list[str] = []
    buf: list[str] = []
    depth_paren = 0
    depth_brace = 0
    i = 0
    n = len(body)
    while i < n:
        c = body[i]
        if c in ('"', "'"):
            quote = c
            buf.append(c)
            i += 1
            while i < n:
                ch = body[i]
                buf.append(ch)
                i += 1
                if ch == "\\" and i < n:
                    buf.append(body[i])
                    i += 1
                elif ch == quote:
                    break
            continue
        if c == "(":
            depth_paren += 1
        elif c == ")":
            depth_paren -= 1
        elif c == "{":
            depth_brace += 1
        elif c == "}":
            depth_brace -= 1
        elif c == "," and depth_paren == 0 and depth_brace == 0:
            fields.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(c)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        fields.append(tail)
    return fields


def parse_kmod_spec_array(block: str, array_name: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    i = 0
    n = len(block)
    while True:
        i = _skip_ws(block, i)
        if i >= n:
            break
        if block[i] != "{":
            snippet = block[i : i + 32].replace("\n", " ")
            raise ParseError(f"Unexpected token in {array_name}[]: {snippet!r}")
        start = i + 1
        depth = 1
        i = start
        while i < n and depth > 0:
            c = block[i]
            if c in ('"', "'"):
                quote = c
                i += 1
                while i < n:
                    ch = block[i]
                    i += 1
                    if ch == "\\" and i < n:
                        i += 1
                    elif ch == quote:
                        break
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if depth != 0:
            raise ParseError(f"Unterminated struct entry in {array_name}[]")
        entry_body = block[start:i]
        i += 1  # consume '}'
        i = _skip_ws(block, i)
        if i < n:
            if block[i] == ",":
                i += 1
            else:
                snippet = block[i : i + 32].replace("\n", " ")
                raise ParseError(f"Missing comma between entries in {array_name}[]: {snippet!r}")

        fields = _split_top_level_commas(entry_body)
        if len(fields) != 5:
            raise ParseError(f"Expected 5 fields in {array_name}[] entry, got {len(fields)}: {{{entry_body.strip()}}}")
        wm = re.fullmatch(r"(\d+)[uU]?", fields[0])
        if not wm:
            raise ParseError(f"Invalid wave integer {fields[0]!r} in {array_name}[]")
        wave = int(wm.group(1))
        mod_name, end_mn = _consume_c_string_literal(fields[1], 0)
        if _skip_ws(fields[1], end_mn) != len(fields[1]):
            raise ParseError(f"Trailing tokens in mod_name field: {fields[1]!r}")
        ko_file, end_kf = _consume_c_string_literal(fields[2], 0)
        if _skip_ws(fields[2], end_kf) != len(fields[2]):
            raise ParseError(f"Trailing tokens in ko_file field: {fields[2]!r}")
        params, end_par = _consume_c_string_literal(fields[3], 0)
        if _skip_ws(fields[3], end_par) != len(fields[3]):
            raise ParseError(f"Trailing tokens in params field: {fields[3]!r}")
        flags = fields[4].strip()
        if not flags:
            raise ParseError(f"Empty flags field for {mod_name!r} in {array_name}[]")
        rows.append({
            "wave": wave,
            "mod_name": mod_name,
            "norm_name": norm_mod(mod_name),
            "ko_file": ko_file,
            "norm_ko": norm_mod(ko_file),
            "params": params,
            "flags": flags,
        })
    if not rows:
        raise ParseError(f"Empty array initializer: {array_name}[]")
    return rows


def parse_string_array(block: str, array_name: str) -> list[str]:
    out: list[str] = []
    i = 0
    n = len(block)
    while True:
        i = _skip_ws(block, i)
        if i >= n:
            break
        val, i = _consume_c_string_literal(block, i)
        out.append(val)
        i = _skip_ws(block, i)
        if i < n:
            if block[i] == ",":
                i += 1
            else:
                raise ParseError(f"Expected comma in {array_name}[] at offset {i}")
    return out


def parse_kmod_loader_c(kmod_c: Path) -> dict[str, Any]:
    if not kmod_c.is_file():
        raise ParseError(f"Missing kmod loader source file: {kmod_c}")
    raw = kmod_c.read_text(encoding="utf-8")
    if "\u00b7" in raw:
        raise ParseError(f"Forbidden U+00B7 character found in {kmod_c}")
    code = strip_c_comments(raw)
    stage2 = parse_kmod_spec_array(extract_c_initializer_block(code, "k_stage2_mods"), "k_stage2_mods")
    late_otg = parse_kmod_spec_array(extract_c_initializer_block(code, "k_late_otg_mods"), "k_late_otg_mods")
    blacklist = parse_string_array(extract_c_initializer_block(code, "k_blacklist"), "k_blacklist")
    masked_code = _mask_c_literals(code)
    m_first = re.search(r"^\s*#\s*define\s+DIJUN_MOD10S_FIRST_WAVE\s+(\d+)[uU]?\b", masked_code, re.M)
    first_wave = int(m_first.group(1)) if m_first else None
    return {
        "stage2": stage2,
        "late_otg": late_otg,
        "blacklist": blacklist,
        "mod10s_first_wave": first_wave,
    }


def parse_stage1_vb_src(vb_src: Path) -> dict[str, list[str]]:
    if not vb_src.is_dir():
        raise ParseError(f"Missing --stage1-vb-src directory: {vb_src}")
    wdt_p = vb_src / "dijun_wdt_manifest.h"
    tt_p = vb_src / "touch_probe.inc"
    gpu_p = vb_src / "gpu_stage0_auto.inc"
    shub_p = vb_src / "shub_stage0_auto.inc"
    for p in (wdt_p, tt_p, gpu_p, shub_p):
        if not p.is_file():
            raise ParseError(f"Missing Stage-1 table file: {p}")

    wdt_code = strip_c_comments(wdt_p.read_text(encoding="utf-8"))
    def _extract_first_str(path: Path, array_name: str) -> list[str]:
        txt = strip_c_comments(path.read_text(encoding="utf-8"))
        blk = extract_c_initializer_block(txt, array_name)
        return [norm_mod(m.group(1)) for m in re.finditer(r'\{\s*"([^"]+)"', blk)]

    wdt_blk = extract_c_initializer_block(wdt_code, "dijun_wdt_decls")
    wdt_mods = [norm_mod(m.group(1)) for m in re.finditer(r'\{\s*"([^"]+)"', wdt_blk)]

    # Determine real boot call order of shub_stage0_auto_stage() vs gpu_stage0_auto_stage()
    # from dijun_init.c (default canonical order: shub_stage0_auto before gpu_stage0_auto).
    shub_before_gpu = True
    init_c = vb_src.parent / "dijun_init.c"
    if init_c.is_file():
        init_code = strip_c_comments(init_c.read_text(encoding="utf-8"))
        tp_pos = init_code.find("touch_probe_stage();")
        if tp_pos >= 0:
            tail = init_code[tp_pos:]
            p_shub = tail.find("shub_stage0_auto_stage();")
            p_gpu = tail.find("gpu_stage0_auto_stage();")
            if p_shub >= 0 and p_gpu >= 0:
                shub_before_gpu = p_shub < p_gpu

    tables: dict[str, list[str]] = {
        "wdt_decls": wdt_mods,
        "touch_probe": _extract_first_str(tt_p, "k_tt_plan"),
    }
    if shub_before_gpu:
        tables["shub_stage0_auto"] = _extract_first_str(shub_p, "k_shub_auto_plan")
        tables["gpu_stage0_auto"] = _extract_first_str(gpu_p, "k_gpu_auto_plan")
    else:
        tables["gpu_stage0_auto"] = _extract_first_str(gpu_p, "k_gpu_auto_plan")
        tables["shub_stage0_auto"] = _extract_first_str(shub_p, "k_shub_auto_plan")
    return tables


def parse_ko_elf(data: bytes, label: str, parse_syms: bool = False) -> dict[str, Any]:
    """Bounds-checked ELF64 LE parser for .modinfo (and optional __ksymtab/UND symbols)."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ParseError(f"Invalid ELF magic in {label}")
    if data[4] != 2 or data[5] != 1:
        raise ParseError(f"Unsupported ELF class/endianness in {label} (expected ELF64 LE)")
    e_type = struct.unpack_from("<H", data, 16)[0]
    if e_type != ET_REL:
        raise ParseError(f"Unsupported ELF e_type={e_type} in {label} (expected ET_REL=1)")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    if e_shentsize < 64 or e_shnum == 0 or e_shoff == 0:
        raise ParseError(f"Missing or malformed section header table in {label}")
    if e_shoff + e_shnum * e_shentsize > len(data):
        raise ParseError(f"Truncated section header table in {label}")
    if e_shstrndx >= e_shnum:
        raise ParseError(f"Out-of-range e_shstrndx in {label}")

    sections: list[tuple[int, int, int, int, int, int]] = []
    for idx in range(e_shnum):
        so = e_shoff + idx * e_shentsize
        sh_name, sh_type = struct.unpack_from("<II", data, so)
        sh_off, sh_size = struct.unpack_from("<QQ", data, so + 24)
        sh_link = struct.unpack_from("<I", data, so + 40)[0]
        sh_entsize = struct.unpack_from("<Q", data, so + 56)[0]
        sections.append((sh_name, sh_type, sh_off, sh_size, sh_link, sh_entsize))

    _, shstr_type, shstr_off, shstr_sz, _, _ = sections[e_shstrndx]
    if shstr_type == SHT_NOBITS or shstr_off + shstr_sz > len(data):
        raise ParseError(f"Invalid or truncated .shstrtab in {label}")
    shstr = data[shstr_off : shstr_off + shstr_sz]

    def _sec_name(off: int) -> str:
        if off >= len(shstr):
            return ""
        end = shstr.find(b"\x00", off)
        if end == -1:
            end = len(shstr)
        return shstr[off:end].decode("ascii", "ignore")

    modinfo: dict[str, list[str]] = defaultdict(list)
    saw_modinfo = False
    exports: set[str] = set()
    undefs: set[str] = set()

    for sh_name, sh_type, sh_off, sh_size, sh_link, sh_entsize in sections:
        name = _sec_name(sh_name)
        if name == ".modinfo":
            if sh_type == SHT_NOBITS or sh_off + sh_size > len(data):
                raise ParseError(f"Invalid or truncated .modinfo in {label}")
            saw_modinfo = True
            blob = data[sh_off : sh_off + sh_size]
            for item in blob.split(b"\x00"):
                if b"=" in item:
                    k, v = item.split(b"=", 1)
                    modinfo[k.decode("utf-8", "replace")].append(v.decode("utf-8", "replace"))
        elif parse_syms and sh_type == SHT_SYMTAB:
            if sh_entsize < 24 or (sh_size % sh_entsize) != 0 or sh_off + sh_size > len(data) or sh_link >= e_shnum:
                raise ParseError(f"Truncated/misaligned .symtab or invalid sh_link in {label}")
            _, str_type, str_off, str_sz, _, _ = sections[sh_link]
            if str_type == SHT_NOBITS or str_off + str_sz > len(data):
                raise ParseError(f"Invalid or truncated .strtab in {label}")
            strtab = data[str_off : str_off + str_sz]
            cnt = sh_size // sh_entsize
            for si in range(cnt):
                eo = sh_off + si * sh_entsize
                st_name, st_info, _, st_shndx = struct.unpack_from("<IBBH", data, eo)
                if st_name == 0 or st_name >= len(strtab):
                    continue
                bind = st_info >> 4
                end = strtab.find(b"\x00", st_name)
                if end == -1:
                    end = len(strtab)
                sym = strtab[st_name:end].decode("ascii", "ignore")
                if st_shndx == SHN_UNDEF:
                    if bind in (STB_GLOBAL, STB_WEAK):
                        undefs.add(sym)
                elif sym.startswith("__ksymtab_") and not sym.startswith("__ksymtab_strings"):
                    exports.add(sym[len("__ksymtab_") :])

    if not saw_modinfo:
        raise ParseError(f"Missing .modinfo section in {label}")

    deps_raw: list[str] = []
    for dv in modinfo.get("depends", []):
        for tok in dv.split(","):
            t = tok.strip()
            if t:
                deps_raw.append(norm_mod(t))

    soft_pre: list[str] = []
    soft_post: list[str] = []
    for sd in modinfo.get("softdep", []):
        mode: str | None = None
        for tok in sd.strip().split():
            if tok == "pre:":
                mode = "pre"
            elif tok == "post:":
                mode = "post"
            elif tok.endswith(":"):
                mode = None
            elif mode == "pre":
                soft_pre.append(tok)
            elif mode == "post":
                soft_post.append(tok)

    fn_norm = norm_mod(label)
    mi_name = norm_mod(modinfo["name"][0]) if modinfo.get("name") else fn_norm
    return {
        "file": os.path.basename(label),
        "norm": fn_norm,
        "modinfo_name": mi_name,
        "depends_raw": deps_raw,
        "depends": sorted(set(deps_raw) - {fn_norm}),
        "softdep_pre": soft_pre,
        "softdep_post": soft_post,
        "aliases": list(modinfo.get("alias", [])),
        "exports": exports,
        "undefs": undefs,
    }


def _iter_joined_lines(path: Path) -> list[str]:
    """Read lines handling backslash continuations and ignoring blank/comment lines."""
    lines: list[str] = []
    buf = ""
    for raw_ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if raw_ln.endswith("\\"):
            buf += raw_ln[:-1] + " "
            continue
        full = (buf + raw_ln).strip()
        buf = ""
        if full and not full.startswith("#"):
            lines.append(full)
    if buf.strip() and not buf.strip().startswith("#"):
        lines.append(buf.strip())
    return lines


def parse_modules_dep_file(path: Path) -> dict[str, set[str]]:
    if not path.is_file():
        raise ParseError(f"Missing modules.dep file: {path}")
    out: dict[str, set[str]] = defaultdict(set)
    for ln in _iter_joined_lines(path):
        if ":" not in ln:
            raise ParseError(f"Malformed modules.dep line in {path}: {ln!r}")
        lhs, rhs = ln.split(":", 1)
        u = norm_mod(lhs)
        if not u:
            raise ParseError(f"Empty LHS in modules.dep {path}: {ln!r}")
        for tok in rhs.split():
            v = norm_mod(tok)
            if v and v != u:
                out[u].add(v)
    return out


def parse_modules_softdep_file(path: Path) -> list[tuple[str, str, str]]:
    if not path.is_file():
        raise ParseError(f"Missing modules.softdep file: {path}")
    out: list[tuple[str, str, str]] = []
    for ln in _iter_joined_lines(path):
        parts = ln.split()
        if parts[0] != "softdep":
            continue
        if len(parts) < 3:
            raise ParseError(f"Malformed softdep line in {path}: {ln!r}")
        u = norm_mod(parts[1])
        mode: str | None = None
        for tok in parts[2:]:
            if tok == "pre:":
                mode = "pre"
            elif tok == "post:":
                mode = "post"
            elif tok.endswith(":"):
                mode = None
            elif mode in ("pre", "post"):
                out.append((u, mode, tok))
    return out


def kahn_cycles(nodes: set[str], edges: set[tuple[str, str]]) -> list[str]:
    """Return sorted nodes stuck in cycles (edges are (parent, child))."""
    indeg = {n: 0 for n in nodes}
    adj: dict[str, list[str]] = defaultdict(list)
    for p, c in edges:
        if p in indeg and c in indeg and p != c:
            adj[p].append(c)
            indeg[c] += 1
    q = deque(sorted(n for n, d in indeg.items() if d == 0))
    visited = 0
    while q:
        u = q.popleft()
        visited += 1
        for v in adj[u]:
            indeg[v] -= 1
            if indeg[v] == 0:
                q.append(v)
    if visited == len(nodes):
        return []
    return sorted(n for n, d in indeg.items() if d > 0)


def _find_fsck_erofs(override: Path | None) -> Path:
    if override is not None:
        if not override.is_file():
            raise ParseError(f"Missing --fsck-erofs binary: {override}")
        return override
    ws_cand = BSP_ROOT.parents[1] / "tools/erofs-utils-1.9.4/fsck.erofs"
    if ws_cand.is_file():
        return ws_cand
    which = shutil.which("fsck.erofs")
    if which:
        return Path(which)
    raise ParseError("fsck.erofs not found (pass --fsck-erofs <path>)")


def _stage1_ordered_keys(stage1_tables: dict[str, list[str]]) -> list[str]:
    """Preserve real Stage-1 table execution order (falling back to canonical order)."""
    if not stage1_tables:
        return []
    canonical = ("wdt_decls", "touch_probe", "shub_stage0_auto", "gpu_stage0_auto")
    # Preserve explicit dict insertion order when caller supplies custom/parsed order
    keys = [k for k in stage1_tables.keys() if k in canonical]
    for k in stage1_tables.keys():
        if k not in keys:
            keys.append(k)
    return keys


def _stage1_order_info(stage1_tables: dict[str, list[str]], parent: str, child: str) -> tuple[bool, dict[str, Any] | None]:
    """Return (satisfied, detail) using real Stage-1 sequential boot order across all 4 tables."""
    seq: list[tuple[str, str]] = []
    pos_by_mod: dict[str, tuple[int, str]] = {}
    for key in _stage1_ordered_keys(stage1_tables):
        for m in stage1_tables.get(key, []):
            if m not in pos_by_mod:
                pos_by_mod[m] = (len(seq), key)
                seq.append((m, key))
    if parent not in pos_by_mod:
        return False, None
    p_idx, p_tbl = pos_by_mod[parent]
    if child not in pos_by_mod:
        return True, {"parent_table": p_tbl, "parent_seq_idx": p_idx, "child_table": None, "child_seq_idx": None}
    c_idx, c_tbl = pos_by_mod[child]
    return p_idx < c_idx, {"parent_table": p_tbl, "parent_seq_idx": p_idx, "child_table": c_tbl, "child_seq_idx": c_idx}


def _stage1_order_satisfies(stage1_tables: dict[str, list[str]], parent: str, child: str) -> bool:
    return _stage1_order_info(stage1_tables, parent, child)[0]


def run_audit(
    *,
    kmod_c: Path,
    ko_dirs: list[Path] | None = None,
    override_ko_dirs: list[Path] | None = None,
    erofs_imgs: list[Path] | None = None,
    ordered_sources: list[tuple[str, Path]] | None = None,
    dep_files: list[Path] | None = None,
    softdep_files: list[Path] | None = None,
    stage1_vb_src: Path | None = None,
    stage1_preloaded_override: dict[str, list[str]] | None = None,
    mode: str = "strict",
    check_elf_syms: bool = False,
    check_missing_deps: bool = True,
    check_required_edges: bool = True,
    strict_softdep_post: bool = False,
    fsck_erofs: Path | None = None,
    tmp_dir: Path | None = None,
    allow_ram_tmp: bool = False,
) -> dict[str, Any]:
    if mode not in ("strict", "runtime"):
        raise ParseError(f"Invalid mode: {mode!r}")

    parsed = parse_kmod_loader_c(kmod_c)
    stage2 = parsed["stage2"]
    late_otg = parsed["late_otg"]
    blacklist_src = {norm_mod(x) for x in parsed["blacklist"]}

    stage1_tables: dict[str, list[str]] = {}
    if stage1_preloaded_override is not None:
        stage1_tables = {
            k: [norm_mod(m) for m in v if norm_mod(m)]
            for k, v in stage1_preloaded_override.items()
        }
    elif stage1_vb_src is not None:
        stage1_tables = parse_stage1_vb_src(stage1_vb_src)
    stage1_set = {m for mods in stage1_tables.values() for m in mods}

    scratch_dirs: list[Path] = []
    try:
        # (src_idx, label, dir_path, is_override)
        effective_ko_dirs: list[tuple[int, str, Path, bool]] = []
        # (src_idx_or_none_for_explicit, file_path)
        effective_dep_files: list[tuple[int | None, Path]] = [(None, p) for p in (dep_files or [])]
        effective_softdep_files: list[tuple[int | None, Path]] = [(None, p) for p in (softdep_files or [])]

        src_queue: list[tuple[str, Path]] = []
        if ordered_sources is not None:
            src_queue.extend(ordered_sources)
        else:
            src_queue.extend(("ko_dir", d) for d in (ko_dirs or []))
            src_queue.extend(("erofs_img", img) for img in (erofs_imgs or []))

        fsck_bin: Path | None = None
        resolved_tmp: Path | None = None
        if any(k == "erofs_img" for k, _ in src_queue):
            fsck_bin = _find_fsck_erofs(fsck_erofs)
            base_tmp = tmp_dir if tmp_dir is not None else (BSP_ROOT.parents[1] / ".build_tmp")
            resolved_tmp = base_tmp.expanduser().resolve()
            if not allow_ram_tmp and (
                str(resolved_tmp) in ("/tmp", "/dev/shm")
                or str(resolved_tmp).startswith(("/tmp/", "/dev/shm/"))
            ):
                raise ParseError(f"Refusing RAM disk tmp-dir for EROFS extraction: {resolved_tmp}")
            resolved_tmp.mkdir(parents=True, exist_ok=True)

        next_src_idx = 0
        for kind, spath in src_queue:
            sidx = next_src_idx
            next_src_idx += 1
            if kind == "ko_dir":
                if not spath.is_dir():
                    raise ParseError(f"Missing --ko-dir directory: {spath}")
                effective_ko_dirs.append((sidx, spath.name or "ko_dir", spath, False))
            elif kind == "erofs_img":
                assert fsck_bin is not None and resolved_tmp is not None
                if not spath.is_file():
                    raise ParseError(f"Missing --erofs-img file: {spath}")
                td = resolved_tmp / f"kmod_dag_erofs_{secrets.token_hex(6)}"
                td.mkdir(parents=True, exist_ok=False)
                scratch_dirs.append(td)
                r = subprocess.run(
                    [str(fsck_bin), f"--extract={td}", "--overwrite", str(spath)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                if r.returncode != 0:
                    raise ParseError(f"fsck.erofs extraction failed for {spath.name}: {r.stderr.strip()}")
                effective_ko_dirs.append((sidx, spath.name, td, False))
                effective_dep_files.extend((sidx, p) for p in sorted(td.rglob("modules.dep")))
                effective_softdep_files.extend((sidx, p) for p in sorted(td.rglob("modules.softdep")))
            else:
                raise ParseError(f"Unknown ordered source kind: {kind!r}")

        for d in override_ko_dirs or []:
            sidx = next_src_idx
            next_src_idx += 1
            if not d.is_dir():
                raise ParseError(f"Missing --override-ko-dir directory: {d}")
            effective_ko_dirs.append((sidx, f"override:{d.name}", d, True))

        pool: dict[str, dict[str, Any]] = {}
        pool_src_idx: dict[str, int] = {}
        overridden_mods: set[str] = set()
        dup_ko_in_source: list[dict[str, str]] = []
        bad_elf: list[str] = []
        for sidx, src_label, d, is_ov in effective_ko_dirs:
            seen_in_src: dict[str, str] = {}
            for p in sorted(d.rglob("*.ko")):
                if p.is_symlink() or not p.is_file():
                    continue
                try:
                    info = parse_ko_elf(p.read_bytes(), p.name, parse_syms=check_elf_syms)
                except ParseError as exc:
                    bad_elf.append(str(exc))
                    continue
                rel_p = str(p.relative_to(d))
                if info["norm"] in seen_in_src:
                    dup_ko_in_source.append({
                        "source": src_label,
                        "module": info["norm"],
                        "prev": seen_in_src[info["norm"]],
                        "curr": rel_p,
                    })
                seen_in_src[info["norm"]] = rel_p
                info["source"] = src_label
                pool[info["norm"]] = info
                pool_src_idx[info["norm"]] = sidx
                if is_ov:
                    overridden_mods.add(info["norm"])

        dep_map: dict[str, set[str]] = defaultdict(set)
        for sidx, df in effective_dep_files:
            for u, ds in parse_modules_dep_file(df).items():
                if sidx is not None:
                    # Skip stale modules.dep entry from an earlier EROFS superseded by a later .ko source
                    if u in pool_src_idx and pool_src_idx[u] > sidx:
                        continue
                elif u in overridden_mods:
                    # Explicit --override-ko-dir replaces base modules.dep entry for the overridden module
                    continue
                dep_map[u].update(ds)

        softdep_list: list[tuple[str, str, str]] = []
        for sidx, sf in effective_softdep_files:
            for u, smode, tok in parse_modules_softdep_file(sf):
                if sidx is not None:
                    if u in pool_src_idx and pool_src_idx[u] > sidx:
                        continue
                elif u in overridden_mods:
                    continue
                softdep_list.append((u, smode, tok))

        # Build ELF __ksymtab single- and multi-provider symbol maps if requested.
        sym_deps: dict[str, set[str]] = defaultdict(set)
        multi_sym_reqs: dict[str, list[tuple[str, tuple[str, ...]]]] = defaultdict(list)
        if check_elf_syms and pool:
            sym_providers: dict[str, set[str]] = defaultdict(set)
            for nm, info in pool.items():
                for sym in info["exports"]:
                    sym_providers[sym].add(nm)
            for nm, info in pool.items():
                for sym in sorted(info["undefs"]):
                    provs = sym_providers.get(sym)
                    if not provs or nm in provs:
                        continue
                    if len(provs) == 1:
                        sym_deps[nm].add(next(iter(provs)))
                    else:
                        multi_sym_reqs[nm].append((sym, tuple(sorted(provs))))

        structural_errors: list[str] = []
        if not HARD_BLACKLIST.issubset(blacklist_src):
            missing_bl = sorted(HARD_BLACKLIST - blacklist_src)
            structural_errors.append(f"k_blacklist[] missing mandatory Type-C PD modules: {missing_bl}")

        wmap: dict[str, int] = {}
        seen_names: dict[str, int] = {}
        seen_kos: dict[str, int] = {}
        prev_wave = -1
        for idx, row in enumerate(stage2):
            w = row["wave"]
            mn = row["norm_name"]
            kf = row["norm_ko"]
            kf_raw = row["ko_file"]
            if not mn or not kf:
                structural_errors.append(f"Empty module/file identifier at k_stage2_mods[{idx}]")
            if "/" in kf_raw or not kf_raw.endswith(".ko") or len(kf_raw) <= 3 or kf_raw in (".", ".."):
                structural_errors.append(f"Invalid ko_file in k_stage2_mods[{idx}]: {kf_raw!r}")
            if w < prev_wave:
                structural_errors.append(f"Non-monotonic wave at {row['mod_name']} (W{w} < W{prev_wave})")
            prev_wave = w
            if mn != kf:
                structural_errors.append(f"mod_name/ko_file mismatch: {row['mod_name']!r} vs {row['ko_file']!r}")
            if mn in seen_names:
                structural_errors.append(f"Duplicate mod_name {mn!r} at waves W{seen_names[mn]} and W{w}")
            seen_names[mn] = w
            if kf in seen_kos:
                structural_errors.append(f"Duplicate ko_file {kf!r} at waves W{seen_kos[kf]} and W{w}")
            seen_kos[kf] = w
            if mn in HARD_BLACKLIST or kf in HARD_BLACKLIST:
                structural_errors.append(f"Hard-blacklisted module in k_stage2_mods[]: {row['mod_name']}")
            if mn == "xring_xhci_hcd" or kf == "xring_xhci_hcd":
                structural_errors.append("xring_xhci_hcd forbidden in k_stage2_mods[] (must stay in --late-otg)")
            if mn == "xhee2kvm" or kf == "xhee2kvm":
                structural_errors.append("xhee2kvm forbidden in k_stage2_mods[] (AUTOLOAD=0 on-demand only)")
            wmap[mn] = w
            wmap[kf] = w

        late_wmap: dict[str, int] = {}
        late_seen_names: dict[str, int] = {}
        late_seen_kos: dict[str, int] = {}
        late_prev_wave = -1
        for lidx, row in enumerate(late_otg):
            lw = row["wave"]
            mn = row["norm_name"]
            kf = row["norm_ko"]
            kf_raw = row["ko_file"]
            if not mn or not kf:
                structural_errors.append(f"Empty module/file identifier at k_late_otg_mods[{lidx}]")
            if "/" in kf_raw or not kf_raw.endswith(".ko") or len(kf_raw) <= 3 or kf_raw in (".", ".."):
                structural_errors.append(f"Invalid ko_file in k_late_otg_mods[{lidx}]: {kf_raw!r}")
            if lw < late_prev_wave:
                structural_errors.append(f"Non-monotonic wave in k_late_otg_mods[] at {row['mod_name']} (W{lw} < W{late_prev_wave})")
            late_prev_wave = lw
            if mn != kf:
                structural_errors.append(f"k_late_otg_mods[] mod_name/ko_file mismatch: {row['mod_name']!r} vs {row['ko_file']!r}")
            if mn in late_seen_names:
                structural_errors.append(f"Duplicate mod_name in k_late_otg_mods[]: {mn!r}")
            late_seen_names[mn] = lw
            if kf in late_seen_kos:
                structural_errors.append(f"Duplicate ko_file in k_late_otg_mods[]: {kf!r}")
            late_seen_kos[kf] = lw
            if mn in HARD_BLACKLIST or kf in HARD_BLACKLIST:
                structural_errors.append(f"Hard-blacklisted module in k_late_otg_mods[]: {row['mod_name']}")
            if mn == "xhee2kvm" or kf == "xhee2kvm":
                structural_errors.append("xhee2kvm forbidden in k_late_otg_mods[] (AUTOLOAD=0 on-demand only)")
            late_wmap[mn] = lw
            late_wmap[kf] = lw
        if "xring_xhci_hcd" not in late_wmap:
            structural_errors.append("xring_xhci_hcd missing from k_late_otg_mods[]")

        # USB gadget chain shared modules present in Stage-2 must not share a wave.
        usb_wave_seen: dict[int, str] = {}
        for um in USB_SHARED_MODULES:
            if um in wmap:
                uw = wmap[um]
                if uw in usb_wave_seen:
                    structural_errors.append(
                        f"USB shared modules same-wave race: {usb_wave_seen[uw]}(W{uw}) == {um}(W{uw})"
                    )
                usb_wave_seen[uw] = um

        if check_required_edges:
            for pre, post in REQUIRED_STAGE2_EDGES:
                if pre not in wmap or post not in wmap:
                    structural_errors.append(f"Missing required barrier module in edge {pre} -> {post}")
                elif wmap[pre] >= wmap[post]:
                    structural_errors.append(
                        f"Required barrier violation: {pre}(W{wmap[pre]}) >= {post}(W{wmap[post]})"
                    )

        # Build alias resolution table (supporting plain, platform:, i2c:, spi:, of:, crypto:, etc.).
        alias_map: dict[str, set[str]] = defaultdict(set)
        for k, v in DEFAULT_SOFTDEP_ALIASES.items():
            alias_map[k].add(v)
        for k, v in DEFAULT_DEP_ALIASES.items():
            alias_map[k].add(v)
        for nm, info in pool.items():
            if info["modinfo_name"] != nm:
                alias_map[info["modinfo_name"]].add(nm)
            for al in info["aliases"]:
                al_s = al.strip()
                if not al_s:
                    continue
                if ":" not in al_s:
                    alias_map[norm_mod(al_s)].add(nm)
                else:
                    pfx, rest = al_s.split(":", 1)
                    alias_map[f"{pfx}:{rest}"].add(nm)
                    alias_map[f"{pfx}:{rest.replace('-', '_')}"].add(nm)
                    if pfx in ("platform", "i2c", "spi"):
                        alias_map[norm_mod(rest)].add(nm)

        def _resolve(tok: str, is_soft: bool) -> list[str]:
            raw_t = tok.strip()
            if ":" in raw_t:
                pfx, rest = raw_t.split(":", 1)
                for key in (raw_t, f"{pfx}:{rest.replace('-', '_')}"):
                    if key in alias_map:
                        return sorted(alias_map[key])
                nt_rest = norm_mod(rest)
                if is_soft and nt_rest in DEFAULT_SOFTDEP_ALIASES:
                    nt_rest = DEFAULT_SOFTDEP_ALIASES[nt_rest]
                if nt_rest in DEFAULT_DEP_ALIASES:
                    nt_rest = DEFAULT_DEP_ALIASES[nt_rest]
                if nt_rest in wmap or nt_rest in pool or nt_rest in stage1_set:
                    return [nt_rest]
                if pfx in ("platform", "i2c", "spi") and nt_rest in alias_map:
                    return sorted(alias_map[nt_rest])
                return [raw_t]
            nt = norm_mod(raw_t)
            if is_soft and nt in DEFAULT_SOFTDEP_ALIASES:
                nt = DEFAULT_SOFTDEP_ALIASES[nt]
            if nt in DEFAULT_DEP_ALIASES:
                nt = DEFAULT_DEP_ALIASES[nt]
            if nt in wmap or nt in pool:
                return [nt]
            if nt in alias_map:
                return sorted(alias_map[nt])
            return [nt]

        hard_edges_all: set[tuple[str, str]] = set()
        hard_edge_origins: dict[tuple[str, str], set[str]] = defaultdict(set)
        soft_pre_edges_all: set[tuple[str, str]] = set()
        soft_pre_raw_tokens: dict[tuple[str, str], set[str]] = defaultdict(set)
        soft_post_pairs: dict[tuple[str, str], set[str]] = defaultdict(set)
        unresolved_soft_pre: list[dict[str, Any]] = []
        unloaded_pool_soft_pre: list[dict[str, Any]] = []

        for nm, info in sorted(pool.items()):
            for rd in info["depends"]:
                for p in _resolve(rd, False):
                    if p != nm:
                        hard_edges_all.add((p, nm))
                        hard_edge_origins[(p, nm)].add("modinfo.depends")
            for p in sorted(sym_deps.get(nm, ())):
                if p != nm:
                    hard_edges_all.add((p, nm))
                    hard_edge_origins[(p, nm)].add("elf.ksymtab")
            for tok in info["softdep_pre"]:
                cands = _resolve(tok, True)
                matched = False
                for p in cands:
                    if p == nm:
                        matched = True
                        continue
                    if p in wmap or p in stage1_set:
                        matched = True
                        soft_pre_edges_all.add((p, nm))
                        soft_pre_raw_tokens[(p, nm)].add(tok)
                    elif p in pool:
                        matched = True
                        if nm in wmap:
                            unloaded_pool_soft_pre.append({
                                "child": nm, "wave": wmap[nm], "parent": p, "token": tok, "origin": "modinfo.softdep"
                            })
                if not matched and nm in wmap:
                    unresolved_soft_pre.append({"child": nm, "wave": wmap[nm], "token": tok, "origin": "modinfo.softdep"})
            for tok in info["softdep_post"]:
                for post_m in _resolve(tok, True):
                    if post_m != nm and (post_m in wmap or post_m in pool or post_m in stage1_set):
                        soft_post_pairs[(nm, post_m)].add(tok)

        for u, ds in sorted(dep_map.items()):
            for rd in sorted(ds):
                for p in _resolve(rd, False):
                    if p != u:
                        hard_edges_all.add((p, u))
                        hard_edge_origins[(p, u)].add("modules.dep")

        for u, smode, tok in softdep_list:
            if smode == "pre":
                cands = _resolve(tok, True)
                matched = False
                for p in cands:
                    if p == u:
                        matched = True
                        continue
                    if p in wmap or p in stage1_set:
                        matched = True
                        soft_pre_edges_all.add((p, u))
                        soft_pre_raw_tokens[(p, u)].add(tok)
                    elif p in pool:
                        matched = True
                        if u in wmap:
                            unloaded_pool_soft_pre.append({
                                "child": u, "wave": wmap[u], "parent": p, "token": tok, "origin": "modules.softdep"
                            })
                if not matched and u in wmap:
                    unresolved_soft_pre.append({"child": u, "wave": wmap[u], "token": tok, "origin": "modules.softdep"})
            elif smode == "post":
                for post_m in _resolve(tok, True):
                    if post_m != u and (post_m in wmap or post_m in pool or post_m in stage1_set):
                        soft_post_pairs[(u, post_m)].add(tok)

        all_nodes = set(wmap.keys()) | set(pool.keys()) | {x for e in hard_edges_all | soft_pre_edges_all for x in e}
        hard_cycles = kahn_cycles(all_nodes, hard_edges_all)
        combined_cycles = kahn_cycles(all_nodes, hard_edges_all | soft_pre_edges_all)

        hard_inv_strict: list[dict[str, Any]] = []
        hard_same_strict: list[dict[str, Any]] = []
        missing_deps: list[dict[str, Any]] = []

        for p, c in sorted(hard_edges_all, key=lambda x: (wmap.get(x[1], -1), x[1], x[0])):
            if c in wmap:
                cw = wmap[c]
                origins = sorted(hard_edge_origins[(p, c)])
                if p not in wmap:
                    if p not in stage1_set:
                        missing_deps.append({"child": c, "child_wave": cw, "parent": p, "origins": origins, "table": "stage2"})
                    continue
                pw = wmap[p]
                if pw >= cw:
                    s1_ok, s1_detail = _stage1_order_info(stage1_tables, p, c)
                    rec = {
                        "child": c,
                        "child_wave": cw,
                        "parent": p,
                        "parent_wave": pw,
                        "kind": "inversion" if pw > cw else "same_wave",
                        "origins": origins,
                        "satisfied_by_stage1": s1_ok,
                        "stage1_detail": s1_detail,
                    }
                    if pw > cw:
                        hard_inv_strict.append(rec)
                    else:
                        hard_same_strict.append(rec)
            elif c in late_wmap:
                cw = late_wmap[c]
                origins = sorted(hard_edge_origins[(p, c)])
                if p in wmap or p in stage1_set:
                    continue
                if p not in late_wmap:
                    missing_deps.append({"child": c, "child_wave": cw, "parent": p, "origins": origins, "table": "late_otg"})
                elif late_wmap[p] >= cw:
                    pw = late_wmap[p]
                    rec = {
                        "child": c,
                        "child_wave": cw,
                        "parent": p,
                        "parent_wave": pw,
                        "kind": "inversion" if pw > cw else "same_wave",
                        "origins": origins,
                        "table": "late_otg",
                        "satisfied_by_stage1": False,
                        "stage1_detail": None,
                    }
                    if pw > cw:
                        hard_inv_strict.append(rec)
                    else:
                        hard_same_strict.append(rec)

        # Multi-provider ELF __ksymtab check: fail when NO provider precedes child in Stage-2 or Stage-1.
        if check_elf_syms and multi_sym_reqs:
            seen_multi_pair: set[tuple[str, tuple[str, ...]]] = set()
            for c, reqs in sorted(multi_sym_reqs.items()):
                if c not in wmap:
                    continue
                cw = wmap[c]
                for sym, provs in reqs:
                    if any((p in wmap and wmap[p] < cw) or (p not in wmap and p in stage1_set) for p in provs):
                        continue
                    in_s2 = [p for p in provs if p in wmap]
                    if not in_s2:
                        continue
                    key = (c, tuple(in_s2))
                    if key in seen_multi_pair:
                        continue
                    seen_multi_pair.add(key)
                    min_pw = min(wmap[p] for p in in_s2)
                    s1_any_ok = False
                    s1_any_detail = None
                    for p in in_s2:
                        ok, det = _stage1_order_info(stage1_tables, p, c)
                        if ok:
                            s1_any_ok = True
                            s1_any_detail = det
                            break
                    rec = {
                        "child": c,
                        "child_wave": cw,
                        "parent": "|".join(in_s2),
                        "parent_wave": min_pw,
                        "kind": "inversion" if min_pw > cw else "same_wave",
                        "origins": [f"elf.ksymtab.multi:{sym}"],
                        "satisfied_by_stage1": s1_any_ok,
                        "stage1_detail": s1_any_detail,
                    }
                    if min_pw > cw:
                        hard_inv_strict.append(rec)
                    else:
                        hard_same_strict.append(rec)

        soft_pre_strict: list[dict[str, Any]] = []
        for p, c in sorted(soft_pre_edges_all, key=lambda x: (wmap.get(x[1], -1), x[1], x[0])):
            if c not in wmap or p not in wmap:
                continue
            cw = wmap[c]
            pw = wmap[p]
            if pw >= cw:
                s1_ok, s1_detail = _stage1_order_info(stage1_tables, p, c)
                soft_pre_strict.append({
                    "child": c,
                    "child_wave": cw,
                    "parent": p,
                    "parent_wave": pw,
                    "kind": "inversion" if pw > cw else "same_wave",
                    "raw_tokens": sorted(soft_pre_raw_tokens[(p, c)]),
                    "satisfied_by_stage1": s1_ok,
                    "stage1_detail": s1_detail,
                })

        soft_post_findings: list[dict[str, Any]] = []
        for first, post_m in sorted(soft_post_pairs, key=lambda x: (wmap.get(x[0], -1), x[0], x[1])):
            if first not in wmap or post_m not in wmap:
                continue
            fw = wmap[first]
            pw = wmap[post_m]
            if pw <= fw:
                s1_ok, s1_detail = _stage1_order_info(stage1_tables, first, post_m)
                soft_post_findings.append({
                    "first": first,
                    "first_wave": fw,
                    "post": post_m,
                    "post_wave": pw,
                    "kind": "inversion" if pw < fw else "same_wave",
                    "raw_tokens": sorted(soft_post_pairs[(first, post_m)]),
                    "conflicts_with_hard_dep": (post_m, first) in hard_edges_all,
                    "satisfied_by_stage1": s1_ok,
                    "stage1_detail": s1_detail,
                })

        stage1_hard_inv: list[dict[str, Any]] = []
        if stage1_tables and hard_edges_all:
            s1_pos: dict[str, tuple[int, str]] = {}
            s1_idx = 0
            for key in _stage1_ordered_keys(stage1_tables):
                for m in stage1_tables.get(key, []):
                    if m not in s1_pos:
                        s1_pos[m] = (s1_idx, key)
                        s1_idx += 1
            for p, c in sorted(hard_edges_all):
                if c in s1_pos and p in s1_pos:
                    p_idx, p_tbl = s1_pos[p]
                    c_idx, c_tbl = s1_pos[c]
                    if p_idx > c_idx:
                        stage1_hard_inv.append({
                            "child": c,
                            "child_table": c_tbl,
                            "child_seq_idx": c_idx,
                            "parent": p,
                            "parent_table": p_tbl,
                            "parent_seq_idx": p_idx,
                            "origins": sorted(hard_edge_origins[(p, c)]),
                        })

        hard_inv_runtime = [x for x in hard_inv_strict if not x["satisfied_by_stage1"]]
        hard_same_runtime = [x for x in hard_same_strict if not x["satisfied_by_stage1"]]
        soft_pre_runtime = [x for x in soft_pre_strict if not x["satisfied_by_stage1"]]

        active_hard_inv = hard_inv_strict if mode == "strict" else hard_inv_runtime
        active_hard_same = hard_same_strict if mode == "strict" else hard_same_runtime
        active_soft_pre = soft_pre_strict if mode == "strict" else soft_pre_runtime
        active_missing = missing_deps if check_missing_deps else []
        active_soft_post = []
        if strict_softdep_post:
            active_soft_post = [
                x for x in soft_post_findings
                if not x["conflicts_with_hard_dep"] and (mode == "strict" or not x["satisfied_by_stage1"])
            ]

        passed = (
            not bad_elf
            and not structural_errors
            and not hard_cycles
            and not combined_cycles
            and not active_hard_inv
            and not active_hard_same
            and not active_soft_pre
            and not active_missing
            and not active_soft_post
            and not stage1_hard_inv
        )

        # Deduplicate unresolved and unloaded-in-pool softdep pre reports.
        uniq_unres = sorted(
            {(x["child"], x["wave"], x["token"], x["origin"]) for x in unresolved_soft_pre}
        )
        uniq_unloaded = sorted(
            {(x["child"], x["wave"], x["parent"], x["token"], x["origin"]) for x in unloaded_pool_soft_pre}
        )
        return {
            "pass": passed,
            "mode": mode,
            "stage2_count": len(stage2),
            "late_otg_count": len(late_otg),
            "mod10s_first_wave": parsed["mod10s_first_wave"],
            "pool_size": len(pool),
            "stage1_preloaded_count": len(stage1_set),
            "hard_edges_checked": len(hard_edges_all),
            "soft_pre_edges_checked": len(soft_pre_edges_all),
            "bad_elf_files": bad_elf,
            "structural_errors": structural_errors,
            "duplicate_ko_in_source": dup_ko_in_source,
            "hard_cycles": hard_cycles,
            "combined_cycles": combined_cycles,
            "missing_deps": missing_deps,
            "stage1_hard_inversions": stage1_hard_inv,
            "hard_inversions_strict": hard_inv_strict,
            "hard_inversions_runtime": hard_inv_runtime,
            "hard_same_wave_strict": hard_same_strict,
            "hard_same_wave_runtime": hard_same_runtime,
            "soft_pre_violations_strict": soft_pre_strict,
            "soft_pre_violations_runtime": soft_pre_runtime,
            "soft_post_findings": soft_post_findings,
            "active_soft_post_violations": active_soft_post,
            "unloaded_pool_soft_pre": [
                {"child": c, "wave": w, "parent": p, "token": t, "origin": o}
                for c, w, p, t, o in uniq_unloaded
            ],
            "unresolved_soft_pre_tokens": [
                {"child": c, "wave": w, "token": t, "origin": o} for c, w, t, o in uniq_unres
            ],
        }
    finally:
        for td in scratch_dirs:
            if td.exists():
                shutil.rmtree(td)


class _OrderedSourceAction(argparse.Action):
    def __init__(self, option_strings, dest, source_kind: str, **kwargs):
        self.source_kind = source_kind
        super().__init__(option_strings, dest, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        cur = getattr(namespace, self.dest, None)
        if cur is None:
            cur = []
            setattr(namespace, self.dest, cur)
        cur.append((self.source_kind, Path(values)))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline DAG & softdep gate for dijun_kmod_loader.c")
    ap.add_argument("--kmod-c", type=Path, default=DEFAULT_KMOD_C)
    ap.add_argument("--ko-dir", dest="ordered_sources", action=_OrderedSourceAction, source_kind="ko_dir", default=[])
    ap.add_argument("--override-ko-dir", type=Path, action="append", default=[])
    ap.add_argument("--erofs-img", dest="ordered_sources", action=_OrderedSourceAction, source_kind="erofs_img", default=[])
    ap.add_argument("--modules-dep", type=Path, action="append", default=[])
    ap.add_argument("--modules-softdep", type=Path, action="append", default=[])
    ap.add_argument("--stage1-vb-src", type=Path, default=None)
    ap.add_argument("--mode", choices=("strict", "runtime"), default="strict")
    ap.add_argument("--check-elf-syms", action="store_true")
    ap.add_argument("--no-missing-dep-check", action="store_true")
    ap.add_argument("--skip-required-edges", action="store_true")
    ap.add_argument("--strict-softdep-post", action="store_true")
    ap.add_argument("--fsck-erofs", type=Path, default=None)
    ap.add_argument("--tmp-dir", type=Path, default=None)
    ap.add_argument("--allow-ram-tmp", action="store_true")
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args(argv)

    try:
        rep = run_audit(
            kmod_c=args.kmod_c,
            ordered_sources=args.ordered_sources,
            override_ko_dirs=args.override_ko_dir,
            dep_files=args.modules_dep,
            softdep_files=args.modules_softdep,
            stage1_vb_src=args.stage1_vb_src,
            mode=args.mode,
            check_elf_syms=args.check_elf_syms,
            check_missing_deps=not args.no_missing_dep_check,
            check_required_edges=not args.skip_required_edges,
            strict_softdep_post=args.strict_softdep_post,
            fsck_erofs=args.fsck_erofs,
            tmp_dir=args.tmp_dir,
            allow_ram_tmp=args.allow_ram_tmp,
        )
    except ParseError as exc:
        print(f"KMOD_DAG_GATE=FAIL parse_error={exc}", file=sys.stderr)
        return 2

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")

    status = "PASS" if rep["pass"] else "FAIL"
    print(
        f"KMOD_DAG_GATE={status} mode={rep['mode']} stage2={rep['stage2_count']} "
        f"pool={rep['pool_size']} s1={rep['stage1_preloaded_count']} "
        f"struct_err={len(rep['structural_errors'])} bad_elf={len(rep['bad_elf_files'])} "
        f"s1_inv={len(rep['stage1_hard_inversions'])} "
        f"hard_inv={len(rep['hard_inversions_strict'])}/{len(rep['hard_inversions_runtime'])} "
        f"hard_same={len(rep['hard_same_wave_strict'])}/{len(rep['hard_same_wave_runtime'])} "
        f"soft_pre={len(rep['soft_pre_violations_strict'])}/{len(rep['soft_pre_violations_runtime'])} "
        f"cycles={len(rep['hard_cycles'])}/{len(rep['combined_cycles'])} "
        f"missing={len(rep['missing_deps'])} soft_post_notes={len(rep['soft_post_findings'])}"
    )
    if not rep["pass"]:
        suffix = "strict" if rep["mode"] == "strict" else "runtime"
        err_keys = [
            "bad_elf_files",
            "structural_errors",
            "stage1_hard_inversions",
            "hard_cycles",
            "combined_cycles",
            f"hard_inversions_{suffix}",
            f"hard_same_wave_{suffix}",
            f"soft_pre_violations_{suffix}",
            "active_soft_post_violations",
        ]
        if not args.no_missing_dep_check:
            err_keys.append("missing_deps")
        for key in err_keys:
            for item in rep[key]:
                print(f"  [{key}] {item}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
