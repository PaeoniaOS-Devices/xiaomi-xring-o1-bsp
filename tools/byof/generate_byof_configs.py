#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""BYOF (Bring-Your-Own-Files) local config generator for xiaomi-xring-o1-bsp.

Generates vendor-specific calibration XML, display backlight calibration C
header, NXP SN220U NFC RF C header, and patched game-scheduler XML locally
from files extracted from the user's own device (never committed to public
repositories). Contains zero embedded OEM LUT arrays.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import shutil
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.dont_write_bytecode = True

_KV_BRACE_RX = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=\s*\{(.*?)\}\s*$", re.S)
_KV_SCALAR_RX = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=\s*([^\r\n#]+)")
_HEX_BYTE_RX = re.compile(r"^(?:0[xX])?([0-9A-Fa-f]{1,2})$")
_RF_BLK_RX = re.compile(r"^NXP_RF_CONF_BLK_(\d+)$")

_ORDERED_SINGLE_KEYS = (
    "NXP_ACT_PROP_EXTN",
    "NXP_PROP_RESET_EMVCO_CMD",
    "NXP_CORE_CONF_EXTN",
    "NXP_CORE_CONF",
)

_MAX_NCI_BLOB_BYTES = 65535


class ByofError(ValueError):
    """Raised on malformed local input files or failed invariant checks."""


def _read_utf8(path: Path, label: str) -> str:
    if not path.is_file():
        raise ByofError(f"Missing {label} file: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ByofError(f"Cannot read {label} file {path}: {exc}") from exc


def _write_utf8(path: Path, content: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise ByofError(f"Cannot write output file {path}: {exc}") from exc


def _strip_conf_comments(text: str) -> str:
    lines: list[str] = []
    for raw in text.splitlines():
        s = raw.lstrip()
        if s.startswith("#"):
            continue
        lines.append(raw.split("#", 1)[0])
    return "\n".join(lines)


def _parse_hex_blob(key: str, inner: str) -> list[int]:
    tokens = [tok.strip() for tok in re.split(r"[\s,:]+", inner.strip()) if tok.strip()]
    if not tokens:
        raise ByofError(f"{key}: empty byte array")
    if len(tokens) > _MAX_NCI_BLOB_BYTES:
        raise ByofError(f"{key}: byte array length {len(tokens)} exceeds uint16_t max {_MAX_NCI_BLOB_BYTES}")
    out: list[int] = []
    for tok in tokens:
        m = _HEX_BYTE_RX.match(tok)
        if not m:
            raise ByofError(f"{key}: invalid hex byte token {tok!r}")
        out.append(int(m.group(1), 16))
    if len(out) >= 3 and out[0] in (0x20, 0x2F) and out[2] != len(out) - 3:
        raise ByofError(
            f"{key}: NCI payload length mismatch (header={out[2]}, actual={len(out) - 3})"
        )
    return out


def _parse_int_value(key: str, raw: str) -> int:
    s = raw.strip().strip('"').strip("'")
    try:
        v = int(s, 0)
    except ValueError as exc:
        raise ByofError(f"{key}: invalid integer value {raw!r}") from exc
    if not (0 <= v <= 0xFF):
        raise ByofError(f"{key}: byte value out of range: {v}")
    return v


def parse_nfc_conf(text: str) -> tuple[dict[str, list[int]], dict[str, int]]:
    """Parse brace-delimited NCI byte blobs and scalar clock keys from NXP .conf."""
    cleaned = _strip_conf_comments(text)
    blobs: dict[str, list[int]] = {}
    scalars: dict[str, int] = {}
    i = 0
    n = len(cleaned)
    while i < n:
        while i < n and cleaned[i].isspace():
            i += 1
        if i >= n:
            break
        nl = cleaned.find("\n", i)
        line_end = n if nl < 0 else nl
        line = cleaned[i:line_end]
        if "=" in line and "{" in line:
            brace_open = cleaned.find("{", i)
            brace_close = cleaned.find("}", brace_open + 1)
            if brace_close < 0:
                raise ByofError("Unclosed '{' in NFC configuration")
            stmt = cleaned[i:brace_close + 1]
            m = _KV_BRACE_RX.match(stmt)
            if m:
                key, body = m.group(1), m.group(2)
                if key in _ORDERED_SINGLE_KEYS or _RF_BLK_RX.match(key):
                    blobs[key] = _parse_hex_blob(key, body)
            i = brace_close + 1
            continue
        m_sc = _KV_SCALAR_RX.match(line)
        if m_sc:
            k, v = m_sc.group(1), m_sc.group(2)
            if k in ("NXP_SYS_CLK_SRC_SEL", "NXP_SYS_CLK_FREQ_SEL"):
                scalars[k] = _parse_int_value(k, v)
        i = line_end + 1
    return blobs, scalars


def _fmt_c_array(name: str, data: list[int]) -> str:
    if len(data) > _MAX_NCI_BLOB_BYTES:
        raise ByofError(f"{name}: length {len(data)} exceeds uint16_t max {_MAX_NCI_BLOB_BYTES}")
    elems = ", ".join(f"0x{b:02X}U" for b in data)
    return f"static const uint8_t kSn220u_{name}[{len(data)}] = {{ {elems} }};"


def generate_nfc_header(
    nxp_conf: Path,
    rf_conf: Path | None,
    out_header: Path,
    *,
    nci_conf: Path | None = None,
    out_conf_dir: Path | None = None,
) -> dict[str, object]:
    """Generate dijun_sn220u_rf_cfg.h locally from user-supplied NXP conf files."""
    blobs, scalars = parse_nfc_conf(_read_utf8(nxp_conf, "--nxp-conf"))
    if rf_conf is not None:
        rf_blobs, rf_scalars = parse_nfc_conf(_read_utf8(rf_conf, "--rf-conf"))
        blobs.update(rf_blobs)
        scalars.update(rf_scalars)

    rf_keys = sorted(
        (k for k in blobs if _RF_BLK_RX.match(k)),
        key=lambda k: int(_RF_BLK_RX.match(k).group(1)),  # type: ignore[union-attr]
    )
    if "NXP_ACT_PROP_EXTN" not in blobs:
        raise ByofError("Missing required NXP_ACT_PROP_EXTN entry")
    if not rf_keys:
        raise ByofError("Missing required NXP_RF_CONF_BLK_* entries")

    clk_src = scalars.get("NXP_SYS_CLK_SRC_SEL", 0x02)
    clk_freq = scalars.get("NXP_SYS_CLK_FREQ_SEL", 0x05)
    pll_cmd = [
        0x20, 0x02, 0x09, 0x02,
        0xA0, 0x02, 0x01, clk_src,
        0xA0, 0x03, 0x01, clk_freq,
    ]

    ordered: list[tuple[str, list[int]]] = [("NXP_ACT_PROP_EXTN", blobs["NXP_ACT_PROP_EXTN"])]
    ordered.append(("NXP_SYS_CLK_PLL_38P4MHZ", pll_cmd))
    for k in ("NXP_PROP_RESET_EMVCO_CMD", "NXP_CORE_CONF_EXTN", "NXP_CORE_CONF"):
        if k in blobs:
            ordered.append((k, blobs[k]))
    for k in rf_keys:
        ordered.append((k, blobs[k]))

    lines = [
        "/* SPDX-License-Identifier: LicenseRef-User-BYOF-Local */",
        "/*",
        " * Locally generated BYOF header from user-supplied device NFC configs.",
        " * Generated by tools/byof/generate_byof_configs.py (Apache-2.0).",
        " * Do NOT commit this generated file to public repositories.",
        " */",
        "#ifndef DIJUN_SN220U_RF_CFG_H",
        "#define DIJUN_SN220U_RF_CFG_H",
        "",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        f"#define DIJUN_SN220U_CLK_SRC_PLL       0x{clk_src:02X}U",
        f"#define DIJUN_SN220U_CLK_FREQ_38P4MHZ  0x{clk_freq:02X}U",
        "",
        "#ifndef DIJUN_SN220U_NCI_BLOB_DEFINED",
        "#define DIJUN_SN220U_NCI_BLOB_DEFINED",
        "struct dijun_sn220u_nci_blob {",
        "    const char *name;",
        "    const uint8_t *bytes;",
        "    uint16_t len;",
        "};",
        "#endif",
        "",
    ]
    for name, data in ordered:
        lines.append(_fmt_c_array(name, data))
    lines.append("")
    lines.append(f"static const struct dijun_sn220u_nci_blob kDijunSn220uPostInitCmds[{len(ordered)}] = {{")
    for name, data in ordered:
        lines.append(f'    {{ "{name}", kSn220u_{name}, {len(data)}U }},')
    lines.append("};")
    lines.append("")
    lines.append(
        "#define DIJUN_SN220U_POST_INIT_CMD_COUNT "
        "(sizeof(kDijunSn220uPostInitCmds) / sizeof(kDijunSn220uPostInitCmds[0]))"
    )
    lines.append("")
    lines.extend([
        "#ifndef DIJUN_NCI_SN110_GUARD_DEFINED",
        "#define DIJUN_NCI_SN110_GUARD_DEFINED",
        "static inline int dijun_nci_is_kirin_sn110_rf_cfg(const uint8_t *buf, uint32_t len)",
        "{",
        "    if (!buf || len < 10U || buf[0] != 0x20U || buf[1] != 0x02U) {",
        "        return 0;",
        "    }",
        "    for (uint32_t i = 4U; i + 5U < len; ++i) {",
        "        if (buf[i] == 0xA0U && buf[i + 1U] == 0x0DU && buf[i + 2U] == 0x06U &&",
        "            buf[i + 3U] == 0x8EU && buf[i + 4U] == 0x23U && buf[i + 5U] == 0x35U) {",
        "            return 1;",
        "        }",
        "        if (buf[i] == 0xA2U &&",
        "            ((buf[i + 1U] == 0x8DU && buf[i + 2U] == 0x04U) ||",
        "             (buf[i + 1U] == 0x6AU && buf[i + 2U] == 0x5AU))) {",
        "            return 1;",
        "        }",
        "    }",
        "    return 0;",
        "}",
        "#endif",
        "",
        "#endif /* DIJUN_SN220U_RF_CFG_H */",
        "",
    ])

    _write_utf8(out_header, "\n".join(lines))

    staged: dict[str, str] = {}
    if out_conf_dir is not None:
        try:
            out_conf_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ByofError(f"Cannot create --out-conf-dir {out_conf_dir}: {exc}") from exc
        for src_p, dst_name in ((nxp_conf, "libnfc-nxp.conf"), (nci_conf, "libnfc-nci.conf")):
            if src_p is None:
                continue
            if not src_p.is_file():
                raise ByofError(f"Missing conf file for staging: {src_p}")
            dst_p = out_conf_dir / dst_name
            try:
                if src_p.resolve() == dst_p.resolve():
                    raise ByofError(f"Refusing to copy file onto itself: {src_p}")
                shutil.copyfile(src_p, dst_p)
                staged[dst_name] = hashlib.sha256(dst_p.read_bytes()).hexdigest()
            except (OSError, shutil.SameFileError) as exc:
                raise ByofError(f"Failed staging {src_p} -> {dst_p}: {exc}") from exc

    return {
        "header": out_header.name,
        "cmd_count": len(ordered),
        "rf_blocks": len(rf_keys),
        "total_bytes": sum(len(d) for _, d in ordered),
        "clk_src": clk_src,
        "clk_freq": clk_freq,
        "staged_confs": staged,
    }


def _to_finite_nonneg_float(raw: object, field: str) -> float:
    if isinstance(raw, bool):
        raise ByofError(f"{field}: boolean value is not valid")
    try:
        val = float(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ByofError(f"{field}: invalid numeric value {raw!r}") from exc
    if not math.isfinite(val) or val < 0.0:
        raise ByofError(f"{field}: value must be finite and non-negative, got {raw!r}")
    return val


def _to_nonneg_int(raw: object, field: str) -> int:
    if isinstance(raw, bool):
        raise ByofError(f"{field}: boolean value is not valid")
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, float):
        if not math.isfinite(raw) or not raw.is_integer():
            raise ByofError(f"{field}: DBV value must be a finite integer, got {raw!r}")
        val = int(raw)
    elif isinstance(raw, str):
        try:
            fval = float(raw.strip())
        except ValueError as exc:
            raise ByofError(f"{field}: invalid integer string {raw!r}") from exc
        if not math.isfinite(fval) or not fval.is_integer():
            raise ByofError(f"{field}: DBV value must be a finite integer, got {raw!r}")
        val = int(fval)
    else:
        raise ByofError(f"{field}: invalid integer type {type(raw).__name__}")
    if val < 0:
        raise ByofError(f"{field}: DBV value must be non-negative, got {val}")
    return val


def _extract_panel_points(raw: object) -> list[tuple[float, int]]:
    pts: list[tuple[float, int]] = []
    if isinstance(raw, dict):
        if "points" in raw and isinstance(raw["points"], list):
            for idx, item in enumerate(raw["points"]):
                if not isinstance(item, (list, tuple)) or len(item) != 2:
                    raise ByofError(f"points[{idx}]: expected [nit, dbv] pair")
                nit = _to_finite_nonneg_float(item[0], f"points[{idx}].nit")
                dbv = _to_nonneg_int(item[1], f"points[{idx}].dbv")
                pts.append((nit, dbv))
        elif "cal_points" in raw and isinstance(raw["cal_points"], list):
            raw = raw["cal_points"]
        else:
            for k in ("brightness", "lut", "curve", "data", "panel_bl"):
                if isinstance(raw.get(k), list):
                    raw = raw[k]
                    break
    if not pts and isinstance(raw, list):
        for idx, item in enumerate(raw):
            if isinstance(item, (list, tuple)) and len(item) == 2:
                nit = _to_finite_nonneg_float(item[0], f"points[{idx}].nit")
                dbv = _to_nonneg_int(item[1], f"points[{idx}].dbv")
                pts.append((nit, dbv))
                continue
            if not isinstance(item, dict):
                raise ByofError(f"item[{idx}]: expected object or [nit, dbv] pair")
            nit_v = item.get("TargetNit", item.get("nit", item.get("Nit")))
            dbv_v = item.get("PanelBrCl", item.get("dbv", item.get("DBV")))
            if nit_v is not None and dbv_v is not None:
                nit = _to_finite_nonneg_float(nit_v, f"item[{idx}].nit")
                dbv = _to_nonneg_int(dbv_v, f"item[{idx}].dbv")
                pts.append((nit, dbv))
    if len(pts) < 2:
        raise ByofError("Panel JSON must contain at least 2 finite (nit, dbv) calibration points")
    for idx in range(1, len(pts)):
        if pts[idx][0] < pts[idx - 1][0] or pts[idx][1] < pts[idx - 1][1]:
            raise ByofError(f"Calibration points must be monotonically non-decreasing at index {idx}")
    if pts[-1][0] <= pts[0][0] or pts[-1][1] <= pts[0][1]:
        raise ByofError("Calibration points must span a positive range in both nit and dbv")
    return pts


def _load_panel_json(panel_json: Path) -> list[tuple[float, int]]:
    text = _read_utf8(panel_json, "--panel-json")
    try:
        raw_obj = json.loads(
            text,
            parse_constant=lambda c: (_ for _ in ()).throw(ByofError(f"Non-finite JSON constant rejected: {c}")),
        )
    except json.JSONDecodeError as exc:
        raise ByofError(f"Malformed JSON in {panel_json}: {exc}") from exc
    return _extract_panel_points(raw_obj)


def _validate_display_params(
    min_dbv: int,
    norm_max_dbv: int,
    hbm_min_dbv: int,
    peak_dbv: int,
    min_nit: float,
    peak_nit: float,
    gamma: float,
) -> None:
    if not (0 < min_dbv < norm_max_dbv < hbm_min_dbv < peak_dbv):
        raise ByofError("DBV bounds must satisfy 0 < min_dbv < norm_max_dbv < hbm_min_dbv < peak_dbv")
    if not (math.isfinite(min_nit) and math.isfinite(peak_nit) and math.isfinite(gamma)):
        raise ByofError("min_nit, peak_nit, and gamma must be finite numbers")
    if not (0.0 < min_nit < peak_nit):
        raise ByofError("Nit bounds must satisfy 0 < min_nit < peak_nit")
    if gamma <= 0.0:
        raise ByofError("gamma must be strictly positive")


def _interp_y(xs: list[float], ys: list[float], x: float) -> float:
    if x <= xs[0]:
        return ys[0]
    if x >= xs[-1]:
        return ys[-1]
    lo = 0
    hi = len(xs) - 1
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if xs[mid] <= x:
            lo = mid
        else:
            hi = mid
    span = xs[hi] - xs[lo]
    if span <= 0.0:
        return ys[hi]
    t = (x - xs[lo]) / span
    return ys[lo] + t * (ys[hi] - ys[lo])


def _build_synthetic_points(
    min_dbv: int,
    norm_max_dbv: int,
    hbm_min_dbv: int,
    peak_dbv: int,
    min_nit: float,
    peak_nit: float,
    gamma: float,
) -> list[tuple[float, int]]:
    """Build a purely mathematical curve with zero embedded OEM table values."""
    norm_frac = (norm_max_dbv - min_dbv) / float(peak_dbv - min_dbv)
    norm_max_nit = min_nit + (peak_nit - min_nit) * (0.20 + 0.15 * norm_frac)
    if norm_max_nit <= min_nit:
        norm_max_nit = min_nit + (peak_nit - min_nit) * 0.25
    hbm_step_nit = max(0.05, (peak_nit - norm_max_nit) * 0.0005)
    hbm_min_nit = min(peak_nit - 0.1, norm_max_nit + hbm_step_nit)

    pts: list[tuple[float, int]] = [(0.0, 0), (round(min_nit, 4), min_dbv)]
    for step in range(1, 29):
        frac = step / 29.0
        dbv = int(round(min_dbv + (norm_max_dbv - min_dbv) * (frac ** max(1.0, min(gamma, 3.0)))))
        nit = round(min_nit + (norm_max_nit - min_nit) * (frac ** max(1.0, min(gamma, 3.0))), 4)
        if dbv > pts[-1][1] and nit > pts[-1][0]:
            pts.append((nit, dbv))
    if norm_max_dbv > pts[-1][1] and round(norm_max_nit, 4) > pts[-1][0]:
        pts.append((round(norm_max_nit, 4), norm_max_dbv))
    if hbm_min_dbv > pts[-1][1] and round(hbm_min_nit, 4) > pts[-1][0]:
        pts.append((round(hbm_min_nit, 4), hbm_min_dbv))
    for step in range(1, 12):
        frac = step / 12.0
        dbv = int(round(hbm_min_dbv + (peak_dbv - hbm_min_dbv) * frac))
        nit = round(hbm_min_nit + (peak_nit - hbm_min_nit) * frac, 4)
        if dbv > pts[-1][1] and nit > pts[-1][0]:
            pts.append((nit, dbv))
    if pts[-1][1] < peak_dbv:
        pts.append((round(peak_nit, 4), peak_dbv))
    return pts


def _build_generic_stat_range(count: int = 50, max_lux: float = 34000.0) -> list[float]:
    """Generate a purely mathematical log-spaced lux range (zero OEM constants)."""
    out: list[float] = [0.0]
    log_max = math.log10(max_lux)
    for k in range(1, count):
        val = round(10.0 ** (log_max * (k / float(count - 1))), 1)
        if val < out[-1]:
            val = out[-1]
        out.append(val)
    return out


def _build_suphdr_level_and_nit(
    pts: list[tuple[float, int]],
    min_dbv: int,
    norm_max_dbv: int,
    peak_dbv: int,
    min_nit: float,
    peak_nit: float,
) -> tuple[list[int], list[float]]:
    """Generate a strictly monotonic 24-point LEVEL_LUT and NIT_LUT from active curve."""
    norm_split = 57800
    max_level = 65534
    levels: list[int] = [0, 1]
    for step in range(1, 19):
        lv = int(round(1 + (norm_split - 1) * (step / 19.0)))
        if lv <= levels[-1]:
            lv = levels[-1] + 1
        if lv >= norm_split:
            lv = norm_split - 1
        levels.append(lv)
    levels.append(norm_split)
    for step in range(1, 3):
        lv = int(round(norm_split + (max_level - norm_split) * (step / 3.0)))
        if lv <= levels[-1]:
            lv = levels[-1] + 1
        levels.append(lv)
    levels.append(max_level)

    dbvs = [float(d) for _, d in pts]
    nits = [float(n) for n, _ in pts]
    norm_max_nit = max(min_nit, min(peak_nit, _interp_y(dbvs, nits, float(norm_max_dbv))))

    nit_vals: list[float] = [0.0]
    for lv in levels[1:]:
        if lv <= 1:
            nv = min_nit
        elif lv <= norm_split:
            frac = (lv - 1) / float(norm_split - 1)
            nv = min_nit + (norm_max_nit - min_nit) * frac
        else:
            frac = (lv - norm_split) / float(max_level - norm_split)
            nv = norm_max_nit + (peak_nit - norm_max_nit) * frac
        nv_r = round(nv, 2)
        if nv_r < nit_vals[-1]:
            nv_r = nit_vals[-1]
        nit_vals.append(nv_r)
    return levels, nit_vals


def _format_lut_csv(vals: list[int], per_line: int = 10, indent: str = "\t\t\t\t") -> str:
    rows: list[str] = []
    for i in range(0, len(vals), per_line):
        chunk = ",".join(str(v) for v in vals[i:i + per_line])
        suffix = "," if i + per_line < len(vals) else ""
        rows.append(f"{indent}{chunk}{suffix}")
    return "\n".join(rows)


def _format_float_csv(vals: list[float], fmt: str = ".2f", per_line: int = 10, indent: str = "\t\t\t\t") -> str:
    rows: list[str] = []
    for i in range(0, len(vals), per_line):
        chunk = ",".join(f"{v:{fmt}}" for v in vals[i:i + per_line])
        suffix = "," if i + per_line < len(vals) else ""
        rows.append(f"{indent}{chunk}{suffix}")
    return "\n".join(rows)


def _build_65535_dbv_lut(
    min_dbv: int,
    norm_max_dbv: int,
    hbm_min_dbv: int,
    peak_dbv: int,
    gamma: float,
) -> list[int]:
    total = 65535
    norm_split = 57800
    hbm_start = 57801
    lut = [0] * total
    lut[0] = 0
    lut[1] = min_dbv
    for i in range(2, norm_split):
        t = (i - 1) / float(norm_split - 1)
        lut[i] = int(round(min_dbv + (norm_max_dbv - min_dbv) * (t ** gamma)))
    lut[norm_split] = norm_max_dbv
    lut[hbm_start] = hbm_min_dbv
    for i in range(hbm_start + 1, total - 1):
        t = (i - hbm_start) / float((total - 1) - hbm_start)
        lut[i] = int(round(hbm_min_dbv + (peak_dbv - hbm_min_dbv) * t))
    lut[total - 1] = peak_dbv
    for i in range(1, total):
        if lut[i] < lut[i - 1]:
            lut[i] = lut[i - 1]
    return lut


def _build_65535_dbv_lut_from_points(
    pts: list[tuple[float, int]],
    min_dbv: int,
    norm_max_dbv: int,
    hbm_min_dbv: int,
    peak_dbv: int,
) -> list[int]:
    """Interpolate 65535-entry to_dbv_lut directly from user-supplied (nit, dbv) points."""
    dbvs = [float(d) for _, d in pts]
    nits = [float(n) for n, _ in pts]
    min_nit = _interp_y(dbvs, nits, float(min_dbv))
    norm_max_nit = _interp_y(dbvs, nits, float(norm_max_dbv))
    hbm_min_nit = _interp_y(dbvs, nits, float(hbm_min_dbv))
    peak_nit = _interp_y(dbvs, nits, float(peak_dbv))

    total = 65535
    norm_split = 57800
    hbm_start = 57801
    lut = [0] * total
    lut[0] = 0
    lut[1] = min_dbv
    for i in range(2, norm_split):
        t = (i - 1) / float(norm_split - 1)
        target_nit = min_nit + (norm_max_nit - min_nit) * t
        v = int(round(_interp_y(nits, dbvs, target_nit)))
        lut[i] = max(min_dbv, min(norm_max_dbv, v))
    lut[norm_split] = norm_max_dbv
    lut[hbm_start] = hbm_min_dbv
    for i in range(hbm_start + 1, total - 1):
        t = (i - hbm_start) / float((total - 1) - hbm_start)
        target_nit = hbm_min_nit + (peak_nit - hbm_min_nit) * t
        v = int(round(_interp_y(nits, dbvs, target_nit)))
        lut[i] = max(hbm_min_dbv, min(peak_dbv, v))
    lut[total - 1] = peak_dbv
    for i in range(1, total):
        if lut[i] < lut[i - 1]:
            lut[i] = lut[i - 1]
    return lut


def verify_brightness_lut_xml(xml_text: str, min_dbv: int, norm_max_dbv: int, hbm_min_dbv: int, peak_dbv: int) -> None:
    """Enforce XML well-formedness, CheckBrightnessLut invariants, and monotonicity."""
    root = ET.fromstring(xml_text)
    if root.tag != "DisplayEngineConfig":
        raise ByofError("Unexpected root XML tag")
    modes_seen = 0
    for feat in root.findall("./feature[@name='BRIGHTNESS_LUT']"):
        for mode in feat.findall("./mode"):
            mname = mode.get("name", "")
            if mname not in ("MODE_DC_BRIGHTNESS_ON", "MODE_DC_BRIGHTNESS_OFF"):
                continue
            modes_seen += 1
            params = {p.get("name"): (p.text or "") for p in mode.findall("./param")}
            dbv = [int(x.strip()) for x in params["to_dbv_lut"].split(",") if x.strip()]
            alpha = [int(x.strip()) for x in params["to_alpha_lut"].split(",") if x.strip()]
            if len(dbv) != 65535 or len(alpha) != 65535:
                raise ByofError(f"{mname}: LUT length must be 65535")
            if any(dbv[i] < dbv[i - 1] for i in range(1, len(dbv))):
                raise ByofError(f"{mname}: to_dbv_lut not monotonic")
            if (dbv[0], dbv[1], dbv[57800], dbv[57801], dbv[65534]) != (
                0, min_dbv, norm_max_dbv, hbm_min_dbv, peak_dbv
            ):
                raise ByofError(f"{mname}: to_dbv_lut anchor mismatch")
            if alpha[0] == 0 or alpha[65534] > 10000:
                raise ByofError(f"{mname}: to_alpha_lut invariant violated")
    if modes_seen != 2:
        raise ByofError("Expected both MODE_DC_BRIGHTNESS_ON and MODE_DC_BRIGHTNESS_OFF")

    sup_mode = root.find("./feature[@name='BRIGHTNESS_NIT']/mode[@name='SUPHDR']")
    if sup_mode is None:
        raise ByofError("Missing BRIGHTNESS_NIT SUPHDR section")
    sup_params = {p.get("name"): (p.text or "") for p in sup_mode.findall("./param")}
    lvl_lut = [int(x.strip()) for x in sup_params["LEVEL_LUT"].split(",") if x.strip()]
    nit_lut = [float(x.strip()) for x in sup_params["NIT_LUT"].split(",") if x.strip()]
    if len(lvl_lut) != len(nit_lut) or len(lvl_lut) < 2:
        raise ByofError("LEVEL_LUT and NIT_LUT length mismatch")
    if any(lvl_lut[i] < lvl_lut[i - 1] for i in range(1, len(lvl_lut))):
        raise ByofError("LEVEL_LUT not monotonically non-decreasing")
    if any(not math.isfinite(v) for v in nit_lut) or any(nit_lut[i] < nit_lut[i - 1] for i in range(1, len(nit_lut))):
        raise ByofError("NIT_LUT must be finite and monotonically non-decreasing")

    d2n_mode = root.find("./feature[@name='BRIGHTNESS_DBV_TO_NIT']/mode[@name='DEFAULT']")
    if d2n_mode is None:
        raise ByofError("Missing BRIGHTNESS_DBV_TO_NIT DEFAULT section")
    d2n_params = {p.get("name"): (p.text or "") for p in d2n_mode.findall("./param")}
    stat_r = [float(x.strip()) for x in d2n_params["stat_range"].split(",") if x.strip()]
    if any(not math.isfinite(v) for v in stat_r) or any(stat_r[i] < stat_r[i - 1] for i in range(1, len(stat_r))):
        raise ByofError("stat_range must be finite and monotonically non-decreasing")


def generate_display_lut(
    out_xml: Path,
    *,
    mode: str = "auto",
    panel_json: Path | None = None,
    min_dbv: int = 15,
    norm_max_dbv: int = 5460,
    hbm_min_dbv: int = 5461,
    peak_dbv: int = 16383,
    min_nit: float = 2.0,
    peak_nit: float = 3200.0,
    gamma: float = 2.2,
) -> dict[str, object]:
    """Generate engine_brightness_mapping_lut.xml from local panel JSON or pure math."""
    _validate_display_params(min_dbv, norm_max_dbv, hbm_min_dbv, peak_dbv, min_nit, peak_nit, gamma)
    use_mode = mode
    if use_mode == "auto":
        use_mode = "panel-json" if panel_json is not None else ""
    if use_mode == "panel-json":
        if panel_json is None:
            raise ByofError("panel-json mode requires --panel-json <file>")
        pts = _load_panel_json(panel_json)
        if pts[-1][1] > peak_dbv:
            raise ByofError(f"Panel JSON max DBV {pts[-1][1]} exceeds --peak-dbv {peak_dbv}")
        if pts[-1][0] > peak_nit:
            raise ByofError(f"Panel JSON max nit {pts[-1][0]} exceeds --peak-nit {peak_nit}")
        if pts[0][1] > 0:
            pts.insert(0, (0.0, 0))
        if pts[-1][1] < peak_dbv:
            pts.append((peak_nit, peak_dbv))
        if len(pts) > 1 and pts[1][1] > 0:
            min_dbv = pts[1][1]
            min_nit = pts[1][0] if pts[1][0] > 0.0 else min_nit
        _validate_display_params(min_dbv, norm_max_dbv, hbm_min_dbv, peak_dbv, min_nit, peak_nit, gamma)
        dbv_lut = _build_65535_dbv_lut_from_points(pts, min_dbv, norm_max_dbv, hbm_min_dbv, peak_dbv)
    elif use_mode == "synthetic":
        pts = _build_synthetic_points(min_dbv, norm_max_dbv, hbm_min_dbv, peak_dbv, min_nit, peak_nit, gamma)
        dbv_lut = _build_65535_dbv_lut(min_dbv, norm_max_dbv, hbm_min_dbv, peak_dbv, gamma)
    else:
        raise ByofError("Specify --panel-json <file> or --mode synthetic")

    alpha_lut = [10000] * 65535
    dbv_csv = _format_lut_csv(dbv_lut)
    alpha_csv = _format_lut_csv(alpha_lut)
    low_apl_dbv = _format_lut_csv([d for _, d in pts])
    low_apl_nit = _format_float_csv([n for n, _ in pts], fmt=".2f")
    stat_range_csv = _format_float_csv(_build_generic_stat_range(), fmt=".1f")
    sup_levels, sup_nits = _build_suphdr_level_and_nit(pts, min_dbv, norm_max_dbv, peak_dbv, min_nit, peak_nit)
    level_lut_csv = ", ".join(str(v) for v in sup_levels)
    nit_lut_csv = ", ".join(f"{v:.2f}" for v in sup_nits)

    xml_text = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!-- SPDX-License-Identifier: LicenseRef-User-BYOF-Local -->\n'
        '<!-- Locally generated by tools/byof/generate_byof_configs.py (Apache-2.0). -->\n'
        '<DisplayEngineConfig>\n'
        '\t<id>23</id>\n'
        '\t<updated>2026-12-21</updated>\n'
        '\t<feature name="BRIGHTNESS_LUT">\n'
        '\t\t<mode name="MODE_DC_BRIGHTNESS_ON">\n'
        '\t\t\t<param name="to_dbv_lut">\n'
        f'{dbv_csv}\n'
        '\t\t\t</param>\n'
        '\t\t\t<param name="to_alpha_lut">\n'
        f'{alpha_csv}\n'
        '\t\t\t</param>\n'
        '\t\t</mode>\n'
        '\t\t<mode name="MODE_DC_BRIGHTNESS_OFF">\n'
        '\t\t\t<param name="to_dbv_lut">\n'
        f'{dbv_csv}\n'
        '\t\t\t</param>\n'
        '\t\t\t<param name="to_alpha_lut">\n'
        f'{alpha_csv}\n'
        '\t\t\t</param>\n'
        '\t\t\t<param name="to_half_aod_dbv_Lut">\n'
        f'\t\t\t\t{min_dbv},{norm_max_dbv},{peak_dbv}\n'
        '\t\t\t</param>\n'
        '\t\t\t<param name="to_half_aod_alpha_Lut">\n'
        '\t\t\t\t10000,10000,10000\n'
        '\t\t\t</param>\n'
        '\t\t\t<param name="to_half_aod_spr_gamma">\n'
        '\t\t\t\t10000,10000,10000\n'
        '\t\t\t</param>\n'
        '\t\t</mode>\n'
        '\t</feature>\n'
        '\t<feature name="BRIGHTNESS_NIT">\n'
        '\t\t<mode name="SUPHDR">\n'
        '\t\t\t<param name="LEVEL_LUT">\n'
        f'\t\t\t\t{level_lut_csv}\n'
        '\t\t\t</param>\n'
        '\t\t\t<param name="NIT_LUT">\n'
        f'\t\t\t\t{nit_lut_csv}\n'
        '\t\t\t</param>\n'
        '\t\t</mode>\n'
        '\t</feature>\n'
        '\t<feature name="BRIGHTNESS_DBV_TO_NIT">\n'
        '\t\t<mode name="DEFAULT">\n'
        '\t\t\t<param name="low_apl_dbv">\n'
        f'{low_apl_dbv}\n'
        '\t\t\t</param>\n'
        '\t\t\t<param name="low_apl_nit">\n'
        f'{low_apl_nit}\n'
        '\t\t\t</param>\n'
        '\t\t\t<param name="stat_range">\n'
        f'{stat_range_csv}\n'
        '\t\t\t</param>\n'
        '\t\t</mode>\n'
        '\t</feature>\n'
        '\t<feature name="DC_GRADUAL_DIMMING">\n'
        '\t\t<mode name="DC_DIMMING">\n'
        '\t\t\t<param>\n'
        '\t\t\t\t<Enable>false</Enable>\n'
        '\t\t\t\t<DimmingCount>20</DimmingCount>\n'
        '\t\t\t\t<FastDimmingCount>4</FastDimmingCount>\n'
        f'\t\t\t\t<gamma>{gamma:.2f}</gamma>\n'
        '\t\t\t\t<BypassBootAlpha>false</BypassBootAlpha>\n'
        '\t\t\t</param>\n'
        '\t\t</mode>\n'
        '\t</feature>\n'
        '\t<feature name="BRIGHTNESS_VISUAL">\n'
        '\t\t<mode name="PRIVACY">\n'
        '\t\t\t<param name="PRIVACY_ENABLE">false</param>\n'
        f'\t\t\t<param name="PRIVACY_LUT">0,{peak_dbv}</param>\n'
        '\t\t\t<param name="MAX_PRIVACY_ENABLE">false</param>\n'
        f'\t\t\t<param name="MAX_PRIVACY_LUT">0,{peak_dbv}</param>\n'
        '\t\t\t<param name="DIMMING_COUNT">20</param>\n'
        f'\t\t\t<param name="DBV_LUT">0,{peak_dbv}</param>\n'
        f'\t\t\t<param name="NIT_LUT">0.0,{peak_nit:.1f}</param>\n'
        f'\t\t\t<param name="PRIVACY_NIT_LUT">0.0,{peak_nit:.1f}</param>\n'
        '\t\t</mode>\n'
        '\t</feature>\n'
        '</DisplayEngineConfig>\n'
    )
    verify_brightness_lut_xml(xml_text, min_dbv, norm_max_dbv, hbm_min_dbv, peak_dbv)
    _write_utf8(out_xml, xml_text)
    return {
        "out": out_xml.name,
        "mode": use_mode,
        "size_bytes": len(xml_text.encode("utf-8")),
        "cal_points": len(pts),
    }


def generate_bl_lut_header(
    panel_json: Path,
    out_header: Path,
    *,
    norm_max_dbv: int = 5460,
    hbm_min_dbv: int = 5461,
    peak_dbv: int = 16383,
    peak_nit: float = 3200.0,
) -> dict[str, object]:
    """Generate dijun_drm_o2s_bl_lut_byof.h from user-supplied panel calibration JSON."""
    if not (0 < norm_max_dbv < hbm_min_dbv < peak_dbv):
        raise ByofError("Invalid DBV bounds ordering")
    if not math.isfinite(peak_nit) or peak_nit <= 0.0:
        raise ByofError("peak_nit must be finite and strictly positive")
    pts = _load_panel_json(panel_json)
    # Strip optional zero point for positive calibration table while keeping monotonic >0 entries
    cal_pts = [(n, d) for n, d in pts if d > 0]
    if len(cal_pts) < 2:
        raise ByofError("Panel JSON must contain at least 2 positive DBV calibration points")
    if cal_pts[-1][1] > peak_dbv:
        raise ByofError(f"Panel JSON max DBV {cal_pts[-1][1]} exceeds --peak-dbv {peak_dbv}")
    if cal_pts[-1][0] > peak_nit:
        raise ByofError(f"Panel JSON max nit {cal_pts[-1][0]} exceeds --peak-nit {peak_nit}")
    cal_count = len(cal_pts)
    cal_max_mnit = int(round(cal_pts[-1][0] * 1000.0))
    if cal_pts[-1][1] < peak_dbv:
        cal_pts.append((peak_nit, peak_dbv))
    mnit_pts = [(int(round(n * 1000.0)), d) for n, d in cal_pts]
    for i in range(1, len(mnit_pts)):
        if mnit_pts[i][0] < mnit_pts[i - 1][0] or mnit_pts[i][1] < mnit_pts[i - 1][1]:
            raise ByofError(f"Rounded milli-nit calibration points not monotonic at index {i}")
    dbvs = [float(d) for _, d in mnit_pts]
    mnits = [float(m) for m, _ in mnit_pts]
    min_mnit = mnit_pts[0][0]
    norm_max_mnit = int(round(_interp_y(dbvs, mnits, float(norm_max_dbv))))
    hbm_min_mnit = int(round(_interp_y(dbvs, mnits, float(hbm_min_dbv))))
    peak_mnit = mnit_pts[-1][0]

    lines = [
        "/* SPDX-License-Identifier: LicenseRef-User-BYOF-Local */",
        "/*",
        " * Locally generated BYOF display backlight calibration LUT header.",
        " * Generated by tools/byof/generate_byof_configs.py bl-lut-header (Apache-2.0).",
        " * Do NOT commit this generated file to public repositories.",
        " */",
        "#ifndef DIJUN_DRM_O2S_BL_LUT_BYOF_H",
        "#define DIJUN_DRM_O2S_BL_LUT_BYOF_H",
        "",
        "#include <stdint.h>",
        "",
        "#ifdef __cplusplus",
        'extern "C" {',
        "#endif",
        "",
        "#ifndef DIJUN_O2S_BL_PT_DEFINED",
        "#define DIJUN_O2S_BL_PT_DEFINED",
        "struct dijun_o2s_bl_pt {",
        "\tuint32_t nit_mnit;",
        "\tuint32_t dbv;",
        "};",
        "#endif",
        "",
        f"#define DIJUN_O2S_BL_CAL_POINTS       {cal_count}u",
        f"#define DIJUN_O2S_BL_LUT_COUNT        {len(mnit_pts)}u",
        f"#define DIJUN_O2S_BL_MIN_NIT_MNIT     {min_mnit}u",
        f"#define DIJUN_O2S_BL_NORM_MAX_MNIT    {norm_max_mnit}u",
        f"#define DIJUN_O2S_BL_HBM_MIN_MNIT     {hbm_min_mnit}u",
        f"#define DIJUN_O2S_BL_CAL_MAX_MNIT     {cal_max_mnit}u",
        f"#define DIJUN_O2S_BL_PEAK_MAX_MNIT    {peak_mnit}u",
        "",
        "static inline const struct dijun_o2s_bl_pt *dijun_o2s_bl_lut_table(void)",
        "{",
        "\tstatic const struct dijun_o2s_bl_pt k_lut[DIJUN_O2S_BL_LUT_COUNT] = {",
    ]
    for mn, db in mnit_pts:
        lines.append(f"\t\t{{ {mn:8d}u, {db:5d}u }},")
    lines.extend([
        "\t};",
        "\treturn k_lut;",
        "}",
        "",
        "#ifdef __cplusplus",
        "}",
        "#endif",
        "",
        "#endif /* DIJUN_DRM_O2S_BL_LUT_BYOF_H */",
        "",
    ])
    _write_utf8(out_header, "\n".join(lines))
    return {
        "header": out_header.name,
        "cal_points": cal_count,
        "lut_count": len(mnit_pts),
        "min_nit_mnit": min_mnit,
        "peak_nit_mnit": peak_mnit,
    }


def patch_gamesched_xml(input_xml: Path, out_xml: Path) -> dict[str, object]:
    """Validate user-supplied gamesched_config.xml and normalize ddrfreq sysfs paths."""
    raw = _read_utf8(input_xml, "--input")
    if "\u00b7" in raw:
        raise ByofError("Forbidden U+00B7 character detected in input XML")
    try:
        ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ByofError(f"Malformed gamesched XML: {exc}") from exc
    count = raw.count("/devfreq/ddrfreq/")
    patched = raw.replace("/devfreq/ddrfreq/", "/devfreq/ddr_devfreq/")
    _write_utf8(out_xml, patched)
    return {
        "out": out_xml.name,
        "ddrfreq_paths_fixed": count,
        "size_bytes": len(patched.encode("utf-8")),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="BYOF local config generator for xiaomi-xring-o1-bsp")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_nfc = sub.add_parser("nfc", help="Generate dijun_sn220u_rf_cfg.h from user-extracted NXP confs")
    p_nfc.add_argument("--nxp-conf", type=Path, required=True)
    p_nfc.add_argument("--rf-conf", type=Path, default=None)
    p_nfc.add_argument("--nci-conf", type=Path, default=None)
    p_nfc.add_argument(
        "--out-header",
        type=Path,
        default=Path("common/peripherals/nfc_ese/include/dijun_sn220u_rf_cfg.h"),
    )
    p_nfc.add_argument("--out-conf-dir", type=Path, default=None)

    p_lut = sub.add_parser("display-lut", help="Generate engine_brightness_mapping_lut.xml locally")
    p_lut.add_argument("--mode", choices=("auto", "panel-json", "synthetic"), default="auto")
    p_lut.add_argument("--panel-json", type=Path, default=None)
    p_lut.add_argument(
        "--out",
        type=Path,
        default=Path("common/display-vdi/configs/engine_brightness_mapping_lut.xml"),
    )
    p_lut.add_argument("--min-dbv", type=int, default=15)
    p_lut.add_argument("--norm-max-dbv", type=int, default=5460)
    p_lut.add_argument("--hbm-min-dbv", type=int, default=5461)
    p_lut.add_argument("--peak-dbv", type=int, default=16383)
    p_lut.add_argument("--min-nit", type=float, default=2.0)
    p_lut.add_argument("--peak-nit", type=float, default=3200.0)
    p_lut.add_argument("--gamma", type=float, default=2.2)

    p_bl = sub.add_parser("bl-lut-header", help="Generate dijun_drm_o2s_bl_lut_byof.h from panel JSON")
    p_bl.add_argument("--panel-json", type=Path, required=True)
    p_bl.add_argument(
        "--out-header",
        type=Path,
        default=Path("common/display-vdi/src/composer_vdi/dijun_drm_o2s_bl_lut_byof.h"),
    )
    p_bl.add_argument("--norm-max-dbv", type=int, default=5460)
    p_bl.add_argument("--hbm-min-dbv", type=int, default=5461)
    p_bl.add_argument("--peak-dbv", type=int, default=16383)
    p_bl.add_argument("--peak-nit", type=float, default=3200.0)

    p_gs = sub.add_parser("gamesched", help="Normalize user-extracted gamesched_config.xml locally")
    p_gs.add_argument("--input", type=Path, required=True)
    p_gs.add_argument(
        "--out",
        type=Path,
        default=Path("common/perf-standby/configs/gamesched_config.xml"),
    )

    args = ap.parse_args(argv)
    try:
        if args.cmd == "nfc":
            res = generate_nfc_header(
                args.nxp_conf, args.rf_conf, args.out_header,
                nci_conf=args.nci_conf, out_conf_dir=args.out_conf_dir,
            )
        elif args.cmd == "display-lut":
            res = generate_display_lut(
                args.out,
                mode=args.mode,
                panel_json=args.panel_json,
                min_dbv=args.min_dbv,
                norm_max_dbv=args.norm_max_dbv,
                hbm_min_dbv=args.hbm_min_dbv,
                peak_dbv=args.peak_dbv,
                min_nit=args.min_nit,
                peak_nit=args.peak_nit,
                gamma=args.gamma,
            )
        elif args.cmd == "bl-lut-header":
            res = generate_bl_lut_header(
                args.panel_json,
                args.out_header,
                norm_max_dbv=args.norm_max_dbv,
                hbm_min_dbv=args.hbm_min_dbv,
                peak_dbv=args.peak_dbv,
                peak_nit=args.peak_nit,
            )
        else:
            res = patch_gamesched_xml(args.input, args.out)
    except (ByofError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"BYOF_ERROR: {exc}", file=sys.stderr)
        return 2

    print(json.dumps({"status": "ok", "cmd": args.cmd, **res}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
