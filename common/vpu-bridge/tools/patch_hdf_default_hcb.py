#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic OpenHarmony HCB (HCS Binary) parser, surgical codec capability
patcher, canonical re-encoder, and offline self-verifier for dijun (XRING O1).

Preserves 100% of all non-`media_codec_capabilities` HDF nodes (such as
`device_info`, `image_codec_config`, `usbfn_config`, etc.) byte-for-byte while
updating only `codec_config` (`match_attr == "media_codec_capabilities"`) to
match real Xiaomi OS4 VC8000D/VC8000E hardware limits.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

HBC_MAGIC = 0xA00AA00A
HBC_HEADER_SIZE = 20
HBC_MAX_BLOB_SIZE = 0x00A00000  # 10 MiB hard ceiling in HcsCheckBlobFormat

OP_NODE = 0x01
OP_ATTR = 0x02
OP_REF = 0x03
OP_ARRAY = 0x04
OP_BYTE = 0x10
OP_WORD = 0x11
OP_DWORD = 0x12
OP_QWORD = 0x13
OP_STRING = 0x14

# OpenHarmony GraphicPixelFormat values (verified against stock HCB + buffer_vdi):
# 12 = RGBA_8888, 24 = YCBCR_420_SP (NV12), 25 = YCRCB_420_SP (NV21),
# 28 = YCBCR_420_P (I420), 34 = RGBA_1010102, 35 = YCBCR_P010, 36 = YCRCB_P010
FMT_RGBA_8888 = 12
FMT_NV12 = 24
FMT_NV21 = 25
FMT_I420 = 28
FMT_RGBA_1010102 = 34
FMT_YCBCR_P010 = 35
FMT_YCRCB_P010 = 36

# OS4 VC8000D / VC8000E hardware limits:
# 8192x8192 -> 512x512 = 262144 16x16 macroblocks; 262144 * 30 fps = 7864320 MB/s.
OS4_MAX_WIDTH = 8192
OS4_MAX_HEIGHT = 8192
OS4_MAX_BLOCK_COUNT = 262144
OS4_MAX_BLOCKS_PER_SEC = 7864320
OS4_MAX_BITRATE_BPS = 240000000
OS4_MAX_INST = 16
OS4_MAX_FPS = 240

DEC_MEASURED_FPS = [
    176, 144, 600, 600,
    1280, 720, 240, 240,
    1920, 1080, 240, 240,
    3840, 2160, 120, 120,
    7680, 4320, 30, 30,
]

ENC_MEASURED_FPS = [
    320, 240, 240, 240,
    720, 480, 240, 240,
    1280, 720, 240, 240,
    1920, 1080, 240, 240,
    3840, 2160, 60, 60,
    7680, 4320, 24, 24,
]

BOGUS_HW_DECODERS = {
    "HDF_video_hw_dec_mjpeg_hisi",
    "HDF_video_hw_dec_vvc_hisi",
}

AUDIO_SW_PATCH_NODES = {
    "HDF_audio_sw_enc_aac_ffmpeg",
    "HDF_audio_enc_lbvc",
    "HDF_audio_sw_dec_g726_ffmpeg",
    "HDF_audio_dev_lbvc",
}

IMAGE_HW_DEC_PATCH_NODES = {
    "HDF_Image_hw_dec_jpeg_hisi",
    "HDF_Image_hw_dec_heif_hisi",
}

# R3.1-F1 mechanical guards against stock donor HCB regression (which broke audio/IR preloads):
# Stock donor HCB has audio_device/audio_pnp_device preload=0 and consumerir preload=2;
# dijun w49c base MUST have audio_device=2, audio_pnp_device=2, consumerir=0.
FORBIDDEN_STOCK_DONOR_HCB_SHA256 = "98d1f99c81e54eff8e5fa6dd4d31f2c444d67a3c96b328c14b0b29cf34b6f0f4"
EXPECTED_W49C_DIJUN_BASE_HCB_SHA256 = "1c643239ee1083c44c26ceb7a09adab9018e478a4bbe2a24f10fc78c9deecf1f"
REQUIRED_DIJUN_DEVICE_PRELOADS: tuple[tuple[tuple[str, ...], int], ...] = (
    (("device_info", "audio", "audio_device", "device0"), 2),
    (("device_info", "audio", "audio_pnp_device", "device0"), 2),
    (("device_info", "consumerir", "consumerir_device", "device0"), 0),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def min_uint_val(v: int) -> tuple[str, int]:
    if v < 0:
        raise ValueError(f"Negative integer not supported in HCS uint: {v}")
    if v <= 0xFF:
        return ("u8", v)
    if v <= 0xFFFF:
        return ("u16", v)
    if v <= 0xFFFFFFFF:
        return ("u32", v)
    if v <= 0xFFFFFFFFFFFFFFFF:
        return ("u64", v)
    raise ValueError(f"Integer overflow in HCS uint64: {v}")


def make_uint_array(vals: list[int]) -> tuple[str, list[tuple[str, int]]]:
    return ("arr", [min_uint_val(x) for x in vals])


def _read_cstr(buf: bytes, off: int) -> tuple[str, int]:
    end = buf.index(0, off)
    return buf[off:end].decode("utf-8"), end + 1


def _parse_val(buf: bytes, off: int) -> tuple[tuple[str, Any], int]:
    op = buf[off]
    off += 1
    if op == OP_BYTE:
        return ("u8", buf[off]), off + 1
    if op == OP_WORD:
        return ("u16", struct.unpack_from("<H", buf, off)[0]), off + 2
    if op == OP_DWORD:
        return ("u32", struct.unpack_from("<I", buf, off)[0]), off + 4
    if op == OP_QWORD:
        return ("u64", struct.unpack_from("<Q", buf, off)[0]), off + 8
    if op == OP_STRING:
        s, off = _read_cstr(buf, off)
        return ("str", s), off
    if op == OP_REF:
        ref = struct.unpack_from("<I", buf, off)[0]
        return ("ref", ref), off + 4
    if op == OP_ARRAY:
        cnt = struct.unpack_from("<H", buf, off)[0]
        off += 2
        elems = []
        for _ in range(cnt):
            v, off = _parse_val(buf, off)
            elems.append(v)
        return ("arr", elems), off
    raise ValueError(f"Unsupported HCB value opcode 0x{op:02x} at offset 0x{off - 1:x}")


def _parse_node(buf: bytes, off: int) -> tuple[dict[str, Any], int]:
    start = off
    op = buf[off]
    if op != OP_NODE:
        raise ValueError(f"Expected OP_NODE (0x01) at 0x{start:x}, got 0x{op:02x}")
    off += 1
    name, off = _read_cstr(buf, off)
    body_len = struct.unpack_from("<I", buf, off)[0]
    off += 4
    end = off + body_len
    if end > len(buf):
        raise ValueError(f"Node '{name}' extends past EOF: {end} > {len(buf)}")
    items: list[tuple[Any, ...]] = []
    while off < end:
        cop = buf[off]
        if cop == OP_NODE:
            ch, off = _parse_node(buf, off)
            items.append(("node", ch))
        elif cop == OP_ATTR:
            off += 1
            aname, off = _read_cstr(buf, off)
            aval, off = _parse_val(buf, off)
            items.append(("attr", aname, aval))
        else:
            raise ValueError(f"Unexpected child opcode 0x{cop:02x} in node '{name}' at 0x{off:x}")
    if off != end:
        raise ValueError(f"Node '{name}' size mismatch: parsed to 0x{off:x}, expected 0x{end:x}")
    return {"name": name, "items": items, "raw_slice": buf[start:end]}, off


def parse_hcb(data: bytes) -> tuple[dict[str, int], dict[str, Any]]:
    if len(data) < HBC_HEADER_SIZE or len(data) > HBC_MAX_BLOB_SIZE:
        raise ValueError(f"Invalid HCB blob size: {len(data)}")
    magic, vmaj, vmin, csum, total_sz = struct.unpack_from("<IIIii", data, 0)
    if magic != HBC_MAGIC:
        raise ValueError(f"Invalid HCB magic: 0x{magic:08x} != 0x{HBC_MAGIC:08x}")
    if total_sz <= 0:
        raise ValueError(f"Aligned/negative totalSize ({total_sz}) not supported by packed encoder")
    if total_sz + HBC_HEADER_SIZE != len(data):
        raise ValueError(f"HCB length mismatch: totalSize({total_sz})+20 != len({len(data)})")
    root, end_off = _parse_node(data, HBC_HEADER_SIZE)
    if end_off != len(data):
        raise ValueError(f"Trailing bytes after root node: {end_off} != {len(data)}")
    header = {
        "magic": magic,
        "version_major": vmaj,
        "version_minor": vmin,
        "checksum": csum,
        "total_size": total_sz,
    }
    return header, root


def _encode_val(val: tuple[str, Any]) -> bytes:
    kind, payload = val
    if kind == "u8":
        return bytes([OP_BYTE, payload])
    if kind == "u16":
        return struct.pack("<BH", OP_WORD, payload)
    if kind == "u32":
        return struct.pack("<BI", OP_DWORD, payload)
    if kind == "u64":
        return struct.pack("<BQ", OP_QWORD, payload)
    if kind == "str":
        return bytes([OP_STRING]) + payload.encode("utf-8") + b"\x00"
    if kind == "ref":
        return struct.pack("<BI", OP_REF, payload)
    if kind == "arr":
        out = bytearray(struct.pack("<BH", OP_ARRAY, len(payload)))
        for elem in payload:
            out.extend(_encode_val(elem))
        return bytes(out)
    raise ValueError(f"Unsupported value kind: {kind}")


def _encode_node(node: dict[str, Any]) -> bytes:
    body = bytearray()
    for it in node["items"]:
        if it[0] == "node":
            body.extend(_encode_node(it[1]))
        elif it[0] == "attr":
            _, aname, aval = it
            body.append(OP_ATTR)
            body.extend(aname.encode("utf-8"))
            body.append(0)
            body.extend(_encode_val(aval))
        else:
            raise ValueError(f"Unknown item type: {it[0]}")
    name_b = node["name"].encode("utf-8") + b"\x00"
    return bytes([OP_NODE]) + name_b + struct.pack("<I", len(body)) + bytes(body)


def encode_hcb(header: dict[str, int], root: dict[str, Any]) -> bytes:
    root_bytes = _encode_node(root)
    hdr = struct.pack(
        "<IIIii",
        header["magic"],
        header["version_major"],
        header["version_minor"],
        header["checksum"],
        len(root_bytes),
    )
    out = hdr + root_bytes
    if len(out) > HBC_MAX_BLOB_SIZE:
        raise ValueError(f"Encoded HCB exceeds 10 MiB limit: {len(out)}")
    return out


def _has_refs(node: dict[str, Any]) -> bool:
    for it in node["items"]:
        if it[0] == "node":
            if _has_refs(it[1]):
                return True
        elif it[0] == "attr":
            val = it[2]
            if val[0] == "ref":
                return True
            if val[0] == "arr" and any(e[0] == "ref" for e in val[1]):
                return True
    return False


def _get_attr(node: dict[str, Any], key: str) -> Any:
    for it in node["items"]:
        if it[0] == "attr" and it[1] == key:
            return it[2]
    return None


def _set_attr(node: dict[str, Any], key: str, val: tuple[str, Any]) -> None:
    for idx, it in enumerate(node["items"]):
        if it[0] == "attr" and it[1] == key:
            node["items"][idx] = ("attr", key, val)
            return
    node["items"].append(("attr", key, val))


def _get_child(node: dict[str, Any], name: str) -> dict[str, Any]:
    for it in node["items"]:
        if it[0] == "node" and it[1]["name"] == name:
            return it[1]
    raise KeyError(f"Missing child node '{name}' under '{node['name']}'")


def _unwrap_val(val: tuple[str, Any]) -> Any:
    if val[0] == "arr":
        return [e[1] for e in val[1]]
    return val[1]


def patch_media_codec_capabilities(root: dict[str, Any]) -> dict[str, Any]:
    codec_cfg = _get_child(root, "codec_config")
    ma = _get_attr(codec_cfg, "match_attr")
    if ma != ("str", "media_codec_capabilities"):
        raise ValueError(f"Unexpected codec_config.match_attr: {ma}")

    summary: dict[str, Any] = {
        "encoders_patched": [],
        "decoders_patched": [],
        "secure_decoders_patched": [],
        "decoders_removed": [],
        "audio_sw_patched": [],
        "image_decoders_patched": [],
    }

    # 1. Patch VideoHwEncoders (AVC & HEVC aligned to OS4 VC8000E 8K/240Mbps/P010/no-B-frame)
    vencs = _get_child(codec_cfg, "VideoHwEncoders")
    for it in vencs["items"]:
        if it[0] != "node":
            continue
        nd = it[1]
        if nd["name"] == "HDF_video_hw_enc_avc_hisi":
            _set_attr(nd, "maxInst", min_uint_val(OS4_MAX_INST))
            _set_attr(nd, "maxWidth", min_uint_val(OS4_MAX_WIDTH))
            _set_attr(nd, "maxHeight", min_uint_val(OS4_MAX_HEIGHT))
            _set_attr(nd, "maxBlockCount", min_uint_val(OS4_MAX_BLOCK_COUNT))
            _set_attr(nd, "maxBlocksPerSecond", min_uint_val(OS4_MAX_BLOCKS_PER_SEC))
            _set_attr(nd, "maxBitRate", min_uint_val(OS4_MAX_BITRATE_BPS))
            _set_attr(nd, "maxFrameRate", min_uint_val(OS4_MAX_FPS))
            _set_attr(
                nd,
                "supportPixelFmts",
                make_uint_array([FMT_RGBA_8888, FMT_NV12, FMT_NV21, FMT_I420, FMT_YCBCR_P010, FMT_YCRCB_P010]),
            )
            _set_attr(nd, "measuredFrameRate", make_uint_array(ENC_MEASURED_FPS))
            _set_attr(nd, "isSupportBFrame", min_uint_val(0))
            _set_attr(nd, "maxSupportBFrameCnt", min_uint_val(0))
            _set_attr(nd, "isSupportSeekWithoutFlush", min_uint_val(0))
            _set_attr(nd, "devPath", ("str", ""))
            summary["encoders_patched"].append(nd["name"])
        elif nd["name"] == "HDF_video_hw_enc_hevc_hisi":
            _set_attr(nd, "maxInst", min_uint_val(OS4_MAX_INST))
            # Upgrade HEVC encoder Main/Main10 max level from L5.1 (65536) to L6.1 (1048576) for 8K
            _set_attr(nd, "supportProfiles", make_uint_array([1, 1048576, 2, 1048576]))
            _set_attr(nd, "maxWidth", min_uint_val(OS4_MAX_WIDTH))
            _set_attr(nd, "maxHeight", min_uint_val(OS4_MAX_HEIGHT))
            _set_attr(nd, "maxBlockCount", min_uint_val(OS4_MAX_BLOCK_COUNT))
            _set_attr(nd, "maxBlocksPerSecond", min_uint_val(OS4_MAX_BLOCKS_PER_SEC))
            _set_attr(nd, "maxBitRate", min_uint_val(OS4_MAX_BITRATE_BPS))
            _set_attr(nd, "maxFrameRate", min_uint_val(OS4_MAX_FPS))
            _set_attr(
                nd,
                "supportPixelFmts",
                make_uint_array([
                    FMT_RGBA_8888, FMT_NV12, FMT_NV21, FMT_I420,
                    FMT_RGBA_1010102, FMT_YCBCR_P010, FMT_YCRCB_P010,
                ]),
            )
            _set_attr(nd, "measuredFrameRate", make_uint_array(ENC_MEASURED_FPS))
            _set_attr(nd, "isSupportBFrame", min_uint_val(0))
            _set_attr(nd, "maxSupportBFrameCnt", min_uint_val(0))
            _set_attr(nd, "isSupportSeekWithoutFlush", min_uint_val(0))
            _set_attr(nd, "devPath", ("str", ""))
            summary["encoders_patched"].append(nd["name"])

    # 2. Patch VideoHwDecoders: drop bogus VVC & MJPEG, upgrade AVC & HEVC to OS4 VC8000D 8K/240Mbps/P010,
    #    and fill missing default-0 capability bools + empty devPath across all 4 remaining video decoders.
    vdecs = _get_child(codec_cfg, "VideoHwDecoders")
    kept_vdec_items = []
    for it in vdecs["items"]:
        if it[0] == "node" and it[1]["name"] in BOGUS_HW_DECODERS:
            summary["decoders_removed"].append(it[1]["name"])
            continue
        if it[0] == "node" and it[1]["name"] in ("HDF_video_hw_dec_hevc_hisi", "HDF_video_hw_dec_avc_hisi"):
            nd = it[1]
            _set_attr(nd, "maxInst", min_uint_val(OS4_MAX_INST))
            _set_attr(nd, "maxWidth", min_uint_val(OS4_MAX_WIDTH))
            _set_attr(nd, "maxHeight", min_uint_val(OS4_MAX_HEIGHT))
            _set_attr(nd, "maxBlockCount", min_uint_val(OS4_MAX_BLOCK_COUNT))
            _set_attr(nd, "maxBlocksPerSecond", min_uint_val(OS4_MAX_BLOCKS_PER_SEC))
            _set_attr(nd, "maxBitRate", min_uint_val(OS4_MAX_BITRATE_BPS))
            _set_attr(nd, "maxFrameRate", min_uint_val(OS4_MAX_FPS))
            _set_attr(
                nd,
                "supportPixelFmts",
                make_uint_array([FMT_NV12, FMT_NV21, FMT_YCBCR_P010, FMT_YCRCB_P010]),
            )
            _set_attr(nd, "measuredFrameRate", make_uint_array(DEC_MEASURED_FPS))
            for attr_k in (
                "isSupportLTR",
                "isSupportBFrame",
                "isSupportTSVC",
                "isSupportWaterMark",
                "isSupportQPMap",
            ):
                _set_attr(nd, attr_k, min_uint_val(0))
            _set_attr(nd, "devPath", ("str", ""))
            summary["decoders_patched"].append(nd["name"])
        elif it[0] == "node" and it[1]["name"] in (
            "HDF_video_hw_dec_hevc_secure_hisi",
            "HDF_video_hw_dec_avc_secure_hisi",
        ):
            nd = it[1]
            for attr_k in (
                "isSupportLTR",
                "isSupportBFrame",
                "isSupportTSVC",
                "isSupportWaterMark",
                "isSupportQPMap",
                "isSupportLowLatency",
            ):
                _set_attr(nd, attr_k, min_uint_val(0))
            _set_attr(nd, "devPath", ("str", ""))
            summary["secure_decoders_patched"].append(nd["name"])
        kept_vdec_items.append(it)
    vdecs["items"] = kept_vdec_items

    # 3. R3-4C: Fill missing canSwapWidthHeight=0 & devPath="" on 4 AudioSw nodes
    #    to eliminate residual hcs_tree_if lookup warnings without mutating existing attrs.
    for sub in ("AudioSwEncoders", "AudioSwDecoders"):
        grp = _get_child(codec_cfg, sub)
        for it in grp["items"]:
            if it[0] == "node" and it[1]["name"] in AUDIO_SW_PATCH_NODES:
                nd = it[1]
                _set_attr(nd, "canSwapWidthHeight", min_uint_val(0))
                _set_attr(nd, "devPath", ("str", ""))
                summary["audio_sw_patched"].append(nd["name"])

    # 4. R3-4C: Fill missing devPath="" on 2 ImageHwDecoders nodes under image_codec_config.
    img_cfg = _get_child(root, "image_codec_config")
    img_decs = _get_child(img_cfg, "ImageHwDecoders")
    for it in img_decs["items"]:
        if it[0] == "node" and it[1]["name"] in IMAGE_HW_DEC_PATCH_NODES:
            nd = it[1]
            _set_attr(nd, "devPath", ("str", ""))
            summary["image_decoders_patched"].append(nd["name"])

    return summary


def _assert_node_only_added_attrs(
    s_nd: dict[str, Any],
    p_nd: dict[str, Any],
    expected_added: dict[str, tuple[str, Any]],
) -> dict[str, Any]:
    assert s_nd["name"] == p_nd["name"], f"Node name mismatch: {s_nd['name']} != {p_nd['name']}"
    s_items = s_nd["items"]
    p_items = p_nd["items"]
    # Support both fresh patching (w49c base) and idempotent re-patching (already-patched R2 HCB)
    already_present = {
        k: v for k, v in expected_added.items()
        if _get_attr(s_nd, k) == v
    }
    newly_expected = {k: v for k, v in expected_added.items() if k not in already_present}
    assert len(p_items) == len(s_items) + len(newly_expected), (
        f"Node '{s_nd['name']}' item count mismatch: {len(p_items)} != {len(s_items)} + {len(newly_expected)}"
    )
    assert p_items[: len(s_items)] == s_items, (
        f"Node '{s_nd['name']}' original attributes were mutated!"
    )
    added_map: dict[str, tuple[str, Any]] = {}
    for it in p_items[len(s_items) :]:
        assert it[0] == "attr", f"Unexpected non-attr item added to '{s_nd['name']}': {it}"
        added_map[it[1]] = it[2]
    assert added_map == newly_expected, (
        f"Node '{s_nd['name']}' added attrs mismatch: {added_map} != {newly_expected}"
    )
    merged = {**already_present, **added_map}
    assert merged == expected_added, f"Node '{s_nd['name']}' final attrs mismatch: {merged} != {expected_added}"
    return {k: _unwrap_val(v) for k, v in merged.items()}


def _get_node_by_path(root: dict[str, Any], path: tuple[str, ...]) -> dict[str, Any]:
    cur = root
    for seg in path:
        cur = _get_child(cur, seg)
    return cur


def _find_attr_byte_offset(blob: bytes, node_slice: bytes, attr_name: str) -> int | None:
    """Locate the exact u8 value byte offset of an OP_BYTE attribute inside blob."""
    node_pos = blob.find(node_slice)
    if node_pos < 0:
        return None
    needle = bytes([OP_ATTR]) + attr_name.encode("utf-8") + b"\x00" + bytes([OP_BYTE])
    rel = node_slice.find(needle)
    if rel < 0:
        return None
    val_off = node_pos + rel + len(needle)
    return val_off if val_off < len(blob) else None


def reject_forbidden_input_bytes(stock_bytes: bytes) -> None:
    digest = sha256_bytes(stock_bytes)
    if digest == FORBIDDEN_STOCK_DONOR_HCB_SHA256:
        raise ValueError(
            "Refusing forbidden stock donor hdf_default.hcb "
            f"(sha256={digest}); pass the dijun w49c base "
            f"(expected sha256={EXPECTED_W49C_DIJUN_BASE_HCB_SHA256}) instead!"
        )


def strip_orphan_thermal_daemon_device(root: dict[str, Any]) -> dict[str, Any]:
    """#10B: Strip orphan device_info/power/thermal_daemon_device (libthermal_daemon_driver.z.so).
    Preserves thermal_device (libthermal_driver.z.so) and all other device_info subtrees untouched."""
    dev_info = _get_child(root, "device_info")
    power = _get_child(dev_info, "power")
    removed: list[str] = []
    new_items = []
    has_real_thermal = False
    for it in power["items"]:
        if it[0] == "node" and it[1]["name"] == "thermal_device":
            has_real_thermal = True
        if it[0] == "node" and it[1]["name"] == "thermal_daemon_device":
            dev0 = _get_child(it[1], "device0")
            mod_attr = _get_attr(dev0, "moduleName")
            mod_name = _unwrap_val(mod_attr) if mod_attr is not None else ""
            assert mod_name == "libthermal_daemon_driver.z.so", (
                f"Refusing to strip thermal_daemon_device with unexpected moduleName={mod_name!r}"
            )
            removed.append(f"device_info/power/thermal_daemon_device({mod_name})")
            continue
        new_items.append(it)
    assert has_real_thermal, "Missing required device_info/power/thermal_device!"
    power["items"] = new_items
    return {"orphan_thermal_daemon_removed": removed}


def verify_patched_hcb(
    stock_bytes: bytes,
    patched_bytes: bytes,
    allow_strip_orphan_thermal_daemon: bool = False,
) -> dict[str, Any]:
    reject_forbidden_input_bytes(stock_bytes)
    s_hdr, s_root = parse_hcb(stock_bytes)
    p_hdr, p_root = parse_hcb(patched_bytes)

    assert p_hdr["magic"] == HBC_MAGIC
    assert p_hdr["version_major"] == s_hdr["version_major"]
    assert p_hdr["version_minor"] == s_hdr["version_minor"]
    assert p_hdr["checksum"] == s_hdr["checksum"]
    assert p_hdr["total_size"] + HBC_HEADER_SIZE == len(patched_bytes)
    assert not _has_refs(p_root), "Unexpected CONFIG_REFERENCE in patched HCB"

    # 1. Verify EVERY non-(codec_config, image_codec_config[, device_info]) sibling under root is 100% byte-identical
    assert len(s_root["items"]) == len(p_root["items"]), "Root item count drifted!"
    preserved_siblings = []
    stripped_orphan_nodes: list[str] = []
    for s_it, p_it in zip(s_root["items"], p_root["items"]):
        assert s_it[0] == p_it[0]
        if s_it[0] == "attr":
            assert s_it == p_it, f"Root attr drifted: {s_it} != {p_it}"
            preserved_siblings.append(f"attr:{s_it[1]}")
        else:
            s_nd, p_nd = s_it[1], p_it[1]
            assert s_nd["name"] == p_nd["name"]
            if s_nd["name"] == "device_info" and allow_strip_orphan_thermal_daemon:
                # Every child of device_info EXCEPT power must be 100% byte-identical;
                # inside power, ONLY thermal_daemon_device may be removed!
                assert len(s_nd["items"]) == len(p_nd["items"]), "device_info child count drifted!"
                for sd_it, pd_it in zip(s_nd["items"], p_nd["items"]):
                    assert sd_it[0] == pd_it[0]
                    if sd_it[0] == "attr":
                        assert sd_it == pd_it, f"device_info attr drifted: {sd_it} != {pd_it}"
                    else:
                        sc, pc = sd_it[1], pd_it[1]
                        assert sc["name"] == pc["name"]
                        if sc["name"] != "power":
                            assert sc["raw_slice"] == pc["raw_slice"], (
                                f"device_info/{sc['name']} mutated!"
                            )
                        else:
                            s_filtered = []
                            for pw_it in sc["items"]:
                                if pw_it[0] == "node" and pw_it[1]["name"] == "thermal_daemon_device":
                                    stripped_orphan_nodes.append("device_info/power/thermal_daemon_device")
                                    continue
                                s_filtered.append(pw_it)
                            assert len(s_filtered) == len(pc["items"]), "device_info/power unexpected item delta!"
                            for a_it, b_it in zip(s_filtered, pc["items"]):
                                assert a_it[0] == b_it[0]
                                if a_it[0] == "attr":
                                    assert a_it == b_it
                                else:
                                    assert a_it[1]["name"] == b_it[1]["name"]
                                    assert a_it[1]["raw_slice"] == b_it[1]["raw_slice"], (
                                        f"device_info/power/{a_it[1]['name']} mutated!"
                                    )
                            assert any(
                                it[0] == "node" and it[1]["name"] == "thermal_device"
                                for it in pc["items"]
                            ), "Real thermal_device missing after strip!"
                assert b"libthermal_daemon_driver.z.so" not in patched_bytes, (
                    "Orphan libthermal_daemon_driver.z.so still present in patched HCB!"
                )
                preserved_siblings.append(f"node:device_info(power_orphan_stripped={len(stripped_orphan_nodes)})")
            elif s_nd["name"] not in ("codec_config", "image_codec_config"):
                assert s_nd["raw_slice"] == p_nd["raw_slice"], f"Non-codec sibling '{s_nd['name']}' mutated!"
                preserved_siblings.append(f"node:{s_nd['name']}({len(p_nd['raw_slice'])}B)")

    # 1a. R3.1-F1 AST semantic hard assertions on dijun w49c device_info preload flags:
    #     audio_device/device0 == 2, audio_pnp_device/device0 == 2, consumerir_device/device0 == 0
    checked_device_preloads: dict[str, dict[str, Any]] = {}
    for path_segs, exp_preload in REQUIRED_DIJUN_DEVICE_PRELOADS:
        path_str = "/".join(path_segs)
        s_dev = _get_node_by_path(s_root, path_segs)
        p_dev = _get_node_by_path(p_root, path_segs)
        s_attr = _get_attr(s_dev, "preload")
        p_attr = _get_attr(p_dev, "preload")
        assert s_attr is not None and _unwrap_val(s_attr) == exp_preload, (
            f"Input base HCB violates dijun preload invariant at {path_str}.preload: "
            f"got {s_attr}, expected {exp_preload} (did you pass stock donor HCB instead of w49c?)"
        )
        assert p_attr is not None and _unwrap_val(p_attr) == exp_preload, (
            f"Patched HCB violates dijun preload invariant at {path_str}.preload: "
            f"got {p_attr}, expected {exp_preload}"
        )
        byte_off = _find_attr_byte_offset(patched_bytes, p_dev["raw_slice"], "preload")
        if byte_off is not None:
            assert patched_bytes[byte_off] == exp_preload, (
                f"Byte mismatch at 0x{byte_off:x} for {path_str}.preload: "
                f"0x{patched_bytes[byte_off]:02x} != 0x{exp_preload:02x}"
            )
        checked_device_preloads[path_str] = {
            "preload": exp_preload,
            "byte_offset": f"0x{byte_off:x}" if byte_off is not None else None,
            "byte_hex": f"0x{patched_bytes[byte_off]:02x}" if byte_off is not None else None,
        }

    # 1b. Verify image_codec_config: all non-ImageHwDecoders children byte-identical;
    #     only HDF_Image_hw_dec_jpeg_hisi & HDF_Image_hw_dec_heif_hisi gained devPath=""
    s_img = _get_child(s_root, "image_codec_config")
    p_img = _get_child(p_root, "image_codec_config")
    assert len(s_img["items"]) == len(p_img["items"]), "image_codec_config item count drifted!"
    checked_image_nodes: dict[str, dict[str, Any]] = {}
    for s_it, p_it in zip(s_img["items"], p_img["items"]):
        assert s_it[0] == p_it[0]
        if s_it[0] == "attr":
            assert s_it == p_it, f"image_codec_config attr drifted: {s_it} != {p_it}"
        else:
            s_c, p_c = s_it[1], p_it[1]
            assert s_c["name"] == p_c["name"]
            if s_c["name"] != "ImageHwDecoders":
                assert s_c["raw_slice"] == p_c["raw_slice"], f"image_codec_config/{s_c['name']} mutated!"
            else:
                assert len(s_c["items"]) == len(p_c["items"]), "ImageHwDecoders item count drifted!"
                for s_gc, p_gc in zip(s_c["items"], p_c["items"]):
                    assert s_gc[0] == p_gc[0]
                    if s_gc[0] == "attr":
                        assert s_gc == p_gc
                    else:
                        s_gnd, p_gnd = s_gc[1], p_gc[1]
                        assert s_gnd["name"] == p_gnd["name"]
                        if s_gnd["name"] in IMAGE_HW_DEC_PATCH_NODES:
                            checked_image_nodes[s_gnd["name"]] = _assert_node_only_added_attrs(
                                s_gnd, p_gnd, {"devPath": ("str", "")}
                            )
                        else:
                            assert s_gnd["raw_slice"] == p_gnd["raw_slice"], (
                                f"ImageHwDecoders/{s_gnd['name']} mutated!"
                            )
    assert set(checked_image_nodes.keys()) == IMAGE_HW_DEC_PATCH_NODES, (
        f"Missing patched ImageHwDecoders: {set(checked_image_nodes.keys())}"
    )

    # 2. Verify untouched sw/hw children inside codec_config are 100% byte-identical,
    #    and AudioSwEncoders/AudioSwDecoders only added canSwapWidthHeight=0 & devPath=""
    s_cc = _get_child(s_root, "codec_config")
    p_cc = _get_child(p_root, "codec_config")
    for sub in ("VideoSwEncoders", "VideoSwDecoders", "AudioHwEncoders", "AudioHwDecoders"):
        assert _get_child(s_cc, sub)["raw_slice"] == _get_child(p_cc, sub)["raw_slice"], f"codec_config/{sub} mutated!"

    checked_audio_nodes: dict[str, dict[str, Any]] = {}
    for sub in ("AudioSwEncoders", "AudioSwDecoders"):
        s_grp = _get_child(s_cc, sub)
        p_grp = _get_child(p_cc, sub)
        assert len(s_grp["items"]) == len(p_grp["items"]), f"codec_config/{sub} item count drifted!"
        for s_it, p_it in zip(s_grp["items"], p_grp["items"]):
            assert s_it[0] == p_it[0]
            if s_it[0] == "attr":
                assert s_it == p_it
            else:
                s_nd, p_nd = s_it[1], p_it[1]
                assert s_nd["name"] == p_nd["name"]
                if s_nd["name"] in AUDIO_SW_PATCH_NODES:
                    checked_audio_nodes[s_nd["name"]] = _assert_node_only_added_attrs(
                        s_nd,
                        p_nd,
                        {"canSwapWidthHeight": min_uint_val(0), "devPath": ("str", "")},
                    )
                else:
                    assert s_nd["raw_slice"] == p_nd["raw_slice"], (
                        f"codec_config/{sub}/{s_nd['name']} mutated!"
                    )
    assert set(checked_audio_nodes.keys()) == AUDIO_SW_PATCH_NODES, (
        f"Missing patched AudioSw nodes: {set(checked_audio_nodes.keys())}"
    )

    # 3. Verify patched VideoHwEncoders & VideoHwDecoders values
    vencs = _get_child(p_cc, "VideoHwEncoders")
    vdecs = _get_child(p_cc, "VideoHwDecoders")
    vdec_names = [it[1]["name"] for it in vdecs["items"] if it[0] == "node"]
    for bogus in BOGUS_HW_DECODERS:
        assert bogus not in vdec_names, f"Bogus decoder still present: {bogus}"
    assert set(vdec_names) == {
        "HDF_video_hw_dec_hevc_hisi",
        "HDF_video_hw_dec_avc_hisi",
        "HDF_video_hw_dec_hevc_secure_hisi",
        "HDF_video_hw_dec_avc_secure_hisi",
    }, f"Unexpected VideoHwDecoders: {vdec_names}"

    checked_nodes: dict[str, dict[str, Any]] = {}
    for parent_name, parent in (("VideoHwEncoders", vencs), ("VideoHwDecoders", vdecs)):
        for it in parent["items"]:
            if it[0] != "node":
                continue
            nd = it[1]
            nm = nd["name"]
            if nm in ("HDF_video_hw_enc_avc_hisi", "HDF_video_hw_enc_hevc_hisi",
                      "HDF_video_hw_dec_avc_hisi", "HDF_video_hw_dec_hevc_hisi"):
                w = _unwrap_val(_get_attr(nd, "maxWidth"))
                h = _unwrap_val(_get_attr(nd, "maxHeight"))
                mb = _unwrap_val(_get_attr(nd, "maxBlockCount"))
                mbps = _unwrap_val(_get_attr(nd, "maxBlocksPerSecond"))
                br = _unwrap_val(_get_attr(nd, "maxBitRate"))
                fmts = _unwrap_val(_get_attr(nd, "supportPixelFmts"))
                assert (w, h, mb, mbps, br) == (
                    OS4_MAX_WIDTH, OS4_MAX_HEIGHT, OS4_MAX_BLOCK_COUNT,
                    OS4_MAX_BLOCKS_PER_SEC, OS4_MAX_BITRATE_BPS,
                ), (nm, w, h, mb, mbps, br)
                assert FMT_YCBCR_P010 in fmts and FMT_YCRCB_P010 in fmts, (nm, fmts)
                info = {
                    "group": parent_name,
                    "name_attr": _unwrap_val(_get_attr(nd, "name")),
                    "maxWidth": w,
                    "maxHeight": h,
                    "maxBlockCount": mb,
                    "maxBlocksPerSecond": mbps,
                    "maxBitRate": br,
                    "supportPixelFmts": fmts,
                    "maxInst": _unwrap_val(_get_attr(nd, "maxInst")),
                }
                if parent_name == "VideoHwEncoders":
                    bf = _unwrap_val(_get_attr(nd, "isSupportBFrame"))
                    bcnt = _unwrap_val(_get_attr(nd, "maxSupportBFrameCnt"))
                    swf = _unwrap_val(_get_attr(nd, "isSupportSeekWithoutFlush"))
                    dp = _unwrap_val(_get_attr(nd, "devPath"))
                    assert bf == 0 and bcnt == 0 and swf == 0 and dp == "", (nm, bf, bcnt, swf, dp)
                    info["isSupportBFrame"] = bf
                    info["maxSupportBFrameCnt"] = bcnt
                    info["isSupportSeekWithoutFlush"] = swf
                    info["devPath"] = dp
                else:
                    dec_bools = {}
                    for bk in (
                        "isSupportLTR",
                        "isSupportBFrame",
                        "isSupportTSVC",
                        "isSupportWaterMark",
                        "isSupportQPMap",
                    ):
                        bv = _unwrap_val(_get_attr(nd, bk))
                        assert bv == 0, (nm, bk, bv)
                        dec_bools[bk] = bv
                    dp = _unwrap_val(_get_attr(nd, "devPath"))
                    assert dp == "", (nm, dp)
                    info.update(dec_bools)
                    info["devPath"] = dp
                checked_nodes[nm] = info
            elif nm in ("HDF_video_hw_dec_hevc_secure_hisi", "HDF_video_hw_dec_avc_secure_hisi"):
                sec_info: dict[str, Any] = {
                    "group": parent_name,
                    "name_attr": _unwrap_val(_get_attr(nd, "name")),
                }
                for bk in (
                    "isSupportLTR",
                    "isSupportBFrame",
                    "isSupportTSVC",
                    "isSupportWaterMark",
                    "isSupportQPMap",
                    "isSupportLowLatency",
                ):
                    bv = _unwrap_val(_get_attr(nd, bk))
                    assert bv == 0, (nm, bk, bv)
                    sec_info[bk] = bv
                dp = _unwrap_val(_get_attr(nd, "devPath"))
                assert dp == "", (nm, dp)
                sec_info["devPath"] = dp
                checked_nodes[nm] = sec_info

    assert len(checked_nodes) == 6
    return {
        "stock_bytes": len(stock_bytes),
        "stock_sha256": sha256_bytes(stock_bytes),
        "patched_bytes": len(patched_bytes),
        "patched_sha256": sha256_bytes(patched_bytes),
        "preserved_root_siblings": preserved_siblings,
        "checked_device_preloads": checked_device_preloads,
        "video_hw_decoders_remaining": vdec_names,
        "checked_nodes": checked_nodes,
        "checked_audio_sw_nodes": checked_audio_nodes,
        "checked_image_dec_nodes": checked_image_nodes,
        "stripped_orphan_nodes": stripped_orphan_nodes,
        "verify_pass": True,
    }


def patch_file(
    input_path: Path,
    output_path: Path,
    report_path: Path | None = None,
    strip_orphan_thermal_daemon: bool = False,
) -> dict[str, Any]:
    stock_bytes = input_path.read_bytes()
    reject_forbidden_input_bytes(stock_bytes)
    header, root = parse_hcb(stock_bytes)
    assert not _has_refs(root), "Stock HCB contains CONFIG_REFERENCE; offset relocation required!"

    # Gate 0: prove parser+encoder is 100% lossless bit-for-bit on untouched tree
    roundtrip = encode_hcb(header, root)
    assert roundtrip == stock_bytes, (
        f"Lossless roundtrip mismatch: len {len(roundtrip)} vs {len(stock_bytes)}"
    )

    patch_summary = patch_media_codec_capabilities(root)
    if strip_orphan_thermal_daemon:
        patch_summary.update(strip_orphan_thermal_daemon_device(root))
    patched_r1 = encode_hcb(header, root)
    patched_r2 = encode_hcb(header, root)
    assert patched_r1 == patched_r2, "HCB encoding non-deterministic!"

    verify_rep = verify_patched_hcb(
        stock_bytes, patched_r1, allow_strip_orphan_thermal_daemon=strip_orphan_thermal_daemon
    )
    verify_rep["patch_summary"] = patch_summary
    verify_rep["lossless_roundtrip_pass"] = True
    verify_rep["r1_eq_r2"] = True

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(patched_r1)
    output_path.chmod(0o644)
    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(verify_rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return verify_rep


def run_synthetic_self_test() -> None:
    """Self-contained synthetic unit test (runs even without external stock HCB)."""
    def mk_node(name: str, items: list[tuple[Any, ...]]) -> dict[str, Any]:
        return {"name": name, "items": items}

    enc_avc = mk_node("HDF_video_hw_enc_avc_hisi", [
        ("attr", "name", ("str", "OMX.hisi.video.encoder.avc")),
        ("attr", "maxInst", ("u8", 16)),
        ("attr", "maxWidth", ("u16", 4096)),
        ("attr", "maxHeight", ("u16", 4096)),
        ("attr", "maxBlockCount", ("u32", 65536)),
        ("attr", "maxBlocksPerSecond", ("u32", 1944000)),
        ("attr", "maxBitRate", ("u32", 100000000)),
        ("attr", "maxFrameRate", ("u8", 120)),
        ("attr", "supportPixelFmts", make_uint_array([12, 24, 25, 28])),
    ])
    enc_hevc = mk_node("HDF_video_hw_enc_hevc_hisi", [
        ("attr", "name", ("str", "OMX.hisi.video.encoder.hevc")),
        ("attr", "supportProfiles", make_uint_array([1, 65536, 2, 65536])),
        ("attr", "maxInst", ("u8", 16)),
        ("attr", "maxWidth", ("u16", 4096)),
        ("attr", "maxHeight", ("u16", 4096)),
        ("attr", "maxBlockCount", ("u32", 65536)),
        ("attr", "maxBlocksPerSecond", ("u32", 1944000)),
        ("attr", "maxBitRate", ("u32", 100000000)),
        ("attr", "maxFrameRate", ("u8", 120)),
        ("attr", "supportPixelFmts", make_uint_array([12, 24, 25, 28, 34, 35, 36])),
        ("attr", "isSupportBFrame", ("u8", 1)),
        ("attr", "maxSupportBFrameCnt", ("u8", 3)),
    ])
    dec_mjpeg = mk_node("HDF_video_hw_dec_mjpeg_hisi", [("attr", "name", ("str", "HDF_video_hw_dec_mjpeg_hisi"))])
    dec_vvc = mk_node("HDF_video_hw_dec_vvc_hisi", [("attr", "name", ("str", "OMX.hisi.video.decoder.vvc"))])
    dec_hevc = mk_node("HDF_video_hw_dec_hevc_hisi", [
        ("attr", "name", ("str", "OMX.hisi.video.decoder.hevc")),
        ("attr", "maxInst", ("u8", 32)),
        ("attr", "maxWidth", ("u16", 8192)),
        ("attr", "maxHeight", ("u16", 6400)),
        ("attr", "maxBlockCount", ("u32", 160000)),
        ("attr", "maxBlocksPerSecond", ("u32", 3888000)),
        ("attr", "maxBitRate", ("u32", 100000000)),
        ("attr", "supportPixelFmts", make_uint_array([24, 25, 35, 36])),
    ])
    dec_avc = mk_node("HDF_video_hw_dec_avc_hisi", [
        ("attr", "name", ("str", "OMX.hisi.video.decoder.avc")),
        ("attr", "maxInst", ("u8", 32)),
        ("attr", "maxWidth", ("u16", 8192)),
        ("attr", "maxHeight", ("u16", 4320)),
        ("attr", "maxBlockCount", ("u32", 138240)),
        ("attr", "maxBlocksPerSecond", ("u32", 3110400)),
        ("attr", "maxBitRate", ("u32", 100000000)),
        ("attr", "supportPixelFmts", make_uint_array([24, 25])),
    ])
    dec_hevc_sec = mk_node("HDF_video_hw_dec_hevc_secure_hisi", [("attr", "name", ("str", "OMX.hisi.video.decoder.hevc.secure"))])
    dec_avc_sec = mk_node("HDF_video_hw_dec_avc_secure_hisi", [("attr", "name", ("str", "OMX.hisi.video.decoder.avc.secure"))])
    synth_root = mk_node("root", [
        ("node", mk_node("device_info", [
            ("attr", "match_attr", ("str", "hdf_manager")),
            ("node", mk_node("audio", [
                ("node", mk_node("audio_device", [
                    ("node", mk_node("device0", [("attr", "preload", ("u8", 2))])),
                ])),
                ("node", mk_node("audio_pnp_device", [
                    ("node", mk_node("device0", [("attr", "preload", ("u8", 2))])),
                ])),
            ])),
            ("node", mk_node("consumerir", [
                ("node", mk_node("consumerir_device", [
                    ("node", mk_node("device0", [("attr", "preload", ("u8", 0))])),
                ])),
            ])),
            ("node", mk_node("power", [
                ("node", mk_node("thermal_device", [
                    ("node", mk_node("device0", [("attr", "moduleName", ("str", "libthermal_driver.z.so"))])),
                ])),
                ("node", mk_node("thermal_daemon_device", [
                    ("node", mk_node("device0", [("attr", "moduleName", ("str", "libthermal_daemon_driver.z.so"))])),
                ])),
            ])),
        ])),
        ("attr", "module", ("str", "default")),
        ("node", mk_node("codec_config", [
            ("attr", "match_attr", ("str", "media_codec_capabilities")),
            ("attr", "use_openmax", ("u8", 0)),
            ("node", mk_node("VideoHwEncoders", [("node", enc_avc), ("node", enc_hevc)])),
            ("node", mk_node("VideoHwDecoders", [
                ("node", dec_mjpeg), ("node", dec_vvc), ("node", dec_hevc),
                ("node", dec_avc), ("node", dec_hevc_sec), ("node", dec_avc_sec),
            ])),
            ("node", mk_node("VideoSwEncoders", [])),
            ("node", mk_node("VideoSwDecoders", [])),
            ("node", mk_node("AudioHwEncoders", [])),
            ("node", mk_node("AudioHwDecoders", [])),
            ("node", mk_node("AudioSwEncoders", [
                ("node", mk_node("HDF_audio_sw_enc_aac_ffmpeg", [("attr", "name", ("str", "OH.Media.Codec.Encoder.Audio.AAC"))])),
                ("node", mk_node("HDF_audio_enc_lbvc", [("attr", "name", ("str", "OH.Media.Codec.Encoder.Audio.LBVC"))])),
            ])),
            ("node", mk_node("AudioSwDecoders", [
                ("node", mk_node("HDF_audio_sw_dec_g726_ffmpeg", [("attr", "name", ("str", "OH.Media.Codec.Decoder.Audio.G726"))])),
                ("node", mk_node("HDF_audio_dev_lbvc", [("attr", "name", ("str", "OH.Media.Codec.Decoder.Audio.LBVC"))])),
            ])),
        ])),
        ("node", mk_node("image_codec_config", [
            ("attr", "match_attr", ("str", "image_codec_capabilities")),
            ("node", mk_node("ImageHwEncoders", [
                ("node", mk_node("HDF_Image_hw_enc_heif_hisi", [
                    ("attr", "name", ("str", "OMX.hisi.image.encoder.heif")),
                    ("attr", "devPath", ("str", "/dev/heif")),
                ])),
            ])),
            ("node", mk_node("ImageHwDecoders", [
                ("node", mk_node("HDF_Image_hw_dec_jpeg_hisi", [("attr", "name", ("str", "OMX.hisi.image.decoder.jpeg"))])),
                ("node", mk_node("HDF_Image_hw_dec_heif_hisi", [("attr", "name", ("str", "OMX.hisi.image.decoder.heif"))])),
            ])),
        ])),
        ("node", mk_node("usbfn_config", [("attr", "vid", ("u16", 0x12D1))])),
    ])
    hdr = {"magic": HBC_MAGIC, "version_major": 0, "version_minor": 7, "checksum": 0, "total_size": 0}
    raw = encode_hcb(hdr, synth_root)
    p_hdr, p_root = parse_hcb(raw)
    assert encode_hcb(p_hdr, p_root) == raw
    patch_media_codec_capabilities(p_root)
    out = encode_hcb(p_hdr, p_root)
    rep = verify_patched_hcb(raw, out)
    assert rep["verify_pass"] is True
    assert rep["checked_device_preloads"]["device_info/audio/audio_device/device0"]["preload"] == 2
    assert rep["checked_device_preloads"]["device_info/audio/audio_pnp_device/device0"]["preload"] == 2
    assert rep["checked_device_preloads"]["device_info/consumerir/consumerir_device/device0"]["preload"] == 0

    # #10B test: verify --strip-orphan-thermal-daemon removes ONLY thermal_daemon_device
    s_hdr2, s_root2 = parse_hcb(raw)
    patch_media_codec_capabilities(s_root2)
    s_sum = strip_orphan_thermal_daemon_device(s_root2)
    assert len(s_sum["orphan_thermal_daemon_removed"]) == 1
    out_stripped = encode_hcb(s_hdr2, s_root2)
    rep_s = verify_patched_hcb(raw, out_stripped, allow_strip_orphan_thermal_daemon=True)
    assert rep_s["verify_pass"] is True
    assert rep_s["stripped_orphan_nodes"] == ["device_info/power/thermal_daemon_device"]
    assert b"libthermal_daemon_driver.z.so" not in out_stripped
    assert b"libthermal_driver.z.so" in out_stripped
    # Idempotency test: re-running patch + strip on already-patched HCB is byte-identical
    s_hdr3, s_root3 = parse_hcb(out)
    patch_media_codec_capabilities(s_root3)
    strip_orphan_thermal_daemon_device(s_root3)
    out_idemp = encode_hcb(s_hdr3, s_root3)
    assert out_idemp == out_stripped, "Idempotent re-patch + strip drifted!"
    rep_i = verify_patched_hcb(out, out_idemp, allow_strip_orphan_thermal_daemon=True)
    assert rep_i["verify_pass"] is True

    # R3.1-F1 Negative tests: verify tampered device_info preloads and stock-donor SHA blacklist fail hard
    for bad_path, bad_val in (
        (("device_info", "audio", "audio_device", "device0"), 0),
        (("device_info", "audio", "audio_pnp_device", "device0"), 0),
        (("device_info", "consumerir", "consumerir_device", "device0"), 2),
    ):
        b_hdr, b_root = parse_hcb(raw)
        _set_attr(_get_node_by_path(b_root, bad_path), "preload", ("u8", bad_val))
        bad_raw = encode_hcb(b_hdr, b_root)
        b_hdr2, b_root2 = parse_hcb(bad_raw)
        patch_media_codec_capabilities(b_root2)
        bad_out = encode_hcb(b_hdr2, b_root2)
        try:
            verify_patched_hcb(bad_raw, bad_out)
            raise RuntimeError(f"Expected verify_patched_hcb to reject tampered {bad_path}={bad_val}")
        except AssertionError:
            pass

    # Verify blacklist guard logic matches stock donor digest
    global FORBIDDEN_STOCK_DONOR_HCB_SHA256
    orig_bl = FORBIDDEN_STOCK_DONOR_HCB_SHA256
    try:
        FORBIDDEN_STOCK_DONOR_HCB_SHA256 = sha256_bytes(raw)
        try:
            reject_forbidden_input_bytes(raw)
            raise RuntimeError("Expected reject_forbidden_input_bytes to reject blacklisted SHA-256")
        except ValueError:
            pass
    finally:
        FORBIDDEN_STOCK_DONOR_HCB_SHA256 = orig_bl


def main() -> int:
    ap = argparse.ArgumentParser(description="Patch OpenHarmony hdf_default.hcb media_codec_capabilities for dijun")
    ap.add_argument(
        "--input",
        type=Path,
        help=(
            "Input w49c dijun base hdf_default.hcb "
            f"(expected sha256={EXPECTED_W49C_DIJUN_BASE_HCB_SHA256}; "
            "stock donor HCB 98d1f99c... is blacklisted and hard-rejected)"
        ),
    )
    ap.add_argument("--output", type=Path, help="Output patched hdf_default.hcb for vendor_b")
    ap.add_argument("--report", type=Path, default=None, help="Optional JSON verification report output path")
    ap.add_argument("--verify-only", nargs=2, metavar=("STOCK", "PATCHED"), type=Path,
                    help="Verify existing patched HCB against stock HCB without writing")
    ap.add_argument("--strip-orphan-thermal-daemon", action="store_true",
                    help="#10B: Strip orphan device_info/power/thermal_daemon_device (libthermal_daemon_driver.z.so)")
    ap.add_argument("--self-test", action="store_true", help="Run built-in synthetic HCB roundtrip + patch self-test")
    args = ap.parse_args()

    if args.self_test:
        run_synthetic_self_test()
        print("HCB_PATCHER_SYNTHETIC_SELF_TEST=PASS")
        if not args.input and not args.verify_only:
            return 0

    if args.verify_only:
        rep = verify_patched_hcb(
            args.verify_only[0].read_bytes(),
            args.verify_only[1].read_bytes(),
            allow_strip_orphan_thermal_daemon=args.strip_orphan_thermal_daemon,
        )
        print(f"HCB_VERIFY_PASS patched={rep['patched_bytes']}B sha256={rep['patched_sha256'][:16]} "
              f"siblings={len(rep['preserved_root_siblings'])}")
        return 0

    if not args.input or not args.output:
        ap.error("--input and --output are required unless --self-test or --verify-only is given")

    rep = patch_file(
        args.input,
        args.output,
        args.report,
        strip_orphan_thermal_daemon=args.strip_orphan_thermal_daemon,
    )
    print(f"HCB_PATCH_AND_VERIFY_PASS stock={rep['stock_bytes']}B -> patched={rep['patched_bytes']}B "
          f"sha256={rep['patched_sha256'][:16]} removed={rep['patch_summary']['decoders_removed']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
