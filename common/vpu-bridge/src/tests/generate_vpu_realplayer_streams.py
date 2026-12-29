#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
generate_vpu_realplayer_streams.py - Deterministic, Privacy-Free Real-Player
VPU Acceptance Stream Generator for Module #03 (--real-player, R3.4).

Generates the 3 canonical real-world player streams (and their container/hvcC/PTS/REF
companions) matching actual HarmonyOS video player workloads:
  1. rp1_imgo_720p_h264_bframe:
       1280x720 @ 25fps, 120 frames (4.8s), H.264 High Profile with B-frames
       (-bf 2 -g 50), testsrc2 + smptebars composite, outputs:
         .h264 (Annex-B), .pts (per-AU display PTS), .ref (DVRF every 5 frames),
         .ts (MPEG-TS with AAC audio for OH_AVPlayer E2E)
  2. rp2_widescreen_1280x536_h264:
       1280x536 (536 % 16 == 8) @ 25fps, 60 frames (2.4s), H.264 High Profile
       with B-frames (-bf 2 -g 30), outputs:
         .h264 (Annex-B), .pts, .ref (full 0..535 coverage), .mp4 (with AAC)
  3. rp3_aimax_1920x804_hevc10:
       1920x804 (804 % 8 == 4) @ 24fps, 60 frames (2.5s), 10-bit HEVC Main10
       (yuv420p10le, BT.2020 HLG) with B-frames, outputs:
         .mp4 (canonical ISO 14496-15 hvcC + 4B BE length-prefixed samples + AAC),
         .h265 (Annex-B extracted from .mp4 via hevc_mp4toannexb),
         .hvcc (exact extracted ISO 14496-15 hvcC record + 4B BE length-prefixed AUs),
         .pts, .ref (10-bit DVRF full 0..803 coverage)

Also computes exact host-decoded RGB24 visual reference profiles (top/mid/bottom 15%
luma, green-band sanity, and 24-bin color histogram) written to `rp_visual_refs.txt`
for rp4_hw_gles_oes_visual_readback Pearson correlation verification.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import struct
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

REF_MAGIC = 0x46525644   # "DVRF" little-endian (matches existing .ref format)
REF_VERSION = 1
HVCC_PACK_MAGIC = 0x43435648  # "HVCC" little-endian
HVCC_PACK_VERSION = 1


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_checked(cmd: list[str]) -> str:
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"Command failed ({p.returncode}): {' '.join(cmd)}\n{p.stdout}")
    return p.stdout


def build_composite_filter(w: int, h: int, fps: int, bit_depth: int) -> str:
    """
    Build a deterministic high-contrast testsrc2 + smptebars composite filter:
      - Top ~68% (even height): left 60% testsrc2 + right 40% smptebars (full color bars)
      - Bottom ~32% (covers bottom 15% completely): hue-shifted high-chroma bar + moving
        testsrc2 band guaranteed to have ZERO pure-green (G>100,R<25,B<25) and ZERO
        all-zero/near-black pixels, so any green-band / uninitialized DMA-BUF / stride
        corruption in bottom 15% stands out with 0% false positives.
    """
    top_h = ((int(h * 0.68)) // 4) * 4
    bot_h = h - top_h
    assert top_h > 0 and bot_h > 0 and (top_h % 2 == 0) and (bot_h % 2 == 0)
    left_w = ((int(w * 0.60)) // 4) * 4
    right_w = w - left_w
    assert left_w > 0 and right_w > 0

    pix = "yuv420p10le" if bit_depth == 10 else "yuv420p"
    # Bottom band uses warm/cool non-green high-saturation bars (magenta/red/orange/yellow/blue/cyan-warm/white)
    # generated cleanly by shifting smptebars hue by +150 deg and clamping black floor via eq brightness=+0.08
    # then blending subtle temporal motion from testsrc2 so every frame is temporally unique in bottom 15% too.
    flt = (
        f"testsrc2=size={left_w}x{top_h}:rate={fps}:alpha=0[tl];"
        f"smptebars=size={right_w}x{top_h}:rate={fps}[tr];"
        f"[tl][tr]hstack=inputs=2[top];"
        f"smptebars=size={w}x{bot_h}:rate={fps},crop={w}:{bot_h}:0:0,"
        f"hue=h=160:s=1.0,eq=brightness=0.10:contrast=0.85[bbars];"
        f"testsrc2=size={w}x{bot_h}:rate={fps}:alpha=0,hue=h=160,eq=brightness=0.12:contrast=0.80[bmot];"
        f"[bbars][bmot]blend=all_expr='A*0.75+B*0.25'[bot];"
        f"[top][bot]vstack=inputs=2,format={pix}[vout]"
    )
    return flt


def parse_mp4_boxes(buf: bytes, start: int, end: int):
    pos = start
    while pos + 8 <= end:
        size = struct.unpack_from(">I", buf, pos)[0]
        btype = buf[pos + 4:pos + 8]
        hdr = 8
        if size == 1:
            if pos + 16 > end:
                break
            size = struct.unpack_from(">Q", buf, pos + 8)[0]
            hdr = 16
        elif size == 0:
            size = end - pos
        if size < hdr or pos + size > end:
            break
        yield btype, pos + hdr, pos + size
        pos += size


def extract_mp4_hvcc_and_samples(mp4_path: Path) -> tuple[bytes, list[tuple[int, int, bytes]]]:
    """
    Parse ISO BMFF MP4 strictly to extract:
      1. Exact raw ISO/IEC 14496-15 `hvcC` configuration record bytes (byte 0 == 0x01)
      2. Every video sample (4-byte big-endian length-prefixed NALUs) with (pts_us, is_key, raw_bytes)
    """
    data = mp4_path.read_bytes()
    hvcc_bytes = b""
    video_trak_range = None

    def find_box(b_start: int, b_end: int, target: bytes):
        for bt, s, e in parse_mp4_boxes(data, b_start, b_end):
            if bt == target:
                return s, e
        return None

    moov = find_box(0, len(data), b"moov")
    assert moov is not None, f"Missing moov box in {mp4_path}"
    for bt, ts, te in parse_mp4_boxes(data, moov[0], moov[1]):
        if bt != b"trak":
            continue
        mdia = find_box(ts, te, b"mdia")
        if not mdia:
            continue
        hdlr = find_box(mdia[0], mdia[1], b"hdlr")
        if not hdlr:
            continue
        # FullBox: version(1)+flags(3)+pre_defined(4)+handler_type(4)
        handler_type = data[hdlr[0] + 8:hdlr[0] + 12]
        if handler_type == b"vide":
            video_trak_range = (ts, te)
            break

    assert video_trak_range is not None, f"No video trak found in {mp4_path}"
    mdia = find_box(video_trak_range[0], video_trak_range[1], b"mdia")
    assert mdia is not None
    mdhd = find_box(mdia[0], mdia[1], b"mdhd")
    assert mdhd is not None
    mdhd_ver = data[mdhd[0]]
    if mdhd_ver == 1:
        timescale = struct.unpack_from(">I", data, mdhd[0] + 20)[0]
    else:
        timescale = struct.unpack_from(">I", data, mdhd[0] + 12)[0]
    assert timescale > 0

    minf = find_box(mdia[0], mdia[1], b"minf")
    assert minf is not None
    stbl = find_box(minf[0], minf[1], b"stbl")
    assert stbl is not None

    # Extract hvcC inside stsd -> hvc1/hev1 -> hvcC
    stsd = find_box(stbl[0], stbl[1], b"stsd")
    assert stsd is not None
    # stsd FullBox: version(1)+flags(3)+entry_count(4) -> visual sample entry starts at +8
    for bt, es, ee in parse_mp4_boxes(data, stsd[0] + 8, stsd[1]):
        if bt in (b"hvc1", b"hev1"):
            # VisualSampleEntry fixed header is 78 bytes after 8-byte box header
            hvcc = find_box(es + 78, ee, b"hvcC")
            if hvcc:
                hvcc_bytes = data[hvcc[0]:hvcc[1]]
                break
    assert len(hvcc_bytes) >= 23 and hvcc_bytes[0] == 0x01, (
        f"Invalid or missing hvcC record in {mp4_path}: len={len(hvcc_bytes)}"
    )

    # Parse stts (decoding time deltas)
    stts = find_box(stbl[0], stbl[1], b"stts")
    assert stts is not None
    stts_cnt = struct.unpack_from(">I", data, stts[0] + 4)[0]
    dts_list: list[int] = []
    cur_dts = 0
    off = stts[0] + 8
    for _ in range(stts_cnt):
        sc, sd = struct.unpack_from(">II", data, off)
        off += 8
        for _ in range(sc):
            dts_list.append(cur_dts)
            cur_dts += sd

    # Parse ctts (composition time offsets for B-frames)
    ctts_offsets = [0] * len(dts_list)
    ctts = find_box(stbl[0], stbl[1], b"ctts")
    if ctts:
        ctts_ver = data[ctts[0]]
        ctts_cnt = struct.unpack_from(">I", data, ctts[0] + 4)[0]
        off = ctts[0] + 8
        idx = 0
        for _ in range(ctts_cnt):
            sc = struct.unpack_from(">I", data, off)[0]
            if ctts_ver == 0:
                co = struct.unpack_from(">I", data, off + 4)[0]
            else:
                co = struct.unpack_from(">i", data, off + 4)[0]
            off += 8
            for _ in range(sc):
                if idx < len(ctts_offsets):
                    ctts_offsets[idx] = co
                idx += 1

    # Normalize PTS to start at 0
    raw_pts = [dts_list[i] + ctts_offsets[i] for i in range(len(dts_list))]
    min_pts = min(raw_pts) if raw_pts else 0
    pts_us_list = [int(round((p - min_pts) * 1_000_000.0 / timescale)) for p in raw_pts]

    # Parse stss (sync samples, 1-based)
    sync_set: set[int] = set()
    stss = find_box(stbl[0], stbl[1], b"stss")
    if stss:
        stss_cnt = struct.unpack_from(">I", data, stss[0] + 4)[0]
        off = stss[0] + 8
        for _ in range(stss_cnt):
            sync_set.add(struct.unpack_from(">I", data, off)[0] - 1)
            off += 4
    else:
        sync_set = set(range(len(dts_list)))

    # Parse stsz (sample sizes)
    stsz = find_box(stbl[0], stbl[1], b"stsz")
    assert stsz is not None
    def_size, sample_cnt = struct.unpack_from(">II", data, stsz[0] + 4)
    if def_size != 0:
        sizes = [def_size] * sample_cnt
    else:
        sizes = list(struct.unpack_from(f">{sample_cnt}I", data, stsz[0] + 12))

    # Parse stco / co64 (chunk offsets)
    stco = find_box(stbl[0], stbl[1], b"stco")
    co64 = find_box(stbl[0], stbl[1], b"co64")
    if stco:
        cc = struct.unpack_from(">I", data, stco[0] + 4)[0]
        chunk_offsets = list(struct.unpack_from(f">{cc}I", data, stco[0] + 8))
    else:
        assert co64 is not None
        cc = struct.unpack_from(">I", data, co64[0] + 4)[0]
        chunk_offsets = list(struct.unpack_from(f">{cc}Q", data, co64[0] + 8))

    # Parse stsc (sample-to-chunk)
    stsc = find_box(stbl[0], stbl[1], b"stsc")
    assert stsc is not None
    stsc_cnt = struct.unpack_from(">I", data, stsc[0] + 4)[0]
    stsc_entries = []
    off = stsc[0] + 8
    for _ in range(stsc_cnt):
        fc, spc, sdi = struct.unpack_from(">III", data, off)
        stsc_entries.append((fc - 1, spc, sdi))
        off += 12

    samples: list[tuple[int, int, bytes]] = []
    s_idx = 0
    for ch_idx, ch_off in enumerate(chunk_offsets):
        # Find active stsc entry
        spc = 1
        for k, (fc, n_per, _) in enumerate(stsc_entries):
            next_fc = stsc_entries[k + 1][0] if k + 1 < len(stsc_entries) else len(chunk_offsets)
            if fc <= ch_idx < next_fc:
                spc = n_per
                break
        cur_off = ch_off
        for _ in range(spc):
            if s_idx >= len(sizes):
                break
            sz = sizes[s_idx]
            payload = data[cur_off:cur_off + sz]
            # Validate 4-byte length prefix integrity
            p_pos = 0
            while p_pos + 4 <= len(payload):
                nlen = struct.unpack_from(">I", payload, p_pos)[0]
                assert nlen > 0 and p_pos + 4 + nlen <= len(payload), (
                    f"Malformed length-prefixed sample {s_idx}: nlen={nlen} rem={len(payload)-p_pos-4}"
                )
                p_pos += 4 + nlen
            assert p_pos == len(payload), f"Trailing bytes in sample {s_idx}"
            samples.append((pts_us_list[s_idx], 1 if s_idx in sync_set else 0, payload))
            cur_off += sz
            s_idx += 1

    assert len(samples) == len(sizes) and len(samples) > 0
    return hvcc_bytes, samples


def extract_packet_pts_from_container(container_path: Path, expected_frames: int) -> list[tuple[int, int]]:
    """Use ffprobe -show_packets on the container to obtain exact decoding-order (pts_us, is_key)."""
    out = run_checked([
        "ffprobe", "-v", "error", "-select_streams", "v:0",
        "-show_packets", "-show_entries", "packet=pts_time,dts_time,flags",
        "-of", "json", str(container_path),
    ])
    pkts = json.loads(out).get("packets", [])
    assert len(pkts) == expected_frames, (
        f"{container_path.name}: packet count {len(pkts)} != expected {expected_frames}"
    )
    pts_raw = [float(p["pts_time"]) for p in pkts]
    min_t = min(pts_raw)
    res: list[tuple[int, int]] = []
    for p, t in zip(pkts, pts_raw):
        pts_us = int(round((t - min_t) * 1_000_000.0))
        is_key = 1 if "K" in p.get("flags", "") else 0
        res.append((pts_us, is_key))
    return res


def write_pts_file(pts_path: Path, pts_list: list[tuple[int, int]]) -> None:
    lines = [f"# count={len(pts_list)} format=au_index pts_us is_key"]
    for i, (pts_us, is_key) in enumerate(pts_list):
        lines.append(f"{i} {pts_us} {is_key}")
    pts_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_hvcc_pack(out_path: Path, hvcc_bytes: bytes, samples: list[tuple[int, int, bytes]]) -> None:
    """
    Write deterministic binary .hvcc container:
      [0..3]   magic "HVCC" (0x43435648 LE)
      [4..7]   version = 1
      [8..11]  hvcc_record_len
      [12..15] sample_count
      [16..]   hvcc_record bytes (ISO 14496-15, first byte 0x01)
      then sample_count records:
        int64_t  pts_us (LE)
        uint32_t flags  (bit0 = is_key)
        uint32_t length (bytes)
        uint8_t  payload[length] (4-byte BE length-prefixed NALUs)
    """
    with out_path.open("wb") as f:
        f.write(struct.pack("<4I", HVCC_PACK_MAGIC, HVCC_PACK_VERSION, len(hvcc_bytes), len(samples)))
        f.write(hvcc_bytes)
        for pts_us, is_key, payload in samples:
            f.write(struct.pack("<qII", pts_us, is_key, len(payload)))
            f.write(payload)


def extract_ref_and_visual_profile(
    stream_id: str,
    bs_path: Path,
    ref_path: Path,
    w: int,
    h: int,
    frames: int,
    bit_depth: int,
    step_x: int,
    step_y: int,
    sample_indices: list[int],
) -> tuple[dict, dict]:
    """
    1. Decode full bitstream via ffmpeg to raw YUV -> write DVRF v1 .ref file
       and verify 0% near-zero green-band pixels in bottom 15% across ALL frames.
    2. Decode sampled frames via ffmpeg to RGB24 -> compute exact top/mid/bottom 15%
       green-pixel ratio, black-pixel ratio, mid luma mean, and 24-bin RGB histogram
       for rp4_hw_gles_oes_visual_readback Pearson correlation.
    """
    raw_fmt = "yuv420p10le" if bit_depth == 10 else "yuv420p"
    bps = 2 if bit_depth == 10 else 1
    y_plane_bytes = w * h * bps
    uv_plane_bytes = (w // 2) * (h // 2) * bps
    frame_bytes = y_plane_bytes + 2 * uv_plane_bytes

    grid_w = (w + step_x - 1) // step_x
    grid_h = (h + step_y - 1) // step_y
    uv_step_x = step_x // 2
    uv_step_y = step_y // 2
    uv_w = w // 2
    uv_h = h // 2
    uv_grid_w = (uv_w + uv_step_x - 1) // uv_step_x
    uv_grid_h = (uv_h + uv_step_y - 1) // uv_step_y

    proc = subprocess.Popen(
        [
            "ffmpeg", "-hide_banner", "-loglevel", "error",
            "-i", str(bs_path),
            "-f", "rawvideo", "-pix_fmt", raw_fmt, "-",
        ],
        stdout=subprocess.PIPE,
    )
    assert proc.stdout is not None

    decoded_frames = 0
    sampled_records = []
    min_std_y = 9999.0
    max_std_y = 0.0
    max_bot15_zero_pct = 0.0
    bot_y0 = int(h * 0.85)
    zero_thresh = 32 if bit_depth == 10 else 8
    sample_set = set(sample_indices)

    try:
        while True:
            buf = bytearray()
            while len(buf) < frame_bytes:
                chunk = proc.stdout.read(frame_bytes - len(buf))
                if not chunk:
                    break
                buf.extend(chunk)
            if len(buf) == 0:
                break
            if len(buf) != frame_bytes:
                raise RuntimeError(f"{stream_id}: truncated decoded frame {decoded_frames}")

            fidx = decoded_frames
            decoded_frames += 1

            # Check bottom 15% zero-pixel ratio on every 5th frame + samples
            is_sample = fidx in sample_set
            if is_sample or (fidx % 5 == 0):
                u_off0 = y_plane_bytes
                v_off0 = y_plane_bytes + uv_plane_bytes
                b_tot = 0
                b_zero = 0
                if bit_depth == 8:
                    for ry in range(bot_y0, h, 2):
                        y_row = buf[ry * w:ry * w + w]
                        uv_ry = ry // 2
                        u_row = buf[u_off0 + uv_ry * uv_w:u_off0 + uv_ry * uv_w + uv_w]
                        v_row = buf[v_off0 + uv_ry * uv_w:v_off0 + uv_ry * uv_w + uv_w]
                        for cx in range(0, w, 2):
                            b_tot += 1
                            if y_row[cx] <= zero_thresh and u_row[cx // 2] <= zero_thresh and v_row[cx // 2] <= zero_thresh:
                                b_zero += 1
                else:
                    y_fmt = f"<{w}H"
                    uv_fmt = f"<{uv_w}H"
                    for ry in range(bot_y0, h, 2):
                        y_vals = struct.unpack_from(y_fmt, buf, ry * w * 2)
                        uv_ry = ry // 2
                        u_vals = struct.unpack_from(uv_fmt, buf, u_off0 + uv_ry * uv_w * 2)
                        v_vals = struct.unpack_from(uv_fmt, buf, v_off0 + uv_ry * uv_w * 2)
                        for cx in range(0, w, 2):
                            b_tot += 1
                            if ((y_vals[cx] & 0x3FF) <= zero_thresh and
                                    (u_vals[cx // 2] & 0x3FF) <= zero_thresh and
                                    (v_vals[cx // 2] & 0x3FF) <= zero_thresh):
                                b_zero += 1
                zpct = (100.0 * b_zero / b_tot) if b_tot else 0.0
                if zpct > max_bot15_zero_pct:
                    max_bot15_zero_pct = zpct

            if is_sample:
                y_out = bytearray()
                sum_v = 0.0
                sum_v2 = 0.0
                cnt = 0
                if bit_depth == 8:
                    for ry in range(0, h, step_y):
                        row_off = ry * w
                        row_slice = buf[row_off:row_off + w:step_x]
                        y_out.extend(row_slice)
                        for v in row_slice:
                            sum_v += v
                            sum_v2 += v * v
                            cnt += 1
                else:
                    row_fmt = f"<{w}H"
                    for ry in range(0, h, step_y):
                        row_off = ry * w * 2
                        row_vals = struct.unpack_from(row_fmt, buf, row_off)
                        for cx in range(0, w, step_x):
                            v = row_vals[cx] & 0x3FF
                            y_out.extend(struct.pack("<H", v))
                            sum_v += v
                            sum_v2 += v * v
                            cnt += 1
                mean_y = sum_v / cnt if cnt else 0.0
                var_y = (sum_v2 / cnt - mean_y * mean_y) if cnt else 0.0
                std_y = math.sqrt(var_y) if var_y > 0.0 else 0.0
                min_std_y = min(min_std_y, std_y)
                max_std_y = max(max_std_y, std_y)

                u_off0 = y_plane_bytes
                v_off0 = y_plane_bytes + uv_plane_bytes
                uv_out = bytearray()
                if bit_depth == 8:
                    for ry in range(0, uv_h, uv_step_y):
                        ro = ry * uv_w
                        u_row = buf[u_off0 + ro:u_off0 + ro + uv_w:uv_step_x]
                        v_row = buf[v_off0 + ro:v_off0 + ro + uv_w:uv_step_x]
                        for ui, vi in zip(u_row, v_row):
                            uv_out.append(ui)
                            uv_out.append(vi)
                else:
                    uv_row_fmt = f"<{uv_w}H"
                    for ry in range(0, uv_h, uv_step_y):
                        ro = ry * uv_w * 2
                        u_vals = struct.unpack_from(uv_row_fmt, buf, u_off0 + ro)
                        v_vals = struct.unpack_from(uv_row_fmt, buf, v_off0 + ro)
                        for cx in range(0, uv_w, uv_step_x):
                            uv_out.extend(struct.pack("<HH", u_vals[cx] & 0x3FF, v_vals[cx] & 0x3FF))

                assert len(y_out) == grid_w * grid_h * bps
                assert len(uv_out) == uv_grid_w * uv_grid_h * 2 * bps
                sampled_records.append((fidx, bytes(y_out), bytes(uv_out), std_y, mean_y))
    finally:
        proc.stdout.close()
        rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"{stream_id}: ffmpeg raw YUV decode failed ({rc})")

    assert decoded_frames == frames, f"{stream_id}: decoded {decoded_frames} != {frames}"
    assert max_bot15_zero_pct == 0.0, f"{stream_id}: reference bottom15 has near-zero pixels ({max_bot15_zero_pct:.3f}%)"
    min_std_req = 60.0 if bit_depth == 10 else 20.0
    assert min_std_y >= min_std_req, f"{stream_id}: min_std_y {min_std_y:.2f} < {min_std_req}"

    with ref_path.open("wb") as rf:
        rf.write(struct.pack(
            "<12I",
            REF_MAGIC, REF_VERSION, w, h, bit_depth,
            step_x, step_y, grid_w, grid_h, len(sampled_records), decoded_frames, 0,
        ))
        for fidx, y_bytes, uv_bytes, std_y, mean_y in sampled_records:
            rf.write(struct.pack("<4I2f", fidx, len(y_bytes), len(uv_bytes), 1, float(std_y), float(mean_y)))
            rf.write(y_bytes)
            rf.write(uv_bytes)

    # 2. RGB24 visual reference profile on first 30 frames (downsampled to 320x180 for fast & exact match)
    vw, vh = 320, 180
    rgb_frame_bytes = vw * vh * 3
    p_rgb = subprocess.Popen(
        [
            "ffmpeg", "-hide_banner", "-loglevel", "error",
            "-i", str(bs_path),
            "-frames:v", "30",
            "-vf", f"scale={vw}:{vh}:flags=bilinear",
            "-f", "rawvideo", "-pix_fmt", "rgb24", "-",
        ],
        stdout=subprocess.PIPE,
    )
    assert p_rgb.stdout is not None
    hist24 = [0.0] * 24  # 8 bins R + 8 bins G + 8 bins B
    top_g = top_blk = top_n = 0
    mid_g = mid_blk = mid_n = 0
    bot_g = bot_blk = bot_n = 0
    mid_luma_sum = 0.0
    rgb_frames = 0
    y_top_end = int(vh * 0.15)
    y_mid_beg = int(vh * 0.425)
    y_mid_end = int(vh * 0.575)
    y_bot_beg = int(vh * 0.85)
    try:
        while True:
            rb = bytearray()
            while len(rb) < rgb_frame_bytes:
                c = p_rgb.stdout.read(rgb_frame_bytes - len(rb))
                if not c:
                    break
                rb.extend(c)
            if not rb:
                break
            assert len(rb) == rgb_frame_bytes
            rgb_frames += 1
            if rgb_frames in (1, 15, 30):
                for yy in range(vh):
                    row_off = yy * vw * 3
                    in_top = yy < y_top_end
                    in_mid = y_mid_beg <= yy < y_mid_end
                    in_bot = yy >= y_bot_beg
                    for xx in range(vw):
                        po = row_off + xx * 3
                        r, g, b = rb[po], rb[po + 1], rb[po + 2]
                        hist24[r >> 5] += 1.0
                        hist24[8 + (g >> 5)] += 1.0
                        hist24[16 + (b >> 5)] += 1.0
                        is_grn = (g > 100 and r < 25 and b < 25)
                        is_blk = (r < 8 and g < 8 and b < 8)
                        if in_top:
                            top_n += 1
                            top_g += int(is_grn)
                            top_blk += int(is_blk)
                        elif in_mid:
                            mid_n += 1
                            mid_g += int(is_grn)
                            mid_blk += int(is_blk)
                            mid_luma_sum += 0.2126 * r + 0.7152 * g + 0.0722 * b
                        elif in_bot:
                            bot_n += 1
                            bot_g += int(is_grn)
                            bot_blk += int(is_blk)
    finally:
        p_rgb.stdout.close()
        rc2 = p_rgb.wait()
    assert rc2 == 0 and rgb_frames == 30

    total_px = sum(hist24[:8])
    hist_norm = [round(v / total_px, 6) for v in hist24]
    bot_green_pct = 100.0 * bot_g / bot_n if bot_n else 0.0
    bot_black_pct = 100.0 * bot_blk / bot_n if bot_n else 0.0
    assert bot_green_pct < 0.5, f"{stream_id}: RGB ref bottom15 green too high ({bot_green_pct:.2f}%)"
    assert bot_black_pct < 0.5, f"{stream_id}: RGB ref bottom15 black too high ({bot_black_pct:.2f}%)"

    ref_meta = {
        "ref_file": ref_path.name,
        "ref_bytes": ref_path.stat().st_size,
        "ref_sha256": sha256_file(ref_path),
        "ref_min_std_y": round(min_std_y, 3),
        "ref_max_std_y": round(max_std_y, 3),
        "ref_max_bot15_zero_pct": round(max_bot15_zero_pct, 4),
        "ref_sample_frames": sample_indices,
    }
    vis_meta = {
        "stream_id": stream_id,
        "top15_green_pct": round(100.0 * top_g / top_n, 3),
        "mid15_green_pct": round(100.0 * mid_g / mid_n, 3),
        "bot15_green_pct": round(bot_green_pct, 3),
        "bot15_black_pct": round(bot_black_pct, 3),
        "mid_luma_mean": round(mid_luma_sum / mid_n, 3),
        "hist24": hist_norm,
    }
    return ref_meta, vis_meta


def generate_rp1_imgo_720p(out_dir: Path, threads: int) -> tuple[dict, dict]:
    sid = "rp1_imgo_720p_h264_bframe"
    w, h, fps, frames = 1280, 720, 25, 120
    dur = frames / fps
    flt = build_composite_filter(w, h, fps, 8)
    ts_path = out_dir / f"{sid}.ts"
    h264_path = out_dir / f"{sid}.h264"
    pts_path = out_dir / f"{sid}.pts"
    ref_path = out_dir / f"{sid}.ref"

    # Encode canonical MPEG-TS (H.264 High Profile, -bf 2 -g 50 + AAC audio, mirrors ImgoPlayer HLS)
    run_checked([
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-filter_complex", flt,
        "-f", "lavfi", "-i", f"sine=frequency=440:sample_rate=48000:duration={dur:.3f}",
        "-map", "[vout]", "-map", "0:a",
        "-frames:v", str(frames), "-t", f"{dur:.3f}",
        "-c:v", "libx264", "-preset", "medium", "-profile:v", "high",
        "-pix_fmt", "yuv420p", "-g", "50", "-keyint_min", "50", "-bf", "2",
        "-b_strategy", "0", "-crf", "22",
        "-x264-params", f"threads={threads}:annexb=1:repeat-headers=1:aud=0:scenecut=0:b-pyramid=none",
        "-color_primaries", "bt709", "-color_trc", "bt709", "-colorspace", "bt709", "-color_range", "tv",
        "-c:a", "aac", "-b:a", "128k", "-ac", "2", "-ar", "48000",
        "-f", "mpegts", str(ts_path),
    ])

    # Extract identical Annex-B elementary stream from the TS
    run_checked([
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-i", str(ts_path), "-map", "0:v:0", "-c:v", "copy", "-f", "h264", str(h264_path),
    ])

    # Verify B-frames genuinely exist in stream and frames 45 & 90 are non-keyframes
    pts_list = extract_packet_pts_from_container(ts_path, frames)
    reordered = any(pts_list[i][0] < pts_list[i - 1][0] for i in range(1, len(pts_list)))
    assert reordered, f"{sid}: expected B-frame PTS reordering, got monotonic decoding PTS"
    assert pts_list[45][1] == 0 and pts_list[90][1] == 0, f"{sid}: AU 45 or 90 must be non-keyframe"
    write_pts_file(pts_path, pts_list)

    sample_indices = sorted(set(list(range(0, frames, 5)) + [frames - 1]))
    ref_meta, vis_meta = extract_ref_and_visual_profile(
        sid, h264_path, ref_path, w, h, frames, 8, 4, 4, sample_indices,
    )
    rec = {
        "id": sid, "width": w, "height": h, "fps": fps, "frames": frames,
        "codec": "h264", "bit_depth": 8, "bframes": True,
        "files": {
            "annexb": {"name": h264_path.name, "bytes": h264_path.stat().st_size, "sha256": sha256_file(h264_path)},
            "pts": {"name": pts_path.name, "bytes": pts_path.stat().st_size, "sha256": sha256_file(pts_path)},
            "ref": {"name": ref_path.name, "bytes": ref_path.stat().st_size, "sha256": sha256_file(ref_path)},
            "ts": {"name": ts_path.name, "bytes": ts_path.stat().st_size, "sha256": sha256_file(ts_path)},
        },
        **ref_meta,
    }
    print(f"[OK] {sid:30s} {w}x{h}@{fps} {frames}f h264={h264_path.stat().st_size/1024:.1f}KiB "
          f"ts={ts_path.stat().st_size/1024:.1f}KiB std_y={ref_meta['ref_min_std_y']:.1f}", flush=True)
    return rec, vis_meta


def generate_rp2_widescreen_1280x536(out_dir: Path, threads: int) -> tuple[dict, dict]:
    sid = "rp2_widescreen_1280x536_h264"
    w, h, fps, frames = 1280, 536, 25, 60
    dur = frames / fps
    flt = build_composite_filter(w, h, fps, 8)
    mp4_path = out_dir / f"{sid}.mp4"
    h264_path = out_dir / f"{sid}.h264"
    pts_path = out_dir / f"{sid}.pts"
    ref_path = out_dir / f"{sid}.ref"

    run_checked([
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-filter_complex", flt,
        "-f", "lavfi", "-i", f"sine=frequency=523.25:sample_rate=48000:duration={dur:.3f}",
        "-map", "[vout]", "-map", "0:a",
        "-frames:v", str(frames), "-t", f"{dur:.3f}",
        "-c:v", "libx264", "-preset", "medium", "-profile:v", "high",
        "-pix_fmt", "yuv420p", "-g", "30", "-keyint_min", "30", "-bf", "2",
        "-b_strategy", "0", "-crf", "20",
        "-x264-params", f"threads={threads}:scenecut=0:b-pyramid=none",
        "-color_primaries", "bt709", "-color_trc", "bt709", "-colorspace", "bt709", "-color_range", "tv",
        "-c:a", "aac", "-b:a", "128k", "-ac", "2", "-ar", "48000",
        "-movflags", "+faststart", str(mp4_path),
    ])

    run_checked([
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-i", str(mp4_path), "-map", "0:v:0", "-c:v", "copy",
        "-bsf:v", "h264_mp4toannexb", "-f", "h264", str(h264_path),
    ])

    pts_list = extract_packet_pts_from_container(mp4_path, frames)
    reordered = any(pts_list[i][0] < pts_list[i - 1][0] for i in range(1, len(pts_list)))
    assert reordered, f"{sid}: expected B-frame PTS reordering"
    write_pts_file(pts_path, pts_list)

    sample_indices = [0, 10, 20, 30, 40, 50, 59]
    ref_meta, vis_meta = extract_ref_and_visual_profile(
        sid, h264_path, ref_path, w, h, frames, 8, 4, 4, sample_indices,
    )
    rec = {
        "id": sid, "width": w, "height": h, "fps": fps, "frames": frames,
        "codec": "h264", "bit_depth": 8, "bframes": True,
        "files": {
            "annexb": {"name": h264_path.name, "bytes": h264_path.stat().st_size, "sha256": sha256_file(h264_path)},
            "pts": {"name": pts_path.name, "bytes": pts_path.stat().st_size, "sha256": sha256_file(pts_path)},
            "ref": {"name": ref_path.name, "bytes": ref_path.stat().st_size, "sha256": sha256_file(ref_path)},
            "mp4": {"name": mp4_path.name, "bytes": mp4_path.stat().st_size, "sha256": sha256_file(mp4_path)},
        },
        **ref_meta,
    }
    print(f"[OK] {sid:30s} {w}x{h}@{fps} {frames}f h264={h264_path.stat().st_size/1024:.1f}KiB "
          f"mp4={mp4_path.stat().st_size/1024:.1f}KiB std_y={ref_meta['ref_min_std_y']:.1f}", flush=True)
    return rec, vis_meta


def generate_rp3_aimax_1920x804_10bit(out_dir: Path, threads: int) -> tuple[dict, dict]:
    sid = "rp3_aimax_1920x804_hevc10"
    w, h, fps, frames = 1920, 804, 24, 60
    dur = frames / fps
    flt = build_composite_filter(w, h, fps, 10)
    mp4_path = out_dir / f"{sid}.mp4"
    h265_path = out_dir / f"{sid}.h265"
    hvcc_path = out_dir / f"{sid}.hvcc"
    pts_path = out_dir / f"{sid}.pts"
    ref_path = out_dir / f"{sid}.ref"

    x265_params = ":".join([
        f"pools={threads}",
        "keyint=30",
        "min-keyint=30",
        "bframes=2",
        "b-adapt=0",
        "b-pyramid=0",
        "scenecut=0",
        "aud=0",
        "colorprim=bt2020",
        "transfer=arib-std-b67",
        "colormatrix=bt2020nc",
        "range=limited",
        "log-level=error",
    ])
    run_checked([
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-filter_complex", flt,
        "-f", "lavfi", "-i", f"sine=frequency=659.25:sample_rate=48000:duration={dur:.3f}",
        "-map", "[vout]", "-map", "0:a",
        "-frames:v", str(frames), "-t", f"{dur:.3f}",
        "-c:v", "libx265", "-preset", "medium", "-profile:v", "main10",
        "-pix_fmt", "yuv420p10le", "-crf", "22",
        "-x265-params", x265_params,
        "-tag:v", "hvc1",
        "-color_primaries", "bt2020", "-color_trc", "arib-std-b67",
        "-colorspace", "bt2020nc", "-color_range", "tv",
        "-c:a", "aac", "-b:a", "128k", "-ac", "2", "-ar", "48000",
        "-movflags", "+faststart", str(mp4_path),
    ])

    # Extract Annex-B (with standalone VPS+SPS+PPS in stream)
    run_checked([
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-i", str(mp4_path), "-map", "0:v:0", "-c:v", "copy",
        "-bsf:v", "hevc_mp4toannexb", "-f", "hevc", str(h265_path),
    ])

    # Extract authentic ISO 14496-15 hvcC record + 4-byte BE length-prefixed AUs from MP4
    hvcc_bytes, samples = extract_mp4_hvcc_and_samples(mp4_path)
    assert len(samples) == frames, f"{sid}: MP4 sample count {len(samples)} != {frames}"
    write_hvcc_pack(hvcc_path, hvcc_bytes, samples)

    pts_list = [(s[0], s[1]) for s in samples]
    write_pts_file(pts_path, pts_list)

    # Verify ffprobe reports 1920x804 yuv420p10le main10
    probe = json.loads(run_checked([
        "ffprobe", "-v", "error", "-select_streams", "v:0",
        "-show_entries", "stream=codec_name,profile,width,height,pix_fmt",
        "-of", "json", str(mp4_path),
    ]))
    st = probe["streams"][0]
    assert int(st["width"]) == w and int(st["height"]) == h
    assert "10" in st["pix_fmt"], f"Expected 10-bit pix_fmt, got {st}"

    sample_indices = [0, 10, 20, 30, 40, 50, 59]
    ref_meta, vis_meta = extract_ref_and_visual_profile(
        sid, h265_path, ref_path, w, h, frames, 10, 8, 4, sample_indices,
    )
    rec = {
        "id": sid, "width": w, "height": h, "fps": fps, "frames": frames,
        "codec": "hevc", "bit_depth": 10, "bframes": True,
        "hvcc_record_bytes": len(hvcc_bytes),
        "hvcc_first_byte_hex": f"0x{hvcc_bytes[0]:02x}",
        "files": {
            "annexb": {"name": h265_path.name, "bytes": h265_path.stat().st_size, "sha256": sha256_file(h265_path)},
            "hvcc": {"name": hvcc_path.name, "bytes": hvcc_path.stat().st_size, "sha256": sha256_file(hvcc_path)},
            "pts": {"name": pts_path.name, "bytes": pts_path.stat().st_size, "sha256": sha256_file(pts_path)},
            "ref": {"name": ref_path.name, "bytes": ref_path.stat().st_size, "sha256": sha256_file(ref_path)},
            "mp4": {"name": mp4_path.name, "bytes": mp4_path.stat().st_size, "sha256": sha256_file(mp4_path)},
        },
        **ref_meta,
    }
    print(f"[OK] {sid:30s} {w}x{h}@{fps} {frames}f h265={h265_path.stat().st_size/1024:.1f}KiB "
          f"hvcc_rec={len(hvcc_bytes)}B(0x{hvcc_bytes[0]:02x}) mp4={mp4_path.stat().st_size/1024:.1f}KiB "
          f"std_y={ref_meta['ref_min_std_y']:.1f}", flush=True)
    return rec, vis_meta


def write_visual_refs_txt(out_path: Path, vis_list: list[dict]) -> None:
    lines = ["# Real-Player RGB24 Visual Reference Profiles (24-bin R8+G8+B8 histogram)"]
    for v in vis_list:
        h_str = " ".join(f"{x:.6f}" for x in v["hist24"])
        lines.append(
            f"{v['stream_id']} {v['mid_luma_mean']:.3f} {v['bot15_green_pct']:.3f} "
            f"{v['bot15_black_pct']:.3f} {h_str}"
        )
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# Exact integer geometric pattern shared bit-for-bit with dijun_vpu_realplayer_stride.c
RP8_PALETTE = (
    (228, 224, 216),  # 0: warm white (high Y)
    ( 42,  66, 216),  # 1: royal blue (low Y)
    (232, 206,  44),  # 2: gold yellow (high Y)
    (186,  40,  58),  # 3: crimson red (low Y)
    ( 56, 216, 228),  # 4: sky cyan (high Y)
    (118,  44, 184),  # 5: purple indigo (low Y)
    (234, 134, 176),  # 6: coral pink (high Y)
    ( 32, 118, 124),  # 7: teal slate (low Y)
    (236, 174,  78),  # 8: amber cream (high Y)
)

RP8_BOT_PALETTE = (
    (216,  52,  68),  # 0: warm crimson
    ( 46,  86, 224),  # 1: royal blue
    (236, 198,  52),  # 2: gold
    (196,  62, 196),  # 3: magenta
    ( 54, 172, 224),  # 4: sky blue
    (232, 124,  48),  # 5: warm orange
    (232, 228, 218),  # 6: ivory
    (128,  64, 204),  # 7: violet
    (224,  96, 148),  # 8: rose
)


def build_rp8_pattern_rgb24(w: int, h: int, frame_idx: int) -> bytes:
    """
    Generate exact deterministic RGB24 frame matching dijun_rp8_eval_pattern_rgb() in C:
      - High-contrast vertical color stripes aligned to 16px H.264 macroblock boundaries
        (stripe_w=160 for w>=1400 -> 8 edges at 160..1280; stripe_w=128 for w<1400 -> 7 edges at 128..896)
      - Fine 16x16 vertical B/W + color checkerboard inside stripe interiors (away from check rows & edges)
      - Horizontal position ruler ticks every 32px at top and lower bands (away from check rows & edges)
      - Bottom 15% non-green, non-black reference color blocks (2 rows of shifted blocks)
      - 4-bit temporal frame counter at top-left (x=24..88, y=8..24) so frames are temporally distinct
    """
    stripe_w = 160 if w >= 1400 else 128
    max_stripes = 9 if w >= 1400 else 8
    bot_y0 = (h * 85) // 100
    bot_mid = bot_y0 + (h - bot_y0) // 2
    chk_y0, chk_y1 = (240, 336) if h <= 900 else (672, 832)
    tick1_y0, tick1_y1 = 32, 64
    tick2_y0, tick2_y1 = (624, 656) if h <= 900 else (1520, 1568)

    # Precompute reusable row templates (60x faster than nested Python per-pixel loops)
    base_row = bytearray(w * 3)
    chk_row0 = bytearray(w * 3)
    chk_row1 = bytearray(w * 3)
    tick_row = bytearray(w * 3)
    bot_row0 = bytearray(w * 3)
    bot_row1 = bytearray(w * 3)

    for x in range(w):
        si = x // stripe_w
        if si >= max_stripes:
            si = max_stripes - 1
        lx = x - si * stripe_w
        near_edge = (lx < 20) or ((si + 1 < max_stripes) and (lx >= stripe_w - 20))
        r, g, b = RP8_PALETTE[si]
        o = x * 3
        base_row[o], base_row[o + 1], base_row[o + 2] = r, g, b

        if not near_edge:
            c0 = (x // 16) & 1
            c1 = c0 ^ 1
            if si & 1:
                cr0 = (232, 232, 232) if c0 == 0 else (36, 36, 44)
                cr1 = (232, 232, 232) if c1 == 0 else (36, 36, 44)
            else:
                cr0 = (224, 72, 168) if c0 == 0 else (48, 176, 224)
                cr1 = (224, 72, 168) if c1 == 0 else (48, 176, 224)
            chk_row0[o], chk_row0[o + 1], chk_row0[o + 2] = cr0
            chk_row1[o], chk_row1[o + 1], chk_row1[o + 2] = cr1
            if (x % 32) < 4:
                tr = (240, 240, 240) if (si & 1) else (32, 32, 40)
                tick_row[o], tick_row[o + 1], tick_row[o + 2] = tr
            else:
                tick_row[o], tick_row[o + 1], tick_row[o + 2] = r, g, b
        else:
            chk_row0[o], chk_row0[o + 1], chk_row0[o + 2] = r, g, b
            chk_row1[o], chk_row1[o + 1], chk_row1[o + 2] = r, g, b
            tick_row[o], tick_row[o + 1], tick_row[o + 2] = r, g, b

        b0 = RP8_BOT_PALETTE[si % len(RP8_BOT_PALETTE)]
        b1 = RP8_BOT_PALETTE[(si + 3) % len(RP8_BOT_PALETTE)]
        bot_row0[o], bot_row0[o + 1], bot_row0[o + 2] = b0
        bot_row1[o], bot_row1[o + 1], bot_row1[o + 2] = b1

    # Marker row for y in [8, 24)
    marker_row = bytearray(base_row)
    for x in range(24, 88):
        bit = (x - 24) // 16
        mc = (240, 200, 48) if (((frame_idx + 1) >> bit) & 1) else (48, 64, 180)
        o = x * 3
        marker_row[o], marker_row[o + 1], marker_row[o + 2] = mc

    out = bytearray(w * h * 3)
    row_bytes = w * 3
    for y in range(h):
        dst = y * row_bytes
        if y >= bot_y0:
            src = bot_row0 if y < bot_mid else bot_row1
        elif 8 <= y < 24:
            src = marker_row
        elif chk_y0 <= y < chk_y1:
            src = chk_row0 if (((y // 16) & 1) == 0) else chk_row1
        elif (tick1_y0 <= y < tick1_y1) or (tick2_y0 <= y < tick2_y1):
            src = tick_row
        else:
            src = base_row
        out[dst:dst + row_bytes] = src
    return bytes(out)


def generate_rp8_non128_stride_one(
    out_dir: Path,
    sid: str,
    w: int,
    h: int,
    fps: int,
    frames: int,
    expected_bh_stride: int,
    wrong_align64_stride: int,
    *,
    max_bytes: int = 256 * 1024,
    bframes: int = 0,
    refs: int = 0,
    cqm_jvt: bool = False,
    min_std_y_thresh: float = 40.0,
) -> tuple[dict, bytes]:
    h264_path = out_dir / f"{sid}.h264"
    pts_path = out_dir / f"{sid}.pts"
    ref_path = out_dir / f"{sid}.ref"

    x264_parts = ["threads=1", "annexb=1", "repeat-headers=1", "aud=0", "scenecut=0"]
    if refs > 0:
        x264_parts.append(f"ref={refs}")
    if cqm_jvt:
        x264_parts.append("cqm=jvt")

    # Pipe deterministic RGB24 frames straight into ffmpeg libx264 (zero huge temp files)
    cmd = [
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{w}x{h}", "-r", str(fps),
        "-i", "pipe:0",
        "-vf", "scale=out_color_matrix=bt709:out_range=tv,format=yuv420p",
        "-c:v", "libx264", "-preset", "medium", "-profile:v", "high",
        "-pix_fmt", "yuv420p", "-g", str(frames), "-keyint_min", str(frames),
        "-bf", str(bframes), "-crf", "14",
        "-x264-params", ":".join(x264_parts),
        "-color_primaries", "bt709", "-color_trc", "bt709",
        "-colorspace", "bt709", "-color_range", "tv",
        "-f", "h264", str(h264_path),
    ]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert proc.stdin is not None
    try:
        for fi in range(frames):
            proc.stdin.write(build_rp8_pattern_rgb24(w, h, fi))
        proc.stdin.close()
    except BrokenPipeError:
        pass
    out_txt = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"{sid}: ffmpeg libx264 encode failed ({rc}): {out_txt}")

    raw_bytes = h264_path.read_bytes()
    assert 4096 <= len(raw_bytes) <= max_bytes, (
        f"{sid}: unexpected bitstream size {len(raw_bytes)}B (want 4KiB..{max_bytes}B)"
    )

    # Verify dimensions & frame count via ffprobe
    probe = json.loads(run_checked([
        "ffprobe", "-v", "error", "-select_streams", "v:0",
        "-count_frames", "-show_entries", "stream=codec_name,width,height,pix_fmt,nb_read_frames",
        "-of", "json", str(h264_path),
    ]))
    st = probe["streams"][0]
    assert int(st["width"]) == w and int(st["height"]) == h, f"{sid}: bad probe dims {st}"
    assert int(st["nb_read_frames"]) == frames, f"{sid}: bad frame count {st}"

    pts_list = [(int(round(i * 1_000_000.0 / fps)), 1 if i == 0 else 0) for i in range(frames)]
    write_pts_file(pts_path, pts_list)

    # Generate DVRF .ref for CPU NV12 verification and check 0% bottom15 zero pixels
    sample_indices = sorted(set([0, 2, 5, frames - 1]))
    step_x, step_y = 4, 4
    raw_fmt = "yuv420p"
    y_plane_bytes = w * h
    uv_plane_bytes = (w // 2) * (h // 2)
    frame_bytes = y_plane_bytes + 2 * uv_plane_bytes
    grid_w = (w + step_x - 1) // step_x
    grid_h = (h + step_y - 1) // step_y
    uv_w, uv_h = w // 2, h // 2
    uv_step_x, uv_step_y = step_x // 2, step_y // 2
    uv_grid_w = (uv_w + uv_step_x - 1) // uv_step_x
    uv_grid_h = (uv_h + uv_step_y - 1) // uv_step_y

    dec_p = subprocess.Popen(
        [
            "ffmpeg", "-hide_banner", "-loglevel", "error",
            "-i", str(h264_path),
            "-f", "rawvideo", "-pix_fmt", raw_fmt, "-",
        ],
        stdout=subprocess.PIPE,
    )
    assert dec_p.stdout is not None
    decoded_frames = 0
    sampled_records = []
    min_std_y = 9999.0
    max_std_y = 0.0
    max_bot15_zero_pct = 0.0
    bot_y0 = (h * 85) // 100
    sample_set = set(sample_indices)
    try:
        while True:
            buf = bytearray()
            while len(buf) < frame_bytes:
                c = dec_p.stdout.read(frame_bytes - len(buf))
                if not c:
                    break
                buf.extend(c)
            if not buf:
                break
            assert len(buf) == frame_bytes
            fidx = decoded_frames
            decoded_frames += 1

            u_off0 = y_plane_bytes
            v_off0 = y_plane_bytes + uv_plane_bytes
            b_tot = 0
            b_zero = 0
            for ry in range(bot_y0, h, 2):
                y_row = buf[ry * w:ry * w + w]
                uv_ry = ry // 2
                u_row = buf[u_off0 + uv_ry * uv_w:u_off0 + uv_ry * uv_w + uv_w]
                v_row = buf[v_off0 + uv_ry * uv_w:v_off0 + uv_ry * uv_w + uv_w]
                for cx in range(0, w, 2):
                    b_tot += 1
                    if y_row[cx] <= 8 and u_row[cx // 2] <= 8 and v_row[cx // 2] <= 8:
                        b_zero += 1
            zpct = (100.0 * b_zero / b_tot) if b_tot else 0.0
            if zpct > max_bot15_zero_pct:
                max_bot15_zero_pct = zpct

            if fidx in sample_set:
                y_out = bytearray()
                sum_v = 0.0
                sum_v2 = 0.0
                cnt = 0
                for ry in range(0, h, step_y):
                    ro = ry * w
                    sl = buf[ro:ro + w:step_x]
                    y_out.extend(sl)
                    for v in sl:
                        sum_v += v
                        sum_v2 += v * v
                        cnt += 1
                mean_y = sum_v / cnt if cnt else 0.0
                var_y = (sum_v2 / cnt - mean_y * mean_y) if cnt else 0.0
                std_y = math.sqrt(var_y) if var_y > 0.0 else 0.0
                min_std_y = min(min_std_y, std_y)
                max_std_y = max(max_std_y, std_y)

                uv_out = bytearray()
                for ry in range(0, uv_h, uv_step_y):
                    ro = ry * uv_w
                    u_row = buf[u_off0 + ro:u_off0 + ro + uv_w:uv_step_x]
                    v_row = buf[v_off0 + ro:v_off0 + ro + uv_w:uv_step_x]
                    for ui, vi in zip(u_row, v_row):
                        uv_out.append(ui)
                        uv_out.append(vi)
                assert len(y_out) == grid_w * grid_h
                assert len(uv_out) == uv_grid_w * uv_grid_h * 2
                sampled_records.append((fidx, bytes(y_out), bytes(uv_out), std_y, mean_y))
    finally:
        dec_p.stdout.close()
        rc2 = dec_p.wait()
    assert rc2 == 0 and decoded_frames == frames
    assert max_bot15_zero_pct == 0.0, f"{sid}: bottom15 has zero pixels ({max_bot15_zero_pct:.3f}%)"
    assert min_std_y >= min_std_y_thresh, f"{sid}: min_std_y {min_std_y:.2f} < {min_std_y_thresh:.1f}"

    with ref_path.open("wb") as rf:
        rf.write(struct.pack(
            "<12I",
            REF_MAGIC, REF_VERSION, w, h, 8,
            step_x, step_y, grid_w, grid_h, len(sampled_records), decoded_frames, 0,
        ))
        for fidx, y_bytes, uv_bytes, std_y, mean_y in sampled_records:
            rf.write(struct.pack("<4I2f", fidx, len(y_bytes), len(uv_bytes), 1, float(std_y), float(mean_y)))
            rf.write(y_bytes)
            rf.write(uv_bytes)

    rec = {
        "id": sid, "width": w, "height": h, "fps": fps, "frames": frames,
        "codec": "h264", "bit_depth": 8, "bframes": (bframes > 0),
        "cqm_jvt": cqm_jvt,
        "expected_bh_stride": expected_bh_stride,
        "wrong_align64_stride": wrong_align64_stride,
        "files": {
            "annexb": {"name": h264_path.name, "bytes": h264_path.stat().st_size, "sha256": sha256_file(h264_path)},
            "pts": {"name": pts_path.name, "bytes": pts_path.stat().st_size, "sha256": sha256_file(pts_path)},
            "ref": {"name": ref_path.name, "bytes": ref_path.stat().st_size, "sha256": sha256_file(ref_path)},
        },
        "ref_file": ref_path.name,
        "ref_bytes": ref_path.stat().st_size,
        "ref_sha256": sha256_file(ref_path),
        "ref_min_std_y": round(min_std_y, 3),
        "ref_max_std_y": round(max_std_y, 3),
        "ref_max_bot15_zero_pct": round(max_bot15_zero_pct, 4),
        "ref_sample_frames": sample_indices,
    }
    print(f"[OK] {sid:30s} {w}x{h}@{fps} {frames}f h264={len(raw_bytes)/1024:.1f}KiB "
          f"stride={expected_bh_stride}(!={wrong_align64_stride}) std_y={min_std_y:.1f}", flush=True)
    return rec, raw_bytes


def emit_rp8_embedded_header(header_path: Path, rp8a_bytes: bytes, rp8b_bytes: bytes) -> None:
    """Emit compact C11 header embedding rp8a (1440x810) and rp8b (1080x1920) H.264 streams."""
    def fmt_array(name: str, data: bytes) -> list[str]:
        out = [f"static const uint8_t {name}[{len(data)}u] = {{"]
        for i in range(0, len(data), 16):
            chunk = ", ".join(f"0x{b:02x}u" for b in data[i:i + 16])
            out.append(f"    {chunk},")
        out.append("};")
        return out

    lines = [
        "/* Auto-generated by generate_vpu_realplayer_streams.py - DO NOT EDIT BY HAND */",
        "#ifndef DIJUN_VPU_REALPLAYER_RP8_STREAMS_H",
        "#define DIJUN_VPU_REALPLAYER_RP8_STREAMS_H",
        "",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        "#define DIJUN_RP8A_WIDTH   1440u",
        "#define DIJUN_RP8A_HEIGHT  810u",
        "#define DIJUN_RP8A_FPS     25u",
        "#define DIJUN_RP8A_FRAMES  10u",
        "#define DIJUN_RP8A_STRIDE  1536u",
        "#define DIJUN_RP8A_BAD64   1472u",
        "",
        "#define DIJUN_RP8B_WIDTH   1080u",
        "#define DIJUN_RP8B_HEIGHT  1920u",
        "#define DIJUN_RP8B_FPS     25u",
        "#define DIJUN_RP8B_FRAMES  10u",
        "#define DIJUN_RP8B_STRIDE  1152u",
        "#define DIJUN_RP8B_BAD64   1088u",
        "",
    ]
    lines.extend(fmt_array("k_dijun_rp8a_1440x810_h264", rp8a_bytes))
    lines.append("")
    lines.extend(fmt_array("k_dijun_rp8b_1080x1920_h264", rp8b_bytes))
    lines.append("")
    lines.append("#endif /* DIJUN_VPU_REALPLAYER_RP8_STREAMS_H */")
    header_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[OK] Emitted embedded rp8 header: {header_path.name} "
          f"(rp8a={len(rp8a_bytes)}B + rp8b={len(rp8b_bytes)}B = {(len(rp8a_bytes)+len(rp8b_bytes))/1024:.1f}KiB)",
          flush=True)


def generate_rp9_ultrawide_lolm_streams(out_dir: Path) -> list[dict]:
    """Generate NEW-P ultrawide landscape (3360x1440 / 1680x720), non-16/64 cropped
    ultrawide (3352x1432 / 1672x712), and standard 1080p / 4K H.264 test streams."""
    specs = [
        ("rp9a_lolm_3360x1440_h264",            3360, 1440, 30, 10, 3456, 3392, 1024 * 1024, 0, 0, False),
        ("rp9b_lolm_1680x720_h264",             1680,  720, 30, 10, 1792, 1728,  512 * 1024, 0, 0, False),
        ("rp9c_lolm_3360x1440_bframe_cqm_h264", 3360, 1440, 30, 12, 3456, 3392, 1024 * 1024, 2, 4, True),
        ("rp9d_lolm_1680x720_bframe_cqm_h264",  1680,  720, 30, 12, 1792, 1728,  512 * 1024, 2, 5, True),
        ("rp9e_crop_3352x1432_h264",            3352, 1432, 30,  8, 3456, 3392, 1024 * 1024, 0, 0, False),
        ("rp9f_crop_1672x712_h264",             1672,  712, 30,  8, 1792, 1728,  512 * 1024, 0, 0, False),
        ("rp9g_std_1920x1080_h264",             1920, 1080, 30, 10, 1920, 1856,  768 * 1024, 2, 4, False),
        ("rp9h_std_3840x2160_h264",             3840, 2160, 30,  8, 3840, 3776, 2048 * 1024, 2, 4, False),
    ]
    out_recs: list[dict] = []
    for sid, w, h, fps, frames, sb, bad64, max_b, bf, refs, cqm in specs:
        rec, _ = generate_rp8_non128_stride_one(
            out_dir, sid, w, h, fps, frames, sb, bad64,
            max_bytes=max_b, bframes=bf, refs=refs, cqm_jvt=cqm,
            min_std_y_thresh=25.0 if w > 1920 else 40.0,
        )
        out_recs.append(rec)
    return out_recs


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate real-player VPU acceptance test streams")
    ap.add_argument("--out-dir", required=True, help="Output streams directory")
    ap.add_argument("--emit-rp8-header", default="", help="Optional C header output path for embedded rp8a/rp8b H.264 streams")
    ap.add_argument("--only-rp9", action="store_true", help="Generate only NEW-P rp9 ultrawide/1080p/4K streams without touching rp1..rp8")
    args = ap.parse_args()

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    if args.only_rp9:
        r9_recs = generate_rp9_ultrawide_lolm_streams(out_dir)
        mpath = out_dir / "rp9_ultrawide_manifest.json"
        mpath.write_text(json.dumps({
            "schema_version": 1,
            "task_id": "NEW-P-ULTRAWIDE-LOLM-VPU-OMX",
            "streams": r9_recs,
        }, indent=2) + "\n", encoding="utf-8")
        print(f"REALPLAYER_RP9_STREAMS_READY dir={out_dir} count={len(r9_recs)}", flush=True)
        return 0

    threads = max(4, os.cpu_count() or 8)

    r1, v1 = generate_rp1_imgo_720p(out_dir, threads)
    r2, v2 = generate_rp2_widescreen_1280x536(out_dir, threads)
    r3, v3 = generate_rp3_aimax_1920x804_10bit(out_dir, threads)
    r8a, rp8a_bytes = generate_rp8_non128_stride_one(
        out_dir, "rp8a_aimax_1440x810_h264", 1440, 810, 25, 10, 1536, 1472,
    )
    r8b, rp8b_bytes = generate_rp8_non128_stride_one(
        out_dir, "rp8b_portrait_1080x1920_h264", 1080, 1920, 25, 10, 1152, 1088,
    )
    r9_recs = generate_rp9_ultrawide_lolm_streams(out_dir)

    if args.emit_rp8_header:
        emit_rp8_embedded_header(Path(args.emit_rp8_header).resolve(), rp8a_bytes, rp8b_bytes)

    vis_path = out_dir / "rp_visual_refs.txt"
    write_visual_refs_txt(vis_path, [v1, v2, v3])

    manifest = {
        "schema_version": 2,
        "task_id": "MOD03-VPU-R3P7-REALPLAYER-STRIDE-SUITE",
        "source_generator": "ffmpeg testsrc2 + smptebars + deterministic rp8/rp9 stride geometric pattern (zero copyright / zero PII)",
        "streams": [r1, r2, r3, r8a, r8b] + r9_recs,
        "visual_refs_file": vis_path.name,
        "visual_refs_sha256": sha256_file(vis_path),
        "visual_refs": [v1, v2, v3],
    }
    manifest_path = out_dir / "rp_streams_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    total_bytes = sum(p.stat().st_size for p in out_dir.iterdir() if p.is_file())
    print(f"REALPLAYER_STREAMS_READY dir={out_dir} files={len(list(out_dir.iterdir()))} "
          f"total={total_bytes / (1024 * 1024):.2f} MiB", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
