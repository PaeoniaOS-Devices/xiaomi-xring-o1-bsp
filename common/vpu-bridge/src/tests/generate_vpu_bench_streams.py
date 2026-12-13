#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
generate_vpu_bench_streams.py - Deterministic, Privacy-Free VPU Benchmark Stream
& Reference Baseline Generator for Module #03 (MOD03-VPU-ONDEVICE-BENCH-SUITE).

Generates 11 hardware-decode benchmark bitstreams (720x1280 portrait non-64B aligned,
1080p60 H.264/HEVC/VP9/AV1, 4K60 HEVC 8-bit & 10-bit P010 HDR HLG BT.2020,
and true 8K30 7680x4320 HEVC/VP9/AV1) using pure mathematical ffmpeg `testsrc2`
motion patterns, extracts host-decoded compact full-frame grid reference files
(`.ref`, magic "DVRF") for exact on-device PSNR verification, validates every
generated stream via ffprobe + ffmpeg full decode, and emits `streams_manifest.json`.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import struct
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

REF_MAGIC = 0x46525644  # "DVRF" little-endian
REF_VERSION = 1

STREAMS = [
    {
        "id": "dec_720x1280_h264",
        "filename": "dec_720x1280_h264.h264",
        "codec": "h264",
        "container": "annexb",
        "width": 720,
        "height": 1280,
        "fps": 60,
        "frames": 60,
        "bit_depth": 8,
        "pix_fmt": "nv12",
        "hdr": "sdr",
        "step_x": 4,
        "step_y": 4,
        "min_fps": 120.0,
    },
    {
        "id": "dec_720x1280_hevc",
        "filename": "dec_720x1280_hevc.h265",
        "codec": "hevc",
        "container": "annexb",
        "width": 720,
        "height": 1280,
        "fps": 60,
        "frames": 60,
        "bit_depth": 8,
        "pix_fmt": "nv12",
        "hdr": "sdr",
        "step_x": 4,
        "step_y": 4,
        "min_fps": 120.0,
    },
    {
        "id": "dec_1080p60_h264",
        "filename": "dec_1080p60_h264.h264",
        "codec": "h264",
        "container": "annexb",
        "width": 1920,
        "height": 1080,
        "fps": 60,
        "frames": 60,
        "bit_depth": 8,
        "pix_fmt": "nv12",
        "hdr": "sdr",
        "step_x": 8,
        "step_y": 8,
        "min_fps": 120.0,
    },
    {
        "id": "dec_1080p60_hevc",
        "filename": "dec_1080p60_hevc.h265",
        "codec": "hevc",
        "container": "annexb",
        "width": 1920,
        "height": 1080,
        "fps": 60,
        "frames": 60,
        "bit_depth": 8,
        "pix_fmt": "nv12",
        "hdr": "sdr",
        "step_x": 8,
        "step_y": 8,
        "min_fps": 120.0,
    },
    {
        "id": "dec_1080p60_vp9",
        "filename": "dec_1080p60_vp9.ivf",
        "codec": "vp9",
        "container": "ivf",
        "width": 1920,
        "height": 1080,
        "fps": 60,
        "frames": 60,
        "bit_depth": 8,
        "pix_fmt": "nv12",
        "hdr": "sdr",
        "step_x": 8,
        "step_y": 8,
        "min_fps": 120.0,
    },
    {
        "id": "dec_1080p60_av1",
        "filename": "dec_1080p60_av1.ivf",
        "codec": "av1",
        "container": "ivf",
        "width": 1920,
        "height": 1080,
        "fps": 60,
        "frames": 60,
        "bit_depth": 8,
        "pix_fmt": "nv12",
        "hdr": "sdr",
        "step_x": 8,
        "step_y": 8,
        "min_fps": 120.0,
    },
    {
        "id": "dec_4k60_hevc_8bit",
        "filename": "dec_4k60_hevc_8bit.h265",
        "codec": "hevc",
        "container": "annexb",
        "width": 3840,
        "height": 2160,
        "fps": 60,
        "frames": 60,
        "bit_depth": 8,
        "pix_fmt": "nv12",
        "hdr": "sdr",
        "step_x": 16,
        "step_y": 16,
        "min_fps": 60.0,
    },
    {
        "id": "dec_4k60_hevc_p010",
        "filename": "dec_4k60_hevc_p010.h265",
        "codec": "hevc",
        "container": "annexb",
        "width": 3840,
        "height": 2160,
        "fps": 60,
        "frames": 60,
        "bit_depth": 10,
        "pix_fmt": "p010",
        "hdr": "hlg_bt2020",
        "step_x": 16,
        "step_y": 16,
        "min_fps": 60.0,
    },
    {
        "id": "dec_8k30_hevc",
        "filename": "dec_8k30_hevc.h265",
        "codec": "hevc",
        "container": "annexb",
        "width": 7680,
        "height": 4320,
        "fps": 30,
        "frames": 30,
        "bit_depth": 8,
        "pix_fmt": "nv12",
        "hdr": "sdr",
        "step_x": 32,
        "step_y": 32,
        "min_fps": 30.0,
    },
    {
        "id": "dec_8k30_vp9",
        "filename": "dec_8k30_vp9.ivf",
        "codec": "vp9",
        "container": "ivf",
        "width": 7680,
        "height": 4320,
        "fps": 30,
        "frames": 30,
        "bit_depth": 8,
        "pix_fmt": "nv12",
        "hdr": "sdr",
        "step_x": 32,
        "step_y": 32,
        "min_fps": 30.0,
    },
    {
        "id": "dec_8k30_av1",
        "filename": "dec_8k30_av1.ivf",
        "codec": "av1",
        "container": "ivf",
        "width": 7680,
        "height": 4320,
        "fps": 30,
        "frames": 30,
        "bit_depth": 8,
        "pix_fmt": "nv12",
        "hdr": "sdr",
        "step_x": 32,
        "step_y": 32,
        "min_fps": 30.0,
    },
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_encode_cmd(spec: dict, out_path: Path, threads: int) -> list[str]:
    w = spec["width"]
    h = spec["height"]
    fps = spec["fps"]
    frames = spec["frames"]
    codec = spec["codec"]
    bit_depth = spec["bit_depth"]
    hdr = spec["hdr"]

    src_filter = f"testsrc2=size={w}x{h}:rate={fps}:alpha=0"
    cmd = [
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-f", "lavfi", "-i", src_filter,
        "-frames:v", str(frames),
        "-an", "-sn", "-dn",
    ]

    if codec == "h264":
        cmd += [
            "-c:v", "libx264",
            "-preset", "medium",
            "-profile:v", "high",
            "-pix_fmt", "yuv420p",
            "-g", "30",
            "-bf", "0",
            "-crf", "24",
            "-x264-params", f"threads={threads}:annexb=1:repeat-headers=1:aud=0:scenecut=0",
            "-color_primaries", "bt709",
            "-color_trc", "bt709",
            "-colorspace", "bt709",
            "-color_range", "tv",
            "-f", "h264",
            str(out_path),
        ]
    elif codec == "hevc":
        is_8k = (w >= 7680)
        is_10 = (bit_depth == 10)
        crf = "28" if is_8k else "24"
        preset = "fast" if is_8k else "medium"
        x265_params = [
            f"pools={threads}",
            "bframes=0",
            "repeat-headers=1",
            "aud=0",
            "scenecut=0",
            "keyint=30",
            "min-keyint=30",
            "log-level=error",
        ]
        if hdr == "hlg_bt2020":
            x265_params += [
                "colorprim=bt2020",
                "transfer=arib-std-b67",
                "colormatrix=bt2020nc",
                "range=limited",
            ]
        else:
            x265_params += [
                "colorprim=bt709",
                "transfer=bt709",
                "colormatrix=bt709",
                "range=limited",
            ]
        cmd += [
            "-c:v", "libx265",
            "-preset", preset,
            "-profile:v", "main10" if is_10 else "main",
            "-pix_fmt", "yuv420p10le" if is_10 else "yuv420p",
            "-crf", crf,
            "-x265-params", ":".join(x265_params),
        ]
        if hdr == "hlg_bt2020":
            cmd += [
                "-color_primaries", "bt2020",
                "-color_trc", "arib-std-b67",
                "-colorspace", "bt2020nc",
                "-color_range", "tv",
            ]
        else:
            cmd += [
                "-color_primaries", "bt709",
                "-color_trc", "bt709",
                "-colorspace", "bt709",
                "-color_range", "tv",
            ]
        cmd += ["-f", "hevc", str(out_path)]
    elif codec == "vp9":
        is_8k = (w >= 7680)
        cmd += [
            "-c:v", "libvpx-vp9",
            "-pix_fmt", "yuv420p",
            "-b:v", "0",
            "-crf", "34" if is_8k else "30",
            "-g", "30",
            "-lag-in-frames", "0",
            "-auto-alt-ref", "0",
            "-row-mt", "1",
            "-tile-columns", "3" if is_8k else "2",
            "-tile-rows", "1" if is_8k else "0",
            "-threads", str(threads),
            "-cpu-used", "6" if is_8k else "4",
            "-deadline", "realtime" if is_8k else "good",
            "-color_primaries", "bt709",
            "-color_trc", "bt709",
            "-colorspace", "bt709",
            "-color_range", "tv",
            "-f", "ivf",
            str(out_path),
        ]
    elif codec == "av1":
        is_8k = (w >= 7680)
        # SVT-AV1 supports up to 8192x4320 with fast multi-thread encoding and pred-struct=1 (low-delay IPPP)
        svt_params = [
            f"lp={threads}",
            "pred-struct=1",
            "keyint=30",
            "tile-columns=2" if is_8k else "tile-columns=1",
            "tile-rows=1" if is_8k else "tile-rows=0",
            "color-primaries=1",
            "transfer-characteristics=1",
            "matrix-coefficients=1",
            "color-range=0",
        ]
        cmd += [
            "-c:v", "libsvtav1",
            "-pix_fmt", "yuv420p",
            "-preset", "10" if is_8k else "8",
            "-crf", "36" if is_8k else "30",
            "-svtav1-params", ":".join(svt_params),
            "-f", "ivf",
            str(out_path),
        ]
    else:
        raise ValueError(f"Unsupported codec: {codec}")
    return cmd


def extract_ref_and_verify(spec: dict, bs_path: Path, ref_path: Path) -> dict:
    w = spec["width"]
    h = spec["height"]
    frames = spec["frames"]
    bit_depth = spec["bit_depth"]
    step_x = spec["step_x"]
    step_y = spec["step_y"]
    assert step_x % 2 == 0 and step_y % 2 == 0

    # 1. ffprobe metadata verification
    probe_out = subprocess.check_output(
        [
            "ffprobe", "-v", "error", "-select_streams", "v:0",
            "-show_entries", "stream=codec_name,width,height,pix_fmt,color_primaries,color_transfer,color_space,profile",
            "-of", "json", str(bs_path),
        ],
        text=True,
    )
    pdata = json.loads(probe_out)
    assert pdata.get("streams"), f"ffprobe found no video stream in {bs_path}"
    st = pdata["streams"][0]
    assert int(st["width"]) == w and int(st["height"]) == h, (
        f"{spec['id']}: dimension mismatch {st['width']}x{st['height']} != {w}x{h}"
    )
    if bit_depth == 10:
        assert "10" in st.get("pix_fmt", ""), f"{spec['id']}: expected 10-bit pix_fmt, got {st.get('pix_fmt')}"
        if spec["hdr"] == "hlg_bt2020":
            assert st.get("color_primaries") == "bt2020", f"{spec['id']}: primaries={st.get('color_primaries')}"
            assert st.get("color_transfer") == "arib-std-b67", f"{spec['id']}: trc={st.get('color_transfer')}"

    # 2. Full decode via ffmpeg rawvideo pipe & extract exact strided Y + UV reference grid
    raw_fmt = "yuv420p10le" if bit_depth == 10 else "yuv420p"
    bps = 2 if bit_depth == 10 else 1
    y_plane_bytes = w * h * bps
    uv_plane_bytes = (w // 2) * (h // 2) * bps
    frame_bytes = y_plane_bytes + 2 * uv_plane_bytes

    sample_indices = sorted(set([0, frames // 2, frames - 1]))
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
                raise RuntimeError(f"{spec['id']}: truncated decoded frame {decoded_frames}: {len(buf)} != {frame_bytes}")

            fidx = decoded_frames
            decoded_frames += 1

            # Compute grid Y stddev on every frame, save Y+UV reference on sample_indices
            is_sample = fidx in sample_indices
            if is_sample or (fidx % 10 == 0):
                y_out = bytearray()
                sum_v = 0.0
                sum_v2 = 0.0
                cnt = 0
                if bit_depth == 8:
                    for ry in range(0, h, step_y):
                        row_off = ry * w
                        row_slice = buf[row_off:row_off + w:step_x]
                        if is_sample:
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
                            if is_sample:
                                y_out.extend(struct.pack("<H", v))
                            sum_v += v
                            sum_v2 += v * v
                            cnt += 1
                mean_y = sum_v / cnt if cnt else 0.0
                var_y = (sum_v2 / cnt - mean_y * mean_y) if cnt else 0.0
                std_y = math.sqrt(var_y) if var_y > 0.0 else 0.0
                if std_y < min_std_y:
                    min_std_y = std_y
                if std_y > max_std_y:
                    max_std_y = std_y

                if is_sample:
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
        raise RuntimeError(f"{spec['id']}: ffmpeg decode failed with rc={rc}")

    assert decoded_frames == frames, f"{spec['id']}: decoded {decoded_frames} != expected {frames}"
    assert min_std_y >= 20.0, f"{spec['id']}: decoded luma stddev too low ({min_std_y:.2f})"
    assert len(sampled_records) == len(sample_indices)

    # 3. Write compact .ref file
    with ref_path.open("wb") as rf:
        rf.write(
            struct.pack(
                "<12I",
                REF_MAGIC,
                REF_VERSION,
                w,
                h,
                bit_depth,
                step_x,
                step_y,
                grid_w,
                grid_h,
                len(sampled_records),
                decoded_frames,
                0,
            )
        )
        for fidx, y_bytes, uv_bytes, std_y, mean_y in sampled_records:
            rf.write(struct.pack("<4I2f", fidx, len(y_bytes), len(uv_bytes), 1, float(std_y), float(mean_y)))
            rf.write(y_bytes)
            rf.write(uv_bytes)

    return {
        "id": spec["id"],
        "file": bs_path.name,
        "ref_file": ref_path.name,
        "codec": spec["codec"],
        "container": spec["container"],
        "width": w,
        "height": h,
        "fps": spec["fps"],
        "frames": decoded_frames,
        "bit_depth": bit_depth,
        "pix_fmt": spec["pix_fmt"],
        "hdr": spec["hdr"],
        "min_fps": spec["min_fps"],
        "file_bytes": bs_path.stat().st_size,
        "ref_bytes": ref_path.stat().st_size,
        "sha256": sha256_file(bs_path),
        "ref_sha256": sha256_file(ref_path),
        "ffprobe_codec": st.get("codec_name"),
        "ffprobe_pix_fmt": st.get("pix_fmt"),
        "ffprobe_profile": st.get("profile"),
        "ffprobe_primaries": st.get("color_primaries", "unspecified"),
        "ffprobe_transfer": st.get("color_transfer", "unspecified"),
        "ffprobe_space": st.get("color_space", "unspecified"),
        "ref_step_x": step_x,
        "ref_step_y": step_y,
        "ref_grid_w": grid_w,
        "ref_grid_h": grid_h,
        "ref_sample_frames": sample_indices,
        "ref_min_std_y": round(min_std_y, 3),
        "ref_max_std_y": round(max_std_y, 3),
    }


def generate_one(spec: dict, out_dir: Path, threads_per_job: int) -> dict:
    bs_path = out_dir / spec["filename"]
    ref_path = out_dir / (spec["id"] + ".ref")
    cmd = build_encode_cmd(spec, bs_path, threads_per_job)
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"Encode failed for {spec['id']} ({p.returncode}): {p.stdout}")
    return extract_ref_and_verify(spec, bs_path, ref_path)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate deterministic privacy-free VPU benchmark streams")
    ap.add_argument("--out-dir", required=True, help="Output directory for generated streams and manifest")
    ap.add_argument("--jobs", type=int, default=4, help="Parallel encode jobs")
    args = ap.parse_args()

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    ncpu = os.cpu_count() or 8
    jobs = max(1, min(args.jobs, len(STREAMS)))
    threads_per_job = max(2, ncpu // jobs)

    # Encode heavy 8K jobs with higher thread budget first, others in parallel
    results: dict[str, dict] = {}
    heavy = [s for s in STREAMS if s["width"] >= 7680]
    light = [s for s in STREAMS if s["width"] < 7680]

    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        futs = {ex.submit(generate_one, s, out_dir, threads_per_job): s["id"] for s in light}
        for fut in concurrent.futures.as_completed(futs):
            sid = futs[fut]
            rec = fut.result()
            results[sid] = rec
            print(
                f"[OK] {sid:22s} {rec['width']}x{rec['height']}@{rec['fps']} {rec['frames']}f "
                f"bs={rec['file_bytes']/1024:.1f}KiB ref={rec['ref_bytes']/1024:.1f}KiB "
                f"std_y={rec['ref_min_std_y']:.1f}..{rec['ref_max_std_y']:.1f}",
                flush=True,
            )

    # Run 8K streams with full 16-core parallelism (2 jobs x 8 threads or 1x16)
    for s in heavy:
        rec = generate_one(s, out_dir, ncpu)
        results[s["id"]] = rec
        print(
            f"[OK] {s['id']:22s} {rec['width']}x{rec['height']}@{rec['fps']} {rec['frames']}f "
            f"bs={rec['file_bytes']/1024:.1f}KiB ref={rec['ref_bytes']/1024:.1f}KiB "
            f"std_y={rec['ref_min_std_y']:.1f}..{rec['ref_max_std_y']:.1f}",
            flush=True,
        )

    ordered = [results[s["id"]] for s in STREAMS]
    total_bs = sum(r["file_bytes"] for r in ordered)
    total_ref = sum(r["ref_bytes"] for r in ordered)
    manifest = {
        "schema_version": 1,
        "task_id": "MOD03-VPU-ONDEVICE-BENCH-SUITE",
        "source_generator": "ffmpeg testsrc2 pure algorithmic motion texture (zero copyright / zero PII)",
        "total_streams": len(ordered),
        "total_bitstream_bytes": total_bs,
        "total_ref_bytes": total_ref,
        "total_bytes": total_bs + total_ref,
        "streams": ordered,
    }
    manifest_path = out_dir / "streams_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(
        f"STREAMS_READY count={len(ordered)} total={(total_bs + total_ref) / (1024 * 1024):.2f} MiB "
        f"(bs={total_bs / (1024 * 1024):.2f} MiB, ref={total_ref / (1024 * 1024):.2f} MiB)",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
