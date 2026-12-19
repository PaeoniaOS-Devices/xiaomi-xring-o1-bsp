#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
CAM-S1 (R10-P1-6) Out-of-Tree Reproducible MIVI Asset Extractor, Recursive
DT_NEEDED Closure Builder, R10-P2-2 Sidecar Camera Dedup Planner, and
Deterministic EROFS Packer (`camera_os4050_assets_mivi.erofs`).

CRITICAL PRIVACY & ISOLATION INVARIANT:
  - Reads closed-source OS4.0.5.0 partitions and supplement assets strictly
    READ-ONLY from out-of-tree local paths.
  - Writes ALL temporary staging directories and generated `.erofs` images
    STRICTLY outside the Git repository (under NVMe scratch and delivery dirs).
  - NEVER commits or copies any closed-source `.so`, model, or `.erofs` into
    `src/xiaomi-dijun-bsp`.
"""
from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True

FIXED_TS = 1765929600  # 2025-12-17T00:00:00Z
DEFAULT_CAM_EROFS_UUID = "754e329d-3188-58ef-a526-fa2a2a6652d7"

# R8-r9 (b000018) super.img physical budget baseline (from 03_step3_pack_r8_r9_super.log & erofs_v2_64k_packer.py)
SUPER_GROUP_MAX_BYTES = 11_263_803_392       # 10,742.0 MiB (10.490 GiB)
R8R9_LOGICAL_SUM_BYTES = 7_730_679_808       # exact sum of 10 R8-r9 logical partitions
LP_ALIGN_OVERHEAD_BYTES = 8 * 1024 * 1024    # 8 MiB LP extent alignment overhead
RESERVE_64M_BYTES = 64 * 1024 * 1024         # 64 MiB board reserve budget
MIN_SUPER_HEADROOM_MIB = 2200.0
MIN_SUPER_HEADROOM_GIB = MIN_SUPER_HEADROOM_MIB / 1024.0  # 2.1484375 GiB (~2.15 GiB)
DOC_REF_BASELINE_MIB = 498.36                # historical reference figure in task spec

# Canonical 27 missing DT_NEEDED list from 方案-dijun相机ROM内置改造与统一原厂Provider定型-20261218.md §2.2
CANONICAL_27_DT_NEEDED: tuple[str, ...] = (
    # Multi-cam SAT, zoom, stereo calibration (5)
    "libmiSAT.so",
    "libMiStereoFactoryCalibAnalyzeBin.so",
    "libmiStereoCalibLib.so",
    "libmiZA.so",
    "libmpbase.so",
    # AI inference, segmentation, heterogeneous compute, Remosaic (9)
    "libxnn.so",
    "libopencl_loader.so",
    "libarc.ion.so",
    "libremosaiclib.so",
    "libremosaic_wrapper.so",
    "libmiaio_det_sceneseg.so",
    "libmiaio_head_seg.so",
    "libFaceCenterAlgo.so",
    "libMiEmojiEffect.so",
    # Color, HDR, filter, watermark typography, image IO (8)
    "libultrahdr.so",
    "libMiPhotoFilter.so",
    "libminikin.xiaomi.so",
    "libimage_io.so",
    "libmx_debanding.so",
    "libpiex.so",
    "libpng.so",
    "libshadowhook.so",
    # AIDL system & intent-aware interfaces (5)
    "vendor.xiaomi.hardware.aidl.intentaware-V1-impl.so",
    "vendor.xiaomi.hardware.aidl.intentaware-V1-ndk.so",
    "android.frameworks.cameraservice.common-V1-ndk.so",
    "android.frameworks.cameraservice.device-V2-ndk.so",
    "android.frameworks.cameraservice.service-V2-ndk.so",
)

# 15 stock suite libraries in odm/lib64/camera/suite/
CANONICAL_15_SUITE: tuple[str, ...] = (
    "librcam.suite.bayer2yuv.so",
    "librcam.suite.bypass_virtual.so",
    "librcam.suite.dummy_off_cap.so",
    "librcam.suite.dummy_realtime.so",
    "librcam.suite.mfnr.so",
    "librcam.suite.offline.so",
    "librcam.suite.offline_stats.so",
    "librcam.suite.offlineproc.so",
    "librcam.suite.prev_cap_sync.so",
    "librcam.suite.realtime.so",
    "librcam.suite.secure.so",
    "librcam.suite.yuv2heic.so",
    "librcam.suite.yuv2jpeg.so",
    "librcam.suite.yuvsplit.so",
    "librcam.suitetopo.so",
)

# Lightweight vendor/odm camera control & policy libraries from supplement (7.87 MiB raw).
# Note: odm/lib64/libdlrmsc_android15.so (13.23 MiB) is NOT pre-seeded here; it is pulled
# transitively by BFS only because odm/lib64/libremosaiclib.so has DT_NEEDED on it.
LIGHTWEIGHT_POLICY_BRIDGE_LIBS: tuple[str, ...] = (
    "vendor/lib64/com.xiaomi.camhal.extmodel.ec_diag_sys.so",
    "vendor/lib64/com.xiaomi.camhal.extmodel.ec_executor.so",
    "vendor/lib64/com.xiaomi.camhal.extmodel.intent_aware_sys.so",
    "vendor/lib64/com.xiaomi.camhal.submodel.rcamfrag.so",
    "vendor/lib64/com.xiaomi.camhal.use_overlap.so",
    "vendor/lib64/com.xiaomi.immunesystem.hook.mivi.so",
    "vendor/lib64/libcamera2ndk_vendor.so",
    "vendor/lib64/libspatial_dapottcameracontrol.so",
    "vendor/lib64/libmialgo.so",
    "vendor/lib64/libmialgoengine_custom.so",
    "vendor/lib64/libmicamera_hal_policy.so",
    "vendor/lib64/libziparchive.so",
    "odm/lib64/librcam_rci_bokeh_policy.so",
)

# Optional slim profile drops 6 niche heavy plugins so their exclusive >250 MiB libs are omitted
# while maintaining strict missing_dt_needed == 0.
SLIM_EXCLUDED_PLUGINS: frozenset[str] = frozenset({
    "odm/lib64/camera/plugins/common/com.xiaomi.plugin.arcsoftAP.so",
    "odm/lib64/camera/plugins/common/com.xiaomi.plugin.arcsoftSSSH.so",
    "odm/lib64/camera/plugins/com.xiaomi.plugin.arcsoftPT.so",
    "odm/lib64/camera/plugins/common/com.xiaomi.plugin.edof.so",
    "odm/lib64/camera/plugins/common/com.xiaomi.plugin.supermoon.so",
    "odm/lib64/camera/plugins/common/com.xiaomi.plugin.GestureEffects.so",
})

# Curated essential lightweight models & Hald8Color watermark typography from supplement odm/etc/camera/.
# Explicitly excludes ~1,028 MiB of giant offline models (unet.minn 237.9 MiB,
# resources/ 245.8 MiB, decoder/encoder.minn 125.8 MiB, f25_lg_*.dat 48.0 MiB,
# gan*.minn 84.1 MiB, facesr* 38.2 MiB, sg_depth/refine_head/portrait_blur 83.7 MiB, etc.).
CURATED_LIGHTWEIGHT_MODELS: tuple[str, ...] = (
    # Hald8Color watermark typography (excludes duplicate MiSansVF.ttf 19.16 MiB & emoji font)
    "odm/etc/camera/xiaomi/watermark/MiSans-Regular.ttf",
    "odm/etc/camera/xiaomi/watermark/MiSans-Medium.ttf",
    "odm/etc/camera/xiaomi/watermark/MiSans-Demibold.ttf",
    # Optical zoom fusion & lens calibration tables
    "odm/etc/camera/fusion_models/fusion_model",
    "odm/etc/camera/O2_v620_OF.bin",
    "odm/etc/camera/O2_v620_SX.bin",
    # Wide / UW / Front lens distortion correction models
    "odm/etc/camera/jiiganLdcWide/ldc_cap_model",
    "odm/etc/camera/jiiganLdcUW/ldc_cap_model",
    "odm/etc/camera/jiiganLdcFront/ldc_cap_model",
    # Core portrait / face detection / hair / segmentation / dual-cam bokeh lightweight models
    "odm/etc/camera/fd.minn",
    "odm/etc/camera/ld.minn",
    "odm/etc/camera/landmark_mage210.minn",
    "odm/etc/camera/colorfix.minn",
    "odm/etc/camera/human_hair_detect/det_human_hair_320_pcq_onnx_xnn.minn",
    "odm/etc/camera/scene_human_seg_512/human_seg_512_neg_iter40000_240126_with_softmax_onnx_xnn.minn",
    "odm/etc/camera/sg_head_model",
    "odm/etc/camera/dualcam_capture_mono_quan8.minn",
    "odm/etc/camera/dualcam_caputre_h512w512_quan16.minn",
    # Core ASD / AI highlight / AF tracking lightweight models
    "odm/etc/camera/aifd_fa_result.dat",
    "odm/etc/camera/aihighlight_exp_gb_xnn.minn",
    "odm/etc/camera/aihighlight_eyes_xnn.minn",
    "odm/etc/camera/aihighlight_feature_xnn.minn",
    "odm/etc/camera/aihighlight_head_xnn.minn",
    "odm/etc/camera/model_ai_pp2pd0.minn",
    "odm/etc/camera/model_ai_pp2pd0_small.minn",
    "odm/etc/camera/af_track_backbone_xnn.minn",
    "odm/etc/camera/af_track_head_xnn.minn",
    "odm/etc/camera/af_saliency_xnn.minn",
    "odm/etc/camera/af_detect_3rd_xnn.minn",
    "odm/etc/camera/af_class_all_xnn.minn",
    "odm/etc/camera/af_class_human_xnn.minn",
    "odm/etc/camera/af_classify_xnn.minn",
    "odm/etc/camera/cls.minn",
    "odm/etc/camera/scene_cls/multi_task_iter_15000_0922_hx1105_onnx_xnn.minn",
    "odm/etc/camera/scene_cls_inout/single_task_inout_0324_yijia_1101hx_onnx_xnn.minn",
)

# Subdirectories in sidecar_m4_unified.erofs that belong to camera (R10-P2-2 consolidation)
SIDECAR_CAMERA_SUBDIRS: tuple[str, ...] = (
    "odm/etc/camera",
    "odm/lib64/camera",
)


def c_env() -> dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["TZ"] = "UTC"
    env["SOURCE_DATE_EPOCH"] = str(FIXED_TS)
    return env


def guard_nvme_path(path: Path, label: str) -> None:
    resolved = path.resolve()
    s = resolved.as_posix()
    if s == "/tmp" or s.startswith("/tmp/") or s == "/dev/shm" or s.startswith("/dev/shm/"):
        raise ValueError(f"{label} MUST reside on NVMe disk, not RAM tmpfs ({resolved})")


def guard_not_in_git_repo(path: Path, label: str) -> None:
    cur = path.resolve()
    for anc in (cur, *cur.parents):
        if (anc / ".git").exists() and anc.name.startswith("xiaomi-dijun-bsp"):
            raise ValueError(f"{label} MUST NOT be placed inside Git repo {anc}: {cur}")


def safe_clean_dir(target: Path) -> None:
    if not target.exists():
        return
    for root, dirs, files in os.walk(target, topdown=False, followlinks=False):
        rp = Path(root)
        for fn in files:
            p = rp / fn
            if p.is_symlink() or p.is_file():
                p.unlink()
        for dn in dirs:
            dp = rp / dn
            if dp.is_symlink():
                dp.unlink()
            else:
                dp.rmdir()
    if target.is_symlink():
        target.unlink()
    else:
        target.rmdir()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_elf_file(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    try:
        with path.open("rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def readelf_dt_needed(path: Path) -> list[str]:
    r = subprocess.run(
        ["readelf", "-d", str(path)],
        env=c_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode != 0:
        return []
    return re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", r.stdout)


def erofs_cat_to_file(img: Path, erofs_path: str, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    with dst.open("wb") as out_f:
        r = subprocess.run(
            ["dump.erofs", "--cat", f"--path={erofs_path}", str(img)],
            env=c_env(),
            stdout=out_f,
            stderr=subprocess.PIPE,
            check=False,
        )
    if r.returncode != 0:
        raise RuntimeError(f"dump.erofs --cat {img}:{erofs_path} failed: {r.stderr.decode(errors='replace')}")


def erofs_read_symlink_target(img: Path, erofs_path: str) -> str:
    r = subprocess.run(
        ["dump.erofs", "--cat", f"--path={erofs_path}", str(img)],
        env=c_env(),
        capture_output=True,
        check=False,
    )
    if r.returncode != 0:
        raise RuntimeError(
            f"dump.erofs --cat symlink {img}:{erofs_path} failed: {r.stderr.decode(errors='replace')}"
        )
    target = r.stdout.decode("utf-8", errors="strict").strip("\x00\r\n")
    if not target:
        raise RuntimeError(f"Empty EROFS symlink target at {img}:{erofs_path}")
    return target


def resolve_erofs_entry_for_extract(
    img: Path,
    part_name: str,
    epath: str,
    ftyp: int,
    path_ftyp_map: dict[str, int],
    *,
    read_link_fn=None,
    max_hops: int = 8,
) -> str:
    """Resolve an indexed EROFS entry to a regular file (ftyp==1).
    Chases symlinks (ftyp==7) strictly within the same partition and raises
    explicit RuntimeError on dangling, cyclic, cross-partition, or escaped links."""
    if ftyp == 1:
        return epath
    if ftyp != 7:
        raise RuntimeError(f"Unsupported EROFS ftyp={ftyp} for {part_name}.img:{epath}")
    reader = read_link_fn or (lambda p: erofs_read_symlink_target(img, p))
    cur = epath
    visited: set[str] = {cur}
    for _ in range(max_hops):
        raw_target = reader(cur)
        if raw_target.startswith("/"):
            pref = f"/{part_name}/"
            if raw_target.startswith(pref):
                nxt = posixpath.normpath("/" + raw_target[len(pref):])
            elif raw_target.startswith("/lib64/"):
                nxt = posixpath.normpath(raw_target)
            else:
                raise RuntimeError(
                    f"Cross-partition or unsafe EROFS symlink ftyp=7: {part_name}.img:{cur} -> {raw_target}"
                )
        else:
            nxt = posixpath.normpath(posixpath.join(posixpath.dirname(cur), raw_target))
        if not nxt.startswith("/lib64/") or nxt == "/lib64/" or nxt.startswith("/.."):
            raise RuntimeError(f"Escaped EROFS symlink ftyp=7: {part_name}.img:{cur} -> {raw_target}")
        if nxt in visited:
            raise RuntimeError(f"Cyclic EROFS symlink ftyp=7: {part_name}.img:{epath} -> {nxt}")
        visited.add(nxt)
        ntyp = path_ftyp_map.get(nxt)
        if ntyp == 1:
            return nxt
        if ntyp == 7:
            cur = nxt
            continue
        raise RuntimeError(
            f"Dangling or unresolved EROFS symlink ftyp=7: {part_name}.img:{epath} -> {nxt} (ftyp={ntyp})"
        )
    raise RuntimeError(f"EROFS symlink ftyp=7 exceeded max_hops={max_hops}: {part_name}.img:{epath}")


def validate_rcam_control_settings_text(text: str, source_label: str = "RCamControlSettings.txt") -> None:
    """Assert S5-CAMERA-R10 enabaleAIAwb=0 guard is explicitly present, uncommented,
    and never overridden by an active non-zero enabaleAIAwb entry."""
    active_vals = re.findall(r"(?m)^\s*enabaleAIAwb\s*=\s*([^\s#]+)", text)
    if not active_vals or any(v != "0" for v in active_vals):
        raise RuntimeError(
            f"S5-CAMERA-R10 guard invalid: {source_label} MUST contain active enabaleAIAwb=0 "
            f"(found={active_vals!r})"
        )


def erofs_index_lib64(img: Path, part_name: str) -> dict[str, list[tuple[str, str, int]]]:
    """Recursively index *.so* files under /lib64 of an OS4.0.5.0 EROFS partition."""
    found: dict[str, list[tuple[str, str, int]]] = {}
    q: deque[str] = deque(["/lib64"])
    seen: set[str] = set()
    env = c_env()
    while q:
        cur = q.popleft()
        if cur in seen:
            continue
        seen.add(cur)
        r = subprocess.run(
            ["dump.erofs", "--ls", f"--path={cur}", str(img)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode != 0:
            continue
        for ln in r.stdout.splitlines():
            m = re.match(r"^\s*\d+\s+(\d+)\s+(.+)$", ln)
            if not m:
                continue
            ftyp, name = int(m.group(1)), m.group(2)
            if name in (".", ".."):
                continue
            full = f"{cur}/{name}"
            if ftyp == 2:
                q.append(full)
            elif ftyp in (1, 7) and (name.endswith(".so") or ".so." in name):
                found.setdefault(name, []).append((part_name, full, ftyp))
    return found


def copy_file_preserve(src: Path, dst: Path, mode: int | None = None) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() or dst.is_symlink():
        dst.unlink()
    shutil.copyfile(src, dst)
    if mode is not None:
        os.chmod(dst, mode)
    else:
        st_mode = src.stat().st_mode & 0o777
        os.chmod(dst, st_mode if st_mode else 0o644)


def copy_tree_clean(src: Path, dst: Path) -> None:
    """Copy a directory tree (files + symlinks) cleanly without invoking external shell rm."""
    safe_clean_dir(dst)
    for root, dirs, files in os.walk(src, followlinks=False):
        rp = Path(root)
        rel = rp.relative_to(src)
        out_dir = dst / rel
        out_dir.mkdir(parents=True, exist_ok=True)
        for dn in dirs:
            dp = rp / dn
            if dp.is_symlink():
                os.symlink(os.readlink(dp), out_dir / dn)
        for fn in files:
            sp = rp / fn
            tp = out_dir / fn
            if sp.is_symlink():
                os.symlink(os.readlink(sp), tp)
            else:
                shutil.copyfile(sp, tp)
                st_mode = sp.stat().st_mode & 0o777
                os.chmod(tp, st_mode if st_mode else 0o644)


def scan_dir_elf_dt_needed_closure(
    cam_stage_root: Path,
    sidecar_runtime_lib_names: set[str],
    max_workers: int = 16,
) -> dict:
    """Audit EVERY ELF under cam_stage_root against cam_stage_root + sidecar_runtime_lib_names."""
    present_in_cam: dict[str, list[str]] = {}
    elf_paths: list[Path] = []
    for p in sorted(cam_stage_root.rglob("*")):
        rel = p.relative_to(cam_stage_root).as_posix()
        if (p.is_file() or p.is_symlink()) and (p.name.endswith(".so") or ".so." in p.name):
            present_in_cam.setdefault(p.name, []).append(rel)
        if is_elf_file(p):
            elf_paths.append(p)

    all_available = set(present_in_cam.keys()) | sidecar_runtime_lib_names

    def _scan_one(p: Path) -> tuple[str, list[str]]:
        return p.relative_to(cam_stage_root).as_posix(), readelf_dt_needed(p)

    missing: dict[str, list[str]] = {}
    total_edges = 0
    with ThreadPoolExecutor(max_workers=min(max_workers, os.cpu_count() or 8)) as ex:
        for rel, deps in ex.map(_scan_one, elf_paths):
            for dep in deps:
                total_edges += 1
                if dep not in all_available:
                    missing.setdefault(dep, []).append(rel)

    return {
        "elf_count": len(elf_paths),
        "unique_so_in_cam_stage": len(present_in_cam),
        "sidecar_runtime_libs_count": len(sidecar_runtime_lib_names),
        "total_dt_needed_edges": total_edges,
        "missing_dt_needed_count": len(missing),
        "missing_dt_needed": {k: sorted(v) for k, v in sorted(missing.items())},
    }


def compute_super_headroom(
    baseline_cam_erofs_bytes: int,
    new_cam_erofs_bytes: int,
    sidecar_reclaimable_est_bytes: int = 0,
    super_group_max_bytes: int = SUPER_GROUP_MAX_BYTES,
    logical_sum_bytes: int = R8R9_LOGICAL_SUM_BYTES,
    min_headroom_gib: float = MIN_SUPER_HEADROOM_GIB,
) -> dict:
    delta_bytes = new_cam_erofs_bytes - baseline_cam_erofs_bytes
    projected_logical_sum = logical_sum_bytes + delta_bytes
    raw_headroom_bytes = super_group_max_bytes - projected_logical_sum - LP_ALIGN_OVERHEAD_BYTES
    net_headroom_after_64m_bytes = raw_headroom_bytes - RESERVE_64M_BYTES
    net_headroom_gib = net_headroom_after_64m_bytes / (1024 ** 3)

    net_after_p22_bytes = net_headroom_after_64m_bytes + sidecar_reclaimable_est_bytes
    net_after_p22_gib = net_after_p22_bytes / (1024 ** 3)

    gate_pass = net_headroom_gib >= min_headroom_gib
    return {
        "super_group_max_bytes": super_group_max_bytes,
        "super_group_max_gib": round(super_group_max_bytes / (1024 ** 3), 3),
        "r8r9_logical_sum_bytes": logical_sum_bytes,
        "baseline_cam_erofs_bytes": baseline_cam_erofs_bytes,
        "baseline_cam_erofs_mib": round(baseline_cam_erofs_bytes / 1048576, 2),
        "new_cam_erofs_bytes": new_cam_erofs_bytes,
        "new_cam_erofs_mib": round(new_cam_erofs_bytes / 1048576, 2),
        "delta_vs_r8r9_compressed_bytes": delta_bytes,
        "delta_vs_r8r9_compressed_mib": round(delta_bytes / 1048576, 2),
        "doc_ref_baseline_mib": DOC_REF_BASELINE_MIB,
        "delta_vs_doc_ref_498_36_mib": round((new_cam_erofs_bytes / 1048576) - DOC_REF_BASELINE_MIB, 2),
        "projected_logical_sum_bytes": projected_logical_sum,
        "projected_logical_sum_gib": round(projected_logical_sum / (1024 ** 3), 3),
        "lp_align_overhead_bytes": LP_ALIGN_OVERHEAD_BYTES,
        "reserve_64m_bytes": RESERVE_64M_BYTES,
        "net_headroom_after_64m_bytes": net_headroom_after_64m_bytes,
        "net_headroom_after_64m_mib": round(net_headroom_after_64m_bytes / 1048576, 2),
        "net_headroom_after_64m_gib": round(net_headroom_gib, 3),
        "r10_p2_2_sidecar_reclaimable_est_bytes": sidecar_reclaimable_est_bytes,
        "net_headroom_after_p22_gib": round(net_after_p22_gib, 3),
        "min_required_headroom_gib": min_headroom_gib,
        "super_headroom_gate": "PASS" if gate_pass else "FAIL",
    }


def normalize_tree_for_determinism(root: Path) -> None:
    """Normalize mtimes and clean permissions for deterministic R1 == R2 EROFS builds."""
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        dp = Path(dirpath)
        for fn in filenames:
            p = dp / fn
            os.utime(p, (FIXED_TS, FIXED_TS), follow_symlinks=False)
        for dn in dirnames:
            d = dp / dn
            os.utime(d, (FIXED_TS, FIXED_TS), follow_symlinks=False)
    os.utime(root, (FIXED_TS, FIXED_TS), follow_symlinks=False)


def pack_erofs_round(
    stage_dir: Path,
    out_img: Path,
    uuid_str: str,
    workers: int,
    tz: str,
    log_path: Path,
) -> tuple[str, int, float]:
    out_img.parent.mkdir(parents=True, exist_ok=True)
    if out_img.exists():
        out_img.unlink()
    env = c_env()
    env["TZ"] = tz

    # Unified single profile (2026-12-19): pure cold asset EROFS (no compress-hints)
    # uses --workers=16 -b4096 -C65536 --MZ=id -zzstd,level=9 -Eztailpacking (no -Ededupe).
    w = max(1, int(workers))
    comp_args = [f"--workers={w}", "-b4096", "-C65536", "--MZ=id", "-zzstd,level=9", "-Eztailpacking"]

    cmd = [
        "mkfs.erofs",
        *comp_args,
        "--all-root",
        "-T", str(FIXED_TS),
        "-U", uuid_str,
        str(out_img),
        str(stage_dir),
    ]
    t0 = time.monotonic()
    with log_path.open("w", encoding="utf-8") as lf:
        lf.write("$ " + " ".join(cmd) + "\n")
        r = subprocess.run(cmd, env=env, stdout=lf, stderr=subprocess.STDOUT, check=False)
    elapsed = round(time.monotonic() - t0, 2)
    if r.returncode != 0:
        raise RuntimeError(f"mkfs.erofs failed rc={r.returncode}; see {log_path}")
    return sha256_file(out_img), out_img.stat().st_size, elapsed


def verify_fsck_extract(img: Path, extract_dir: Path, log_path: Path) -> None:
    safe_clean_dir(extract_dir)
    extract_dir.mkdir(parents=True, exist_ok=True)
    with log_path.open("w", encoding="utf-8") as lf:
        r = subprocess.run(
            ["fsck.erofs", f"--extract={extract_dir}", str(img)],
            env=c_env(),
            stdout=lf,
            stderr=subprocess.STDOUT,
            check=False,
        )
    if r.returncode != 0:
        raise RuntimeError(f"fsck.erofs --extract failed rc={r.returncode}; see {log_path}")


def main() -> int:
    ap = argparse.ArgumentParser(description="CAM-S1 MIVI asset extractor, recursive DT_NEEDED closure & EROFS packer")
    ap.add_argument(
        "--base-vendor-img",
        type=Path,
        default=Path("${HOME}/.cache/paeonia-tmp/r8_r10_1c_memmgr/r8r9_parts/vendor_b.img"),
        help="Read-only R8-r9 vendor_b.img used if --base-cam-erofs / --base-sidecar-erofs not given",
    )
    ap.add_argument("--base-cam-erofs", type=Path, default=None, help="Optional direct path to baseline camera_os4050_assets.erofs")
    ap.add_argument("--base-sidecar-erofs", type=Path, default=None, help="Optional direct path to baseline sidecar_m4_unified.erofs")
    ap.add_argument(
        "--supplement-dir",
        type=Path,
        default=Path("${PAEONIA_WORKSPACE:-${UNIOHOS_WORKSPACE:-.}}/outputs/closed-source-inventory-20261208/userspace-closed-source/07-os4-supplement-camera-full-stack"),
    )
    ap.add_argument(
        "--os4-parts-dir",
        type=Path,
        default=Path("${PAEONIA_WORKSPACE:-${UNIOHOS_WORKSPACE:-.}}/local-byof/vendor-ota/partitions-4.0.5.0"),
    )
    ap.add_argument(
        "--work-dir",
        type=Path,
        default=Path.home() / ".cache/paeonia-tmp/r8_r10_cam_s1/mivi_pack_work",
    )
    ap.add_argument(
        "--out-erofs",
        type=Path,
        default=Path.home() / ".cache/paeonia-tmp/r8_r10_cam_s1/out/camera_os4050_assets_mivi.erofs",
    )
    ap.add_argument(
        "--report-dir",
        type=Path,
        default=Path.home() / ".cache/paeonia-tmp/r8_r10_cam_s1/reports",
    )
    ap.add_argument("--profile", choices=("full-79", "slim"), default="full-79")
    ap.add_argument("--workers", type=int, default=min(16, os.cpu_count() or 8))
    ap.add_argument("--uuid", default=DEFAULT_CAM_EROFS_UUID)
    ap.add_argument("--skip-pack", action="store_true", help="Only assemble staging tree + audit closure without mkfs.erofs")
    args = ap.parse_args()

    guard_nvme_path(args.work_dir, "--work-dir")
    guard_nvme_path(args.out_erofs, "--out-erofs")
    guard_not_in_git_repo(args.work_dir, "--work-dir")
    guard_not_in_git_repo(args.out_erofs, "--out-erofs")
    guard_not_in_git_repo(args.report_dir, "--report-dir")

    args.work_dir.mkdir(parents=True, exist_ok=True)
    args.report_dir.mkdir(parents=True, exist_ok=True)
    log_dir = args.work_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    t_start = time.monotonic()

    # Step 1: Obtain read-only baseline camera_os4050_assets.erofs and sidecar_m4_unified.erofs
    base_dir = args.work_dir / "baseline"
    base_dir.mkdir(parents=True, exist_ok=True)
    if args.base_cam_erofs and args.base_cam_erofs.is_file():
        base_cam_erofs = args.base_cam_erofs
    else:
        base_cam_erofs = base_dir / "camera_os4050_assets.erofs"
        if not base_cam_erofs.is_file():
            erofs_cat_to_file(args.base_vendor_img, "/etc/sidecar/camera_os4050_assets.erofs", base_cam_erofs)

    if args.base_sidecar_erofs and args.base_sidecar_erofs.is_file():
        base_sc_erofs = args.base_sidecar_erofs
    else:
        base_sc_erofs = base_dir / "sidecar_m4_unified.erofs"
        if not base_sc_erofs.is_file():
            erofs_cat_to_file(args.base_vendor_img, "/etc/sidecar/sidecar_m4_unified.erofs", base_sc_erofs)

    base_cam_unpacked = base_dir / "unpack_cam"
    base_sc_unpacked = base_dir / "unpack_sidecar"
    if not base_cam_unpacked.is_dir():
        verify_fsck_extract(base_cam_erofs, base_cam_unpacked, log_dir / "unpack_base_cam.log")
    if not base_sc_unpacked.is_dir():
        verify_fsck_extract(base_sc_erofs, base_sc_unpacked, log_dir / "unpack_base_sidecar.log")

    base_cam_compressed_bytes = base_cam_erofs.stat().st_size
    base_cam_raw_bytes = sum(
        p.stat().st_size for p in base_cam_unpacked.rglob("*") if p.is_file() and not p.is_symlink()
    )

    # Step 2: Prepare fresh staging tree starting from baseline camera_os4050_assets
    stage_dir = args.work_dir / f"stage_{args.profile}"
    copy_tree_clean(base_cam_unpacked, stage_dir)

    # Compute sidecar runtime library set AFTER excluding camera subdirs (proves R10-P2-2 removal safety)
    sidecar_runtime_libs_post_p22: set[str] = set()
    for p in base_sc_unpacked.rglob("*.so*"):
        rel = p.relative_to(base_sc_unpacked).as_posix()
        if any(rel.startswith(sub + "/") for sub in SIDECAR_CAMERA_SUBDIRS):
            continue
        if p.is_file() or p.is_symlink():
            sidecar_runtime_libs_post_p22.add(p.name)

    # Step 3: Consolidate R10-P2-2 scattered camera files from sidecar_m4_unified.erofs
    dedup_records: list[dict] = []
    sidecar_cam_total_raw = 0
    for sub in SIDECAR_CAMERA_SUBDIRS:
        sroot = base_sc_unpacked / sub
        if not sroot.is_dir():
            continue
        for p in sorted(sroot.rglob("*")):
            if not p.is_file() or p.is_symlink():
                continue
            rel = p.relative_to(base_sc_unpacked).as_posix()
            sz = p.stat().st_size
            sidecar_cam_total_raw += sz
            src_sha = sha256_file(p)
            dst = stage_dir / rel
            existed = dst.exists()
            old_sha = sha256_file(dst) if existed else ""
            if rel.startswith("odm/lib64/camera/suite/"):
                # Will be refreshed verbatim from OS4.0.5.0 odm.img and byte-compared below
                action = "DEDUP_FROM_OS4_ODM_IMG"
            elif rel == "odm/etc/camera/RCamControlSettings.txt":
                # sidecar copy carries S5-CAMERA-R10 enabaleAIAwb=0 guard; assert & preserve it
                validate_rcam_control_settings_text(
                    p.read_text(encoding="utf-8", errors="replace"),
                    source_label=str(p),
                )
                copy_file_preserve(p, dst, 0o644)
                action = "MERGED_PREFER_SIDECAR_AIAWB_GUARD"
            else:
                copy_file_preserve(p, dst, 0o644)
                action = "CONSOLIDATED_TO_CAMERA_EROFS"
            dedup_records.append({
                "relpath": rel,
                "size_bytes": sz,
                "sidecar_sha256": src_sha,
                "prev_cam_erofs_sha256": old_sha,
                "action": action,
                "r10_p2_2_sidecar_prune_eligible": True,
            })

    # Always assert final staged RCamControlSettings.txt preserves S5-CAMERA-R10 enabaleAIAwb=0
    # even if a future R10-P2-2 pruned sidecar_m4_unified.erofs no longer contains a duplicate copy.
    staged_rcam_ctrl = stage_dir / "odm/etc/camera/RCamControlSettings.txt"
    if not staged_rcam_ctrl.is_file():
        raise RuntimeError(f"Missing required staged RCamControlSettings.txt: {staged_rcam_ctrl}")
    validate_rcam_control_settings_text(
        staged_rcam_ctrl.read_text(encoding="utf-8", errors="replace"),
        source_label=str(staged_rcam_ctrl),
    )

    # Step 4: Extract 15 suite libs from OS4.0.5.0 odm.img and verify byte-exact vs sidecar copies
    odm_img = args.os4_parts_dir / "odm.img"
    suite_records: list[dict] = []
    for name in CANONICAL_15_SUITE:
        rel = f"odm/lib64/camera/suite/{name}"
        dst = stage_dir / rel
        erofs_cat_to_file(odm_img, f"/lib64/camera/suite/{name}", dst)
        os.chmod(dst, 0o644)
        h = sha256_file(dst)
        sc_p = base_sc_unpacked / rel
        sc_match = sc_p.is_file() and sha256_file(sc_p) == h
        suite_records.append({
            "name": name,
            "relpath": rel,
            "size_bytes": dst.stat().st_size,
            "sha256": h,
            "matches_sidecar_copy": sc_match,
        })

    # Step 5: Select MIVI 79 core plugins from supplement (or slim subset)
    supp = args.supplement_dir
    core79_added: list[dict] = []
    core79_excluded: list[str] = []
    for sub in ("node", "plugins", "plugins/common", "zsl"):
        sdir = supp / "odm/lib64/camera" / sub
        if not sdir.is_dir():
            raise RuntimeError(f"Missing supplement dir: {sdir}")
        for p in sorted(sdir.iterdir()):
            if not p.is_file() or p.is_symlink():
                continue
            rel = p.relative_to(supp).as_posix()
            if args.profile == "slim" and rel in SLIM_EXCLUDED_PLUGINS:
                core79_excluded.append(rel)
                continue
            dst = stage_dir / rel
            copy_file_preserve(p, dst, 0o644)
            core79_added.append({
                "relpath": rel,
                "subdir": sub,
                "size_bytes": dst.stat().st_size,
                "sha256": sha256_file(dst),
            })

    if args.profile == "full-79" and len(core79_added) != 79:
        raise RuntimeError(f"Expected 79 MIVI core plugins in full-79 profile, got {len(core79_added)}")
    if args.profile == "slim" and len(core79_excluded) != len(SLIM_EXCLUDED_PLUGINS):
        missing_ex = sorted(SLIM_EXCLUDED_PLUGINS - set(core79_excluded))
        raise RuntimeError(
            f"Expected {len(SLIM_EXCLUDED_PLUGINS)} excluded plugins in slim profile, "
            f"got {len(core79_excluded)}; unmatched={missing_ex}"
        )

    # Step 6: Add lightweight vendor/odm policy/bridge libs from supplement
    bridge_added: list[dict] = []
    for rel in LIGHTWEIGHT_POLICY_BRIDGE_LIBS:
        sp = supp / rel
        if not sp.is_file():
            raise RuntimeError(f"Missing lightweight bridge lib: {sp}")
        dst = stage_dir / rel
        copy_file_preserve(sp, dst, 0o644)
        bridge_added.append({
            "relpath": rel,
            "size_bytes": dst.stat().st_size,
            "sha256": sha256_file(dst),
        })

    # Step 7: Index supplement non-camera .so and OS4.0.5.0 {odm,vendor,system_ext,system}.img
    supp_extra_sos: dict[str, Path] = {}
    for p in sorted(supp.rglob("*.so*")):
        if p.is_file() and not p.is_symlink():
            rel = p.relative_to(supp).as_posix()
            if not rel.startswith("odm/lib64/camera/"):
                supp_extra_sos[p.name] = p

    os4_part_imgs = {
        part: args.os4_parts_dir / f"{part}.img"
        for part in ("odm", "vendor", "system_ext", "system")
    }
    os4_index: dict[str, list[tuple[str, str, int]]] = {}
    os4_path_types: dict[str, dict[str, int]] = {}
    for part, img in os4_part_imgs.items():
        if not img.is_file():
            raise RuntimeError(f"Missing OS4 partition image: {img}")
        idx = erofs_index_lib64(img, part)
        pt_map: dict[str, int] = {}
        for libname, locs in idx.items():
            os4_index.setdefault(libname, []).extend(locs)
            for _p, ep, ft in locs:
                pt_map[ep] = ft
        os4_path_types[part] = pt_map

    # Step 8: Recursive BFS DT_NEEDED closure over entire staging tree
    # Seed queue with every ELF currently in stage_dir (including baseline, 79 plugins, 15 suite, 5 node, 13 bridge)
    # Plus ensure all 27 canonical DT_NEEDED are present in full-79 profile.
    present_names: set[str] = set(sidecar_runtime_libs_post_p22)
    for p in stage_dir.rglob("*.so*"):
        if p.is_file() or p.is_symlink():
            present_names.add(p.name)

    algo_deps_pulled: list[dict] = []
    os4_deps_pulled: list[dict] = []
    unresolved_deps: list[str] = []

    bfs_elfs: deque[Path] = deque(p for p in sorted(stage_dir.rglob("*")) if is_elf_file(p))
    scanned_elfs: set[Path] = set()

    def _pull_lib_by_name(libname: str, required_by: str) -> Path | None:
        if libname in present_names:
            return None
        if libname in supp_extra_sos:
            sp = supp_extra_sos[libname]
            rel = sp.relative_to(supp).as_posix()
            dst = stage_dir / rel
            copy_file_preserve(sp, dst, 0o644)
            present_names.add(libname)
            algo_deps_pulled.append({
                "name": libname,
                "relpath": rel,
                "source": "07-os4-supplement-camera-full-stack",
                "required_by": required_by,
                "size_bytes": dst.stat().st_size,
                "sha256": sha256_file(dst),
            })
            return dst
        cands = os4_index.get(libname, [])
        if not cands:
            unresolved_deps.append(libname)
            return None
        prio = {"odm": 0, "vendor": 1, "system_ext": 2, "system": 3}
        part, epath, ftyp = sorted(cands, key=lambda c: (0 if c[2] == 1 else 1, prio[c[0]], len(c[1])))[0]
        resolved_epath = resolve_erofs_entry_for_extract(
            os4_part_imgs[part], part, epath, ftyp, os4_path_types[part]
        )
        rel = f"{part}{epath}"
        dst = stage_dir / rel
        erofs_cat_to_file(os4_part_imgs[part], resolved_epath, dst)
        if not is_elf_file(dst):
            raise RuntimeError(
                f"Extracted non-ELF library from {part}.img:{resolved_epath} (source={epath}, ftyp={ftyp})"
            )
        os.chmod(dst, 0o644)
        present_names.add(libname)
        os4_deps_pulled.append({
            "name": libname,
            "relpath": rel,
            "source_partition": f"{part}.img:{epath}",
            "is_canonical_27": libname in CANONICAL_27_DT_NEEDED,
            "required_by": required_by,
            "size_bytes": dst.stat().st_size,
            "sha256": sha256_file(dst),
        })
        return dst

    while bfs_elfs:
        cur = bfs_elfs.popleft()
        if cur in scanned_elfs:
            continue
        scanned_elfs.add(cur)
        cur_rel = cur.relative_to(stage_dir).as_posix()
        for dep in readelf_dt_needed(cur):
            if dep in present_names:
                continue
            pulled = _pull_lib_by_name(dep, cur_rel)
            if pulled is not None and is_elf_file(pulled):
                bfs_elfs.append(pulled)

    if unresolved_deps:
        raise RuntimeError(f"Unresolved DT_NEEDED dependencies: {sorted(set(unresolved_deps))}")

    if args.profile == "full-79":
        missing_c27 = [name for name in CANONICAL_27_DT_NEEDED if name not in present_names]
        if missing_c27:
            raise RuntimeError(f"Canonical 27 DT_NEEDED not all closed in full-79: {missing_c27}")

    # Step 9: Add curated lightweight algorithm models & record pruned giant models
    models_added: list[dict] = []
    curated_set = set(CURATED_LIGHTWEIGHT_MODELS)
    for rel in CURATED_LIGHTWEIGHT_MODELS:
        sp = supp / rel
        if not sp.is_file():
            raise RuntimeError(f"Missing curated model file: {sp}")
        dst = stage_dir / rel
        copy_file_preserve(sp, dst, 0o644)
        models_added.append({
            "relpath": rel,
            "size_bytes": dst.stat().st_size,
            "sha256": sha256_file(dst),
        })

    models_pruned: list[dict] = []
    for p in sorted((supp / "odm/etc").rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(supp).as_posix()
        if rel not in curated_set:
            models_pruned.append({"relpath": rel, "size_bytes": p.stat().st_size})

    # Step 10: Independent full-tree recursive DT_NEEDED audit BEFORE packing
    pre_pack_audit = scan_dir_elf_dt_needed_closure(stage_dir, sidecar_runtime_libs_post_p22, max_workers=args.workers)
    if pre_pack_audit["missing_dt_needed_count"] != 0:
        raise RuntimeError(
            f"Pre-pack DT_NEEDED audit FAILED: missing={pre_pack_audit['missing_dt_needed_count']} "
            f"{list(pre_pack_audit['missing_dt_needed'].keys())[:10]}"
        )

    stage_raw_bytes = sum(p.stat().st_size for p in stage_dir.rglob("*") if p.is_file() and not p.is_symlink())
    stage_file_count = sum(1 for p in stage_dir.rglob("*") if p.is_file() and not p.is_symlink())

    # Step 11: Deterministic R1 == R2 EROFS packing + fsck.erofs --extract + post-extract DT_NEEDED audit
    pack_summary: dict = {"skipped": bool(args.skip_pack)}
    super_budget: dict = {}
    if not args.skip_pack:
        normalize_tree_for_determinism(stage_dir)
        r1_img = args.work_dir / "r1_short/camera_os4050_assets_mivi.erofs"
        r2_img = args.work_dir / "r2_long_different_tz_path/camera_os4050_assets_mivi.erofs"
        h1, sz1, t1 = pack_erofs_round(stage_dir, r1_img, args.uuid, args.workers, "UTC", log_dir / "mkfs_r1.log")
        h2, sz2, t2 = pack_erofs_round(stage_dir, r2_img, args.uuid, args.workers, "Etc/GMT-8", log_dir / "mkfs_r2.log")
        if h1 != h2 or sz1 != sz2:
            raise RuntimeError(f"EROFS determinism FAILED: R1=({h1}, {sz1}) != R2=({h2}, {sz2})")

        args.out_erofs.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(r1_img, args.out_erofs)
        os.chmod(args.out_erofs, 0o644)

        verify_dir = args.work_dir / f"fsck_extract_{args.profile}"
        verify_fsck_extract(args.out_erofs, verify_dir, log_dir / "fsck_extract.log")
        post_extract_audit = scan_dir_elf_dt_needed_closure(verify_dir, sidecar_runtime_libs_post_p22, max_workers=args.workers)
        if post_extract_audit["missing_dt_needed_count"] != 0:
            raise RuntimeError(f"Post-fsck DT_NEEDED audit FAILED: {post_extract_audit['missing_dt_needed']}")

        # Conservative sidecar reclaim estimate (~35% compressed ratio of 17.25 MiB camera files in sidecar)
        reclaim_est_bytes = int(sidecar_cam_total_raw * 0.35)
        super_budget = compute_super_headroom(
            baseline_cam_erofs_bytes=base_cam_compressed_bytes,
            new_cam_erofs_bytes=sz1,
            sidecar_reclaimable_est_bytes=reclaim_est_bytes,
        )
        if super_budget["super_headroom_gate"] != "PASS":
            raise RuntimeError(
                f"super.img headroom gate FAILED: {super_budget['net_headroom_after_64m_gib']} GiB < "
                f"{MIN_SUPER_HEADROOM_MIB:.1f} MiB ({MIN_SUPER_HEADROOM_GIB:.3f} GiB)"
            )

        pack_summary = {
            "skipped": False,
            "pack_mode": "unified",
            "mz_arg": "--MZ=id",
            "compress_arg": "-zzstd,level=9",
            "ext_arg": "-Eztailpacking",
            "workers": args.workers,
            "uuid": args.uuid,
            "out_erofs_path": str(args.out_erofs),
            "r1_sha256": h1,
            "r2_sha256": h2,
            "r1_eq_r2": True,
            "size_bytes": sz1,
            "size_mib": round(sz1 / 1048576, 2),
            "r1_wall_s": t1,
            "r2_wall_s": t2,
            "fsck_extract_pass": True,
            "post_extract_elf_count": post_extract_audit["elf_count"],
            "post_extract_missing_dt_needed": post_extract_audit["missing_dt_needed_count"],
        }

    # Step 12: Write structured reports & R10-P2-2 dedup manifests
    os4_direct_27 = [r for r in os4_deps_pulled if r["is_canonical_27"]]
    os4_transitive = [r for r in os4_deps_pulled if not r["is_canonical_27"]]

    closure_report = {
        "schema": "dijun.cam_s1.mivi_closure_report.v1",
        "profile": args.profile,
        "elapsed_s": round(time.monotonic() - t_start, 2),
        "baseline": {
            "camera_os4050_assets_compressed_bytes": base_cam_compressed_bytes,
            "camera_os4050_assets_compressed_mib": round(base_cam_compressed_bytes / 1048576, 2),
            "camera_os4050_assets_raw_bytes": base_cam_raw_bytes,
            "camera_os4050_assets_raw_mib": round(base_cam_raw_bytes / 1048576, 2),
            "camera_os4050_assets_sha256": sha256_file(base_cam_erofs),
            "doc_ref_baseline_mib": DOC_REF_BASELINE_MIB,
        },
        "staging_totals": {
            "file_count": stage_file_count,
            "raw_bytes": stage_raw_bytes,
            "raw_mib": round(stage_raw_bytes / 1048576, 2),
        },
        "counts": {
            "core_mivi_plugins_added": len(core79_added),
            "core_mivi_plugins_by_subdir": {
                sub: sum(1 for r in core79_added if r["subdir"] == sub)
                for sub in ("node", "plugins", "plugins/common", "zsl")
            },
            "core_mivi_plugins_excluded": len(core79_excluded),
            "suite_added": len(suite_records),
            "suite_matching_sidecar": sum(1 for r in suite_records if r["matches_sidecar_copy"]),
            "lightweight_bridge_libs_added": len(bridge_added),
            "algo_dt_needed_libs_pulled_from_supplement": len(algo_deps_pulled),
            "os4_direct_canonical_27_pulled": len(os4_direct_27),
            "os4_transitive_extra_pulled": len(os4_transitive),
            "models_curated_added": len(models_added),
            "models_pruned_giant_excluded": len(models_pruned),
            "r10_p2_2_sidecar_camera_files_consolidated": len(dedup_records),
        },
        "raw_size_breakdown_mib": {
            "core_mivi_plugins_added": round(sum(r["size_bytes"] for r in core79_added) / 1048576, 2),
            "suite_15_added": round(sum(r["size_bytes"] for r in suite_records) / 1048576, 2),
            "lightweight_bridge_libs_added": round(sum(r["size_bytes"] for r in bridge_added) / 1048576, 2),
            "algo_dt_needed_libs_pulled": round(sum(r["size_bytes"] for r in algo_deps_pulled) / 1048576, 2),
            "os4_direct_27_pulled": round(sum(r["size_bytes"] for r in os4_direct_27) / 1048576, 2),
            "os4_transitive_extra_pulled": round(sum(r["size_bytes"] for r in os4_transitive) / 1048576, 2),
            "models_curated_added": round(sum(r["size_bytes"] for r in models_added) / 1048576, 2),
            "models_pruned_saved": round(sum(r["size_bytes"] for r in models_pruned) / 1048576, 2),
            "r10_p2_2_sidecar_camera_consolidated": round(sidecar_cam_total_raw / 1048576, 2),
        },
        "dt_needed_audit": pre_pack_audit,
        "pack": pack_summary,
        "super_budget": super_budget,
        "os4_deps_pulled": os4_deps_pulled,
        "algo_deps_pulled": algo_deps_pulled,
        "bridge_added": bridge_added,
        "suite_records": suite_records,
        "models_added": models_added,
        "models_pruned_top15": sorted(models_pruned, key=lambda x: -x["size_bytes"])[:15],
    }

    (args.report_dir / "mivi_dt_needed_closure_report.json").write_text(
        json.dumps(closure_report, indent=2) + "\n", encoding="utf-8"
    )
    (args.report_dir / "r10_p2_2_sidecar_camera_dedup_manifest.json").write_text(
        json.dumps(
            {
                "schema": "dijun.r10_p2_2.sidecar_camera_dedup_manifest.v1",
                "total_files": len(dedup_records),
                "total_raw_bytes": sidecar_cam_total_raw,
                "total_raw_mib": round(sidecar_cam_total_raw / 1048576, 2),
                "xr_tuning_raw_bytes": sum(r["size_bytes"] for r in dedup_records if "xr_tuning/" in r["relpath"]),
                "entries": dedup_records,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    tsv_lines = ["# relpath\tsize_bytes\tsidecar_sha256\tprev_cam_sha256\taction\tprune_from_sidecar"]
    for r in dedup_records:
        tsv_lines.append(
            f"{r['relpath']}\t{r['size_bytes']}\t{r['sidecar_sha256']}\t"
            f"{r['prev_cam_erofs_sha256'] or '-'}\t{r['action']}\t1"
        )
    (args.report_dir / "r10_p2_2_sidecar_camera_dedup_manifest.tsv").write_text(
        "\n".join(tsv_lines) + "\n", encoding="utf-8"
    )
    if super_budget:
        (args.report_dir / "super_headroom_budget.json").write_text(
            json.dumps(super_budget, indent=2) + "\n", encoding="utf-8"
        )

    print(
        f"[PASS] CAM-S1 MIVI closure profile={args.profile}: "
        f"core79={len(core79_added)} suite={len(suite_records)} "
        f"os4_27={len(os4_direct_27)}+{len(os4_transitive)}transit "
        f"algo_dt={len(algo_deps_pulled)} bridge={len(bridge_added)} "
        f"elfs={pre_pack_audit['elf_count']} missing_dt_needed={pre_pack_audit['missing_dt_needed_count']} "
        f"models_curated={len(models_added)}({closure_report['raw_size_breakdown_mib']['models_curated_added']}MiB) "
        f"models_pruned={len(models_pruned)}({closure_report['raw_size_breakdown_mib']['models_pruned_saved']}MiB)"
    )
    if not args.skip_pack:
        print(
            f"[PASS] EROFS R1==R2 sha256={pack_summary['r1_sha256'][:16]}... "
            f"size={pack_summary['size_bytes']} B ({pack_summary['size_mib']} MiB) "
            f"delta_vs_r8r9=+{super_budget['delta_vs_r8r9_compressed_mib']} MiB "
            f"super_net_headroom={super_budget['net_headroom_after_64m_gib']} GiB (>=2.0 GiB PASS) "
            f"fsck_extract=PASS"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
