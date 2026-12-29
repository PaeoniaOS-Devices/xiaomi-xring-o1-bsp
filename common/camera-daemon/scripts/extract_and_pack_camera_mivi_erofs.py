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
import struct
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
R8R9_CAM_EROFS_BYTES = 197_828_608           # exact R8-r9 baseline camera_os4050_assets.erofs size (188.66 MiB)
LP_ALIGN_OVERHEAD_BYTES = 8 * 1024 * 1024    # 8 MiB LP extent alignment overhead
RESERVE_64M_BYTES = 64 * 1024 * 1024         # 64 MiB board reserve budget
MIN_SUPER_HEADROOM_MIB = 1536.0
MIN_SUPER_HEADROOM_GIB = MIN_SUPER_HEADROOM_MIB / 1024.0  # 1.50 GiB warn threshold
DOC_REF_BASELINE_MIB = 498.36                # historical reference figure in task spec

# Actual b000028 / b000028-r2 and b000038 sealed SEEDED super.img physical totals for delta reporting
B000028_SUPER_LOGICAL_SUM_BYTES = 9_441_533_952
B000028_CAM_EROFS_BYTES = 865_472_512
B000038_SUPER_LOGICAL_SUM_BYTES = 9_458_900_992
B000038_CAM_EROFS_BYTES = 880_615_424
# b000039 Track A2-Full decision: bundle all 64 OS4.0.5.0 AISFNR assets (63 .nb + unb.bin,
# 152,721,874 B raw / ~133.66 MiB zstd-9) and keep AISFNR enabled by default.
# Projected b000038 super logical sum: ~9.599 GB, leaving ~1.55 GiB (>= 1.4 GiB floor).
MIN_B000038_PROJECTED_HEADROOM_GIB = 1.4
MAX_CAM_MIVI_EROFS_BYTES = 1_100 * 1024 * 1024  # 1,100 MiB ceiling (~973 MiB actual + ~127 MiB margin)
AISFNR_VENDOR_SUBDIR = "/etc/npu/models/aisfnr"
AISFNR_STAGE_SUBDIR = "vendor/etc/npu/models/aisfnr"
# Verified directly against OS4.0.5.0 vendor.img:/etc/npu/models/aisfnr (63 .nb + 1 unb.bin = 64 files;
# note: Track A2 report mistakenly wrote 61).
MIN_AISFNR_MODEL_COUNT = 64
MAX_AISFNR_RAW_BYTES = 160 * 1024 * 1024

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

# b000029 Track-1: Canonical mandatory runtime dlopen() targets discovered by full
# .rodata/.data/.data.rel.ro + camera JSON/XML config closure audit across
# vendor.xring.camera.provider-service, all 79 MIVI plugins, 15 suite libs, and
# Sidecar camera/NPU helpers. Their transitive DT_NEEDED and secondary dlopen()
# dependencies (e.g. immunesystem.db.sqlite3.so, libHISCppAlgos.so, libDISAlgos.so,
# video_tracker_pil.so, Vivante OpenVX stack) are pulled automatically by the
# dual DT_NEEDED + dlopen fixed-point BFS below.
CANONICAL_VENDOR_DLOPEN_MANDATORY: tuple[str, ...] = (
    # Root cause of b000028-r2 boot_dmesg[136.037s] SIGABRT (mihal::DsacProxy::DsacProxy)
    "libcom.xiaomi.dsac.so",
    # Camera ImmuneSystem runtime core + mihal hook + bigdata2 (immunesystem_hook_case.json)
    "com.xiaomi.immunesystem.core.so",
    "com.xiaomi.immunesystem.hook.mihal.so",
    "com.xiaomi.immunesystem.bigdata2.so",
    # MIVI AIDL device EcoEngine (mivi::service::EcoEngine::EcoEngine)
    "libecoengine.so",
    # RCAM EIS/HIS video stabilization plugins (librcam.node.{gau,misv2,misv3}.so)
    "libmis_plugin_dummy.so",
    "libmis_plugin_his.so",
    # XRING XNN / VIP9000 NPU runtime dlopen plugins (libxnn.so, libunified.so, dijun_npu_bridge)
    "libxnn_op.so",
    "libxnn_mapping.so",
    "libNPURuntime_wrapper.so",
    # XRING camera thread QoS & PerfFlinger wrapper (libcameraopt.so, libcom.xiaomi.pluginutils.so)
    "libxqos_vendor.so",
    "xring.perfflinger.wrapper.so",
    # Vendor-side video recovery / service client hooks (libcodec2_client.so, libstagefright.so)
    "libvideorecovery_vendor.so",
    "libvideoserviceclientimpl_vendor.so",
    # b000033 D1: VEU/GCB AIDL server runtime core (dlopen'd by vendor.xring.graphics.gcb-service-default)
    "libgcbcore.so",
)

# b000033 D1: Stock OS4.0.5.0 VEU/GCB AIDL service binary & VINTF manifest fragment
# required by RCamVEUWrapper::GetGcbService() ("vendor.xring.graphics.gcb.IGcb/default")
CANONICAL_GCB_SERVICE_ASSETS: tuple[tuple[str, str, str, int], ...] = (
    ("vendor", "/bin/hw/vendor.xring.graphics.gcb-service-default", "vendor/bin/hw/vendor.xring.graphics.gcb-service-default", 0o755),
    ("vendor", "/etc/vintf/manifest/gcb.xml", "vendor/etc/vintf/manifest/gcb.xml", 0o644),
)

# b000041 Track T4: Stock OS4.0.5.0 /odm/etc/camera metadata configs required by
# SdSrPlugin::SdSrPlugin()/isSameSdsrVersion() (`sdsr_version.txt` = "1.1.8.4", `sdsr_params.json`)
# and dsac::ThermalMonitor (`thermalConfig.json`). Extracted strictly read-only from odm.img.
CANONICAL_ODM_CAMERA_META_ASSETS: tuple[tuple[str, str, str, int], ...] = (
    ("odm", "/etc/camera/sdsr_version.txt", "odm/etc/camera/sdsr_version.txt", 0o644),
    ("odm", "/etc/camera/sdsr_params.json", "odm/etc/camera/sdsr_params.json", 0o644),
    ("odm", "/etc/camera/thermalConfig.json", "odm/etc/camera/thermalConfig.json", 0o644),
)
SDSR_VERSION_LINE_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")

# Wave C4 (Decision 3B): Canonical 6 OS4.0.5.0 /odm/etc/camera/xr_tuning/*.bin ISP tuning
# assets consolidated into camera_os4050_assets*.erofs (16,175,160 B = 15.43 MiB raw).
# Historical planning docs cited ~18.16 MiB / 17.25 MiB (18,088,778 B) which is the combined
# R8-r9 Sidecar 25-file scattered camera footprint (3 xr_tuning files 14,369,759 B + suite/etc).
# Consolidating all 6 canonical xr_tuning/*.bin into camera_os4050_assets*.erofs guarantees
# byte-exact OS4.0.5.0 parity while keeping Sidecar /odm/etc/camera/xr_tuning completely pruned
# (zero audio/VPU Sidecar assets modified).
XR_TUNING_ODM_SUBDIR = "/etc/camera/xr_tuning"
XR_TUNING_STAGE_SUBDIR = "odm/etc/camera/xr_tuning"
CANONICAL_6_XR_TUNING_BINS: tuple[str, ...] = (
    "xr_default.bin",
    "xr_dijun_ofilm_imx858_tele.bin",
    "xr_dijun_ofilm_ovx9100_wide.bin",
    "xr_dijun_ofilm_s5kjn1_ultra_wide.bin",
    "xr_dijun_semco_imx858_tele.bin",
    "xr_dijun_sunny_ov32b_front.bin",
)
EXPECTED_XR_TUNING_TOTAL_BYTES = 16_175_160
MAX_XR_TUNING_RAW_BYTES = 20 * 1024 * 1024

# b000034 D1: Required Xiaomi MIVI / MiSensorPolicy JSON config files under
# /odm/etc/camera/xiaomi/ loaded by libmicamera_hal_core.so (MiviSettings::initialize,
# relative path "odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json") and
# libcom.xiaomi.sensorpolicy.so (MiviSatSettings::getSatSettingsFromJson &
# getSensorModeInfoFromJson). All strictly staged inside EROFS root (zero host path escape).
CANONICAL_XIAOMI_CAMERA_JSONS: tuple[str, ...] = (
    "odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json",
    "odm/etc/camera/xiaomi/satsettings.json",
    "odm/etc/camera/xiaomi/misensormodesettings.json",
)

# Explicitly audited non-camera or Android-framework-only optional dlopen probes
# present in OS4 system/system_ext/vendor partitions. ZERO wildcards allowed; every
# entry has been verified via disassembly/context to be either non-camera or a
# graceful-fallback probe outside the Sidecar [vendor] Bionic namespace.
AUDITED_DLOPEN_NON_CAMERA_ALLOWLIST: dict[str, str] = {
    # Non-camera game-turbo GPU overlay hooks probed optionally by system libgui/libvulkan
    "libGLES_gamingplus.so": "non-camera gamingplus GL overlay optionally probed by libgui.so",
    "vulkan.gamingplus.so": "non-camera gamingplus Vulkan layer optionally probed by libvulkan.so",
    # Android ART/Zygote & RenderScript static tables in system/lib64 (no Zygote in Sidecar)
    "libandroid_runtime.so": "Android Zygote/ART framework optionally probed by libandroid_runtime_lazy.so",
    "libandroid.so": "NNAPI support library optionally probed by libdlrmsc_android15.so (verified cbz->dlerror fallback)",
    "libRSCpuRef.so": "RenderScript static name table in libgraphicsenv.so (no dlopen import)",
    "libRSDriver.so": "RenderScript static name table in libgraphicsenv.so (no dlopen import)",
    "libRS_internal.so": "RenderScript static name table in libgraphicsenv.so (no dlopen import)",
    "libbacktrace.so": "Static name table in libgraphicsenv.so (no dlopen import)",
    "libbcinfo.so": "RenderScript static name table in libgraphicsenv.so (no dlopen import)",
    "libblas.so": "RenderScript static name table in libgraphicsenv.so (no dlopen import)",
    "libcompiler_rt.so": "RenderScript static name table in libgraphicsenv.so (no dlopen import)",
    "libft2.so": "Static name table in libgraphicsenv.so (no dlopen import; vendor uses libminikin.xiaomi.so)",
    # MIUI system_ext framework optional hooks in system libEGL/libgui/libvulkan/libstagefright/libaudio
    "libmigl.so": "MIUI system_ext GL extension optionally probed by system libEGL.so",
    "libmigui.so": "MIUI system_ext GUI extension optionally probed by system libgui.so",
    "libmivk.so": "MIUI system_ext Vulkan extension (8.5 MiB) optionally probed by system libvulkan.so",
    "libany2yv12.so": "MIUI system_ext media helper optionally probed by system libstagefright.so",
    "libaudioclientimpl.so": "MIUI system_ext audio extension optionally probed by system libaudioclient.so",
    "libmediaimpl.so": "MIUI system_ext media stub optionally probed by system_ext libmediastub.so",
    "libmediautils_delayed.so": "Android system mediautils optional helper",
    "libmimediacodec.so": "MIUI system_ext codec extension optionally probed by system libstagefright.so",
    "libmivideo.so": "MIUI system_ext video extension optionally probed by system libstagefright.so",
    "libnativehang.so": "MIUI system_ext hang monitor optionally probed by system libmediautils.so",
    "libvideocodeccapability.so": "MIUI system_ext codec cap helper optionally probed by system libstagefright.so",
    "libvideorecovery.so": "system_ext counterpart; vendor-side libvideorecovery_vendor.so is staged",
    "libvideoserviceclientimpl.so": "system_ext counterpart; vendor-side libvideoserviceclientimpl_vendor.so is staged",
    "libvppvideobox.so": "MIUI system_ext VPP videobox optionally probed by system libstagefright.so",
    # system_ext/system process probes unreachable across [vendor] isolated namespace; vendor counterparts are staged
    "libperfflinger_client.so": "system_ext counterpart; vendor-side libperfflinger_client_vendor.so + xring.perfflinger.wrapper.so are staged",
    "libxqos.so": "system counterpart; vendor-side libxqos_vendor.so is staged",
    "libmiuibpf.so": "system_ext optional BPF telemetry probe in libcameraopt.so (graceful null check)",
    "liblzma.so": "optional .gnu_debugdata probe in libshadowhook.so/libcameraopt.so (both /system/lib64 and /vendor/lib64 copies are staged)",
}

DLOPEN_SO_NAME_RE = re.compile(rb"[A-Za-z0-9_./+\-]*\.so(?:\.[0-9A-Za-z_.\-]+)?")
DLOPEN_SO_BASENAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+\-]*\.so(?:\.[0-9]+)*$")
CAMERA_CFG_SUFFIXES: frozenset[str] = frozenset({".json", ".xml", ".txt", ".cfg", ".conf", ".ini", ".list"})

# Audited cross-SoC (Qualcomm QNN/SNPE/cdsprpc/EVA, MediaTek Neuron/ION/VPU) and
# non-existent optional stub strings present in multi-platform vendor algorithms.
# Every single entry has been verified ABSENT across all OS4.0.5.0 dijun partitions
# (odm, vendor, system_ext, system). Used ONLY when os4_known_libs is not provided.
AUDITED_CROSS_SOC_NON_OS4_PROBES: frozenset[str] = frozenset({
    "com.xiaomi.zsl.dsac.so",
    "com.xiaomi.capability.bokeh.adapter.so",
    "librcam_msconnect.so",
    "libtswrapper.so",
    "libQnnCpu.so",
    "libQnnCpuTS.so",
    "libQnnDspV65Stub.so",
    "libQnnDspV66Stub.so",
    "libQnnGpu.so",
    "libQnnGpuTS.so",
    "libQnnHta.so",
    "libQnnHtp.so",
    "libQnnHtpAltPrepStub.so",
    "libQnnHtpAltPrepStubTS.so",
    "libQnnHtpAltPrepV69Stub.so",
    "libQnnHtpStub.so",
    "libQnnSystem.so",
    "libSNPE.so",
    "libcdsprpc.so",
    "libeva.so",
    "libion_mtk.so",
    "libneuron_runtime.5.so",
    "libneuron_runtime.6.so",
    "libneuron_runtime.7.so",
    "libneuron_runtime.so",
    "libvpu.so",
    "libPVROCL.so",
    "libOpenCLIcd.so",
    "libGLESv2_adreno.so",
})

# Default [vendor] namespace.default.link.system.shared_libs fallback if sidecar_init_c is unavailable
DEFAULT_VENDOR_LINK_SYS_LIBS: frozenset[str] = frozenset({
    "libc.so",
    "libm.so",
    "libdl.so",
    "liblog.so",
    "libz.so",
    "libvndksupport.so",
    "libbinder_ndk.so",
    "libnativewindow.so",
    "libsync.so",
    "libEGL.so",
    "libGLESv1_CM.so",
    "libGLESv2.so",
    "libGLESv3.so",
    "libvulkan.so",
    "libneuralnetworks.so",
})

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
    if not target.exists() and not target.is_symlink():
        return
    if target.is_symlink() or not target.is_dir():
        target.unlink()
        return
    for root, dirs, files in os.walk(target, topdown=False, followlinks=False):
        rp = Path(root)
        for fn in files:
            p = rp / fn
            if p.is_symlink() or not p.is_dir():
                p.unlink()
        for dn in dirs:
            dp = rp / dn
            if dp.is_symlink():
                dp.unlink()
            else:
                dp.rmdir()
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


def readelf_dlopen_imports(path: Path) -> set[str]:
    """Return subset of {'dlopen', 'android_dlopen_ext', 'dlsym'} imported by ELF."""
    r = subprocess.run(
        ["readelf", "--dyn-syms", "-W", str(path)],
        env=c_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode != 0:
        return set()
    found: set[str] = set()
    for ln in r.stdout.splitlines():
        toks = ln.strip().split()
        # Format: Num: Value Size Type Bind Vis Ndx Name [VersionIndex]
        # e.g. 158: 0000000000000000 0 FUNC GLOBAL DEFAULT UND dlopen@LIBC (7)
        if len(toks) >= 8 and toks[6] == "UND":
            sym = toks[7].split("@", 1)[0]
            if sym in ("dlopen", "android_dlopen_ext", "dlsym"):
                found.add(sym)
    return found


def norm_android_abs_path(raw_s: str) -> str:
    """Normalize an Android absolute library path (mapping /system/vendor -> /vendor)."""
    n = posixpath.normpath(raw_s)
    if n.startswith("/system/vendor/"):
        return "/vendor/" + n[len("/system/vendor/"):]
    return n


def parse_vendor_link_sys_from_sidecar_init(sidecar_init_c: Path | None) -> set[str]:
    """Parse namespace.default.link.system.shared_libs from dijun_sidecar_init.c."""
    if sidecar_init_c is None or not sidecar_init_c.is_file():
        return set(DEFAULT_VENDOR_LINK_SYS_LIBS)
    txt = sidecar_init_c.read_text(encoding="utf-8")
    m = re.search(r"static const char k_ld_config_txt\[\] =(.*?);", txt, re.S)
    if not m:
        return set(DEFAULT_VENDOR_LINK_SYS_LIBS)
    ld_txt = "".join(re.findall(r'"([^"]*)"', m.group(1))).replace("\\n", "\n")
    sm = re.search(r"\[vendor\](.*?)(?:\n\[|\Z)", ld_txt, re.S)
    if not sm:
        return set(DEFAULT_VENDOR_LINK_SYS_LIBS)
    km = re.search(r"^namespace\.default\.link\.system\.shared_libs\s*=\s*(.+)$", sm.group(1), re.M)
    if not km:
        return set(DEFAULT_VENDOR_LINK_SYS_LIBS)
    return {x.strip() for x in km.group(1).split(":") if x.strip()}


def is_lib_available_in_domain(
    libname: str,
    require_system_ns: bool,
    present_sys_names: set[str],
    present_vendor_names: set[str],
    present_abs_paths: set[str],
    vendor_link_sys_names: set[str],
    exact_abs_path: str | None = None,
) -> bool:
    """
    Domain-aware & exact-absolute-path availability predicate used by Step-8 BFS
    and closure gates. Prevents a wrong-domain library (e.g. unlinked /system/lib64/foo.so)
    or wrong-directory library (e.g. /vendor/lib64/foo.so when /odm/lib64/foo.so is requested)
    from masking a missing target.
    """
    if exact_abs_path is not None:
        return norm_android_abs_path(exact_abs_path) in present_abs_paths
    if require_system_ns:
        return libname in present_sys_names
    return (libname in present_vendor_names) or (
        libname in present_sys_names and libname in vendor_link_sys_names
    )


def extract_elf_rodata_so_refs(path: Path) -> set[tuple[str, str]]:
    """
    Parse ELF64 section headers in pure Python and scan ONLY .rodata, .data, and
    .data.rel.ro for shared-library string literals (skipping .dynstr so DT_NEEDED
    and SONAME metadata never pollute runtime dlopen() discovery).
    Returns set of (raw_string, basename).
    """
    try:
        raw = path.read_bytes()
    except OSError:
        return set()
    if len(raw) < 64 or raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        return set()
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    if (
        e_shoff == 0
        or e_shentsize < 64
        or e_shnum == 0
        or e_shstrndx >= e_shnum
        or e_shoff + e_shnum * e_shentsize > len(raw)
    ):
        return set()
    shstr_hdr = e_shoff + e_shstrndx * e_shentsize
    shstr_off = struct.unpack_from("<Q", raw, shstr_hdr + 24)[0]
    shstr_sz = struct.unpack_from("<Q", raw, shstr_hdr + 32)[0]
    if shstr_off + shstr_sz > len(raw):
        return set()
    shstr = raw[shstr_off:shstr_off + shstr_sz]

    refs: set[tuple[str, str]] = set()
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, _sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", raw, off)
        if sh_name >= len(shstr):
            continue
        end = shstr.find(b"\x00", sh_name)
        sname = shstr[sh_name:(end if end >= 0 else len(shstr))].decode("ascii", errors="ignore")
        if sname not in (".rodata", ".data", ".data.rel.ro"):
            continue
        if sh_offset + sh_size > len(raw):
            continue
        sec = raw[sh_offset:sh_offset + sh_size]
        for m in DLOPEN_SO_NAME_RE.finditer(sec):
            s = m.group(0).decode("ascii", errors="ignore")
            if not (4 <= len(s) <= 200):
                continue
            base = s.rsplit("/", 1)[-1]
            if DLOPEN_SO_BASENAME_RE.match(base):
                refs.add((s, base))
    return refs


def extract_config_so_refs(path: Path) -> set[tuple[str, str]]:
    """Scan camera JSON/XML/TXT/CFG config files for explicit .so paths or names."""
    try:
        raw = path.read_bytes()
    except OSError:
        return set()
    refs: set[tuple[str, str]] = set()
    for m in DLOPEN_SO_NAME_RE.finditer(raw):
        s = m.group(0).decode("ascii", errors="ignore")
        if not (4 <= len(s) <= 200):
            continue
        base = s.rsplit("/", 1)[-1]
        if DLOPEN_SO_BASENAME_RE.match(base):
            refs.add((s, base))
    return refs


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
        in_part_pref = f"/{part_name}/"
        cur_has_part_pref = cur.startswith(in_part_pref)
        if raw_target.startswith("/"):
            if raw_target.startswith(in_part_pref):
                nxt = posixpath.normpath(raw_target if cur_has_part_pref else ("/" + raw_target[len(in_part_pref):]))
            elif raw_target.startswith("/lib64/"):
                nxt = posixpath.normpath(raw_target)
            else:
                raise RuntimeError(
                    f"Cross-partition or unsafe EROFS symlink ftyp=7: {part_name}.img:{cur} -> {raw_target}"
                )
        else:
            nxt = posixpath.normpath(posixpath.join(posixpath.dirname(cur), raw_target))
        allowed_roots = (f"/{part_name}/lib64/", "/lib64/") if cur_has_part_pref else ("/lib64/",)
        if not any(nxt.startswith(ar) and nxt != ar for ar in allowed_roots) or nxt.startswith("/.."):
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


_A2_AISFNR_BYPASS_COMMENT = (
    "# b000039 Track-A2: official RCamControlSettings switch bypassing NPU AISFNR (Bug A2a)"
)


def validate_rcam_control_settings_text(
    text: str,
    source_label: str = "RCamControlSettings.txt",
    *,
    forbid_aisfnr_bypass: bool = True,
) -> None:
    """Assert S5-CAMERA-R10 enabaleAIAwb=0 is explicitly present, uncommented,
    and never overridden by conflicting active entries; under b000039 Track A2-Full,
    also forbid active AISFNRWorkingModeSelection=2 so AISFNR stays enabled by default."""
    active_vals = re.findall(r"(?m)^\s*enabaleAIAwb\s*=\s*([^\s#]+)", text)
    if not active_vals or any(v != "0" for v in active_vals):
        raise RuntimeError(
            f"S5-CAMERA-R10 guard invalid: {source_label} MUST contain active enabaleAIAwb=0 "
            f"(found={active_vals!r})"
        )
    if forbid_aisfnr_bypass:
        aisfnr_vals = re.findall(r"(?m)^\s*AISFNRWorkingModeSelection\s*=\s*([^\s#]+)", text)
        if any(v == "2" for v in aisfnr_vals):
            raise RuntimeError(
                f"b000039 Track A2-Full AISFNR guard invalid: {source_label} MUST NOT contain active "
                f"AISFNRWorkingModeSelection=2 (found={aisfnr_vals!r})"
            )


def ensure_rcam_control_settings_guards(stage_dir: Path) -> dict:
    """
    b000039 Track A2-Full (Bug A2a option 2): Ensure staged
    `odm/etc/camera/RCamControlSettings.txt` is a regular 0644 file inside `stage_dir`
    carrying active `enabaleAIAwb=0` (S5-CAMERA-R10) and NO active
    `AISFNRWorkingModeSelection=2` bypass (removes any legacy Track-A2 appended bypass
    line and comment so AISFNR runs with stock default enabled alongside the bundled
    OS4.0.5.0 AISFNR NPU models).
    Refuses symlinks or host-path escape; preserves bytes untouched when already valid.
    """
    stage_root = stage_dir.resolve()
    rcam_ctrl = stage_dir / "odm/etc/camera/RCamControlSettings.txt"
    for anc in (stage_dir / "odm", stage_dir / "odm/etc", stage_dir / "odm/etc/camera", rcam_ctrl):
        if anc.is_symlink():
            raise RuntimeError(f"Refusing symlink inside staged RCamControlSettings path: {anc}")
    if not rcam_ctrl.is_file():
        raise RuntimeError(f"Missing required staged RCamControlSettings.txt: {rcam_ctrl}")
    resolved = rcam_ctrl.resolve()
    if not resolved.is_relative_to(stage_root):
        raise RuntimeError(f"Host path escape blocked for RCamControlSettings.txt: {rcam_ctrl} -> {resolved}")

    raw_text = rcam_ctrl.read_text(encoding="utf-8", errors="replace")
    validate_rcam_control_settings_text(raw_text, source_label=str(rcam_ctrl), forbid_aisfnr_bypass=False)

    aisfnr_bypass_re = re.compile(r"^\s*AISFNRWorkingModeSelection\s*=\s*2(?:\s*(?:#.*)?)$")
    lines = raw_text.splitlines(keepends=True)
    kept_lines: list[str] = []
    removed_bypass = 0
    for ln in lines:
        stripped = ln.strip()
        if aisfnr_bypass_re.match(ln.rstrip("\r\n")):
            # Drop the Track-A2 bypass comment immediately preceding the bypass key if present
            if kept_lines and kept_lines[-1].strip() == _A2_AISFNR_BYPASS_COMMENT:
                kept_lines.pop()
                if kept_lines and kept_lines[-1].strip() == "":
                    kept_lines.pop()
            removed_bypass += 1
            continue
        if stripped == _A2_AISFNR_BYPASS_COMMENT:
            continue
        kept_lines.append(ln)

    if removed_bypass > 0:
        final_text = "".join(kept_lines)
        action = "removed_aisfnr_mode_2_bypass"
    else:
        final_text = raw_text
        action = "preserved_existing"

    if final_text != raw_text:
        rcam_ctrl.write_text(final_text, encoding="utf-8")
    os.chmod(rcam_ctrl, 0o644)
    validate_rcam_control_settings_text(
        rcam_ctrl.read_text(encoding="utf-8", errors="replace"),
        source_label=str(rcam_ctrl),
        forbid_aisfnr_bypass=True,
    )
    return {
        "relpath": "odm/etc/camera/RCamControlSettings.txt",
        "action": action,
        "removed_bypass_lines": removed_bypass,
        "mode": oct(rcam_ctrl.stat().st_mode & 0o777),
        "size_bytes": rcam_ctrl.stat().st_size,
        "sha256": sha256_file(rcam_ctrl),
        "guards": {
            "enabaleAIAwb": "0",
            "AISFNRWorkingModeSelection_2_forbidden": True,
        },
    }


def list_erofs_dir_entries(img: Path, dir_path: str) -> list[tuple[int, str]]:
    """List `(ftyp, name)` entries in an EROFS image directory via `dump.erofs --ls`."""
    r = subprocess.run(
        ["dump.erofs", "--ls", f"--path={dir_path}", str(img)],
        env=c_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode != 0:
        raise RuntimeError(f"dump.erofs --ls failed for {img}:{dir_path}: {r.stderr.strip()}")
    entries: list[tuple[int, str]] = []
    for line in r.stdout.splitlines():
        m = re.match(r"^\s*\d+\s+(\d+)\s+(.+)$", line)
        if not m:
            continue
        ftyp = int(m.group(1))
        name = m.group(2)
        if name in (".", ".."):
            continue
        entries.append((ftyp, name))
    entries.sort(key=lambda item: item[1])
    return entries


def extract_aisfnr_models_from_vendor_img(vendor_img: Path, stage_dir: Path) -> dict:
    """
    b000039 Track A2-Full: Deterministically extract ALL OS4.0.5.0 AISFNR NPU models
    and OpenCL kernel binary (`unb.bin`) from `vendor.img:/etc/npu/models/aisfnr/` into
    `stage_dir/vendor/etc/npu/models/aisfnr/` as regular 0644 files.

    Sidecar mount chain verified in `bsp/sidecar-init/dijun_sidecar_init.c`:
    `camera_os4050_assets_mivi.erofs` mounts RO at `/tmp/.sidecar_cam` with
    `defcontext=u:object_r:dijun_sidecar_file:s0` and merges into Sidecar `/vendor`
    via read-only overlayfs lowerdir alongside `sidecar_m4_unified.erofs` (no
    `overlay.opaque` xattr, no conflicting `aisfnr` subdir).
    """
    if not vendor_img.is_file():
        raise RuntimeError(f"Missing OS4 vendor.img for AISFNR extraction: {vendor_img}")
    stage_root = stage_dir.resolve()
    dst_dir = stage_dir / AISFNR_STAGE_SUBDIR
    anc = stage_dir
    for part in Path(AISFNR_STAGE_SUBDIR).parts:
        anc = anc / part
        if anc.is_symlink():
            raise RuntimeError(f"Refusing symlink in staged AISFNR directory path: {anc}")
    dst_dir.mkdir(parents=True, exist_ok=True)
    if not dst_dir.resolve().is_relative_to(stage_root):
        raise RuntimeError(f"Host path escape blocked for AISFNR stage dir: {dst_dir}")

    entries = list_erofs_dir_entries(vendor_img, AISFNR_VENDOR_SUBDIR)
    if len(entries) < MIN_AISFNR_MODEL_COUNT:
        raise RuntimeError(
            f"Expected >= {MIN_AISFNR_MODEL_COUNT} AISFNR files in {vendor_img}:{AISFNR_VENDOR_SUBDIR}, "
            f"got {len(entries)}"
        )

    files_manifest: list[dict] = []
    total_raw_bytes = 0
    nb_count = 0
    bin_count = 0
    seen_names: set[str] = set()
    for ftyp, name in entries:
        if ftyp != 1:
            raise RuntimeError(f"Non-regular entry in {vendor_img}:{AISFNR_VENDOR_SUBDIR}/{name} (ftyp={ftyp})")
        if "/" in name or ".." in name or name in ("", "."):
            raise RuntimeError(f"Unsafe filename in {vendor_img}:{AISFNR_VENDOR_SUBDIR}: {name!r}")
        if not (name.endswith(".nb") or name.endswith(".bin")):
            raise RuntimeError(f"Unexpected AISFNR asset extension in {vendor_img}:{AISFNR_VENDOR_SUBDIR}/{name}")
        if name in seen_names:
            raise RuntimeError(f"Duplicate AISFNR entry: {name}")
        seen_names.add(name)

        dst = dst_dir / name
        if dst.is_symlink():
            raise RuntimeError(f"Refusing symlink target in staged AISFNR dir: {dst}")
        if not dst.resolve().is_relative_to(stage_root):
            raise RuntimeError(f"Host path escape blocked for AISFNR file: {dst}")
        erofs_cat_to_file(vendor_img, f"{AISFNR_VENDOR_SUBDIR}/{name}", dst)
        os.chmod(dst, 0o644)
        sz = dst.stat().st_size
        if sz <= 0:
            raise RuntimeError(f"Extracted empty AISFNR asset: {dst}")
        total_raw_bytes += sz
        if total_raw_bytes > MAX_AISFNR_RAW_BYTES:
            raise RuntimeError(
                f"AISFNR raw bytes exceed budget: {total_raw_bytes} > {MAX_AISFNR_RAW_BYTES}"
            )
        if name.endswith(".nb"):
            nb_count += 1
        elif name.endswith(".bin"):
            bin_count += 1
        files_manifest.append({
            "name": name,
            "relpath": f"{AISFNR_STAGE_SUBDIR}/{name}",
            "size_bytes": sz,
            "sha256": sha256_file(dst),
        })

    if "unb.bin" not in seen_names:
        raise RuntimeError(f"Required OpenCL binary unb.bin missing from {vendor_img}:{AISFNR_VENDOR_SUBDIR}")

    return {
        "schema": "dijun.cam_a2_full.aisfnr_models_manifest.v1",
        "source_partition": f"{vendor_img.name}:{AISFNR_VENDOR_SUBDIR}",
        "stage_subdir": AISFNR_STAGE_SUBDIR,
        "runtime_path": f"/{AISFNR_STAGE_SUBDIR}",
        "model_count": len(files_manifest),
        "nb_count": nb_count,
        "bin_count": bin_count,
        "total_raw_bytes": total_raw_bytes,
        "total_raw_mib": round(total_raw_bytes / 1048576, 2),
        "files": files_manifest,
    }


def extract_and_verify_xr_tuning_from_odm_img(
    odm_img: Path,
    stage_dir: Path,
    sidecar_unpacked: Path | None = None,
) -> dict:
    """
    Wave C4 (Decision 3B): Deterministically extract ALL 6 canonical OS4.0.5.0
    `xr_tuning/*.bin` ISP tuning binaries from `odm.img:/etc/camera/xr_tuning/`
    into `stage_dir/odm/etc/camera/xr_tuning/` (mode 0644, zero symlinks/escape),
    verify exact count (6), exact total bytes (16,175,160 B = 15.43 MiB), and
    audit Sidecar `/odm/etc/camera/xr_tuning/` for zero residual `.bin` files
    (emits reproducible Sidecar prune list if any exist; NEVER touches audio/VPU assets).
    """
    if not odm_img.is_file():
        raise RuntimeError(f"Missing OS4 odm.img for xr_tuning consolidation: {odm_img}")
    stage_root = stage_dir.resolve()
    dst_dir = stage_dir / XR_TUNING_STAGE_SUBDIR
    anc = stage_dir
    for part in Path(XR_TUNING_STAGE_SUBDIR).parts:
        anc = anc / part
        if anc.is_symlink():
            raise RuntimeError(f"Refusing symlink in staged xr_tuning directory path: {anc}")
    dst_dir.mkdir(parents=True, exist_ok=True)
    if not dst_dir.resolve().is_relative_to(stage_root):
        raise RuntimeError(f"Host path escape blocked for xr_tuning stage dir: {dst_dir}")

    entries = list_erofs_dir_entries(odm_img, XR_TUNING_ODM_SUBDIR)
    bin_entries = [(ftyp, name) for ftyp, name in entries if name.endswith(".bin")]
    found_names = tuple(sorted(name for _ftyp, name in bin_entries))
    if found_names != CANONICAL_6_XR_TUNING_BINS:
        raise RuntimeError(
            f"OS4 odm.img xr_tuning file set mismatch: got={found_names!r}, "
            f"expected={CANONICAL_6_XR_TUNING_BINS!r}"
        )

    files_manifest: list[dict] = []
    total_raw_bytes = 0
    for ftyp, name in bin_entries:
        if ftyp != 1:
            raise RuntimeError(f"Non-regular xr_tuning entry in {odm_img}:{XR_TUNING_ODM_SUBDIR}/{name} (ftyp={ftyp})")
        dst = dst_dir / name
        if dst.is_symlink():
            raise RuntimeError(f"Refusing symlink target in staged xr_tuning dir: {dst}")
        if not dst.resolve().is_relative_to(stage_root):
            raise RuntimeError(f"Host path escape blocked for xr_tuning file: {dst}")
        erofs_cat_to_file(odm_img, f"{XR_TUNING_ODM_SUBDIR}/{name}", dst)
        os.chmod(dst, 0o644)
        sz = dst.stat().st_size
        if sz <= 0:
            raise RuntimeError(f"Extracted empty xr_tuning asset: {dst}")
        total_raw_bytes += sz
        if total_raw_bytes > MAX_XR_TUNING_RAW_BYTES:
            raise RuntimeError(
                f"xr_tuning raw bytes exceed ceiling: {total_raw_bytes} > {MAX_XR_TUNING_RAW_BYTES}"
            )
        files_manifest.append({
            "name": name,
            "relpath": f"{XR_TUNING_STAGE_SUBDIR}/{name}",
            "size_bytes": sz,
            "sha256": sha256_file(dst),
        })

    if total_raw_bytes != EXPECTED_XR_TUNING_TOTAL_BYTES:
        raise RuntimeError(
            f"xr_tuning total bytes mismatch: got={total_raw_bytes} != expected={EXPECTED_XR_TUNING_TOTAL_BYTES}"
        )

    sidecar_prune_candidates: list[dict] = []
    if sidecar_unpacked is not None and sidecar_unpacked.is_dir():
        sc_xr = sidecar_unpacked / XR_TUNING_STAGE_SUBDIR
        if sc_xr.is_dir():
            for p in sorted(sc_xr.rglob("*"), key=lambda x: x.as_posix()):
                if p.is_file() or p.is_symlink():
                    rel = p.relative_to(sidecar_unpacked).as_posix()
                    sidecar_prune_candidates.append({
                        "relpath": rel,
                        "size_bytes": p.stat().st_size if p.is_file() else 0,
                        "sha256": sha256_file(p) if p.is_file() else "",
                        "prune_from_sidecar": True,
                    })

    return {
        "schema": "dijun.cam_wave_c4.xr_tuning_consolidation_manifest.v1",
        "source_partition": f"{odm_img.name}:{XR_TUNING_ODM_SUBDIR}",
        "stage_subdir": XR_TUNING_STAGE_SUBDIR,
        "runtime_path": f"/{XR_TUNING_STAGE_SUBDIR}",
        "file_count": len(files_manifest),
        "expected_file_count": len(CANONICAL_6_XR_TUNING_BINS),
        "total_raw_bytes": total_raw_bytes,
        "total_raw_mib": round(total_raw_bytes / 1048576, 2),
        "expected_total_bytes": EXPECTED_XR_TUNING_TOTAL_BYTES,
        "sidecar_residual_xr_tuning_count": len(sidecar_prune_candidates),
        "sidecar_prune_candidates": sidecar_prune_candidates,
        "audio_vpu_sidecar_untouched": True,
        "files": files_manifest,
    }


def audit_xr_tuning_consolidation_erofs(
    odm_img: Path,
    cam_erofs: Path,
    sidecar_erofs: Path | None = None,
) -> dict:
    """
    Wave C4 read-only EROFS-to-EROFS byte-exact audit: verifies all 6 canonical
    `xr_tuning/*.bin` inside `cam_erofs` match OS4.0.5.0 `odm_img` SHA-256 verbatim
    (16,175,160 B = 15.43 MiB) and that `sidecar_erofs` has 0 residual `xr_tuning/*.bin`
    while non-camera Sidecar assets (audio/VPU) remain intact.
    """
    if not odm_img.is_file():
        raise RuntimeError(f"Missing OS4 odm.img: {odm_img}")
    if not cam_erofs.is_file():
        raise RuntimeError(f"Missing camera EROFS image: {cam_erofs}")

    def _erofs_cat_bytes(img: Path, path: str) -> bytes:
        r = subprocess.run(
            ["dump.erofs", "--cat", f"--path={path}", str(img)],
            env=c_env(),
            capture_output=True,
            check=False,
        )
        if r.returncode != 0:
            raise RuntimeError(f"dump.erofs --cat failed for {img.name}:{path}: {r.stderr.decode(errors='replace')}")
        return r.stdout

    odm_all = list_erofs_dir_entries(odm_img, XR_TUNING_ODM_SUBDIR)
    cam_all = list_erofs_dir_entries(cam_erofs, f"/{XR_TUNING_STAGE_SUBDIR}")
    odm_ft_map = {nm: ft for ft, nm in odm_all}
    cam_ft_map = {nm: ft for ft, nm in cam_all}

    errors: list[str] = []
    for ft, nm in odm_all:
        if (nm in CANONICAL_6_XR_TUNING_BINS or nm.endswith(".bin")) and ft != 1:
            errors.append(f"non-regular odm_img xr_tuning entry: {nm} (ft={ft}, expected 1)")
    for ft, nm in cam_all:
        if ft != 1:
            errors.append(f"non-regular cam_erofs xr_tuning entry: {nm} (ft={ft}, expected 1)")
        elif nm not in CANONICAL_6_XR_TUNING_BINS:
            errors.append(f"unexpected cam_erofs xr_tuning entry: {nm} (ft={ft})")

    odm_names = tuple(sorted(nm for ft, nm in odm_all if ft == 1 and nm.endswith(".bin")))
    cam_names = tuple(sorted(nm for ft, nm in cam_all if ft == 1 and nm.endswith(".bin")))

    if odm_names != CANONICAL_6_XR_TUNING_BINS:
        errors.append(f"odm_img xr_tuning set mismatch: {odm_names}")
    if cam_names != CANONICAL_6_XR_TUNING_BINS:
        errors.append(f"cam_erofs xr_tuning set mismatch: {cam_names}")

    files_report: list[dict] = []
    total_odm_bytes = 0
    total_cam_bytes = 0
    sha_matched = 0
    for nm in CANONICAL_6_XR_TUNING_BINS:
        odm_ft = odm_ft_map.get(nm)
        cam_ft = cam_ft_map.get(nm)
        if odm_ft == 1:
            odm_raw = _erofs_cat_bytes(odm_img, f"{XR_TUNING_ODM_SUBDIR}/{nm}")
            odm_sha = hashlib.sha256(odm_raw).hexdigest()
            total_odm_bytes += len(odm_raw)
        else:
            odm_raw = b""
            odm_sha = ""
        if cam_ft == 1:
            cam_raw = _erofs_cat_bytes(cam_erofs, f"/{XR_TUNING_STAGE_SUBDIR}/{nm}")
            cam_sha = hashlib.sha256(cam_raw).hexdigest()
            total_cam_bytes += len(cam_raw)
            matched = (odm_ft == 1 and odm_sha == cam_sha and len(odm_raw) == len(cam_raw))
            if matched:
                sha_matched += 1
            elif odm_ft == 1:
                errors.append(f"SHA-256 mismatch for {nm}: odm={odm_sha[:12]} cam={cam_sha[:12]}")
        else:
            cam_raw = b""
            cam_sha = ""
            matched = False
        files_report.append({
            "name": nm,
            "relpath": f"{XR_TUNING_STAGE_SUBDIR}/{nm}",
            "size_bytes": len(odm_raw),
            "odm_ft": odm_ft,
            "cam_ft": cam_ft,
            "odm_sha256": odm_sha,
            "cam_erofs_sha256": cam_sha,
            "byte_identical": matched,
        })

    if total_odm_bytes != EXPECTED_XR_TUNING_TOTAL_BYTES or total_cam_bytes != EXPECTED_XR_TUNING_TOTAL_BYTES:
        errors.append(
            f"total bytes mismatch: odm={total_odm_bytes} cam={total_cam_bytes} expected={EXPECTED_XR_TUNING_TOTAL_BYTES}"
        )

    sc_xr_residuals: list[str] = []
    sc_noncam_sample: list[str] = []
    if sidecar_erofs is not None and sidecar_erofs.is_file():
        r_ls = subprocess.run(
            ["dump.erofs", "--ls", f"--path=/{XR_TUNING_STAGE_SUBDIR}", str(sidecar_erofs)],
            env=c_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        if r_ls.returncode == 0:
            for ln in r_ls.stdout.splitlines():
                m = re.match(r"^\s*\d+\s+(\d+)\s+(.+)$", ln)
                if m and m.group(2) not in (".", ".."):
                    sc_xr_residuals.append(m.group(2))
        if sc_xr_residuals:
            errors.append(f"sidecar_erofs still contains xr_tuning entries: {sc_xr_residuals}")
        # Confirm unrelated audio/VPU Sidecar directories remain intact
        for probe_dir in ("/vendor/lib64", "/vendor/etc"):
            r_p = subprocess.run(
                ["dump.erofs", "--ls", f"--path={probe_dir}", str(sidecar_erofs)],
                env=c_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            if r_p.returncode == 0:
                cnt = sum(
                    1 for ln in r_p.stdout.splitlines()
                    if re.match(r"^\s*\d+\s+\d+\s+(?!\.\.?$).+", ln)
                )
                sc_noncam_sample.append(f"{probe_dir}:{cnt}_entries")

    return {
        "schema": "dijun.cam_wave_c4.xr_tuning_erofs_audit.v1",
        "pass": len(errors) == 0,
        "odm_img": odm_img.name,
        "cam_erofs": cam_erofs.name,
        "sidecar_erofs": sidecar_erofs.name if sidecar_erofs else None,
        "file_count": len(files_report),
        "sha256_matched_count": sha_matched,
        "total_raw_bytes": total_cam_bytes,
        "total_raw_mib": round(total_cam_bytes / 1048576, 2),
        "expected_total_bytes": EXPECTED_XR_TUNING_TOTAL_BYTES,
        "sidecar_residual_xr_tuning_count": len(sc_xr_residuals),
        "sidecar_residual_xr_tuning_files": sc_xr_residuals,
        "sidecar_non_camera_intact_probe": sc_noncam_sample,
        "errors": errors,
        "files": files_report,
    }


def _strip_jsonc_comments(text: str) -> str:
    """Strip C-style /* ... */ block comments and // line comments outside double-quoted strings."""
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
            closed = False
            while i + 1 < n:
                if text[i] == "*" and text[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            if not closed:
                raise RuntimeError("Unterminated /* block comment in JSONC config")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def validate_sdsr_version_text(text: str) -> str:
    """Validate stock /odm/etc/camera/sdsr_version.txt and return line-1 version string (e.g. '1.1.8.4')."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise RuntimeError("sdsr_version.txt is empty")
    ver = lines[0]
    if not SDSR_VERSION_LINE_RE.match(ver):
        raise RuntimeError(f"Invalid sdsr_version.txt header version: {ver!r}")
    return ver


def validate_thermal_config_text(text: str) -> str:
    """Validate stock /odm/etc/camera/thermalConfig.json (either Xiaomi OS4 'encrypted_data: <b64>'
    payload or plain JSON object); reject empty or malformed text."""
    stripped = text.strip()
    if not stripped:
        raise RuntimeError("thermalConfig.json is empty")
    if stripped.startswith("encrypted_data:"):
        payload = stripped[len("encrypted_data:"):].strip()
        if len(payload) < 16 or not re.fullmatch(r"[A-Za-z0-9+/=\s]+", payload):
            raise RuntimeError("Invalid encrypted_data payload in thermalConfig.json")
        return "encrypted_data"
    parsed = json.loads(_strip_jsonc_comments(stripped))
    if not isinstance(parsed, dict) or not parsed:
        raise RuntimeError("Invalid JSON object in thermalConfig.json")
    return "json"


def _strip_jsonc_line_comments(text: str) -> str:
    """Backward-compatible alias stripping both // line comments and /* ... */ block comments."""
    return _strip_jsonc_comments(text)


def _skip_jsonc_ws_and_comments(text: str, idx: int) -> int:
    n = len(text)
    while idx < n:
        ch = text[idx]
        if ch in " \t\r\n":
            idx += 1
            continue
        if ch == "/" and idx + 1 < n and text[idx + 1] == "/":
            idx += 2
            while idx < n and text[idx] != "\n":
                idx += 1
            continue
        if ch == "/" and idx + 1 < n and text[idx + 1] == "*":
            idx += 2
            closed = False
            while idx + 1 < n:
                if text[idx] == "*" and text[idx + 1] == "/":
                    idx += 2
                    closed = True
                    break
                idx += 1
            if not closed:
                raise RuntimeError("Unterminated /* block comment in JSONC config")
            continue
        break
    return idx


def _scan_json_string_end(text: str, start: int) -> int:
    n = len(text)
    i = start + 1
    esc = False
    while i < n:
        ch = text[i]
        if esc:
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            return i + 1
        i += 1
    raise RuntimeError("Unterminated string literal in JSONC config")


def _scan_json_value_end(text: str, start: int) -> int:
    n = len(text)
    if start >= n:
        raise RuntimeError("Unexpected EOF while scanning JSONC value")
    ch = text[start]
    if ch == '"':
        return _scan_json_string_end(text, start)
    if ch in "{[":
        depth = 0
        i = start
        while i < n:
            i = _skip_jsonc_ws_and_comments(text, i)
            if i >= n:
                break
            c = text[i]
            if c == '"':
                i = _scan_json_string_end(text, i)
                continue
            if c in "{[":
                depth += 1
                i += 1
                continue
            if c in "}]":
                depth -= 1
                i += 1
                if depth == 0:
                    return i
                continue
            i += 1
        raise RuntimeError("Unterminated composite JSONC value")
    i = start
    while i < n and text[i] not in " \t\r\n,}]/" :
        i += 1
    return i


def _ensure_jsonc_top_level_bool_key(text: str, key: str, value: bool) -> tuple[str, str]:
    """Ensure a top-level boolean key in a JSONC object has the exact boolean `value`.
    Preserves existing comments and every other key untouched; idempotent when already valid."""
    parsed = json.loads(_strip_jsonc_comments(text))
    if not isinstance(parsed, dict):
        raise RuntimeError("Expected top-level JSON object")
    val_lit = "true" if value else "false"
    if key in parsed and parsed[key] is value:
        return text, "preserved_existing"

    n = len(text)
    root_brace = _skip_jsonc_ws_and_comments(text, 0)
    if root_brace >= n or text[root_brace] != "{":
        raise RuntimeError("Expected top-level '{' in JSONC object")

    new_text: str | None = None
    action = ""
    if key in parsed:
        # Locate every top-level occurrence of `key` and patch its value span (back-to-front).
        spans: list[tuple[int, int]] = []
        i = root_brace + 1
        brace_depth = 1
        bracket_depth = 0
        while i < n and brace_depth > 0:
            i = _skip_jsonc_ws_and_comments(text, i)
            if i >= n:
                break
            ch = text[i]
            if ch == '"':
                end_s = _scan_json_string_end(text, i)
                if brace_depth == 1 and bracket_depth == 0:
                    colon_pos = _skip_jsonc_ws_and_comments(text, end_s)
                    if colon_pos < n and text[colon_pos] == ":":
                        kname = json.loads(text[i:end_s])
                        val_start = _skip_jsonc_ws_and_comments(text, colon_pos + 1)
                        val_end = _scan_json_value_end(text, val_start)
                        if kname == key:
                            spans.append((val_start, val_end))
                        i = val_end
                        continue
                i = end_s
                continue
            if ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth -= 1
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth -= 1
            i += 1
        if not spans:
            raise RuntimeError(f"Failed to locate top-level JSONC key {key!r} for patching")
        patched = text
        for vs, ve in reversed(spans):
            patched = patched[:vs] + val_lit + patched[ve:]
        new_text = patched
        action = f"patched_{key}_to_{val_lit}"
    else:
        nxt = _skip_jsonc_ws_and_comments(text, root_brace + 1)
        if nxt < n and text[nxt] == "}":
            new_text = text[: root_brace + 1] + f'\n    "{key}": {val_lit}\n' + text[nxt:]
        else:
            new_text = text[: root_brace + 1] + f'\n    "{key}": {val_lit},' + text[root_brace + 1 :]
        action = f"injected_{key}_{val_lit}"

    new_parsed = json.loads(_strip_jsonc_comments(new_text))
    if not isinstance(new_parsed, dict) or new_parsed.get(key) is not value:
        raise RuntimeError(f"Post-patch verification failed for JSONC key {key!r}={val_lit}")
    old_rest = {k: v for k, v in parsed.items() if k != key}
    new_rest = {k: v for k, v in new_parsed.items() if k != key}
    if old_rest != new_rest:
        raise RuntimeError(f"Post-patch JSONC integrity mismatch while updating {key!r}")
    return new_text, action


def _ensure_jsonc_nested_scalar_key(
    text: str,
    key_path: tuple[str, ...],
    value: bool | int,
) -> tuple[str, str]:
    """Ensure a nested scalar (bool or int) key in a JSONC object has exact `value`.
    Only patches when all parent objects in `key_path[:-1]` exist; preserves comments
    and every other key untouched; idempotent when already matching."""
    if not key_path:
        raise RuntimeError("key_path must not be empty")
    parsed = json.loads(_strip_jsonc_comments(text))
    if not isinstance(parsed, dict):
        raise RuntimeError("Expected top-level JSON object")

    cur: object = parsed
    for seg in key_path[:-1]:
        if not isinstance(cur, dict) or seg not in cur or not isinstance(cur[seg], dict):
            return text, "parent_absent_skipped"
        cur = cur[seg]
    leaf = key_path[-1]
    assert isinstance(cur, dict)
    if leaf in cur and type(cur[leaf]) is type(value) and cur[leaf] == value:
        return text, "preserved_existing"

    val_lit = ("true" if value else "false") if isinstance(value, bool) else str(int(value))

    # Walk JSONC text to locate the target parent object '{ ... }' span
    n = len(text)
    obj_start = _skip_jsonc_ws_and_comments(text, 0)
    if obj_start >= n or text[obj_start] != "{":
        raise RuntimeError("Expected top-level '{' in JSONC object")

    def _find_direct_key_spans(b_start: int, want_key: str) -> tuple[int, list[tuple[int, int]]]:
        """Return (closing_brace_idx, [(val_start, val_end), ...]) for direct key in object at b_start."""
        i = b_start + 1
        brace_depth = 1
        bracket_depth = 0
        spans: list[tuple[int, int]] = []
        while i < n and brace_depth > 0:
            i = _skip_jsonc_ws_and_comments(text, i)
            if i >= n:
                break
            ch = text[i]
            if ch == '"':
                end_s = _scan_json_string_end(text, i)
                if brace_depth == 1 and bracket_depth == 0:
                    colon_pos = _skip_jsonc_ws_and_comments(text, end_s)
                    if colon_pos < n and text[colon_pos] == ":":
                        kname = json.loads(text[i:end_s])
                        val_start = _skip_jsonc_ws_and_comments(text, colon_pos + 1)
                        val_end = _scan_json_value_end(text, val_start)
                        if kname == want_key:
                            spans.append((val_start, val_end))
                        i = val_end
                        continue
                i = end_s
                continue
            if ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth -= 1
                if brace_depth == 0:
                    return i, spans
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth -= 1
            i += 1
        raise RuntimeError(f"Unterminated JSONC object starting at {b_start}")

    cur_brace = obj_start
    for seg in key_path[:-1]:
        _, seg_spans = _find_direct_key_spans(cur_brace, seg)
        if not seg_spans:
            return text, "parent_absent_skipped"
        seg_val_start = seg_spans[-1][0]
        if text[seg_val_start] != "{":
            return text, "parent_not_object_skipped"
        cur_brace = seg_val_start

    _, leaf_spans = _find_direct_key_spans(cur_brace, leaf)
    path_tag = ".".join(key_path)
    if leaf_spans:
        patched = text
        for vs, ve in reversed(leaf_spans):
            patched = patched[:vs] + val_lit + patched[ve:]
        new_text = patched
        action = f"patched_{path_tag}_to_{val_lit}"
    else:
        nxt = _skip_jsonc_ws_and_comments(text, cur_brace + 1)
        if nxt < n and text[nxt] == "}":
            new_text = text[: cur_brace + 1] + f'\n        "{leaf}": {val_lit}\n    ' + text[nxt:]
        else:
            new_text = text[: cur_brace + 1] + f'\n        "{leaf}": {val_lit},' + text[cur_brace + 1 :]
        action = f"injected_{path_tag}_{val_lit}"

    new_parsed = json.loads(_strip_jsonc_comments(new_text))
    ncur: object = new_parsed
    for seg in key_path[:-1]:
        if not isinstance(ncur, dict) or seg not in ncur:
            raise RuntimeError(f"Post-patch verification lost parent path {path_tag}")
        ncur = ncur[seg]
    if not isinstance(ncur, dict) or type(ncur.get(leaf)) is not type(value) or ncur.get(leaf) != value:
        raise RuntimeError(f"Post-patch verification failed for JSONC key {path_tag}={val_lit}")
    return new_text, action


R4_OVERRIDESETTINGS_RAW_SR_STOCK_ON: tuple[tuple[tuple[str, ...], bool | int], ...] = (
    (("FeatureList", "FeatureSR", "SupportRawSr"), True),
    (("FeatureList", "FeatureSRHDR", "SupportRawSrHdr"), True),
    (("FeatureList", "FeatureHD", "isSupportHdSr"), 1),
    (("FeatureList", "FeatureHD", "isSupportSrReprocess"), 1),
)
# Backward-compatible alias name for callers inspecting the 4 RawSR/HDSR keys
Q4_OVERRIDESETTINGS_RAW_SR_GUARDS = R4_OVERRIDESETTINGS_RAW_SR_STOCK_ON


def validate_overridesettings_q4_guards(parsed: dict) -> list[str]:
    """Verify b000040 R4 overridesettings.json guards:
      - halHeicSupported === False (Bug A2b kept intact)
      - When FeatureList is present, the 4 OS4.0.5.0 stock RAW SR / HDSR switches are
        restored ON (b000040 R4 pairs with 7 stock VIP9000 NPU/HPC DAC rules in ueventd).
    """
    errs: list[str] = []
    if not isinstance(parsed, dict):
        return ["root is not a JSON object"]
    if parsed.get("halHeicSupported") is not False:
        errs.append(f"expected halHeicSupported===False, got {parsed.get('halHeicSupported')!r}")
    fl = parsed.get("FeatureList")
    if isinstance(fl, dict):
        for path, expected in R4_OVERRIDESETTINGS_RAW_SR_STOCK_ON:
            cur: object = parsed
            parent_ok = True
            for seg in path[:-1]:
                if isinstance(cur, dict) and isinstance(cur.get(seg), dict):
                    cur = cur[seg]
                else:
                    parent_ok = False
                    break
            if parent_ok and isinstance(cur, dict):
                actual = cur.get(path[-1])
                if type(actual) is not type(expected) or actual != expected:
                    errs.append(
                        f"expected {'.'.join(path)}==={expected!r}, got {actual!r}"
                    )
    return errs


def ensure_mivi_swjpeg_pipeline_closure(stage_dir: Path) -> dict:
    """
    b000040 Track-Q3 (P0): Route all MIVI snapshot pipeline JSON nodes from stock
    `com.xiaomi.plugin.yuv2jpeg` (hardware libjpeg_x_sdk -> /dev/xring_venc blocked by
    SELinux dev_dijun_vpu + DAC 0660 root:3073 -> 3s RCamJpegEncNode:1122 HMS SIGABRT 0011)
    to stock `com.xiaomi.plugin.swjpegencode` (pure CPU libjpeg.so + libexif.so,
    zero VPU dependency, identical Port0 YUV420_NV12 -> BLOB contract).
    Zero closed-source .so bytes modified; preserves NodeInstance, NodeProperty, and all PortLinkages.
    """
    stage_root = stage_dir.resolve()
    xiaomi_dir = stage_dir / "odm/etc/camera/xiaomi"
    for anc in (stage_dir / "odm", stage_dir / "odm/etc", stage_dir / "odm/etc/camera", xiaomi_dir):
        if anc.is_symlink():
            raise RuntimeError(f"Refusing symlink inside staged camera config tree: {anc}")
    if not xiaomi_dir.is_dir():
        return {
            "scanned_json_files": 0,
            "patched_files": [],
            "replaced_node_count": 0,
            "remaining_yuv2jpeg_nodes": 0,
        }
    if not xiaomi_dir.resolve().is_relative_to(stage_root):
        raise RuntimeError(f"Path escape detected for staged xiaomi config dir: {xiaomi_dir}")

    node_re = re.compile(r'("NodeName"\s*:\s*)"com\.xiaomi\.plugin\.yuv2jpeg"')
    scanned = 0
    patched_files: list[dict] = []
    total_replaced = 0
    remaining = 0

    for jf in sorted(xiaomi_dir.glob("*.json"), key=lambda p: p.name):
        if jf.is_symlink():
            raise RuntimeError(f"Refusing symlink in staged MIVI JSON dir: {jf}")
        if not jf.resolve().is_relative_to(stage_root):
            raise RuntimeError(f"Host path escape blocked: {jf}")
        if not jf.is_file():
            continue
        raw = jf.read_text(encoding="utf-8")
        try:
            parsed = json.loads(_strip_jsonc_comments(raw))
        except Exception:
            continue
        if not isinstance(parsed, dict) or not isinstance(parsed.get("NodesList"), dict):
            continue
        scanned += 1
        nodes = parsed["NodesList"].get("Node", [])
        if not isinstance(nodes, list):
            continue
        before_cnt = sum(
            1 for n in nodes if isinstance(n, dict) and n.get("NodeName") == "com.xiaomi.plugin.yuv2jpeg"
        )
        if before_cnt == 0:
            continue

        new_raw, sub_cnt = node_re.subn(r'\1"com.xiaomi.plugin.swjpegencode"', raw)
        if sub_cnt != before_cnt:
            raise RuntimeError(
                f"Expected {before_cnt} yuv2jpeg NodeName replacements in {jf.name}, performed {sub_cnt}"
            )
        new_parsed = json.loads(_strip_jsonc_comments(new_raw))
        if not isinstance(new_parsed, dict) or not isinstance(new_parsed.get("NodesList"), dict):
            raise RuntimeError(f"Post-patch JSON schema error in {jf.name}")
        new_nodes = new_parsed["NodesList"].get("Node", [])
        if len(new_nodes) != len(nodes):
            raise RuntimeError(f"Node count changed unexpectedly in {jf.name}")
        if new_parsed.get("PortLinkages") != parsed.get("PortLinkages"):
            raise RuntimeError(f"PortLinkages changed unexpectedly in {jf.name}")
        after_cnt = sum(
            1 for n in new_nodes if isinstance(n, dict) and n.get("NodeName") == "com.xiaomi.plugin.yuv2jpeg"
        )
        if after_cnt != 0:
            raise RuntimeError(f"Residual yuv2jpeg nodes ({after_cnt}) in {jf.name}")
        remaining += after_cnt
        jf.write_text(new_raw, encoding="utf-8")
        os.chmod(jf, 0o644)
        total_replaced += sub_cnt
        patched_files.append({
            "relpath": f"odm/etc/camera/xiaomi/{jf.name}",
            "replaced_nodes": sub_cnt,
            "sha256": sha256_file(jf),
        })

    return {
        "scanned_json_files": scanned,
        "patched_files": patched_files,
        "replaced_node_count": total_replaced,
        "remaining_yuv2jpeg_nodes": remaining,
    }


def ensure_xiaomi_camera_json_closure(stage_dir: Path) -> list[dict]:
    """
    b000034 D1 + b000039 Track-A2: Ensure required MIVI & MiSensorPolicy JSON configs exist
    as regular, valid, non-empty 0644 files strictly inside `stage_dir / odm/etc/camera/xiaomi`:
      1. `ecoenginevendorstreamconfig.json`: cloned from stock `ecovendorstreamconfig.json`
         when present (same ModeList.Mode schema parsed by MiviSettings::parseAllStreamConfigInfo),
         else valid minimal `{"ModeList":{"Mode":[]}}`.
      2. `satsettings.json`: valid JSON object `{}` parsed cleanly by
         `misensor::MiviSatSettings::getSatSettingsFromJson()` + `parseJsonFile()`.
      3. `misensormodesettings.json`: valid `{"supportSensorModeUp": false, "supportSensorlist": []}`
         parsed cleanly by `misensor::MiviSatSettings::getSensorModeInfoFromJson()`.
      4. `overridesettings.json`: stock JSONC (preserving `/* ... */` & `//` comments and all
         tuning keys) with top-level `"halHeicSupported": false` so Photographer / Yuv2Jpeg
         keep hardware JPEG encoding active on rear 0x9002 Sync Darkroom stills (Bug A2b).
    Refuses symlinks or any path escaping `stage_dir` (strict zero host-path-escape invariant).
    """
    stage_root = stage_dir.resolve()
    xiaomi_dir = stage_dir / "odm/etc/camera/xiaomi"
    for anc in (stage_dir / "odm", stage_dir / "odm/etc", stage_dir / "odm/etc/camera", xiaomi_dir):
        if anc.is_symlink():
            raise RuntimeError(f"Refusing symlink inside staged camera config tree: {anc}")
    xiaomi_dir.mkdir(parents=True, exist_ok=True)
    if not xiaomi_dir.resolve().is_relative_to(stage_root):
        raise RuntimeError(f"Path escape detected for staged xiaomi config dir: {xiaomi_dir}")

    records: list[dict] = []

    def _check_safe_target(p: Path) -> None:
        if p.is_symlink():
            raise RuntimeError(f"Refusing symlink target in staged xiaomi JSON closure: {p}")
        resolved = p.resolve()
        if not resolved.is_relative_to(stage_root):
            raise RuntimeError(f"Host path escape blocked: {p} -> {resolved}")

    # 1. ecoenginevendorstreamconfig.json
    eco_dst = xiaomi_dir / "ecoenginevendorstreamconfig.json"
    eco_src = xiaomi_dir / "ecovendorstreamconfig.json"
    _check_safe_target(eco_dst)
    if eco_dst.is_file() and eco_dst.stat().st_size > 0:
        eco_source = "preserved_existing"
    elif eco_src.is_file() and not eco_src.is_symlink() and eco_src.stat().st_size > 0:
        _check_safe_target(eco_src)
        copy_file_preserve(eco_src, eco_dst, 0o644)
        eco_source = "cloned_from_stock_ecovendorstreamconfig.json"
    else:
        eco_dst.write_text('{\n    "ModeList": {\n        "Mode": []\n    }\n}\n', encoding="utf-8")
        os.chmod(eco_dst, 0o644)
        eco_source = "generated_minimal_modelist"
    eco_parsed = json.loads(_strip_jsonc_line_comments(eco_dst.read_text(encoding="utf-8")))
    if not isinstance(eco_parsed, dict) or not isinstance(eco_parsed.get("ModeList"), dict):
        raise RuntimeError(f"Invalid ModeList schema in {eco_dst}")
    records.append({
        "relpath": "odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json",
        "source": eco_source,
        "size_bytes": eco_dst.stat().st_size,
        "sha256": sha256_file(eco_dst),
    })

    # 2. satsettings.json
    sat_dst = xiaomi_dir / "satsettings.json"
    _check_safe_target(sat_dst)
    if sat_dst.is_file() and sat_dst.stat().st_size > 0:
        sat_source = "preserved_existing"
    else:
        sat_dst.write_text("{}\n", encoding="utf-8")
        os.chmod(sat_dst, 0o644)
        sat_source = "generated_valid_empty_object"
    sat_parsed = json.loads(_strip_jsonc_line_comments(sat_dst.read_text(encoding="utf-8")))
    if not isinstance(sat_parsed, dict):
        raise RuntimeError(f"Invalid root JSON object in {sat_dst}")
    records.append({
        "relpath": "odm/etc/camera/xiaomi/satsettings.json",
        "source": sat_source,
        "size_bytes": sat_dst.stat().st_size,
        "sha256": sha256_file(sat_dst),
    })

    # 3. misensormodesettings.json
    sm_dst = xiaomi_dir / "misensormodesettings.json"
    _check_safe_target(sm_dst)
    if sm_dst.is_file() and sm_dst.stat().st_size > 0:
        sm_source = "preserved_existing"
    else:
        sm_dst.write_text(
            '{\n    "supportSensorModeUp": false,\n    "supportSensorlist": []\n}\n',
            encoding="utf-8",
        )
        os.chmod(sm_dst, 0o644)
        sm_source = "generated_safe_defaults"
    sm_parsed = json.loads(_strip_jsonc_line_comments(sm_dst.read_text(encoding="utf-8")))
    if not isinstance(sm_parsed, dict) or not isinstance(sm_parsed.get("supportSensorModeUp"), bool):
        raise RuntimeError(f"Invalid misensormodesettings schema in {sm_dst}")
    records.append({
        "relpath": "odm/etc/camera/xiaomi/misensormodesettings.json",
        "source": sm_source,
        "size_bytes": sm_dst.stat().st_size,
        "sha256": sha256_file(sm_dst),
    })

    # 4. overridesettings.json (b000039 Bug A2b: halHeicSupported=false;
    #    b000040 R4: restore 4 OS4.0.5.0 stock RawSR/HDSR FeatureList keys ON alongside 7 NPU DAC rules)
    ov_dst = xiaomi_dir / "overridesettings.json"
    _check_safe_target(ov_dst)
    r4_sr_actions: list[str] = []
    if ov_dst.is_file() and ov_dst.stat().st_size > 0:
        raw_ov = ov_dst.read_text(encoding="utf-8")
        patched_ov, ov_source = _ensure_jsonc_top_level_bool_key(raw_ov, "halHeicSupported", False)
        for r4_path, r4_val in R4_OVERRIDESETTINGS_RAW_SR_STOCK_ON:
            patched_ov, r4_act = _ensure_jsonc_nested_scalar_key(patched_ov, r4_path, r4_val)
            if r4_act not in ("parent_absent_skipped", "parent_not_object_skipped", "preserved_existing"):
                r4_sr_actions.append(r4_act)
        if patched_ov != raw_ov:
            ov_dst.write_text(patched_ov, encoding="utf-8")
        os.chmod(ov_dst, 0o644)
    else:
        ov_dst.write_text('{\n    "halHeicSupported": false\n}\n', encoding="utf-8")
        os.chmod(ov_dst, 0o644)
        ov_source = "generated_hal_heic_disabled"
    ov_parsed = json.loads(_strip_jsonc_comments(ov_dst.read_text(encoding="utf-8")))
    ov_errs = validate_overridesettings_q4_guards(ov_parsed)
    if ov_errs:
        raise RuntimeError(f"Invalid overridesettings.json guards in {ov_dst}: {'; '.join(ov_errs)}")
    records.append({
        "relpath": "odm/etc/camera/xiaomi/overridesettings.json",
        "source": ov_source,
        "r4_raw_sr_restore_actions": r4_sr_actions,
        "halHeicSupported": False,
        "raw_sr_stock_on": True,
        "mode": oct(ov_dst.stat().st_mode & 0o777),
        "size_bytes": ov_dst.stat().st_size,
        "sha256": sha256_file(ov_dst),
    })

    # 5. b000040 Q3: Route all MIVI pipeline JSONs from hardware yuv2jpeg to stock swjpegencode
    swjpeg_audit = ensure_mivi_swjpeg_pipeline_closure(stage_dir)
    if swjpeg_audit["patched_files"]:
        records.append({
            "relpath": "odm/etc/camera/xiaomi/*.json(swjpeg_closure)",
            "source": f"rewrote_{swjpeg_audit['replaced_node_count']}_yuv2jpeg_nodes_in_{len(swjpeg_audit['patched_files'])}_files",
            "replaced_node_count": swjpeg_audit["replaced_node_count"],
            "patched_file_count": len(swjpeg_audit["patched_files"]),
        })

    return records


def erofs_index_lib64(img: Path, part_name: str) -> dict[str, list[tuple[str, str, int]]]:
    """Recursively index *.so* files under /lib64 (and /system/lib64 for system-as-root) of an OS4.0.5.0 EROFS partition."""
    found: dict[str, list[tuple[str, str, int]]] = {}
    q: deque[str] = deque(["/system/lib64", "/lib64"] if part_name == "system" else ["/lib64"])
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


def scan_dir_elf_dlopen_closure(
    cam_stage_root: Path,
    sidecar_runtime_lib_names: set[str],
    os4_known_libs: dict[str, list[tuple[str, str, int]]] | None = None,
    allowlist: dict[str, str] | None = None,
    require_canonical_mandatory: bool = True,
    max_workers: int = 16,
    sidecar_root: Path | None = None,
    sidecar_sys_lib_names: set[str] | None = None,
    sidecar_vendor_lib_names: set[str] | None = None,
    sidecar_abs_paths: set[str] | None = None,
    vendor_link_sys_names: set[str] | None = None,
) -> dict:
    """
    Audit EVERY ELF (.rodata/.data/.data.rel.ro) and camera text config under
    cam_stage_root for missing runtime dlopen() targets with BOTH:
      1. Exact absolute-path existence verification for path-qualified references
         (e.g. /odm/lib64/libmis_plugin_his.so, /vendor/lib64/libxnn_op.so): a same-basename
         library placed in the wrong directory does NOT satisfy an explicit absolute path.
      2. Domain-separated (vendor/odm vs system/system_ext) availability checks: an unlinked
         /system/lib64/<lib>.so NEVER masks a missing /vendor/lib64/<lib>.so for vendor/odm
         callers or CANONICAL_VENDOR_DLOPEN_MANDATORY entries.
    """
    eff_allowlist = AUDITED_DLOPEN_NON_CAMERA_ALLOWLIST if allowlist is None else allowlist
    eff_vendor_link_sys = (
        set(DEFAULT_VENDOR_LINK_SYS_LIBS) if vendor_link_sys_names is None else set(vendor_link_sys_names)
    )

    cam_vendor_names: set[str] = set()
    cam_sys_names: set[str] = set()
    all_available_abs: set[str] = set()
    elf_paths: list[Path] = []
    cfg_paths: list[Path] = []

    for p in sorted(cam_stage_root.rglob("*")):
        rel = p.relative_to(cam_stage_root).as_posix()
        if (p.is_file() or p.is_symlink()) and (p.name.endswith(".so") or ".so." in p.name):
            all_available_abs.add(norm_android_abs_path("/" + rel))
            if rel.startswith(("system/", "system_ext/", "apex/")):
                cam_sys_names.add(p.name)
            elif rel.startswith(("vendor/", "odm/")):
                cam_vendor_names.add(p.name)
            else:
                cam_vendor_names.add(p.name)
        if is_elf_file(p):
            elf_paths.append(p)
        elif (
            p.is_file()
            and not p.is_symlink()
            and p.suffix.lower() in CAMERA_CFG_SUFFIXES
            and rel.startswith(("odm/etc/camera/", "vendor/etc/camera/"))
        ):
            cfg_paths.append(p)

    sc_sys: set[str] = set(sidecar_sys_lib_names or ())
    sc_vendor: set[str] = set(sidecar_vendor_lib_names or ())
    if sidecar_abs_paths:
        for ap in sidecar_abs_paths:
            all_available_abs.add(norm_android_abs_path(ap))

    if sidecar_root is not None and sidecar_root.is_dir():
        for p in sidecar_root.rglob("*.so*"):
            rel = p.relative_to(sidecar_root).as_posix()
            if any(rel.startswith(sub + "/") for sub in SIDECAR_CAMERA_SUBDIRS):
                continue
            if p.is_file() or p.is_symlink():
                all_available_abs.add(norm_android_abs_path("/" + rel))
                if rel.startswith(("system/", "system_ext/", "apex/")):
                    sc_sys.add(p.name)
                elif rel.startswith(("vendor/", "odm/")):
                    sc_vendor.add(p.name)
                else:
                    sc_vendor.add(p.name)
    elif sidecar_sys_lib_names is None and sidecar_vendor_lib_names is None:
        # Backward-compat caller passing only flat sidecar_runtime_lib_names without sidecar_root
        sc_vendor |= set(sidecar_runtime_lib_names)
        sc_sys |= set(sidecar_runtime_lib_names)

    vendor_available_names = cam_vendor_names | sc_vendor
    sys_available_names = cam_sys_names | sc_sys
    all_available_names = vendor_available_names | sys_available_names

    os4_abs_paths: set[str] = set()
    if os4_known_libs is not None:
        for _lib, locs in os4_known_libs.items():
            for part, ep, _ft in locs:
                rel = ep.lstrip("/") if ep.startswith(f"/{part}/") else f"{part}{ep}"
                os4_abs_paths.add(norm_android_abs_path("/" + rel))

    def _scan_elf(p: Path) -> tuple[str, set[str], set[str], set[tuple[str, str]]]:
        rel = p.relative_to(cam_stage_root).as_posix()
        dt = set(readelf_dt_needed(p))
        dl_syms = readelf_dlopen_imports(p)
        refs = extract_elf_rodata_so_refs(p)
        return rel, dt, dl_syms, refs

    missing: dict[str, list[str]] = {}
    missing_abs_paths: dict[str, list[str]] = {}
    wrong_domain: dict[str, list[str]] = {}
    audited_skipped: dict[str, dict] = {}
    resolved_dlopen_edges = 0
    total_rodata_refs = 0

    def _eval_caller_refs(
        caller_label: str,
        caller_in_sys: bool,
        has_dl: bool,
        refs: set[tuple[str, str]],
        dt_skip: set[str],
        self_name: str,
        is_cfg: bool,
    ) -> None:
        nonlocal resolved_dlopen_edges, total_rodata_refs
        abs_by_base: dict[str, set[str]] = {}
        bare_bases: set[str] = set()
        for raw_s, base in refs:
            if base in dt_skip or base == self_name:
                continue
            if not is_cfg:
                total_rodata_refs += 1
            if raw_s.startswith("/"):
                abs_by_base.setdefault(base, set()).add(norm_android_abs_path(raw_s))
            else:
                bare_bases.add(base)

        # 1. Evaluate explicit absolute-path references with exact path existence checks
        for base, norms in sorted(abs_by_base.items()):
            if base in eff_allowlist:
                ent = audited_skipped.setdefault(
                    base, {"reason": eff_allowlist[base], "requirers": []}
                )
                if caller_label not in ent["requirers"]:
                    ent["requirers"].append(caller_label)
                continue

            matched_abs = norms & all_available_abs
            if matched_abs:
                # For vendor/odm callers, ensure matched abs path is not an unlinked /system/lib64/ copy
                if not caller_in_sys:
                    valid_dom_abs = {
                        ap for ap in matched_abs
                        if ap.startswith(("/vendor/", "/odm/"))
                        or (ap.startswith(("/system/", "/system_ext/", "/apex/")) and base in eff_vendor_link_sys)
                    }
                    if valid_dom_abs:
                        resolved_dlopen_edges += 1
                        continue
                    miss_k = f"abs_path:{sorted(norms)[0]}"
                    wrong_domain.setdefault(miss_k, []).append(caller_label)
                    missing.setdefault(miss_k, []).append(caller_label)
                    continue
                resolved_dlopen_edges += 1
                continue

            # Exact absolute path does NOT exist anywhere in cam_stage_root | sidecar_root
            if base in all_available_names:
                # Library exists by basename in a DIFFERENT directory -> explicit abs-path mismatch!
                miss_k = f"abs_path:{sorted(norms)[0]}"
                missing_abs_paths.setdefault(miss_k, []).append(caller_label)
                missing.setdefault(miss_k, []).append(caller_label)
                continue

            known_hit = os4_known_libs is not None and (
                bool(norms & os4_abs_paths) or base in os4_known_libs
            )
            explicit_vendor_path = (
                os4_known_libs is None
                and (is_cfg or has_dl)
                and any(n.startswith(("/vendor/lib64/", "/odm/lib64/")) for n in norms)
                and (is_cfg or base not in AUDITED_CROSS_SOC_NON_OS4_PROBES)
            )
            mandatory_hit = require_canonical_mandatory and (base in CANONICAL_VENDOR_DLOPEN_MANDATORY)
            if known_hit or explicit_vendor_path or mandatory_hit:
                if explicit_vendor_path:
                    miss_k = f"abs_path:{sorted(norms)[0]}"
                elif os4_known_libs is not None and (norms & os4_abs_paths):
                    miss_k = f"abs_path:{sorted(norms & os4_abs_paths)[0]}"
                else:
                    miss_k = base
                if miss_k.startswith("abs_path:"):
                    missing_abs_paths.setdefault(miss_k, []).append(caller_label)
                missing.setdefault(miss_k, []).append(caller_label)

        # 2. Evaluate bare library name references with domain-separated checks
        for base in sorted(bare_bases):
            if base in abs_by_base:
                # Already validated with stricter exact absolute path check for this caller
                continue
            if base in eff_allowlist:
                ent = audited_skipped.setdefault(
                    base, {"reason": eff_allowlist[base], "requirers": []}
                )
                if caller_label not in ent["requirers"]:
                    ent["requirers"].append(caller_label)
                continue

            if not caller_in_sys:
                in_valid_domain = (base in vendor_available_names) or (
                    base in sys_available_names and base in eff_vendor_link_sys
                )
                if in_valid_domain:
                    resolved_dlopen_edges += 1
                    continue
                if base in sys_available_names:
                    # Misplaced into /system/lib64/ (wrong domain for vendor/odm caller!)
                    wrong_domain.setdefault(f"wrong_domain:{base}", []).append(caller_label)
                    missing.setdefault(base, []).append(caller_label)
                    continue
            else:
                # System caller (e.g. libmedia.so -> libvideorecovery_vendor.so in [vendor] process)
                if base in sys_available_names or base in vendor_available_names:
                    resolved_dlopen_edges += 1
                    continue

            known_hit = os4_known_libs is not None and base in os4_known_libs
            mandatory_hit = require_canonical_mandatory and (base in CANONICAL_VENDOR_DLOPEN_MANDATORY)
            if known_hit or mandatory_hit:
                missing.setdefault(base, []).append(caller_label)

    with ThreadPoolExecutor(max_workers=min(max_workers, os.cpu_count() or 8)) as ex:
        for rel, dt, dl_syms, refs in ex.map(_scan_elf, elf_paths):
            caller_in_sys = rel.startswith(("system/", "system_ext/", "apex/"))
            has_dl = bool(dl_syms & {"dlopen", "android_dlopen_ext"})
            _eval_caller_refs(rel, caller_in_sys, has_dl, refs, dt, Path(rel).name, is_cfg=False)

    for cp in cfg_paths:
        crel = f"cfg:{cp.relative_to(cam_stage_root).as_posix()}"
        _eval_caller_refs(crel, False, True, extract_config_so_refs(cp), set(), "", is_cfg=True)

    missing_mandatory: list[str] = []
    if require_canonical_mandatory:
        for lib in CANONICAL_VENDOR_DLOPEN_MANDATORY:
            in_vendor_dom = (lib in vendor_available_names) or (
                lib in sys_available_names and lib in eff_vendor_link_sys
            )
            if not in_vendor_dom:
                missing_mandatory.append(lib)
                if lib in sys_available_names:
                    wrong_domain.setdefault(f"wrong_domain:{lib}", []).append("CANONICAL_VENDOR_DLOPEN_MANDATORY")
                missing.setdefault(lib, []).append("CANONICAL_VENDOR_DLOPEN_MANDATORY")

    for ent in audited_skipped.values():
        ent["requirers"] = sorted(ent["requirers"])

    return {
        "elf_count": len(elf_paths),
        "cfg_count": len(cfg_paths),
        "total_rodata_so_refs": total_rodata_refs,
        "resolved_dlopen_edges": resolved_dlopen_edges,
        "missing_dlopen_count": len(missing),
        "missing_dlopen": {k: sorted(set(v)) for k, v in sorted(missing.items())},
        "missing_abs_paths_count": len(missing_abs_paths),
        "missing_abs_paths": {k: sorted(set(v)) for k, v in sorted(missing_abs_paths.items())},
        "wrong_domain_count": len(wrong_domain),
        "wrong_domain": {k: sorted(set(v)) for k, v in sorted(wrong_domain.items())},
        "missing_canonical_mandatory": sorted(missing_mandatory),
        "audited_skipped_count": len(audited_skipped),
        "audited_skipped": dict(sorted(audited_skipped.items())),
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

    # Transparent real-world projection against sealed b000028 / b000028-r2 SEEDED super.img
    # Explicitly reports all three conventions (Gate-V5 raw, minus 8 MiB LP align, minus 8+64 MiB):
    b28_delta_bytes = new_cam_erofs_bytes - B000028_CAM_EROFS_BYTES
    b28_proj_logical_sum = B000028_SUPER_LOGICAL_SUM_BYTES + b28_delta_bytes
    b28_gate_v5_headroom_bytes = super_group_max_bytes - b28_proj_logical_sum
    b28_after_8m_lp_bytes = b28_gate_v5_headroom_bytes - LP_ALIGN_OVERHEAD_BYTES
    b28_after_8m_and_64m_bytes = b28_after_8m_lp_bytes - RESERVE_64M_BYTES

    # Transparent real-world projection against sealed b000038 SEEDED super.img
    b38_delta_bytes = new_cam_erofs_bytes - B000038_CAM_EROFS_BYTES
    b38_proj_logical_sum = B000038_SUPER_LOGICAL_SUM_BYTES + b38_delta_bytes
    b38_gate_v5_headroom_bytes = super_group_max_bytes - b38_proj_logical_sum
    b38_after_8m_lp_bytes = b38_gate_v5_headroom_bytes - LP_ALIGN_OVERHEAD_BYTES
    b38_after_8m_and_64m_bytes = b38_after_8m_lp_bytes - RESERVE_64M_BYTES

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
        "b000028_actual_super_projection": {
            "b000028_super_logical_sum_bytes": B000028_SUPER_LOGICAL_SUM_BYTES,
            "b000028_cam_erofs_bytes": B000028_CAM_EROFS_BYTES,
            "b000028_cam_erofs_mib": round(B000028_CAM_EROFS_BYTES / 1048576, 2),
            "delta_vs_b000028_bytes": b28_delta_bytes,
            "delta_vs_b000028_mib": round(b28_delta_bytes / 1048576, 2),
            "projected_logical_sum_bytes": b28_proj_logical_sum,
            "gate_v5_headroom_bytes": b28_gate_v5_headroom_bytes,
            "gate_v5_headroom_mib": round(b28_gate_v5_headroom_bytes / 1048576, 2),
            "gate_v5_headroom_gib": round(b28_gate_v5_headroom_bytes / (1024 ** 3), 3),
            "net_headroom_after_8m_lp_align_bytes": b28_after_8m_lp_bytes,
            "net_headroom_after_8m_lp_align_mib": round(b28_after_8m_lp_bytes / 1048576, 2),
            "net_headroom_after_8m_lp_align_gib": round(b28_after_8m_lp_bytes / (1024 ** 3), 3),
            "net_headroom_after_8m_lp_and_64m_reserve_bytes": b28_after_8m_and_64m_bytes,
            "net_headroom_after_8m_lp_and_64m_reserve_mib": round(b28_after_8m_and_64m_bytes / 1048576, 2),
            "net_headroom_after_8m_lp_and_64m_reserve_gib": round(b28_after_8m_and_64m_bytes / (1024 ** 3), 3),
        },
        "b000038_actual_super_projection": {
            "b000038_super_logical_sum_bytes": B000038_SUPER_LOGICAL_SUM_BYTES,
            "b000038_cam_erofs_bytes": B000038_CAM_EROFS_BYTES,
            "b000038_cam_erofs_mib": round(B000038_CAM_EROFS_BYTES / 1048576, 2),
            "delta_vs_b000038_bytes": b38_delta_bytes,
            "delta_vs_b000038_mib": round(b38_delta_bytes / 1048576, 2),
            "projected_logical_sum_bytes": b38_proj_logical_sum,
            "gate_v5_headroom_bytes": b38_gate_v5_headroom_bytes,
            "gate_v5_headroom_mib": round(b38_gate_v5_headroom_bytes / 1048576, 2),
            "gate_v5_headroom_gib": round(b38_gate_v5_headroom_bytes / (1024 ** 3), 3),
            "net_headroom_after_8m_lp_align_bytes": b38_after_8m_lp_bytes,
            "net_headroom_after_8m_lp_align_mib": round(b38_after_8m_lp_bytes / 1048576, 2),
            "net_headroom_after_8m_lp_align_gib": round(b38_after_8m_lp_bytes / (1024 ** 3), 3),
            "net_headroom_after_8m_lp_and_64m_reserve_bytes": b38_after_8m_and_64m_bytes,
            "net_headroom_after_8m_lp_and_64m_reserve_mib": round(b38_after_8m_and_64m_bytes / 1048576, 2),
            "net_headroom_after_8m_lp_and_64m_reserve_gib": round(b38_after_8m_and_64m_bytes / (1024 ** 3), 3),
            "min_required_headroom_gib": MIN_B000038_PROJECTED_HEADROOM_GIB,
            "headroom_gate_1_4gib": (
                "PASS" if (b38_gate_v5_headroom_bytes / (1024 ** 3)) >= MIN_B000038_PROJECTED_HEADROOM_GIB else "FAIL"
            ),
        },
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
        lf.flush()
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


def ensure_extracted_from_vendor_img(vendor_img: Path, erofs_inner_path: str, out_file: Path) -> tuple[str, bool]:
    """
    Extract `erofs_inner_path` from `vendor_img` to `out_file`, validating SHA-256 of both
    the source `vendor_img` and the cached `out_file` so swapping baseline images NEVER
    silently reuses stale cached extracts. Returns (out_file_sha256, cache_hit).
    """
    vendor_sha = sha256_file(vendor_img)
    stamp_path = out_file.parent / f".{out_file.name}.src_sha256"
    if out_file.is_file() and stamp_path.is_file():
        expected_prefix = f"{vendor_sha}:{erofs_inner_path}:"
        stamp_txt = stamp_path.read_text(encoding="utf-8", errors="replace").strip()
        if stamp_txt.startswith(expected_prefix):
            recorded_out_sha = stamp_txt[len(expected_prefix):]
            actual_out_sha = sha256_file(out_file)
            if recorded_out_sha and actual_out_sha == recorded_out_sha:
                return actual_out_sha, True
    if out_file.exists() or out_file.is_symlink():
        out_file.unlink()
    erofs_cat_to_file(vendor_img, erofs_inner_path, out_file)
    out_sha = sha256_file(out_file)
    stamp_path.write_text(f"{vendor_sha}:{erofs_inner_path}:{out_sha}\n", encoding="utf-8")
    return out_sha, False


def ensure_unpacked_erofs_cache(erofs_img: Path, unpack_dir: Path, log_path: Path) -> tuple[str, bool]:
    """
    Ensure `unpack_dir` is an exact unpacked mirror of `erofs_img`, guarded by an external
    SHA-256 stamp file `unpack_dir.parent / f".{unpack_dir.name}.sha256"` (outside `unpack_dir`
    so staging trees are never polluted). On ANY mismatch or missing stamp, wipes `unpack_dir`
    completely and re-extracts via `verify_fsck_extract`. Returns (src_sha256, cache_hit).
    """
    src_sha = sha256_file(erofs_img)
    stamp_path = unpack_dir.parent / f".{unpack_dir.name}.sha256"
    if unpack_dir.is_dir() and stamp_path.is_file():
        if stamp_path.read_text(encoding="utf-8", errors="replace").strip() == src_sha:
            return src_sha, True
    if stamp_path.exists() or stamp_path.is_symlink():
        stamp_path.unlink()
    verify_fsck_extract(erofs_img, unpack_dir, log_path)
    stamp_path.write_text(src_sha + "\n", encoding="utf-8")
    return src_sha, False


def main() -> int:
    home = Path.home().resolve()
    main_ws = Path(os.environ.get("DIJUN_MAIN_WS", str(home / "uniohos-workspace")))
    ap = argparse.ArgumentParser(description="CAM-S1 MIVI asset extractor, recursive DT_NEEDED closure & EROFS packer")
    ap.add_argument(
        "--base-vendor-img",
        type=Path,
        default=home / ".cache/paeonia-tmp/r8_r10_1c_memmgr/r8r9_parts/vendor_b.img",
        help="Read-only R8-r9 vendor_b.img used if --base-cam-erofs / --base-sidecar-erofs not given",
    )
    ap.add_argument("--base-cam-erofs", type=Path, default=None, help="Optional direct path to baseline camera_os4050_assets.erofs")
    ap.add_argument("--base-sidecar-erofs", type=Path, default=None, help="Optional direct path to baseline sidecar_m4_unified.erofs")
    ap.add_argument(
        "--supplement-dir",
        type=Path,
        default=main_ws / "outputs/closed-source-inventory-20261208/userspace-closed-source/07-os4-supplement-camera-full-stack",
    )
    ap.add_argument(
        "--os4-parts-dir",
        type=Path,
        default=main_ws / "local-byof/vendor-ota/partitions-4.0.5.0",
    )
    ap.add_argument(
        "--work-dir",
        type=Path,
        default=home / ".cache/paeonia-tmp/r8_r10_cam_s1/mivi_pack_work",
    )
    ap.add_argument(
        "--out-erofs",
        type=Path,
        default=home / ".cache/paeonia-tmp/r8_r10_cam_s1/out/camera_os4050_assets_mivi.erofs",
    )
    ap.add_argument(
        "--report-dir",
        type=Path,
        default=home / ".cache/paeonia-tmp/r8_r10_cam_s1/reports",
    )
    ap.add_argument(
        "--sidecar-init-c",
        type=Path,
        default=Path(__file__).resolve().parents[3] / "bsp/sidecar-init/dijun_sidecar_init.c",
        help="Sidecar init source defining k_ld_config_txt namespace links",
    )
    ap.add_argument("--profile", choices=("full-79", "slim"), default="full-79")
    ap.add_argument("--workers", type=int, default=min(16, os.cpu_count() or 8))
    ap.add_argument("--uuid", default=DEFAULT_CAM_EROFS_UUID)
    ap.add_argument("--skip-pack", action="store_true", help="Only assemble staging tree + audit closure without mkfs.erofs")
    ap.add_argument(
        "--verify-xr-tuning-only",
        action="store_true",
        help="Read-only Wave C4 audit of canonical 6 xr_tuning/*.bin parity (odm.img vs --base-cam-erofs & --base-sidecar-erofs)",
    )
    args = ap.parse_args()

    guard_nvme_path(args.work_dir, "--work-dir")
    guard_nvme_path(args.out_erofs, "--out-erofs")
    guard_not_in_git_repo(args.work_dir, "--work-dir")
    guard_not_in_git_repo(args.out_erofs, "--out-erofs")
    guard_not_in_git_repo(args.report_dir, "--report-dir")

    args.report_dir.mkdir(parents=True, exist_ok=True)
    if args.verify_xr_tuning_only:
        if args.base_cam_erofs is None:
            raise RuntimeError("--verify-xr-tuning-only requires --base-cam-erofs")
        xr_res = audit_xr_tuning_consolidation_erofs(
            args.os4_parts_dir / "odm.img",
            args.base_cam_erofs,
            args.base_sidecar_erofs,
        )
        out_p = args.report_dir / "xr_tuning_consolidation_audit.json"
        out_p.write_text(json.dumps(xr_res, indent=2) + "\n", encoding="utf-8")
        print(
            f"XR_TUNING_CONSOLIDATION_AUDIT={'PASS' if xr_res['pass'] else 'FAIL'} "
            f"files={xr_res['sha256_matched_count']}/{xr_res['file_count']} "
            f"bytes={xr_res['total_raw_bytes']} ({xr_res['total_raw_mib']} MiB) "
            f"sidecar_residuals={xr_res['sidecar_residual_xr_tuning_count']}"
        )
        if not xr_res["pass"]:
            print(json.dumps(xr_res, indent=2), file=sys.stderr)
            return 1
        return 0

    args.work_dir.mkdir(parents=True, exist_ok=True)
    log_dir = args.work_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    t_start = time.monotonic()

    # Step 1: Obtain read-only baseline camera_os4050_assets.erofs and sidecar_m4_unified.erofs
    # with strict SHA-256 cache validation (zero stale reuse across baseline swaps).
    base_dir = args.work_dir / "baseline"
    base_dir.mkdir(parents=True, exist_ok=True)
    if args.base_cam_erofs and args.base_cam_erofs.is_file():
        base_cam_erofs = args.base_cam_erofs
    else:
        base_cam_erofs = base_dir / "camera_os4050_assets.erofs"
        ensure_extracted_from_vendor_img(
            args.base_vendor_img, "/etc/sidecar/camera_os4050_assets.erofs", base_cam_erofs
        )

    if args.base_sidecar_erofs and args.base_sidecar_erofs.is_file():
        base_sc_erofs = args.base_sidecar_erofs
    else:
        base_sc_erofs = base_dir / "sidecar_m4_unified.erofs"
        ensure_extracted_from_vendor_img(
            args.base_vendor_img, "/etc/sidecar/sidecar_m4_unified.erofs", base_sc_erofs
        )

    base_cam_unpacked = base_dir / "unpack_cam"
    base_sc_unpacked = base_dir / "unpack_sidecar"
    base_cam_sha256, base_cam_cache_hit = ensure_unpacked_erofs_cache(
        base_cam_erofs, base_cam_unpacked, log_dir / "unpack_base_cam.log"
    )
    base_sc_sha256, base_sc_cache_hit = ensure_unpacked_erofs_cache(
        base_sc_erofs, base_sc_unpacked, log_dir / "unpack_base_sidecar.log"
    )

    vendor_link_sys_names = parse_vendor_link_sys_from_sidecar_init(
        args.sidecar_init_c if args.sidecar_init_c.is_file() else None
    )

    base_cam_compressed_bytes = base_cam_erofs.stat().st_size
    base_sc_compressed_bytes = base_sc_erofs.stat().st_size
    base_cam_raw_bytes = sum(
        p.stat().st_size for p in base_cam_unpacked.rglob("*") if p.is_file() and not p.is_symlink()
    )

    # Step 2: Prepare fresh staging tree starting from baseline camera_os4050_assets
    stage_dir = args.work_dir / f"stage_{args.profile}"
    copy_tree_clean(base_cam_unpacked, stage_dir)

    # Compute sidecar runtime library sets AFTER excluding camera subdirs (proves R10-P2-2 removal safety),
    # strictly separated by Bionic linker64 namespace (SDK 37 system vs SDK 35 vendor/odm) + exact abs paths.
    sidecar_runtime_libs_post_p22: set[str] = set()
    sidecar_sys_libs: set[str] = set()
    sidecar_vendor_libs: set[str] = set()
    sidecar_abs_paths: set[str] = set()
    for p in base_sc_unpacked.rglob("*.so*"):
        rel = p.relative_to(base_sc_unpacked).as_posix()
        if any(rel.startswith(sub + "/") for sub in SIDECAR_CAMERA_SUBDIRS):
            continue
        if p.is_file() or p.is_symlink():
            sidecar_runtime_libs_post_p22.add(p.name)
            sidecar_abs_paths.add(norm_android_abs_path("/" + rel))
            if rel.startswith(("system/", "system_ext/", "apex/")):
                sidecar_sys_libs.add(p.name)
            elif rel.startswith(("vendor/", "odm/")):
                sidecar_vendor_libs.add(p.name)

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
                    forbid_aisfnr_bypass=False,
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

    # Always enforce & assert final staged RCamControlSettings.txt preserves S5-CAMERA-R10
    # enabaleAIAwb=0 and contains NO active AISFNRWorkingModeSelection=2 bypass (b000039 Track A2-Full).
    rcam_control_guard = ensure_rcam_control_settings_guards(stage_dir)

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

    # Step 6b (b000033 D1): Stage stock OS4.0.5.0 VEU/GCB AIDL server binary & VINTF manifest
    # from vendor.img so Step 8 dual BFS automatically closes libgcbcore.so -> libstripecore.so /
    # libcolormanager.so / libcoloralgorithm.so and verifies full Bionic symbol closure.
    gcb_assets_added: list[dict] = []
    for part, epath, rel, mode in CANONICAL_GCB_SERVICE_ASSETS:
        part_img = args.os4_parts_dir / f"{part}.img"
        if not part_img.is_file():
            raise RuntimeError(f"Missing OS4 partition image for GCB asset {rel}: {part_img}")
        dst = stage_dir / rel
        erofs_cat_to_file(part_img, epath, dst)
        os.chmod(dst, mode)
        if rel.endswith(".xml"):
            xml_txt = dst.read_text(encoding="utf-8", errors="replace")
            if "vendor.xring.graphics.gcb" not in xml_txt or "IGcb/default" not in xml_txt:
                raise RuntimeError(f"Invalid GCB VINTF manifest extracted to {dst}")
        elif not is_elf_file(dst):
            raise RuntimeError(f"Extracted non-ELF GCB binary from {part}.img:{epath}")
        gcb_assets_added.append({
            "relpath": rel,
            "source_partition": f"{part}.img:{epath}",
            "mode": oct(mode),
            "size_bytes": dst.stat().st_size,
            "sha256": sha256_file(dst),
        })

    # Step 6c (b000041 Track T4): Stage stock OS4.0.5.0 /odm/etc/camera/sdsr_version.txt,
    # sdsr_params.json, and thermalConfig.json from odm.img so SdSrPlugin::isSameSdsrVersion()
    # and dsac::ThermalMonitor read authentic OS4 metadata (zero new CIL).
    odm_meta_assets_added: list[dict] = []
    for part, epath, rel, mode in CANONICAL_ODM_CAMERA_META_ASSETS:
        part_img = args.os4_parts_dir / f"{part}.img"
        if not part_img.is_file():
            raise RuntimeError(f"Missing OS4 partition image for ODM camera meta asset {rel}: {part_img}")
        dst = stage_dir / rel
        erofs_cat_to_file(part_img, epath, dst)
        os.chmod(dst, mode)
        raw_txt = dst.read_text(encoding="utf-8", errors="strict")
        if rel.endswith("sdsr_version.txt"):
            ver_str = validate_sdsr_version_text(raw_txt)
        elif rel.endswith("thermalConfig.json"):
            validate_thermal_config_text(raw_txt)
            ver_str = None
        else:
            parsed_meta = json.loads(_strip_jsonc_comments(raw_txt))
            if not isinstance(parsed_meta, dict) or not parsed_meta:
                raise RuntimeError(f"Invalid JSON object in {rel}")
            ver_str = None
        odm_meta_assets_added.append({
            "relpath": rel,
            "source_partition": f"{part}.img:{epath}",
            "mode": oct(mode),
            "size_bytes": dst.stat().st_size,
            "sha256": sha256_file(dst),
            **({"version_header": ver_str} if ver_str else {}),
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

    # Step 8: Domain-separated & exact-absolute-path dual fixed-point BFS (DT_NEEDED + dlopen)
    # SDK 37 system/system_ext ELFs resolve strictly in system namespace; vendor/odm ELFs resolve
    # strictly in vendor/odm namespace (+ vendor_link_sys_names) and NEVER let an unlinked
    # /system/lib64 copy mask a missing /vendor/lib64 copy.
    present_sys_names: set[str] = set(sidecar_sys_libs)
    present_vendor_names: set[str] = set(sidecar_vendor_libs)
    present_abs_paths: set[str] = set(sidecar_abs_paths)
    for p in stage_dir.rglob("*.so*"):
        if p.is_file() or p.is_symlink():
            rel = p.relative_to(stage_dir).as_posix()
            present_abs_paths.add(norm_android_abs_path("/" + rel))
            if rel.startswith(("system/", "system_ext/", "apex/")):
                present_sys_names.add(p.name)
            elif rel.startswith(("vendor/", "odm/")):
                present_vendor_names.add(p.name)

    algo_deps_pulled: list[dict] = []
    os4_deps_pulled: list[dict] = []
    dlopen_deps_pulled: list[dict] = []
    unresolved_deps: list[str] = []
    unresolved_dlopen_deps: list[str] = []
    dlopen_audited_skipped: dict[str, dict] = {}

    bfs_elfs: deque[Path] = deque(p for p in sorted(stage_dir.rglob("*")) if is_elf_file(p))
    # Also audit sidecar /system & /system_ext ELFs so clean namespace.system has zero missing SDK 37 deps
    sidecar_sys_seed_deps: list[tuple[str, str]] = []
    for sub in ("system", "system_ext"):
        sdir = base_sc_unpacked / sub
        if not sdir.is_dir():
            continue
        for sp in sorted(sdir.rglob("*")):
            if is_elf_file(sp):
                srel = sp.relative_to(base_sc_unpacked).as_posix()
                for dep in readelf_dt_needed(sp):
                    if dep not in present_sys_names:
                        sidecar_sys_seed_deps.append((dep, f"sidecar:{srel}"))
    scanned_elfs: set[Path] = set()

    def _pull_lib_by_name(
        libname: str,
        required_by: str,
        require_system_ns: bool = False,
        pull_reason: str = "dt_needed",
        exact_abs_path: str | None = None,
    ) -> Path | None:
        norm_exact = norm_android_abs_path(exact_abs_path) if exact_abs_path else None
        if is_lib_available_in_domain(
            libname,
            require_system_ns=require_system_ns,
            present_sys_names=present_sys_names,
            present_vendor_names=present_vendor_names,
            present_abs_paths=present_abs_paths,
            vendor_link_sys_names=vendor_link_sys_names,
            exact_abs_path=norm_exact,
        ):
            return None

        if require_system_ns:
            cands = [c for c in os4_index.get(libname, []) if c[0] in ("system", "system_ext")]
            if not cands:
                unresolved_deps.append(f"system:{libname}")
                return None
            sys_prio = {"system": 0, "system_ext": 1}
            part, epath, ftyp = sorted(cands, key=lambda c: (0 if c[2] == 1 else 1, sys_prio[c[0]], len(c[1])))[0]
            resolved_epath = resolve_erofs_entry_for_extract(
                os4_part_imgs[part], part, epath, ftyp, os4_path_types[part]
            )
            rel = epath.lstrip("/") if epath.startswith(f"/{part}/") else f"{part}{epath}"
            dst = stage_dir / rel
            erofs_cat_to_file(os4_part_imgs[part], resolved_epath, dst)
            if not is_elf_file(dst):
                raise RuntimeError(
                    f"Extracted non-ELF library from {part}.img:{resolved_epath} (source={epath}, ftyp={ftyp})"
                )
            os.chmod(dst, 0o644)
            present_sys_names.add(libname)
            present_abs_paths.add(norm_android_abs_path("/" + rel))
            rec = {
                "name": libname,
                "relpath": rel,
                "namespace": "system",
                "source_partition": f"{part}.img:{epath}",
                "is_canonical_27": libname in CANONICAL_27_DT_NEEDED,
                "is_canonical_dlopen": libname in CANONICAL_VENDOR_DLOPEN_MANDATORY,
                "pull_reason": pull_reason,
                "required_by": required_by,
                "size_bytes": dst.stat().st_size,
                "sha256": sha256_file(dst),
            }
            os4_deps_pulled.append(rec)
            if pull_reason != "dt_needed":
                dlopen_deps_pulled.append(rec)
            return dst

        # Vendor/ODM domain extraction: check supplement first (matching exact_abs_path if specified)
        if libname in supp_extra_sos:
            sp = supp_extra_sos[libname]
            rel = sp.relative_to(supp).as_posix()
            sp_abs = norm_android_abs_path("/" + rel)
            if norm_exact is None or sp_abs == norm_exact:
                dst = stage_dir / rel
                copy_file_preserve(sp, dst, 0o644)
                present_abs_paths.add(sp_abs)
                if rel.startswith(("system/", "system_ext/", "apex/")):
                    present_sys_names.add(libname)
                else:
                    present_vendor_names.add(libname)
                rec = {
                    "name": libname,
                    "relpath": rel,
                    "source": "07-os4-supplement-camera-full-stack",
                    "pull_reason": pull_reason,
                    "required_by": required_by,
                    "size_bytes": dst.stat().st_size,
                    "sha256": sha256_file(dst),
                }
                algo_deps_pulled.append(rec)
                if pull_reason != "dt_needed":
                    dlopen_deps_pulled.append(rec)
                return dst

        cands = os4_index.get(libname, [])
        if norm_exact is not None:
            exact_cands = [
                c for c in cands
                if norm_android_abs_path(
                    "/" + (c[1].lstrip("/") if c[1].startswith(f"/{c[0]}/") else f"{c[0]}{c[1]}")
                ) == norm_exact
            ]
            if exact_cands:
                cands = exact_cands
        if not cands:
            if pull_reason == "dt_needed":
                unresolved_deps.append(libname)
            else:
                unresolved_dlopen_deps.append(f"{norm_exact or libname}<-{required_by}")
            return None
        prio = {"odm": 0, "vendor": 1, "system_ext": 2, "system": 3}
        part, epath, ftyp = sorted(cands, key=lambda c: (0 if c[2] == 1 else 1, prio[c[0]], len(c[1])))[0]
        resolved_epath = resolve_erofs_entry_for_extract(
            os4_part_imgs[part], part, epath, ftyp, os4_path_types[part]
        )
        rel = epath.lstrip("/") if epath.startswith(f"/{part}/") else f"{part}{epath}"
        dst = stage_dir / rel
        erofs_cat_to_file(os4_part_imgs[part], resolved_epath, dst)
        if not is_elf_file(dst):
            raise RuntimeError(
                f"Extracted non-ELF library from {part}.img:{resolved_epath} (source={epath}, ftyp={ftyp})"
            )
        os.chmod(dst, 0o644)
        present_abs_paths.add(norm_android_abs_path("/" + rel))
        if part in ("system", "system_ext"):
            present_sys_names.add(libname)
        else:
            present_vendor_names.add(libname)
        rec = {
            "name": libname,
            "relpath": rel,
            "namespace": "system" if part in ("system", "system_ext") else "vendor",
            "source_partition": f"{part}.img:{epath}",
            "is_canonical_27": libname in CANONICAL_27_DT_NEEDED,
            "is_canonical_dlopen": libname in CANONICAL_VENDOR_DLOPEN_MANDATORY,
            "pull_reason": pull_reason,
            "required_by": required_by,
            "size_bytes": dst.stat().st_size,
            "sha256": sha256_file(dst),
        }
        os4_deps_pulled.append(rec)
        if pull_reason != "dt_needed":
            dlopen_deps_pulled.append(rec)
        return dst

    for dep, req_by in sidecar_sys_seed_deps:
        if dep not in present_sys_names:
            pulled = _pull_lib_by_name(dep, req_by, require_system_ns=True)
            if pulled is not None and is_elf_file(pulled):
                bfs_elfs.append(pulled)

    # Seed mandatory vendor/odm runtime dlopen targets (incl. libcom.xiaomi.dsac.so & camera configs)
    for mlib in CANONICAL_VENDOR_DLOPEN_MANDATORY:
        if not is_lib_available_in_domain(
            mlib, False, present_sys_names, present_vendor_names, present_abs_paths, vendor_link_sys_names
        ):
            pulled = _pull_lib_by_name(
                mlib, "CANONICAL_VENDOR_DLOPEN_MANDATORY", require_system_ns=False, pull_reason="dlopen_mandatory"
            )
            if pulled is not None and is_elf_file(pulled):
                bfs_elfs.append(pulled)

    for sub_cfg in ("odm/etc/camera", "vendor/etc/camera"):
        croot = stage_dir / sub_cfg
        if not croot.is_dir():
            continue
        for cp in sorted(croot.rglob("*")):
            if not cp.is_file() or cp.is_symlink() or cp.suffix.lower() not in CAMERA_CFG_SUFFIXES:
                continue
            crel = f"cfg:{cp.relative_to(stage_dir).as_posix()}"
            for raw_s, base in sorted(extract_config_so_refs(cp)):
                exact_p = norm_android_abs_path(raw_s) if raw_s.startswith("/") else None
                if is_lib_available_in_domain(
                    base, False, present_sys_names, present_vendor_names, present_abs_paths,
                    vendor_link_sys_names, exact_abs_path=exact_p,
                ):
                    continue
                if base in AUDITED_DLOPEN_NON_CAMERA_ALLOWLIST:
                    ent = dlopen_audited_skipped.setdefault(
                        base, {"reason": AUDITED_DLOPEN_NON_CAMERA_ALLOWLIST[base], "requirers": []}
                    )
                    if crel not in ent["requirers"]:
                        ent["requirers"].append(crel)
                    continue
                if base in supp_extra_sos or any(c[0] in ("odm", "vendor") for c in os4_index.get(base, [])):
                    pulled = _pull_lib_by_name(
                        base, crel, require_system_ns=False, pull_reason="dlopen_config", exact_abs_path=exact_p
                    )
                    if pulled is not None and is_elf_file(pulled):
                        bfs_elfs.append(pulled)
                elif base in os4_index:
                    unresolved_dlopen_deps.append(f"{exact_p or base}<-{crel}")

    # Build normalized OS4 abs path set so multi-path fallback probes only enforce donor-existing abs paths
    os4_abs_set: set[str] = set()
    for _lib, locs in os4_index.items():
        for part, ep, _ft in locs:
            os4_abs_set.add(norm_android_abs_path("/" + (ep.lstrip("/") if ep.startswith(f"/{part}/") else f"{part}{ep}")))

    # Dual fixed-point BFS: resolves BOTH static DT_NEEDED and runtime .rodata/.data dlopen() targets
    while bfs_elfs:
        cur = bfs_elfs.popleft()
        if cur in scanned_elfs:
            continue
        scanned_elfs.add(cur)
        cur_rel = cur.relative_to(stage_dir).as_posix()
        in_sys_ns = cur_rel.startswith(("system/", "system_ext/", "apex/"))
        dt_list = readelf_dt_needed(cur)
        dt_set = set(dt_list)
        for dep in dt_list:
            if is_lib_available_in_domain(
                dep, in_sys_ns, present_sys_names, present_vendor_names, present_abs_paths, vendor_link_sys_names
            ):
                continue
            pulled = _pull_lib_by_name(dep, cur_rel, require_system_ns=in_sys_ns, pull_reason="dt_needed")
            if pulled is not None and is_elf_file(pulled):
                bfs_elfs.append(pulled)

        # Runtime dlopen() discovery from .rodata / .data / .data.rel.ro
        for raw_s, base in sorted(extract_elf_rodata_so_refs(cur)):
            if base in dt_set or base == cur.name:
                continue
            exact_p = None
            if raw_s.startswith("/"):
                cand_abs = norm_android_abs_path(raw_s)
                if cand_abs in os4_abs_set:
                    exact_p = cand_abs
            if in_sys_ns:
                if exact_p is not None:
                    if exact_p in present_abs_paths:
                        continue
                elif base in present_sys_names or base in present_vendor_names:
                    continue
            elif is_lib_available_in_domain(
                base, False, present_sys_names, present_vendor_names, present_abs_paths,
                vendor_link_sys_names, exact_abs_path=exact_p,
            ):
                continue
            if base in AUDITED_DLOPEN_NON_CAMERA_ALLOWLIST:
                ent = dlopen_audited_skipped.setdefault(
                    base, {"reason": AUDITED_DLOPEN_NON_CAMERA_ALLOWLIST[base], "requirers": []}
                )
                if cur_rel not in ent["requirers"]:
                    ent["requirers"].append(cur_rel)
                continue
            if base in supp_extra_sos or any(c[0] in ("odm", "vendor") for c in os4_index.get(base, [])):
                pulled = _pull_lib_by_name(
                    base, f"dlopen:{cur_rel}", require_system_ns=False,
                    pull_reason="runtime_dlopen", exact_abs_path=exact_p,
                )
                if pulled is not None and is_elf_file(pulled):
                    bfs_elfs.append(pulled)
            elif base in os4_index:
                unresolved_dlopen_deps.append(f"{exact_p or base}<-dlopen:{cur_rel}")

    if unresolved_deps:
        raise RuntimeError(f"Unresolved DT_NEEDED dependencies: {sorted(set(unresolved_deps))}")
    if unresolved_dlopen_deps:
        raise RuntimeError(
            f"Unresolved unaudited runtime dlopen() dependencies found in OS4: "
            f"{sorted(set(unresolved_dlopen_deps))}"
        )

    missing_mandatory_dlopen = [
        name for name in CANONICAL_VENDOR_DLOPEN_MANDATORY
        if not is_lib_available_in_domain(
            name, False, present_sys_names, present_vendor_names, present_abs_paths, vendor_link_sys_names
        )
    ]
    if missing_mandatory_dlopen:
        raise RuntimeError(f"Canonical mandatory vendor dlopen libs missing: {missing_mandatory_dlopen}")

    if args.profile == "full-79":
        missing_c27 = [
            name for name in CANONICAL_27_DT_NEEDED
            if name not in present_vendor_names and name not in present_sys_names
        ]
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

    # Step 9b (b000034 D1): Ensure Xiaomi MIVI / MiSensorPolicy JSON config closure
    # strictly inside staged odm/etc/camera/xiaomi/ (zero host path escape).
    xiaomi_json_closure = ensure_xiaomi_camera_json_closure(stage_dir)

    # Step 9c (b000039 Track A2-Full): Bundle ALL OS4.0.5.0 AISFNR NPU models + unb.bin
    # from vendor.img:/etc/npu/models/aisfnr/ into vendor/etc/npu/models/aisfnr/ (0644 regular files).
    aisfnr_models_manifest = extract_aisfnr_models_from_vendor_img(os4_part_imgs["vendor"], stage_dir)

    # Step 9d (Wave C4 Decision 3B): Consolidate & SHA-256 verify all 6 canonical OS4.0.5.0
    # xr_tuning/*.bin (16,175,160 B = 15.43 MiB) from odm.img into odm/etc/camera/xr_tuning/
    # and audit Sidecar residual xr_tuning files without touching audio/VPU Sidecar assets.
    xr_tuning_manifest = extract_and_verify_xr_tuning_from_odm_img(
        os4_part_imgs["odm"], stage_dir, base_sc_unpacked
    )

    # Step 10: Independent full-tree dual DT_NEEDED + runtime dlopen() audit BEFORE packing
    pre_pack_audit = scan_dir_elf_dt_needed_closure(stage_dir, sidecar_runtime_libs_post_p22, max_workers=args.workers)
    if pre_pack_audit["missing_dt_needed_count"] != 0:
        raise RuntimeError(
            f"Pre-pack DT_NEEDED audit FAILED: missing={pre_pack_audit['missing_dt_needed_count']} "
            f"{list(pre_pack_audit['missing_dt_needed'].keys())[:10]}"
        )
    pre_pack_dlopen_audit = scan_dir_elf_dlopen_closure(
        stage_dir,
        sidecar_runtime_libs_post_p22,
        os4_known_libs=os4_index,
        require_canonical_mandatory=True,
        max_workers=args.workers,
        sidecar_root=base_sc_unpacked,
        sidecar_sys_lib_names=sidecar_sys_libs,
        sidecar_vendor_lib_names=sidecar_vendor_libs,
        sidecar_abs_paths=sidecar_abs_paths,
        vendor_link_sys_names=vendor_link_sys_names,
    )
    if pre_pack_dlopen_audit["missing_dlopen_count"] != 0:
        raise RuntimeError(
            f"Pre-pack runtime dlopen audit FAILED: missing={pre_pack_dlopen_audit['missing_dlopen_count']} "
            f"{list(pre_pack_dlopen_audit['missing_dlopen'].keys())[:10]}"
        )

    stage_raw_bytes = sum(p.stat().st_size for p in stage_dir.rglob("*") if p.is_file() and not p.is_symlink())
    stage_file_count = sum(1 for p in stage_dir.rglob("*") if p.is_file() and not p.is_symlink())

    # Step 11: Deterministic R1 == R2 EROFS packing + fsck.erofs --extract + post-extract dual audit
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
        post_extract_dlopen_audit = scan_dir_elf_dlopen_closure(
            verify_dir,
            sidecar_runtime_libs_post_p22,
            os4_known_libs=os4_index,
            require_canonical_mandatory=True,
            max_workers=args.workers,
            sidecar_root=base_sc_unpacked,
            sidecar_sys_lib_names=sidecar_sys_libs,
            sidecar_vendor_lib_names=sidecar_vendor_libs,
            sidecar_abs_paths=sidecar_abs_paths,
            vendor_link_sys_names=vendor_link_sys_names,
        )
        if post_extract_dlopen_audit["missing_dlopen_count"] != 0:
            raise RuntimeError(f"Post-fsck runtime dlopen audit FAILED: {post_extract_dlopen_audit['missing_dlopen']}")

        # Conservative sidecar reclaim estimate (~35% compressed ratio of 17.25 MiB camera files in sidecar)
        # Always pair R8-r9 formula with R8R9_CAM_EROFS_BYTES (even when input baseline is b000028-r2).
        reclaim_est_bytes = int(sidecar_cam_total_raw * 0.35)
        super_budget = compute_super_headroom(
            baseline_cam_erofs_bytes=R8R9_CAM_EROFS_BYTES,
            new_cam_erofs_bytes=sz1,
            sidecar_reclaimable_est_bytes=reclaim_est_bytes,
        )
        if sz1 > MAX_CAM_MIVI_EROFS_BYTES:
            raise RuntimeError(
                f"camera_os4050_assets_mivi.erofs exceeds budget cap: {sz1} B > {MAX_CAM_MIVI_EROFS_BYTES} B"
            )
        if super_budget["super_headroom_gate"] != "PASS":
            raise RuntimeError(
                f"super.img headroom gate FAILED: {super_budget['net_headroom_after_64m_gib']} GiB < "
                f"{MIN_SUPER_HEADROOM_MIB:.1f} MiB ({MIN_SUPER_HEADROOM_GIB:.3f} GiB)"
            )
        b38_proj = super_budget["b000038_actual_super_projection"]
        if b38_proj["headroom_gate_1_4gib"] != "PASS":
            raise RuntimeError(
                f"b000038 projected super.img headroom gate FAILED: "
                f"{b38_proj['gate_v5_headroom_gib']} GiB < {MIN_B000038_PROJECTED_HEADROOM_GIB:.2f} GiB"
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
            "post_extract_missing_dlopen": post_extract_dlopen_audit["missing_dlopen_count"],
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
            "camera_os4050_assets_sha256": base_cam_sha256,
            "camera_cache_hit": base_cam_cache_hit,
            "sidecar_m4_unified_compressed_bytes": base_sc_compressed_bytes,
            "sidecar_m4_unified_compressed_mib": round(base_sc_compressed_bytes / 1048576, 2),
            "sidecar_m4_unified_sha256": base_sc_sha256,
            "sidecar_cache_hit": base_sc_cache_hit,
            "sidecar_runtime_libs_count": len(sidecar_runtime_libs_post_p22),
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
            "runtime_dlopen_libs_pulled": len(dlopen_deps_pulled),
            "canonical_vendor_dlopen_mandatory_count": len(CANONICAL_VENDOR_DLOPEN_MANDATORY),
            "gcb_service_assets_added": len(gcb_assets_added),
            "odm_camera_meta_assets_added": len(odm_meta_assets_added),
            "xiaomi_camera_json_closure_count": len(xiaomi_json_closure),
            "dlopen_audited_skipped_count": pre_pack_dlopen_audit["audited_skipped_count"],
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
            "runtime_dlopen_libs_pulled": round(sum(r["size_bytes"] for r in dlopen_deps_pulled) / 1048576, 2),
            "models_curated_added": round(sum(r["size_bytes"] for r in models_added) / 1048576, 2),
            "models_pruned_saved": round(sum(r["size_bytes"] for r in models_pruned) / 1048576, 2),
            "r10_p2_2_sidecar_camera_consolidated": round(sidecar_cam_total_raw / 1048576, 2),
        },
        "dt_needed_audit": pre_pack_audit,
        "dlopen_closure_audit": pre_pack_dlopen_audit,
        "pack": pack_summary,
        "super_budget": super_budget,
        "os4_deps_pulled": os4_deps_pulled,
        "dlopen_deps_pulled": dlopen_deps_pulled,
        "algo_deps_pulled": algo_deps_pulled,
        "bridge_added": bridge_added,
        "gcb_assets_added": gcb_assets_added,
        "odm_meta_assets_added": odm_meta_assets_added,
        "rcam_control_settings_guard": rcam_control_guard,
        "xiaomi_camera_json_closure": xiaomi_json_closure,
        "aisfnr_models": {
            "source_partition": aisfnr_models_manifest["source_partition"],
            "runtime_path": aisfnr_models_manifest["runtime_path"],
            "model_count": aisfnr_models_manifest["model_count"],
            "nb_count": aisfnr_models_manifest["nb_count"],
            "bin_count": aisfnr_models_manifest["bin_count"],
            "total_raw_bytes": aisfnr_models_manifest["total_raw_bytes"],
            "total_raw_mib": aisfnr_models_manifest["total_raw_mib"],
            "manifest_file": "aisfnr_models_manifest.json",
        },
        "xr_tuning_consolidation": {
            "source_partition": xr_tuning_manifest["source_partition"],
            "runtime_path": xr_tuning_manifest["runtime_path"],
            "file_count": xr_tuning_manifest["file_count"],
            "total_raw_bytes": xr_tuning_manifest["total_raw_bytes"],
            "total_raw_mib": xr_tuning_manifest["total_raw_mib"],
            "sidecar_residual_xr_tuning_count": xr_tuning_manifest["sidecar_residual_xr_tuning_count"],
            "audio_vpu_sidecar_untouched": xr_tuning_manifest["audio_vpu_sidecar_untouched"],
            "manifest_file": "xr_tuning_consolidation_manifest.json",
        },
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
    (args.report_dir / "aisfnr_models_manifest.json").write_text(
        json.dumps(aisfnr_models_manifest, indent=2) + "\n", encoding="utf-8"
    )
    (args.report_dir / "xr_tuning_consolidation_manifest.json").write_text(
        json.dumps(xr_tuning_manifest, indent=2) + "\n", encoding="utf-8"
    )
    if super_budget:
        (args.report_dir / "super_headroom_budget.json").write_text(
            json.dumps(super_budget, indent=2) + "\n", encoding="utf-8"
        )

    print(
        f"[PASS] CAM-S1 MIVI closure profile={args.profile}: "
        f"core79={len(core79_added)} suite={len(suite_records)} "
        f"os4_27={len(os4_direct_27)}+{len(os4_transitive)}transit "
        f"dlopen_pulled={len(dlopen_deps_pulled)} "
        f"algo_dt={len(algo_deps_pulled)} bridge={len(bridge_added)} gcb={len(gcb_assets_added)} "
        f"odm_meta={len(odm_meta_assets_added)} "
        f"elfs={pre_pack_audit['elf_count']} missing_dt_needed={pre_pack_audit['missing_dt_needed_count']} "
        f"missing_dlopen={pre_pack_dlopen_audit['missing_dlopen_count']} "
        f"models_curated={len(models_added)}({closure_report['raw_size_breakdown_mib']['models_curated_added']}MiB) "
        f"models_pruned={len(models_pruned)}({closure_report['raw_size_breakdown_mib']['models_pruned_saved']}MiB)"
    )
    if not args.skip_pack:
        print(
            f"[PASS] EROFS R1==R2 sha256={pack_summary['r1_sha256'][:16]}... "
            f"size={pack_summary['size_bytes']} B ({pack_summary['size_mib']} MiB) "
            f"delta_vs_r8r9=+{super_budget['delta_vs_r8r9_compressed_mib']} MiB "
            f"super_net_headroom={super_budget['net_headroom_after_64m_gib']} GiB (>={MIN_SUPER_HEADROOM_GIB:.2f} GiB PASS) "
            f"fsck_extract=PASS"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
