#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
CAM-S1 Standalone Recursive `readelf -d` DT_NEEDED Closure & Super Headroom Gate
(with built-in negative-test self-verification: drop-1-lib rejection and super
over-budget rejection).
"""
from __future__ import annotations

import argparse
from collections import deque
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import extract_and_pack_camera_mivi_erofs as packer  # noqa: E402


def parse_sidecar_ld_config_from_source(sidecar_init_c: Path) -> dict[str, list[str]]:
    txt = sidecar_init_c.read_text(encoding="utf-8")
    m = re.search(r"static const char k_ld_config_txt\[\] =(.*?);", txt, re.S)
    if not m:
        raise RuntimeError(f"k_ld_config_txt not found in {sidecar_init_c}")
    ld_txt = "".join(re.findall(r'"([^"]*)"', m.group(1))).replace("\\n", "\n")

    def _kv(sec: str, key: str) -> list[str]:
        sm = re.search(rf"\[{sec}\](.*?)(?:\n\[|\Z)", ld_txt, re.S)
        if not sm:
            return []
        km = re.search(rf"^{re.escape(key)}\s*=\s*(.+)$", sm.group(1), re.M)
        return km.group(1).split(":") if km else []

    return {
        "vendor_search": _kv("vendor", "namespace.default.search.paths"),
        "vendor_link_sys": _kv("vendor", "namespace.default.link.system.shared_libs"),
        "sys_search": _kv("vendor", "namespace.system.search.paths"),
        "sys_link_vendor": _kv("vendor", "namespace.system.link.default.shared_libs"),
    }


def _find_nm_tool() -> str:
    for cand in (
        (Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm") / "bin/llvm-nm"),
        Path("/usr/bin/llvm-nm"),
        Path("/usr/bin/nm"),
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return "nm"


def _nm_defined_and_strong_undef(elf_path: Path, nm_tool: str) -> tuple[set[str], set[str]]:
    r = subprocess.run([nm_tool, "-D", str(elf_path)], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        return set(), set()
    defined: set[str] = set()
    strong_undef: set[str] = set()
    for ln in r.stdout.splitlines():
        parts = ln.strip().split()
        if len(parts) == 2:
            stype, sym = parts[0], parts[1]
        elif len(parts) >= 3:
            stype, sym = parts[1], parts[2]
        else:
            continue
        base_sym = sym.split("@", 1)[0]
        if stype == "U":
            strong_undef.add(base_sym)
        elif stype == "w":
            continue  # weak undefined symbol is optional
        else:
            defined.add(base_sym)
    return defined, strong_undef


def _resolve_elf_in_dirs(soname: str, search_dirs: list[str], dir_map: dict[str, dict[str, Path]]) -> Path | None:
    for d in search_dirs:
        p = dir_map.get(d, {}).get(soname)
        if p is not None and p.is_file():
            return p
    return None


def verify_bionic_symbol_closure(
    cam_root: Path,
    sidecar_root: Path | None,
    ld_cfg: dict[str, list[str]],
    seed_relpaths: list[str] | None = None,
) -> dict:
    """
    Simulate exact Bionic linker64 namespace loading + strong-symbol resolution
    for vendor.xring.camera.provider-service and all /system/lib64 ELFs in cam_root.

    Models Bionic linker_namespaces.cpp link priority:
      - In namespace.system, if a DT_NEEDED library is listed in
        namespace.system.link.default.shared_libs AND exists in vendor_search,
        Bionic resolves it to the linked [vendor] default copy (catching SDK 35
        cross-contamination of SDK 37 /system/lib64 libraries!).
    """
    dir_map: dict[str, dict[str, Path]] = {}
    # Sidecar CORE first (lowerdir priority), then CAM layer
    roots = ([sidecar_root] if (sidecar_root is not None and sidecar_root.is_dir()) else []) + [cam_root]
    for root in roots:
        for p in sorted(root.rglob("*")):
            if not (p.is_file() or p.is_symlink()):
                continue
            rel = p.relative_to(root).as_posix()
            if root == sidecar_root and any(rel.startswith(sub + "/") for sub in packer.SIDECAR_CAMERA_SUBDIRS):
                continue
            abs_parent = "/" + str(Path(rel).parent).lstrip(".")
            if abs_parent == "/.":
                abs_parent = "/"
            bucket = dir_map.setdefault(abs_parent, {})
            if p.name not in bucket:
                real_p = p
                if p.is_symlink():
                    # Resolve symlink within the same virtual root if possible
                    target = os.readlink(p)
                    cand = (root / target.lstrip("/")) if target.startswith("/") else (p.parent / target)
                    if cand.is_file():
                        real_p = cand
                bucket[p.name] = real_p

    vendor_search = ld_cfg.get("vendor_search", [])
    vendor_link_sys = set(ld_cfg.get("vendor_link_sys", []))
    sys_search = ld_cfg.get("sys_search", [])
    sys_link_vendor = set(ld_cfg.get("sys_link_vendor", []))

    nm_tool = _find_nm_tool()
    nm_cache: dict[Path, tuple[set[str], set[str]]] = {}

    def _get_syms(ep: Path) -> tuple[set[str], set[str]]:
        if ep not in nm_cache:
            nm_cache[ep] = _nm_defined_and_strong_undef(ep, nm_tool)
        return nm_cache[ep]

    def _resolve_dep(ns: str, dep: str) -> tuple[str, Path | None]:
        if ns == "vendor":
            # Bionic checks vendor linked system libs when visible in linked namespace, else vendor_search
            if dep in vendor_link_sys:
                sp = _resolve_elf_in_dirs(dep, sys_search, dir_map)
                if sp is not None:
                    return "system", sp
            vp = _resolve_elf_in_dirs(dep, vendor_search, dir_map)
            if vp is not None:
                return "vendor", vp
            if dep in vendor_link_sys:
                sp = _resolve_elf_in_dirs(dep, sys_search, dir_map)
                return "system", sp
            return "vendor", None
        # ns == "system"
        if dep in sys_link_vendor:
            vp = _resolve_elf_in_dirs(dep, vendor_search, dir_map)
            if vp is not None:
                return "vendor", vp
        sp = _resolve_elf_in_dirs(dep, sys_search, dir_map)
        if sp is not None:
            return "system", sp
        return "system", None

    # Collect seeds: stock provider-service + MIVI plugins + suite + canonical dlopen libs +
    # every /system/lib64 & /system_ext/lib64 ELF in cam_root
    seeds: list[tuple[str, str, Path]] = []
    seen_seed_paths: set[Path] = set()
    if seed_relpaths is not None:
        for srel in seed_relpaths:
            sp = cam_root / srel.lstrip("/")
            if not sp.is_file() and sidecar_root is not None:
                sp = sidecar_root / srel.lstrip("/")
            if sp.is_file() and packer.is_elf_file(sp) and sp not in seen_seed_paths:
                seen_seed_paths.add(sp)
                sns = "system" if srel.lstrip("/").startswith(("system/", "system_ext/", "apex/")) else "vendor"
                seeds.append((sns, "/" + srel.lstrip("/"), sp))
    else:
        for svc_rel in (
            "vendor/bin/hw/vendor.xring.camera.provider-service",
            "vendor/bin/hw/vendor.xring.graphics.gcb-service-default",
        ):
            for root in roots:
                pp = root / svc_rel
                if pp.is_file() and packer.is_elf_file(pp) and pp not in seen_seed_paths:
                    seen_seed_paths.add(pp)
                    seeds.append(("vendor", "/" + svc_rel, pp))
                    break
        # Cover all MIVI plugins, nodes, zsl, and suite DSOs
        for sub in (
            "odm/lib64/camera/suite",
            "odm/lib64/camera/node",
            "odm/lib64/camera/plugins",
            "odm/lib64/camera/plugins/common",
            "odm/lib64/camera/zsl",
        ):
            sd = cam_root / sub
            if sd.is_dir():
                for p in sorted(sd.iterdir()):
                    if packer.is_elf_file(p) and p not in seen_seed_paths:
                        seen_seed_paths.add(p)
                        seeds.append(("vendor", "/" + p.relative_to(cam_root).as_posix(), p))
        # Cover all mandatory runtime dlopen() DSOs (e.g., libcom.xiaomi.dsac.so, immunesystem, ecoengine, his/dis, xnn)
        for mlib in packer.CANONICAL_VENDOR_DLOPEN_MANDATORY:
            for d in vendor_search:
                mp = dir_map.get(d, {}).get(mlib)
                if mp is not None and packer.is_elf_file(mp) and mp not in seen_seed_paths:
                    seen_seed_paths.add(mp)
                    seeds.append(("vendor", f"{d}/{mlib}", mp))
                    break
        for sub in ("system/lib64", "system_ext/lib64"):
            sd = cam_root / sub
            if sd.is_dir():
                for p in sorted(sd.rglob("*.so*")):
                    if packer.is_elf_file(p) and p not in seen_seed_paths:
                        seen_seed_paths.add(p)
                        seeds.append(("system", "/" + p.relative_to(cam_root).as_posix(), p))

    if not seeds:
        return {
            "checked_seeds": 0,
            "loaded_elfs": 0,
            "unresolved_strong_symbols_count": 0,
            "unresolved_strong_symbols": {},
            "missing_linked_libs": [],
            "pass": True,
        }

    # Evaluate each seed's own transitive Bionic DT_NEEDED closure so unrelated sibling
    # files in /system/lib64 NEVER mask an SDK 35 vendor cross-link contamination!
    missing_linked: list[str] = []
    unresolved_syms: dict[str, list[str]] = {}
    all_loaded_unique: set[tuple[str, Path]] = set()

    for seed_ns, seed_label, seed_ep in seeds:
        closure_nodes: list[tuple[str, Path]] = []
        closure_seen: set[tuple[str, Path]] = set()
        q: deque[tuple[str, str, Path]] = deque([(seed_ns, seed_label, seed_ep)])
        all_deps_real_elf = True
        while q:
            ns, label, ep = q.popleft()
            key = (ns, ep)
            if key in closure_seen:
                continue
            closure_seen.add(key)
            all_loaded_unique.add(key)
            if not packer.is_elf_file(ep):
                all_deps_real_elf = False
                continue
            closure_nodes.append(key)
            for dep in packer.readelf_dt_needed(ep):
                dep_ns, dep_path = _resolve_dep(ns, dep)
                if dep_path is None:
                    missing_linked.append(f"{ns}:{label}->{dep}")
                    all_deps_real_elf = False
                elif not packer.is_elf_file(dep_path):
                    all_deps_real_elf = False
                elif (dep_ns, dep_path) not in closure_seen:
                    q.append((dep_ns, f"/{dep}", dep_path))

        if not all_deps_real_elf:
            continue

        # Defined symbols available within this seed's loaded link closure
        closure_defs: set[str] = set()
        for _cns, cep in closure_nodes:
            defs, _ = _get_syms(cep)
            closure_defs |= defs

        for cns, cep in closure_nodes:
            _, undefs = _get_syms(cep)
            miss = sorted(s for s in undefs if s not in closure_defs)
            if miss:
                k = f"{cns}:{cep.name}"
                if k not in unresolved_syms:
                    unresolved_syms[k] = miss[:20]

    return {
        "checked_seeds": len(seeds),
        "loaded_elfs": len(all_loaded_unique),
        "missing_linked_libs_count": len(missing_linked),
        "missing_linked_libs": sorted(set(missing_linked))[:20],
        "unresolved_strong_symbols_count": sum(len(v) for v in unresolved_syms.values()),
        "unresolved_strong_symbols": unresolved_syms,
        "pass": (len(missing_linked) == 0 and len(unresolved_syms) == 0),
    }


def verify_bionic_ld_config_visibility(
    cam_root: Path,
    sidecar_root: Path | None,
    ld_cfg: dict[str, list[str]],
    dlopen_targets_to_check: set[str] | None = None,
) -> dict:
    """Verify every /vendor, /odm, /system, /system_ext ELF DT_NEEDED and vendor runtime
    dlopen() target (including exact absolute paths and camera config refs) is reachable
    under isolated Bionic ld.config.txt."""
    dir_files: dict[str, set[str]] = {}
    all_abs_files: set[str] = set()
    all_present_names: set[str] = set()
    roots = [cam_root] + ([sidecar_root] if (sidecar_root is not None and sidecar_root.is_dir()) else [])
    for root in roots:
        for p in root.rglob("*"):
            if not (p.is_file() or p.is_symlink()):
                continue
            rel = p.relative_to(root).as_posix()
            if root == sidecar_root and any(rel.startswith(sub + "/") for sub in packer.SIDECAR_CAMERA_SUBDIRS):
                continue
            norm_abs = packer.norm_android_abs_path("/" + rel)
            all_abs_files.add(norm_abs)
            if p.name.endswith(".so") or ".so." in p.name:
                all_present_names.add(p.name)
            abs_parent = "/" + str(Path(rel).parent).lstrip(".")
            if abs_parent == "/.":
                abs_parent = "/"
            dir_files.setdefault(abs_parent, set()).add(p.name)

    vendor_visible: set[str] = set()
    for d in ld_cfg["vendor_search"]:
        vendor_visible |= dir_files.get(d, set())
    sys_visible: set[str] = set()
    for d in ld_cfg["sys_search"]:
        sys_visible |= dir_files.get(d, set())
    vendor_link_sys = set(ld_cfg["vendor_link_sys"])
    sys_link_vendor = set(ld_cfg.get("sys_link_vendor", []))

    blocked: dict[str, list[str]] = {}
    checked_elfs = 0
    checked_sys_elfs = 0

    def _check_vendor_dlopen_refs(caller_label: str, refs: set[tuple[str, str]], dt_set: set[str], self_name: str) -> None:
        abs_by_base: dict[str, set[str]] = {}
        bare_bases: set[str] = set()
        for raw_s, base in refs:
            if base in dt_set or base == self_name:
                continue
            if raw_s.startswith("/"):
                abs_by_base.setdefault(base, set()).add(packer.norm_android_abs_path(raw_s))
            else:
                bare_bases.add(base)

        for base, norms in sorted(abs_by_base.items()):
            if base in packer.AUDITED_DLOPEN_NON_CAMERA_ALLOWLIST:
                continue
            should_check = (
                (dlopen_targets_to_check is not None and base in dlopen_targets_to_check)
                or (base in all_present_names)
            )
            if not should_check:
                continue
            matched = norms & all_abs_files
            valid_matched = {
                ap for ap in matched
                if ap.startswith(("/vendor/", "/odm/"))
                or (ap.startswith(("/system/", "/system_ext/", "/apex/")) and base in vendor_link_sys)
            }
            if not valid_matched:
                blocked.setdefault(f"dlopen_abs:{sorted(norms)[0]}", []).append(caller_label)

        if dlopen_targets_to_check:
            for base in sorted(bare_bases):
                if base in abs_by_base or base not in dlopen_targets_to_check:
                    continue
                if base in vendor_visible:
                    continue
                if base in sys_visible and base in vendor_link_sys:
                    continue
                blocked.setdefault(f"dlopen:{base}", []).append(caller_label)

    for p in sorted(cam_root.rglob("*")):
        rel_no_slash = p.relative_to(cam_root).as_posix()
        rel = "/" + rel_no_slash
        if packer.is_elf_file(p):
            if rel.startswith(("/vendor/", "/odm/")):
                checked_elfs += 1
                dt_list = packer.readelf_dt_needed(p)
                for dep in dt_list:
                    if dep in vendor_visible:
                        continue
                    if dep in sys_visible and dep in vendor_link_sys:
                        continue
                    blocked.setdefault(dep, []).append(rel)
                _check_vendor_dlopen_refs(rel, packer.extract_elf_rodata_so_refs(p), set(dt_list), p.name)
            elif rel.startswith(("/system/", "/system_ext/")):
                checked_sys_elfs += 1
                for dep in packer.readelf_dt_needed(p):
                    if dep in sys_visible:
                        continue
                    if dep in vendor_visible and dep in sys_link_vendor:
                        continue
                    blocked.setdefault(f"system:{dep}", []).append(rel)
        elif (
            p.is_file()
            and not p.is_symlink()
            and p.suffix.lower() in packer.CAMERA_CFG_SUFFIXES
            and rel_no_slash.startswith(("odm/etc/camera/", "vendor/etc/camera/"))
        ):
            _check_vendor_dlopen_refs(f"cfg:{rel_no_slash}", packer.extract_config_so_refs(p), set(), "")

    return {
        "checked_vendor_odm_elfs": checked_elfs,
        "checked_system_elfs": checked_sys_elfs,
        "bionic_ns_blocked_count": len(blocked),
        "bionic_ns_blocked": {k: sorted(set(v)) for k, v in sorted(blocked.items())},
        "pass": len(blocked) == 0,
    }


def _load_os4_known_libs(os4_parts_dir: Path | None) -> dict[str, list[tuple[str, str, int]]] | None:
    if os4_parts_dir is None or not os4_parts_dir.is_dir():
        return None
    idx: dict[str, list[tuple[str, str, int]]] = {}
    found_any = False
    for part in ("odm", "vendor", "system_ext", "system"):
        img = os4_parts_dir / f"{part}.img"
        if not img.is_file():
            continue
        found_any = True
        pidx = packer.erofs_index_lib64(img, part)
        for libname, locs in pidx.items():
            idx.setdefault(libname, []).extend(locs)
    return idx if found_any else None


def _erofs_cat_sha256(img: Path, inner_path: str) -> str:
    r = subprocess.run(
        ["dump.erofs", "--cat", f"--path={inner_path}", str(img)],
        env=packer.c_env(),
        capture_output=True,
        check=False,
    )
    if r.returncode != 0:
        raise RuntimeError(f"dump.erofs --cat failed for {img}:{inner_path}: {r.stderr.decode(errors='replace').strip()}")
    import hashlib
    return hashlib.sha256(r.stdout).hexdigest()


def verify_aisfnr_models_closure(
    cam_root: Path,
    vendor_img: Path | None = None,
    *,
    expected_manifest: dict[str, str] | None = None,
    check_file_mode: bool = True,
) -> dict:
    """
    b000039 Track A2-Full: Verify ALL OS4.0.5.0 AISFNR NPU models + `unb.bin` are
    present under `vendor/etc/npu/models/aisfnr/` as regular 0644 files (zero symlinks,
    zero subdirs) and match OS4.0.5.0 `vendor.img` byte-for-byte via SHA-256.
    """
    stage_root = cam_root.resolve()
    aisfnr_dir = cam_root / packer.AISFNR_STAGE_SUBDIR
    errors: list[str] = []
    anc = cam_root
    for part in Path(packer.AISFNR_STAGE_SUBDIR).parts:
        anc = anc / part
        if anc.is_symlink():
            return {
                "pass": False,
                "path": packer.AISFNR_STAGE_SUBDIR,
                "count": 0,
                "errors": [f"symlink in AISFNR path: {anc}"],
            }
    if not aisfnr_dir.is_dir():
        return {
            "pass": False,
            "path": packer.AISFNR_STAGE_SUBDIR,
            "count": 0,
            "errors": [f"missing directory: {packer.AISFNR_STAGE_SUBDIR}"],
        }
    if not aisfnr_dir.resolve().is_relative_to(stage_root):
        return {
            "pass": False,
            "path": packer.AISFNR_STAGE_SUBDIR,
            "count": 0,
            "errors": [f"path escape blocked: {aisfnr_dir}"],
        }

    actual_files: dict[str, Path] = {}
    bad_entries: list[str] = []
    bad_modes: list[str] = []
    for p in sorted(aisfnr_dir.iterdir(), key=lambda x: x.name):
        if p.is_symlink() or not p.is_file():
            bad_entries.append(p.name)
            continue
        if check_file_mode:
            mode = p.stat().st_mode & 0o777
            if mode != 0o644:
                bad_modes.append(f"{p.name}:{oct(mode)}")
        actual_files[p.name] = p

    if bad_entries:
        errors.append(f"non-regular/symlink entries: {bad_entries}")
    if bad_modes:
        errors.append(f"non-0644 file modes: {bad_modes[:10]}")

    expected: dict[str, str] = {}
    source_desc = "none"
    if expected_manifest is not None:
        expected = dict(expected_manifest)
        source_desc = "explicit_manifest"
    elif vendor_img is not None and vendor_img.is_file():
        source_desc = f"{vendor_img.name}:{packer.AISFNR_VENDOR_SUBDIR}"
        v_entries = packer.list_erofs_dir_entries(vendor_img, packer.AISFNR_VENDOR_SUBDIR)
        for ftyp, name in v_entries:
            if ftyp != 1:
                errors.append(f"non-regular donor entry: {name} (ftyp={ftyp})")
                continue
            expected[name] = _erofs_cat_sha256(vendor_img, f"{packer.AISFNR_VENDOR_SUBDIR}/{name}")

    missing: list[str] = []
    extra: list[str] = []
    sha_mismatch: list[str] = []
    matched = 0
    if expected:
        missing = sorted(set(expected) - set(actual_files))
        extra = sorted(set(actual_files) - set(expected))
        for name in sorted(set(expected) & set(actual_files)):
            got_sha = packer.sha256_file(actual_files[name])
            if got_sha != expected[name]:
                sha_mismatch.append(f"{name}:got={got_sha[:12]}!=exp={expected[name][:12]}")
            else:
                matched += 1
        if missing:
            errors.append(f"missing AISFNR files ({len(missing)}): {missing[:10]}")
        if extra:
            errors.append(f"unexpected extra AISFNR files ({len(extra)}): {extra[:10]}")
        if sha_mismatch:
            errors.append(f"AISFNR SHA-256 mismatch ({len(sha_mismatch)}): {sha_mismatch[:10]}")
    else:
        matched = len(actual_files)
        if len(actual_files) < packer.MIN_AISFNR_MODEL_COUNT:
            errors.append(
                f"expected >= {packer.MIN_AISFNR_MODEL_COUNT} AISFNR files, found {len(actual_files)}"
            )
        bad_ext = [n for n in actual_files if not (n.endswith(".nb") or n.endswith(".bin"))]
        if bad_ext:
            errors.append(f"unexpected extensions: {bad_ext[:10]}")

    if "unb.bin" not in actual_files:
        errors.append("missing required unb.bin OpenCL binary")

    return {
        "pass": len(errors) == 0,
        "path": packer.AISFNR_STAGE_SUBDIR,
        "source": source_desc,
        "actual_count": len(actual_files),
        "expected_count": len(expected) if expected else packer.MIN_AISFNR_MODEL_COUNT,
        "sha256_matched_count": matched,
        "missing": missing,
        "extra": extra,
        "sha_mismatch": sha_mismatch,
        "bad_modes": bad_modes,
        "bad_entries": bad_entries,
        "errors": errors,
    }


def verify_odm_sdsr_thermal_meta_closure(
    cam_root: Path,
    check_file_mode: bool = True,
) -> dict:
    """b000041 Track T4: Verify stock OS4.0.5.0 sdsr_version.txt, sdsr_params.json, and
    thermalConfig.json are staged as regular 0644 files inside cam_root with valid payloads."""
    stage_root = cam_root.resolve()
    errors: list[str] = []
    checked: list[dict] = []
    sdsr_version = ""

    for _part, _epath, rel, exp_mode in packer.CANONICAL_ODM_CAMERA_META_ASSETS:
        p = cam_root / rel
        if p.is_symlink():
            errors.append(f"symlink forbidden: {rel}")
            continue
        if not p.is_file():
            errors.append(f"missing required ODM camera meta asset: {rel}")
            continue
        if not p.resolve().is_relative_to(stage_root):
            errors.append(f"path escape blocked: {rel}")
            continue
        fmode = p.lstat().st_mode & 0o777
        if check_file_mode and fmode != exp_mode:
            errors.append(f"bad mode on {rel}: {oct(fmode)} != {oct(exp_mode)}")
        try:
            txt = p.read_text(encoding="utf-8", errors="strict")
            if rel.endswith("sdsr_version.txt"):
                sdsr_version = packer.validate_sdsr_version_text(txt)
            elif rel.endswith("thermalConfig.json"):
                packer.validate_thermal_config_text(txt)
            else:
                obj = json.loads(packer._strip_jsonc_comments(txt))
                if not isinstance(obj, dict) or not obj:
                    errors.append(f"invalid JSON object in {rel}")
        except Exception as exc:
            errors.append(f"parse error in {rel}: {exc}")
        checked.append({"relpath": rel, "size_bytes": p.stat().st_size, "mode": oct(fmode)})

    return {
        "pass": len(errors) == 0,
        "sdsr_version": sdsr_version,
        "checked_count": len(checked),
        "expected_count": len(packer.CANONICAL_ODM_CAMERA_META_ASSETS),
        "files": checked,
        "errors": errors,
    }


def verify_xr_tuning_consolidation_closure(
    cam_root: Path,
    odm_img: Path | None = None,
    sidecar_root: Path | None = None,
    *,
    expected_manifest: dict[str, str] | None = None,
    check_file_mode: bool = True,
    enforce_exact_total_bytes: bool = True,
) -> dict:
    """
    Wave C4 (Decision 3B): Verify all 6 canonical OS4.0.5.0 `xr_tuning/*.bin` assets
    exist as regular 0644 files under `cam_root/odm/etc/camera/xr_tuning/`, match
    SHA-256 against `odm.img` (or explicit manifest) and total 16,175,160 B (15.43 MiB),
    and that `sidecar_root/odm/etc/camera/xr_tuning/` contains zero residual `.bin` files.
    """
    stage_root = cam_root.resolve()
    xr_dir = cam_root / packer.XR_TUNING_STAGE_SUBDIR
    errors: list[str] = []
    anc = cam_root
    for part in Path(packer.XR_TUNING_STAGE_SUBDIR).parts:
        anc = anc / part
        if anc.is_symlink():
            return {
                "pass": False,
                "path": packer.XR_TUNING_STAGE_SUBDIR,
                "actual_count": 0,
                "errors": [f"symlink in xr_tuning path: {anc}"],
            }
    if not xr_dir.is_dir():
        return {
            "pass": False,
            "path": packer.XR_TUNING_STAGE_SUBDIR,
            "actual_count": 0,
            "errors": [f"missing directory: {packer.XR_TUNING_STAGE_SUBDIR}"],
        }
    if not xr_dir.resolve().is_relative_to(stage_root):
        return {
            "pass": False,
            "path": packer.XR_TUNING_STAGE_SUBDIR,
            "actual_count": 0,
            "errors": [f"path escape blocked: {xr_dir}"],
        }

    actual_files: dict[str, Path] = {}
    bad_entries: list[str] = []
    bad_modes: list[str] = []
    total_bytes = 0
    for p in sorted(xr_dir.iterdir(), key=lambda x: x.name):
        if p.is_symlink() or not p.is_file():
            bad_entries.append(p.name)
            continue
        if check_file_mode:
            mode = p.stat().st_mode & 0o777
            if mode != 0o644:
                bad_modes.append(f"{p.name}:{oct(mode)}")
        actual_files[p.name] = p
        total_bytes += p.stat().st_size

    if bad_entries:
        errors.append(f"non-regular/symlink xr_tuning entries: {bad_entries}")
    if bad_modes:
        errors.append(f"non-0644 xr_tuning modes: {bad_modes}")

    expected_names = set(packer.CANONICAL_6_XR_TUNING_BINS)
    missing = sorted(expected_names - set(actual_files))
    extra = sorted(set(actual_files) - expected_names)
    if missing:
        errors.append(f"missing canonical xr_tuning bins ({len(missing)}): {missing}")
    if extra:
        errors.append(f"unexpected extra xr_tuning entries ({len(extra)}): {extra}")

    expected_sha: dict[str, str] = {}
    source_desc = "canonical_names_only"
    if expected_manifest is not None:
        expected_sha = dict(expected_manifest)
        source_desc = "explicit_manifest"
    elif odm_img is not None and odm_img.is_file():
        source_desc = f"{odm_img.name}:{packer.XR_TUNING_ODM_SUBDIR}"
        for name in packer.CANONICAL_6_XR_TUNING_BINS:
            expected_sha[name] = _erofs_cat_sha256(odm_img, f"{packer.XR_TUNING_ODM_SUBDIR}/{name}")

    sha_mismatch: list[str] = []
    sha_matched = 0
    if expected_sha:
        for name in sorted(set(expected_sha) & set(actual_files)):
            got = packer.sha256_file(actual_files[name])
            if got != expected_sha[name]:
                sha_mismatch.append(f"{name}:got={got[:12]}!=exp={expected_sha[name][:12]}")
            else:
                sha_matched += 1
        if sha_mismatch:
            errors.append(f"xr_tuning SHA-256 mismatch ({len(sha_mismatch)}): {sha_mismatch}")
    else:
        sha_matched = len(actual_files)

    if enforce_exact_total_bytes and expected_manifest is None:
        if total_bytes != packer.EXPECTED_XR_TUNING_TOTAL_BYTES:
            errors.append(
                f"xr_tuning total bytes {total_bytes} != expected {packer.EXPECTED_XR_TUNING_TOTAL_BYTES}"
            )

    sidecar_residuals: list[str] = []
    if sidecar_root is not None and sidecar_root.is_dir():
        sc_xr = sidecar_root / packer.XR_TUNING_STAGE_SUBDIR
        if sc_xr.is_dir():
            for p in sorted(sc_xr.iterdir(), key=lambda x: x.name):
                if p.name.endswith(".bin") or p.is_file() or p.is_symlink():
                    sidecar_residuals.append(p.name)
        if sidecar_residuals:
            errors.append(
                f"sidecar still holds unpruned xr_tuning files ({len(sidecar_residuals)}): {sidecar_residuals}"
            )

    return {
        "pass": len(errors) == 0,
        "path": packer.XR_TUNING_STAGE_SUBDIR,
        "source": source_desc,
        "actual_count": len(actual_files),
        "expected_count": len(packer.CANONICAL_6_XR_TUNING_BINS),
        "total_bytes": total_bytes,
        "total_mib": round(total_bytes / 1048576, 2),
        "sha256_matched_count": sha_matched,
        "missing": missing,
        "extra": extra,
        "sha_mismatch": sha_mismatch,
        "bad_modes": bad_modes,
        "bad_entries": bad_entries,
        "sidecar_residuals": sidecar_residuals,
        "errors": errors,
    }


def verify_directory_closure(
    cam_root: Path,
    sidecar_root: Path | None,
    require_canonical_27: bool = True,
    require_core_79: bool = True,
    require_suite_15: bool = True,
    sidecar_init_c: Path | None = None,
    require_vendor_dlopen_mandatory: bool = True,
    os4_parts_dir: Path | None = None,
    os4_known_libs: dict[str, list[tuple[str, str, int]]] | None = None,
    enforce_dlopen_rodata_scan: bool = True,
    require_gcb_service: bool | None = None,
    require_mivi_a2_guards: bool | None = None,
    expected_aisfnr_manifest: dict[str, str] | None = None,
    check_aisfnr_modes: bool = True,
    require_sdsr_thermal_meta: bool | None = None,
    require_xr_tuning: bool | None = None,
    expected_xr_tuning_manifest: dict[str, str] | None = None,
) -> dict:
    sidecar_libs: set[str] = set()
    if sidecar_root is not None and sidecar_root.is_dir():
        for p in sidecar_root.rglob("*.so*"):
            rel = p.relative_to(sidecar_root).as_posix()
            if any(rel.startswith(sub + "/") for sub in packer.SIDECAR_CAMERA_SUBDIRS):
                continue
            if p.is_file() or p.is_symlink():
                sidecar_libs.add(p.name)

    audit = packer.scan_dir_elf_dt_needed_closure(cam_root, sidecar_libs)
    errors: list[str] = []

    if audit["missing_dt_needed_count"] != 0:
        errors.append(f"missing_dt_needed={audit['missing_dt_needed_count']}: {list(audit['missing_dt_needed'].keys())[:10]}")

    eff_os4_known = os4_known_libs if os4_known_libs is not None else _load_os4_known_libs(os4_parts_dir)
    ld_cfg_for_dl = (
        parse_sidecar_ld_config_from_source(sidecar_init_c)
        if (sidecar_init_c is not None and sidecar_init_c.is_file())
        else None
    )
    if enforce_dlopen_rodata_scan:
        dlopen_audit = packer.scan_dir_elf_dlopen_closure(
            cam_root,
            sidecar_libs,
            os4_known_libs=eff_os4_known,
            require_canonical_mandatory=require_vendor_dlopen_mandatory,
            sidecar_root=sidecar_root,
            vendor_link_sys_names=set(ld_cfg_for_dl["vendor_link_sys"]) if ld_cfg_for_dl else None,
        )
        audit["dlopen_closure_audit"] = dlopen_audit
        audit["missing_dlopen_count"] = dlopen_audit["missing_dlopen_count"]
        audit["missing_dlopen"] = dlopen_audit["missing_dlopen"]
        if dlopen_audit["missing_dlopen_count"] != 0:
            errors.append(
                f"missing_dlopen={dlopen_audit['missing_dlopen_count']}: "
                f"{list(dlopen_audit['missing_dlopen'].keys())[:10]}"
            )
    else:
        audit["missing_dlopen_count"] = 0
        audit["missing_dlopen"] = {}

    present_in_cam = {
        p.name
        for p in cam_root.rglob("*.so*")
        if p.is_file() or p.is_symlink()
    }
    if require_canonical_27:
        miss27 = [n for n in packer.CANONICAL_27_DT_NEEDED if n not in present_in_cam and n not in sidecar_libs]
        if miss27:
            errors.append(f"missing canonical 27 libs: {miss27}")

    if require_suite_15:
        suite_dir = cam_root / "odm/lib64/camera/suite"
        suite_cnt = len([p for p in suite_dir.glob("*.so")]) if suite_dir.is_dir() else 0
        if suite_cnt < 15:
            errors.append(f"suite count {suite_cnt} < 15")

    if require_core_79:
        plug_dir = cam_root / "odm/lib64/camera"
        sub_cnts = {}
        for sub in ("node", "plugins", "plugins/common", "zsl"):
            sd = plug_dir / sub
            sub_cnts[sub] = (
                len([p for p in sd.iterdir() if p.is_file() and not p.is_symlink() and p.name.endswith(".so")])
                if sd.is_dir()
                else 0
            )
        # node has 13 from supplement + 5 consolidated from sidecar = 18
        if sub_cnts["node"] < 13 or sub_cnts["plugins"] < 26 or sub_cnts["plugins/common"] < 27 or sub_cnts["zsl"] < 13:
            errors.append(f"MIVI core subdirs incomplete: {sub_cnts}")
        audit["mivi_subdir_counts"] = sub_cnts

    eff_require_gcb = require_core_79 if require_gcb_service is None else require_gcb_service
    if eff_require_gcb:
        gcb_bin = cam_root / "vendor/bin/hw/vendor.xring.graphics.gcb-service-default"
        gcb_xml = cam_root / "vendor/etc/vintf/manifest/gcb.xml"
        gcb_core = cam_root / "vendor/lib64/libgcbcore.so"
        gcb_ok = True
        if not (gcb_bin.is_file() and packer.is_elf_file(gcb_bin) and os.access(gcb_bin, os.X_OK)):
            errors.append("missing or non-executable GCB server: vendor/bin/hw/vendor.xring.graphics.gcb-service-default")
            gcb_ok = False
        if not gcb_xml.is_file():
            errors.append("missing GCB VINTF manifest: vendor/etc/vintf/manifest/gcb.xml")
            gcb_ok = False
        else:
            xml_txt = gcb_xml.read_text(encoding="utf-8", errors="replace")
            if "vendor.xring.graphics.gcb" not in xml_txt or "IGcb/default" not in xml_txt:
                errors.append("invalid GCB VINTF manifest content in vendor/etc/vintf/manifest/gcb.xml")
                gcb_ok = False
        if not (gcb_core.is_file() and packer.is_elf_file(gcb_core)):
            errors.append("missing GCB runtime core: vendor/lib64/libgcbcore.so")
            gcb_ok = False
        audit["gcb_service_closure"] = {
            "pass": gcb_ok,
            "gcb_bin_present": gcb_bin.is_file(),
            "gcb_xml_present": gcb_xml.is_file(),
            "libgcbcore_present": gcb_core.is_file(),
        }

    eff_require_a2_guards = require_core_79 if require_mivi_a2_guards is None else require_mivi_a2_guards
    if eff_require_a2_guards:
        rcam_ctrl = cam_root / "odm/etc/camera/RCamControlSettings.txt"
        rcam_ok = False
        rcam_err = ""
        if not rcam_ctrl.is_file() or rcam_ctrl.is_symlink():
            rcam_err = "missing or symlink odm/etc/camera/RCamControlSettings.txt"
        else:
            try:
                packer.validate_rcam_control_settings_text(
                    rcam_ctrl.read_text(encoding="utf-8", errors="replace"),
                    source_label=str(rcam_ctrl),
                    forbid_aisfnr_bypass=True,
                )
                rcam_ok = True
            except RuntimeError as exc:
                rcam_err = str(exc)
        if not rcam_ok:
            errors.append(f"rcam_control_settings_guard: {rcam_err}")
        audit["rcam_control_settings_guard"] = {
            "pass": rcam_ok,
            "path": "odm/etc/camera/RCamControlSettings.txt",
            "error": rcam_err,
        }

        ov_json = cam_root / "odm/etc/camera/xiaomi/overridesettings.json"
        ov_ok = False
        ov_err = ""
        if not ov_json.is_file() or ov_json.is_symlink():
            ov_err = "missing or symlink odm/etc/camera/xiaomi/overridesettings.json"
        else:
            try:
                ov_parsed = json.loads(packer._strip_jsonc_comments(ov_json.read_text(encoding="utf-8")))
                ov_errs = packer.validate_overridesettings_q4_guards(ov_parsed)
                if not ov_errs:
                    ov_ok = True
                else:
                    ov_err = "; ".join(ov_errs)
            except Exception as exc:
                ov_err = f"JSONC parse error: {exc}"
        if not ov_ok:
            errors.append(f"overridesettings_heic_guard: {ov_err}")
        audit["overridesettings_heic_guard"] = {
            "pass": ov_ok,
            "path": "odm/etc/camera/xiaomi/overridesettings.json",
            "error": ov_err,
        }

        # b000040 Q3: Verify zero com.xiaomi.plugin.yuv2jpeg nodes remain in MIVI pipeline JSONs
        # and stock com.xiaomi.plugin.swjpegencode.so is present when pipeline JSONs exist.
        xiaomi_dir = cam_root / "odm/etc/camera/xiaomi"
        swj_ok = True
        swj_err = ""
        swj_scanned = 0
        swj_yuv2jpeg_hits: list[str] = []
        swj_swjpeg_count = 0
        if xiaomi_dir.is_dir() and not xiaomi_dir.is_symlink():
            for jf in sorted(xiaomi_dir.glob("*.json"), key=lambda p: p.name):
                if jf.is_symlink() or not jf.is_file():
                    continue
                try:
                    jp = json.loads(packer._strip_jsonc_comments(jf.read_text(encoding="utf-8")))
                except Exception:
                    continue
                if not isinstance(jp, dict) or not isinstance(jp.get("NodesList"), dict):
                    continue
                nodes = jp["NodesList"].get("Node", [])
                if not isinstance(nodes, list):
                    continue
                swj_scanned += 1
                for n in nodes:
                    if not isinstance(n, dict):
                        continue
                    nn = n.get("NodeName")
                    if nn == "com.xiaomi.plugin.yuv2jpeg":
                        swj_yuv2jpeg_hits.append(f"{jf.name}:{n.get('NodeInstance')}")
                    elif nn == "com.xiaomi.plugin.swjpegencode":
                        swj_swjpeg_count += 1
            swj_so = cam_root / "odm/lib64/camera/plugins/com.xiaomi.plugin.swjpegencode.so"
            if swj_yuv2jpeg_hits:
                swj_ok = False
                swj_err = f"forbidden com.xiaomi.plugin.yuv2jpeg nodes remain: {swj_yuv2jpeg_hits[:8]}"
            elif swj_scanned > 0 and (swj_swjpeg_count == 0 or not swj_so.is_file() or swj_so.is_symlink()):
                swj_ok = False
                swj_err = (
                    f"swjpegencode closure incomplete: swjpeg_nodes={swj_swjpeg_count}, "
                    f"plugin_present={swj_so.is_file() and not swj_so.is_symlink()}"
                )
        if not swj_ok:
            errors.append(f"mivi_swjpeg_pipeline_guard: {swj_err}")
        audit["mivi_swjpeg_pipeline_guard"] = {
            "pass": swj_ok,
            "scanned_pipeline_jsons": swj_scanned,
            "swjpeg_node_count": swj_swjpeg_count,
            "residual_yuv2jpeg_nodes": swj_yuv2jpeg_hits,
            "error": swj_err,
        }

        vendor_img = (os4_parts_dir / "vendor.img") if os4_parts_dir is not None else None
        aisfnr_audit = verify_aisfnr_models_closure(
            cam_root,
            vendor_img=vendor_img,
            expected_manifest=expected_aisfnr_manifest,
            check_file_mode=check_aisfnr_modes,
        )
        audit["aisfnr_models_guard"] = aisfnr_audit
        if not aisfnr_audit["pass"]:
            errors.append(f"aisfnr_models_guard: {'; '.join(aisfnr_audit['errors'])}")

    eff_require_sdsr_meta = require_core_79 if require_sdsr_thermal_meta is None else require_sdsr_thermal_meta
    if eff_require_sdsr_meta:
        sdsr_meta_audit = verify_odm_sdsr_thermal_meta_closure(cam_root, check_file_mode=check_aisfnr_modes)
        audit["odm_sdsr_thermal_meta_guard"] = sdsr_meta_audit
        if not sdsr_meta_audit["pass"]:
            errors.append(f"odm_sdsr_thermal_meta_guard: {'; '.join(sdsr_meta_audit['errors'])}")

    eff_require_xr_tuning = require_core_79 if require_xr_tuning is None else require_xr_tuning
    if eff_require_xr_tuning:
        odm_img = (os4_parts_dir / "odm.img") if os4_parts_dir is not None else None
        xr_audit = verify_xr_tuning_consolidation_closure(
            cam_root,
            odm_img=odm_img,
            sidecar_root=sidecar_root,
            expected_manifest=expected_xr_tuning_manifest,
            check_file_mode=check_aisfnr_modes,
        )
        audit["xr_tuning_consolidation_guard"] = xr_audit
        if not xr_audit["pass"]:
            errors.append(f"xr_tuning_consolidation_guard: {'; '.join(xr_audit['errors'])}")

    if sidecar_init_c is not None and sidecar_init_c.is_file():
        ld_cfg = parse_sidecar_ld_config_from_source(sidecar_init_c)
        dlopen_vis_targets = set(packer.CANONICAL_VENDOR_DLOPEN_MANDATORY) if require_vendor_dlopen_mandatory else set()
        if eff_os4_known:
            dlopen_vis_targets |= {
                k for k, locs in eff_os4_known.items()
                if k not in packer.AUDITED_DLOPEN_NON_CAMERA_ALLOWLIST
                and any(p in ("odm", "vendor") for p, _, _ in locs)
            }
        ns_audit = verify_bionic_ld_config_visibility(
            cam_root, sidecar_root, ld_cfg, dlopen_targets_to_check=dlopen_vis_targets
        )
        audit["bionic_ld_config_audit"] = ns_audit
        if not ns_audit["pass"]:
            errors.append(
                f"bionic_ns_blocked={ns_audit['bionic_ns_blocked_count']}: "
                f"{list(ns_audit['bionic_ns_blocked'].keys())[:10]}"
            )
        sym_audit = verify_bionic_symbol_closure(cam_root, sidecar_root, ld_cfg)
        audit["bionic_symbol_audit"] = sym_audit
        if not sym_audit["pass"]:
            errors.append(
                f"bionic_symbol_unresolved={sym_audit['unresolved_strong_symbols_count']} "
                f"missing_linked={sym_audit['missing_linked_libs_count']}: "
                f"{list(sym_audit['unresolved_strong_symbols'].keys())[:5]}"
            )

    audit["gate_pass"] = len(errors) == 0
    audit["errors"] = errors
    return audit


def run_drop_one_lib_negative_test(
    cam_root: Path,
    sidecar_root: Path | None,
    scratch_dir: Path,
    target_lib_rel: str = "odm/lib64/libmiSAT.so",
) -> dict:
    """
    Negative test: clone only a small closed subset (or target plugin + target_lib_rel),
    remove `target_lib_rel`, and assert the gate catches missing_dt_needed >= 1 and
    reports the exact missing library name.
    """
    packer.guard_nvme_path(scratch_dir, "scratch_dir")
    neg_dir = scratch_dir / "neg_drop_one_lib"
    packer.safe_clean_dir(neg_dir)
    neg_dir.mkdir(parents=True, exist_ok=True)

    # Pick a plugin that depends on target_lib_rel (default: librcam.node.sat.so -> libmiSAT.so)
    target_lib = cam_root / target_lib_rel
    if not target_lib.is_file():
        raise RuntimeError(f"Negative test target lib not found: {target_lib}")
    target_name = target_lib.name

    # Build lightweight symlink mirror of cam_root WITHOUT target_lib_rel (zero big data copy!)
    for root, dirs, files in os.walk(cam_root, followlinks=False):
        rp = Path(root)
        rel = rp.relative_to(cam_root)
        out_d = neg_dir / rel
        out_d.mkdir(parents=True, exist_ok=True)
        for fn in files:
            sp = rp / fn
            frel = sp.relative_to(cam_root).as_posix()
            if frel == target_lib_rel:
                continue
            tp = out_d / fn
            if sp.is_symlink():
                os.symlink(os.readlink(sp), tp)
            else:
                # Hardlink when same filesystem, else copy for tiny files
                try:
                    os.link(sp, tp)
                except OSError:
                    shutil.copyfile(sp, tp)

    res = verify_directory_closure(
        neg_dir,
        sidecar_root,
        require_canonical_27=True,
        require_core_79=False,
        require_suite_15=False,
        require_vendor_dlopen_mandatory=False,
        enforce_dlopen_rodata_scan=False,
    )
    packer.safe_clean_dir(neg_dir)

    caught = (not res["gate_pass"]) and (target_name in res["missing_dt_needed"])
    return {
        "dropped_relpath": target_lib_rel,
        "dropped_soname": target_name,
        "gate_pass": res["gate_pass"],
        "missing_detected": sorted(res["missing_dt_needed"].keys()),
        "requirers": res["missing_dt_needed"].get(target_name, []),
        "negative_intercept_pass": caught,
    }


def run_drop_one_dlopen_lib_negative_test(
    cam_root: Path,
    sidecar_root: Path | None,
    scratch_dir: Path,
    target_lib_rel: str = "vendor/lib64/libcom.xiaomi.dsac.so",
    os4_known_libs: dict[str, list[tuple[str, str, int]]] | None = None,
) -> dict:
    """
    Negative test reproducing b000028-r2 live boot_dmesg[136.037s] SIGABRT:
    remove `vendor/lib64/libcom.xiaomi.dsac.so` from a hardlink mirror of cam_root
    and assert the dual closure gate rejects it and identifies the exact dlopen callers.
    """
    packer.guard_nvme_path(scratch_dir, "scratch_dir")
    neg_dir = scratch_dir / "neg_drop_one_dlopen_lib"
    packer.safe_clean_dir(neg_dir)
    neg_dir.mkdir(parents=True, exist_ok=True)

    target_lib = cam_root / target_lib_rel
    if not target_lib.is_file():
        raise RuntimeError(f"Negative dlopen test target lib not found: {target_lib}")
    target_name = target_lib.name

    for root, _dirs, files in os.walk(cam_root, followlinks=False):
        rp = Path(root)
        rel = rp.relative_to(cam_root)
        out_d = neg_dir / rel
        out_d.mkdir(parents=True, exist_ok=True)
        for fn in files:
            sp = rp / fn
            frel = sp.relative_to(cam_root).as_posix()
            if frel == target_lib_rel:
                continue
            tp = out_d / fn
            if sp.is_symlink():
                os.symlink(os.readlink(sp), tp)
            else:
                try:
                    os.link(sp, tp)
                except OSError:
                    shutil.copyfile(sp, tp)

    res = verify_directory_closure(
        neg_dir,
        sidecar_root,
        require_canonical_27=False,
        require_core_79=False,
        require_suite_15=False,
        require_vendor_dlopen_mandatory=True,
        os4_known_libs=os4_known_libs,
        enforce_dlopen_rodata_scan=True,
    )
    packer.safe_clean_dir(neg_dir)

    missing_dl = res.get("missing_dlopen", {})
    caught = (not res["gate_pass"]) and (target_name in missing_dl)
    return {
        "dropped_relpath": target_lib_rel,
        "dropped_soname": target_name,
        "gate_pass": res["gate_pass"],
        "missing_dt_needed_count": res["missing_dt_needed_count"],
        "missing_dlopen_detected": sorted(missing_dl.keys()),
        "requirers": missing_dl.get(target_name, []),
        "negative_intercept_pass": caught,
    }


def run_wrong_abs_path_dlopen_negative_test(
    cam_root: Path,
    sidecar_root: Path | None,
    scratch_dir: Path,
    sidecar_init_c: Path | None = None,
    os4_known_libs: dict[str, list[tuple[str, str, int]]] | None = None,
    src_rel: str = "odm/lib64/libmis_plugin_his.so",
    wrong_rel: str = "vendor/lib64/libmis_plugin_his.so",
) -> dict:
    """
    Negative test: relocate an explicit-absolute-path dlopen target from its required
    /odm/lib64/... location into /vendor/lib64/... (same basename, wrong absolute path!)
    and assert BOTH scan_dir_elf_dlopen_closure and verify_bionic_ld_config_visibility FAIL.
    """
    packer.guard_nvme_path(scratch_dir, "scratch_dir")
    neg_dir = scratch_dir / "neg_wrong_abs_path_dlopen"
    packer.safe_clean_dir(neg_dir)
    neg_dir.mkdir(parents=True, exist_ok=True)

    src_p = cam_root / src_rel
    if not src_p.is_file():
        raise RuntimeError(f"Negative wrong-abs-path target not found: {src_p}")

    for root, _dirs, files in os.walk(cam_root, followlinks=False):
        rp = Path(root)
        rel = rp.relative_to(cam_root)
        out_d = neg_dir / rel
        out_d.mkdir(parents=True, exist_ok=True)
        for fn in files:
            sp = rp / fn
            frel = sp.relative_to(cam_root).as_posix()
            if frel == src_rel:
                continue
            tp = out_d / fn
            if sp.is_symlink():
                os.symlink(os.readlink(sp), tp)
            else:
                try:
                    os.link(sp, tp)
                except OSError:
                    shutil.copyfile(sp, tp)

    wrong_dst = neg_dir / wrong_rel
    wrong_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src_p, wrong_dst)
    os.chmod(wrong_dst, 0o644)

    res = verify_directory_closure(
        neg_dir,
        sidecar_root,
        require_canonical_27=False,
        require_core_79=False,
        require_suite_15=False,
        sidecar_init_c=sidecar_init_c,
        require_vendor_dlopen_mandatory=True,
        os4_known_libs=os4_known_libs,
        enforce_dlopen_rodata_scan=True,
    )
    packer.safe_clean_dir(neg_dir)

    exp_abs_key = f"abs_path:/{src_rel}"
    exp_ns_key = f"dlopen_abs:/{src_rel}"
    dl_caught = exp_abs_key in res.get("missing_dlopen", {})
    ns_caught = (
        True
        if sidecar_init_c is None
        else (exp_ns_key in res.get("bionic_ld_config_audit", {}).get("bionic_ns_blocked", {}))
    )
    caught = (not res["gate_pass"]) and dl_caught and ns_caught
    return {
        "moved_from": f"/{src_rel}",
        "moved_to": f"/{wrong_rel}",
        "gate_pass": res["gate_pass"],
        "dlopen_abs_caught": dl_caught,
        "bionic_ns_abs_caught": ns_caught,
        "missing_dlopen_keys": sorted(res.get("missing_dlopen", {}).keys()),
        "bionic_ns_blocked_keys": sorted(res.get("bionic_ld_config_audit", {}).get("bionic_ns_blocked", {}).keys()),
        "negative_intercept_pass": caught,
    }


def run_super_overbudget_negative_test(baseline_cam_bytes: int) -> dict:
    # Inject a fake +1.80 GiB camera EROFS delta (~1.42 GiB net headroom < 1.50 GiB / 1536.0 MiB threshold)
    fake_oversize = baseline_cam_bytes + int(1.80 * (1024 ** 3))
    budget = packer.compute_super_headroom(
        baseline_cam_erofs_bytes=baseline_cam_bytes,
        new_cam_erofs_bytes=fake_oversize,
    )
    caught = budget["super_headroom_gate"] == "FAIL"
    return {
        "injected_bytes": fake_oversize,
        "projected_headroom_gib": budget["net_headroom_after_64m_gib"],
        "super_headroom_gate": budget["super_headroom_gate"],
        "negative_intercept_pass": caught,
    }


def run_aisfnr_bypass_leftover_negative_test(
    cam_root: Path,
    sidecar_root: Path | None,
    scratch_dir: Path,
) -> dict:
    """Negative test: inject active AISFNRWorkingModeSelection=2 into RCamControlSettings.txt
    and assert verify_directory_closure rejects it."""
    packer.guard_nvme_path(scratch_dir, "scratch_dir")
    neg_dir = scratch_dir / "neg_aisfnr_bypass_leftover"
    packer.safe_clean_dir(neg_dir)
    neg_dir.mkdir(parents=True, exist_ok=True)
    target_rel = "odm/etc/camera/RCamControlSettings.txt"
    for root, _dirs, files in os.walk(cam_root, followlinks=False):
        rp = Path(root)
        rel = rp.relative_to(cam_root)
        out_d = neg_dir / rel
        out_d.mkdir(parents=True, exist_ok=True)
        for fn in files:
            sp = rp / fn
            frel = sp.relative_to(cam_root).as_posix()
            tp = out_d / fn
            if frel == target_rel:
                txt = sp.read_text(encoding="utf-8", errors="replace")
                tp.write_text(txt + "\nAISFNRWorkingModeSelection=2\n", encoding="utf-8")
                os.chmod(tp, 0o644)
                continue
            if sp.is_symlink():
                os.symlink(os.readlink(sp), tp)
            else:
                try:
                    os.link(sp, tp)
                except OSError:
                    shutil.copyfile(sp, tp)

    res = verify_directory_closure(
        neg_dir,
        sidecar_root,
        require_canonical_27=False,
        require_core_79=False,
        require_suite_15=False,
        require_vendor_dlopen_mandatory=False,
        enforce_dlopen_rodata_scan=False,
        require_gcb_service=False,
        require_mivi_a2_guards=True,
    )
    packer.safe_clean_dir(neg_dir)
    caught = (not res["gate_pass"]) and (not res.get("rcam_control_settings_guard", {}).get("pass", True))
    return {
        "injected": "AISFNRWorkingModeSelection=2",
        "gate_pass": res["gate_pass"],
        "rcam_guard_error": res.get("rcam_control_settings_guard", {}).get("error", ""),
        "negative_intercept_pass": caught,
    }


def run_missing_aisfnr_model_negative_test(
    cam_root: Path,
    sidecar_root: Path | None,
    scratch_dir: Path,
    os4_parts_dir: Path | None = None,
    drop_name: str = "unb.bin",
) -> dict:
    """Negative test: drop one AISFNR model/binary and assert verify_directory_closure rejects it."""
    packer.guard_nvme_path(scratch_dir, "scratch_dir")
    neg_dir = scratch_dir / "neg_missing_aisfnr_model"
    packer.safe_clean_dir(neg_dir)
    neg_dir.mkdir(parents=True, exist_ok=True)
    drop_rel = f"{packer.AISFNR_STAGE_SUBDIR}/{drop_name}"
    for root, _dirs, files in os.walk(cam_root, followlinks=False):
        rp = Path(root)
        rel = rp.relative_to(cam_root)
        out_d = neg_dir / rel
        out_d.mkdir(parents=True, exist_ok=True)
        for fn in files:
            sp = rp / fn
            frel = sp.relative_to(cam_root).as_posix()
            if frel == drop_rel:
                continue
            tp = out_d / fn
            if sp.is_symlink():
                os.symlink(os.readlink(sp), tp)
            else:
                try:
                    os.link(sp, tp)
                except OSError:
                    shutil.copyfile(sp, tp)

    res = verify_directory_closure(
        neg_dir,
        sidecar_root,
        require_canonical_27=False,
        require_core_79=False,
        require_suite_15=False,
        require_vendor_dlopen_mandatory=False,
        os4_parts_dir=os4_parts_dir,
        enforce_dlopen_rodata_scan=False,
        require_gcb_service=False,
        require_mivi_a2_guards=True,
    )
    packer.safe_clean_dir(neg_dir)
    aisfnr_g = res.get("aisfnr_models_guard", {})
    caught = (not res["gate_pass"]) and (not aisfnr_g.get("pass", True))
    return {
        "dropped_relpath": drop_rel,
        "gate_pass": res["gate_pass"],
        "aisfnr_guard_errors": aisfnr_g.get("errors", []),
        "negative_intercept_pass": caught,
    }


def run_yuv2jpeg_leftover_negative_test(
    cam_root: Path,
    sidecar_root: Path | None,
    scratch_dir: Path,
) -> dict:
    """Negative test (b000040 Q3): Re-introduce a com.xiaomi.plugin.yuv2jpeg node into
    satsnapshot.json and verify mivi_swjpeg_pipeline_guard rejects the tree."""
    neg_dir = scratch_dir / "neg_yuv2jpeg_leftover"
    packer.safe_clean_dir(neg_dir)
    neg_dir.mkdir(parents=True, exist_ok=True)
    for rel in (
        "odm/etc/camera/RCamControlSettings.txt",
        "odm/etc/camera/xiaomi/overridesettings.json",
        "odm/etc/camera/xiaomi/satsnapshot.json",
        "odm/lib64/camera/plugins/com.xiaomi.plugin.swjpegencode.so",
    ):
        sp = cam_root / rel
        if sp.is_file():
            dp = neg_dir / rel
            dp.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(sp, dp)
    sat_p = neg_dir / "odm/etc/camera/xiaomi/satsnapshot.json"
    if sat_p.is_file():
        sat_txt = sat_p.read_text(encoding="utf-8")
        sat_p.write_text(
            sat_txt.replace('"com.xiaomi.plugin.swjpegencode"', '"com.xiaomi.plugin.yuv2jpeg"', 1),
            encoding="utf-8",
        )
    else:
        sat_p.parent.mkdir(parents=True, exist_ok=True)
        sat_p.write_text(
            '{"NodesList":{"Node":[{"NodeName":"com.xiaomi.plugin.yuv2jpeg","NodeInstance":"jpegInstance"}]}}\n',
            encoding="utf-8",
        )

    res = verify_directory_closure(
        neg_dir,
        sidecar_root,
        require_canonical_27=False,
        require_core_79=False,
        require_suite_15=False,
        require_vendor_dlopen_mandatory=False,
        enforce_dlopen_rodata_scan=False,
        require_gcb_service=False,
        require_mivi_a2_guards=True,
    )
    packer.safe_clean_dir(neg_dir)
    swj_g = res.get("mivi_swjpeg_pipeline_guard", {})
    caught = (not res["gate_pass"]) and (not swj_g.get("pass", True))
    return {
        "gate_pass": res["gate_pass"],
        "swjpeg_guard_error": swj_g.get("error", ""),
        "negative_intercept_pass": caught,
    }


def run_raw_sr_enabled_negative_test(
    cam_root: Path,
    sidecar_root: Path | None,
    scratch_dir: Path,
) -> dict:
    """Negative test (b000040 R4): Flip FeatureSR.SupportRawSr to false in
    overridesettings.json and verify overridesettings_heic_guard rejects accidental disable."""
    neg_dir = scratch_dir / "neg_raw_sr_disabled"
    packer.safe_clean_dir(neg_dir)
    neg_dir.mkdir(parents=True, exist_ok=True)
    for rel in (
        "odm/etc/camera/RCamControlSettings.txt",
        "odm/etc/camera/xiaomi/overridesettings.json",
    ):
        sp = cam_root / rel
        if sp.is_file():
            dp = neg_dir / rel
            dp.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(sp, dp)
    ov_p = neg_dir / "odm/etc/camera/xiaomi/overridesettings.json"
    if ov_p.is_file():
        ov_txt = ov_p.read_text(encoding="utf-8")
        ov_p.write_text(
            ov_txt.replace('"SupportRawSr": true', '"SupportRawSr": false', 1),
            encoding="utf-8",
        )
    else:
        ov_p.parent.mkdir(parents=True, exist_ok=True)
        ov_p.write_text(
            '{"halHeicSupported": false, "FeatureList": {"FeatureSR": {"SupportRawSr": false}}}\n',
            encoding="utf-8",
        )

    res = verify_directory_closure(
        neg_dir,
        sidecar_root,
        require_canonical_27=False,
        require_core_79=False,
        require_suite_15=False,
        require_vendor_dlopen_mandatory=False,
        enforce_dlopen_rodata_scan=False,
        require_gcb_service=False,
        require_mivi_a2_guards=True,
    )
    packer.safe_clean_dir(neg_dir)
    ov_g = res.get("overridesettings_heic_guard", {})
    caught = (not res["gate_pass"]) and (not ov_g.get("pass", True))
    return {
        "gate_pass": res["gate_pass"],
        "overridesettings_guard_error": ov_g.get("error", ""),
        "negative_intercept_pass": caught,
    }


def run_missing_sdsr_version_negative_test(
    cam_root: Path,
    sidecar_root: Path | None,
    scratch_dir: Path,
) -> dict:
    """Negative test (b000041 Track T4): Drop odm/etc/camera/sdsr_version.txt and assert
    odm_sdsr_thermal_meta_guard rejects the tree."""
    packer.guard_nvme_path(scratch_dir, "scratch_dir")
    neg_dir = scratch_dir / "neg_missing_sdsr_version"
    packer.safe_clean_dir(neg_dir)
    neg_dir.mkdir(parents=True, exist_ok=True)
    for _part, _epath, rel, mode in packer.CANONICAL_ODM_CAMERA_META_ASSETS:
        if rel.endswith("sdsr_version.txt"):
            continue
        sp = cam_root / rel
        if sp.is_file():
            dp = neg_dir / rel
            dp.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(sp, dp)
            os.chmod(dp, mode)

    res = verify_directory_closure(
        neg_dir,
        sidecar_root,
        require_canonical_27=False,
        require_core_79=False,
        require_suite_15=False,
        require_vendor_dlopen_mandatory=False,
        enforce_dlopen_rodata_scan=False,
        require_gcb_service=False,
        require_mivi_a2_guards=False,
        require_sdsr_thermal_meta=True,
    )
    packer.safe_clean_dir(neg_dir)
    sg = res.get("odm_sdsr_thermal_meta_guard", {})
    caught = (not res["gate_pass"]) and (not sg.get("pass", True))
    return {
        "dropped_relpath": "odm/etc/camera/sdsr_version.txt",
        "gate_pass": res["gate_pass"],
        "sdsr_guard_errors": sg.get("errors", []),
        "negative_intercept_pass": caught,
    }


def run_missing_xr_tuning_bin_negative_test(
    cam_root: Path,
    sidecar_root: Path | None,
    scratch_dir: Path,
    os4_parts_dir: Path | None = None,
    drop_name: str = "xr_dijun_ofilm_ovx9100_wide.bin",
    expected_xr_tuning_manifest: dict[str, str] | None = None,
) -> dict:
    """Negative test (Wave C4 Decision 3B): Drop one canonical xr_tuning/*.bin and assert
    xr_tuning_consolidation_guard rejects the tree."""
    packer.guard_nvme_path(scratch_dir, "scratch_dir")
    neg_dir = scratch_dir / "neg_missing_xr_tuning_bin"
    packer.safe_clean_dir(neg_dir)
    neg_dir.mkdir(parents=True, exist_ok=True)
    for name in packer.CANONICAL_6_XR_TUNING_BINS:
        if name == drop_name:
            continue
        rel = f"{packer.XR_TUNING_STAGE_SUBDIR}/{name}"
        sp = cam_root / rel
        if sp.is_file():
            dp = neg_dir / rel
            dp.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(sp, dp)
            os.chmod(dp, 0o644)

    res = verify_directory_closure(
        neg_dir,
        sidecar_root,
        require_canonical_27=False,
        require_core_79=False,
        require_suite_15=False,
        require_vendor_dlopen_mandatory=False,
        os4_parts_dir=os4_parts_dir,
        enforce_dlopen_rodata_scan=False,
        require_gcb_service=False,
        require_mivi_a2_guards=False,
        require_sdsr_thermal_meta=False,
        require_xr_tuning=True,
        expected_xr_tuning_manifest=expected_xr_tuning_manifest,
    )
    packer.safe_clean_dir(neg_dir)
    xg = res.get("xr_tuning_consolidation_guard", {})
    caught = (not res["gate_pass"]) and (not xg.get("pass", True)) and (drop_name in xg.get("missing", []))
    return {
        "dropped_relpath": f"{packer.XR_TUNING_STAGE_SUBDIR}/{drop_name}",
        "gate_pass": res["gate_pass"],
        "xr_guard_errors": xg.get("errors", []),
        "negative_intercept_pass": caught,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify CAM-S1 recursive DT_NEEDED closure + negative tests")
    ap.add_argument("--cam-root", type=Path, required=True)
    ap.add_argument("--sidecar-root", type=Path, default=None)
    ap.add_argument("--cam-erofs", type=Path, default=None)
    ap.add_argument("--baseline-cam-bytes", type=int, default=197_828_608)
    ap.add_argument("--scratch", type=Path, default=Path.home() / ".cache/paeonia-tmp/r8_r10_cam_s1/gate_scratch")
    ap.add_argument(
        "--sidecar-init-c",
        type=Path,
        default=SCRIPT_DIR.parents[2] / "bsp/sidecar-init/dijun_sidecar_init.c",
    )
    ap.add_argument(
        "--os4-parts-dir",
        type=Path,
        default=None,
        help="Optional OS4.0.5.0 partition image directory for full donor dlopen & AISFNR SHA-256 cross-check",
    )
    ap.add_argument("--out-json", type=Path, default=None)
    ap.add_argument("--run-negative", action="store_true")
    args = ap.parse_args()

    os4_known = _load_os4_known_libs(args.os4_parts_dir)
    pos = verify_directory_closure(
        args.cam_root,
        args.sidecar_root,
        sidecar_init_c=args.sidecar_init_c if args.sidecar_init_c.is_file() else None,
        os4_parts_dir=args.os4_parts_dir,
        os4_known_libs=os4_known,
    )
    report: dict = {"positive_closure": pos}

    if args.cam_erofs is not None:
        cam_sz = args.cam_erofs.stat().st_size
        budget = packer.compute_super_headroom(
            baseline_cam_erofs_bytes=args.baseline_cam_bytes,
            new_cam_erofs_bytes=cam_sz,
        )
        report["super_budget"] = budget
        if cam_sz > packer.MAX_CAM_MIVI_EROFS_BYTES:
            pos["gate_pass"] = False
            pos["errors"].append(
                f"camera MIVI EROFS exceeds cap: {cam_sz} > {packer.MAX_CAM_MIVI_EROFS_BYTES}"
            )
        if budget["super_headroom_gate"] != "PASS":
            pos["gate_pass"] = False
            pos["errors"].append(
                f"super headroom FAIL: {budget['net_headroom_after_64m_gib']} GiB < "
                f"{packer.MIN_SUPER_HEADROOM_GIB:.2f} GiB"
            )
        b38_proj = budget["b000038_actual_super_projection"]
        if b38_proj["headroom_gate_1_4gib"] != "PASS":
            pos["gate_pass"] = False
            pos["errors"].append(
                f"b000038 projected headroom FAIL: {b38_proj['gate_v5_headroom_gib']} GiB < "
                f"{packer.MIN_B000038_PROJECTED_HEADROOM_GIB:.2f} GiB"
            )

    neg_ok = True
    if args.run_negative:
        neg_lib = run_drop_one_lib_negative_test(args.cam_root, args.sidecar_root, args.scratch)
        neg_dl = run_drop_one_dlopen_lib_negative_test(
            args.cam_root, args.sidecar_root, args.scratch, os4_known_libs=os4_known
        )
        neg_abs = run_wrong_abs_path_dlopen_negative_test(
            args.cam_root,
            args.sidecar_root,
            args.scratch,
            sidecar_init_c=args.sidecar_init_c if args.sidecar_init_c.is_file() else None,
            os4_known_libs=os4_known,
        )
        neg_sup = run_super_overbudget_negative_test(args.baseline_cam_bytes)
        neg_bypass = run_aisfnr_bypass_leftover_negative_test(args.cam_root, args.sidecar_root, args.scratch)
        neg_aisfnr = run_missing_aisfnr_model_negative_test(
            args.cam_root, args.sidecar_root, args.scratch, os4_parts_dir=args.os4_parts_dir
        )
        neg_yuv2jpeg = run_yuv2jpeg_leftover_negative_test(args.cam_root, args.sidecar_root, args.scratch)
        neg_raw_sr = run_raw_sr_enabled_negative_test(args.cam_root, args.sidecar_root, args.scratch)
        neg_sdsr = run_missing_sdsr_version_negative_test(args.cam_root, args.sidecar_root, args.scratch)
        neg_xr = run_missing_xr_tuning_bin_negative_test(
            args.cam_root, args.sidecar_root, args.scratch, os4_parts_dir=args.os4_parts_dir
        )
        report["negative_drop_one_lib"] = neg_lib
        report["negative_drop_one_dlopen_lib"] = neg_dl
        report["negative_wrong_abs_path_dlopen"] = neg_abs
        report["negative_super_overbudget"] = neg_sup
        report["negative_aisfnr_bypass_leftover"] = neg_bypass
        report["negative_missing_aisfnr_model"] = neg_aisfnr
        report["negative_yuv2jpeg_leftover"] = neg_yuv2jpeg
        report["negative_raw_sr_enabled"] = neg_raw_sr
        report["negative_missing_sdsr_version"] = neg_sdsr
        report["negative_missing_xr_tuning_bin"] = neg_xr
        neg_ok = bool(
            neg_lib["negative_intercept_pass"]
            and neg_dl["negative_intercept_pass"]
            and neg_abs["negative_intercept_pass"]
            and neg_sup["negative_intercept_pass"]
            and neg_bypass["negative_intercept_pass"]
            and neg_aisfnr["negative_intercept_pass"]
            and neg_yuv2jpeg["negative_intercept_pass"]
            and neg_raw_sr["negative_intercept_pass"]
            and neg_sdsr["negative_intercept_pass"]
            and neg_xr["negative_intercept_pass"]
        )

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    ok = bool(pos["gate_pass"] and neg_ok)
    print(
        f"CAM_S1_CLOSURE_GATE={'PASS' if ok else 'FAIL'} "
        f"elfs={pos['elf_count']} missing_dt={pos['missing_dt_needed_count']} "
        f"missing_dlopen={pos.get('missing_dlopen_count', 0)} "
        f"neg_tests={'PASS' if neg_ok else 'FAIL'}"
    )
    if not ok:
        print(json.dumps(report, indent=2), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
