#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
R2-Track5 WeChat (com.tencent.wechat) Sandbox & Multi-Process Gate Test Suite.

Verifies:
  1. JSON syntax & schema integrity of appdata-sandbox.json (and optional isolated JSON).
  2. Simulation of libappspawn_sandbox.z.so SetCommonAppSandboxProperty_ (0x34778) execution order:
       DoSandboxFileCommonBind (0x34794) -> DoSandboxFileCommonSymlink (0x348b4) -> DoSandboxFileCommonFlagsPointHandle (0x34854)
     proving that:
       - app-base does NOT whole-mount RO /system/app (so /system/app remains writable tmpfs
         for normal_hap while PREINSTALLED_HAP keeps whole /system/app in flags-point)
       - /system/app/com.ohos.nweb/NWeb.hap and /system/app/NWeb/NWeb.hap symlinks are created
         on tmpfs with zero EROFS conflict and resolve to
         /system/app/ArkWebCoreLegacy/ArkWebCoreLegacy.hap (icudt74l, byte-identical to WeChat/QQ)
       - Note: libappspawn_sandbox.z.so does NOT implement 'mount-files', and DoAppSandboxMountOnce
         only creates regular files for 3 hardcoded strstr paths (hosts/profile/sudoers), so
         symbol-links (MakeDirRec(..., 0711, 0) + symlink) is the sole valid zero-BMS-dup mechanism.
       - libxwebcore.so 4-path probe loop hits path #1 and #2 cleanly
       - /system/app/ArkWebCore (icudt77l) bind mount remains intact for stock Huawei Browser
  3. Offline system_b.img EROFS verification (when --system-img is given):
       - /system/app/ArkWebCoreLegacy/ArkWebCoreLegacy.hap exists and its ZIP directory contains
         resources/rawfile/icudtl.dat matching exact icudt74l size (10,467,680 B) and SHA-256
       - All /system/lib64/*web*.so libraries have 0 references to NWeb.hap (Huawei Browser unaffected)
       - BMS /system/etc/app/install_list.json and /system/app have zero duplicate NWeb HAPs
       - SELinux /system/etc/selinux/system_common.cil allows appspawn/nwebspawn/nativespawn
         to create tmpfs:lnk_file, domain to read tmpfs:lnk_file, and normal_hap/isolated_render/
         isolated_gpu to open/read/map system_file:file
  4. Optional multi-process parameter & allowlist validation (--appfwk-para, --allow-json).
"""
import argparse
import hashlib
import io
import json
import os
import pathlib
import posixpath
import shutil
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True

XWEBCORE_PROBE_PATHS = [
    "/system/app/com.ohos.nweb/NWeb.hap",
    "/system/app/NWeb/NWeb.hap",
    "/module_update/ArkWebCore/app/com.ohos.nweb/NWeb.hap",
    "/module_update/ArkWebCore/app/com.huawei.hmos.arkwebcore/ArwWebCore.hap",
]

TARGET_HAP = "/system/app/ArkWebCoreLegacy/ArkWebCoreLegacy.hap"
STOCK_BROWSER_HAP = "/system/app/ArkWebCore/ArkWebCore.hap"
EXPECTED_ICUDT74L_SIZE = 10_467_680
EXPECTED_ICUDT74L_SHA256 = "5070de99fbd8a48378543511fb7a072f85bf36f94b4f4e1d420d54be1435d6f1"


def load_json_no_dups(path: pathlib.Path) -> dict:
    def _hook(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise AssertionError(f"[{path.name}] duplicate JSON key detected: {k!r}")
            out[k] = v
        return out

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_hook)


def assert_tree_nweb_hygiene(obj: object, label: str, expected_nweb_links: int) -> None:
    """Recursively verify zero unsupported mount-files keys and all NWeb.hap targets use icudt74l."""
    nweb_count = 0

    def walk(node: object, path: str) -> None:
        nonlocal nweb_count
        if isinstance(node, dict):
            assert "mount-files" not in node, (
                f"[{label}] unsupported 'mount-files' key at {path} "
                f"(silently ignored by OHOS 7.0 libappspawn_sandbox.z.so!)"
            )
            if "link-name" in node and "target-name" in node:
                ln = posixpath.normpath(str(node["link-name"]))
                tn = posixpath.normpath(str(node["target-name"]))
                if ln in XWEBCORE_PROBE_PATHS or ln.endswith("/NWeb.hap"):
                    assert tn == TARGET_HAP, (
                        f"[{label}] stale NWeb.hap target at {path}: {ln} -> {tn} "
                        f"(must be {TARGET_HAP}, NOT icudt77l {STOCK_BROWSER_HAP})"
                    )
                    assert node.get("check-action-status") == "false", (
                        f"[{label}] check-action-status must be 'false' at {path}"
                    )
                    nweb_count += 1
            for k, v in node.items():
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                walk(item, f"{path}[{idx}]")

    walk(obj, "$")
    assert nweb_count == expected_nweb_links, (
        f"[{label}] expected exactly {expected_nweb_links} NWeb.hap symlink entries, found {nweb_count}"
    )


def check_no_ro_parent_conflict(mount_paths: list[dict], link_name: str, label: str) -> None:
    """Ensure no whole-directory bind-mount covers an ancestor of link_name on an existing host dir."""
    norm_link = posixpath.normpath(link_name)
    for mp in mount_paths:
        sp = posixpath.normpath(mp.get("sandbox-path", ""))
        if not sp or sp == "/":
            continue
        # Only a bind-mount strictly above the symlink target directory would turn the parent RO.
        if norm_link == sp or norm_link.startswith(sp + "/"):
            # An exact directory mount on /system/app/NWeb whose host src doesn't exist is skipped
            # by appspawn, whereas mounting /system/app WOULD turn /system/app RO!
            if sp in ("/system", "/system/app", "/module_update"):
                raise AssertionError(
                    f"[{label}] RO bind-mount conflict: mount-path '{sp}' shadows symlink '{norm_link}' "
                    f"(DoSandboxFileCommonBind runs before DoSandboxFileCommonSymlink -> EROFS!)"
                )


def simulate_sandbox_probe(section_obj: dict, label: str, tmp_base: pathlib.Path) -> list[str]:
    """Simulate appspawn bind-mount + symlink creation in an isolated temp root and probe XWebCore paths."""
    mps = section_obj.get("mount-paths", [])
    sls = section_obj.get("symbol-links", [])
    assert isinstance(mps, list), f"[{label}] mount-paths must be a list"
    assert isinstance(sls, list), f"[{label}] symbol-links must be a list"

    # Must mount BOTH /system/app/ArkWebCoreLegacy (symlink target, icudt74l)
    # and /system/app/ArkWebCore (stock icudt77l retained for Huawei Browser zero regression)
    has_legacy_mount = any(
        posixpath.normpath(m.get("sandbox-path", "")) == "/system/app/ArkWebCoreLegacy"
        and posixpath.normpath(m.get("src-path", "")) == "/system/app/ArkWebCoreLegacy"
        for m in mps
    )
    assert has_legacy_mount, f"[{label}] missing /system/app/ArkWebCoreLegacy bind mount"
    has_arkweb_mount = any(
        posixpath.normpath(m.get("sandbox-path", "")) == "/system/app/ArkWebCore"
        and posixpath.normpath(m.get("src-path", "")) == "/system/app/ArkWebCore"
        for m in mps
    )
    assert has_arkweb_mount, f"[{label}] missing /system/app/ArkWebCore bind mount (Huawei Browser regression)"

    # Validate symlink schema and check RO parent conflict
    found_nweb_links = []
    for sl in sls:
        assert "target-name" in sl and "link-name" in sl, f"[{label}] malformed symlink entry: {sl}"
        ln = posixpath.normpath(sl["link-name"])
        tn = posixpath.normpath(sl["target-name"])
        if ln in XWEBCORE_PROBE_PATHS:
            check_no_ro_parent_conflict(mps, ln, label)
            assert tn == TARGET_HAP, f"[{label}] unexpected target-name for {ln}: {tn}"
            assert sl.get("check-action-status") == "false", (
                f"[{label}] check-action-status must be 'false' for non-fatal PREINSTALLED_HAP compat"
            )
            found_nweb_links.append(ln)

    assert len(found_nweb_links) >= 2, (
        f"[{label}] expected >=2 XWebCore compat symlinks, got {found_nweb_links}"
    )

    # Materialize simulated tmpfs sandbox root and verify symlink resolution
    sb_root = tmp_base / f"sb_{label.replace('.', '_').replace('/', '_')}"
    sb_root.mkdir(parents=True, exist_ok=True)
    # Create simulated bound target HAP inside sandbox
    hap_real = sb_root / TARGET_HAP.lstrip("/")
    hap_real.parent.mkdir(parents=True, exist_ok=True)
    hap_real.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

    for sl in sls:
        ln = posixpath.normpath(sl["link-name"])
        tn = posixpath.normpath(sl["target-name"])
        if ln not in XWEBCORE_PROBE_PATHS:
            continue
        link_host = sb_root / ln.lstrip("/")
        link_host.parent.mkdir(parents=True, exist_ok=True)
        if link_host.is_symlink() or link_host.exists():
            link_host.unlink()
        # Store exact in-sandbox absolute symlink target as appspawn does
        os.symlink(tn, link_host)

    hits = []
    for probe in XWEBCORE_PROBE_PATHS:
        p = sb_root / probe.lstrip("/")
        if p.is_symlink():
            target = os.readlink(p)
            assert target == TARGET_HAP, f"[{label}] symlink {probe} points to {target}, want {TARGET_HAP}"
            resolved = sb_root / target.lstrip("/")
            assert resolved.is_file() and os.access(resolved, os.R_OK), (
                f"[{label}] resolved target {resolved} unreadable"
            )
            hits.append(probe)

    assert XWEBCORE_PROBE_PATHS[0] in hits and XWEBCORE_PROBE_PATHS[1] in hits, (
        f"[{label}] libxwebcore.so paths #1/#2 not hit: {hits}"
    )
    return hits


def verify_system_img(system_img: pathlib.Path, dump_erofs: pathlib.Path, tmp_base: pathlib.Path) -> None:
    def erofs_cat(path: str) -> bytes:
        r = subprocess.run([str(dump_erofs), "--cat", f"--path={path}", str(system_img)],
                           capture_output=True, check=True)
        return r.stdout

    def erofs_ls(path: str) -> str:
        r = subprocess.run([str(dump_erofs), "--ls", f"--path={path}", str(system_img)],
                           capture_output=True, text=True, check=True)
        return r.stdout

    # 1. Verify /system/app has ArkWebCore + ArkWebCoreLegacy and ZERO duplicate NWeb / com.ohos.nweb entries
    sys_app_ls = erofs_ls("/system/app")
    entries = []
    for ln in sys_app_ls.splitlines():
        parts = ln.split()
        if len(parts) >= 3 and parts[0].isdigit() and parts[2] not in (".", ".."):
            entries.append(parts[2])
    assert "ArkWebCore" in entries, "/system/app/ArkWebCore missing in system_b.img"
    assert "ArkWebCoreLegacy" in entries, "/system/app/ArkWebCoreLegacy missing in system_b.img"
    assert "NWeb" not in entries and "com.ohos.nweb" not in entries, (
        f"BMS duplicate risk: NWeb/com.ohos.nweb found directly under /system/app: {entries}"
    )

    # 2. Verify BMS install_list.json has exactly one ArkWebCore, one ArkWebCoreLegacy, and zero NWeb duplicates
    install_list = json.loads(erofs_cat("/system/etc/app/install_list.json").decode("utf-8"))
    app_dirs = [item.get("app_dir", "") for item in install_list.get("install_list", [])]
    assert app_dirs.count("/system/app/ArkWebCore") == 1, "install_list.json must have 1 ArkWebCore"
    assert app_dirs.count("/system/app/ArkWebCoreLegacy") == 1, "install_list.json must have 1 ArkWebCoreLegacy"
    assert "/system/app/NWeb" not in app_dirs and "/system/app/com.ohos.nweb" not in app_dirs, (
        "install_list.json must NOT list duplicate NWeb entries"
    )

    # 2b. Verify /system/app/ArkWebCoreLegacy directory & HAP permissions are world-readable
    dir_stat = subprocess.run([str(dump_erofs), "--path=/system/app/ArkWebCoreLegacy", str(system_img)],
                              capture_output=True, text=True, check=True).stdout
    hap_stat = subprocess.run([str(dump_erofs), f"--path={TARGET_HAP}", str(system_img)],
                              capture_output=True, text=True, check=True).stdout
    assert "0755/rwxr-xr-x" in dir_stat, f"ArkWebCoreLegacy dir mode not 0755: {dir_stat}"
    assert "0644/rw-r--r--" in hap_stat, f"ArkWebCoreLegacy.hap mode not 0644: {hap_stat}"

    # 3. Verify /system/app/ArkWebCoreLegacy/ArkWebCoreLegacy.hap contains exact icudt74l icudtl.dat
    #    Parse strictly in-memory via io.BytesIO (ZERO large file writes to /tmp or /dev/shm!)
    hap_bytes = erofs_cat(TARGET_HAP)
    assert len(hap_bytes) > 10_000_000, f"ArkWebCoreLegacy.hap unexpectedly small: {len(hap_bytes)}"
    with zipfile.ZipFile(io.BytesIO(hap_bytes), "r") as zf:
        names = set(zf.namelist())
        assert "resources/rawfile/icudtl.dat" in names, (
            "resources/rawfile/icudtl.dat missing inside ArkWebCoreLegacy.hap!"
        )
        icu_bytes = zf.read("resources/rawfile/icudtl.dat")
        assert len(icu_bytes) == EXPECTED_ICUDT74L_SIZE, (
            f"ArkWebCoreLegacy icudtl.dat size mismatch: got {len(icu_bytes)}, want {EXPECTED_ICUDT74L_SIZE}"
        )
        icu_sha = hashlib.sha256(icu_bytes).hexdigest()
        assert icu_sha == EXPECTED_ICUDT74L_SHA256, (
            f"ArkWebCoreLegacy icudtl.dat SHA-256 mismatch: got {icu_sha}, want {EXPECTED_ICUDT74L_SHA256}"
        )

    # 3b. Verify stock /system/lib64/*web*.so libraries have 0 references to NWeb.hap (Huawei Browser safe)
    lib64_ls = erofs_ls("/system/lib64")
    web_sos = [
        ln.split()[2]
        for ln in lib64_ls.splitlines()
        if len(ln.split()) >= 3 and ln.split()[0].isdigit()
        and "web" in ln.split()[2].lower() and ln.split()[2].endswith(".so")
    ]
    assert len(web_sos) >= 9, f"Expected >=9 /system/lib64/*web*.so, got {len(web_sos)}"
    for so_name in web_sos:
        assert b"NWeb.hap" not in erofs_cat(f"/system/lib64/{so_name}"), (
            f"Unexpected NWeb.hap reference in /system/lib64/{so_name}"
        )

    # 4. Verify SELinux Enforcing policy allows tmpfs dir search, symlink creation & traversal + system_file read
    cil = erofs_cat("/system/etc/selinux/system_common.cil").decode("utf-8", errors="ignore")
    required_rules = [
        "(allow appspawn tmpfs (lnk_file (create)))",
        "(allow nwebspawn tmpfs (lnk_file (create)))",
        "(allow nativespawn tmpfs (lnk_file (create)))",
        "(allow domain tmpfs (dir (getattr search)))",
        "(allow domain tmpfs (lnk_file (read)))",
        "(allow domain system_file (dir (search)))",
        "(allow normal_hap_attr system_file (file (execute getattr map open read)))",
        "(allow isolated_render system_file (file (getattr map open read)))",
        "(allow isolated_gpu system_file (file (getattr map open read)))",
    ]
    for rule in required_rules:
        assert rule in cil, f"Missing required SELinux rule in system_common.cil: {rule}"
    print(
        f"PASS [SYSTEM_B_EROFS] ArkWebCoreLegacy.hap icudt74l ({len(icu_bytes)} B, sha256={icu_sha[:16]}...), "
        f"{len(web_sos)} web .so 0-NWeb-ref, BMS 0-dup, 9/9 SELinux rules OK"
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sandbox-json", type=pathlib.Path, required=True)
    ap.add_argument("--isolated-json", type=pathlib.Path, default=None)
    ap.add_argument("--variant-isolated-json", type=pathlib.Path, default=None)
    ap.add_argument("--system-img", type=pathlib.Path, default=None)
    ap.add_argument("--dump-erofs", type=pathlib.Path, default=None)
    ap.add_argument("--appfwk-para", type=pathlib.Path, default=None)
    ap.add_argument("--hw-defaults-para", type=pathlib.Path, default=None)
    ap.add_argument("--allow-json", type=pathlib.Path, default=None)
    ap.add_argument("--tmp-dir", type=pathlib.Path, default=None)
    args = ap.parse_args()

    tmp_parent = args.tmp_dir
    if tmp_parent is None:
        ws_tmp = pathlib.Path.cwd() / ".build_tmp"
        if ws_tmp.is_dir():
            tmp_parent = ws_tmp
    if tmp_parent is not None:
        tmp_parent.mkdir(parents=True, exist_ok=True)
    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="r2_track5_wechat_sb_", dir=str(tmp_parent) if tmp_parent else None))
    try:
        sb = load_json_no_dups(args.sandbox_json)
        assert_tree_nweb_hygiene(sb, "appdata-sandbox.json", expected_nweb_links=6)
        app_base = sb["common"][0]["app-base"][0]
        hits_base = simulate_sandbox_probe(app_base, "common.app-base", tmp_root)

        # Ensure PREINSTALLED_HAP still keeps /system/app mount in flags-point (zero regression for stock system apps)
        flags_pts = sb["common"][0].get("app-resources", [{}])[0].get("flags-point", [])
        pre_flag = [fp for fp in flags_pts if fp.get("flags") == "PREINSTALLED_HAP"]
        assert pre_flag and any(m.get("sandbox-path") == "/system/app" for m in pre_flag[0].get("mount-paths", [])), (
            "PREINSTALLED_HAP flags-point must retain /system/app mount"
        )

        ind = sb["individual"][0]
        hits_render = simulate_sandbox_probe(ind["__internal__.com.ohos.render"][0], "individual.render", tmp_root)
        hits_gpu = simulate_sandbox_probe(ind["__internal__.com.ohos.gpu"][0], "individual.gpu", tmp_root)
        print(f"PASS [APPDATA_SANDBOX] 6/6 NWeb->ArkWebCoreLegacy hits base={len(hits_base)} render={len(hits_render)} gpu={len(hits_gpu)}")

        if args.isolated_json is not None:
            iso = load_json_no_dups(args.isolated_json)
            assert_tree_nweb_hygiene(iso, "appdata-sandbox-isolated.json", expected_nweb_links=2)
            iso_base = iso["common"][0]["app-base"][0]
            # #00.C1 security hygiene: isolated sandbox must never bind /data/vendor/dijun
            iso_raw = json.dumps(iso)
            assert "/data/vendor/dijun" not in iso_raw, "#00.C1 violation: /data/vendor/dijun in isolated sandbox!"
            hits_iso = simulate_sandbox_probe(iso_base, "isolated.app-base", tmp_root)
            print(f"PASS [ISOLATED_SANDBOX] 2/2 NWeb->ArkWebCoreLegacy hits={len(hits_iso)} #00.C1 clean")

        if args.variant_isolated_json is not None:
            viso = load_json_no_dups(args.variant_isolated_json)
            assert_tree_nweb_hygiene(viso, "variant-appdata-sandbox-isolated.json", expected_nweb_links=2)
            assert "/data/vendor/dijun" not in json.dumps(viso), (
                "#00.C1 violation: /data/vendor/dijun in variant isolated sandbox!"
            )
            v_base = viso["common"][0]["app-base"][0]
            assert v_base.get("mount-paths") == [], (
                "variant/phone/base isolated delta must NOT duplicate base mount-paths"
            )
            assert v_base.get("sandbox-root") == "/mnt/sandbox/<PackageName>"
            print("PASS [VARIANT_ISOLATED_SANDBOX] additive delta 0 dup mounts, 2/2 NWeb->ArkWebCoreLegacy, #00.C1 clean")

        if args.system_img is not None and args.dump_erofs is not None:
            verify_system_img(args.system_img, args.dump_erofs, tmp_root)

        if args.appfwk_para is not None:
            kv = {}
            for ln in args.appfwk_para.read_text(encoding="utf-8").splitlines():
                s = ln.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = [x.strip() for x in s.split("=", 1)]
                kv[k] = v
            assert kv.get("persist.sys.abilityms.multi_process_model") == "true", (
                f"Expected multi_process_model=true, got {kv.get('persist.sys.abilityms.multi_process_model')}"
            )
            assert int(kv.get("const.max_native_child_process", "0")) == 5, (
                f"Expected const.max_native_child_process=5, got {kv.get('const.max_native_child_process')}"
            )
            assert kv.get("const.sys.abilityms.allow_child_process_in_multi_process_feature_app") == "false", (
                "Keep LARGE_SCREEN-only feature flag false on phone"
            )
            print("PASS [APPFWK_PARA] multi_process_model=true & const.max_native_child_process=5 verified")

        if args.hw_defaults_para is not None:
            raw_hw = args.hw_defaults_para.read_bytes()
            assert b"\r\n" in raw_hw, "hw_defaults.para must preserve stock CRLF line endings"
            kv_hw = {}
            for ln in raw_hw.decode("utf-8").splitlines():
                s = ln.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = [x.strip() for x in s.split("=", 1)]
                kv_hw[k] = v
            assert kv_hw.get("persist.sys.abilityms.multi_process_model") == "true", (
                f"hw_defaults.para would override multi_process_model back to {kv_hw.get('persist.sys.abilityms.multi_process_model')}!"
            )
            assert int(kv_hw.get("const.max_native_child_process", "0")) == 5, (
                f"Expected hw_defaults.para const.max_native_child_process=5, got {kv_hw.get('const.max_native_child_process')}"
            )
            print("PASS [HW_DEFAULTS_PARA] multi_process_model=true & const.max_native_child_process=5 consistent (0 override clash)")

        if args.allow_json is not None:
            aj = json.loads(args.allow_json.read_text(encoding="utf-8"))
            apps = aj.get("allowNativeChildProcessApps", [])
            assert isinstance(apps, list) and len(apps) >= 13, f"Unexpected allowlist size: {len(apps)}"
            assert all(isinstance(x.get("identifier"), str) and x["identifier"].isdigit() for x in apps), (
                "Malformed identifier in allow_native_child_process_apps.json"
            )
            print(f"PASS [ALLOW_NATIVE_CHILD_PROCESS] {len(apps)} stock appIdentifiers valid")

        print("TEST_R2_TRACK5_WECHAT_SANDBOX=PASS")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
