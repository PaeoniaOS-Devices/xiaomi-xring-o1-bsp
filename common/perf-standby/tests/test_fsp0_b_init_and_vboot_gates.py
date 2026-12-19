#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""FS-P0-B Offline Gate Test Suite (Gate B, Gate E, MOD05-WS-C, fstab v2, erofs-utils, vendor_boot v21_r20)."""

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

def _resolve_ws_root() -> Path:
    cur = Path(__file__).resolve()
    for anc in cur.parents:
        if (anc / "AGENTS.md").is_file() and (anc / "outputs").is_dir() and (anc / "src").is_dir():
            return anc
    raise RuntimeError(f"Cannot locate workspace root above {cur}")


WS_ROOT = _resolve_ws_root()
PORT_ROOT = Path(__file__).resolve().parents[3]
CFG00C = PORT_ROOT / "bsp/perf-standby/configs/00c"
BUILD_00C = PORT_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
PROV_JSON = PORT_ROOT / "bsp/MODULE-PROVENANCE.json"
EXPORT_PY = WS_ROOT / "tools/open-community/export_uniohos_repos.py"
TMPL_PY = WS_ROOT / "tools/open-community/templates_xring_o1.py"
EROFS_LINK_DIR = WS_ROOT / "tools/erofs-utils-1.9.4"
KDT_ROOT = Path(
    os.environ.get(
        "DIJUN_KDT_ROOT",
        str(Path.home() / ".cache/paeonia-tmp/xiaomi-dijun-devicetree"),
    )
)

EXPECTED_SIDECAR_SHA256 = "5a79a71fa85290bf7311e636b21905a74328b53450558bc70f01e0893b7b8a55"
EXPECTED_MALI_FW_SHA256 = "30f1a912a6bc507b1e562e91755aeffd1184a7cb73793dc5b9e24edfbe08b181"
EXPECTED_SYN_FW_SHA256 = "edaa698e65a41d165d87ceec13559f41232c0d9c42ce09e326fe2a5678928fee"
EXPECTED_R19_SHA256 = "3c952fb64887f6742a38e34c041af32d2372cdffb37cb08f1f53b6330828b61d"
EXPECTED_XHCI_SHA256 = "d2b35b5fe2217692fc694e8aaf3a40610020b03692932f125f6be810eaf72bfe"

FORBIDDEN_VENDOR_DAEMONS = {
    "dijun_dp_workstation_daemon",
    "dijun_agentd",
    "dijun_sovereign_daemon",
    "dijun_ring0_audio_arbiter",
}

REQUIRED_BOOT_SERVICES = {
    "init.dijun.power_perf.cfg": {
        "dijun_zram_setup",
        "dijun_early_hw_once",
        "dijun_xring_thermd",
        "dijun_xring_perf_daemon",
        "dijun_pd_jeita_guard",
        "dijun_typec_audio_router",
        "dijun_touch_gesture_guard",
        "dijun_smart_aod_daemon",
        "dijun_usb_udc_guard",
        "dijun_opt4_boot_tune",
    },
    "init.dijun.security_fp.cfg": {
        "dijun_fod_touch_bridge",
        "pin_auth_host",
        "fingerprint_auth_host",
        "face_auth_host",
        "useriam",
    },
    "init.dijun.kmod.cfg": {
        "dijun_kmod_loader",
        "dijun_kmod_loader_late_otg",
    },
}

checks = 0


def ok(msg: str) -> None:
    global checks
    checks += 1
    print(f"PASS [{checks}]: {msg}")


def load_json_nodup(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8")
    assert "\u00b7" not in raw, f"Forbidden U+00B7 in {path}"

    def hook(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise AssertionError(f"Duplicate JSON key {k!r} in {path}")
            d[k] = v
        return d

    return json.loads(raw, object_pairs_hook=hook)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_gate_b_and_e_cfgs() -> None:
    cfg_files = sorted(p for p in CFG00C.glob("*.cfg") if p.name != "ueventd.O1_asic.cfg")
    assert not (CFG00C / "init.dijun.phase1_accept.cfg").exists(), "Phase-2 retail seal forbids init.dijun.phase1_accept.cfg"
    assert len(cfg_files) >= 10, f"Expected >= 10 JSON cfgs in {CFG00C}, got {len(cfg_files)}"

    parsed = {}
    for p in cfg_files:
        doc = load_json_nodup(p)
        parsed[p.name] = doc
        assert p.stat().st_size > 39, f"Empty 39 B stub found in configs/00c: {p.name}"
        for imp in doc.get("import", []):
            assert not imp.startswith("/vendor/etc/init/"), (
                f"Gate B violation: redundant auto-scanned import {imp} in {p.name}"
            )

    o1 = parsed["init.O1_asic.cfg"]
    assert "import" not in o1, f"init.O1_asic.cfg still has import key: {o1.get('import')}"
    o1_jobs = {j["name"] for j in o1["jobs"]}
    assert o1_jobs == {"pre-init", "init", "fs", "post-fs", "late-fs", "post-fs-data"}
    ok("Gate B: init.O1_asic.cfg 0 redundant /vendor/etc/init/*.cfg imports; all 11 cfgs valid JSON")

    # Gate E: forbidden vendor daemons must never be started by any job, and remain disabled=1 condition
    started_by_file: dict[str, set[str]] = {}
    svc_defs: dict[str, dict] = {}
    for fn, doc in parsed.items():
        starts = set()
        for j in doc.get("jobs", []):
            for cmd in j.get("cmds", []):
                parts = cmd.strip().split()
                if len(parts) >= 2 and parts[0] in ("start", "reset"):
                    starts.add(parts[1])
                elif len(parts) >= 2 and parts[0] in ("exec", "syncexec"):
                    bin_base = Path(parts[1]).name
                    if bin_base in FORBIDDEN_VENDOR_DAEMONS or bin_base == "dijun-agentd":
                        starts.add(bin_base)
        started_by_file[fn] = starts
        for s in doc.get("services", []):
            svc_defs[s["name"]] = s

    all_starts = set().union(*started_by_file.values())
    leaked = sorted(all_starts & FORBIDDEN_VENDOR_DAEMONS)
    assert not leaked, f"Gate E violation: forbidden daemons still auto-started: {leaked}"
    for dname in sorted(FORBIDDEN_VENDOR_DAEMONS):
        assert dname in svc_defs, f"Service definition unexpectedly removed: {dname}"
        assert svc_defs[dname].get("disabled") == 1, f"{dname} must keep disabled=1"
        assert svc_defs[dname].get("start-mode") == "condition", f"{dname} must keep start-mode=condition"

    for fn, req in REQUIRED_BOOT_SERVICES.items():
        missing = sorted(req - started_by_file[fn])
        assert not missing, f"Core service accidentally stopped in {fn}: {missing}"
    ok("Gate E: 4/4 vendor_b forbidden daemons disabled (incl. ring0_audio_arbiter); all core services kept")

    # P0-4 kmod cfg check
    kmod_cmds = [c for j in parsed["init.dijun.kmod.cfg"]["jobs"] for c in j["cmds"]]
    assert not any("/sys/block/sdc" in c or "read_ahead_kb" in c for c in kmod_cmds), (
        f"Legacy read_ahead_kb command remains in init.dijun.kmod.cfg: {kmod_cmds}"
    )
    ok("P0-4: init.dijun.kmod.cfg free of hardcoded sdc and duplicate dm-0..9 read_ahead_kb writes")


def test_mod05_wsc_regression() -> None:
    sec_fp = load_json_nodup(CFG00C / "init.dijun.security_fp.cfg")
    jobs_map = {j["name"]: j["cmds"] for j in sec_fp["jobs"]}
    for jname in ("boot", "param:bootevent.dijun.sidecar.ready=true"):
        cmds = jobs_map[jname]
        for node in ("xrisp_flash_leds_en", "xrisp_flash_leds_curr", "xrisp_flash_timeout"):
            p = f"/sys/kernel/xrisp/xrisp_flash/{node}"
            assert f"chown system camera_host {p}" in cmds, f"Missing MOD05-WS-C chown {p} in {jname}"
            assert f"chmod 0664 {p}" in cmds, f"Missing MOD05-WS-C chmod 0664 {p} in {jname}"
            assert f"chmod 0666 {p}" not in cmds, f"Forbidden 0666 on {p} in {jname}"
    assert "setparam bootevent.dijun.sec_fp.ready true" in jobs_map["param:bootevent.dijun.sidecar.ready=true"]

    sidecar_p = CFG00C / "init.dijun.sidecar.cfg"
    assert sha256_file(sidecar_p) == EXPECTED_SIDECAR_SHA256, (
        f"init.dijun.sidecar.cfg sha256 drifted: {sha256_file(sidecar_p)}"
    )
    sidecar_doc = load_json_nodup(sidecar_p)
    pfsd = {j["name"]: j["cmds"] for j in sidecar_doc["jobs"]}["post-fs-data"]
    assert "mkdir /data/service/el1/public/dijun_torch 0755 system system" in pfsd
    ok(
        f"MOD05-WS-C regression PASS: security_fp 12x xrisp_flash preserved "
        f"(sha={sha256_file(CFG00C / 'init.dijun.security_fp.cfg')[:16]}, "
        f"size={(CFG00C / 'init.dijun.security_fp.cfg').stat().st_size} B); "
        f"sidecar sha exact match ({EXPECTED_SIDECAR_SHA256[:16]})"
    )


def test_build_00c_sandbox(scratch: Path) -> None:
    txt = BUILD_00C.read_text(encoding="utf-8")
    assert "\u00b7" not in txt, "U+00B7 in build_00c_configs_and_overlay.py"
    assert '{"jobs": [], "services": []}' not in txt, "39 B empty stub emission still in build_00c"
    for exp_rm in (
        "etc/init/anco_r5_init.cfg",
        "etc/init/dijun_fod_touch_bridge.cfg",
        "etc/init/dijun_pc_desktop_init.cfg",
        "etc/init/init.dijun.audio_bt_dac.cfg",
        "etc/init/init.dijun.m4.cfg",
        "etc/init/init.dijun.m9_eco.cfg",
        "etc/init/init.dijun.oobe_seed.cfg",
        "etc/init/init.dijun.postw48_sec_fp.cfg",
        "etc/init/init.dijun.w38r3_sched.cfg",
        "etc/init/init.usb.configfs.postw48.cfg",
        "etc/init/dijun_w43_fp_security_coldboot_hook.sh",
        "system/etc/init/init.dijun.purity_deadsvc_stop.cfg",
    ):
        assert exp_rm in txt, f"Missing {exp_rm} in legacy_remove_manifest"

    sb_cfg = scratch / "build_00c_sandbox"
    if sb_cfg.exists():
        shutil.rmtree(sb_cfg)
    sb_cfg.mkdir(parents=True)
    spec = importlib.util.spec_from_file_location("build_00c_mod", BUILD_00C)
    mod = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(mod)
    mod.CFG00C_DIR = str(sb_cfg)
    cfgs = mod.build_init_configs()
    assert "import" not in cfgs["init.O1_asic.cfg"]
    assert cfgs["init.dijun.kmod.cfg"]["jobs"][0]["cmds"] == [
        "insmod /vendor_dlkm/lib/modules/peri-dvfs.ko",
        "start dijun_kmod_loader",
    ]
    gen_sec = (sb_cfg / "init.dijun.security_fp.cfg").read_bytes()
    assert gen_sec == (CFG00C / "init.dijun.security_fp.cfg").read_bytes(), (
        "Sandbox-generated init.dijun.security_fp.cfg differs from configs/00c/"
    )
    gen_pp_starts = {
        c.split()[1]
        for j in cfgs["init.dijun.power_perf.cfg"]["jobs"]
        for c in j["cmds"]
        if c.startswith("start ")
    }
    assert not (gen_pp_starts & FORBIDDEN_VENDOR_DAEMONS)
    gen_sc_pfsd = {j["name"]: j["cmds"] for j in cfgs["init.dijun.sidecar.cfg"]["jobs"]}["post-fs-data"]
    assert "mkdir /data/service/el1/public/dijun_torch 0755 system system" in gen_sc_pfsd
    ok("build_00c_configs_and_overlay.py sandbox build_init_configs() clean & security_fp byte-exact")


def test_fstab_and_export(scratch: Path) -> None:
    assert not (PORT_ROOT / "bsp/fs-v2/configs/fstab.dijun.f2fs_v2").exists()
    assert not (PORT_ROOT / "bsp/fs-v2/configs/erofs_compress_hints_super_v21.txt.orig").exists()

    prov = load_json_nodup(PROV_JSON)
    total = 0
    for mname, m in prov["modules"].items():
        assert m["file_count"] == len(m["files"]), f"Count mismatch in {mname}"
        total += len(m["files"])
        for f in m["files"]:
            assert not f["path"].endswith(".orig"), f"Leftover .orig in {mname}: {f['path']}"
            assert "fstab.dijun.f2fs_v2" not in f["path"], f"Leftover fstab in {mname}"
    assert prov["total_module_files"] == total == 664, f"Expected 664, got {prov['total_module_files']}/{total}"

    self_resolved = Path(__file__).resolve()
    for root in (PORT_ROOT, WS_ROOT / "tools"):
        r = subprocess.run(
            ["grep", "-rnF", "--exclude-dir=.git", "fstab.dijun.f2fs_v2", str(root)],
            capture_output=True,
            text=True,
        )
        hits = [
            ln for ln in r.stdout.splitlines()
            if Path(ln.split(":", 1)[0]).resolve() != self_resolved
        ]
        assert not hits, f"Residual fstab.dijun.f2fs_v2 refs in {root}:\n" + "\n".join(hits)

    # Verify export_uniohos_repos.py subtree copy & postprocess without FileNotFoundError
    exp_dir = scratch / "export_dry"
    if exp_dir.exists():
        shutil.rmtree(exp_dir)
    exp_dir.mkdir(parents=True)
    sys.path.insert(0, str(EXPORT_PY.parent))
    spec = importlib.util.spec_from_file_location("export_uniohos_mod", EXPORT_PY)
    emod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(emod)

    bsp_src = PORT_ROOT / "bsp"
    r4 = exp_dir / "builder"
    r8 = exp_dir / "xring-o1-bsp"
    r4.mkdir()
    r8.mkdir()
    emod.copy_bsp_subtree(
        bsp_src,
        "fs-v2",
        r4,
        "fs-tools",
        exclude_prefixes=("configs/init.dijun.storage_readahead.cfg", "scripts"),
    )
    emod.postprocess_builder_tree(r4)
    emod.copy_bsp_subtree(
        bsp_src,
        "perf-standby",
        r8,
        "common/perf-standby",
        exclude_prefixes=(
            "kmod",
            "src/memmgr/memavailable_dijun.S",
            "tests/test_memmgr_memavailable_w46.c",
            "scripts/dijun_opt4_v331_tune_ae.sh",
            "scripts/hotload_os4_15mods_4groups.sh",
            "scripts/build_00c_configs_and_overlay.py",
        ),
    )
    emod.copy_bsp_subtree(bsp_src, "fs-v2/scripts", r8, "profiles/xiaomi/dijun/fs")
    emod.copy_bsp_subtree(bsp_src, "anco-runtime/etc", r8, "profiles/xiaomi/dijun/anco")
    assert not (r8 / "profiles/xiaomi/dijun/fs/fstab.dijun.f2fs_v2").exists()
    assert (r8 / "profiles/xiaomi/dijun/fs/dijun_readahead_stage.sh").is_file()
    assert (r4 / "fs-tools/configs/erofs_compress_hints_super_v21.txt").is_file()

    # Verify ALL copy_bsp_subtree source paths mentioned in export_uniohos_repos.py exist
    import ast

    tree = ast.parse(EXPORT_PY.read_text(encoding="utf-8"))
    checked_paths = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "copy_bsp_subtree":
            if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                sp = bsp_src / node.args[1].value
                assert sp.exists(), f"Broken copy_bsp_subtree path in export_uniohos_repos.py: {sp}"
                checked_paths += 1
    assert checked_paths >= 15
    # Verify templates_xring_o1.py overlay generation has zero fstab.dijun.f2fs_v2 and zero U+00B7
    overlays = emod.build_bsp_xring_o1_overlays("Apache-2.0\n")
    for rel, content in overlays.items():
        assert "fstab.dijun.f2fs_v2" not in content, f"Residual fstab ref in template {rel}"
    assert "\u00b7" not in TMPL_PY.read_text(encoding="utf-8")
    assert "\u00b7" not in EXPORT_PY.read_text(encoding="utf-8")
    ok(f"fstab.dijun.f2fs_v2 removed, MODULE-PROVENANCE=664, all {checked_paths} export_uniohos_repos copy paths valid")


def test_erofs_symlinks() -> None:
    inv = json.loads(
        (WS_ROOT / "local-build/fsp0-build-20261205/erofs_tools_inventory.json").read_text(
            encoding="utf-8"
        )
    )
    rec = inv["recommended_symlinks_for_tools_erofs_utils_1_9_4"]
    for tool, rel_tgt in rec.items():
        lp = EROFS_LINK_DIR / tool
        assert lp.is_symlink(), f"{lp} is not a symlink"
        orig = (WS_ROOT / rel_tgt).resolve()
        assert orig.is_file(), f"Original binary missing/moved: {orig}"
        assert lp.resolve() == orig, f"Symlink target mismatch for {lp}: {lp.resolve()} != {orig}"
        out = subprocess.check_output([str(lp), "--version"], text=True, stderr=subprocess.STDOUT)
        assert "1.9.4" in out, f"Unexpected version for {tool}: {out}"
    ok("tools/erofs-utils-1.9.4 symlinks valid (1.9.4) and original binaries untouched")


def test_vendor_boot_r20(r20_path: Path, scratch: Path) -> None:
    assert r20_path.is_file(), f"Missing {r20_path}"
    data = r20_path.read_bytes()
    assert len(data) == 100663296, f"Partition size != 96 MiB: {len(data)}"
    magic, ver, page_sz, _ka, _ra, vr_sz = struct.unpack_from("<8s5I", data, 0)
    assert magic == b"VNDRBOOT" and ver == 4 and page_sz == 4096
    hdr_sz, dtb_sz, _dtba = struct.unpack_from("<IIQ", data, 2096)
    assert hdr_sz == 2128, f"VNDRBOOT v4 header_size != 2128: {hdr_sz}"
    vrt_sz, vrt_num, vrt_esz, bc_sz = struct.unpack_from("<4I", data, 2112)
    assert (vrt_sz, vrt_num, vrt_esz) == (108, 1, 108)

    cmdline = data[28 : 28 + 2048].split(b"\x00", 1)[0].decode("utf-8")
    assert "firmware_class.path=/vendor/firmware,/odm/firmware " in cmdline, f"Bad cmdline: {cmdline}"
    assert "firmware_class.path=/vendor/firmware,/odm/firmware," not in cmdline

    def align(x):
        return (x + 4095) // 4096 * 4096

    vr_off = align(hdr_sz)
    dtb_off = vr_off + align(vr_sz)
    vrt_off = dtb_off + align(dtb_sz)
    bc_off = vrt_off + align(vrt_sz)
    end_off = bc_off + bc_sz
    assert end_off < 64 * 1024 * 1024
    assert all(b == 0 for b in data[end_off:]), "Non-zero tail padding"

    # Cross-check against r19 dtb & bootconfig
    r19 = (
        WS_ROOT
        / "local-build/mod03-vpu-r3-build-20261203/vendor_boot/vendor_boot_b_v21_r19.img"
    ).read_bytes()
    assert hashlib.sha256(r19).hexdigest() == EXPECTED_R19_SHA256
    r19_vrsz = struct.unpack_from("<I", r19, 24)[0]
    r19_dtboff = 4096 + align(r19_vrsz)
    r19_dtbsz = struct.unpack_from("<I", r19, 2100)[0]
    r19_vrtoff = r19_dtboff + align(r19_dtbsz)
    r19_bcoff = r19_vrtoff + align(108)
    r19_bcsz = struct.unpack_from("<I", r19, 2124)[0]
    assert data[dtb_off : dtb_off + dtb_sz] == r19[r19_dtboff : r19_dtboff + r19_dtbsz]
    bc = data[bc_off : bc_off + bc_sz]
    assert bc == r19[r19_bcoff : r19_bcoff + r19_bcsz]
    assert b"androidboot.hardware=O1_asic\n" in bc

    # unpack_bootimg roundtrip
    ub_dir = scratch / "ub_r20"
    if ub_dir.exists():
        shutil.rmtree(ub_dir)
    ub_dir.mkdir(parents=True)
    subprocess.run(
        ["unpack_bootimg", "--boot_img", str(r20_path), "--out", str(ub_dir)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    assert (ub_dir / "vendor_ramdisk00").read_bytes() == data[vr_off : vr_off + vr_sz]

    cpio_p = ub_dir / "vr.cpio"
    subprocess.run(
        ["lz4", "-d", "-f", str(ub_dir / "vendor_ramdisk00"), str(cpio_p)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    cd = cpio_p.read_bytes()
    pos = 0
    entries = {}
    while pos + 110 <= len(cd):
        h = cd[pos : pos + 110]
        assert h[:6] == b"070701"
        f = [int(h[6 + i * 8 : 14 + i * 8], 16) for i in range(13)]
        mode, fsz, nsz = f[1], f[6], f[11]
        ns = pos + 110
        nm = cd[ns : ns + nsz - 1].decode("utf-8", "surrogateescape")
        ds = (ns + nsz + 3) & ~3
        fd = cd[ds : ds + fsz]
        pos = (ds + fsz + 3) & ~3
        if nm == "TRAILER!!!":
            break
        assert nm not in entries, f"Duplicate CPIO entry: {nm}"
        entries[nm] = (mode, fd)

    # Strict /lib/modules cnt == 1 check (NO compat symlink!)
    lm_children = sorted(
        {
            k.split("/", 2)[2].split("/", 1)[0]
            for k in entries
            if k.startswith("lib/modules/")
        }
    )
    assert lm_children == ["6.18.32-4k"], f"/lib/modules must have exact 1 child 6.18.32-4k, got {lm_children}"
    assert not any("6.18.21" in k for k in entries), "Legacy 6.18.21 path remains in CPIO"

    # Single firmware copies
    mali_hits = [k for k in entries if k.endswith("mali_csffw.bin")]
    syn_hits = [k for k in entries if k.endswith("synaptics_spi_dijun.img")]
    assert mali_hits == ["lib/firmware/mali_csffw.bin"], f"Bad mali_csffw copies: {mali_hits}"
    assert syn_hits == ["lib/firmware/synaptics_spi_dijun.img"], f"Bad synaptics copies: {syn_hits}"
    assert hashlib.sha256(entries[mali_hits[0]][1]).hexdigest() == EXPECTED_MALI_FW_SHA256
    assert hashlib.sha256(entries[syn_hits[0]][1]).hexdigest() == EXPECTED_SYN_FW_SHA256

    # Removed .ko & clean metadata
    assert not any("kmod_protect" in k for k in entries)
    assert not any("xring-xhci-hcd" in k for k in entries)
    kos = [k for k in entries if k.endswith(".ko")]
    assert len(kos) == 147, f"Expected 147 .ko files (149 - 2), got {len(kos)}"
    assert not any(k.endswith((".so", ".z.so")) for k in entries), "Unexpected .so in vendor_boot ramdisk"
    for k, (_m, fd) in entries.items():
        if k.startswith("lib/modules/6.18.32-4k/modules."):
            for bad in (b"kmod_protect", b"xring-xhci", b"xring_xhci", b"6.18.21"):
                assert bad not in fd, f"Stale {bad!r} in {k}"

    # Verify modules.dep integrity (every LHS and RHS .ko exists in CPIO)
    dep_txt = entries["lib/modules/6.18.32-4k/modules.dep"][1].decode("utf-8")
    dep_lines = [l for l in dep_txt.splitlines() if l.strip()]
    assert len(dep_lines) == 137, f"Expected 137 modules.dep lines, got {len(dep_lines)}"
    for ln in dep_lines:
        lhs, rhs = ln.split(":", 1)
        assert f"lib/modules/6.18.32-4k/{lhs.strip()}" in entries, f"Missing LHS {lhs}"
        for d in rhs.split():
            assert f"lib/modules/6.18.32-4k/{d}" in entries, f"Missing RHS dep {d}"

    # Cross-check all 147 surviving .ko + hmos-probe + fsck.f2fs + escape_hatch + fstab are byte-exact vs r19
    r19_lz4 = ub_dir / "r19.lz4"
    r19_cpio = ub_dir / "r19.cpio"
    r19_lz4.write_bytes(r19[4096 : 4096 + r19_vrsz])
    subprocess.run(
        ["lz4", "-d", "-f", str(r19_lz4), str(r19_cpio)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    r19_cd = r19_cpio.read_bytes()
    r19_entries = {}
    p19 = 0
    while p19 + 110 <= len(r19_cd):
        h = r19_cd[p19 : p19 + 110]
        f = [int(h[6 + i * 8 : 14 + i * 8], 16) for i in range(13)]
        m19, s19, n19 = f[1], f[6], f[11]
        ns = p19 + 110
        nm = r19_cd[ns : ns + n19 - 1].decode("utf-8", "surrogateescape")
        ds = (ns + n19 + 3) & ~3
        fd19 = r19_cd[ds : ds + s19]
        p19 = (ds + s19 + 3) & ~3
        if nm == "TRAILER!!!":
            break
        r19_entries[nm] = (m19, fd19)

    for k in kos:
        old_k = k.replace("lib/modules/6.18.32-4k/", "lib/modules/6.18.21-android17-5-maybe-dirty-4k/", 1)
        assert old_k in r19_entries, f"Unexpected new ko: {k}"
        assert entries[k] == r19_entries[old_k], f"ko bytes/mode drifted: {k}"
    for keep_k in (
        "dijun-compat-v1/hmos-probe",
        "dijun-compat-v1/fsck.f2fs",
        "sbin/dijun_typec_escape_hatch.static",
        "first_stage_ramdisk/fstab.O1_asic",
        "lib/firmware/mali_csffw.bin",
        "lib/firmware/synaptics_spi_dijun.img",
    ):
        assert entries[keep_k] == r19_entries[keep_k], f"Essential entry drifted: {keep_k}"

    # Verify hmos-probe contains default_boot_device=soc/e1a40000.dwc_ufs and Stage-1 essential files intact
    hp = entries["dijun-compat-v1/hmos-probe"][1]
    assert b"default_boot_device=soc/e1a40000.dwc_ufs" in hp
    assert "dijun-compat-v1/fsck.f2fs" in entries
    assert "sbin/dijun_typec_escape_hatch.static" in entries
    assert "lib/dijun_hmos_ipc.ko" in entries
    assert "lib/dijun_hmos_syscompat.ko" in entries
    assert "lib/dijun_wdt_pm_guard.ko" in entries

    # Confirm vendor_b still contains identical xring-xhci-hcd.ko for --late-otg
    dump_bin = EROFS_LINK_DIR / "dump.erofs"
    vb_img = WS_ROOT / "local-build/mod04-r4-build-20261204/pack/out/vendor_b_mod04_r4_fastdev.img"
    xhci_out = subprocess.check_output(
        [str(dump_bin), "--cat", "--path=/lib/modules/xring-xhci-hcd.ko", str(vb_img)]
    )
    assert len(xhci_out) == 519272 and hashlib.sha256(xhci_out).hexdigest() == EXPECTED_XHCI_SHA256
    ok(
        f"vendor_boot_b v21_r20_fsp0 PASS: hdr_v4=2128, vr_lz4={vr_sz} B (saved {r19_vrsz - vr_sz} B), "
        f"ko=147, /lib/modules=['6.18.32-4k'], fw=1x each, vendor_b xhci verified"
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scratch", required=True)
    ap.add_argument(
        "--vboot-r20",
        default=str(
            WS_ROOT
            / "local-build/fsp0-b-build-20261205/vendor_boot_b_v21_r20_fsp0.img"
        ),
    )
    args = ap.parse_args()
    scratch = Path(args.scratch)
    scratch.mkdir(parents=True, exist_ok=True)

    test_gate_b_and_e_cfgs()
    test_mod05_wsc_regression()
    test_build_00c_sandbox(scratch)
    test_fstab_and_export(scratch)
    test_erofs_symlinks()
    test_vendor_boot_r20(Path(args.vboot_r20), scratch)

    # Zero U+00B7 check across FS-P0-B touched text files
    for p in (
        CFG00C / "init.O1_asic.cfg",
        CFG00C / "init.dijun.kmod.cfg",
        CFG00C / "init.dijun.security_fp.cfg",
        CFG00C / "init.dijun.power_perf.cfg",
        BUILD_00C,
        PORT_ROOT / "bsp/perf-standby/scripts/dijun_opt4_v331_tune_ae.sh",
        PORT_ROOT / "bsp/perf-standby/scripts/dijun_opt4_runtime_tune.sh",
        PROV_JSON,
        EXPORT_PY,
        TMPL_PY,
        KDT_ROOT / "scripts/dijun_opt4_v331_tune_ae.sh",
        Path(__file__),
        Path(__file__).with_name("test_fsp0_b_tune_scripts.sh"),
    ):
        assert "\u00b7" not in p.read_text(encoding="utf-8"), f"Forbidden U+00B7 in {p}"
    ok("Zero U+00B7 across all FS-P0-B modified/created files")
    print(f"TEST_FSP0_B_INIT_AND_VBOOT_GATES_PASS checks={checks}")


if __name__ == "__main__":
    main()
