#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Gate 3 Dual-Round Deterministic Build (Clean R1 == Clean R2) & Clean vendor_boot Packer."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

WT_ROOT = Path("${HOME}/.cache/paeonia-tmp/wt-w49h-00c")
PROD_ROOT = Path("${PAEONIA_WORKSPACE:-${UNIOHOS_WORKSPACE:-.}}/local-build/w49h-00c-clean-boot-cfg-20261130")
HMOS_BASE = PROD_ROOT.parent
OUT_DIR = PROD_ROOT / "out"
OVL_DIR = OUT_DIR / "super_overlay"
BT_DIR = PROD_ROOT / ".build_tmp"

BASE_VB_R11 = HMOS_BASE / "w49g-r11-vb-f2fs-fsck-20261130/out/vendor_boot_b_v21_r11.img"
VB_SIZE = 100663296
NDK_CLANG35 = (Path(os.environ.get("ANDROID_NDK_HOME", "").strip() or "/opt/android-ndk") / "toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang")

sys.path.insert(0, str(HMOS_BASE / "w49-t4-net-loc-enf-20261128/tools"))
import build_vendor_boot_v21_r5 as vb_mod  # noqa: E402


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    return sha256_bytes(p.read_bytes())


def cleanup_dir_safe(target: Path) -> None:
    if not target.exists():
        return
    for root, dirs, files in os.walk(target, topdown=False):
        for fn in files:
            os.unlink(os.path.join(root, fn))
        for dn in dirs:
            os.rmdir(os.path.join(root, dn))
    os.rmdir(target)


def dual_compile_static_arm64(name: str, src_path: Path, dst_path: Path, extra_flags: list[str] | None = None) -> dict:
    td = Path(tempfile.mkdtemp(prefix=f"det_{name}_", dir=str(BT_DIR)))
    try:
        flags = [
            str(NDK_CLANG35),
            "-static",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-error=deprecated-declarations",
            "-ffunction-sections",
            "-fdata-sections",
            "-fno-unwind-tables",
            "-fno-asynchronous-unwind-tables",
            "-fno-ident",
            "-mbranch-protection=standard",
            "-fno-emulated-tls",
            f"-ffile-prefix-map={WT_ROOT}=/dijun_00c_src",
            "-Wl,--gc-sections",
            "-Wl,-z,force-bti,-z,relro,-z,now,-z,noexecstack",
            "-Wl,--build-id=none",
        ]
        if extra_flags:
            flags.extend(extra_flags)

        unstripped = td / f"{name}.unstripped"
        hashes = []
        for r in (1, 2):
            env = vb_mod.det_env(td / f"env_r{r}")
            env["SOURCE_DATE_EPOCH"] = "1735689600"
            env["ZERO_AR_DATE"] = "1"
            out_r = td / f"{name}.r{r}"
            if r == 1:
                vb_mod.run_cmd([*flags, "-o", unstripped, src_path], env=env)
            vb_mod.run_cmd([*flags, "-s", "-o", out_r, src_path], env=env)
            hashes.append(sha256_file(out_r))

        assert hashes[0] == hashes[1], f"{name} Clean R1 != R2: {hashes}"
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(td / f"{name}.r2", dst_path)
        dst_path.chmod(0o755)
        elf_sec = vb_mod.verify_static_arm64_elf(dst_path, unstripped)
        return {
            "name": name,
            "dest": str(dst_path.relative_to(PROD_ROOT)),
            "bytes": dst_path.stat().st_size,
            "sha256_r1": hashes[0],
            "sha256_r2": hashes[1],
            "r1_eq_r2": True,
            "elf_security_gate": elf_sec,
        }
    finally:
        cleanup_dir_safe(td)


def pack_clean_vendor_boot(probe_path: Path, probe_sha: str) -> dict:
    base_raw = BASE_VB_R11.read_bytes()
    assert len(base_raw) == VB_SIZE
    base_vb = vb_mod.parse_vendor_boot_v4(base_raw)
    probe_bytes = probe_path.read_bytes()
    assert sha256_bytes(probe_bytes) == probe_sha

    # Verify hmos-probe stripped binary has 0 legacy overlay/bind/160s strings & OLED_BLANK==0
    assert b"dijun-v5-20261201-w49h-v21-r12-clean-ro-erofs" in probe_bytes
    assert b"CLEAN-ROOT-00C-SELFTEST-OK" in probe_bytes
    assert b"userdata-fsck" in probe_bytes
    assert b"dijun_hmos_syscompat.ko" in probe_bytes
    assert b"dijun_wdt_pm_guard.ko" in probe_bytes
    assert b"/data/vendor/dijun/selinux_phase.conf" in probe_bytes
    assert b"mkfs.f2fs" not in probe_bytes and b"make_f2fs" not in probe_bytes
    assert b"/dev/.dijun_ld_musl.path" not in probe_bytes
    assert b"/compat/bin/storage-ram-launcher" not in probe_bytes

    td = Path(tempfile.mkdtemp(prefix="vb_00c_pack_", dir=str(BT_DIR)))
    try:
        lz4_in = td / "base.lz4"
        cpio_in = td / "base.cpio"
        lz4_in.write_bytes(base_vb["ramdisk_lz4"])
        vb_mod.run_cmd(["lz4", "-d", "-f", lz4_in, cpio_in], env=vb_mod.det_env(td / "e0"))
        base_recs = vb_mod.cpio_parse(cpio_in.read_bytes())

        base_kos = {r["name"]: sha256_bytes(r["payload"]) for r in base_recs if r["name"].endswith(".ko")}
        assert len(base_kos) == 147

        vb_hashes = []
        lz4_sizes = []
        stripped_entries = []
        for r in (1, 2):
            r_dir = td / f"r{r}"
            r_dir.mkdir(parents=True, exist_ok=True)
            out_cpio = bytearray()
            replaced_probe = False
            for rec in base_recs:
                nm = rec["name"]
                if nm == "dijun-compat-v1/hmos-probe":
                    replaced_probe = True
                    out_cpio.extend(
                        vb_mod.cpio_make_rec(
                            ino=rec["ino"],
                            mode=rec["mode"],
                            name=nm,
                            payload=probe_bytes,
                            uid=rec["uid"],
                            gid=rec["gid"],
                            nlink=rec["nlink"],
                            mtime=rec["mtime"],
                        )
                    )
                elif nm.startswith("dijun-compat-v1/"):
                    if r == 1:
                        stripped_entries.append(nm)
                    continue
                else:
                    out_cpio.extend(rec["raw"])
            assert replaced_probe

            cpio_out = r_dir / "out.cpio"
            lz4_out = r_dir / "out.lz4"
            cpio_out.write_bytes(bytes(out_cpio))
            vb_mod.run_cmd(
                ["lz4", "-l", "-12", "--favor-decSpeed", "-f", cpio_out, lz4_out],
                env=vb_mod.det_env(r_dir / "t1"),
            )
            lz4_raw = lz4_out.read_bytes()
            lz4_sizes.append(len(lz4_raw))
            vb_img_bytes = vb_mod.repack_vendor_boot_v4(base_vb, lz4_raw)
            assert len(vb_img_bytes) == VB_SIZE
            vb_hashes.append(sha256_bytes(vb_img_bytes))
            if r == 2:
                out_img = OUT_DIR / "vendor_boot_b_w49h_00c.img"
                out_img.write_bytes(vb_img_bytes)
                out_img.chmod(0o644)

        assert vb_hashes[0] == vb_hashes[1], f"vendor_boot R1 != R2: {vb_hashes}"

        # Readback verification
        chk_raw = (OUT_DIR / "vendor_boot_b_w49h_00c.img").read_bytes()
        chk_vb = vb_mod.parse_vendor_boot_v4(chk_raw)
        assert chk_vb["dtb"] == base_vb["dtb"]
        assert chk_vb["bootconfig"] == base_vb["bootconfig"]
        assert chk_vb["cmdline"] == base_vb["cmdline"]
        chk_lz4 = td / "chk.lz4"
        chk_cpio = td / "chk.cpio"
        chk_lz4.write_bytes(chk_vb["ramdisk_lz4"])
        vb_mod.run_cmd(["lz4", "-d", "-f", chk_lz4, chk_cpio], env=vb_mod.det_env(td / "echk"))
        chk_recs = vb_mod.cpio_parse(chk_cpio.read_bytes())
        chk_map = {r["name"]: r for r in chk_recs if r["name"] != "TRAILER!!!"}
        chk_kos = {k: sha256_bytes(v["payload"]) for k, v in chk_map.items() if k.endswith(".ko")}
        assert chk_kos == base_kos
        so_cnt = sum(1 for k in chk_map if k.endswith(".so") or k.endswith(".z.so"))
        assert so_cnt == 0, f"Unexpected .so in vendor_boot ramdisk: {so_cnt}"
        assert sha256_bytes(chk_map["dijun-compat-v1/hmos-probe"]["payload"]) == probe_sha

        return {
            "image_path": "out/vendor_boot_b_w49h_00c.img",
            "bytes": len(chk_raw),
            "sha256_r1": vb_hashes[0],
            "sha256_r2": vb_hashes[1],
            "r1_eq_r2": True,
            "ramdisk_lz4_bytes": lz4_sizes[1],
            "ko_count": len(chk_kos),
            "ko_zero_drift_147_of_147": True,
            "so_and_z_so_count_in_ramdisk": so_cnt,
            "stripped_legacy_stage1_payloads_count": len(stripped_entries),
            "oled_blank": 0,
        }
    finally:
        cleanup_dir_safe(td)


def main() -> int:
    BT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    probe_flags = [
        "-DCLEAN_ROOT_00C=1",
        "-DOLED_BLANK=0",
        "-DHDC_FIRST_CONTACT_GUARD=1",
    ]

    targets = [
        ("hmos-probe", WT_ROOT / "bsp/typec-charging/src/vb/vb_src/dijun_init.c", OUT_DIR / "hmos-probe", probe_flags),
        ("dijun_kmod_loader", WT_ROOT / "bsp/perf-standby/src/dijun_kmod_loader.c", OVL_DIR / "system_b/system/bin/dijun_kmod_loader", ["-pthread"]),
        ("storage-ram-launcher", WT_ROOT / "bsp/perf-standby/src/storage_ram_launcher.c", OVL_DIR / "system_b/system/bin/storage-ram-launcher", []),
        ("dijun_data_seed", WT_ROOT / "bsp/perf-standby/src/dijun_data_seed.c", OVL_DIR / "vendor_b/bin/dijun_data_seed", []),
        ("dijun_sidecar_wait", WT_ROOT / "bsp/perf-standby/src/dijun_sidecar_wait.c", OVL_DIR / "vendor_b/bin/dijun_sidecar_wait", []),
        ("dijun_wmt_init", WT_ROOT / "bsp/perf-standby/src/dijun_wmt_init.c", OVL_DIR / "vendor_b/bin/dijun_wmt_init", []),
        ("dijun_usb_udc_guard", WT_ROOT / "bsp/typec-charging/src/usb_guard/dijun_usb_udc_guard.c", OVL_DIR / "vendor_b/bin/dijun_usb_udc_guard", []),
    ]
    if "--include-dev-tests" in sys.argv:
        targets.append(("dijun_00c_bootchain_ondevice_test", WT_ROOT / "bsp/perf-standby/src/dijun_00c_bootchain_ondevice_test.c", OUT_DIR / "dijun_00c_bootchain_ondevice_test", []))

    bin_reports = []
    for name, src, dst, extra in targets:
        rep = dual_compile_static_arm64(name, src, dst, extra)
        bin_reports.append(rep)
        print(f"[Gate3 R1==R2] {name}: {rep['bytes']} B sha256={rep['sha256_r2'][:16]}", flush=True)

    vb_rep = pack_clean_vendor_boot(OUT_DIR / "hmos-probe", bin_reports[0]["sha256_r2"])
    print(
        f"[Gate3 vendor_boot] {vb_rep['bytes']} B sha256={vb_rep['sha256_r2'][:16]} "
        f"ramdisk_lz4={vb_rep['ramdisk_lz4_bytes']} B stripped_legacy={vb_rep['stripped_legacy_stage1_payloads_count']}",
        flush=True,
    )

    out_json = PROD_ROOT / "DETERMINISTIC-BUILD-GATE3.json"
    out_json.write_text(
        json.dumps({"gate3_deterministic_r1_eq_r2": True, "binaries": bin_reports, "vendor_boot": vb_rep}, indent=2) + "\n",
        encoding="utf-8",
    )
    print("GATE3_DETERMINISTIC_BUILD=PASS", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
