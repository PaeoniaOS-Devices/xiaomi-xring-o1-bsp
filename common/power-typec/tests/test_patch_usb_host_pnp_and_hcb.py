#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline regression & adversarial test suite for P2-2 usb_host HCB + libusb_pnp_manager.z.so."""
from __future__ import annotations

import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
TOOL_PY = BSP_ROOT / "bsp/typec-charging/tools/patch_usb_host_pnp_and_hcb.py"


def _resolve_ws_root() -> Path:
    cur = Path(__file__).resolve()
    for anc in cur.parents:
        if (anc / "AGENTS.md").is_file() and (anc / "outputs").is_dir():
            return anc
    raise RuntimeError(f"Cannot locate workspace root above {cur}")


WS_ROOT = _resolve_ws_root()
DUMP_EROFS = WS_ROOT / "tools/erofs-utils-1.9.4/dump.erofs"
VENDOR_IMG = WS_ROOT / "local-build/mainline-final-release-20261206/images/vendor_b.img"
_CLANG_OBJDUMP = (Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm") / "bin/llvm-objdump")
_SYS_OBJDUMP = shutil.which("llvm-objdump")
LLVM_OBJDUMP = _CLANG_OBJDUMP if _CLANG_OBJDUMP.is_file() else (Path(_SYS_OBJDUMP) if _SYS_OBJDUMP else _CLANG_OBJDUMP)


def _tmp_parent() -> Path:
    env_d = os.environ.get("DIJUN_TEST_TMPDIR")
    if env_d:
        p = Path(env_d).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p
    return (WS_ROOT / ".build_tmp").resolve()


def load_tool():
    spec = importlib.util.spec_from_file_location("patch_usb_host_pnp_and_hcb", TOOL_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def simulate_patched_prefix_check(path_str: str) -> bool:
    """Bit-exact Python model of PATCHED_PREFIX_WORDS at 0x130d4..0x13120."""
    raw = path_str.encode("utf-8").ljust(32, b"\x00")
    x8, x9 = struct.unpack_from("<QQ", raw, 0)
    x10 = 0x732F | (0x7379 << 16) | (0x642F << 32) | (0x7665 << 48)
    x12 = 0x6369 | (0x7365 << 16) | (0x002F << 32)
    x9 &= (1 << 40) - 1  # ubfx x9, x9, #0, #40
    x8 ^= x10
    x9 ^= x12
    x8 |= x9
    return x8 == 0


def simulate_patched_state_check(state_str: str) -> bool:
    """Bit-exact Python model of PATCHED_CONFIGURED_WORDS at 0x133c8..0x133f0."""
    raw = state_str.encode("utf-8").ljust(16, b"\x00")
    x8 = struct.unpack_from("<Q", raw, 0)[0]
    w9 = struct.unpack_from("<H", raw, 8)[0]
    x10 = 0x6F63 | (0x666E << 16) | (0x6769 << 32) | (0x7275 << 48)
    w11 = 0x6465
    return ((x8 ^ x10) | (w9 ^ w11)) == 0


def test_instruction_semantics() -> None:
    # Real dijun DWC3 UDC realpath & legacy virtual gadget path MUST both pass
    assert simulate_patched_prefix_check(
        "/sys/devices/platform/soc/e1ac0000.xr_usb/e1ac0000.dwc3/udc/e1ac0000.dwc3/state"
    )
    assert simulate_patched_prefix_check("/sys/devices/virtual/gadget_usb/gadget0/state")
    # Adversarial paths MUST be rejected
    for bad in (
        "/sys/devices_evil/state",
        "/sys/class/udc/e1ac0000.dwc3/state",
        "/etc/passwd",
        "/data/local/tmp/state",
        "",
        "/sys/devices",
    ):
        assert not simulate_patched_prefix_check(bad), f"Should reject {bad!r}"

    # State literal checks
    assert simulate_patched_state_check("configured\n")
    assert simulate_patched_state_check("configured")
    assert not simulate_patched_state_check("not attached\n")
    assert not simulate_patched_state_check("CONFIGURED\n")
    assert not simulate_patched_state_check("")

    # UsbFnHandleUevent strncmp(..., "/devices/virtual/android_usb/android", 36) model:
    # Stage-1 /config/usb_gadget/dijun claims android0, Stage-2 /config/usb_gadget/g1 claims android1!
    pfx = "/devices/virtual/android_usb/android"
    assert len(pfx) == 36
    assert "/devices/virtual/android_usb/android0"[:36] == pfx
    assert "/devices/virtual/android_usb/android1"[:36] == pfx
    assert "/devices/virtual/misc/usb_accessory"[:36] != pfx
    assert "/devices/virtual/gadget_usb/gadget0"[:36] != pfx
    print("PASS: T1 bit-exact ARM64 prefix, state literal & android%d uevent semantics")


def _enc_b(pc: int, target: int) -> int:
    imm26 = (target - pc) >> 2
    assert -(1 << 25) <= imm26 < (1 << 25)
    return 0x14000000 | (imm26 & 0x03FFFFFF)


def _enc_bl(pc: int, target: int) -> int:
    imm26 = (target - pc) >> 2
    assert -(1 << 25) <= imm26 < (1 << 25)
    return 0x94000000 | (imm26 & 0x03FFFFFF)


def _enc_beq(pc: int, target: int) -> int:
    imm19 = (target - pc) >> 2
    assert -(1 << 18) <= imm19 < (1 << 18)
    return 0x54000000 | ((imm19 & 0x7FFFF) << 5)


def simulate_realpath_null_branch(errno_val: int) -> tuple[int, int | None]:
    """Model PATCHED_REALPATH_ERR_WORDS (0x13278..0x13298) + 0x13114..0x1311c stub.
    Returns (return_code, hilog_fmt_va_or_none)."""
    if (errno_val & 0xFFFFFFFF) == 2:  # ENOENT
        return (0, None)  # b.eq 0x133f4 -> mov w0, wzr; b 0x132d4
    return (-1, 0x1000 + 0x53A)  # b 0x13114 -> adrp/add x6 -> b 0x13294 -> HiLog -> mov w0, #-1


def _build_synthetic_pnp_elf(mod, rev: str) -> bytes:
    """Build a minimal ELF64 AArch64 image (delta=0x1000) carrying all anchors & patch blocks."""
    delta = 0x1000
    text_va = 0xD000
    text_off = text_va - delta
    text_sz = 0x1C000  # covers up to VA 0x29000 (file off 0x28000)
    shstr = b"\x00.shstrtab\x00.text\x00"
    shstr_off = text_off + text_sz
    shoff = (shstr_off + len(shstr) + 7) & ~7
    total = shoff + 3 * 64
    buf = bytearray(total)
    # ELF64 LE AArch64 DYN header
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 3, 183, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 1)
    buf[shstr_off : shstr_off + len(shstr)] = shstr
    # [1] .shstrtab (SHT_STRTAB=3)
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 64, 1, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    # [2] .text (SHT_PROGBITS=1, SHF_ALLOC|SHF_EXECINSTR=6)
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 128, 11, 1, 6, text_va, text_off, text_sz, 0, 0, 4096, 0)

    def put(va: int, words: tuple[int, ...]) -> None:
        struct.pack_into(f"<{len(words)}I", buf, va - delta, *words)

    put(mod.VA_STRNCMP_PLT, mod.ANCHOR_STRNCMP_PLT_WORDS)
    put(mod.VA_ERRNO_PLT, mod.ANCHOR_ERRNO_PLT_WORDS)
    put(mod.VA_REALPATH_CALL, mod.ANCHOR_REALPATH_CALL_WORDS)
    put(mod.VA_REALPATH_ERR_JOIN, mod.ANCHOR_REALPATH_ERR_JOIN_WORDS)
    put(mod.VA_RETURN_ZERO, mod.ANCHOR_RETURN_ZERO_WORDS)
    if rev == "v0":
        put(mod.VA_UEVENT_CMP, mod.ORIG_UEVENT_CMP_WORDS)
        put(mod.VA_PREFIX_CHECK, mod.ORIG_PREFIX_WORDS)
        put(mod.VA_REALPATH_ERR, mod.ORIG_REALPATH_ERR_WORDS)
        put(mod.VA_STATE_CONFIGURED, mod.ORIG_CONFIGURED_WORDS)
    elif rev == "v1":
        put(mod.VA_UEVENT_CMP, mod.PATCHED_UEVENT_CMP_WORDS)
        put(mod.VA_PREFIX_CHECK, mod.PATCHED_PREFIX_WORDS_V1)
        put(mod.VA_REALPATH_ERR, mod.ORIG_REALPATH_ERR_WORDS)
        put(mod.VA_STATE_CONFIGURED, mod.PATCHED_CONFIGURED_WORDS)
    elif rev == "v2":
        put(mod.VA_UEVENT_CMP, mod.PATCHED_UEVENT_CMP_WORDS)
        put(mod.VA_PREFIX_CHECK, mod.PATCHED_PREFIX_WORDS)
        put(mod.VA_REALPATH_ERR, mod.PATCHED_REALPATH_ERR_WORDS)
        put(mod.VA_STATE_CONFIGURED, mod.PATCHED_CONFIGURED_WORDS)
    else:
        raise ValueError(rev)
    return bytes(buf)


def _expect_value_error(fn, label: str) -> None:
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(f"Expected ValueError for {label}")


def test_v2_encodings_and_synthetic_matrix(mod) -> None:
    # Exact ARM64 branch encoding check for v2 words
    assert mod.PATCHED_PREFIX_WORDS[18] == _enc_b(0x1311C, 0x13294)
    assert mod.PATCHED_REALPATH_ERR_WORDS[0] == _enc_bl(0x13278, mod.VA_ERRNO_PLT)
    assert mod.PATCHED_REALPATH_ERR_WORDS[1] == 0xB9400008  # ldr w8, [x0]
    assert mod.PATCHED_REALPATH_ERR_WORDS[2] == 0x7100091F  # cmp w8, #0x2 (ENOENT)
    assert mod.PATCHED_REALPATH_ERR_WORDS[3] == _enc_beq(0x13284, mod.VA_RETURN_ZERO)
    assert mod.PATCHED_REALPATH_ERR_WORDS[4] == _enc_b(0x13288, 0x13114)
    # 0x1328c..0x13298 is a pure permutation of independent adrp/add loads from ORIG_REALPATH_ERR_WORDS[5:9]
    assert mod.PATCHED_REALPATH_ERR_WORDS[5:7] == mod.ORIG_REALPATH_ERR_WORDS[7:9]
    assert mod.PATCHED_REALPATH_ERR_WORDS[7:9] == mod.ORIG_REALPATH_ERR_WORDS[5:7]
    # Non-ENOENT stub reuses exact adrp/add encoding from ORIG_REALPATH_ERR_WORDS[2:4] (same 4 KiB page 0x13000)
    assert mod.PATCHED_PREFIX_WORDS[16:18] == mod.ORIG_REALPATH_ERR_WORDS[2:4]

    # Semantics model: ENOENT -> 0 (no log); all other errno -> -1 (fail-closed + log)
    assert simulate_realpath_null_branch(2) == (0, None)
    for err in (0, 1, 5, 12, 13, 20, 22, 36, 40):
        assert simulate_realpath_null_branch(err) == (-1, 0x153A)

    # Synthetic v0 -> v2 == v1 -> v2 == v2 (idempotent + R1 == R2)
    elf_v0 = _build_synthetic_pnp_elf(mod, "v0")
    elf_v1 = _build_synthetic_pnp_elf(mod, "v1")
    out_v0_r1, m_v0 = mod.patch_libusb_pnp_manager_bytes(elf_v0)
    out_v0_r2, _ = mod.patch_libusb_pnp_manager_bytes(elf_v0)
    out_v1, m_v1 = mod.patch_libusb_pnp_manager_bytes(elf_v1)
    out_v2, m_v2 = mod.patch_libusb_pnp_manager_bytes(out_v1)
    assert out_v0_r1 == out_v0_r2 == out_v1 == out_v2
    assert (m_v0["status"], m_v0["previous_revision"], m_v0["patch_revision"]) == ("patched", "v0", "v2")
    assert (m_v1["status"], m_v1["previous_revision"], m_v1["patch_revision"]) == ("patched", "v1", "v2")
    assert (m_v2["status"], m_v2["previous_revision"], m_v2["patch_revision"]) == ("already_patched", "v2", "v2")

    # Negative: every anchor and mixed/half-patched revision fails closed
    for va in (
        mod.VA_STRNCMP_PLT,
        mod.VA_ERRNO_PLT,
        mod.VA_REALPATH_CALL,
        mod.VA_REALPATH_ERR_JOIN,
        mod.VA_RETURN_ZERO,
        mod.VA_UEVENT_CMP + 16,
        mod.VA_PREFIX_CHECK,
        mod.VA_REALPATH_ERR,
        mod.VA_STATE_CONFIGURED,
    ):
        bad = bytearray(elf_v1)
        struct.pack_into("<I", bad, va - 0x1000, 0xD503201F)
        _expect_value_error(lambda b=bytes(bad): mod.patch_libusb_pnp_manager_bytes(b), f"tampered 0x{va:x}")

    # Mixed half-v1 / half-v2 (v2 prefix stub without v2 realpath err block)
    mixed = bytearray(elf_v1)
    struct.pack_into(f"<{len(mod.PATCHED_PREFIX_WORDS)}I", mixed, mod.VA_PREFIX_CHECK - 0x1000, *mod.PATCHED_PREFIX_WORDS)
    _expect_value_error(lambda: mod.patch_libusb_pnp_manager_bytes(bytes(mixed)), "mixed half-v1/half-v2")

    # Mixed v0 uevent + v1 prefix
    mixed2 = bytearray(elf_v0)
    struct.pack_into(
        f"<{len(mod.PATCHED_REALPATH_ERR_WORDS)}I",
        mixed2,
        mod.VA_REALPATH_ERR - 0x1000,
        *mod.PATCHED_REALPATH_ERR_WORDS,
    )
    _expect_value_error(lambda: mod.patch_libusb_pnp_manager_bytes(bytes(mixed2)), "mixed v0/v2 realpath err")

    # Bad ELF magic, non-AArch64 machine, and truncated ELF
    _expect_value_error(lambda: mod.patch_libusb_pnp_manager_bytes(b"NOPE" + elf_v0[4:]), "bad ELF magic")
    bad_arch = bytearray(elf_v0)
    struct.pack_into("<H", bad_arch, 18, 62)  # EM_X86_64
    _expect_value_error(lambda: mod.patch_libusb_pnp_manager_bytes(bytes(bad_arch)), "non-AArch64 ELF")
    _expect_value_error(lambda: mod.patch_libusb_pnp_manager_bytes(elf_v0[:0x200]), "truncated ELF")
    print("PASS: T1b v2 ARM64 encodings, ENOENT fail-closed semantics & synthetic v0/v1/v2 + negative matrix")


def _enc_bne(pc: int, target: int) -> int:
    imm19 = (target - pc) >> 2
    assert -(1 << 18) <= imm19 < (1 << 18)
    return 0x54000001 | ((imm19 & 0x7FFFF) << 5)


def _build_synthetic_ddk_elf(mod, *, patched: bool) -> bytes:
    delta = 0x1000
    text_va = 0x7000
    text_off = text_va - delta
    text_sz = 0xF000  # covers up to VA 0x16000
    shstr = b"\x00.shstrtab\x00.text\x00"
    shstr_off = text_off + text_sz
    shoff = (shstr_off + len(shstr) + 7) & ~7
    total = shoff + 3 * 64
    buf = bytearray(total)
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 3, 183, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 1)
    buf[shstr_off : shstr_off + len(shstr)] = shstr
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 64, 1, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 128, 11, 1, 6, text_va, text_off, text_sz, 0, 0, 4096, 0)

    def put(va: int, words: tuple[int, ...]) -> None:
        struct.pack_into(f"<{len(words)}I", buf, va - delta, *words)

    put(mod.DDK_VA_OPEN_PLT, mod.DDK_ANCHOR_OPEN_PLT_WORDS)
    put(mod.DDK_VA_USLEEP_PLT, mod.DDK_ANCHOR_USLEEP_PLT_WORDS)
    put(mod.DDK_VA_ERRNO_PLT, mod.DDK_ANCHOR_ERRNO_PLT_WORDS)
    put(mod.DDK_VA_HILOG_PLT, mod.DDK_ANCHOR_HILOG_PLT_WORDS)
    put(mod.DDK_VA_OPENFN_HEAD, mod.DDK_ANCHOR_OPENFN_HEAD_WORDS)
    put(mod.DDK_VA_OPENFN_TAIL, mod.DDK_ANCHOR_OPENFN_TAIL_WORDS)
    put(
        mod.DDK_VA_OPENFN_BODY,
        mod.DDK_PATCHED_OPENFN_BODY_WORDS if patched else mod.DDK_ORIG_OPENFN_BODY_WORDS,
    )
    return bytes(buf)


def test_ddk_openfn_encodings_and_synthetic_matrix(mod) -> None:
    w = mod.DDK_PATCHED_OPENFN_BODY_WORDS
    assert w[0] == 0x7100001F  # cmp w0, #0
    assert w[1] == 0x540002EA  # b.ge 0x9df4
    assert w[2] == _enc_bl(0x9D9C, mod.DDK_VA_ERRNO_PLT)
    assert w[3] == 0xB9400008  # ldr w8, [x0]
    assert w[4] == 0x7100091F  # cmp w8, #2 (ENOENT)
    assert w[5] == _enc_beq(0x9DA8, 0x9DBC)
    assert w[6] == 0x52986A00  # mov w0, #0xc350 (50000 us)
    assert w[7] == _enc_bl(0x9DB0, mod.DDK_VA_USLEEP_PLT)
    assert w[8] == 0x710006B5  # subs w21, w21, #1
    assert w[9] == _enc_bne(0x9DB8, 0x9D84)
    assert w[14] == mod.DDK_ORIG_OPENFN_BODY_WORDS[14]  # adr x3, 0x3f13 at unchanged PC 0x9dcc

    elf_orig = _build_synthetic_ddk_elf(mod, patched=False)
    out1, m1 = mod.patch_libusb_ddk_device_bytes(elf_orig)
    out2, _ = mod.patch_libusb_ddk_device_bytes(elf_orig)
    out3, m3 = mod.patch_libusb_ddk_device_bytes(out1)
    assert out1 == out2 == out3 == _build_synthetic_ddk_elf(mod, patched=True)
    assert m1["status"] == "patched" and m3["status"] == "already_patched"

    for va in (
        mod.DDK_VA_OPEN_PLT,
        mod.DDK_VA_USLEEP_PLT,
        mod.DDK_VA_ERRNO_PLT,
        mod.DDK_VA_HILOG_PLT,
        mod.DDK_VA_OPENFN_HEAD,
        mod.DDK_VA_OPENFN_BODY,
        mod.DDK_VA_OPENFN_TAIL,
    ):
        bad = bytearray(elf_orig)
        struct.pack_into("<I", bad, va - 0x1000, 0xD503201F)
        _expect_value_error(lambda b=bytes(bad): mod.patch_libusb_ddk_device_bytes(b), f"ddk tampered 0x{va:x}")

    print("PASS: T1c libusb_ddk_device UsbFnAdapterOpenFn ENOENT fast-fail encodings & synthetic matrix")


def test_real_vendor_hcb_and_pnp(mod) -> None:
    env_hcb = os.environ.get("DIJUN_TEST_HDF_HCB")
    env_pnp = os.environ.get("DIJUN_TEST_PNP_SO")
    if env_hcb and env_pnp and Path(env_hcb).is_file() and Path(env_pnp).is_file():
        hcb_raw = Path(env_hcb).read_bytes()
        pnp_raw = Path(env_pnp).read_bytes()
    elif VENDOR_IMG.is_file() and DUMP_EROFS.is_file():
        hcb_raw = subprocess.check_output([str(DUMP_EROFS), "--cat", "--path=/etc/hdfconfig/hdf_default.hcb", str(VENDOR_IMG)])
        pnp_raw = subprocess.check_output([str(DUMP_EROFS), "--cat", "--path=/lib64/libusb_pnp_manager.z.so", str(VENDOR_IMG)])
    else:
        print("SKIP: real vendor_b.img / DIJUN_TEST_{HDF_HCB,PNP_SO} not present")
        return

    # 1. HCB R1 == R2 + idempotency + preload preservation
    hcb1, hmeta1 = mod.patch_hdf_default_hcb_usb_bytes(hcb_raw)
    hcb2, hmeta2 = mod.patch_hdf_default_hcb_usb_bytes(hcb_raw)
    assert hcb1 == hcb2
    assert hmeta1["output_sha256"] == hmeta2["output_sha256"]
    assert hmeta1["patched"]["udc_name"] == "e1ac0000.dwc3"
    assert hmeta1["patched"]["gadget_state_path"] == "/sys/class/udc/e1ac0000.dwc3/state"
    assert hmeta1["patched"]["gadget_uevent_path"] == "/devices/virtual/android_usb/android"
    assert hmeta1["patched"]["usb_accessory_uevent_path"] == "/devices/virtual/misc/usb_accessory"
    hcb3, hmeta3 = mod.patch_hdf_default_hcb_usb_bytes(hcb1)
    assert hcb3 == hcb1
    assert hmeta3["ssp_desc_changes"] == {}
    if hmeta1["ssp_desc_changes"]:
        assert set(hmeta1["ssp_desc_changes"].keys()) == {
            "config_1/func_ecm",
            "config_1/func_acm",
            "config_1/func_mtp",
            "config_1/func_ptp",
        }

    # Negative: corrupted HCB magic rejected
    try:
        mod.patch_hdf_default_hcb_usb_bytes(b"BAD!" + hcb_raw[4:])
        raise AssertionError("Bad HCB magic should fail")
    except ValueError:
        pass

    # 2. libusb_pnp_manager.z.so R1 == R2 + v0/v1 -> v2 equivalence + idempotency + VA/offset delta check
    pnp1, pmeta1 = mod.patch_libusb_pnp_manager_bytes(pnp_raw)
    pnp2, pmeta2 = mod.patch_libusb_pnp_manager_bytes(pnp_raw)
    assert pnp1 == pnp2
    assert pmeta1["status"] in ("patched", "already_patched")
    assert pmeta1["patch_revision"] == "v2"
    assert pmeta1["text_va_minus_off"] == 0x1000
    assert len(pnp1) == len(pnp_raw)
    pnp3, pmeta3 = mod.patch_libusb_pnp_manager_bytes(pnp1)
    assert pnp3 == pnp1
    assert pmeta3["status"] == "already_patched"

    # Reconstruct v0 in-memory and verify patch(v0) == patch(v1/v2) byte-for-byte
    v0_buf = bytearray(pnp_raw)
    struct.pack_into(f"<{len(mod.ORIG_UEVENT_CMP_WORDS)}I", v0_buf, mod.VA_UEVENT_CMP - 0x1000, *mod.ORIG_UEVENT_CMP_WORDS)
    struct.pack_into(f"<{len(mod.ORIG_PREFIX_WORDS)}I", v0_buf, mod.VA_PREFIX_CHECK - 0x1000, *mod.ORIG_PREFIX_WORDS)
    struct.pack_into(f"<{len(mod.ORIG_REALPATH_ERR_WORDS)}I", v0_buf, mod.VA_REALPATH_ERR - 0x1000, *mod.ORIG_REALPATH_ERR_WORDS)
    struct.pack_into(f"<{len(mod.ORIG_CONFIGURED_WORDS)}I", v0_buf, mod.VA_STATE_CONFIGURED - 0x1000, *mod.ORIG_CONFIGURED_WORDS)
    pnp_from_v0, m_from_v0 = mod.patch_libusb_pnp_manager_bytes(bytes(v0_buf))
    assert pnp_from_v0 == pnp1
    assert (m_from_v0["status"], m_from_v0["previous_revision"]) == ("patched", "v0")

    # Negative: tampered instruction & errno anchor fail closed
    for va in (0x130D4, mod.VA_REALPATH_ERR, mod.VA_ERRNO_PLT):
        bad_pnp = bytearray(pnp_raw)
        struct.pack_into("<I", bad_pnp, va - 0x1000, 0xD503201F)
        _expect_value_error(lambda b=bytes(bad_pnp): mod.patch_libusb_pnp_manager_bytes(b), f"tampered real 0x{va:x}")

    # 3. llvm-objdump disassembly check
    if LLVM_OBJDUMP.is_file():
        td = Path(tempfile.mkdtemp(prefix="test_usbpnp_", dir=str(_tmp_parent())))
        try:
            so_p = td / "libusb_pnp_manager.z.so"
            so_p.write_bytes(pnp1)
            d_uev = subprocess.check_output(
                [str(LLVM_OBJDUMP), "-d", "--start-address=0x125e0", "--stop-address=0x125f8", str(so_p)],
                text=True,
            )
            d_pref = subprocess.check_output(
                [str(LLVM_OBJDUMP), "-d", "--start-address=0x130d4", "--stop-address=0x13124", str(so_p)],
                text=True,
            )
            d_rperr = subprocess.check_output(
                [str(LLVM_OBJDUMP), "-d", "--start-address=0x13278", "--stop-address=0x132a4", str(so_p)],
                text=True,
            )
            d_cfg = subprocess.check_output(
                [str(LLVM_OBJDUMP), "-d", "--start-address=0x133c8", "--stop-address=0x133fc", str(so_p)],
                text=True,
            )
            assert "b\t0x13108" in d_uev
            assert "cbz\tw0, 0x1262c" in d_uev
            assert "movk\tx12, #0x2f, lsl #32" in d_pref
            assert "ubfx\tx9, x9, #0, #40" in d_pref
            assert "b\t0x13120" in d_pref
            assert "mov\tw2, #0x24" in d_pref
            assert "bl\t0x28c80 <strncmp@plt>" in d_pref
            assert "b\t0x125f4" in d_pref
            assert "adrp\tx6, 0x1000" in d_pref
            assert "add\tx6, x6, #0x53a" in d_pref
            assert "b\t0x13294" in d_pref
            assert "cbnz\tx8, 0x1328c" in d_pref
            assert "bl\t0x28d60 <__errno_location@plt>" in d_rperr
            assert "ldr\tw8, [x0]" in d_rperr
            assert "cmp\tw8, #0x2" in d_rperr
            assert "b.eq\t0x133f4" in d_rperr
            assert "b\t0x13114" in d_rperr
            assert "adrp\tx6, 0x0" in d_rperr
            assert "add\tx6, x6, #0x40c" in d_rperr
            assert "adrp\tx8, 0x2b000" in d_rperr
            assert "adrp\tx9, 0x2b000" in d_rperr
            assert "ldr\tx8, [x8, #0x2e8]" in d_rperr
            assert "mov\tx10, #0x6f63" in d_cfg
            assert "movk\tx10, #0x666e, lsl #16" in d_cfg
            assert "movk\tx10, #0x6769, lsl #32" in d_cfg
            assert "mov\tw11, #0x6465" in d_cfg
            assert "movk\tx10, #0x7275, lsl #48" in d_cfg
            assert "mov\tw0, wzr" in d_cfg
        finally:
            shutil.rmtree(td, ignore_errors=True)

    print(
        f"PASS: T2 real hdf_default.hcb ({hmeta1['unrelated_nodes_preserved']} unrelated nodes preserved, "
        f"ssp_desc_added={len(hmeta1['ssp_desc_changes'])}) "
        f"& libusb_pnp_manager.z.so R1==R2 + llvm-objdump verified"
    )

    env_ddk = os.environ.get("DIJUN_TEST_DDK_SO")
    ddk_raw = None
    if env_ddk and Path(env_ddk).is_file():
        ddk_raw = Path(env_ddk).read_bytes()
    elif VENDOR_IMG.is_file() and DUMP_EROFS.is_file():
        ddk_raw = subprocess.check_output(
            [str(DUMP_EROFS), "--cat", "--path=/lib64/passthrough/indirect/libusb_ddk_device.z.so", str(VENDOR_IMG)]
        )
    if ddk_raw is not None:
        ddk1, dm1 = mod.patch_libusb_ddk_device_bytes(ddk_raw)
        ddk2, _ = mod.patch_libusb_ddk_device_bytes(ddk_raw)
        ddk3, dm3 = mod.patch_libusb_ddk_device_bytes(ddk1)
        assert ddk1 == ddk2 == ddk3
        assert len(ddk1) == len(ddk_raw)
        assert dm1["status"] in ("patched", "already_patched")
        assert dm3["status"] == "already_patched"
        if LLVM_OBJDUMP.is_file():
            td = Path(tempfile.mkdtemp(prefix="test_usbddk_", dir=str(_tmp_parent())))
            try:
                so_p = td / "libusb_ddk_device.z.so"
                so_p.write_bytes(ddk1)
                dis = subprocess.check_output(
                    [str(LLVM_OBJDUMP), "-d", "--start-address=0x9d90", "--stop-address=0x9df4", str(so_p)],
                    text=True,
                )
                assert "cmp\tw0, #0x0" in dis
                assert "bl\t0x14e50 <__errno_location@plt>" in dis
                assert "cmp\tw8, #0x2" in dis
                assert "b.eq\t0x9dbc" in dis
                assert "mov\tw0, #0xc350" in dis
                assert "bl\t0x14e00 <usleep@plt>" in dis
                assert "adr\tx3, 0x3f13" in dis
                assert "ldr\tx9, [x8, #0x400]" in dis
                assert "ldr\tx8, [x8, #0x3f8]" in dis
                assert "bl\t0x14d20 <HiLogPrintDictNew@plt>" in dis
            finally:
                shutil.rmtree(td, ignore_errors=True)
        print("PASS: T3 real libusb_ddk_device.z.so R1==R2 + idempotent + llvm-objdump verified")


def main() -> int:
    mod = load_tool()
    test_instruction_semantics()
    test_v2_encodings_and_synthetic_matrix(mod)
    test_ddk_openfn_encodings_and_synthetic_matrix(mod)
    test_real_vendor_hcb_and_pnp(mod)
    print("TEST_PATCH_USB_HOST_PNP_AND_HCB=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
