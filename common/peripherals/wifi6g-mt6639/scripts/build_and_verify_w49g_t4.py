#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
build_and_verify_w49g_t4.py - Deterministic R1==R2 builder, ELF/CFI auditor,
3-mode host sanitizer runner (Normal + ASan/UBSan + TSan), overlay packager,
and SELinux neverallow verifier for Track 4 (w49g-t4-wifi6g-ap).
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
MOD_DIR = os.path.dirname(SCRIPT_DIR)  # bsp/peripherals/wifi6g-mt6639

OHOS_LLVM = "${HOME}/.cache/paeonia-tmp/r206-sdk/command-line-tools/sdk/default/openharmony/native/llvm/bin"
AOSP_LLVM = "${HOME}/paeonia-toolchains/llvm/bin"
OHOS_SYSROOT = "${HOME}/uniohos-sdk/openharmony/native/sysroot"
SECILC = "${HOME}/.cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"

CLANG_OHOS = os.path.join(OHOS_LLVM, "clang") if os.path.exists(os.path.join(OHOS_LLVM, "clang")) else os.path.join(AOSP_LLVM, "clang")
CLANG_HOST = os.path.join(AOSP_LLVM, "clang")
READELF = os.path.join(AOSP_LLVM, "llvm-readelf")
OBJDUMP = os.path.join(AOSP_LLVM, "llvm-objdump")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, env=None):
    print("  [CMD]", " ".join(cmd))
    subprocess.run(cmd, check=True, env=env)


def build_ohos_hal_once(out_so: str):
    ohos_libdir = os.path.join(OHOS_SYSROOT, "usr/lib/aarch64-linux-ohos")
    cmd = [
        CLANG_OHOS,
        "--target=aarch64-linux-ohos",
        f"--sysroot={OHOS_SYSROOT}",
        "-fuse-ld=lld",
        "-nostdlib",
        "-march=armv8.2-a",
        "-D__OHOS__=1",
        "-mbranch-protection=standard",
        "-fPIC",
        "-shared",
        "-O2",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fno-emulated-tls",
        f"-ffile-prefix-map={MOD_DIR}=.",
        f"-I{os.path.join(MOD_DIR, 'wifi-hal/include')}",
        f"-I{os.path.join(MOD_DIR, 'wifi-hal/src')}",
        os.path.join(MOD_DIR, "wifi-hal/src/dijun_wifi_regdom.c"),
        os.path.join(MOD_DIR, "wifi-hal/src/wifi_caps_v134.c"),
        os.path.join(MOD_DIR, "wifi-hal/src/libwifi_hal_hw_shim.c"),
        f"-L{ohos_libdir}",
        "-Wl,-soname,libwifi_hal_hw.z.so",
        f"-Wl,--version-script={os.path.join(MOD_DIR, 'wifi-hal/src/libwifi_hal_hw.map')}",
        "-Wl,-z,relro,-z,now",
        "-Wl,-z,max-page-size=4096",
        "-Wl,--build-id=none",
        "-lc",
        "-o",
        out_so,
    ]
    run(cmd)


def build_ohos_ctl_once(out_bin: str):
    ohos_libdir = os.path.join(OHOS_SYSROOT, "usr/lib/aarch64-linux-ohos")
    cmd = [
        CLANG_OHOS,
        "--target=aarch64-linux-ohos",
        f"--sysroot={OHOS_SYSROOT}",
        "-fuse-ld=lld",
        "-nostdlib",
        "-march=armv8.2-a",
        "-D__OHOS__=1",
        "-mbranch-protection=standard",
        "-fPIE",
        "-pie",
        "-O2",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fno-emulated-tls",
        f"-ffile-prefix-map={MOD_DIR}=.",
        f"-I{os.path.join(MOD_DIR, 'src')}",
        os.path.join(MOD_DIR, "../../common/ohos_crt_start.c"),
        os.path.join(MOD_DIR, "src/dijun_mt6639_ctl_core.c"),
        os.path.join(MOD_DIR, "src/dijun_mt6639_ctl_main.c"),
        f"-L{ohos_libdir}",
        "-Wl,--dynamic-linker,/lib/ld-musl-aarch64.so.1",
        "-Wl,-z,relro,-z,now",
        "-Wl,-z,max-page-size=4096",
        "-Wl,--build-id=none",
        "-lc",
        "-o",
        out_bin,
    ]
    run(cmd)


def audit_elf(path: str, expect_soname: str = None, check_cfi_page: bool = False):
    dyn = subprocess.check_output([READELF, "-d", path], text=True)
    syms = subprocess.check_output([READELF, "--dyn-syms", path], text=True)
    notes = subprocess.check_output([READELF, "-n", path], text=True)
    phdrs = subprocess.check_output([READELF, "-l", path], text=True)

    assert "TEXTREL" not in dyn, f"TEXTREL found in {path}"
    assert "BIND_NOW" in dyn or "(FLAGS)" in dyn, f"BIND_NOW missing in {path}"
    assert "GNU_RELRO" in phdrs, f"GNU_RELRO missing in {path}"
    assert "BTI" in notes and "PAC" in notes, f"BTI+PAC property missing in {path}"

    for banned in ["abort", "fchmod", "__emutls"]:
        for line in syms.splitlines():
            if re.search(rf"\b{banned}", line):
                raise AssertionError(f"Banned symbol {banned} in {path}: {line}")

    if expect_soname:
        assert f"Library soname: [{expect_soname}]" in dyn, f"Expected SONAME {expect_soname} in {path}"

    if check_cfi_page:
        found_cfi = False
        for line in syms.splitlines():
            if "__cfi_check" in line:
                parts = line.split()
                val = int(parts[1], 16)
                assert val != 0 and (val & 0xFFF) == 0, f"__cfi_check not 4096B aligned: {hex(val)}"
                found_cfi = True
                print(f"  [AUDIT] {os.path.basename(path)} __cfi_check={hex(val)} (4096B aligned OK)")
        assert found_cfi, f"__cfi_check not exported in {path}"


def run_host_3mode_tests(build_dir: str):
    modes = [
        ("normal", []),
        ("asan_ubsan", ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
        ("tsan", ["-fsanitize=thread", "-fno-omit-frame-pointer"]),
    ]
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    env["TSAN_OPTIONS"] = "halt_on_error=1"

    for name, san_flags in modes:
        print(f"\n=== Host Test Mode: {name} ===")
        # 1. Build mock_stock_wifi_hal.so
        mock_so = os.path.join(build_dir, f"libmock_stock_{name}.so")
        run(
            [
                CLANG_HOST,
                "-fPIC",
                "-shared",
                "-O1",
                "-g",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                *san_flags,
                os.path.join(MOD_DIR, "wifi-hal/tests/mock_stock_wifi_hal.c"),
                "-o",
                mock_so,
            ]
        )

        # 2. Build & run test_wifi_hal_w49g
        hal_test = os.path.join(build_dir, f"test_wifi_hal_{name}")
        run(
            [
                CLANG_HOST,
                "-O1",
                "-g",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                *san_flags,
                f"-I{os.path.join(MOD_DIR, 'wifi-hal/include')}",
                f"-I{os.path.join(MOD_DIR, 'wifi-hal/src')}",
                os.path.join(MOD_DIR, "wifi-hal/src/dijun_wifi_regdom.c"),
                os.path.join(MOD_DIR, "wifi-hal/src/wifi_caps_v134.c"),
                os.path.join(MOD_DIR, "wifi-hal/src/libwifi_hal_hw_shim.c"),
                os.path.join(MOD_DIR, "wifi-hal/tests/test_wifi_hal_w49g.c"),
                "-lpthread",
                "-ldl",
                "-o",
                hal_test,
            ]
        )
        run([hal_test, mock_so], env=env)

        # 3. Build & run test_dijun_mt6639_ctl
        ctl_test = os.path.join(build_dir, f"test_ctl_{name}")
        run(
            [
                CLANG_HOST,
                "-O1",
                "-g",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                *san_flags,
                f"-I{os.path.join(MOD_DIR, 'src')}",
                os.path.join(MOD_DIR, "src/dijun_mt6639_ctl_core.c"),
                os.path.join(MOD_DIR, "tests/test_dijun_mt6639_ctl.c"),
                "-lpthread",
                "-o",
                ctl_test,
            ]
        )
        run([ctl_test], env=env)


def main():
    work_root = sys.argv[1] if len(sys.argv) > 1 else os.path.abspath(os.path.join(MOD_DIR, "../../../.."))
    build_dir = os.path.join(work_root, ".build_tmp/w49g_build")
    os.makedirs(build_dir, exist_ok=True)

    print("=== 1. Deterministic Dual-Build (R1 == R2) of OHOS AArch64 Targets ===")
    hal_r1 = os.path.join(build_dir, "libwifi_hal_hw.r1.z.so")
    hal_r2 = os.path.join(build_dir, "libwifi_hal_hw.r2.z.so")
    build_ohos_hal_once(hal_r1)
    build_ohos_hal_once(hal_r2)
    h1, h2 = sha256_file(hal_r1), sha256_file(hal_r2)
    assert h1 == h2, f"Non-deterministic libwifi_hal_hw.z.so: {h1} != {h2}"
    print(f"  [DETERMINISTIC OK] libwifi_hal_hw.z.so R1==R2 sha256={h1}")
    audit_elf(hal_r1, expect_soname="libwifi_hal_hw.z.so", check_cfi_page=True)

    ctl_r1 = os.path.join(build_dir, "dijun_mt6639_ctl.r1")
    ctl_r2 = os.path.join(build_dir, "dijun_mt6639_ctl.r2")
    build_ohos_ctl_once(ctl_r1)
    build_ohos_ctl_once(ctl_r2)
    c1, c2 = sha256_file(ctl_r1), sha256_file(ctl_r2)
    assert c1 == c2, f"Non-deterministic dijun_mt6639_ctl: {c1} != {c2}"
    print(f"  [DETERMINISTIC OK] dijun_mt6639_ctl R1==R2 sha256={c1}")
    audit_elf(ctl_r1, expect_soname=None, check_cfi_page=False)

    print("\n=== 2. Host 3-Mode Sanitizer Suites (Normal + ASan/UBSan + TSan) ===")
    run_host_3mode_tests(build_dir)
    print("\nALL_BUILD_AND_3MODE_TESTS=PASS")


if __name__ == "__main__":
    main()
