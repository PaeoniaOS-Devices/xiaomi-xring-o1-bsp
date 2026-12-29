#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# build_touch_enhancer_arm64.sh - Deterministic R1 == R2 Dual-Length-Path OHOS AArch64 musl PIE
# cross-build and strict ELF gate for dijun_touch_enhancer (Wave H2 B-5).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MOD_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${1:-${HOME}/.cache/paeonia-tmp/waveh-w5/touch_enhancer_arm64_out}"
LOG_DIR="${OUT_DIR}/logs"
BUILD_TMP_BASE="${TOUCH_ENHANCER_TMPDIR:-${HOME}/.cache/paeonia-tmp/waveh-w5/touch_enhancer_build_tmp}"

SYSROOT="${OHOS_SYSROOT:-${HOME}/uniohos-sdk/openharmony/native/sysroot}"
LLD_PATH="${OHOS_LLD:-/usr/lib/llvm22/bin/ld.lld}"
DONOR_MUSL="${OHOS_DONOR_MUSL:-${HOME}/.cache/paeonia-tmp/r8_r10_3b_mitee_find/r8r9_extracted/ld-musl-aarch64.so.1}"

mkdir -p "${OUT_DIR}" "${LOG_DIR}" "${BUILD_TMP_BASE}"

cleanup_dir() {
    python3 - "$1" <<'PY'
import os, shutil, sys
p = sys.argv[1]
if os.path.exists(p):
    shutil.rmtree(p)
PY
}

DIR_R1="${BUILD_TMP_BASE}/r1"
DIR_R2="${BUILD_TMP_BASE}/r2_deterministic_extended_length_verification_dir_touch_enhancer"
cleanup_dir "${DIR_R1}"
cleanup_dir "${DIR_R2}"
mkdir -p "${DIR_R1}/src" "${DIR_R1}/include" "${DIR_R2}/src" "${DIR_R2}/include"

cp "${MOD_DIR}/include/dijun_touch_enhancer.h" "${DIR_R1}/include/"
cp "${MOD_DIR}/include/dijun_touch_enhancer.h" "${DIR_R2}/include/"
for src_f in dijun_touch_enhancer_core.c dijun_touch_enhancer_main.c; do
    cp "${MOD_DIR}/src/${src_f}" "${DIR_R1}/src/"
    cp "${MOD_DIR}/src/${src_f}" "${DIR_R2}/src/"
done
cp "${MOD_DIR}/../../common/ohos_crt_start.c" "${DIR_R1}/src/ohos_crt_start.c"
cp "${MOD_DIR}/../../common/ohos_crt_start.c" "${DIR_R2}/src/ohos_crt_start.c"

build_ohos_pie() {
    local bdir="$1"
    local out_bin="$2"
    (
        cd "${bdir}"
        clang --target=aarch64-linux-ohos -D__OHOS__ \
            -std=c11 -O2 -fno-builtin-bcmp \
            -fstack-protector-strong -mbranch-protection=bti+pac-ret+b-key \
            -fno-asynchronous-unwind-tables -fno-unwind-tables \
            -ffile-prefix-map="${bdir}=/src" \
            -Wall -Wextra -Werror \
            --sysroot="${SYSROOT}" -isystem "${SYSROOT}/usr/include" \
            -Iinclude -fPIE \
            -nostdlib --ld-path="${LLD_PATH}" \
            -Wl,-pie -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 \
            -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,-z,force-bti -Wl,--build-id=none \
            src/ohos_crt_start.c \
            src/dijun_touch_enhancer_core.c \
            src/dijun_touch_enhancer_main.c \
            -L"${SYSROOT}/usr/lib/aarch64-linux-ohos" -lc \
            -o "${out_bin}"
        llvm-strip --strip-unneeded "${out_bin}"
    )
}

BIN_R1="${DIR_R1}/dijun_touch_enhancer"
BIN_R2="${DIR_R2}/dijun_touch_enhancer"
build_ohos_pie "${DIR_R1}" "${BIN_R1}"
build_ohos_pie "${DIR_R2}" "${BIN_R2}"

SHA_R1="$(sha256sum "${BIN_R1}" | awk '{print $1}')"
SHA_R2="$(sha256sum "${BIN_R2}" | awk '{print $1}')"
cmp -s "${BIN_R1}" "${BIN_R2}"
{
    echo "R1_SHA256=${SHA_R1}"
    echo "R2_SHA256=${SHA_R2}"
    echo "R1_BYTES=$(wc -c < "${BIN_R1}")"
    echo "R1_EQ_R2=PASS"
} | tee "${LOG_DIR}/r1_r2_determinism.log"

cp "${BIN_R1}" "${OUT_DIR}/dijun_touch_enhancer"

python3 - "${OUT_DIR}/dijun_touch_enhancer" "${SYSROOT}/usr/lib/aarch64-linux-ohos/libc.so" "${DONOR_MUSL}" "${HOME}" > "${LOG_DIR}/elf_gate.log" <<'PY'
import os, re, struct, subprocess, sys

bin_path, sdk_libc, donor_musl, home_dir = sys.argv[1:5]

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout

def parse_dynsyms(elf_path, want_und):
    out = run(["readelf", "-Ws", "--dyn-syms", elf_path])
    syms = set()
    for line in out.splitlines():
        clean = re.sub(r"\[[^\]]+\]", "", line)
        parts = clean.split()
        if len(parts) >= 8 and parts[0].endswith(":"):
            is_und = (parts[6] == "UND")
            if is_und == want_und:
                name = parts[7].split("@")[0]
                if name:
                    syms.add(name)
    return syms

und = parse_dynsyms(bin_path, True)
sdk_def = parse_dynsyms(sdk_libc, False)
miss_sdk = sorted(und - sdk_def)
donor_checked = False
miss_donor = []
if donor_musl and os.path.isfile(donor_musl):
    donor_checked = True
    donor_def = parse_dynsyms(donor_musl, False)
    miss_donor = sorted(und - donor_def)

forbidden = {"fchmod", "fchmodat", "bcmp", "abort", "__assert_fail", "system", "popen", "__emutls_get_address"}
forb_hits = sorted(und & forbidden)

dyn = run(["readelf", "-d", bin_path])
needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dyn)
has_textrel = ("TEXTREL" in dyn)
has_bind_now = ("BIND_NOW" in dyn)
pac_plt_dyn = ("AARCH64_PAC_PLT" in dyn or "0x0000000070000003" in dyn)

ph = run(["readelf", "-lW", bin_path])
has_relro = ("GNU_RELRO" in ph)
has_rwe = any("RWE" in ln for ln in ph.splitlines())

notes = run(["readelf", "-n", bin_path])
has_bti = ("BTI" in notes)
has_pac = ("PAC" in notes)

relocs = run(["readelf", "-rW", bin_path])
tprel_hits = len(re.findall(r"TPREL", relocs))
tlsdesc_hits = len(re.findall(r"TLSDESC", relocs))

objdump_plt = run(["llvm-objdump", "-d", "-j", ".plt", bin_path]) if ".plt" in run(["readelf", "-SW", bin_path]) else ""
autia1716_hits = len(re.findall(r"\bautia1716\b", objdump_plt))

hdr = run(["readelf", "-h", bin_path])
is_aarch64 = ("AArch64" in hdr)
is_pie = ("DYN" in hdr)

raw = open(bin_path, "rb").read()
host_paths = 0
for needle in (home_dir.encode("utf-8") if home_dir else b"", b"/home/", b"/Users/"):
    if needle:
        host_paths += raw.count(needle)

ok = (
    is_aarch64 and is_pie and needed == ["libc.so"] and
    not miss_sdk and (not donor_checked or not miss_donor) and
    not forb_hits and not has_textrel and has_bind_now and
    has_relro and not has_rwe and has_bti and has_pac and
    not pac_plt_dyn and autia1716_hits == 0 and
    tprel_hits == 0 and tlsdesc_hits == 0 and host_paths == 0
)
print(f"AARCH64={is_aarch64} PIE={is_pie} DT_NEEDED={needed}")
print(f"MISS_SDK={len(miss_sdk)} {miss_sdk}")
print(f"DONOR_CHECKED={donor_checked} MISS_DONOR={len(miss_donor)} {miss_donor}")
print(f"FORBIDDEN_SYMS={forb_hits}")
print(f"TEXTREL={has_textrel} BIND_NOW={has_bind_now} RELRO={has_relro} RWE={has_rwe}")
print(f"BTI={int(has_bti)} PAC={int(has_pac)} PAC_PLT={int(pac_plt_dyn)} autia1716={autia1716_hits}")
print(f"TPREL={tprel_hits} TLSDESC={tlsdesc_hits} HOST_PATHS={host_paths}")
print("ELF_GATE=" + ("PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
PY
cat "${LOG_DIR}/elf_gate.log"
