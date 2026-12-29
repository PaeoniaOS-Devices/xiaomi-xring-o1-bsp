#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# build_and_gate.sh - Offline gate for dijun_uwb_ble_wake:
#   1. Static hygiene & MOD11-W6 redline check
#   2. 3-mode host unit tests (Normal / ASan+UBSan+LSan / TSan) with fd_delta == 0
#   3. Dual-length-path deterministic R1 == R2 OHOS AArch64 musl PIE build
#   4. ELF hard gate (DT_NEEDED=['libc.so'], MISS_SDK=0, MISS_DONOR=0, BTI=1,
#      PAC_PLT=0, autia1716=0, TPREL/TLSDESC=0, HOST_PATHS=0)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BW_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TMP_BASE="${BLE_WAKE_TMPDIR:-${HOME}/.cache/paeonia-tmp/uwb-w4/ble-wake-gate}"
SYSROOT="${OHOS_SYSROOT:-${HOME}/uniohos-sdk/openharmony/native/sysroot}"
LLD_PATH="${OHOS_LLD:-/usr/lib/llvm22/bin/ld.lld}"
DONOR_MUSL="${OHOS_DONOR_MUSL:-${HOME}/.cache/paeonia-tmp/b000042-step2/selinux_gate/base/ld-musl-aarch64.so.1}"
OUT_DIR="${1:-${TMP_BASE}/out}"

mkdir -p "${TMP_BASE}/ut" "${OUT_DIR}"

echo "=== [1/4] Static Hygiene & MOD11-W6 Redline Gate ==="
python3 - "${BW_DIR}" "${HOME}" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
home = sys.argv[2]
errs = []
for p in sorted(root.rglob("*")):
    if not p.is_file() or p.suffix in {".o", ".so"}:
        continue
    txt = p.read_text(encoding="utf-8", errors="strict")
    if "\u00b7" in txt or "\u30fb" in txt:
        errs.append(f"forbidden middle-dot in {p.relative_to(root)}")
    if home and home in txt:
        errs.append(f"host home path leaked in {p.relative_to(root)}")
    if p.suffix in {".c", ".h"} and "tests" not in p.parts:
        code = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
        code = re.sub(r"//[^\n]*", "", code)
        if "dijun_rekernel_hmos" in code:
            errs.append(f"forbidden rekernel device open in {p.name}")
        for fn in ("chmod", "fchmod", "fchmodat", "umask", "system", "popen", "abort", "bcmp"):
            if re.search(rf"\b{fn}\s*\(", code):
                errs.append(f"forbidden call {fn}() in {p.name}")
        for kw in ("_Thread_local", "__thread", "thread_local"):
            if kw in code:
                errs.append(f"forbidden TLS {kw} in {p.name}")
print(f"STATIC_HYGIENE={'PASS' if not errs else 'FAIL'} errors={errs}")
sys.exit(0 if not errs else 1)
PY

echo "=== [2/4] Host 3-Mode Tests (Normal / ASan+UBSan+LSan / TSan) ==="
COMMON="-std=c11 -Wall -Wextra -Werror -pthread -I${BW_DIR}/include"
SRCS="${BW_DIR}/src/dijun_ble_wake_core.c ${BW_DIR}/tests/test_ble_wake.c"
WHITELIST="${BW_DIR}/configs/ble_wake_whitelist.json"

clang ${COMMON} -O2 ${SRCS} -o "${TMP_BASE}/ut/t_normal"
clang ${COMMON} -O1 -g -fsanitize=address,undefined,leak -fno-omit-frame-pointer ${SRCS} -o "${TMP_BASE}/ut/t_asan"
clang ${COMMON} -O1 -g -fsanitize=thread -fno-omit-frame-pointer ${SRCS} -o "${TMP_BASE}/ut/t_tsan"

DIJUN_TEST_TMPDIR="${TMP_BASE}/ut" "${TMP_BASE}/ut/t_normal" "${WHITELIST}"
DIJUN_TEST_TMPDIR="${TMP_BASE}/ut" ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 "${TMP_BASE}/ut/t_asan" "${WHITELIST}"
DIJUN_TEST_TMPDIR="${TMP_BASE}/ut" TSAN_OPTIONS=halt_on_error=1 "${TMP_BASE}/ut/t_tsan" "${WHITELIST}"

echo "=== [3/4] OHOS AArch64 Dual-Length-Path R1 == R2 Build ==="
R1="${TMP_BASE}/r1"
R2="${TMP_BASE}/r2_deterministic_extended_length_path_ble_wake_gate"
python3 -c "import shutil, pathlib
for p in ['${R1}', '${R2}']:
    pp = pathlib.Path(p)
    if pp.exists(): shutil.rmtree(pp)
    (pp / 'src').mkdir(parents=True)
    (pp / 'include').mkdir(parents=True)
"
cp "${BW_DIR}/src/dijun_ble_wake_"*.c "${R1}/src/"
cp "${BW_DIR}/../../../common/ohos_crt_start.c" "${R1}/src/ohos_crt_start.c"
cp "${BW_DIR}/include/"*.h "${R1}/include/"
cp "${BW_DIR}/src/dijun_ble_wake_"*.c "${R2}/src/"
cp "${BW_DIR}/../../../common/ohos_crt_start.c" "${R2}/src/ohos_crt_start.c"
cp "${BW_DIR}/include/"*.h "${R2}/include/"

build_pie() {
    local bdir="$1"
    local out_bin="$2"
    (
        cd "${bdir}"
        clang --target=aarch64-linux-ohos -D__OHOS__ -std=c11 -O2 -fno-builtin-bcmp \
            -fstack-protector-strong -mbranch-protection=bti+pac-ret+b-key \
            -fno-asynchronous-unwind-tables -fno-unwind-tables \
            -ffile-prefix-map="${bdir}=/src" \
            -Wall -Wextra -Werror \
            --sysroot="${SYSROOT}" -isystem "${SYSROOT}/usr/include" \
            -Iinclude -fPIE -nostdlib --ld-path="${LLD_PATH}" \
            -Wl,-pie -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 \
            -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,-z,force-bti -Wl,--build-id=none \
            src/ohos_crt_start.c src/dijun_ble_wake_core.c src/dijun_ble_wake_main.c \
            -L"${SYSROOT}/usr/lib/aarch64-linux-ohos" -lc -o "${out_bin}"
        llvm-strip --strip-unneeded "${out_bin}"
    )
}

build_pie "${R1}" "${R1}/dijun_uwb_ble_wake"
build_pie "${R2}" "${R2}/dijun_uwb_ble_wake"
SHA1="$(sha256sum "${R1}/dijun_uwb_ble_wake" | awk '{print $1}')"
SHA2="$(sha256sum "${R2}/dijun_uwb_ble_wake" | awk '{print $1}')"
cmp -s "${R1}/dijun_uwb_ble_wake" "${R2}/dijun_uwb_ble_wake"
cp "${R1}/dijun_uwb_ble_wake" "${OUT_DIR}/dijun_uwb_ble_wake"
echo "R1_SHA256=${SHA1}"
echo "R2_SHA256=${SHA2}"
echo "R1_EQ_R2=PASS"

echo "=== [4/4] ELF Hard Gate ==="
python3 - "${OUT_DIR}/dijun_uwb_ble_wake" "${SYSROOT}/usr/lib/aarch64-linux-ohos/libc.so" "${DONOR_MUSL}" "${HOME}" <<'PY'
import os, re, subprocess, sys
bin_p, sdk_libc, donor_musl, home_dir = sys.argv[1:5]

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout

def dynsyms(path, want_und):
    s = set()
    for ln in run(["readelf", "-Ws", "--dyn-syms", path]).splitlines():
        clean = re.sub(r"\[[^\]]+\]", "", ln)
        parts = clean.split()
        if len(parts) >= 8 and parts[0].endswith(":"):
            if (parts[6] == "UND") == want_und:
                s.add(parts[7].split("@")[0])
    return s

und = dynsyms(bin_p, True)
miss_sdk = sorted(und - dynsyms(sdk_libc, False))
donor_ok = os.path.isfile(donor_musl)
miss_donor = sorted(und - dynsyms(donor_musl, False)) if donor_ok else []
dyn = run(["readelf", "-d", bin_p])
needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dyn)
notes = run(["readelf", "-n", bin_p])
ph = run(["readelf", "-lW", bin_p])
relocs = run(["readelf", "-rW", bin_p])
bti = "BTI" in notes
pac = "PAC" in notes
pac_plt = ("PAC_PLT" in dyn) or ("AARCH64_PAC_PLT" in dyn)
autia1716 = run(["llvm-objdump", "-d", bin_p]).count("autia1716")
tprel = relocs.count("TPREL")
tlsdesc = relocs.count("TLSDESC")
raw = open(bin_p, "rb").read()
host_paths = raw.count(home_dir.encode("utf-8")) if home_dir else 0
forb = sorted(und & {"chmod", "fchmod", "bcmp", "abort", "system", "popen", "__emutls_get_address"})
print(f"SIZE={len(raw)} DT_NEEDED={needed} MISS_SDK={miss_sdk} DONOR_OK={donor_ok} MISS_DONOR={miss_donor}")
print(f"BTI={int(bti)} PAC={int(pac)} PAC_PLT={int(pac_plt)} autia1716={autia1716} TPREL={tprel} TLSDESC={tlsdesc} HOST_PATHS={host_paths}")
print(f"RELRO={'GNU_RELRO' in ph} BIND_NOW={'BIND_NOW' in dyn} TEXTREL={'TEXTREL' in dyn} FORB={forb}")
ok = (
    needed == ["libc.so"] and not miss_sdk and donor_ok and not miss_donor
    and bti and pac and not pac_plt and autia1716 == 0 and tprel == 0 and tlsdesc == 0
    and host_paths == 0 and "GNU_RELRO" in ph and "BIND_NOW" in dyn and "TEXTREL" not in dyn and not forb
)
print("ELF_GATE=" + ("PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
PY
