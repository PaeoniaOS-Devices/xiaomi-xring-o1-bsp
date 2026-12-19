#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Reproducible ARM64 R1 == R2 builder for independent
# vendor:/vendor/lib64/libspatialization_processing_dsp.z.so
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SDK_ROOT="${OHOS_SDK_ROOT:-${HOME}/.cache/cadence-ohos-sdk/command-line-tools}"
OUT_DIR="${1:-}"
WORK_ROOT="${2:-}"

if [[ -z "${OUT_DIR}" || -z "${WORK_ROOT}" ]]; then
    echo "Usage: $0 <out_dir> <nvme_work_root>" >&2
    exit 2
fi

OHOS_NATIVE="${SDK_ROOT}/sdk/default/openharmony/native"
OHOS_CLANG="${OHOS_NATIVE}/llvm/bin/clang"
OHOS_SYSROOT="${OHOS_NATIVE}/sysroot"
OHOS_STRIP="${OHOS_NATIVE}/llvm/bin/llvm-strip"
SRC="${AUDIO_DIR}/src/audio_hdi_effect/dijun_spatialization_dsp_noop.c"

mkdir -p "${OUT_DIR}" "${WORK_ROOT}"

build_one() {
    local bdir="$1"
    mkdir -p "${bdir}"
    "${OHOS_CLANG}" \
        --target=aarch64-linux-ohos \
        --sysroot="${OHOS_SYSROOT}" \
        -O2 -std=c11 -Wall -Wextra -Werror \
        -fPIC -fvisibility=hidden \
        -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
        -fno-builtin-bcmp -mbranch-protection=standard -fno-ident \
        -ffile-prefix-map="${AUDIO_DIR}=/src/audio-bt-dac" \
        -ffile-prefix-map="${bdir}=/build" \
        -fuse-ld=lld -shared \
        -Wl,-soname,libspatialization_processing_dsp.z.so \
        -Wl,--build-id=none \
        -Wl,-z,relro,-z,now,-z,noexecstack \
        -Wl,--hash-style=gnu \
        "${SRC}" \
        -o "${bdir}/libspatialization_processing_dsp.z.so"
    "${OHOS_STRIP}" --strip-unneeded "${bdir}/libspatialization_processing_dsp.z.so"
}

R1="${WORK_ROOT}/sp_r1"
R2="${WORK_ROOT}/sp_r2_unequal_length_reproducibility_root"
python3 -c "import shutil, pathlib
for p in ('${R1}', '${R2}'):
    d = pathlib.Path(p)
    if d.exists(): shutil.rmtree(d)
"

build_one "${R1}"
build_one "${R2}"

H1="$(sha256sum "${R1}/libspatialization_processing_dsp.z.so" | awk '{print $1}')"
H2="$(sha256sum "${R2}/libspatialization_processing_dsp.z.so" | awk '{print $1}')"
if [[ "${H1}" != "${H2}" ]]; then
    echo "FAIL R1 != R2 for libspatialization_processing_dsp.z.so: ${H1} vs ${H2}" >&2
    exit 1
fi

cp "${R1}/libspatialization_processing_dsp.z.so" "${OUT_DIR}/libspatialization_processing_dsp.z.so"
printf "R1==R2 OK  libspatialization_processing_dsp.z.so  %d B  %s\n" \
    "$(stat -c%s "${OUT_DIR}/libspatialization_processing_dsp.z.so")" "${H1}"
echo "SPATIAL_DSP_NOOP_R1_EQ_R2=PASS"
