#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# build_sensor_bridge_bionic.sh - Authoritative zero-PAC_PLT Bionic API 35 PIE builder
#
# CRITICAL XRING O1 / sidecar_m4 linker64 invariant:
#   sidecar_m4 runs Android 15 Bionic linker64 without PAC_PLT signing on .got.plt.
#   NEVER pass -Wl,-z,pac-plt or generalized -mbranch-protection=standard to linker;
#   strictly lock -mbranch-protection=bti+pac-ret+b-key and mechanically verify
#   DT_AARCH64_PAC_PLT==0, .plt autia/autib/braa/brab==0, PT_INTERP, RELRO/BIND_NOW,
#   emutls==0, and BIN_HOME==0 after link (zero silent fallback).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NDK_BIN="${NDK_BIN:-${ANDROID_NDK_HOME:-$HOME/.local/share/androidsdk/android-ndk}/toolchains/llvm/prebuilt/linux-x86_64/bin}"
BIONIC_CXX="${BIONIC_CXX:-$NDK_BIN/aarch64-linux-android35-clang++}"
LLVM_STRIP="${LLVM_STRIP:-$NDK_BIN/llvm-strip}"
LLVM_READELF="${LLVM_READELF:-$(command -v llvm-readelf || echo "$NDK_BIN/llvm-readelf")}"
LLVM_OBJDUMP="${LLVM_OBJDUMP:-$(command -v llvm-objdump || echo "$NDK_BIN/llvm-objdump")}"

for tool in "$BIONIC_CXX" "$LLVM_STRIP" "$LLVM_READELF" "$LLVM_OBJDUMP"; do
  if [ ! -x "$tool" ]; then
    echo "FATAL: required toolchain binary not executable: $tool" >&2
    exit 2
  fi
done

OUT_BIN="${1:?Usage: $0 <output-binary-path> [work-obj-dir]}"
OBJ_DIR="${2:-$(dirname "$OUT_BIN")/.obj_dijun_sensor_bridge}"
mkdir -p "$(dirname "$OUT_BIN")" "$OBJ_DIR"

export LC_ALL=C LANG=C TZ=UTC

PMAPS=(
  "-ffile-prefix-map=${SCRIPT_DIR}=/dijun_sens"
  "-ffile-prefix-map=${OBJ_DIR}=/dijun_obj"
  "-ffile-prefix-map=${HOME}=/dijun_ext"
)

CXXFLAGS=(
  -std=c++17 -O2 -fPIE
  -fno-exceptions -fno-rtti -nostdlib++
  -DNDEBUG -D_GNU_SOURCE
  -D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE
  -D_LIBCPP_AVAILABILITY_HAS_NO_VERBOSE_ABORT=1
  -ffunction-sections -fdata-sections
  -mbranch-protection=bti+pac-ret+b-key -fno-emulated-tls
  -fno-ident -g0
  -Wall -Wextra -Werror
  -include "${SCRIPT_DIR}/src/no_abort_libcpp.h"
  "-I${SCRIPT_DIR}/include" "-I${SCRIPT_DIR}/src"
  "${PMAPS[@]}"
)

"$BIONIC_CXX" "${CXXFLAGS[@]}" -c "${SCRIPT_DIR}/src/dijun_sensor_bridge.cpp" -o "${OBJ_DIR}/dijun_sensor_bridge.o"
"$BIONIC_CXX" "${CXXFLAGS[@]}" -c "${SCRIPT_DIR}/src/bionic_nostdlibxx_compat.cpp" -o "${OBJ_DIR}/bionic_nostdlibxx_compat.o"

"$BIONIC_CXX" -pie -nostdlib++ -mbranch-protection=bti+pac-ret+b-key \
  -Wl,--gc-sections -Wl,--as-needed \
  -Wl,-z,force-bti,-z,max-page-size=4096,-z,defs,-z,relro,-z,now,-z,noexecstack \
  -Wl,--dynamic-linker=/system/bin/linker64 \
  -Wl,--build-id=none \
  "${OBJ_DIR}/dijun_sensor_bridge.o" "${OBJ_DIR}/bionic_nostdlibxx_compat.o" \
  -ldl -lm -o "$OUT_BIN"

"$LLVM_STRIP" --strip-unneeded "$OUT_BIN"
chmod 0755 "$OUT_BIN"

# Mandatory strict post-link ABI & PAC_PLT=0 mechanical gate (no || true bypasses)
DYN_OUT="$("$LLVM_READELF" -d -W "$OUT_BIN")"
NOTE_OUT="$("$LLVM_READELF" -n "$OUT_BIN")"
PHDR_OUT="$("$LLVM_READELF" -l -W "$OUT_BIN")"
SECS_OUT="$("$LLVM_READELF" -S -W "$OUT_BIN")"

if ! printf '%s\n' "$SECS_OUT" | grep -q ' \.plt '; then
  echo "FATAL: expected .plt section missing in dynamic PIE $OUT_BIN" >&2
  exit 2
fi
PLT_OUT="$("$LLVM_OBJDUMP" -d -j .plt "$OUT_BIN")"

if printf '%s\n' "$DYN_OUT" | grep -q 'AARCH64_PAC_PLT'; then
  echo "FATAL: DT_AARCH64_PAC_PLT detected in $OUT_BIN" >&2
  exit 2
fi
if printf '%s\n' "$PLT_OUT" | grep -qE 'autia1716|autib1716|braa|brab'; then
  echo "FATAL: PAC_PLT auth/branch instruction detected in .plt of $OUT_BIN" >&2
  exit 2
fi
if ! printf '%s\n' "$PHDR_OUT" | grep -q '/system/bin/linker64'; then
  echo "FATAL: PT_INTERP != /system/bin/linker64 in $OUT_BIN" >&2
  exit 2
fi
if ! printf '%s\n' "$PHDR_OUT" | grep -q 'GNU_RELRO' || ! printf '%s\n' "$DYN_OUT" | grep -q 'BIND_NOW'; then
  echo "FATAL: missing GNU_RELRO or BIND_NOW in $OUT_BIN" >&2
  exit 2
fi
if printf '%s\n' "$DYN_OUT" | grep -q 'TEXTREL'; then
  echo "FATAL: TEXTREL detected in $OUT_BIN" >&2
  exit 2
fi
if printf '%s\n' "$PHDR_OUT" | grep -q 'RWE'; then
  echo "FATAL: RWX segment detected in $OUT_BIN" >&2
  exit 2
fi
if ! printf '%s\n' "$NOTE_OUT" | grep -q 'BTI' || ! printf '%s\n' "$NOTE_OUT" | grep -q 'PAC'; then
  echo "FATAL: missing BTI or PAC GNU property note in $OUT_BIN" >&2
  exit 2
fi
if grep -qFa '__emutls_' "$OUT_BIN"; then
  echo "FATAL: __emutls_ detected in $OUT_BIN" >&2
  exit 2
fi
if [ -n "${HOME:-}" ] && grep -qFa "$HOME" "$OUT_BIN"; then
  echo "FATAL: host HOME path leaked into $OUT_BIN" >&2
  exit 2
fi
echo "OK: $OUT_BIN verified (BTI+PAC, PAC_PLT=0, .plt pac-insns=0, RELRO+BIND_NOW, linker64, emutls=0, BIN_HOME=0)"
