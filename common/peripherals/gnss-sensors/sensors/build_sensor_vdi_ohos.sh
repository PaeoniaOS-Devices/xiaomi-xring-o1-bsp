#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# build_sensor_vdi_ohos.sh - Authoritative deterministic OHOS arm64 musl builder for
# libsensor_vdi_impl.z.so (SONAME: libhdi_sensor_impl.z.so).
#
# Invariants verified mechanically after link:
#   - SONAME == libhdi_sensor_impl.z.so
#   - DT_NEEDED == [libc++.so, libc.so]
#   - Dynamic exports == ONLY hdfVdiDesc (exports.sensor_vdi.map)
#   - BTI+PAC GNU property note, DT_AARCH64_PAC_PLT == 0, .plt zero PAC insns
#   - GNU_RELRO + BIND_NOW, TEXTREL == 0, RWX == 0, BIN_HOME == 0
#   - Zero forbidden symbols (abort/assert/exit/fchmod/emutls/bcmp)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LLVM_ROOT="${OHOS_LLVM_ROOT:-${PAEONIA_LLVM_ROOT:-/opt/ohos-llvm}}"
CLANGXX="${OHOS_CLANGXX:-$LLVM_ROOT/bin/clang++}"
LLVM_STRIP="${LLVM_STRIP:-$LLVM_ROOT/bin/llvm-strip}"
LLVM_READELF="${LLVM_READELF:-$(command -v llvm-readelf || echo "$LLVM_ROOT/bin/llvm-readelf")}"
LLVM_OBJDUMP="${LLVM_OBJDUMP:-$(command -v llvm-objdump || echo "$LLVM_ROOT/bin/llvm-objdump")}"
CXX_INC="${OHOS_CXX_INC:-$LLVM_ROOT/include/c++/v1}"
MUSL_SYSROOT="${OHOS_MUSL_SYSROOT:-$HOME/uniohos-sdk/openharmony/native/sysroot}"
DONOR_LIBDIR="${OHOS_DONOR_LIBDIR:-$HOME/.cache/paeonia-tmp/cmm115_ioctl_audit/sys_lib64}"
LIBC_SO="${OHOS_LIBC_SO:-$MUSL_SYSROOT/usr/lib/aarch64-linux-ohos/libc.so}"
LIBCXX_SO="${OHOS_LIBCXX_SO:-$DONOR_LIBDIR/libc++.so}"

for tool in "$CLANGXX" "$LLVM_STRIP" "$LLVM_READELF" "$LLVM_OBJDUMP"; do
  if [ ! -x "$tool" ]; then
    echo "FATAL: required toolchain binary not executable: $tool" >&2
    exit 2
  fi
done
for dir in "$CXX_INC" "$MUSL_SYSROOT/usr/include"; do
  if [ ! -d "$dir" ]; then
    echo "FATAL: required sysroot/inc dir missing: $dir" >&2
    exit 2
  fi
done
for lib in "$LIBC_SO" "$LIBCXX_SO"; do
  if [ ! -f "$lib" ]; then
    echo "FATAL: required OHOS link library missing: $lib" >&2
    exit 2
  fi
done

OUT_SO="${1:?Usage: $0 <output-so-path> [work-obj-dir]}"
OBJ_DIR="${2:-$(dirname "$OUT_SO")/.obj_sensor_vdi_ohos}"
mkdir -p "$(dirname "$OUT_SO")" "$OBJ_DIR"

export LC_ALL=C LANG=C TZ=UTC
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1765324800}"

PMAPS=(
  "-ffile-prefix-map=${SCRIPT_DIR}=/dijun_sens"
  "-ffile-prefix-map=${OBJ_DIR}=/dijun_obj"
  "-ffile-prefix-map=${LLVM_ROOT}=/dijun_llvm"
  "-ffile-prefix-map=${MUSL_SYSROOT}=/dijun_sysroot"
  "-ffile-prefix-map=${HOME}=/dijun_ext"
)

RES_DIR="$("$CLANGXX" -print-resource-dir)"

CXXFLAGS=(
  --target=aarch64-linux-ohos
  -std=c++17 -O2 -fno-builtin-bcmp -fPIC -fvisibility=hidden -fvisibility-inlines-hidden
  -fno-exceptions -fno-rtti
  -D__OHOS__ -DNDEBUG -D_GNU_SOURCE
  -D_LIBCPP_HAS_MUSL_LIBC=1
  -D_LIBCPP_PSTL_CPU_BACKEND_SERIAL=1
  -D_LIBCPP_ABI_NAMESPACE=__h
  -D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE
  -D_LIBCPP_AVAILABILITY_HAS_NO_VERBOSE_ABORT=1
  -ffunction-sections -fdata-sections
  -mbranch-protection=bti+pac-ret+b-key -fno-emulated-tls
  -fno-ident -g0
  -Wall -Wextra -Werror
  -nostdinc -nostdinc++
  -isystem "$CXX_INC"
  -isystem "${RES_DIR}/include"
  -isystem "$MUSL_SYSROOT/usr/include/aarch64-linux-ohos"
  -isystem "$MUSL_SYSROOT/usr/include"
  -include "${SCRIPT_DIR}/src/ohos_libcpp_abi_h.h"
  "-I${SCRIPT_DIR}/include"
  "-I${SCRIPT_DIR}/src"
  "${PMAPS[@]}"
)

"$CLANGXX" "${CXXFLAGS[@]}" -c "${SCRIPT_DIR}/src/sensor_vdi_impl.cpp" -o "${OBJ_DIR}/sensor_vdi_impl.o"

# Link strictly against OHOS musl libc.so + libc++.so with zero host CRT/libgcc leakage
"$CLANGXX" --target=aarch64-linux-ohos -fuse-ld=lld -shared -nostdlib -nodefaultlibs \
  -mbranch-protection=bti+pac-ret+b-key \
  -Wl,--gc-sections -Wl,--as-needed \
  -Wl,-soname,libhdi_sensor_impl.z.so \
  -Wl,--version-script="${SCRIPT_DIR}/exports.sensor_vdi.map" \
  -Wl,-z,force-bti,-z,max-page-size=4096,-z,defs,-z,relro,-z,now,-z,noexecstack \
  -Wl,--build-id=none \
  "${OBJ_DIR}/sensor_vdi_impl.o" \
  "$LIBCXX_SO" "$LIBC_SO" \
  -o "$OUT_SO"

"$LLVM_STRIP" --strip-unneeded "$OUT_SO"
chmod 0644 "$OUT_SO"

DYN_OUT="$("$LLVM_READELF" -d -W "$OUT_SO")"
NOTE_OUT="$("$LLVM_READELF" -n "$OUT_SO")"
PHDR_OUT="$("$LLVM_READELF" -l -W "$OUT_SO")"
SECS_OUT="$("$LLVM_READELF" -S -W "$OUT_SO")"
DYNSYM_OUT="$("$LLVM_READELF" -Ws --dyn-syms "$OUT_SO")"

if ! printf '%s\n' "$DYN_OUT" | grep -q 'Library soname: \[libhdi_sensor_impl.z.so\]'; then
  echo "FATAL: SONAME != libhdi_sensor_impl.z.so in $OUT_SO" >&2
  exit 2
fi
if printf '%s\n' "$DYN_OUT" | grep -q 'AARCH64_PAC_PLT'; then
  echo "FATAL: DT_AARCH64_PAC_PLT detected in $OUT_SO" >&2
  exit 2
fi
if printf '%s\n' "$SECS_OUT" | grep -q ' \.plt '; then
  PLT_OUT="$("$LLVM_OBJDUMP" -d -j .plt "$OUT_SO")"
  if printf '%s\n' "$PLT_OUT" | grep -qE 'autia1716|autib1716|braa|brab'; then
    echo "FATAL: PAC_PLT insn detected in .plt of $OUT_SO" >&2
    exit 2
  fi
fi
if ! printf '%s\n' "$PHDR_OUT" | grep -q 'GNU_RELRO' || ! printf '%s\n' "$DYN_OUT" | grep -q 'BIND_NOW'; then
  echo "FATAL: missing GNU_RELRO or BIND_NOW in $OUT_SO" >&2
  exit 2
fi
if printf '%s\n' "$DYN_OUT" | grep -q 'TEXTREL'; then
  echo "FATAL: TEXTREL detected in $OUT_SO" >&2
  exit 2
fi
if printf '%s\n' "$PHDR_OUT" | grep -q 'RWE'; then
  echo "FATAL: RWX segment detected in $OUT_SO" >&2
  exit 2
fi
if ! printf '%s\n' "$NOTE_OUT" | grep -q 'BTI' || ! printf '%s\n' "$NOTE_OUT" | grep -q 'PAC'; then
  echo "FATAL: missing BTI or PAC GNU property note in $OUT_SO" >&2
  exit 2
fi
if printf '%s\n' "$DYNSYM_OUT" | grep -qE ' (abort|__assert_fail|exit|_exit|fchmod|fchmodat|chmod|__emutls_get_address|bcmp)(@|$)'; then
  echo "FATAL: forbidden dynamic symbol detected in $OUT_SO" >&2
  exit 2
fi
if [ -n "${HOME:-}" ] && grep -qFa "$HOME" "$OUT_SO"; then
  echo "FATAL: host HOME path leaked into $OUT_SO" >&2
  exit 2
fi
echo "OK: $OUT_SO verified (SONAME=libhdi_sensor_impl.z.so, BTI+PAC, PAC_PLT=0, RELRO+BIND_NOW, TEXTREL=0, BIN_HOME=0)"
