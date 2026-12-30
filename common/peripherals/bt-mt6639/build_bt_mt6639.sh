#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Deterministic AArch64 cross-build (R1 == R2) + ELF/CFI gate + 3-mode host unit tests
# (Normal -O2 -Wall -Wextra -Werror, ASan+UBSan+LSan, TSan) for dijun MT6639 BT bridge.
# Pure offline, zero /tmp or /dev/shm writes, zero recursive force delete, python3 -B only.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
WS_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/../../../../.." && pwd)

OUT_DIR="${DIJUN_BT_OUT_DIR:-$WS_ROOT/local-build/mod06-build-20261205/ws_b}"
WORK_DIR="${DIJUN_BT_WORK_DIR:-$WS_ROOT/.build_tmp/mod06_wsb}"
KEEP_WORK="${DIJUN_BT_KEEP_WORK:-0}"

BASE_OUT="$WS_ROOT/local-build"
DONOR_LIB="${DIJUN_DONOR_MUSL_DIR:-$BASE_OUT/vblank-source-closure/local-byof-sysroot}"

NDK_CLANG="${DIJUN_NDK_CLANG:-${ANDROID_NDK_HOME:-/opt/android-ndk}/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang}"
CLANG_BIN="${DIJUN_UNIOHOS_LLVM_BIN:-${PAEONIA_LLVM_ROOT:-/opt/ohos-llvm}/bin}"
OHOS_CC="$CLANG_BIN/clang"
LLVM_STRIP="$CLANG_BIN/llvm-strip"

MUSL_INC="${UNIOHOS_MUSL_INC:-${PAEONIA_SYSROOT:-/opt/ohos-sysroot}/aarch64-linux-musl/include}"
CLANG_INC="${DIJUN_CLANG_INC:-${PAEONIA_LLVM_ROOT:-/opt/ohos-llvm}/lib/clang/18/include}"
BUILTINS="${DIJUN_BUILTINS:-${PAEONIA_LLVM_ROOT:-/opt/ohos-llvm}/lib/clang/18/lib/linux/aarch64-unknown-linux-musl/lib/linux/libclang_rt.builtins-aarch64.a}"
HOST_CC="${DIJUN_HOST_CC:-/usr/bin/clang}"

for _req in "$NDK_CLANG" "$OHOS_CC" "$LLVM_STRIP" "$DONOR_LIB/ld-musl-aarch64.so.1" "$BUILTINS" "$HOST_CC"; do
    if [ ! -e "$_req" ]; then
        echo "[ERR] Missing required toolchain/sysroot file: $_req" >&2
        exit 1
    fi
done

export LC_ALL=C
export LANG=C
export TZ=UTC
export SOURCE_DATE_EPOCH=1764892800

clean_dir() {
    python3 -B -c '
import pathlib, shutil, sys
p = pathlib.Path(sys.argv[1])
if p.exists():
    shutil.rmtree(p)
' "$1"
}

on_exit() {
    if [ "$KEEP_WORK" = "0" ]; then
        clean_dir "$WORK_DIR"
    fi
}
trap on_exit EXIT

clean_dir "$WORK_DIR"
mkdir -p "$OUT_DIR" "$WORK_DIR/r1" "$WORK_DIR/r2" "$WORK_DIR/o1" "$WORK_DIR/o2" \
         "$WORK_DIR/hn" "$WORK_DIR/ha" "$WORK_DIR/ht" \
         "$WORK_DIR/rn" "$WORK_DIR/ra" "$WORK_DIR/rt"

build_round() {
    _rnd="$1"
    _out="$WORK_DIR/r$_rnd"
    _obj="$WORK_DIR/o$_rnd"

    # 1. OHOS musl DSO: libbt_vendor.z.so (PAC+BTI, 4096B __cfi_check, NEEDED=[libc.so], emutls=0)
    "$OHOS_CC" --target=aarch64-linux-ohos -std=c11 -O2 -Wall -Wextra -Werror \
        -mbranch-protection=standard -fPIC -fno-common -fdata-sections -ffunction-sections -fno-ident \
        -ffile-prefix-map="$SCRIPT_DIR=." -ffile-prefix-map="$WORK_DIR=." \
        -nostdinc -isystem "$MUSL_INC" -isystem "$CLANG_INC" -I"$SCRIPT_DIR" \
        -c "$SCRIPT_DIR/bt_vendor_dijun.c" -o "$_obj/bt_vendor_dijun.o" &
    _p1=$!

    # 2. Static Bionic AArch64 executable: dijun_bt_bridge (matches in-slot vendor_b:/bin/dijun_bt_bridge)
    _lhdc_dir="$SCRIPT_DIR/../../audio-bt-dac/src/lhdcv5_avdtp_proxy"
    _sc_inc="$SCRIPT_DIR/../../sidecar-init/include"
    "$NDK_CLANG" -std=c11 -O2 -Wall -Wextra -Werror \
        -mbranch-protection=standard -fno-common -fdata-sections -ffunction-sections -fno-ident \
        -ffile-prefix-map="$SCRIPT_DIR=." -ffile-prefix-map="$WORK_DIR=." \
        -I"$SCRIPT_DIR" \
        -c "$SCRIPT_DIR/dijun_bt_core.c" -o "$_obj/dijun_bt_core.o" &
    _p2=$!

    "$NDK_CLANG" -std=c11 -O2 -Wall -Wextra -Werror \
        -mbranch-protection=standard -fno-common -fdata-sections -ffunction-sections -fno-ident \
        -ffile-prefix-map="$SCRIPT_DIR=." -ffile-prefix-map="$WORK_DIR=." \
        -I"$SCRIPT_DIR" -I"$_lhdc_dir/include" -I"$_sc_inc" \
        -c "$SCRIPT_DIR/dijun_bt_bridge.c" -o "$_obj/dijun_bt_bridge.o" &
    _p3=$!

    "$NDK_CLANG" -std=c11 -O2 -Wall -Wextra -Werror \
        -mbranch-protection=standard -fno-common -fdata-sections -ffunction-sections -fno-ident \
        -ffile-prefix-map="$_lhdc_dir=." -ffile-prefix-map="$WORK_DIR=." \
        -I"$_lhdc_dir/include" -I"$_sc_inc" \
        -c "$_lhdc_dir/dijun_lhdcv5_avdtp_proxy.c" -o "$_obj/dijun_lhdcv5_avdtp_proxy.o" &
    _p4=$!

    _rc=0
    wait "$_p1" || _rc=$?
    wait "$_p2" || _rc=$?
    wait "$_p3" || _rc=$?
    wait "$_p4" || _rc=$?
    if [ "$_rc" -ne 0 ]; then
        return "$_rc"
    fi

    "$OHOS_CC" --target=aarch64-linux-ohos -fuse-ld=lld -shared -nostdlib \
        -Wl,-soname,libbt_vendor.z.so -Wl,--no-undefined -Wl,--gc-sections -Wl,--build-id=none \
        -Wl,-z,relro,-z,now,-z,noexecstack \
        -Wl,--version-script="$SCRIPT_DIR/bt_vendor_dijun.map" \
        "$_obj/bt_vendor_dijun.o" \
        "$DONOR_LIB/ld-musl-aarch64.so.1" "$BUILTINS" \
        -o "$_out/libbt_vendor.z.so" &
    _l1=$!

    "$NDK_CLANG" -std=c11 -O2 -static -mbranch-protection=standard \
        -Wl,--gc-sections -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--build-id=sha1 \
        "$_obj/dijun_bt_core.o" "$_obj/dijun_bt_bridge.o" "$_obj/dijun_lhdcv5_avdtp_proxy.o" \
        -o "$_out/dijun_bt_bridge" &
    _l2=$!

    _lrc=0
    wait "$_l1" || _lrc=$?
    wait "$_l2" || _lrc=$?
    if [ "$_lrc" -ne 0 ]; then
        return "$_lrc"
    fi
    "$LLVM_STRIP" --strip-unneeded "$_out/dijun_bt_bridge"
}

# Two independent cold builds (R1 and R2) executed separately
build_round 1 > "$OUT_DIR/build_r1.log" 2>&1
build_round 2 > "$OUT_DIR/build_r2.log" 2>&1

: > "$OUT_DIR/determinism_r1_r2.log"
for _name in libbt_vendor.z.so dijun_bt_bridge; do
    _h1=$(sha256sum "$WORK_DIR/r1/$_name" | cut -d' ' -f1)
    _h2=$(sha256sum "$WORK_DIR/r2/$_name" | cut -d' ' -f1)
    if [ "$_h1" != "$_h2" ]; then
        echo "[ERR] Non-deterministic build on $_name: R1=$_h1 != R2=$_h2" >&2
        exit 1
    fi
    cp "$WORK_DIR/r2/$_name" "$OUT_DIR/$_name"
    case "$_name" in
        libbt_vendor.z.so) chmod 0644 "$OUT_DIR/$_name" ;;
        *) chmod 0755 "$OUT_DIR/$_name" ;;
    esac
    echo "R1==R2 $_name size=$(stat -c %s "$OUT_DIR/$_name") sha256=$_h2" >> "$OUT_DIR/determinism_r1_r2.log"
done

python3 -B "$SCRIPT_DIR/elf_audit_bt_mt6639.py" "$OUT_DIR" > "$OUT_DIR/elf_audit_bt_mt6639.json"

# ==============================================================================
# 3-Mode Host Unit Tests (bounded parallelism <= 6 compiler jobs)
# ==============================================================================
_norm_flags="-std=c11 -O2 -g -Wall -Wextra -Werror"
_asan_flags="-std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined,leak -fno-sanitize-recover=all -Wall -Wextra -Werror"
_tsan_flags="-std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=thread -fno-sanitize-recover=all -Wall -Wextra -Werror"

build_host_mode() {
    _mode="$1"
    _dir="$2"
    _flags="$3"
    _log="$4"
    : > "$_log"
    # shellcheck disable=SC2086
    "$HOST_CC" $_flags -shared -fPIC -I"$SCRIPT_DIR" \
        "$SCRIPT_DIR/bt_vendor_dijun.c" -pthread \
        -o "$_dir/libbt_vendor.host.so" >> "$_log" 2>&1
    # shellcheck disable=SC2086
    "$HOST_CC" $_flags -I"$SCRIPT_DIR" \
        -I"$SCRIPT_DIR/../../audio-bt-dac/src/lhdcv5_avdtp_proxy/include" \
        -I"$SCRIPT_DIR/../../sidecar-init/include" \
        "$SCRIPT_DIR/dijun_bt_core.c" "$SCRIPT_DIR/dijun_bt_bridge.c" \
        "$SCRIPT_DIR/../../audio-bt-dac/src/lhdcv5_avdtp_proxy/dijun_lhdcv5_avdtp_proxy.c" -pthread \
        -o "$_dir/dijun_bt_bridge.host" >> "$_log" 2>&1
    # shellcheck disable=SC2086
    "$HOST_CC" $_flags -I"$SCRIPT_DIR" \
        "$SCRIPT_DIR/dijun_bt_core.c" "$SCRIPT_DIR/tests/test_bt_bridge_asan.c" -ldl -pthread \
        -o "$_dir/test_bt_bridge" >> "$_log" 2>&1
    echo "HOST_BUILD_${_mode}=OK" >> "$_log"
}

build_host_mode NORMAL "$WORK_DIR/hn" "$_norm_flags" "$OUT_DIR/host_normal_build.log" &
_b1=$!
build_host_mode ASAN "$WORK_DIR/ha" "$_asan_flags" "$OUT_DIR/host_asan_build.log" &
_b2=$!
build_host_mode TSAN "$WORK_DIR/ht" "$_tsan_flags" "$OUT_DIR/host_tsan_build.log" &
_b3=$!
_brc=0
wait "$_b1" || _brc=$?
wait "$_b2" || _brc=$?
wait "$_b3" || _brc=$?
if [ "$_brc" -ne 0 ]; then
    exit "$_brc"
fi

"$WORK_DIR/hn/test_bt_bridge" \
    "$WORK_DIR/hn/libbt_vendor.host.so" \
    "$WORK_DIR/hn/dijun_bt_bridge.host" \
    "$WORK_DIR/rn" > "$OUT_DIR/test_bt_normal.log" 2>&1

ASAN_OPTIONS="detect_leaks=1:halt_on_error=1" \
UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
    "$WORK_DIR/ha/test_bt_bridge" \
    "$WORK_DIR/ha/libbt_vendor.host.so" \
    "$WORK_DIR/ha/dijun_bt_bridge.host" \
    "$WORK_DIR/ra" > "$OUT_DIR/test_bt_asan_ubsan_lsan.log" 2>&1

TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1" \
    "$WORK_DIR/ht/test_bt_bridge" \
    "$WORK_DIR/ht/libbt_vendor.host.so" \
    "$WORK_DIR/ht/dijun_bt_bridge.host" \
    "$WORK_DIR/rt" > "$OUT_DIR/test_bt_tsan.log" 2>&1

echo "=== DETERMINISM (R1 == R2) ==="
cat "$OUT_DIR/determinism_r1_r2.log"
echo "=== NORMAL ==="
tail -n 3 "$OUT_DIR/test_bt_normal.log"
echo "=== ASAN+UBSAN+LSAN ==="
tail -n 3 "$OUT_DIR/test_bt_asan_ubsan_lsan.log"
echo "=== TSAN ==="
tail -n 3 "$OUT_DIR/test_bt_tsan.log"
echo "BT_MT6639_ALL_GATES=PASS"
