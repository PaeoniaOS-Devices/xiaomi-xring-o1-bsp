#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# run_o3b_c_tests.sh - Zero-config 5-mode C test runner for Wave O3-B bsp/euicc-lpa/
# Automatically builds dijun_euicc_bridge and passes it to test_euicc_napi_and_bridge
# across Normal, ASan+UBSan+LSan, TSan, GCC FORTIFY_SOURCE=3, and Clang FORTIFY_SOURCE=3.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EUICC_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BASE_TMP="${TMPDIR:-$HOME/.cache/paeonia-tmp}"
mkdir -p "$BASE_TMP"
WORK_DIR="$(mktemp -d -p "$BASE_TMP" euicc_o3b_5mode.XXXXXX)"

cleanup() {
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$WORK_DIR"
}
trap cleanup EXIT

COMMON_SRCS=(
    "$EUICC_ROOT/euicc/euicc_crypto.c"
    "$EUICC_ROOT/euicc/euicc_lpa_core.c"
    "$EUICC_ROOT/euicc/euicc_es9plus.c"
)
TEST_SRCS=(
    "$EUICC_ROOT/tests/test_euicc_napi_and_bridge.c"
    "${COMMON_SRCS[@]}"
    "$EUICC_ROOT/euiccnapi/euicc_napi_bridge.c"
)
INCLUDES=(
    "-I$EUICC_ROOT/euicc"
    "-I$EUICC_ROOT/euiccnapi"
)

echo "[BUILD] dijun_euicc_bridge"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pthread -DDIJUN_EUICC_NO_DLOPEN \
    "${INCLUDES[@]}" "${COMMON_SRCS[@]}" "$EUICC_ROOT/euicc/dijun_euicc_bridge.c" \
    -o "$WORK_DIR/dijun_euicc_bridge"

echo "--- MODE 1/5: GCC NORMAL (-O2) ---"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pthread -DDIJUN_EUICC_NO_DLOPEN \
    "${INCLUDES[@]}" "${TEST_SRCS[@]}" -o "$WORK_DIR/t_norm"
"$WORK_DIR/t_norm" "$WORK_DIR" "$WORK_DIR/dijun_euicc_bridge"

echo "--- MODE 2/5: CLANG ASAN+UBSAN+LSAN ---"
clang -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Wall -Wextra -Werror -pthread -DDIJUN_EUICC_NO_DLOPEN \
    "${INCLUDES[@]}" "${TEST_SRCS[@]}" -o "$WORK_DIR/t_asan"
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
    "$WORK_DIR/t_asan" "$WORK_DIR" "$WORK_DIR/dijun_euicc_bridge"

echo "--- MODE 3/5: CLANG TSAN ---"
clang -std=c11 -O1 -g -fsanitize=thread -fno-omit-frame-pointer \
    -Wall -Wextra -Werror -pthread -DDIJUN_EUICC_NO_DLOPEN \
    "${INCLUDES[@]}" "${TEST_SRCS[@]}" -o "$WORK_DIR/t_tsan"
"$WORK_DIR/t_tsan" "$WORK_DIR" "$WORK_DIR/dijun_euicc_bridge"

echo "--- MODE 4/5: GCC FORTIFY_SOURCE=3 ---"
gcc -std=c11 -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
    -Wall -Wextra -Werror -pthread -DDIJUN_EUICC_NO_DLOPEN \
    "${INCLUDES[@]}" "${TEST_SRCS[@]}" -o "$WORK_DIR/t_gfort"
"$WORK_DIR/t_gfort" "$WORK_DIR" "$WORK_DIR/dijun_euicc_bridge"

echo "--- MODE 5/5: CLANG FORTIFY_SOURCE=3 ---"
clang -std=c11 -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
    -Wall -Wextra -Werror -pthread -DDIJUN_EUICC_NO_DLOPEN \
    "${INCLUDES[@]}" "${TEST_SRCS[@]}" -o "$WORK_DIR/t_cfort"
"$WORK_DIR/t_cfort" "$WORK_DIR" "$WORK_DIR/dijun_euicc_bridge"

echo "[PASS] O3B_C_5MODE_ALL_GREEN"
