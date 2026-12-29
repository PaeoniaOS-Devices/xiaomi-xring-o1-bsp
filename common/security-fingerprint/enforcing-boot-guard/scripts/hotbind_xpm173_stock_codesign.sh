#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Reversible MS_BIND live verification harness for unpatched stock .130 libcode_sign_utils.z.so.
# POSIX sh compatible (zero bashisms, zero source/eval, zero hard $HOME dependency).
# SAFETY:
#   - Never modifies read-only images or active pack_super_*.py 9B patch pipeline.
#   - Verifies Enforcing=1, /proc/self/xpm_region, /dev/xpm, /dev/code_sign, and full 64-hex SHA-256.
#   - Rejects duplicate mounts BEFORE mutating state; sets BIND_ACTIVE=1 immediately after mount -o bind
#     so EXIT trap ALWAYS unmounts if remount,bind,ro or any subsequent probe fails.
#   - When --mock-dmesg / --mock-hilog are omitted, captures REAL incremental dmesg/hilog windows
#     (pre-bind baseline vs post-bind delta) and fails closed if either capture source is unavailable.
#   - Supports --sysroot <dir> + --mock-log <file> for 100% offline mock unit testing.
set -eu

STOCK_SHA256="525fe3e32016e57bd51ec17034ff2d14fef6690a71d32ead8d78f9fbd418e680"
PATCHED_9B_SHA256="5ac2fbe996a5be5ae5749ee29b8e636d9a9f443151b0b43952fccc160063698e"

MODE="verify-only"
SYSROOT=""
STOCK_SO=""
OUT_DIR=""
MOCK_MOUNT_STATE=""
MOCK_LOG=""
MOCK_ENFORCE=""
MOCK_DMESG=""
MOCK_HILOG=""
INJECT_FAIL=""
BIND_ACTIVE=0

usage() {
    cat <<'EOF'
Usage: hotbind_xpm173_stock_codesign.sh [options]
  --dry-run                Print planned actions without mounting
  --verify-only            Validate preconditions and full 64-hex hashes only (default)
  --bind                   Bind-mount stock libcode_sign_utils.z.so, run probes, auto-rollback on failure
  --rollback               Unmount bind-mount and verify 9B library full 64-hex hash restored
  --stock-so <path>        Path to unpatched stock .130 libcode_sign_utils.z.so
  --out-dir <path>         Evidence output directory
  --sysroot <path>         Offline mock sysroot prefix (never touches live /system)
  --mock-enforce <path>    Override enforce file path (offline mock)
  --mock-dmesg <path>      Override dmesg log file path (offline mock)
  --mock-hilog <path>      Override hilog log file path (offline mock)
  --mock-log <path>        Record mock mount/umount ops (offline mock)
  --inject-fail <stage>    Force failure for rollback test (none|codesign|avc|xpm_proc|remount)
EOF
}

reject_ctrl_chars() {
    if [ -n "$1" ]; then
        if printf '%s' "$1" | LC_ALL=C awk '/[[:cntrl:]]/ {found=1} END {exit !found}'; then
            echo "FAIL: control character rejected in argument: $2" >&2
            exit 2
        fi
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) MODE="dry-run"; shift ;;
        --verify-only) MODE="verify-only"; shift ;;
        --bind) MODE="bind"; shift ;;
        --rollback) MODE="rollback"; shift ;;
        --stock-so)
            [ $# -ge 2 ] || { echo "ERROR: --stock-so requires value" >&2; exit 2; }
            STOCK_SO="$2"; reject_ctrl_chars "$STOCK_SO" "--stock-so"; shift 2 ;;
        --out-dir)
            [ $# -ge 2 ] || { echo "ERROR: --out-dir requires value" >&2; exit 2; }
            OUT_DIR="$2"; reject_ctrl_chars "$OUT_DIR" "--out-dir"; shift 2 ;;
        --sysroot)
            [ $# -ge 2 ] || { echo "ERROR: --sysroot requires value" >&2; exit 2; }
            SYSROOT="$2"; reject_ctrl_chars "$SYSROOT" "--sysroot"; shift 2 ;;
        --mock-enforce)
            [ $# -ge 2 ] || { echo "ERROR: --mock-enforce requires value" >&2; exit 2; }
            MOCK_ENFORCE="$2"; reject_ctrl_chars "$MOCK_ENFORCE" "--mock-enforce"; shift 2 ;;
        --mock-dmesg)
            [ $# -ge 2 ] || { echo "ERROR: --mock-dmesg requires value" >&2; exit 2; }
            MOCK_DMESG="$2"; reject_ctrl_chars "$MOCK_DMESG" "--mock-dmesg"; shift 2 ;;
        --mock-hilog)
            [ $# -ge 2 ] || { echo "ERROR: --mock-hilog requires value" >&2; exit 2; }
            MOCK_HILOG="$2"; reject_ctrl_chars "$MOCK_HILOG" "--mock-hilog"; shift 2 ;;
        --mock-log)
            [ $# -ge 2 ] || { echo "ERROR: --mock-log requires value" >&2; exit 2; }
            MOCK_LOG="$2"; reject_ctrl_chars "$MOCK_LOG" "--mock-log"; shift 2 ;;
        --inject-fail)
            [ $# -ge 2 ] || { echo "ERROR: --inject-fail requires value" >&2; exit 2; }
            INJECT_FAIL="$2"; reject_ctrl_chars "$INJECT_FAIL" "--inject-fail"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown arg: $1" >&2; usage; exit 2 ;;
    esac
done

if [ -z "$OUT_DIR" ]; then
    if [ -n "${HOME:-}" ]; then
        OUT_DIR="${HOME}/.cache/paeonia-tmp/xpm173_hotbind_run"
    else
        OUT_DIR="/data/local/tmp/xpm173_hotbind_run"
    fi
fi
mkdir -p "$OUT_DIR"

TARGET_SO="${SYSROOT}/system/lib64/libcode_sign_utils.z.so"
STATE_FILE="${OUT_DIR}/bind_state.kv"
ENFORCE_FILE="${MOCK_ENFORCE:-${SYSROOT}/sys/fs/selinux/enforce}"
XPM_PROC_FILE="${SYSROOT}/proc/self/xpm_region"
DEV_XPM="${SYSROOT}/dev/xpm"
DEV_CS="${SYSROOT}/dev/code_sign"

if [ -n "$SYSROOT" ]; then
    MOCK_MOUNT_STATE="${OUT_DIR}/mock_mounted_so.bin"
fi

sha256_full() {
    h_out="$(sha256sum "$1" | awk '{print tolower($1)}')"
    case "$h_out" in
        *[!0-9a-f]*|'') return 1 ;;
    esac
    if [ "${#h_out}" -ne 64 ]; then
        return 1
    fi
    printf '%s\n' "$h_out"
}

record_log() {
    if [ -n "$MOCK_LOG" ]; then
        printf '%s\n' "$1" >> "$MOCK_LOG"
    fi
}

is_already_mounted() {
    if [ -n "$SYSROOT" ]; then
        [ -e "$MOCK_MOUNT_STATE" ]
        return $?
    fi
    if command -v mountpoint >/dev/null 2>&1 && mountpoint -q "$TARGET_SO" 2>/dev/null; then
        return 0
    fi
    if [ -r /proc/mounts ] && awk -v t="$TARGET_SO" '$2 == t {found=1} END {exit !found}' /proc/mounts 2>/dev/null; then
        return 0
    fi
    return 1
}

read_state_orig_backup() {
    saved_orig=""
    if [ -f "$STATE_FILE" ] && [ ! -L "$STATE_FILE" ]; then
        while IFS='=' read -r kv_key kv_val || [ -n "${kv_key:-}" ]; do
            case "$kv_key" in
                ORIG_BACKUP) saved_orig="$kv_val" ;;
            esac
        done < "$STATE_FILE"
    fi
    printf '%s' "$saved_orig"
}

extract_log_delta() {
    base_lines="$1"
    after_file="$2"
    delta_file="$3"
    after_lines="$(wc -l < "$after_file" | tr -d ' \t\r\n')"
    if [ -z "$after_lines" ]; then
        after_lines=0
    fi
    if [ "$after_lines" -lt "$base_lines" ]; then
        # Buffer rotated or truncated: conservatively inspect entire post-bind buffer
        cp -f "$after_file" "$delta_file"
    else
        start_line=$((base_lines + 1))
        awk -v s="$start_line" 'NR >= s { print }' "$after_file" > "$delta_file"
    fi
}

do_rollback() {
    rb_orig="$(read_state_orig_backup)"
    if [ -n "$SYSROOT" ]; then
        if [ -e "$MOCK_MOUNT_STATE" ] || [ "$BIND_ACTIVE" -eq 1 ]; then
            if [ -n "$rb_orig" ] && [ -f "$rb_orig" ] && [ ! -L "$rb_orig" ]; then
                cp -f "$rb_orig" "$TARGET_SO"
            fi
            rm -f "$MOCK_MOUNT_STATE"
            record_log "UMOUNT $TARGET_SO"
        fi
    else
        if is_already_mounted || [ "$BIND_ACTIVE" -eq 1 ]; then
            umount "$TARGET_SO" || umount -l "$TARGET_SO"
            record_log "UMOUNT $TARGET_SO"
        fi
    fi
    BIND_ACTIVE=0
    if [ -f "$TARGET_SO" ]; then
        cur_sha="$(sha256_full "$TARGET_SO" || printf 'INVALID')"
        echo "ROLLBACK_SHA256=$cur_sha"
        if [ "$cur_sha" != "$PATCHED_9B_SHA256" ]; then
            echo "WARN: restored sha256=$cur_sha != expected 9B $PATCHED_9B_SHA256" >&2
        fi
    fi
    rm -f "$STATE_FILE"
}

cleanup_on_exit() {
    exit_rc=$?
    if [ "$exit_rc" -ne 0 ] && [ "$BIND_ACTIVE" -eq 1 ]; then
        echo "AUTO_ROLLBACK_TRIGGERED=1 rc=$exit_rc" >&2
        do_rollback >&2 || true
    fi
    exit "$exit_rc"
}
trap cleanup_on_exit EXIT

if [ "$MODE" = "rollback" ]; then
    do_rollback
    echo "XPM173_HOTBIND_RESULT=ROLLBACK_OK"
    exit 0
fi

if [ "$MODE" = "dry-run" ]; then
    echo "MODE=dry-run"
    echo "TARGET_SO=$TARGET_SO"
    echo "STOCK_SO=${STOCK_SO:-<unset>}"
    echo "EXPECTED_STOCK_SHA256=$STOCK_SHA256"
    echo "EXPECTED_9B_SHA256=$PATCHED_9B_SHA256"
    echo "XPM173_HOTBIND_RESULT=DRY_RUN_OK"
    exit 0
fi

# 1. Precondition checks (Fail-Closed)
if [ ! -f "$TARGET_SO" ]; then
    echo "FAIL: target missing: $TARGET_SO" >&2
    exit 10
fi

CUR_TARGET_SHA="$(sha256_full "$TARGET_SO" || printf 'INVALID')"
echo "CUR_TARGET_SHA256=$CUR_TARGET_SHA"

if [ ! -f "$ENFORCE_FILE" ]; then
    echo "FAIL: selinux enforce file missing: $ENFORCE_FILE" >&2
    exit 11
fi
ENF_VAL="$(tr -d ' \r\n' < "$ENFORCE_FILE")"
if [ "$ENF_VAL" != "1" ] && [ "$ENF_VAL" != "Enforcing" ]; then
    echo "FAIL: SELinux not Enforcing (got=$ENF_VAL)" >&2
    exit 12
fi

if [ ! -e "$XPM_PROC_FILE" ] || [ "$INJECT_FAIL" = "xpm_proc" ]; then
    echo "FAIL: xpm proc does not exist ($XPM_PROC_FILE); CONFIG_DIJUN_XPM=y kernel required before unbinding 9B patch" >&2
    exit 13
fi

if [ ! -e "$DEV_XPM" ] || [ ! -e "$DEV_CS" ]; then
    echo "FAIL: missing /dev/xpm or /dev/code_sign under SYSROOT=${SYSROOT:-/}" >&2
    exit 14
fi

if [ -n "$STOCK_SO" ]; then
    if [ ! -f "$STOCK_SO" ]; then
        echo "FAIL: stock libcode_sign_utils.z.so not found: $STOCK_SO" >&2
        exit 15
    fi
    STOCK_SHA="$(sha256_full "$STOCK_SO" || printf 'INVALID')"
    if [ "$STOCK_SHA" != "$STOCK_SHA256" ]; then
        echo "FAIL: stock sha256 mismatch (got=$STOCK_SHA expected=$STOCK_SHA256)" >&2
        exit 16
    fi
    echo "STOCK_SHA256=$STOCK_SHA"
elif [ "$MODE" = "bind" ]; then
    echo "FAIL: --bind requires --stock-so <path>" >&2
    exit 15
fi

if [ "$MODE" = "verify-only" ]; then
    echo "XPM173_HOTBIND_RESULT=VERIFY_ONLY_OK"
    exit 0
fi

# 2. Preflight duplicate-mount guard (Fail-Closed before changing state)
if is_already_mounted; then
    echo "FAIL: target already bind-mounted: $TARGET_SO (run --rollback first)" >&2
    exit 18
fi

# 3. Pre-bind log baseline (Fail-Closed if real dmesg/hilog source is unavailable)
DMESG_BEFORE="${OUT_DIR}/dmesg_before.log"
DMESG_AFTER="${OUT_DIR}/dmesg_after.log"
DMESG_DELTA="${OUT_DIR}/dmesg_delta.log"
HILOG_BEFORE="${OUT_DIR}/hilog_before.log"
HILOG_AFTER="${OUT_DIR}/hilog_after.log"
HILOG_DELTA="${OUT_DIR}/hilog_delta.log"
DMESG_BASE_LINES=0
HILOG_BASE_LINES=0

if [ -z "$MOCK_DMESG" ]; then
    if ! command -v dmesg >/dev/null 2>&1; then
        echo "FAIL: dmesg unavailable and --mock-dmesg not supplied (Fail-Closed)" >&2
        exit 19
    fi
    if ! dmesg > "$DMESG_BEFORE" 2>/dev/null; then
        echo "FAIL: failed to capture pre-bind dmesg baseline (Fail-Closed)" >&2
        exit 19
    fi
    DMESG_BASE_LINES="$(wc -l < "$DMESG_BEFORE" | tr -d ' \t\r\n')"
fi

if [ -z "$MOCK_HILOG" ]; then
    if ! command -v hilog >/dev/null 2>&1; then
        echo "FAIL: hilog unavailable and --mock-hilog not supplied (Fail-Closed)" >&2
        exit 19
    fi
    if ! hilog -x > "$HILOG_BEFORE" 2>/dev/null; then
        echo "FAIL: failed to capture pre-bind hilog baseline (Fail-Closed)" >&2
        exit 19
    fi
    HILOG_BASE_LINES="$(wc -l < "$HILOG_BEFORE" | tr -d ' \t\r\n')"
fi

# 4. Reversible MS_BIND mount (strictly read-only bind; zero partition writes)
ORIG_BACKUP="${OUT_DIR}/orig_libcode_sign_utils_9b.bak"
cp -f "$TARGET_SO" "$ORIG_BACKUP"
printf 'TARGET_SO=%s\nORIG_BACKUP=%s\nSTOCK_SO=%s\n' "$TARGET_SO" "$ORIG_BACKUP" "$STOCK_SO" > "$STATE_FILE"

if [ -n "$SYSROOT" ]; then
    cp -f "$STOCK_SO" "$MOCK_MOUNT_STATE"
    cp -f "$STOCK_SO" "$TARGET_SO"
    BIND_ACTIVE=1
    record_log "MOUNT_BIND $STOCK_SO -> $TARGET_SO"
    if [ "$INJECT_FAIL" = "remount" ]; then
        echo "FAIL: injected remount,bind,ro failure" >&2
        exit 24
    fi
    record_log "REMOUNT_BIND_RO $TARGET_SO"
else
    mount -o bind "$STOCK_SO" "$TARGET_SO"
    BIND_ACTIVE=1
    record_log "MOUNT_BIND $STOCK_SO -> $TARGET_SO"
    mount -o remount,bind,ro "$TARGET_SO"
    record_log "REMOUNT_BIND_RO $TARGET_SO"
fi

MOUNTED_SHA="$(sha256_full "$TARGET_SO" || printf 'INVALID')"
if [ "$MOUNTED_SHA" != "$STOCK_SHA256" ]; then
    echo "FAIL: post-bind sha256 mismatch (got=$MOUNTED_SHA expected=$STOCK_SHA256)" >&2
    exit 17
fi

# 5. Runtime probes over post-bind incremental window (real CLI or explicit mock file)
if [ -n "$MOCK_HILOG" ]; then
    if [ ! -f "$MOCK_HILOG" ]; then
        echo "FAIL: --mock-hilog missing: $MOCK_HILOG" >&2
        exit 23
    fi
    cp -f "$MOCK_HILOG" "$HILOG_DELTA"
else
    if ! hilog -x > "$HILOG_AFTER" 2>/dev/null; then
        echo "FAIL: failed to capture post-bind hilog window (Fail-Closed)" >&2
        exit 23
    fi
    extract_log_delta "$HILOG_BASE_LINES" "$HILOG_AFTER" "$HILOG_DELTA"
fi

if grep -qa "xpm proc does not exist" "$HILOG_DELTA"; then
    echo "FAIL: hilog detected 'xpm proc does not exist'" >&2
    exit 20
fi
if grep -qaE "CODE_SIGN.*(-770|-773)|Secure memory check failed" "$HILOG_DELTA"; then
    echo "FAIL: hilog detected CODE_SIGN -770/-773 or secure memory failure" >&2
    exit 21
fi
if [ "$INJECT_FAIL" = "codesign" ]; then
    echo "FAIL: injected CODE_SIGN -770 failure" >&2
    exit 21
fi

if [ -n "$MOCK_DMESG" ]; then
    if [ ! -f "$MOCK_DMESG" ]; then
        echo "FAIL: --mock-dmesg missing: $MOCK_DMESG" >&2
        exit 23
    fi
    cp -f "$MOCK_DMESG" "$DMESG_DELTA"
else
    if ! dmesg > "$DMESG_AFTER" 2>/dev/null; then
        echo "FAIL: failed to capture post-bind dmesg window (Fail-Closed)" >&2
        exit 23
    fi
    extract_log_delta "$DMESG_BASE_LINES" "$DMESG_AFTER" "$DMESG_DELTA"
fi

# Flag ANY privileged domain dev_xpm denial; explicitly exclude expected normal_hap/sh denials
PRIV_AVCS="$(grep -a "avc:  denied" "$DMESG_DELTA" | grep -a "tcontext=u:object_r:dev_xpm:s0" | \
    grep -vaE "scontext=(o|u):r:(normal_hap|system_basic_hap|system_core_hap|sh):" || true)"
if [ -n "$PRIV_AVCS" ]; then
    echo "FAIL: unexpected privileged dev_xpm AVC detected:" >&2
    echo "$PRIV_AVCS" >&2
    exit 22
fi
if [ "$INJECT_FAIL" = "avc" ]; then
    echo "FAIL: injected privileged dev_xpm AVC" >&2
    exit 22
fi

echo "XPM173_HOTBIND_RESULT=BIND_PROBES_PASS"
echo "NOTE: Keep --rollback ready; do NOT retire 9B patch from pack_super_*.py until Step A4 live silicon PASS."
