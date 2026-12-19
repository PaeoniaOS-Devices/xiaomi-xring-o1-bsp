#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# batch2b_verify_all.sh - Unified reversible Batch-2B verification orchestrator
# covering U-3b2 (NPU), U-1 (open-batterysecret), F-1b (CSDSP cal_r), and
# F-3a (ISP open_imaging 3-tier LUTs).
#
# Pure POSIX / Toybox / mksh R59 (ZERO grep \|, awk, sed, tr, cut, [[, local, usleep, recursive-remove).

set -u
umask 0022

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"

ACTION="preflight"
ITEM="all"
SYSROOT=""
EVIDENCE_DIR=""
USE_MOCK=0
SKIP_EXEC=0
ALLOW_HIGH_SOC_RO=0
STRICT_HASHES=0
U3B2_MODE=""
INTERVAL_SEC="1"
SAMPLES="3"

SH_BIN="sh"
if ! command -v sh >/dev/null 2>&1 && [ -x /system/bin/sh ]; then
    SH_BIN="/system/bin/sh"
fi

usage() {
    printf '%s\n' \
        "Usage: batch2b_verify_all.sh <preflight|dry-run|run|rollback|status> [options]" \
        "Options:" \
        "  --item NAME                 all (default) | u3b2 | u1 | f1b | f3a" \
        "  --sysroot DIR               Optional sysroot prefix (default: /)" \
        "  --evidence-dir DIR          Directory to save per-item evidence logs" \
        "  --mode MODE                 Pass --mode oss-strict|oss-fallback to U-3b2" \
        "  --strict-hashes             Pass --strict-hashes to F-3a" \
        "  --mock                      Pass --mock to U-3b2 NPU verifier" \
        "  --skip-exec                 Pass --skip-exec to all child verifiers" \
        "  --allow-high-soc-readonly   Pass --allow-high-soc-readonly to U-1" \
        "  --samples N                 Samples count for U-1/F-1b (default: 3)" \
        "  --interval-sec S            Sample interval seconds (default: 1)" \
        "  --help | -h                 Show this usage"
}

ba_has_dotdot() {
    case "/$1/" in
        */../*) return 0 ;;
        *) return 1 ;;
    esac
}

ba_has_newline() {
    case "$1" in
        *"
"*) return 0 ;;
        *) return 1 ;;
    esac
}

ba_is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        preflight|--preflight) ACTION="preflight"; shift ;;
        dry-run|--dry-run) ACTION="dry-run"; shift ;;
        run|--run) ACTION="run"; shift ;;
        rollback|--rollback) ACTION="rollback"; shift ;;
        status|--status) ACTION="status"; shift ;;
        --item)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_ALL_RESULT=FAIL reason=missing_item_arg\n'; exit 2; }
            ITEM="$2"; shift 2
            ;;
        --item=*) ITEM="${1#--item=}"; shift ;;
        --sysroot)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_ALL_RESULT=FAIL reason=missing_sysroot_arg\n'; exit 2; }
            SYSROOT="$2"; shift 2
            ;;
        --sysroot=*) SYSROOT="${1#--sysroot=}"; shift ;;
        --evidence-dir)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_ALL_RESULT=FAIL reason=missing_evidence_dir_arg\n'; exit 2; }
            EVIDENCE_DIR="$2"; shift 2
            ;;
        --evidence-dir=*) EVIDENCE_DIR="${1#--evidence-dir=}"; shift ;;
        --samples)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_ALL_RESULT=FAIL reason=missing_samples_arg\n'; exit 2; }
            SAMPLES="$2"; shift 2
            ;;
        --samples=*) SAMPLES="${1#--samples=}"; shift ;;
        --interval-sec)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_ALL_RESULT=FAIL reason=missing_interval_arg\n'; exit 2; }
            INTERVAL_SEC="$2"; shift 2
            ;;
        --interval-sec=*) INTERVAL_SEC="${1#--interval-sec=}"; shift ;;
        --mode)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_ALL_RESULT=FAIL reason=missing_mode_arg\n'; exit 2; }
            U3B2_MODE="$2"; shift 2
            ;;
        --mode=*) U3B2_MODE="${1#--mode=}"; shift ;;
        --strict-hashes) STRICT_HASHES=1; shift ;;
        --mock) USE_MOCK=1; shift ;;
        --skip-exec) SKIP_EXEC=1; shift ;;
        --allow-high-soc-readonly) ALLOW_HIGH_SOC_RO=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *)
            printf 'ERR: unknown option: %s\n' "$1" >&2
            printf 'BATCH2B_ALL_RESULT=FAIL reason=unknown_option\n'
            exit 2
            ;;
    esac
done

case "$ITEM" in
    all|u3b2|u1|f1b|f3a) ;;
    *) printf 'BATCH2B_ALL_RESULT=FAIL reason=invalid_item\n'; exit 2 ;;
esac

for _chk in "$SYSROOT" "$EVIDENCE_DIR"; do
    if [ -n "$_chk" ]; then
        if ba_has_dotdot "$_chk" || ba_has_newline "$_chk"; then
            printf 'BATCH2B_ALL_RESULT=FAIL reason=unsafe_path_rejected\n'
            exit 2
        fi
    fi
done

if ! ba_is_uint "$SAMPLES" || [ "$SAMPLES" -lt 1 ] || [ "$SAMPLES" -gt 120 ]; then
    printf 'BATCH2B_ALL_RESULT=FAIL reason=invalid_samples\n'
    exit 2
fi
if ! ba_is_uint "$INTERVAL_SEC" || [ "$INTERVAL_SEC" -gt 30 ]; then
    printf 'BATCH2B_ALL_RESULT=FAIL reason=invalid_interval_sec\n'
    exit 2
fi

PASSED=0
FAILED=0

ba_run_child() {
    _ch_tag="$1"
    _ch_sentinel="$2"
    _ch_script="$3"
    shift 3
    if [ ! -f "$_ch_script" ] || [ -L "$_ch_script" ]; then
        printf 'BATCH2B_CHILD tag=%s status=FAIL reason=missing_script\n' "$_ch_tag"
        FAILED=$((FAILED + 1))
        return 1
    fi
    _ch_out="$("$SH_BIN" "$_ch_script" "$@" 2>&1)"
    _ch_rc=$?
    printf '%s\n' "$_ch_out"
    if [ "$_ch_rc" -eq 0 ] && printf '%s\n' "$_ch_out" | grep -qaE "^${_ch_sentinel}=PASS"; then
        PASSED=$((PASSED + 1))
        return 0
    fi
    FAILED=$((FAILED + 1))
    return 1
}

run_u3b2() {
    set -- "$ACTION"
    [ -n "$SYSROOT" ] && set -- "$@" --sysroot "$SYSROOT"
    [ -n "$EVIDENCE_DIR" ] && set -- "$@" --evidence-dir "${EVIDENCE_DIR}/u3b2"
    [ -n "$U3B2_MODE" ] && set -- "$@" --mode "$U3B2_MODE"
    [ "$USE_MOCK" -eq 1 ] && set -- "$@" --mock
    [ "$SKIP_EXEC" -eq 1 ] && set -- "$@" --skip-exec
    ba_run_child "u3b2" "BATCH2B_U3B2_RESULT" "${SCRIPT_DIR}/batch2b_u3b2_npu_oss.sh" "$@"
}

run_u1() {
    set -- "$ACTION" --samples "$SAMPLES" --interval-sec "$INTERVAL_SEC"
    [ -n "$SYSROOT" ] && set -- "$@" --sysroot "$SYSROOT"
    [ -n "$EVIDENCE_DIR" ] && set -- "$@" --evidence-dir "${EVIDENCE_DIR}/u1"
    [ "$SKIP_EXEC" -eq 1 ] && set -- "$@" --skip-exec
    [ "$ALLOW_HIGH_SOC_RO" -eq 1 ] && set -- "$@" --allow-high-soc-readonly
    ba_run_child "u1" "BATCH2B_U1_RESULT" "${SCRIPT_DIR}/batch2b_u1_batterysecret_90w.sh" "$@"
}

run_f1b() {
    set -- "$ACTION" --samples "$SAMPLES" --interval-sec "$INTERVAL_SEC"
    [ -n "$SYSROOT" ] && set -- "$@" --sysroot "$SYSROOT"
    [ -n "$EVIDENCE_DIR" ] && set -- "$@" --evidence-dir "${EVIDENCE_DIR}/f1b"
    [ "$SKIP_EXEC" -eq 1 ] && set -- "$@" --skip-exec
    ba_run_child "f1b" "BATCH2B_F1B_RESULT" "${SCRIPT_DIR}/batch2b_f1b_csdsp_calr_guard.sh" "$@"
}

run_f3a() {
    set -- "$ACTION"
    [ -n "$SYSROOT" ] && set -- "$@" --sysroot "$SYSROOT"
    [ -n "$EVIDENCE_DIR" ] && set -- "$@" --evidence-dir "${EVIDENCE_DIR}/f3a"
    [ "$STRICT_HASHES" -eq 1 ] && set -- "$@" --strict-hashes
    [ "$SKIP_EXEC" -eq 1 ] && set -- "$@" --skip-exec
    ba_run_child "f3a" "BATCH2B_F3A_RESULT" "${SCRIPT_DIR}/batch2b_f3a_isp_open_imaging.sh" "$@"
}

case "$ITEM" in
    all)
        run_u3b2 || true
        run_u1 || true
        run_f1b || true
        run_f3a || true
        ;;
    u3b2) run_u3b2 || true ;;
    u1)   run_u1 || true ;;
    f1b)  run_f1b || true ;;
    f3a)  run_f3a || true ;;
esac

if [ "$FAILED" -eq 0 ] && [ "$PASSED" -gt 0 ]; then
    printf 'BATCH2B_ALL_RESULT=PASS action=%s item=%s passed=%s failed=0\n' "$ACTION" "$ITEM" "$PASSED"
    exit 0
fi
printf 'BATCH2B_ALL_RESULT=FAIL action=%s item=%s passed=%s failed=%s\n' "$ACTION" "$ITEM" "$PASSED" "$FAILED"
exit 1
