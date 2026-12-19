#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# batch2b_u3b2_npu_oss.sh - Reversible dual-backend verification and rollback
# for U-3b2 (dijun_npu_bridge_dual + pure open-source xring-npu-ctl engine).
#
# Strict POSIX / Toybox / mksh R59 compatibility:
#   - ZERO grep \|, awk, sed, tr, cut, [[, local, stat -c, usleep, <<EOF, recursive-remove
#   - Explicit BATCH2B_U3B2_RESULT=PASS|FAIL stdout sentinel
#   - Default switch always restores fallback_stock=1, oss_backend=0 via trap

set -u
umask 0022

ACTION="preflight"
SYSROOT=""
TARGET_MODE="oss-strict"
BIN_PATH=""
SWITCH_FILE=""
MODEL_ROOT=""
DEV_ROOT=""
EVIDENCE_DIR=""
USE_MOCK=0
SKIP_EXEC=0
KEEP_OSS=0
DRY_RUN=0

usage() {
    printf '%s\n' \
        "Usage: batch2b_u3b2_npu_oss.sh <preflight|dry-run|run|rollback|status> [options]" \
        "Options:" \
        "  --sysroot DIR          Optional sysroot prefix (default: /)" \
        "  --mode MODE            oss-strict (default) | oss-fallback" \
        "  --bin PATH             Override dijun_npu_bridge_dual executable" \
        "  --switch-file PATH     Override npu_oss_switch.conf path" \
        "  --model-root DIR       Override NBG model directory" \
        "  --dev-root DIR         Override /dev directory for OSS engine" \
        "  --mock                 Use virtual /dev/hpc-* mock backend" \
        "  --skip-exec            Skip executing binary (file/config check only)" \
        "  --keep-oss             Keep OSS mode after run (default: auto-restore stock)" \
        "  --evidence-dir DIR     Optional directory to save JSON probe outputs" \
        "  --dry-run              Preview planned steps without mutating files" \
        "  --help | -h            Show this usage"
}

u3_has_dotdot() {
    case "/$1/" in
        */../*) return 0 ;;
        *) return 1 ;;
    esac
}

u3_has_newline() {
    case "$1" in
        *"
"*) return 0 ;;
        *) return 1 ;;
    esac
}

u3_is_safe_reg() {
    _sr_p="$1"
    if [ -L "$_sr_p" ] || [ -p "$_sr_p" ] || [ -d "$_sr_p" ]; then
        return 1
    fi
    return 0
}

u3_atomic_write() {
    _aw_dst="$1"
    _aw_txt="$2"
    if ! u3_is_safe_reg "$_aw_dst"; then
        return 1
    fi
    _aw_tmp="${_aw_dst}.tmp.$$"
    if [ -L "$_aw_tmp" ] || [ -p "$_aw_tmp" ]; then
        return 1
    fi
    if ! printf '%s\n' "$_aw_txt" > "$_aw_tmp"; then
        rm -f -- "$_aw_tmp" 2>/dev/null || true
        return 1
    fi
    if ! mv -- "$_aw_tmp" "$_aw_dst"; then
        rm -f -- "$_aw_tmp" 2>/dev/null || true
        return 1
    fi
    return 0
}

u3_read_switch_kv() {
    _kv_file="$1"
    _kv_key="$2"
    _kv_def="$3"
    if [ ! -f "$_kv_file" ] || [ -L "$_kv_file" ] || [ -p "$_kv_file" ]; then
        printf '%s' "$_kv_def"
        return 0
    fi
    _kv_res="$_kv_def"
    while IFS= read -r _kv_line || [ -n "$_kv_line" ]; do
        case "$_kv_line" in
            "${_kv_key}="*) _kv_res="${_kv_line#${_kv_key}=}" ;;
        esac
    done < "$_kv_file"
    printf '%s' "$_kv_res"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        preflight|--preflight) ACTION="preflight"; shift ;;
        run|--run) ACTION="run"; shift ;;
        rollback|--rollback) ACTION="rollback"; shift ;;
        status|--status) ACTION="status"; shift ;;
        dry-run|--dry-run)
            if [ "$1" = "dry-run" ]; then
                ACTION="run"
            fi
            DRY_RUN=1
            shift
            ;;
        --sysroot)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U3B2_RESULT=FAIL reason=missing_sysroot_arg\n'; exit 2; }
            SYSROOT="$2"; shift 2
            ;;
        --sysroot=*) SYSROOT="${1#--sysroot=}"; shift ;;
        --mode)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U3B2_RESULT=FAIL reason=missing_mode_arg\n'; exit 2; }
            TARGET_MODE="$2"; shift 2
            ;;
        --mode=*) TARGET_MODE="${1#--mode=}"; shift ;;
        --bin)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U3B2_RESULT=FAIL reason=missing_bin_arg\n'; exit 2; }
            BIN_PATH="$2"; shift 2
            ;;
        --bin=*) BIN_PATH="${1#--bin=}"; shift ;;
        --switch-file)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U3B2_RESULT=FAIL reason=missing_switch_file_arg\n'; exit 2; }
            SWITCH_FILE="$2"; shift 2
            ;;
        --switch-file=*) SWITCH_FILE="${1#--switch-file=}"; shift ;;
        --model-root)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U3B2_RESULT=FAIL reason=missing_model_root_arg\n'; exit 2; }
            MODEL_ROOT="$2"; shift 2
            ;;
        --model-root=*) MODEL_ROOT="${1#--model-root=}"; shift ;;
        --dev-root)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U3B2_RESULT=FAIL reason=missing_dev_root_arg\n'; exit 2; }
            DEV_ROOT="$2"; shift 2
            ;;
        --dev-root=*) DEV_ROOT="${1#--dev-root=}"; shift ;;
        --evidence-dir)
            [ "$#" -ge 2 ] || { printf 'BATCH2B_U3B2_RESULT=FAIL reason=missing_evidence_dir_arg\n'; exit 2; }
            EVIDENCE_DIR="$2"; shift 2
            ;;
        --evidence-dir=*) EVIDENCE_DIR="${1#--evidence-dir=}"; shift ;;
        --mock) USE_MOCK=1; shift ;;
        --skip-exec) SKIP_EXEC=1; shift ;;
        --keep-oss) KEEP_OSS=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *)
            printf 'ERR: unknown option: %s\n' "$1" >&2
            printf 'BATCH2B_U3B2_RESULT=FAIL reason=unknown_option\n'
            exit 2
            ;;
    esac
done

for _chk in "$SYSROOT" "$BIN_PATH" "$SWITCH_FILE" "$MODEL_ROOT" "$DEV_ROOT" "$EVIDENCE_DIR"; do
    if [ -n "$_chk" ]; then
        if u3_has_dotdot "$_chk" || u3_has_newline "$_chk"; then
            printf 'BATCH2B_U3B2_RESULT=FAIL reason=unsafe_path_rejected\n'
            exit 2
        fi
    fi
done

case "$TARGET_MODE" in
    oss-strict|oss-fallback) ;;
    *)
        printf 'BATCH2B_U3B2_RESULT=FAIL reason=invalid_mode\n'
        exit 2
        ;;
esac

[ "$SYSROOT" = "/" ] && SYSROOT=""
SYSROOT="${SYSROOT%/}"

if [ -z "$BIN_PATH" ]; then
    BIN_PATH="${SYSROOT}/vendor/bin/dijun_npu_bridge_dual"
fi
if [ -z "$SWITCH_FILE" ]; then
    SWITCH_FILE="${SYSROOT}/data/vendor/dijun/npu_oss_switch.conf"
fi
if [ -z "$MODEL_ROOT" ]; then
    MODEL_ROOT="${SYSROOT}/vendor/etc/npu"
fi
if [ -z "$DEV_ROOT" ]; then
    DEV_ROOT="${SYSROOT}/dev"
fi

STATE_DIR="${SYSROOT}/data/vendor/dijun/batch2b_u3b2"
SWITCH_BAK="${STATE_DIR}/orig_npu_oss_switch.conf.bak"
SWITCH_ABSENT="${STATE_DIR}/orig_npu_oss_switch.absent"
STOCK_TEXT="$(printf 'oss_backend=0\nfallback_stock=1')"

if [ "$TARGET_MODE" = "oss-strict" ]; then
    TARGET_TEXT="$(printf 'oss_backend=1\nfallback_stock=0')"
else
    TARGET_TEXT="$(printf 'oss_backend=1\nfallback_stock=1')"
fi

u3_restore_switch() {
    if [ -f "$SWITCH_BAK" ] && [ ! -L "$SWITCH_BAK" ] && [ ! -p "$SWITCH_BAK" ]; then
        _rs_dir="$(dirname -- "$SWITCH_FILE")"
        mkdir -p -- "$_rs_dir" 2>/dev/null || return 1
        if ! u3_is_safe_reg "$SWITCH_FILE"; then
            return 1
        fi
        _rs_tmp="${SWITCH_FILE}.rb.$$"
        if [ -L "$_rs_tmp" ] || [ -p "$_rs_tmp" ]; then
            return 1
        fi
        if cp -- "$SWITCH_BAK" "$_rs_tmp" && mv -- "$_rs_tmp" "$SWITCH_FILE"; then
            rm -f -- "$SWITCH_BAK" "$SWITCH_ABSENT" 2>/dev/null || true
            return 0
        fi
        rm -f -- "$_rs_tmp" 2>/dev/null || true
        return 1
    fi
    if [ -f "$SWITCH_ABSENT" ] && [ ! -L "$SWITCH_ABSENT" ] && [ ! -p "$SWITCH_ABSENT" ]; then
        if [ -e "$SWITCH_FILE" ] && ! u3_is_safe_reg "$SWITCH_FILE"; then
            return 1
        fi
        rm -f -- "$SWITCH_FILE" "$SWITCH_ABSENT" 2>/dev/null || true
        return 0
    fi
    _rs_dir="$(dirname -- "$SWITCH_FILE")"
    mkdir -p -- "$_rs_dir" 2>/dev/null || return 1
    u3_atomic_write "$SWITCH_FILE" "$STOCK_TEXT"
}

u3_force_stock_rollback() {
    if [ -f "$SWITCH_ABSENT" ] && [ ! -L "$SWITCH_ABSENT" ] && [ ! -p "$SWITCH_ABSENT" ]; then
        if [ -e "$SWITCH_FILE" ] && ! u3_is_safe_reg "$SWITCH_FILE"; then
            return 1
        fi
        rm -f -- "$SWITCH_FILE" "$SWITCH_BAK" "$SWITCH_ABSENT" 2>/dev/null || true
        return 0
    fi
    _fs_dir="$(dirname -- "$SWITCH_FILE")"
    mkdir -p -- "$_fs_dir" 2>/dev/null || return 1
    u3_atomic_write "$SWITCH_FILE" "$STOCK_TEXT" || return 1
    rm -f -- "$SWITCH_BAK" "$SWITCH_ABSENT" 2>/dev/null || true
    return 0
}

u3_run_probe() {
    _rp_sw="$1"
    _rp_out=""
    set -- --probe-once --model-root "$MODEL_ROOT" --dev-root "$DEV_ROOT" --json
    if [ "$USE_MOCK" -eq 1 ]; then
        set -- "$@" --mock
    fi
    if [ -e "$_rp_sw" ]; then
        set -- "$@" --switch-file "$_rp_sw"
    fi
    _rp_out="$("$BIN_PATH" "$@" 2>&1)"
    _rp_rc=$?
    printf '%s\n' "$_rp_out"
    return "$_rp_rc"
}

u3_check_nodes() {
    _cn_ok=0
    for _cn_n in "hpc-cdev" "hpc-rpmsg" "hpc-heap" "xr_dmabuf_helper" "dma_heap/system"; do
        if [ -e "${DEV_ROOT}/${_cn_n}" ]; then
            _cn_ok=$((_cn_ok + 1))
        fi
    done
    printf '%s' "$_cn_ok"
}

if [ "$ACTION" = "status" ]; then
    _st_oss="$(u3_read_switch_kv "$SWITCH_FILE" "oss_backend" "0")"
    _st_fb="$(u3_read_switch_kv "$SWITCH_FILE" "fallback_stock" "1")"
    _st_nodes="$(u3_check_nodes)"
    _st_bin="missing"
    if [ -x "$BIN_PATH" ] && [ ! -L "$BIN_PATH" ]; then
        _st_bin="present"
    fi
    printf 'U3B2_STATUS bin=%s nodes=%s/5 oss_backend=%s fallback_stock=%s switch_file=%s\n' \
        "$_st_bin" "$_st_nodes" "$_st_oss" "$_st_fb" "$SWITCH_FILE"
    printf 'BATCH2B_U3B2_RESULT=PASS action=status\n'
    exit 0
fi

if [ "$ACTION" = "rollback" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        printf 'DRY_RUN rollback would restore %s to stock (oss_backend=0, fallback_stock=1)\n' "$SWITCH_FILE"
        printf 'BATCH2B_U3B2_RESULT=PASS action=rollback dry_run=1\n'
        exit 0
    fi
    if ! u3_force_stock_rollback; then
        printf 'BATCH2B_U3B2_RESULT=FAIL action=rollback reason=restore_switch_failed\n'
        exit 1
    fi
    _rb_oss="$(u3_read_switch_kv "$SWITCH_FILE" "oss_backend" "0")"
    _rb_fb="$(u3_read_switch_kv "$SWITCH_FILE" "fallback_stock" "1")"
    if [ "$_rb_oss" != "0" ] || [ "$_rb_fb" != "1" ]; then
        printf 'BATCH2B_U3B2_RESULT=FAIL action=rollback reason=post_state_not_stock\n'
        exit 1
    fi
    printf 'BATCH2B_U3B2_RESULT=PASS action=rollback oss_backend=0 fallback_stock=1\n'
    exit 0
fi

if [ "$ACTION" = "preflight" ]; then
    _pf_nodes="$(u3_check_nodes)"
    if [ "$SKIP_EXEC" -eq 0 ]; then
        if [ ! -x "$BIN_PATH" ] || [ -L "$BIN_PATH" ] || [ -p "$BIN_PATH" ]; then
            printf 'BATCH2B_U3B2_RESULT=FAIL action=preflight reason=missing_or_unsafe_bin\n'
            exit 1
        fi
    fi
    if [ "$USE_MOCK" -eq 0 ] && [ "$_pf_nodes" -lt 5 ]; then
        printf 'BATCH2B_U3B2_RESULT=FAIL action=preflight reason=missing_hpc_or_dmabuf_nodes nodes=%s\n' "$_pf_nodes"
        exit 1
    fi
    if [ -e "$SWITCH_FILE" ] && ! u3_is_safe_reg "$SWITCH_FILE"; then
        printf 'BATCH2B_U3B2_RESULT=FAIL action=preflight reason=unsafe_switch_file\n'
        exit 1
    fi
    if [ "$SKIP_EXEC" -eq 0 ]; then
        _pf_json="$(u3_run_probe "$SWITCH_FILE")" || {
            printf 'BATCH2B_U3B2_RESULT=FAIL action=preflight reason=probe_failed\n'
            exit 1
        }
        printf 'U3B2_PREFLIGHT_PROBE=%s\n' "$_pf_json"
    fi
    printf 'BATCH2B_U3B2_RESULT=PASS action=preflight nodes=%s/5 mock=%s\n' "$_pf_nodes" "$USE_MOCK"
    exit 0
fi

# ACTION == run
if [ "$DRY_RUN" -eq 1 ]; then
    printf 'DRY_RUN u3b2: bin=%s switch=%s target_mode=%s keep_oss=%s mock=%s\n' \
        "$BIN_PATH" "$SWITCH_FILE" "$TARGET_MODE" "$KEEP_OSS" "$USE_MOCK"
    printf 'BATCH2B_U3B2_RESULT=PASS action=run dry_run=1 mode=%s\n' "$TARGET_MODE"
    exit 0
fi

if [ "$SKIP_EXEC" -eq 0 ]; then
    if [ ! -x "$BIN_PATH" ] || [ -L "$BIN_PATH" ] || [ -p "$BIN_PATH" ]; then
        printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=missing_or_unsafe_bin\n'
        exit 1
    fi
fi

if [ "$USE_MOCK" -eq 0 ]; then
    _rn_nodes="$(u3_check_nodes)"
    if [ "$_rn_nodes" -lt 5 ]; then
        printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=missing_hpc_or_dmabuf_nodes nodes=%s\n' "$_rn_nodes"
        exit 1
    fi
fi

if [ -e "$SWITCH_FILE" ] && ! u3_is_safe_reg "$SWITCH_FILE"; then
    printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=unsafe_switch_file\n'
    exit 1
fi

mkdir -p "$STATE_DIR" "$(dirname -- "$SWITCH_FILE")" 2>/dev/null || {
    printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=mkdir_failed\n'
    exit 1
}

if [ -n "$EVIDENCE_DIR" ]; then
    mkdir -p "$EVIDENCE_DIR" 2>/dev/null || {
        printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=evidence_mkdir_failed\n'
        exit 1
    }
fi

# Snapshot original switch state before mutation
if [ ! -f "$SWITCH_BAK" ] && [ ! -f "$SWITCH_ABSENT" ]; then
    if [ -L "$SWITCH_BAK" ] || [ -p "$SWITCH_BAK" ] || [ -L "$SWITCH_ABSENT" ] || [ -p "$SWITCH_ABSENT" ]; then
        printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=unsafe_snapshot_path\n'
        exit 1
    fi
    if [ -f "$SWITCH_FILE" ]; then
        cp -- "$SWITCH_FILE" "$SWITCH_BAK" || {
            printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=snapshot_failed\n'
            exit 1
        }
    else
        : > "$SWITCH_ABSENT" || {
            printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=snapshot_absent_failed\n'
            exit 1
        }
    fi
fi

U3_NEED_RESTORE=1
u3_on_exit() {
    if [ "$U3_NEED_RESTORE" -eq 1 ]; then
        U3_NEED_RESTORE=0
        u3_restore_switch >/dev/null 2>&1 || true
    fi
}
u3_on_sig() {
    trap '' INT TERM
    u3_on_exit
    exit 130
}
trap u3_on_exit EXIT
trap u3_on_sig INT TERM

# 1. Baseline stock probe
if ! u3_atomic_write "$SWITCH_FILE" "$STOCK_TEXT"; then
    printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=write_stock_switch_failed\n'
    exit 1
fi
if [ "$SKIP_EXEC" -eq 0 ]; then
    _j_stock="$(u3_run_probe "$SWITCH_FILE")" || {
        printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=stock_probe_failed\n'
        exit 1
    }
    if ! printf '%s\n' "$_j_stock" | grep -qaE '"mode"[ ]*:[ ]*"stock"'; then
        printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=stock_mode_mismatch\n'
        exit 1
    fi
    if [ -n "$EVIDENCE_DIR" ]; then
        u3_atomic_write "${EVIDENCE_DIR}/u3b2_probe_stock.json" "$_j_stock" || true
    fi
fi

# 2. Switch to OSS mode and verify probe + built-in selftest
if ! u3_atomic_write "$SWITCH_FILE" "$TARGET_TEXT"; then
    printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=write_oss_switch_failed\n'
    exit 1
fi
if [ "$SKIP_EXEC" -eq 0 ]; then
    _j_oss="$(u3_run_probe "$SWITCH_FILE")" || {
        printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=oss_probe_failed\n'
        exit 1
    }
    if ! printf '%s\n' "$_j_oss" | grep -qaE "\"mode\"[ ]*:[ ]*\"${TARGET_MODE}\""; then
        printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=oss_mode_mismatch\n'
        exit 1
    fi
    if [ "$USE_MOCK" -eq 0 ]; then
        if ! printf '%s\n' "$_j_oss" | grep -qaE '"oss_ready"[ ]*:[ ]*(1|true)'; then
            printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=oss_engine_not_ready\n'
            exit 1
        fi
        if ! printf '%s\n' "$_j_oss" | grep -qaE '"dev_mask"[ ]*:[ ]*"0x[1-9a-fA-F]'; then
            printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=oss_dev_mask_zero\n'
            exit 1
        fi
    fi
    if [ "$USE_MOCK" -eq 1 ]; then
        _j_st="$("$BIN_PATH" --selftest --mock --json 2>&1)" || {
            printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=selftest_failed\n'
            exit 1
        }
    else
        _j_st="$("$BIN_PATH" --selftest --json 2>&1)" || {
            printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=selftest_failed\n'
            exit 1
        }
    fi
    if ! printf '%s\n' "$_j_st" | grep -qaE '"selftest"[ ]*:[ ]*"PASS"'; then
        printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=selftest_not_pass\n'
        exit 1
    fi
    if [ -n "$EVIDENCE_DIR" ]; then
        u3_atomic_write "${EVIDENCE_DIR}/u3b2_probe_oss.json" "$_j_oss" || true
        u3_atomic_write "${EVIDENCE_DIR}/u3b2_selftest.json" "$_j_st" || true
    fi
fi

# 3. Auto-restore stock switch unless --keep-oss explicitly requested
if [ "$KEEP_OSS" -eq 1 ]; then
    U3_NEED_RESTORE=0
    printf 'BATCH2B_U3B2_RESULT=PASS action=run mode=%s restored=0\n' "$TARGET_MODE"
    exit 0
fi

if ! u3_restore_switch; then
    printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=post_restore_failed\n'
    exit 1
fi
U3_NEED_RESTORE=0

if [ "$SKIP_EXEC" -eq 0 ]; then
    _j_post="$(u3_run_probe "$SWITCH_FILE")" || {
        printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=post_restore_probe_failed\n'
        exit 1
    }
    if ! printf '%s\n' "$_j_post" | grep -qaE '"mode"[ ]*:[ ]*"stock"'; then
        printf 'BATCH2B_U3B2_RESULT=FAIL action=run reason=post_restore_not_stock\n'
        exit 1
    fi
    if [ -n "$EVIDENCE_DIR" ]; then
        u3_atomic_write "${EVIDENCE_DIR}/u3b2_probe_restored.json" "$_j_post" || true
    fi
fi

printf 'BATCH2B_U3B2_RESULT=PASS action=run mode=%s restored=1\n' "$TARGET_MODE"
exit 0
